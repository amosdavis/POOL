/*
 * pool_vault.c - Encrypted distributed file vault (POOL killer app)
 *
 * Zero-config encrypted file sharing between POOL nodes.
 * No accounts, no cloud, no trust in intermediaries.
 * Security guarantees only hold because POOL provides them at transport level.
 *
 * Why this requires POOL (not TCP/TLS):
 *   - POOL's mandatory mutual authentication means every vault peer is
 *     cryptographically verified at the transport level. No CA needed.
 *   - POOL's always-on encryption means files are NEVER transmitted in
 *     plaintext — there is no insecure fallback mode.
 *   - POOL's change journaling provides an audit trail of every file
 *     transfer at the protocol level — not just application logs.
 *   - POOL's built-in telemetry gives real-time transfer health monitoring
 *     with no additional instrumentation.
 *
 * Usage:
 *   pool_vault serve <directory>                  Share a directory
 *   pool_vault sync <peer> <remote_dir> <local_dir>  Sync from peer
 *   pool_vault push <peer> <file> <remote_path>      Push a file
 *   pool_vault pull <peer> <remote_path> <local_path> Pull a file
 *   pool_vault peers                              List known peers
 *   pool_vault status                             Show vault status
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <dirent.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <netdb.h>
#endif

#include "../common/pool_win_compat.h"
#include "../common/pool_integrity.h"
#include "../linux/pool.h"

#define VAULT_PORT      9253
#define VAULT_BUF_SIZE  32768
#define VAULT_MAX_PATH  4096
/* PUT (and GET) sizes are carried in a uint32_t, so a peer can announce up
 * to 4 GiB. That is not a bound a serve directory should accept: a single
 * hostile session could fill the disk with a file no one asked for, and
 * the receive loop would happily write it all. 64 MiB is far above any
 * plausible vaulted file and still leaves the serve loop able to refuse
 * early, before the first byte lands. */
#define VAULT_MAX_FILE  (64ULL * 1024 * 1024)

/*
 * O_NOFOLLOW, and the errno a refused symlink raises.
 *
 * The vault opens a peer-named destination with O_CREAT, and O_CREAT follows a
 * symlink in the FINAL component: a link inside the serve directory pointing
 * anywhere at all made O_TRUNC overwrite the link TARGET, at the mode that
 * file already had, and the write still came back as a success. What the
 * server then reported — "✓ Received (encrypted, sha256 ...)" against the
 * bytes it hashed — was the link target's, not the vault's.
 *
 * vault_path_is_safe() is not the fix for this: it rejects the ways a path can
 * walk out of the serve directory in TEXT ("..", an absolute path, an embedded
 * NUL, and on Windows a drive or stream), and a symlink reaches outside it
 * without spelling it. So the final component is opened with O_NOFOLLOW, which
 * fails with ELOOP instead of following.
 *
 * Neither name is universal: MSVC's <fcntl.h> has no O_NOFOLLOW, and MinGW's
 * <errno.h> has no ELOOP. Both are given a stand-in the way
 * common/pool_win_compat.h already guards O_CLOEXEC, rather than a caller
 * testing its own errno against a value the platform never defines. A zero
 * O_NOFOLLOW leaves the old behaviour on Windows, which is the honest one:
 * Windows carries the mode and the DACL, not the POSIX final-component
 * follow rule this is closing.
 */
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef ELOOP
#define ELOOP EINVAL
#endif

/* The final component of a destination is opened with this: never follow a
 * symlink out of the serve directory, and refuse rather than overwrite the
 * target. See O_NOFOLLOW above. */
#define VAULT_OPEN_DEST O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | \
                        POOL_OPEN_BINARY

/*
 * Validate a path for safety: reject directory traversal and absolute paths.
 * Returns 0 if safe, -1 if unsafe.
 */
/* Windows also takes '\' as a path separator */
#ifdef _WIN32
#define VAULT_IS_SEP(c) ((c) == '/' || (c) == '\\')
#else
#define VAULT_IS_SEP(c) ((c) == '/')
#endif

static int vault_path_is_safe(const char *path, uint16_t path_len)
{
    const char *p;
    const char *end;

    if (!path || path_len == 0)
        return -1;

    /* Reject absolute paths */
    if (VAULT_IS_SEP(path[0]))
        return -1;

    /* Reject paths containing ".." component */
    p = path;
    end = path + path_len;
    while (p < end) {
        if (p[0] == '.') {
            if ((p + 1 < end && p[1] == '.') &&
                (p + 2 >= end || VAULT_IS_SEP(p[2]))) {
                if (p == path || (p > path && VAULT_IS_SEP(p[-1])))
                    return -1;
            }
        }
        /* Advance to next path component */
        while (p < end && !VAULT_IS_SEP(*p))
            p++;
        if (p < end)
            p++; /* skip '/' */
    }

    /* Reject null bytes embedded in path */
    for (p = path; p < end; p++) {
        if (*p == '\0')
            return -1;
    }

#ifdef _WIN32
    /* ':' names a drive (C:...) or an alternate data stream (file:stream) */
    for (p = path; p < end; p++) {
        if (*p == ':')
            return -1;
    }
#endif

    return 0;
}

/* Vault protocol commands (sent over POOL channel 1) */
#define VAULT_CMD_LIST     0x01  /* list files in directory */
#define VAULT_CMD_GET      0x02  /* request file contents */
#define VAULT_CMD_PUT      0x03  /* send file contents */
#define VAULT_CMD_DELETE   0x04  /* delete a file */
#define VAULT_CMD_STAT     0x05  /* get file metadata */
#define VAULT_CMD_ACK      0x06  /* acknowledgment */
#define VAULT_CMD_ERR      0x07  /* error response */

#define VAULT_ERR_PERM     0x01  /* permission denied on serve directory */

/* Vault file entry (sent during LIST) */
struct vault_entry {
    char     name[256];
    uint64_t size;
    uint64_t mtime;    /* modification time (unix epoch) */
    uint32_t mode;     /* file permissions */
    uint8_t  sha256[32]; /* content hash */
} __attribute__((packed));

/* Vault message header */
struct vault_msg {
    uint8_t  cmd;
    uint8_t  flags;
    uint16_t path_len;
    uint32_t data_len;
    /* For ACK responses, followed by this much payload data: */
    uint8_t  sha256[32]; /* content hash of the transferred file */
    /* path[] follows if path_len > 0 */
    /* data[] follows if data_len > 0 */
} __attribute__((packed));

static int pool_fd = -1;
static volatile int running = 1;

static void sighandler(int sig) { (void)sig; running = 0; }

/*
 * Build "<directory>/<path>" into out. `directory` is an unbounded argv string,
 * so a long serve directory used to truncate the tail of `path` and the
 * truncated name went to stat()/open() — a *different* file. Report truncation
 * instead of silently serving the wrong thing. Returns 0 on success, -1 if the
 * result did not fit.
 */
static int vault_fullpath(char *out, size_t outsz,
                          const char *directory, const char *path)
{
    int n = snprintf(out, outsz, "%s/%s", directory, path);

    return (n < 0 || (size_t)n >= outsz) ? -1 : 0;
}

/*
 * Create every directory in `fullpath` up to, but not including, the last
 * component — `mkdir -p` on the parent. O_CREAT creates the file and fails when
 * a component of its path is missing; it does not create the components. So a
 * push to "/incoming/test.dat" into a serve directory that holds only
 * "test.dat"'s would-be parent's absence returned ENOENT, and the server
 * answered VAULT_CMD_ERR for a path it could have made.
 *
 * Both the BDD suite and the usage text push to /incoming/, and neither the
 * client's remote path nor the serve directory's own contents ever create it:
 * "Receiving:" was absent from every run's log, which is what named this.
 *
 * Returns 0 if the parent exists or was created, -1 if it could not be made.
 * EEXIST is success: another session may be storing a sibling path at the same
 * moment, and mkdir's EEXIST says nothing about whether the directory is usable.
 */
static int vault_mkdir_parents(const char *fullpath)
{
    char tmp[VAULT_MAX_PATH];
    size_t n, i;
    int saved_errno = 0;

    n = strlen(fullpath);
    if (n == 0 || n >= sizeof(tmp))
        return -1;
    memcpy(tmp, fullpath, n + 1);

    /* Walk to each separator and create what precedes it, skipping the root
     * prefix (i == 0 or Windows drive root). The final component is the file
     * open() is about to make, so stop before it. */
    for (i = 1; i < n; i++) {
        char orig = tmp[i];
        if (!VAULT_IS_SEP(orig) || VAULT_IS_SEP(tmp[i - 1]))
            continue;
#ifdef _WIN32
        if (i == 2 && tmp[1] == ':')
            continue;
#endif
        tmp[i] = '\0';
        /*
         * A pre-existing component must be a real directory, not a
         * symlink: mkdir's EEXIST says nothing about what is already
         * there, and a symlink planted inside the serve directory would
         * have the following open() walk out of it to anywhere on the
         * filesystem. Refuse before creating anything underneath it.
         * POSIX lstat() does not follow the final component; on Windows
         * there is no lstat, and pool_stat follows links, so the check
         * is POSIX-only (the honest limitation, as with O_NOFOLLOW).
         */
#ifndef _WIN32
        {
            struct stat lst;
            if (lstat(tmp, &lst) == 0) {
                if (!S_ISDIR(lst.st_mode)) {
                    saved_errno = ELOOP;
                    tmp[i] = orig;
                    break;
                }
                tmp[i] = orig;
                continue;
            }
            if (errno != ENOENT) {
                saved_errno = errno;
                tmp[i] = orig;
                break;
            }
        }
#endif
        if (pool_mkdir(tmp, 0755) < 0 && errno != EEXIST) {
            saved_errno = errno;
            tmp[i] = orig;
            break;
        }
        tmp[i] = orig;
    }
    if (saved_errno) {
        errno = saved_errno;
        return -1;
    }
    return 0;
}

/*
 * Write all of buf to fd. A short write used to advance the byte counters as
 * though the whole buffer had landed, so a full disk reported success and a
 * silently truncated file was the only evidence. Loops over short writes and
 * retries EINTR; returns the number of bytes written, or -1.
 */
static ssize_t vault_write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0) {
            /*
             * The write moved nothing and is not EINTR: on a regular file
             * this is ENOSPC (or an rlimit) with nothing left to do. It is
             * NOT a success — the bytes that "fit" are zero. Report the
             * truncation as an error; callers already treat -1 as "say so
             * and stop", and returning a short count here let a full disk
             * end a transfer as a silent partial file.
             */
            return -1;
        }
        off += (size_t)w;
    }
    return (ssize_t)len;
}

/* Strip leading virtual-root separators from CLI remote paths on the wire
 * so server-side vault_path_is_safe still rejects hostile absolute paths. */
static const char *vault_strip_leading_sep(const char *path)
{
    while (VAULT_IS_SEP(*path))
        path++;
    return path;
}

/* SHA-256 a file for the ACK's content-hash field. Returns 0 on success. */
static int vault_hash_file(const char *path, uint8_t out[32])
{
    char hex[65];

    return pool_integrity_hash_file(path, hex) == 0 ?
           pool_sha256_unhex(hex, out) : -1;
}

static int open_pool(void)
{
    pool_fd = pool_dev_open();
    if (pool_fd < 0) {
        fprintf(stderr, "Cannot open /dev/pool. Is the POOL module loaded?\n");
        fprintf(stderr, "  insmod /lib/modules/$(uname -r)/extra/pool.ko\n");
        return -1;
    }
    return 0;
}

/* Spec 14.3: a peer may send on channel 1 only once this end has
 * subscribed it on the session. Subscribing again changes nothing. */
static int pool_subscribe(int session_idx)
{
    struct pool_channel_req creq;
    memset(&creq, 0, sizeof(creq));
    creq.session_idx = session_idx;
    creq.channel = 1;
    creq.operation = POOL_CHAN_SUBSCRIBE;
    return pool_dev_ioctl(pool_fd, POOL_IOC_CHANNEL, &creq);
}

static int pool_connect(const char *host_str)
{
    struct pool_connect_req req;
    struct addrinfo hints, *res;
    int ret;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host_str, NULL, &hints, &res) != 0) {
        fprintf(stderr, "Cannot resolve: %s\n", host_str);
        return -1;
    }

    memset(&req, 0, sizeof(req));
    if (res->ai_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)res->ai_addr;
        memcpy(req.peer_addr, &s6->sin6_addr, 16);
        req.addr_family = AF_INET6;
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)res->ai_addr;
        pool_ipv4_to_mapped(ntohl(s4->sin_addr.s_addr), req.peer_addr);
        req.addr_family = AF_INET;
    }
    req.peer_port = VAULT_PORT;
    freeaddrinfo(res);

    ret = pool_dev_ioctl(pool_fd, POOL_IOC_CONNECT, &req);
    if (ret < 0) {
        fprintf(stderr, "POOL handshake failed to %s: %s\n",
                host_str, strerror(errno));
        return -1;
    }

    /* Spec 14.3: the server can answer on channel 1 only once this end
     * has subscribed it on the session */
    if (pool_subscribe(ret) < 0) {
        uint32_t idx = (uint32_t)ret;
        fprintf(stderr, "Cannot subscribe POOL channel 1 on session %d: %s\n",
                ret, strerror(errno));
        pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
        return -1;
    }

    printf("Connected to %s (POOL session %d)\n", host_str, ret);
    printf("  ✓ Mutual authentication (X25519)\n");
    printf("  ✓ Encrypted channel (ChaCha20-Poly1305)\n");
    printf("  ✓ HMAC on every packet\n");
    return ret;
}

static int pool_send(int session_idx, const void *data, uint32_t len)
{
    struct pool_send_req req;
    int ret, tries = 0;
    memset(&req, 0, sizeof(req));
    req.session_idx = session_idx;
    req.channel = 1; /* vault uses channel 1 */
    req.len = len;
    req.data_ptr = (uint64_t)(uintptr_t)data;
    /* Spec 14.1: a send waits for the peer's credit on channel 1. A
     * server busy with other sessions may take longer than one wait to
     * subscribe this one, so wait up to 6 times before giving up. */
    do {
        ret = pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &req);
    } while (ret < 0 && errno == ETIMEDOUT && ++tries < 6);
    return ret;
}

static int pool_recv_flags(int session_idx, void *buf, uint32_t *len,
                           uint8_t flags)
{
    struct pool_recv_req req;
    int ret;
    memset(&req, 0, sizeof(req));
    req.session_idx = session_idx;
    req.channel = 1;
    req.flags = flags;
    req.len = *len;
    req.data_ptr = (uint64_t)(uintptr_t)buf;
    ret = pool_dev_ioctl(pool_fd, POOL_IOC_RECV, &req);
    if (ret >= 0)
        *len = req.len;
    return ret;
}

static int pool_recv(int session_idx, void *buf, uint32_t *len)
{
    return pool_recv_flags(session_idx, buf, len, 0);
}

/* Non-blocking receive for cmd_serve's session poll so one idle session
 * never blocks command dispatch across other active sessions for 5 s. */
static int pool_recv_nb(int session_idx, void *buf, uint32_t *len)
{
    return pool_recv_flags(session_idx, buf, len, POOL_SEND_NONBLOCK);
}

/* Drain remaining PUT payload bytes after rejecting an upload so the sender
 * can finish without blocking on flow-control credit. */
static void vault_drain_payload(int session_idx, char *buf, size_t bufsz,
                                uint32_t remaining)
{
    while (remaining > 0) {
        uint32_t chunk = remaining > (uint32_t)bufsz ? (uint32_t)bufsz : remaining;
        if (pool_recv(session_idx, buf, &chunk) < 0 || chunk == 0)
            break;
        remaining -= chunk;
    }
}

/* ---- Push a file to a peer ---- */

static int cmd_push(const char *peer_ip, const char *local_path,
                    const char *remote_path)
{
    int session, fd;
    struct stat st;
    struct vault_msg msg;
    char buf[VAULT_BUF_SIZE];
    ssize_t n;
    uint64_t sent = 0;
    uint32_t idx;
    /* Set when the peer answers VAULT_CMD_ERR instead of ACK, or does not
     * answer at all. The server answers ERR when it cannot open the
     * destination — a read-only serve directory, a path that does not
     * resolve — and a push whose own writes all completed used to print
     * "successfully" over that refusal, because cmd_push never read the
     * response. cmd_pull does. */
    int peer_refused = 0;
    uint32_t len;

    if (stat(local_path, &st) < 0) {
        perror(local_path); return 1;
    }
    fd = open(local_path, O_RDONLY | POOL_OPEN_BINARY);
    if (fd < 0) { perror(local_path); return 1; }

    session = pool_connect(peer_ip);
    if (session < 0) { close(fd); return 1; }

    /* Send PUT command */
    {
        const char *wire_path = vault_strip_leading_sep(remote_path);
        memset(&msg, 0, sizeof(msg));
        msg.cmd = VAULT_CMD_PUT;
        msg.path_len = (uint16_t)strlen(wire_path);
        /*
         * The wire's size field is uint32_t. A file past 4 GiB would
         * announce a truncated size and the transfer would end early with a
         * success-shaped ACK; refuse instead of lying about the size.
         */
        if ((uint64_t)st.st_size > UINT32_MAX) {
            fprintf(stderr, "Vault: %s is too large to push (>4 GiB)\n",
                    local_path);
            close(fd);
            return 1;
        }
        msg.data_len = (uint32_t)st.st_size;

        /* Send header, then path. Both must land or the peer reads a command
         * with no path and answers VAULT_CMD_ERR. */
        if (pool_send(session, &msg, sizeof(msg)) < 0 ||
            pool_send(session, wire_path, msg.path_len) < 0) {
            fprintf(stderr, "Cannot send the push header: %s\n", strerror(errno));
            close(fd);
            idx = (uint32_t)session;
            pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
            return 1;
        }
    }

    /* Send file data */
    printf("Pushing %s → %s:%s (%llu bytes)\n",
           local_path, peer_ip, remote_path,
           (unsigned long long)st.st_size);

    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (pool_send(session, buf, (uint32_t)n) < 0) {
            fprintf(stderr, "Send failed at %llu bytes\n",
                    (unsigned long long)sent);
            break;
        }
        sent += n;
        /* A 0-byte file leaves the loop immediately (read() returns 0), so
         * this division can only run with st.st_size > 0; the guard keeps a
         * future reader of this loop honest rather than printing inf/nan. */
        printf("\r  %llu / %llu bytes (%.0f%%)",
               (unsigned long long)sent,
               (unsigned long long)st.st_size,
               st.st_size > 0 ? 100.0 * sent / st.st_size : 100.0);
        fflush(stdout);
    }

    printf("\n");
    close(fd);

    /* Read the peer's verdict, the way cmd_pull reads its own. A push that
     * never read the answer could not tell "stored" from "refused", and a
     * timeout here means the peer is gone, which is also a refusal: the bytes
     * have been sent by then either way. */
    len = sizeof(msg);
    if (pool_recv(session, &msg, &len) < 0) {
        peer_refused = 1;
        fprintf(stderr, "Vault: no answer from %s: %s\n",
                peer_ip, strerror(errno));
    } else if (msg.cmd == VAULT_CMD_ERR) {
        peer_refused = 1;
        if (msg.flags == VAULT_ERR_PERM) {
            fprintf(stderr, "Vault: %s:%s refused the push: permission denied\n",
                    peer_ip, remote_path);
        } else {
            fprintf(stderr, "Vault: %s:%s refused the push: remote error\n",
                    peer_ip, remote_path);
        }
    } else if (msg.cmd != VAULT_CMD_ACK) {
        peer_refused = 1;
        fprintf(stderr, "Vault: %s:%s unexpected reply (cmd 0x%02x)\n",
                peer_ip, remote_path, msg.cmd);
    }

    if (sent == (uint64_t)st.st_size && !peer_refused) {
        printf("✓ File pushed successfully (encrypted end-to-end)\n");
        printf("  Transport authentication: HMAC-SHA256\n");
        printf("  Audit: logged in POOL journal on both nodes\n");
    }

    /* Close session */
    idx = (uint32_t)session;
    pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
    return (sent == (uint64_t)st.st_size && !peer_refused) ? 0 : 1;
}

/* ---- Pull a file from a peer ---- */

static int cmd_pull(const char *peer_ip, const char *remote_path,
                    const char *local_path)
{
    int session;
    struct vault_msg msg;
    char buf[VAULT_BUF_SIZE];
    uint32_t len;
    int fd;
    uint64_t received = 0;
    uint32_t idx;
    struct pool_sha256_ctx hash_ctx;
    int hash_ok = 1;

    session = pool_connect(peer_ip);
    if (session < 0) return 1;

    /* Send GET command */
    {
        const char *wire_path = vault_strip_leading_sep(remote_path);
        memset(&msg, 0, sizeof(msg));
        msg.cmd = VAULT_CMD_GET;
        msg.path_len = (uint16_t)strlen(wire_path);

        if (pool_send(session, &msg, sizeof(msg)) < 0 ||
            pool_send(session, wire_path, msg.path_len) < 0) {
            fprintf(stderr, "Cannot send the pull request: %s\n", strerror(errno));
            idx = (uint32_t)session;
            pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
            return 1;
        }
    }

    /* Receive response header */
    len = sizeof(msg);
    if (pool_recv(session, &msg, &len) < 0 || msg.cmd == VAULT_CMD_ERR) {
        fprintf(stderr, "Remote error: file not found or access denied\n");
        idx = session;
        pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
        return 1;
    }

    /* VAULT_OPEN_DEST, not hand-rolled flags: local_path is peer-named on a
     * pull, and O_CREAT follows a symlink in the final component, so a link
     * left at the destination would have O_TRUNC overwrite the link target.
     * See the O_NOFOLLOW note at the top of the file. */
    fd = open(local_path, VAULT_OPEN_DEST, 0644);
    if (fd < 0) {
        perror(local_path);
        idx = session;
        pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
        return 1;
    }

    printf("Pulling %s:%s → %s (%u bytes)\n",
           peer_ip, remote_path, local_path, msg.data_len);

    pool_sha256_init(&hash_ctx);
    while (received < msg.data_len) {
        len = sizeof(buf);
        if (len > msg.data_len - received)
            len = msg.data_len - received;
        if (pool_recv(session, buf, &len) < 0) break;
        /*
         * A zero-length receive ends the transfer. A peer can put a 0-length
         * DATA packet on the wire (the rx path queues entry->len = 0 and
         * delivers it), and without this guard the loop below treats it as
         * progress with nothing to write: received never moves, the loop
         * spins, and the single-threaded serve loop never gets back to other
         * sessions. vault_drain_payload already refuses a 0-length chunk for
         * the same reason.
         */
        if (len == 0) break;
        if (vault_write_all(fd, buf, len) < 0) {
            fprintf(stderr, "Vault: write to %s failed: %s\n",
                    local_path, strerror(errno));
            hash_ok = 0;
            break;
        }
        pool_sha256_update(&hash_ctx, buf, len);
        received += len;
        printf("\r  %llu / %u bytes (%.0f%%)",
               (unsigned long long)received, msg.data_len,
               100.0 * received / msg.data_len);
        fflush(stdout);
    }

    printf("\n");
    close(fd);

    /* The server hashed the file it served. Compare, so "successfully" means
     * the bytes that landed are the bytes that were offered. */
    if (received == msg.data_len && hash_ok) {
        uint8_t got[32];
        char hex[65];

        pool_sha256_final(&hash_ctx, got);
        pool_integrity_hex(got, hex);
        if (memcmp(got, msg.sha256, sizeof(got)) == 0) {
            printf("✓ File pulled successfully (encrypted end-to-end)\n");
            printf("  sha256: %s (matches the server's)\n", hex);
        } else {
            char want[65];
            pool_integrity_hex(msg.sha256, want);
            printf("✗ Content hash mismatch: got %s, server offered %s\n",
                   hex, want);
            hash_ok = 0;
        }
    }

    idx = session;
    pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
    return (received == msg.data_len && hash_ok) ? 0 : 1;
}

/* ---- Show vault status ---- */

/* cmd_status prints two independent things: the crypto suite the transport
 * enforces, and how many sessions the module currently holds. Only the second
 * needs /dev/pool, and the first is what `pool_vault status` is asked for on a
 * host where the module is not loaded. Querying the sessions is therefore
 * allowed to fail without failing the command. */
static int cmd_status(void)
{
    struct pool_session_list list;
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    uint32_t i;
    int have_sessions = 0;

    printf("=== POOL Vault Status ===\n\n");

    memset(&list, 0, sizeof(list));
    list.max_sessions = POOL_MAX_SESSIONS;
    list.info_ptr = (uint64_t)(uintptr_t)infos;

    if (pool_fd >= 0 &&
        pool_dev_ioctl(pool_fd, POOL_IOC_SESSIONS, &list) == 0) {
        have_sessions = 1;
    }
    /* infos[] is sized by POOL_MAX_SESSIONS; bound the count independently so
     * a bogus list.count cannot walk off the end of the array. */
    if (list.count > POOL_MAX_SESSIONS)
        list.count = POOL_MAX_SESSIONS;

    printf("Security guarantees (enforced by POOL transport):\n");
    printf("  ✓ All data encrypted with ChaCha20-Poly1305\n");
    printf("  ✓ Every packet authenticated with HMAC-SHA256\n");
    printf("  ✓ Peers verified via X25519 key exchange\n");
    printf("  ✓ No plaintext fallback — encryption is mandatory\n");
    printf("  ✓ All transfers journaled with SHA256 chain\n\n");

    if (!have_sessions) {
        /* Say so rather than printing a count of zero, which would read as
         * "no sessions" when the truth is "not asked". */
        printf("Active sessions: unknown (POOL module not loaded)\n");
        return 0;
    }

    printf("Active sessions: %u\n", list.count);
    for (i = 0; i < list.count; i++) {
        char addr_str[INET6_ADDRSTRLEN];
        if (pool_addr_is_v4mapped(infos[i].peer_addr)) {
            uint32_t ip4 = pool_mapped_to_ipv4(infos[i].peer_addr);
            uint32_t nip = htonl(ip4);
            inet_ntop(AF_INET, &nip, addr_str, sizeof(addr_str));
        } else {
            inet_ntop(AF_INET6, infos[i].peer_addr,
                      addr_str, sizeof(addr_str));
        }
        printf("  [%u] %s:%u  sent=%.1fMB recv=%.1fMB rtt=%lluus\n",
               infos[i].index, addr_str, infos[i].peer_port,
               (double)infos[i].bytes_sent / (1024*1024),
               (double)infos[i].bytes_recv / (1024*1024),
               (unsigned long long)(infos[i].telemetry.rtt_ns / 1000));
    }

    return 0;
}

/* ---- Serve a directory (respond to GET/PUT/LIST requests) ---- */

static int cmd_serve(const char *directory)
{
    uint16_t port = VAULT_PORT;
    struct pool_session_list list;
    struct pool_session_info infos[POOL_MAX_SESSIONS];

    printf("=== POOL Vault Server ===\n");
    printf("Serving: %s\n", directory);
    printf("Security: all transfers encrypted + authenticated by POOL\n\n");

    /* Start POOL listener */
    if (pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN, &port) < 0) {
        perror("Cannot start POOL listener");
        return 1;
    }
    printf("Listening on POOL port %d\n", port);
    printf("Peers connect with: pool_vault pull <this_ip> <path> <dest>\n\n");

    while (running) {
        char buf[VAULT_BUF_SIZE];
        uint32_t len, i;
        int sub_ok[POOL_MAX_SESSIONS];

        /* Poll for sessions with data */
        memset(&list, 0, sizeof(list));
        list.max_sessions = POOL_MAX_SESSIONS;
        list.info_ptr = (uint64_t)(uintptr_t)infos;
        if (pool_dev_ioctl(pool_fd, POOL_IOC_SESSIONS, &list) < 0) {
            perror("POOL_IOC_SESSIONS");
            usleep(50000);
            continue;
        }
        /* sub_ok[] and infos[] are both POOL_MAX_SESSIONS wide; bound the
         * module-supplied count independently rather than trust it. */
        if (list.count > POOL_MAX_SESSIONS)
            list.count = POOL_MAX_SESSIONS;

        /* Spec 14.3: a client can send its command only once this end
         * subscribes channel 1 on its session. Every session first, so a
         * new client does not wait for the receives below. Skip outbound
         * client sessions (peer_port == port) so a local loopback server
         * never drains a client's response queue. */
        for (i = 0; i < list.count; i++)
            sub_ok[i] = infos[i].state == POOL_STATE_ESTABLISHED &&
                        infos[i].peer_port != port &&
                        pool_subscribe(infos[i].index) == 0;

        for (i = 0; i < list.count; i++) {
            struct vault_msg msg;
            char path[VAULT_MAX_PATH];

            if (infos[i].state != POOL_STATE_ESTABLISHED || !sub_ok[i])
                continue;

            /* Try to receive a command without blocking other sessions */
            len = sizeof(msg);
            if (pool_recv_nb(infos[i].index, &msg, &len) < 0)
                continue;

            /* Read path */
            path[0] = '\0';
            if (msg.path_len > 0) {
                if (msg.path_len >= VAULT_MAX_PATH) {
                    /* U02: reject oversized path_len */
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    pool_send(infos[i].index, &err_resp, sizeof(err_resp));
                    continue;
                }
                len = msg.path_len;
                if (pool_recv(infos[i].index, path, &len) < 0)
                    continue;
                /* The module delivers a message's bytes only as the peer
                 * sends them, so a short receive leaves len < path_len and
                 * path[] partially uninitialized. A short path_len is not a
                 * path anyone can have meant; refuse it rather than act on
                 * whatever the tail of the buffer happened to hold. */
                if (len == 0 || len != msg.path_len) {
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    pool_send(infos[i].index, &err_resp, sizeof(err_resp));
                    continue;
                }
                path[len] = '\0';

                /* U01: reject directory traversal and absolute paths */
                if (vault_path_is_safe(path, (uint16_t)len) != 0) {
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    pool_send(infos[i].index, &err_resp, sizeof(err_resp));
                    continue;
                }
            }

            /* U01: GET and PUT name a file; never act on an empty path */
            if ((msg.cmd == VAULT_CMD_GET || msg.cmd == VAULT_CMD_PUT) &&
                path[0] == '\0') {
                struct vault_msg err_resp;
                memset(&err_resp, 0, sizeof(err_resp));
                err_resp.cmd = VAULT_CMD_ERR;
                pool_send(infos[i].index, &err_resp, sizeof(err_resp));
                continue;
            }

            /* Handle command */
            if (msg.cmd == VAULT_CMD_GET) {
                /* Serve a file */
                char fullpath[VAULT_MAX_PATH];
                struct vault_msg resp;
                uint8_t want[32];
                int fd;
                ssize_t n;
                struct stat st;
                int failed = 0;

                if (vault_fullpath(fullpath, sizeof(fullpath),
                                   directory, path) < 0) {
                    /* A long serve directory truncated the file name; say so
                     * rather than serve a different file. */
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    if (pool_send(infos[i].index, &err_resp,
                                  sizeof(err_resp)) < 0)
                        fprintf(stderr, "Vault: ACK to session %u failed: %s\n",
                                infos[i].index, strerror(errno));
                    continue;
                }

                if (stat(fullpath, &st) < 0 ||
                    (fd = open(fullpath, O_RDONLY | O_NOFOLLOW |
                               POOL_OPEN_BINARY)) < 0) {
                    memset(&resp, 0, sizeof(resp));
                    resp.cmd = VAULT_CMD_ERR;
                    pool_send(infos[i].index, &resp, sizeof(resp));
                    continue;
                }

                /* Content hash of the file being served. The peer compares it
                 * against what it received, so a truncated or reordered
                 * transfer is detected instead of reported as a success. */
                if (vault_hash_file(fullpath, want) < 0) {
                    close(fd);
                    memset(&resp, 0, sizeof(resp));
                    resp.cmd = VAULT_CMD_ERR;
                    pool_send(infos[i].index, &resp, sizeof(resp));
                    continue;
                }

                /* Send response header. It carries the content hash, so the
                 * peer can verify what landed instead of trusting a status
                 * line. */
                memset(&resp, 0, sizeof(resp));
                resp.cmd = VAULT_CMD_ACK;
                /*
                 * The wire's size field is uint32_t, the same field cmd_push
                 * now guards. A served file past 4 GiB would announce a
                 * truncated size while the read loop below streams the whole
                 * file, and the peer's pull loop stops at the announced
                 * size — a wasted transfer ending in a confusing hash
                 * mismatch. Refuse instead of lying about the size.
                 */
                if ((uint64_t)st.st_size > UINT32_MAX) {
                    close(fd);
                    memset(&resp, 0, sizeof(resp));
                    resp.cmd = VAULT_CMD_ERR;
                    pool_send(infos[i].index, &resp, sizeof(resp));
                    continue;
                }
                resp.data_len = (uint32_t)st.st_size;
                memcpy(resp.sha256, want, sizeof(want));
                failed = pool_send(infos[i].index, &resp, sizeof(resp)) < 0;

                /* Send file data */
                if (!failed) {
                    printf("Serving: %s (%u bytes) → session %u\n",
                           path, resp.data_len, infos[i].index);
                    while ((n = read(fd, buf, sizeof(buf))) > 0) {
                        if (pool_send(infos[i].index, buf, (uint32_t)n) < 0) {
                            failed = 1;
                            break;
                        }
                    }
                }
                close(fd);
                if (failed)
                    fprintf(stderr, "Vault: send to session %u failed: %s\n",
                            infos[i].index, strerror(errno));
                else
                    printf("  ✓ Sent (encrypted)\n");

            } else if (msg.cmd == VAULT_CMD_PUT) {
                /* Receive a file */
                char fullpath[VAULT_MAX_PATH];
                struct pool_sha256_ctx hash_ctx;
                struct stat dir_st;
                int fd = -1;
                int open_err = 0;
                uint32_t remaining = msg.data_len;

                /* Refuse an oversized announcement before touching the
                 * filesystem, then drain the payload so the sender is not
                 * left blocked on flow-control credit. */
                if (msg.data_len > VAULT_MAX_FILE) {
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    pool_send(infos[i].index, &err_resp, sizeof(err_resp));
                    vault_drain_payload(infos[i].index, buf, sizeof(buf),
                                        remaining);
                    continue;
                }

                if (vault_fullpath(fullpath, sizeof(fullpath),
                                   directory, path) < 0) {
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    pool_send(infos[i].index, &err_resp, sizeof(err_resp));
                    vault_drain_payload(infos[i].index, buf, sizeof(buf),
                                        remaining);
                    continue;
                }

                if (stat(directory, &dir_st) < 0) {
                    open_err = errno;
                } else if ((dir_st.st_mode & 0222) == 0) {
                    /* Refuse writes to a read-only serve directory even if the
                     * daemon runs with elevated privileges (e.g. CAP_DAC_OVERRIDE). */
                    open_err = EACCES;
                } else {
                    /*
                     * VAULT_OPEN_DEST, not hand-rolled flags: fullpath is
                     * peer-named, and O_CREAT follows a symlink in the final
                     * component — a link planted in the serve directory would
                     * have O_TRUNC overwrite the link TARGET anywhere on the
                     * filesystem and still report success. O_NOFOLLOW fails
                     * with ELOOP instead. See the O_NOFOLLOW note at the top
                     * of the file.
                     */
                    fd = open(fullpath, VAULT_OPEN_DEST, 0644);
                    if (fd < 0 && errno == ENOENT && vault_mkdir_parents(fullpath) == 0)
                        fd = open(fullpath, VAULT_OPEN_DEST, 0644);
                    if (fd < 0)
                        open_err = errno;
                }
                if (fd < 0) {
                    struct vault_msg resp;
                    memset(&resp, 0, sizeof(resp));
                    resp.cmd = VAULT_CMD_ERR;
                    if (open_err == EACCES || open_err == EPERM
#ifdef EROFS
                        || open_err == EROFS
#endif
                    )
                        resp.flags = VAULT_ERR_PERM;
                    pool_send(infos[i].index, &resp, sizeof(resp));
                    vault_drain_payload(infos[i].index, buf, sizeof(buf),
                                        remaining);
                    continue;
                }

                printf("Receiving: %s (%u bytes) ← session %u\n",
                       path, msg.data_len, infos[i].index);

                pool_sha256_init(&hash_ctx);
                while (remaining > 0) {
                    ssize_t w;
                    len = sizeof(buf);
                    if (len > remaining) len = remaining;
                    if (pool_recv(infos[i].index, buf, &len) < 0) break;
                    /*
                     * A zero-length receive ends the transfer, the way
                     * vault_drain_payload refuses a 0-length chunk. A peer
                     * can deliver a 0-length DATA packet on channel 1 (the
                     * rx path queues and delivers entry->len = 0); without
                     * this the loop consumes it as w == 0, remaining never
                     * decreases, and the single-threaded serve loop spins on
                     * one hostile session instead of serving the others.
                     */
                    if (len == 0) break;
                    w = vault_write_all(fd, buf, len);
                    if (w < 0) {
                        /* Disk full or write error: the file on disk is now
                         * smaller than the peer believes it sent. Stop and
                         * say so. */
                        fprintf(stderr, "Vault: write to %s failed: %s\n",
                                fullpath, strerror(errno));
                        break;
                    }
                    pool_sha256_update(&hash_ctx, buf, (size_t)w);
                    remaining -= (uint32_t)w;
                }
                close(fd);
                {
                    uint8_t got[32];
                    char hex[65];
                    struct vault_msg resp;

                    pool_sha256_final(&hash_ctx, got);
                    pool_integrity_hex(got, hex);
                    memset(&resp, 0, sizeof(resp));
                    if (remaining == 0) {
                        printf("  ✓ Received (encrypted, sha256 %s)\n", hex);
                        resp.cmd = VAULT_CMD_ACK;
                        resp.data_len = msg.data_len;
                        memcpy(resp.sha256, got, sizeof(got));
                    } else {
                        printf("  ✗ Received only %u of %u bytes\n",
                               msg.data_len - remaining, msg.data_len);
                        resp.cmd = VAULT_CMD_ERR;
                    }
                    if (pool_send(infos[i].index, &resp, sizeof(resp)) < 0)
                        fprintf(stderr, "Vault: ACK to session %u failed: %s\n",
                                infos[i].index, strerror(errno));
                }
            }
        }

        usleep(50000); /* 50ms poll interval */
    }

    pool_dev_ioctl(pool_fd, POOL_IOC_STOP);
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
        "pool_vault - Encrypted distributed file vault\n\n"
        "Only works over POOL. No TCP fallback. No plaintext mode.\n"
        "Every transfer is encrypted (ChaCha20-Poly1305) and authenticated\n"
        "(HMAC-SHA256) at the transport level.\n\n"
        "Commands:\n"
        "  pool_vault serve <directory>               Share a directory\n"
        "  pool_vault push <ip> <file> <remote_path>  Push file to peer\n"
        "  pool_vault pull <ip> <remote_path> <local>  Pull file from peer\n"
        "  pool_vault status                          Show vault status\n\n"
        "Examples:\n"
        "  pool_vault serve /shared\n"
        "  pool_vault push 10.4.4.101 report.pdf /incoming/report.pdf\n"
        "  pool_vault pull 10.4.4.101 /data/backup.tar.gz ./backup.tar.gz\n");
}

int main(int argc, char **argv)
{
    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);

    if (argc < 2) { usage(); return 1; }

    /* T8/RT-U01: the vault carries files across a trust boundary, so it
     * attests its own binary before serving or pulling anything. argv[0]
     * locates the sidecar pin (pool_vault.sha256); the executable is hashed
     * through /proc/self/exe. */
    if (pool_integrity_selfcheck_ex("pool_vault", argv[0]) < 0)
        return 1;

    /*
     * `status` reports the crypto suite the transport enforces and prints
     * "sessions: unknown" when the module is absent, so it must run where
     * /dev/pool is not openable -- a monitoring cron on a host without the
     * module still deserves the guarantees. serve/push/pull all drive
     * POOL_IOC_CONNECT and are refused below rather than here.
     */
    if (argc >= 2 && strcmp(argv[1], "status") == 0)
        return cmd_status();

    if (open_pool() < 0) return 1;

    if (strcmp(argv[1], "serve") == 0) {
        if (argc < 3) { usage(); return 1; }
        return cmd_serve(argv[2]);
    } else if (strcmp(argv[1], "push") == 0) {
        if (argc < 5) { usage(); return 1; }
        return cmd_push(argv[2], argv[3], argv[4]);
    } else if (strcmp(argv[1], "pull") == 0) {
        if (argc < 5) { usage(); return 1; }
        return cmd_pull(argv[2], argv[3], argv[4]);
    } else {
        usage();
        return 1;
    }
}
