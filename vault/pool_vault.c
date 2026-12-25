/*
 * pool_vault.c - File transfer between POOL nodes, with deny-by-default access
 *
 * A peer pushes files into, or pulls files out of, a directory another node
 * serves. POOL provides the transport: each side proves a POOL address in
 * the handshake, every packet is sealed (ChaCha20-Poly1305, keys from
 * X25519 + ML-KEM-768) and there is no plaintext mode. The vault adds who
 * may do what: a server admits only the POOL addresses it is told to
 * (--allow, --allow-read, --allow-file), checked against the identity the
 * handshake proved, never against an IP address.
 *
 * What it is not: storage encryption. Files arrive as ordinary files in the
 * serve directory, as readable as its permissions allow. POOL's journal
 * records the sessions, not the files.
 *
 * Usage:
 *   pool_vault serve <directory> RULE... [--port N]
 *       RULE: --allow <addr|any>, --allow-read <addr|any>, --allow-file <path>
 *   pool_vault push --peer <addr|any> <host> <file> <remote_path> [--port N] [--tcp|--raw]
 *   pool_vault pull --peer <addr|any> <host> <remote_path> <local_path> [--port N] [--tcp|--raw]
 *   pool_vault status [--port N]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <ctype.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <sys/statvfs.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <netdb.h>
#endif

#include "../common/pool_win_compat.h"
#include "../common/pool_integrity.h"
#include "../linux/pool.h"
#include "../common/pool_ident.h"   /* the address layout; no code linked */

/* The vault's own service port. 9253 is the node's listener
 * (POOL_LISTEN_PORT), 9254 pool_relay's and 9258 pool_exporter's: a vault on
 * 9253 took the sessions meant for the node. */
#define VAULT_PORT      9256
#define VAULT_BUF_SIZE  32768
#define VAULT_MAX_PATH  4096
/* PUT (and GET) sizes are carried in a uint32_t, so a peer can announce up
 * to 4 GiB. That is not a bound a serve directory should accept: a single
 * hostile session could fill the disk with a file no one asked for, and
 * the receive loop would happily write it all. 64 MiB is far above any
 * plausible vaulted file and still leaves the serve loop able to refuse
 * early, before the first byte lands. */
#define VAULT_MAX_FILE  (64ULL * 1024 * 1024)
/* A PUT is refused unless the serve directory's filesystem keeps at least
 * this much free after the file lands: VAULT_MAX_FILE bounds one file, and
 * this bounds what many of them together may take from the host. */
#define VAULT_MIN_FREE  (64ULL * 1024 * 1024)

/*
 * O_NOFOLLOW, and the errno a refused symlink raises.
 *
 * The vault opens a peer-named destination with O_CREAT, and O_CREAT follows a
 * symlink in the FINAL component: a link inside the serve directory pointing
 * anywhere at all made O_TRUNC overwrite the link TARGET, at the mode that
 * file already had, and the write still came back as a success. What the
 * server then reported — "✓ Received (encrypted in transit, sha256 ...)" against the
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

#define VAULT_ERR_PERM     0x01  /* not allowed: a read-only rule or directory */
#define VAULT_ERR_SPACE    0x02  /* the serve directory's disk is too full */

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

/* ---- POOL addresses, and who may use this vault ---- */

/* zlib CRC-32 (reflected 0xEDB88320): pool_ident_crc32's typo check */
static uint32_t vault_crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    size_t i;
    int k;

    for (i = 0; i < n; i++) {
        c ^= p[i];
        for (k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

/* pool_addr_check's rules (common/pool_ident.c), which the module applies
 * to an address it is asked to expect: the format byte, the reserved byte,
 * the CRC-32 of bytes 0..27 in 28..31, then the type's own fields. Checked
 * here as well so a mistyped digit is named as one, not met later as an
 * EINVAL handshake or as a rule that silently admits nobody. */
static int vault_addr_ok(const uint8_t a[POOL_ADDR_SIZE])
{
    uint32_t crc = ((uint32_t)a[28] << 24) | ((uint32_t)a[29] << 16) |
                   ((uint32_t)a[30] << 8) | (uint32_t)a[31];
    size_t i;

    if (a[1] != POOL_ADDR_FORMAT || a[3] != 0 || crc != vault_crc32(a, 28))
        return 0;
    if (a[0] == POOL_ADDR_TYPE_NODE)
        return a[2] <= POOL_ADDR_SEC_MAX;
    if (a[0] != POOL_ADDR_TYPE_EPHEMERAL || a[2] != 0)
        return 0;
    for (i = 4; i < 20; i++)
        if (a[i])
            return 0;
    return 1;
}

/* A POOL address on the command line: 64 hex digits, as
 * `poolctl identity show` and pool_migrate print it. -1 when it is not 64
 * hex digits, -2 when it is but is not a well-formed address. */
static int vault_parse_addr(const char *s, uint8_t out[POOL_ADDR_SIZE])
{
    size_t i;

    if (strlen(s) != 2 * POOL_ADDR_SIZE)
        return -1;
    for (i = 0; i < 2 * POOL_ADDR_SIZE; i++)
        if (!isxdigit((unsigned char)s[i]))
            return -1;
    for (i = 0; i < POOL_ADDR_SIZE; i++) {
        unsigned int v;

        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return vault_addr_ok(out) ? 0 : -2;
}

static void vault_addr_complaint(const char *what, const char *s, int why)
{
    if (why == -2)
        fprintf(stderr, "%s \"%s\" is not a POOL address: its checksum or "
                "fields do not match (a mistyped digit?)\n", what, s);
    else
        fprintf(stderr, "%s \"%s\": a POOL address is 64 hex digits "
                "(or 'any')\n", what, s);
}

static void vault_addr_hex(const uint8_t a[POOL_ADDR_SIZE],
                           char out[2 * POOL_ADDR_SIZE + 1])
{
    size_t i;

    for (i = 0; i < POOL_ADDR_SIZE; i++)
        snprintf(out + 2 * i, 3, "%02x", a[i]);
}

#define VAULT_PERM_READ   0x01   /* GET */
#define VAULT_PERM_WRITE  0x02   /* PUT */
#define VAULT_MAX_RULES   256

/* Deny by default: a peer may do what the rules naming its address allow,
 * and nothing when none does. "any" names every proven address. */
struct vault_rule {
    int     any;
    uint8_t addr[POOL_ADDR_SIZE];
    uint8_t perm;
};

static struct vault_rule vault_rules[VAULT_MAX_RULES];
static int vault_nrules;

static int vault_add_rule(const char *who, uint8_t perm)
{
    struct vault_rule *r;
    int bad;

    if (vault_nrules >= VAULT_MAX_RULES) {
        fprintf(stderr, "Vault: at most %d allow rules\n", VAULT_MAX_RULES);
        return -1;
    }
    r = &vault_rules[vault_nrules];
    memset(r, 0, sizeof(*r));
    if (strcmp(who, "any") == 0) {
        r->any = 1;
    } else if ((bad = vault_parse_addr(who, r->addr)) < 0) {
        vault_addr_complaint("Vault: rule", who, bad);
        return -1;
    } else if (r->addr[0] != POOL_ADDR_TYPE_NODE) {
        /* An ephemeral address is made for one session, so no rule can
         * name it ahead of time */
        fprintf(stderr, "Vault: \"%s\" is not a node's address; allow a "
                "node's address, or 'any'\n", who);
        return -1;
    }
    r->perm = perm;
    vault_nrules++;
    return 0;
}

/* --allow-file: "<address|any> [rw|ro]" per line, rw if left out; '#'
 * starts a comment */
static int vault_load_rules(const char *path)
{
    FILE *f = fopen(path, "r");
    char line[512];
    int lineno = 0;

    if (!f) {
        perror(path);
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        char who[160], mode[8] = "rw", extra[2];
        char *hash = strchr(line, '#');
        int n;

        lineno++;
        if (hash)
            *hash = '\0';
        n = sscanf(line, "%159s %7s %1s", who, mode, extra);
        if (n <= 0)
            continue;
        if (n > 2 || (strcmp(mode, "rw") != 0 && strcmp(mode, "ro") != 0)) {
            fprintf(stderr, "%s:%d: expected \"<address|any> [rw|ro]\"\n",
                    path, lineno);
            fclose(f);
            return -1;
        }
        if (vault_add_rule(who, strcmp(mode, "ro") == 0 ? VAULT_PERM_READ :
                                VAULT_PERM_READ | VAULT_PERM_WRITE) < 0) {
            fprintf(stderr, "%s:%d: rule refused\n", path, lineno);
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    return 0;
}

/* What the peer that proved addr may do: every rule naming it, together */
static uint8_t vault_perm_of(const uint8_t addr[POOL_ADDR_SIZE])
{
    uint8_t perm = 0;
    int i;

    if (addr[0] != POOL_ADDR_TYPE_NODE && addr[0] != POOL_ADDR_TYPE_EPHEMERAL)
        return 0;           /* nothing was proved */
    for (i = 0; i < vault_nrules; i++)
        if (vault_rules[i].any ||
            memcmp(vault_rules[i].addr, addr, POOL_ADDR_SIZE) == 0)
            perm |= vault_rules[i].perm;
    return perm;
}

static int vault_rules_any(void)
{
    int i;

    for (i = 0; i < vault_nrules; i++)
        if (vault_rules[i].any)
            return 1;
    return 0;
}

/* Whom a client connects to, and how */
static struct {
    int      named;                 /* --peer given */
    int      any;                   /* --peer any */
    uint8_t  expect[POOL_ADDR_SIZE];
    uint8_t  transport;             /* POOL_CONNECT_TCP and/or _RAW */
    uint16_t port;
} vault_tgt = { 0, 0, { 0 }, 0, VAULT_PORT };

/* POOL_IOC_SESSIONS at this build's layout: the module refuses a caller
 * whose struct differs (EINVAL) rather than write at the wrong stride */
static int vault_sessions(struct pool_session_info *infos, uint32_t max,
                          uint32_t *count)
{
    struct pool_session_list list;

    memset(&list, 0, sizeof(list));
    list.max_sessions = max;
    list.info_size = sizeof(struct pool_session_info);
    list.info_ptr = (uint64_t)(uintptr_t)infos;
    if (pool_dev_ioctl(pool_fd, POOL_IOC_SESSIONS, &list) < 0)
        return -1;
    *count = list.count > max ? max : list.count;
    return 0;
}

static void vault_close(uint32_t idx)
{
    pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
}

/* The session ended under a client. A vault server ends one at once when no
 * rule names the client's address, so say that is a likely reason. */
static void vault_hint_closed(int e)
{
    if (e == ENOTCONN || e == ECONNRESET || e == EPIPE)
        fprintf(stderr, "  The server ended the session. A vault does that at "
                "once when none of its --allow rules names this node's "
                "POOL address.\n");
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
    req.peer_port = vault_tgt.port;
    freeaddrinfo(res);
    /* Mutual authentication has to know whom it authenticates: the
     * server's POOL address, or any it proves (said below) */
    req.flags = vault_tgt.transport |
                (vault_tgt.any ? POOL_CONNECT_ANY_PEER : 0);
    if (!vault_tgt.any)
        memcpy(req.expect_addr, vault_tgt.expect, POOL_ADDR_SIZE);

    ret = pool_dev_ioctl(pool_fd, POOL_IOC_CONNECT, &req);
    if (ret < 0) {
        int e = errno;

        fprintf(stderr, "POOL handshake with %s failed: %s\n",
                host_str, strerror(e));
        if (e == EACCES || e == EPERM)
            fprintf(stderr, "  The server did not prove the address --peer "
                    "names, or refused this node\n");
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
    {
        struct pool_session_info infos[POOL_MAX_SESSIONS];
        uint32_t n, i;
        char who[2 * POOL_ADDR_SIZE + 1];

        if (vault_sessions(infos, POOL_MAX_SESSIONS, &n) == 0)
            for (i = 0; i < n; i++)
                if (infos[i].index == (uint32_t)ret && infos[i].owned) {
                    vault_addr_hex(infos[i].peer_node_addr, who);
                    printf("  ✓ The server proved POOL address %s%s\n", who,
                           vault_tgt.any ? " (taken with --peer any)" : "");
                }
    }
    printf("  ✓ Keys from X25519 + ML-KEM-768; every packet sealed with "
           "ChaCha20-Poly1305\n");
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
    struct pool_sha256_ctx hash_ctx;
    uint8_t mine[32];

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
            int e = errno;

            fprintf(stderr, "Cannot send the push header: %s\n", strerror(e));
            vault_hint_closed(e);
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

    pool_sha256_init(&hash_ctx);
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (pool_send(session, buf, (uint32_t)n) < 0) {
            int e = errno;

            fprintf(stderr, "Send failed at %llu bytes: %s\n",
                    (unsigned long long)sent, strerror(e));
            vault_hint_closed(e);
            break;
        }
        pool_sha256_update(&hash_ctx, buf, (size_t)n);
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
    pool_sha256_final(&hash_ctx, mine);

    /* Read the peer's verdict, the way cmd_pull reads its own. A push that
     * never read the answer could not tell "stored" from "refused", and a
     * timeout here means the peer is gone, which is also a refusal: the bytes
     * have been sent by then either way. */
    len = sizeof(msg);
    if (pool_recv(session, &msg, &len) < 0) {
        int e = errno;

        peer_refused = 1;
        fprintf(stderr, "Vault: no answer from %s: %s\n",
                peer_ip, strerror(e));
        vault_hint_closed(e);
    } else if (msg.cmd == VAULT_CMD_ERR) {
        peer_refused = 1;
        if (msg.flags == VAULT_ERR_PERM) {
            fprintf(stderr, "Vault: %s:%s refused the push: permission denied\n",
                    peer_ip, remote_path);
        } else if (msg.flags == VAULT_ERR_SPACE) {
            fprintf(stderr, "Vault: %s:%s refused the push: not enough space "
                    "on the server\n", peer_ip, remote_path);
        } else {
            fprintf(stderr, "Vault: %s:%s refused the push: remote error\n",
                    peer_ip, remote_path);
        }
    } else if (msg.cmd != VAULT_CMD_ACK) {
        peer_refused = 1;
        fprintf(stderr, "Vault: %s:%s unexpected reply (cmd 0x%02x)\n",
                peer_ip, remote_path, msg.cmd);
    }

    /* The server hashed what it stored: compare, so "pushed" means the
     * bytes that landed are the bytes that were read here */
    if (sent == (uint64_t)st.st_size && !peer_refused &&
        memcmp(mine, msg.sha256, sizeof(mine)) != 0) {
        char a[65], b[65];

        pool_integrity_hex(mine, a);
        pool_integrity_hex(msg.sha256, b);
        fprintf(stderr, "✗ Content hash mismatch: sent %s, server stored %s\n",
                a, b);
        peer_refused = 1;
    }
    if (sent == (uint64_t)st.st_size && !peer_refused) {
        char hex[65];

        pool_integrity_hex(mine, hex);
        printf("✓ File pushed successfully (encrypted in transit)\n");
        printf("  sha256: %s (matches what the server stored)\n", hex);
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
            int e = errno;

            fprintf(stderr, "Cannot send the pull request: %s\n", strerror(e));
            vault_hint_closed(e);
            idx = (uint32_t)session;
            pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
            return 1;
        }
    }

    /* Receive response header */
    len = sizeof(msg);
    if (pool_recv(session, &msg, &len) < 0) {
        int e = errno;

        fprintf(stderr, "Vault: no answer from %s: %s\n", peer_ip, strerror(e));
        vault_hint_closed(e);
        idx = session;
        pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
        return 1;
    }
    /* Only a whole ACK starts a transfer: a short header leaves the rest of
     * msg holding the request this end sent */
    if (len != sizeof(msg) || msg.cmd != VAULT_CMD_ACK) {
        if (len == sizeof(msg) && msg.cmd == VAULT_CMD_ERR &&
            msg.flags == VAULT_ERR_PERM)
            fprintf(stderr, "Remote error: permission denied\n");
        else if (len == sizeof(msg) && msg.cmd == VAULT_CMD_ERR)
            fprintf(stderr, "Remote error: file not found or access denied\n");
        else
            fprintf(stderr, "Remote error: malformed reply\n");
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
            printf("✓ File pulled successfully (encrypted in transit)\n");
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
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    uint32_t n = 0, i, shown = 0;
    int have_sessions;

    have_sessions = pool_fd >= 0 &&
                    vault_sessions(infos, POOL_MAX_SESSIONS, &n) == 0;

    printf("=== POOL Vault Status ===\n\n");
    printf("What the POOL transport enforces:\n");
    printf("  ✓ Every packet sealed with ChaCha20-Poly1305, a key per direction\n");
    printf("  ✓ Keys agreed with X25519 + ML-KEM-768, never negotiated down\n");
    printf("  ✓ Each side proves a POOL address (a signed key event log)\n");
    printf("  ✓ No plaintext mode\n");
    printf("What it does not do: files are stored as ordinary files, and the POOL\n"
           "journal records sessions, not files.\n\n");

    if (!have_sessions) {
        /* Say so rather than printing a count of zero, which would read as
         * "no sessions" when the truth is "not asked". */
        printf("Vault sessions: unknown (POOL module not loaded)\n");
        return 0;
    }

    printf("Vault sessions (port %u):\n", vault_tgt.port);
    for (i = 0; i < n; i++) {
        char addr_str[INET6_ADDRSTRLEN];
        char who[2 * POOL_ADDR_SIZE + 1];

        if (infos[i].service_port != vault_tgt.port)
            continue;
        if (pool_addr_is_v4mapped(infos[i].peer_addr)) {
            uint32_t ip4 = pool_mapped_to_ipv4(infos[i].peer_addr);
            uint32_t nip = htonl(ip4);
            inet_ntop(AF_INET, &nip, addr_str, sizeof(addr_str));
        } else {
            inet_ntop(AF_INET6, infos[i].peer_addr,
                      addr_str, sizeof(addr_str));
        }
        vault_addr_hex(infos[i].peer_node_addr, who);
        printf("  [%u] %s %s:%u  peer %s\n"
               "       sent=%.1fMB recv=%.1fMB rtt=%lluus\n",
               infos[i].index,
               infos[i].role == POOL_ROLE_INITIATOR ? "to" : "from",
               addr_str, infos[i].peer_port, who,
               (double)infos[i].bytes_sent / (1024*1024),
               (double)infos[i].bytes_recv / (1024*1024),
               (unsigned long long)(infos[i].telemetry.rtt_ns / 1000));
        shown++;
    }
    if (!shown)
        printf("  none\n");
    return 0;
}

/* ---- Serve a directory (respond to GET/PUT requests) ---- */

static void vault_err(uint32_t idx, uint8_t flags)
{
    struct vault_msg err_resp;

    memset(&err_resp, 0, sizeof(err_resp));
    err_resp.cmd = VAULT_CMD_ERR;
    err_resp.flags = flags;
    pool_send(idx, &err_resp, sizeof(err_resp));
}

/* Room for need more bytes with VAULT_MIN_FREE left over: 1 yes, 0 no,
 * -1 when the free space cannot be read (refused too) */
static int vault_space_ok(const char *directory, uint64_t need)
{
    uint64_t avail;
#ifdef _WIN32
    ULARGE_INTEGER a;

    if (!GetDiskFreeSpaceExA(directory, &a, NULL, NULL))
        return -1;
    avail = a.QuadPart;
#else
    struct statvfs sv;

    if (statvfs(directory, &sv) < 0)
        return -1;
    avail = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
#endif
    return avail >= need && avail - need >= VAULT_MIN_FREE;
}

/* A session this server took, and what its peer may do */
struct vault_peer {
    int      used;
    uint32_t idx;
    uint8_t  sid[POOL_SESSION_ID_SIZE];
    uint8_t  perm;
    char     who[2 * POOL_ADDR_SIZE + 1];
};

/*
 * Take what this server's listener accepted. A peer no rule admits is
 * closed before it can send anything; one that is admitted is kept with
 * what it may do. Waits up to wait_ms for the first, which is also the
 * serve loop's pace.
 */
static void vault_take(uint16_t port, uint16_t wait_ms, struct vault_peer *peers)
{
    for (;;) {
        struct pool_accept_req areq;
        struct pool_session_info infos[POOL_MAX_SESSIONS];
        const struct pool_session_info *si = NULL;
        char who[2 * POOL_ADDR_SIZE + 1];
        uint32_t n, i;
        uint8_t perm;
        int slot = -1;

        memset(&areq, 0, sizeof(areq));
        areq.port = port;
        areq.timeout_ms = wait_ms;
        if (pool_dev_ioctl(pool_fd, POOL_IOC_ACCEPT, &areq) < 0) {
            if (errno != ETIMEDOUT && errno != EAGAIN && errno != EINTR)
                fprintf(stderr, "Vault: accept: %s\n", strerror(errno));
            return;
        }
        wait_ms = 1;    /* then only what is already waiting */

        if (vault_sessions(infos, POOL_MAX_SESSIONS, &n) == 0)
            for (i = 0; i < n; i++)
                if (infos[i].index == areq.session_idx && infos[i].owned)
                    si = &infos[i];
        if (!si) {      /* it ended already */
            vault_close(areq.session_idx);
            continue;
        }
        vault_addr_hex(si->peer_node_addr, who);
        perm = vault_perm_of(si->peer_node_addr);
        if (!perm) {
            printf("Refused %s (session %u): no rule allows it\n",
                   who, si->index);
            vault_close(si->index);
            continue;
        }
        /* A slot still holding this index is a session that ended: the
         * module reuses an index only once its session is gone */
        for (i = 0; i < POOL_MAX_SESSIONS; i++)
            if (peers[i].used && peers[i].idx == si->index) {
                printf("Session %u (%s) ended\n", peers[i].idx, peers[i].who);
                peers[i].used = 0;
            }
        for (i = 0; i < POOL_MAX_SESSIONS; i++)
            if (!peers[i].used) {
                slot = (int)i;
                break;
            }
        if (slot < 0 || pool_subscribe(si->index) < 0) {
            fprintf(stderr, "Vault: cannot take session %u: %s\n", si->index,
                    slot < 0 ? "too many sessions" : strerror(errno));
            vault_close(si->index);
            continue;
        }
        peers[slot].used = 1;
        peers[slot].idx = si->index;
        memcpy(peers[slot].sid, si->session_id, POOL_SESSION_ID_SIZE);
        peers[slot].perm = perm;
        memcpy(peers[slot].who, who, sizeof(who));
        printf("Accepted %s (session %u, %s)\n", who, si->index,
               (perm & VAULT_PERM_WRITE) ? "read-write" : "read-only");
    }
}

/* Forget the sessions that ended. A slot this file no longer owns, or whose
 * session id changed, is not the session that was admitted. */
static void vault_prune(struct vault_peer *peers)
{
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    uint32_t n, i, j;

    if (vault_sessions(infos, POOL_MAX_SESSIONS, &n) < 0)
        return;
    for (j = 0; j < POOL_MAX_SESSIONS; j++) {
        int live = 0;

        if (!peers[j].used)
            continue;
        for (i = 0; i < n; i++)
            if (infos[i].index == peers[j].idx && infos[i].owned &&
                memcmp(infos[i].session_id, peers[j].sid,
                       POOL_SESSION_ID_SIZE) == 0 &&
                (infos[i].state == POOL_STATE_ESTABLISHED ||
                 infos[i].state == POOL_STATE_REKEYING))
                live = 1;
        if (!live) {
            printf("Session %u (%s) ended\n", peers[j].idx, peers[j].who);
            peers[j].used = 0;
        }
    }
}

/* Deny by default, and say so rather than serve nobody in silence */
static int vault_no_rules(void)
{
    fprintf(stderr,
        "Vault: no peer is allowed. Name who may use this vault:\n"
        "  --allow <address>       may push and pull\n"
        "  --allow-read <address>  may pull only\n"
        "  --allow-file <path>     \"<address|any> [rw|ro]\" per line\n"
        "('any' admits every peer that proves a POOL address)\n");
    return 1;
}

static int cmd_serve(const char *directory)
{
    struct pool_listen_req lreq;
    struct vault_peer peers[POOL_MAX_SESSIONS];
    uint16_t port = vault_tgt.port;
    int any = vault_rules_any();

    /* A server's lines are its log: they reach a pipe, a file or the
     * journal as they happen, not when a buffer fills */
#ifdef _WIN32
    setvbuf(stdout, NULL, _IONBF, 0);   /* the CRT has no line buffering */
#else
    setvbuf(stdout, NULL, _IOLBF, 0);
#endif

    if (vault_nrules == 0)      /* main refuses this first */
        return vault_no_rules();
    memset(peers, 0, sizeof(peers));

    printf("=== POOL Vault Server ===\n");
    printf("Serving: %s (stored as ordinary files)\n", directory);
    printf("Admitting: %d rule(s)%s\n\n", vault_nrules,
           any ? ", one of them any proven address" : "");

    /*
     * Its own listener, which closes with this process: not the node's,
     * which would need CAP_NET_ADMIN and outlive the vault. Key-only
     * (ephemeral) clients reach it only when a rule admits any address,
     * since no rule can name theirs ahead of time.
     */
    memset(&lreq, 0, sizeof(lreq));
    lreq.port = port;
    lreq.flags = any ? POOL_LISTEN_EPHEMERAL : 0;
    if (pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN_EX, &lreq) < 0) {
        perror("Cannot start the POOL listener");
        return 1;
    }
    printf("Listening on POOL port %u\n", port);
    printf("Peers connect with: pool_vault pull --peer <this node's address> "
           "<this host> <path> <dest>\n");
    printf("(poolctl identity show prints this node's address)\n\n");

    while (running) {
        char buf[VAULT_BUF_SIZE];
        uint32_t len;
        int j;

        /*
         * Take, then prune, then read. A session is read only through a slot
         * that vault_prune has just matched by session id as well as index,
         * and an index can come back to this file only through vault_take:
         * one the module reuses for a session not yet accepted is not this
         * file's, and the module refuses to let this file read it.
         */
        vault_take(port, 50, peers);    /* 50 ms: the loop's pace */
        vault_prune(peers);

        for (j = 0; j < POOL_MAX_SESSIONS; j++) {
            struct vault_peer *p = &peers[j];
            struct vault_msg msg;
            char path[VAULT_MAX_PATH];

            if (!p->used)
                continue;

            /* Try to receive a command without blocking other sessions */
            len = sizeof(msg);
            if (pool_recv_nb(p->idx, &msg, &len) < 0)
                continue;

            /* A command is one whole header. A shorter message left the
             * rest of msg unset, and what follows it cannot be told apart
             * from the next command: end the session. */
            if (len != sizeof(msg)) {
                printf("Session %u (%s) sent a malformed command; closed\n",
                       p->idx, p->who);
                vault_err(p->idx, 0);
                vault_close(p->idx);
                p->used = 0;
                continue;
            }

            /* Read path */
            path[0] = '\0';
            if (msg.path_len > 0) {
                if (msg.path_len >= VAULT_MAX_PATH) {
                    /* U02: reject oversized path_len */
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    pool_send(p->idx, &err_resp, sizeof(err_resp));
                    continue;
                }
                len = msg.path_len;
                if (pool_recv(p->idx, path, &len) < 0)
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
                    pool_send(p->idx, &err_resp, sizeof(err_resp));
                    continue;
                }
                path[len] = '\0';

                /* U01: reject directory traversal and absolute paths */
                if (vault_path_is_safe(path, (uint16_t)len) != 0) {
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    pool_send(p->idx, &err_resp, sizeof(err_resp));
                    continue;
                }
            }

            /* U01: GET and PUT name a file; never act on an empty path */
            if ((msg.cmd == VAULT_CMD_GET || msg.cmd == VAULT_CMD_PUT) &&
                path[0] == '\0') {
                struct vault_msg err_resp;
                memset(&err_resp, 0, sizeof(err_resp));
                err_resp.cmd = VAULT_CMD_ERR;
                pool_send(p->idx, &err_resp, sizeof(err_resp));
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

                /* Every rule grants reading; this is for a rule that
                 * someday grants less */
                if (!(p->perm & VAULT_PERM_READ)) {
                    vault_err(p->idx, VAULT_ERR_PERM);
                    continue;
                }

                if (vault_fullpath(fullpath, sizeof(fullpath),
                                   directory, path) < 0) {
                    /* A long serve directory truncated the file name; say so
                     * rather than serve a different file. */
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    if (pool_send(p->idx, &err_resp,
                                  sizeof(err_resp)) < 0)
                        fprintf(stderr, "Vault: ACK to session %u failed: %s\n",
                                p->idx, strerror(errno));
                    continue;
                }

                if (stat(fullpath, &st) < 0 ||
                    (fd = open(fullpath, O_RDONLY | O_NOFOLLOW |
                               POOL_OPEN_BINARY)) < 0) {
                    memset(&resp, 0, sizeof(resp));
                    resp.cmd = VAULT_CMD_ERR;
                    pool_send(p->idx, &resp, sizeof(resp));
                    continue;
                }

                /* Content hash of the file being served. The peer compares it
                 * against what it received, so a truncated or reordered
                 * transfer is detected instead of reported as a success. */
                if (vault_hash_file(fullpath, want) < 0) {
                    close(fd);
                    memset(&resp, 0, sizeof(resp));
                    resp.cmd = VAULT_CMD_ERR;
                    pool_send(p->idx, &resp, sizeof(resp));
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
                    pool_send(p->idx, &resp, sizeof(resp));
                    continue;
                }
                resp.data_len = (uint32_t)st.st_size;
                memcpy(resp.sha256, want, sizeof(want));
                failed = pool_send(p->idx, &resp, sizeof(resp)) < 0;

                /* Send file data */
                if (!failed) {
                    printf("Serving: %s (%u bytes) → session %u\n",
                           path, resp.data_len, p->idx);
                    while ((n = read(fd, buf, sizeof(buf))) > 0) {
                        if (pool_send(p->idx, buf, (uint32_t)n) < 0) {
                            failed = 1;
                            break;
                        }
                    }
                }
                close(fd);
                if (failed)
                    fprintf(stderr, "Vault: send to session %u failed: %s\n",
                            p->idx, strerror(errno));
                else
                    printf("  ✓ Sent (encrypted in transit)\n");

            } else if (msg.cmd == VAULT_CMD_PUT) {
                /* Receive a file */
                char fullpath[VAULT_MAX_PATH];
                struct pool_sha256_ctx hash_ctx;
                struct stat dir_st;
                int fd = -1;
                int open_err = 0;
                uint32_t remaining = msg.data_len;
                int room;

                /* A peer only the read rules name may not write */
                if (!(p->perm & VAULT_PERM_WRITE)) {
                    printf("Refused a push of %s from %s: read-only\n",
                           path, p->who);
                    vault_err(p->idx, VAULT_ERR_PERM);
                    vault_drain_payload(p->idx, buf, sizeof(buf), remaining);
                    continue;
                }

                /* Refuse an oversized announcement before touching the
                 * filesystem, then drain the payload so the sender is not
                 * left blocked on flow-control credit. */
                if (msg.data_len > VAULT_MAX_FILE) {
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    pool_send(p->idx, &err_resp, sizeof(err_resp));
                    vault_drain_payload(p->idx, buf, sizeof(buf),
                                        remaining);
                    continue;
                }

                if (vault_fullpath(fullpath, sizeof(fullpath),
                                   directory, path) < 0) {
                    struct vault_msg err_resp;
                    memset(&err_resp, 0, sizeof(err_resp));
                    err_resp.cmd = VAULT_CMD_ERR;
                    pool_send(p->idx, &err_resp, sizeof(err_resp));
                    vault_drain_payload(p->idx, buf, sizeof(buf),
                                        remaining);
                    continue;
                }

                if (stat(directory, &dir_st) < 0) {
                    open_err = errno;
                } else if ((dir_st.st_mode & 0222) == 0) {
                    /* Refuse writes to a read-only serve directory even if the
                     * daemon runs with elevated privileges (e.g. CAP_DAC_OVERRIDE). */
                    open_err = EACCES;
                } else if ((room = vault_space_ok(directory, msg.data_len)) != 1) {
                    /* The disk keeps VAULT_MIN_FREE after the file lands, or
                     * the file does not land. Asked before the open, which
                     * would truncate a file of the same name. */
                    if (room < 0)
                        fprintf(stderr, "Vault: cannot read the free space "
                                "on %s: %s\n", directory, strerror(errno));
                    else
                        printf("Refused %s (%u bytes) from %s: it would leave "
                               "less than %llu MiB free\n", path, msg.data_len,
                               p->who, (unsigned long long)(VAULT_MIN_FREE >> 20));
                    vault_err(p->idx, VAULT_ERR_SPACE);
                    vault_drain_payload(p->idx, buf, sizeof(buf), remaining);
                    continue;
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
                    pool_send(p->idx, &resp, sizeof(resp));
                    vault_drain_payload(p->idx, buf, sizeof(buf),
                                        remaining);
                    continue;
                }

                printf("Receiving: %s (%u bytes) ← session %u\n",
                       path, msg.data_len, p->idx);

                pool_sha256_init(&hash_ctx);
                while (remaining > 0) {
                    ssize_t w;
                    len = sizeof(buf);
                    if (len > remaining) len = remaining;
                    if (pool_recv(p->idx, buf, &len) < 0) break;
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
                        printf("  ✓ Received (encrypted in transit, sha256 %s)\n", hex);
                        resp.cmd = VAULT_CMD_ACK;
                        resp.data_len = msg.data_len;
                        memcpy(resp.sha256, got, sizeof(got));
                    } else {
                        printf("  ✗ Received only %u of %u bytes\n",
                               msg.data_len - remaining, msg.data_len);
                        resp.cmd = VAULT_CMD_ERR;
                    }
                    if (pool_send(p->idx, &resp, sizeof(resp)) < 0)
                        fprintf(stderr, "Vault: ACK to session %u failed: %s\n",
                                p->idx, strerror(errno));
                }
            } else {
                /* LIST, STAT and DELETE are reserved, not served */
                vault_err(p->idx, 0);
            }
        }
    }

    /* its own listener: STOP would stop every service on the node */
    pool_dev_ioctl(pool_fd, POOL_IOC_UNLISTEN, &port);
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
        "pool_vault - file transfer between POOL nodes\n\n"
        "Only works over POOL. No TCP fallback. No plaintext mode. Every packet\n"
        "is sealed (ChaCha20-Poly1305, keys from X25519 + ML-KEM-768) and each\n"
        "side proves its POOL address. Files are stored as ordinary files.\n\n"
        "Commands:\n"
        "  pool_vault serve <directory> RULE... [--port N]\n"
        "      at least one RULE; no peer is admitted otherwise:\n"
        "        --allow <address|any>       may push and pull\n"
        "        --allow-read <address|any>  may pull only\n"
        "        --allow-file <path>         \"<address|any> [rw|ro]\" per line\n"
        "  pool_vault push --peer <address|any> <host> <file> <remote_path>\n"
        "                  [--port N] [--tcp|--raw]\n"
        "  pool_vault pull --peer <address|any> <host> <remote_path> <local>\n"
        "                  [--port N] [--tcp|--raw]\n"
        "  pool_vault status [--port N]\n\n"
        "A POOL address is 64 hex digits (poolctl identity show prints a\n"
        "node's). --peer any takes whichever address the server proves, and\n"
        "says which. The port is %u unless --port names another.\n\n"
        "Examples:\n"
        "  pool_vault serve /shared --allow 01ab...\n"
        "  pool_vault push --peer 01cd... 10.4.4.101 report.pdf /incoming/report.pdf\n"
        "  pool_vault pull --peer 01cd... 10.4.4.101 /data/backup.tar.gz ./backup.tar.gz\n",
        VAULT_PORT);
}

/* Options may come anywhere after the command; the rest is positional */
static int vault_parse_opts(int argc, char **argv, char **pos, int *npos)
{
    int i;

    *npos = 0;
    for (i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char *v;

        if (strcmp(a, "--tcp") == 0) {
            vault_tgt.transport |= POOL_CONNECT_TCP;
            continue;
        }
        if (strcmp(a, "--raw") == 0) {
            vault_tgt.transport |= POOL_CONNECT_RAW;
            continue;
        }
        if (strncmp(a, "--", 2) != 0) {
            pos[(*npos)++] = argv[i];
            continue;
        }
        if (strcmp(a, "--peer") != 0 && strcmp(a, "--allow") != 0 &&
            strcmp(a, "--allow-read") != 0 && strcmp(a, "--allow-file") != 0 &&
            strcmp(a, "--port") != 0) {
            fprintf(stderr, "Unknown option %s\n", a);
            return -1;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "%s needs a value\n", a);
            return -1;
        }
        v = argv[++i];
        if (strcmp(a, "--peer") == 0) {
            int bad;

            vault_tgt.named = 1;
            if (strcmp(v, "any") == 0) {
                vault_tgt.any = 1;
            } else if ((bad = vault_parse_addr(v, vault_tgt.expect)) < 0) {
                vault_addr_complaint("--peer", v, bad);
                return -1;
            }
        } else if (strcmp(a, "--allow") == 0) {
            if (vault_add_rule(v, VAULT_PERM_READ | VAULT_PERM_WRITE) < 0)
                return -1;
        } else if (strcmp(a, "--allow-read") == 0) {
            if (vault_add_rule(v, VAULT_PERM_READ) < 0)
                return -1;
        } else if (strcmp(a, "--allow-file") == 0) {
            if (vault_load_rules(v) < 0)
                return -1;
        } else {
            char *end;
            long port = strtol(v, &end, 10);

            if (*v == '\0' || *end != '\0' || port < 1 || port > 65535) {
                fprintf(stderr, "--port \"%s\": a port is 1-65535\n", v);
                return -1;
            }
            vault_tgt.port = (uint16_t)port;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    char *pos[8];
    int npos = 0;
    int serve, client;

    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);

    if (argc < 2) { usage(); return 1; }
    if (argc > 16) {
        fprintf(stderr, "Too many arguments\n");
        return 1;
    }

    /* T8/RT-U01: the vault carries files across a trust boundary, so it
     * attests its own binary before serving or pulling anything. argv[0]
     * locates the sidecar pin (pool_vault.sha256); the executable is hashed
     * through /proc/self/exe. */
    if (pool_integrity_selfcheck_ex("pool_vault", argv[0]) < 0)
        return 1;

    if (vault_parse_opts(argc, argv, pos, &npos) < 0)
        return 1;
    serve = strcmp(argv[1], "serve") == 0;
    client = strcmp(argv[1], "push") == 0 || strcmp(argv[1], "pull") == 0;
    if (!serve && vault_nrules) {
        fprintf(stderr, "--allow, --allow-read and --allow-file are for serve\n");
        return 1;
    }
    if (!client && (vault_tgt.named || vault_tgt.transport)) {
        fprintf(stderr, "--peer, --tcp and --raw are for push and pull\n");
        return 1;
    }
    if (client && !vault_tgt.named) {
        fprintf(stderr, "Name the server's POOL address: --peer <address>, or "
                "--peer any to take whichever it proves\n");
        return 1;
    }

    /*
     * `status` reports the crypto suite the transport enforces and prints
     * "sessions: unknown" when the module is absent, so it must run where
     * /dev/pool is not openable -- a monitoring cron on a host without the
     * module still deserves the guarantees. serve/push/pull all drive
     * /dev/pool and are refused below rather than here.
     */
    if (strcmp(argv[1], "status") == 0) {
        pool_fd = pool_dev_open();
        return cmd_status();
    }

    if (!serve && !client) {
        usage();
        return 1;
    }
    /* A usage mistake is reported as one, module or no module */
    if (serve && vault_nrules == 0)
        return vault_no_rules();
    if (open_pool() < 0) return 1;

    if (serve) {
        if (npos != 1) { usage(); return 1; }
        return cmd_serve(pos[0]);
    } else if (strcmp(argv[1], "push") == 0) {
        if (npos != 3) { usage(); return 1; }
        return cmd_push(pos[0], pos[1], pos[2]);
    } else {
        if (npos != 3) { usage(); return 1; }
        return cmd_pull(pos[0], pos[1], pos[2]);
    }
}
