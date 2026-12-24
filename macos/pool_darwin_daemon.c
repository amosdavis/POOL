/*
 * pool_darwin_daemon.c - POOL macOS/BSD Daemon
 *
 * Runs POOL as a userspace daemon on macOS and BSD systems.
 * Uses Unix domain socket for the control interface (equivalent
 * to /dev/pool on Linux).
 *
 * On macOS, can also integrate with the Network Extension framework
 * for transparent packet interception.
 *
 * Build:
 *   macOS:   clang -O2 pool_darwin_daemon.c pool_darwin_platform.c
 *            -framework Security -framework CoreFoundation -o poold
 *   FreeBSD: cc -O2 pool_darwin_daemon.c pool_darwin_platform.c
 *            -lssl -lcrypto -lpthread -o poold
 *
 * Usage:
 *   poold --foreground     Run in foreground
 *   poold --daemon         Daemonize
 *   poold --launchd        Run under launchd (macOS)
 */

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__NetBSD__) || defined(__DragonFly__)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <stddef.h>   /* offsetof: the ctrl-msg validation arithmetic below */
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <errno.h>
#include <pthread.h>

/*
 * getpeereid() is the Darwin/BSD peer-credential call (macos/ has no
 * SO_PEERCRED, which is Linux-only). It is declared in <sys/un.h> behind a
 * feature-test macro on some toolchains, so probe for it rather than assume.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 600
#endif
#ifdef __APPLE__
#define HAVE_GETPEEREID 1
#elif defined(__FreeBSD__) || defined(__DragonFly__)
#define HAVE_GETPEEREID 1
#endif

#include "../common/pool_proto.h"
#include "../common/pool_platform.h"
#include "../common/pool_integrity.h"

#define POOL_CTRL_SOCKET    "/var/run/pool.sock"
#define POOL_PID_FILE       "/var/run/poold.pid"
/* Parent directory of both paths above. Neither fopen() nor bind(2) creates a
 * missing parent, so a host whose /var/run has been cleared — or a daemon
 * running unprivileged, where the system-created one is not writable — left the
 * PID write failing silently (its `if (fp)` had no else) and the control socket
 * bound nowhere at all. */
#define POOL_RUN_DIR        "/var/run"
#define POOL_MAX_BSD_SESSIONS 64

/* Control command codes */
#define POOL_CMD_LISTEN     1
#define POOL_CMD_CONNECT    2
#define POOL_CMD_SEND       3
#define POOL_CMD_RECV       4
#define POOL_CMD_SESSIONS   5
#define POOL_CMD_CLOSE      6
#define POOL_CMD_STOP       7

/* Session table */
struct pool_bsd_session {
    int active;
    uint32_t peer_ip;
    uint16_t peer_port;
    pool_socket_t sock;
    uint8_t session_id[POOL_SESSION_ID_SIZE];
    uint64_t bytes_sent;
    uint64_t bytes_recv;
};

static struct pool_bsd_session g_sessions[POOL_MAX_BSD_SESSIONS];
static pthread_mutex_t g_session_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_running = 1;

/*
 * Bound on concurrent control connections (finding 13). Each ctrl_client_thread
 * frame holds a 4104-byte command and a 4104-byte response plus an fd, and
 * nothing else limited how many a peer in the socket's group could start:
 * the plist caps NumberOfFiles, not threads, and KeepAlive respawns the daemon
 * straight back into the same state. The cap matches the listen() backlog.
 */
#define POOL_MAX_CTRL_CONNS 16
static volatile int g_conns = 0;

/* Bound on in-flight blocking connects (finding 3/10): one ctrl client could
 * otherwise hold every session slot in a connect() to a blackhole address. */
#define POOL_MAX_CONNECTS  16
static volatile int g_connects = 0;

/* Control message format */
struct pool_ctrl_msg {
    uint32_t cmd;
    uint32_t len;
    uint8_t data[4096];
};

struct pool_ctrl_resp {
    int32_t  result;
    uint32_t len;
    uint8_t  data[4096];
};

/*
 * On-wire layout of one POOL_CMD_SESSIONS record (finding 15): the session
 * id, then the peer's network-order ip and port. The offsets used to be the
 * literals 22 / 16 / 20 while tests/steps parse POOL_SESSION_ID_SIZE out of
 * common/pool_proto.h and treat it as tunable: raising it to 32 would have
 * made each record overrun its own slot by 10 bytes and clobber the next
 * record's ip/port while the bound check still passed. Derived from sizeof
 * now, and asserted so a widening that the layout cannot express fails the
 * build instead of corrupting the table.
 */
#define POOL_SESSION_REC_ID_OFF   0u
#define POOL_SESSION_REC_IP_OFF   (POOL_SESSION_ID_SIZE)
#define POOL_SESSION_REC_PORT_OFF (POOL_SESSION_ID_SIZE + sizeof(uint32_t))
#define POOL_SESSION_REC \
    (POOL_SESSION_ID_SIZE + sizeof(uint32_t) + sizeof(uint16_t))

typedef char pool_bsd_session_rec_assert[
    (POOL_SESSION_REC == (POOL_SESSION_REC_PORT_OFF + sizeof(uint16_t)) &&
     sizeof(uint32_t) == 4 && sizeof(uint16_t) == 2) ? 1 : -1];

static void signal_handler(int sig)
{
    (void)sig;
    g_running = 0;
}

static struct pool_bsd_session *alloc_session(void)
{
    int i;
    pthread_mutex_lock(&g_session_lock);
    for (i = 0; i < POOL_MAX_BSD_SESSIONS; i++) {
        if (!g_sessions[i].active) {
            g_sessions[i].active = 1;
            g_sessions[i].bytes_sent = 0;
            g_sessions[i].bytes_recv = 0;
            /* A recycled slot must not carry the previous owner's descriptor.
             * pool_net_close() treats any non-negative value as valid, and
             * pool_net_tcp_connect() closes its own fd on failure without
             * writing *sock — so a stale fd here would be closed a second
             * time on the next failed connect, by which point the descriptor
             * has almost certainly been reallocated. */
            g_sessions[i].sock = NULL;
            pool_crypto_random(g_sessions[i].session_id,
                               POOL_SESSION_ID_SIZE);
            pthread_mutex_unlock(&g_session_lock);
            return &g_sessions[i];
        }
    }
    pthread_mutex_unlock(&g_session_lock);
    return NULL;
}

/*
 * Detach a session's descriptor and free its slot, with g_session_lock held.
 * Returns the descriptor so the caller can close(2) it OUTSIDE the lock.
 *
 * Finding 9: pool_net_close() is a close(2), and on a socket stuck in a
 * blocking connect that can take the kernel's full ~75 s. The old code ran
 * it with the lock held, so a concurrent alloc_session() blocked behind the
 * teardown.
 *
 * The slot is cleared here, under the lock, and only here: clearing it later
 * (outside) would leave a window in which alloc_session() hands the very
 * same slot to a second caller, and the later free would then deactivate a
 * session that is already live.
 */
static pool_socket_t free_session_locked(struct pool_bsd_session *sess)
{
    pool_socket_t sock;

    if (!sess)
        return NULL;
    sock = sess->sock;
    sess->sock = NULL;
    sess->active = 0;
    return sock;
}

/* Variant for callers that already hold g_session_lock. */
static void free_session(struct pool_bsd_session *sess)
{
    pool_socket_t sock = free_session_locked(sess);

    if (sock != NULL)
        pool_net_close(sock);
}

/*
 * Variant for callers that do NOT hold the lock: take it just long enough to
 * detach the descriptor, then close outside. The slot is released under the
 * lock, so no second caller can be handed it in between.
 */
static void free_session_unlocked(struct pool_bsd_session *sess)
{
    pool_socket_t sock;

    if (!sess)
        return;
    pthread_mutex_lock(&g_session_lock);
    sock = free_session_locked(sess);
    pthread_mutex_unlock(&g_session_lock);
    if (sock != NULL)
        pool_net_close(sock);
}

static void handle_ctrl_command(const struct pool_ctrl_msg *cmd,
                                ssize_t bytes_read,
                                struct pool_ctrl_resp *resp)
{
    resp->result = -1;
    resp->len = 0;

    /* D03: Validate cmd->len against bytes actually read and buffer size */
    if (bytes_read < (ssize_t)(sizeof(cmd->cmd) + sizeof(cmd->len)))
        return;
    /*
     * The subtraction is only safe once bytes_read is known to reach the
     * data[] offset. The check above only proves the 8-byte header arrived,
     * so a client that sent fewer than offsetof(data) bytes (a socket may
     * deliver a short read) turned `bytes_read - offsetof(...)` into a huge
     * size_t, the > comparison then passed, and handle_ctrl_command() went
     * on to parse cmd->data — uninitialized stack — as ip/port/session id.
     */
    if (bytes_read < (ssize_t)offsetof(struct pool_ctrl_msg, data))
        return;
    if (cmd->len > (uint32_t)(bytes_read - (ssize_t)offsetof(struct pool_ctrl_msg, data))) {
        pool_log_warn("control command len %u exceeds read %zd", cmd->len,
                      bytes_read);
        return;
    }
    if (cmd->len > sizeof(cmd->data)) {
        pool_log_warn("control command len %u exceeds data buffer", cmd->len);
        return;
    }

    /*
     * Finding 16: LISTEN (1), SEND (3) and RECV (4) are defined control
     * commands with no handler -- they fall to default: below. The Windows
     * twin already bounds its data path (windows/pool_win_service.c:147
     * refuses hdr.length > POOL_MAX_PAYLOAD and clamps `want`). Whoever
     * implements the darwin data path must not inherit a uint32_t cmd->len
     * validated only against bytes-read and sizeof(cmd->data): state the
     * bound now, on every command, so a future handler inherits a correct
     * guard instead of rediscovering the need for one.
     *
     * POOL_MAX_PAYLOAD (65535) is wider than data[] (4096), so the check
     * above already dominates it today; this one states the contract the
     * data path will actually be held to and keeps holding if data[] grows.
     */
    if (cmd->len > POOL_MAX_PAYLOAD) {
        pool_log_warn("control command len %u exceeds POOL_MAX_PAYLOAD",
                      cmd->len);
        return;
    }

    switch (cmd->cmd) {
    case POOL_CMD_CONNECT: {
        uint32_t ip;
        uint16_t port;
        struct pool_bsd_session *sess;

        if (cmd->len < 6)
            break;
        memcpy(&ip, cmd->data, 4);
        memcpy(&port, cmd->data + 4, 2);
        ip = ntohl(ip);
        port = ntohs(port);

        /*
         * Finding 3/10: connect() here is blocking and a connect to a
         * blackhole address takes the kernel's full ~75 s, so one ctrl
         * client could hold every session slot in flight and deny service
         * (and use this root daemon as an internal-network port scanner).
         * pool_net_tcp_connect() is shared with the other platforms and has
         * no timeout parameter, so bound the in-flight connects here rather
         * than change the shared contract: past the cap the request is
         * refused instead of queued behind the stuck ones.
         *
         * __sync_* matches the atomics pool_darwin_platform.c already uses;
         * the Interlocked* names are Win32 and do not exist on this target.
         */
        if (__sync_add_and_fetch(&g_connects, 1) > POOL_MAX_CONNECTS) {
            __sync_sub_and_fetch(&g_connects, 1);
            pool_log_warn("refusing CONNECT: %d already in flight",
                          POOL_MAX_CONNECTS);
            resp->result = -1;
            break;
        }

        sess = alloc_session();
        if (!sess) {
            __sync_sub_and_fetch(&g_connects, 1);
            break;
        }

        sess->peer_ip = ip;
        sess->peer_port = port;

        if (pool_net_tcp_connect(&sess->sock, ip, port) != 0) {
            free_session_unlocked(sess);
            __sync_sub_and_fetch(&g_connects, 1);
            break;
        }
        __sync_sub_and_fetch(&g_connects, 1);

        resp->result = 0;
        memcpy(resp->data, sess->session_id, POOL_SESSION_ID_SIZE);
        resp->len = POOL_SESSION_ID_SIZE;
        pool_log_info("connected to %u.%u.%u.%u:%u",
                      (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
                      (ip >> 8) & 0xFF, ip & 0xFF, port);
        break;
    }

    case POOL_CMD_SESSIONS: {
        int i, count = 0;
        pthread_mutex_lock(&g_session_lock);
        for (i = 0; i < POOL_MAX_BSD_SESSIONS; i++) {
            if (!g_sessions[i].active)
                continue;
            /* Each record is POOL_SESSION_REC bytes: id + ip + port. */
            int off = count * (int)POOL_SESSION_REC;
            if (off + (int)POOL_SESSION_REC > (int)sizeof(resp->data))
                break;
            memcpy(resp->data + off + POOL_SESSION_REC_ID_OFF,
                   g_sessions[i].session_id, POOL_SESSION_ID_SIZE);
            uint32_t nip = htonl(g_sessions[i].peer_ip);
            uint16_t nport = htons(g_sessions[i].peer_port);
            memcpy(resp->data + off + POOL_SESSION_REC_IP_OFF, &nip,
                   sizeof(nip));
            memcpy(resp->data + off + POOL_SESSION_REC_PORT_OFF, &nport,
                   sizeof(nport));
            count++;
        }
        pthread_mutex_unlock(&g_session_lock);
        resp->result = 0;
        /* (int) before the multiply: count is int, and count * REC as int
         * overflows before the assignment to resp->len (uint32_t) can warn
         * about it. count cannot exceed POOL_MAX_BSD_SESSIONS here, but the
         * loop bound above is the thing this line mirrors, so bound it the
         * same way it is bounded. */
        resp->len = (uint32_t)((size_t)count * POOL_SESSION_REC);
        break;
    }

    case POOL_CMD_CLOSE: {
        int i;
        pool_socket_t victim = NULL;
        if (cmd->len < POOL_SESSION_ID_SIZE)
            break;
        pthread_mutex_lock(&g_session_lock);
        for (i = 0; i < POOL_MAX_BSD_SESSIONS; i++) {
            if (!g_sessions[i].active)
                continue;
            uint8_t diff = 0;
            size_t k;
            for (k = 0; k < POOL_SESSION_ID_SIZE; k++)
                diff |= (uint8_t)(g_sessions[i].session_id[k] ^
                                  cmd->data[k]);
            if (diff == 0) {
                /* Detach under the lock; close(2) below, outside it. */
                victim = free_session_locked(&g_sessions[i]);
                resp->result = 0;
                break;
            }
        }
        pthread_mutex_unlock(&g_session_lock);
        /*
         * Finding 9: the close(2) happens outside g_session_lock. A slot
         * stuck in a blocking connect can take the kernel's full ~75 s to
         * tear down, and holding the lock across it blocked
         * alloc_session() behind it. The slot itself was already released
         * under the lock, so it cannot be double-assigned here.
         */
        if (victim != NULL)
            pool_net_close(victim);
        break;
    }

    case POOL_CMD_STOP:
        g_running = 0;
        resp->result = 0;
        break;

    default:
        pool_log_warn("unknown control command: %u", cmd->cmd);
        break;
    }
}

static void *ctrl_client_thread(void *arg)
{
    int client_fd = (int)(intptr_t)arg;
    struct pool_ctrl_msg cmd;
    struct pool_ctrl_resp resp;
    ssize_t n;

    n = read(client_fd, &cmd, sizeof(cmd));
    /*
     * A read() returns at most what the caller asks for. When the client
     * wrote a partial header — the header alone is 4104 bytes — n is short,
     * and handle_ctrl_command() then validated cmd->len against bytes that
     * were never on the wire while the tail of the local struct held the
     * uninitialized stack. Reject a short read instead: no control command
     * is valid half-delivered. (read() < sizeof(cmd) also covers n < 0.)
     */
    if (n != (ssize_t)sizeof(cmd))
        goto out;
    if (n >= (ssize_t)(sizeof(cmd.cmd) + sizeof(cmd.len))) {
        size_t resp_total;
        size_t off = 0;

        handle_ctrl_command(&cmd, n, &resp);
        /*
         * Finding 4: the response carries the 8-byte {result, len} header
         * plus exactly resp->len data bytes -- not the whole 4104-byte
         * struct, which sent the entire data[] array back including
         * anything a previous command left in it. And write() is looped
         * with its errors checked: SIGPIPE is ignored, so a client that
         * hung up yields a short or failed write that must not be
         * discarded, and a unix stream socket may return short under
         * memory pressure.
         */
        if (resp.len > sizeof(resp.data))
            resp.len = sizeof(resp.data);
        resp_total = offsetof(struct pool_ctrl_resp, data) + resp.len;
        while (off < resp_total) {
            ssize_t w = write(client_fd,
                              (const char *)&resp + off, resp_total - off);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
    }

out:
    __sync_sub_and_fetch(&g_conns, 1);
    close(client_fd);
    return NULL;
}

/*
 * Finding 2: the control socket is root-owned and 0660 root:wheel, so the
 * trust boundary is the group -- but nothing checked WHO connected. Any
 * process that ended up in wheel could POOL_CMD_CONNECT to an arbitrary
 * ip:port through this root daemon, and POOL_CMD_STOP plus
 * KeepAlive.SuccessfulExit=false is a restart loop any wheel member can
 * trigger. getpeereid() is the Darwin/BSD peer-credential call; requiring
 * euid 0 keeps the boundary at what the daemon itself already is.
 */
static int ctrl_peer_is_trusted(int client_fd)
{
#if defined(HAVE_GETPEEREID)
    uid_t euid;
    gid_t egid;

    if (getpeereid(client_fd, &euid, &egid) != 0) {
        pool_log_warn("ctrl peer credentials unavailable: %s",
                      strerror(errno));
        return 0;
    }
    if (euid != 0) {
        pool_log_warn("refusing ctrl connection from uid %lu",
                      (unsigned long)euid);
        return 0;
    }
    return 1;
#else
    /*
     * No peer-credential call on this target. Refusing every connection
     * would brick the daemon, so allow it and say so: the socket mode is
     * still the only boundary, and an operator reading the log knows it.
     */
    pool_log_warn("no getpeereid() on this target: control socket trusts "
                  "the 0660 root:wheel mode alone");
    return 1;
#endif
}

static int run_ctrl_loop(int ctrl_fd)
{
    struct timeval tv;
    fd_set fds;

    pool_log_info("POOL daemon started, control socket: %s", POOL_CTRL_SOCKET);

    while (g_running) {
        FD_ZERO(&fds);
        FD_SET(ctrl_fd, &fds);
        tv.tv_sec = 1;
        tv.tv_usec = 0;

        if (select(ctrl_fd + 1, &fds, NULL, NULL, &tv) > 0) {
            struct sockaddr_un addr;
            socklen_t addrlen = sizeof(addr);
            int client_fd = accept(ctrl_fd, (struct sockaddr *)&addr, &addrlen);
            if (client_fd >= 0) {
                pthread_t tid;
                /* Finding 2: authenticate the peer before doing anything
                 * else with the connection. */
                if (!ctrl_peer_is_trusted(client_fd)) {
                    close(client_fd);
                    continue;
                }
                /*
                 * Finding 13: bound concurrent control connections. Each
                 * ctrl_client_thread frame holds a 4104-byte command and a
                 * 4104-byte response plus an fd, and nothing limited how many
                 * a process in the socket's group could start at once --
                 * the plist caps NumberOfFiles, not threads, and
                 * KeepAlive.SuccessfulExit=false respawns straight back into
                 * the same state. Refuse past the cap, which matches the
                 * listen() backlog.
                 */
                if (__sync_add_and_fetch(&g_conns, 1) > POOL_MAX_CTRL_CONNS) {
                    __sync_sub_and_fetch(&g_conns, 1);
                    pool_log_warn("refusing control connection: %d active",
                                  POOL_MAX_CTRL_CONNS);
                    close(client_fd);
                    continue;
                }
                if (pthread_create(&tid, NULL, ctrl_client_thread,
                                   (void *)(intptr_t)client_fd) != 0) {
                    /* the thread never ran, so it never releases the slot */
                    __sync_sub_and_fetch(&g_conns, 1);
                    pool_log_error("pthread_create failed: %s",
                                   strerror(errno));
                    close(client_fd);
                    continue;
                }
                pthread_detach(tid);
            }
        }
    }

    /* Cleanup sessions */
    int i;
    pthread_mutex_lock(&g_session_lock);
    for (i = 0; i < POOL_MAX_BSD_SESSIONS; i++) {
        if (g_sessions[i].active)
            free_session(&g_sessions[i]);
    }
    pthread_mutex_unlock(&g_session_lock);

    close(ctrl_fd);
    /*
     * Finding 2: unlink only what is still ours. A blind unlink here would
     * delete whatever a later process put at the path.
     */
    {
        struct stat st;
        if (lstat(POOL_CTRL_SOCKET, &st) == 0 && S_ISSOCK(st.st_mode) &&
            st.st_uid == 0)
            unlink(POOL_CTRL_SOCKET);
    }
    pool_log_info("POOL daemon stopped");
    return 0;
}

static int create_ctrl_socket(void)
{
    struct sockaddr_un addr;
    struct stat st;
    int fd;

    /*
     * Finding 2: the old code unlinked the fixed path unconditionally, so a
     * restart deleted whatever was there with no ownership check. Remove it
     * only when it is still a socket, and only when it is root's.
     */
    if (lstat(POOL_CTRL_SOCKET, &st) == 0 && S_ISSOCK(st.st_mode) &&
        st.st_uid == 0) {
        unlink(POOL_CTRL_SOCKET);
    } else if (lstat(POOL_CTRL_SOCKET, &st) == 0) {
        pool_log_error("%s exists and is not a root-owned socket; refusing "
                       "to remove it", POOL_CTRL_SOCKET);
        return -1;
    }

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        pool_log_error("failed to create control socket: %s", strerror(errno));
        return -1;
    }

    /*
     * Finding 2: set the mode on the descriptor BEFORE bind, so the socket
     * is never briefly reachable at the umask's mode. chmod() after bind
     * widened it in a window after creation and needed a second path lookup
     * an attacker with write access to the directory could race.
     */
    if (fchmod(fd, 0660) != 0) {
        pool_log_error("fchmod %s failed: %s", POOL_CTRL_SOCKET,
                       strerror(errno));
        close(fd);
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, POOL_CTRL_SOCKET, sizeof(addr.sun_path) - 1);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        pool_log_error("bind %s failed: %s", POOL_CTRL_SOCKET, strerror(errno));
        close(fd);
        return -1;
    }

    if (listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }

    return fd;
}

static void daemonize(void)
{
    pid_t pid = fork();
    if (pid < 0)
        exit(EXIT_FAILURE);
    if (pid > 0)
        exit(EXIT_SUCCESS);

    if (setsid() < 0)
        exit(EXIT_FAILURE);

    pid = fork();
    if (pid < 0)
        exit(EXIT_FAILURE);
    if (pid > 0)
        exit(EXIT_SUCCESS);

    umask(0);
    chdir("/");

    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);

    /*
     * Ensure the run directory exists before either artifact is written.
     *
     * /var/run is a symlink to /private/var/run on macOS and the system
     * populates it, but neither fopen() nor bind() creates a missing parent,
     * and a daemon started out of a package or an unprivileged launchd job can
     * reach this point without it. mkdir() on the directory that does exist
     * answers EEXIST, which is the outcome wanted here, so the return value is
     * deliberately not checked: a genuine failure surfaces one step later, as
     * the missing PID file or the failed bind.
     */
    mkdir(POOL_RUN_DIR, 0755);

    /* Write PID file */
    FILE *fp = fopen(POOL_PID_FILE, "w");
    if (fp) {
        /*
         * Finding 14: daemonize() set umask(0) so the mkdir(POOL_RUN_DIR,
         * 0755) below lands at its intended mode, and fopen(..., "w")
         * creates at 0666 & ~umask -- so /var/run/poold.pid was world
         * readable AND world writable. The daemon never re-reads the file,
         * so this is not a privilege escalation, but it is a symlink window
         * and a misleading PID. Tighten the descriptor; the umask stays,
         * because the mkdir depends on it.
         */
        if (fchmod(fileno(fp), 0644) != 0)
            pool_log_warn("could not set %s mode: %s", POOL_PID_FILE,
                          strerror(errno));
        fprintf(fp, "%d\n", getpid());
        fclose(fp);
    } else {
        pool_log_warn("could not write %s: %s", POOL_PID_FILE,
                      strerror(errno));
    }
}

int main(int argc, char *argv[])
{
    int do_daemon = 0;
    int ctrl_fd;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--daemon") == 0 || strcmp(argv[i], "-d") == 0)
            do_daemon = 1;
        else if (strcmp(argv[i], "--foreground") == 0 || strcmp(argv[i], "-f") == 0)
            do_daemon = 0;
        else if (strcmp(argv[i], "--launchd") == 0)
            do_daemon = 0;  /* launchd manages lifecycle */
        else {
            fprintf(stderr, "Usage: %s [--foreground|--daemon|--launchd]\n",
                    argv[0]);
            return 1;
        }
    }

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGPIPE, SIG_IGN);

    /* T8/RT-U01: attest BEFORE daemonize(). Once forked, stdout/stderr are
     * closed and there is no controlling terminal, so a mismatch or a refusal
     * would be printed into a pipe nobody reads. Attesting here also proves
     * the exact image that was about to fork itself. */
    if (pool_integrity_selfcheck("poold_darwin") < 0)
        return 1;

    memset(g_sessions, 0, sizeof(g_sessions));

    if (do_daemon)
        daemonize();

    ctrl_fd = create_ctrl_socket();
    if (ctrl_fd < 0)
        return 1;

    return run_ctrl_loop(ctrl_fd);
}

#endif /* __APPLE__ || __FreeBSD__ || ... */
