/*
 * pool_shim.c - LD_PRELOAD socket shim for POOL
 *
 * Moves an unmodified program's TCP connections onto POOL. connect() to an
 * intercepted port makes a POOL session (POOL_IOC_CONNECT) to the same
 * host and port, and listen() makes a POOL listener there
 * (POOL_IOC_LISTEN_EX). What the program then holds is a real socket: each
 * connection is one end of an AF_UNIX socketpair whose other end two
 * threads of the shim carry to and from the session, so everything a
 * program does with a connected socket works unchanged -- read and write,
 * send and recv and their msg and vector forms, poll, select and epoll,
 * sendfile and splice, dup and fork. A listening descriptor is the
 * /dev/pool file that listens, which poll, select and epoll report
 * readable when a connection is waiting (pool.h).
 *
 * Usage:
 *   POOL_SHIM_PEER=<the server's POOL address> \
 *       LD_PRELOAD=/usr/lib/libpool_shim.so wget http://10.4.4.101:8080/
 *   LD_PRELOAD=/usr/lib/libpool_shim.so python3 -m http.server 8080
 *
 * Environment variables:
 *   POOL_SHIM_ENABLE=1      Enable the shim (default: 1)
 *   POOL_SHIM_PORTS=80,443  Only intercept these ports (default: all)
 *   POOL_SHIM_PEER=...      Who a server must prove it is. A POOL address
 *                           (64 hex digits) for every server; "any" to take
 *                           whichever identity one proves, which the
 *                           program reads with getsockopt(SOL_POOL,
 *                           POOL_SO_PEER); or a comma-separated list of
 *                           host=address and host=any, where host is an IP
 *                           literal or * for the rest. Without an entry for
 *                           the host a connect fails with EDESTADDRREQ:
 *                           mutual authentication has to know whom it
 *                           authenticates.
 *   POOL_SHIM_LISTEN=...    Whom a listener admits besides node identities:
 *                           "ephemeral", "allowlist", or both, comma-separated
 *   POOL_SHIM_TRANSPORT=... tcp, raw (IP protocol 253) or auto; unset, the
 *                           module's own setting
 *   POOL_SHIM_LOG=1         Enable debug logging to stderr
 *   POOL_SHIM_FALLBACK=1    Use plain TCP where POOL cannot be had (default: 0):
 *                           no module or no access to it, no identity loaded,
 *                           no identity configured for the host, nothing
 *                           speaking POOL there. Never where a server answered
 *                           and did not prove the identity asked for, and
 *                           never for a shortage of sessions: those are not a
 *                           missing POOL. Anyone who can block POOL between
 *                           two hosts can still make such a connection plain
 *                           TCP; that is what this setting trades.
 *
 * A setting that does not parse makes every intercepted call fail (EINVAL)
 * rather than guess, since a guess could be plain TCP.
 *
 * Limits. The process that connected, or accepted, carries the connection:
 * a child it forks shares the socket while that process lives. POOL has no
 * half-close, so shutdown(SHUT_WR) does not tell the peer, which hears the
 * end when the socket closes. A non-blocking connect() completes before it
 * returns. Only a wildcard bind (0.0.0.0, ::) on a fixed port listens
 * through POOL, and one POOL listener serves a port: a loopback or
 * single-address bind, port 0, and a second process listening on the same
 * port with SO_REUSEPORT stay TCP. A listening descriptor is not a socket
 * to fstat(), and io_uring's accept does not go through accept().
 *
 * The port is the program's own: connect() dials, and listen() serves, the
 * port the program named (see docs/linux-any-port.md).
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <fcntl.h>
#include <stdarg.h>
#include <signal.h>
#include <poll.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "../linux/pool.h"
#include "../common/pool_integrity.h"

/* ---- Configuration ---- */

#define POOL_SHIM_MAX_FDS    65536
#define POOL_SHIM_MAX_PORTS  64
#define POOL_SHIM_MAX_PEERS  64
#define POOL_SHIM_CHUNK      POOL_MAX_PAYLOAD /* the most one SEND carries */
#define POOL_SHIM_RECV_MS    1000             /* the pump's RECV wait */
#define POOL_SHIM_STACK      (128 * 1024)

/* ---- Original libc function pointers ---- */

static int (*real_socket)(int, int, int);
static int (*real_bind)(int, const struct sockaddr *, socklen_t);
static int (*real_listen)(int, int);
static int (*real_accept)(int, struct sockaddr *, socklen_t *);
static int (*real_accept4)(int, struct sockaddr *, socklen_t *, int);
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static int (*real_close)(int);
static int (*real_setsockopt)(int, int, int, const void *, socklen_t);
static int (*real_getsockopt)(int, int, int, void *, socklen_t *);
static int (*real_getpeername)(int, struct sockaddr *, socklen_t *);
static int (*real_getsockname)(int, struct sockaddr *, socklen_t *);
static int (*real_shutdown)(int, int);
static int (*real_fcntl)(int, int, ...);
static int (*real_dup)(int);
static int (*real_dup2)(int, int);
static int (*real_dup3)(int, int, int);

/* ---- Per-FD state ---- */

enum shim_kind {
    SHIM_SOCKET = 1,  /* the program's TCP socket, not yet through POOL */
    SHIM_LISTENER,    /* now the /dev/pool file that listens */
    SHIM_CONN,        /* a POOL connection: a socketpair end the shim pumps */
};

struct pool_shim_fd {
    int active;
    int kind;               /* enum shim_kind */
    int domain;             /* AF_INET or AF_INET6, as the program made it */
    int session_idx;        /* SHIM_CONN: the POOL session */
    uint8_t  session_id[POOL_SESSION_ID_SIZE];
    int bind_pending;       /* bind() recorded, to be made at listen()/connect() */
    uint8_t  bind_addr[16]; /* bound address (IPv4-mapped for v4) */
    uint16_t bind_port;     /* bound port */
    uint8_t  bind_family;   /* AF_INET or AF_INET6 */
    uint8_t  peer_addr[16]; /* connected peer (IPv4-mapped for v4) */
    uint16_t peer_port;     /* connected peer port */
    uint8_t  addr_family;   /* AF_INET or AF_INET6 */
};

static struct pool_shim_fd shim_fds[POOL_SHIM_MAX_FDS];
static pthread_mutex_t shim_lock = PTHREAD_MUTEX_INITIALIZER;
static int shim_enabled = -1; /* -1 = uninitialized */
static int shim_log = 0;
static int shim_fallback = 0;
static uint16_t shim_intercept_ports[POOL_SHIM_MAX_PORTS];
static int shim_port_count = 0; /* 0 = intercept all ports */
static int shim_initialized = 0;
static int shim_required_ok = 1; /* cleared if a required dlsym was NULL */
static int shim_config_bad = 0;  /* a POOL_SHIM_* setting did not parse */
static uint8_t shim_transport;   /* POOL_CONNECT_TCP/_RAW bits, 0: the module's */
static uint8_t shim_listen_flags;

/* POOL_SHIM_PEER */
struct shim_peer {
    int host_set;               /* 0: the entry for every other host */
    uint8_t host[16];           /* IPv4-mapped for v4 */
    int any;                    /* take whichever identity is proven */
    uint8_t addr[POOL_ADDR_SIZE];
};
static struct shim_peer shim_peers[POOL_SHIM_MAX_PEERS];
static int shim_peer_count;

/* ---- Logging ---- */

#define SHIM_LOG(fmt, ...) do { \
    if (shim_log) fprintf(stderr, "[pool_shim] " fmt "\n", ##__VA_ARGS__); \
} while (0)

/* Said once whether or not logging is on: without it a program only sees
 * its connect() fail */
#define SHIM_WARN(fmt, ...) fprintf(stderr, "[pool_shim] " fmt "\n", ##__VA_ARGS__)

/* ---- Pumps ----
 *
 * A connection's session is carried by two threads: up reads what the
 * program writes and sends it (POOL_IOC_SEND), down receives
 * (POOL_IOC_RECV) and writes it for the program to read. Each pump owns a
 * /dev/pool file of its own, which owns the session, so the session closes
 * when the pump lets go of it -- or when the process dies.
 */
struct shim_pump {
    int pool_fd;
    uint32_t idx;
    int sock;                   /* the shim's end of the socketpair */
    int refs;                   /* threads still running */
    int over;                   /* one direction ended for good */
    unsigned long long up_bytes, down_bytes;   /* for POOL_SHIM_LOG */
    unsigned int up_retries;
    pthread_mutex_t lock;
    struct shim_pump *next;
};

static struct shim_pump *shim_pumps;
static pthread_mutex_t shim_pumps_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---- Init ---- */

static void shim_atfork_prepare(void)
{
    pthread_mutex_lock(&shim_lock);
    pthread_mutex_lock(&shim_pumps_lock);
}

static void shim_atfork_parent(void)
{
    pthread_mutex_unlock(&shim_pumps_lock);
    pthread_mutex_unlock(&shim_lock);
}

/* The pumps are the parent's: its threads carry them. A child keeps the
 * program's ends of the connections, which the parent goes on serving, but
 * not the shim's ends or the sessions' files: a copy of those here would
 * keep a connection open after the parent's pump stopped, with nobody to
 * end it. */
static void shim_atfork_child(void)
{
    struct shim_pump *p;

    for (p = shim_pumps; p; p = p->next) {
        real_close(p->sock);
        real_close(p->pool_fd);
    }
    shim_pumps = NULL;
    pthread_mutex_unlock(&shim_pumps_lock);
    pthread_mutex_unlock(&shim_lock);
}

static int shim_hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int shim_parse_addr(const char *s, uint8_t out[POOL_ADDR_SIZE])
{
    size_t i;

    if (strlen(s) != 2 * POOL_ADDR_SIZE)
        return -1;
    for (i = 0; i < POOL_ADDR_SIZE; i++) {
        int hi = shim_hexval(s[2 * i]), lo = shim_hexval(s[2 * i + 1]);

        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return 0;
}

static int shim_parse_host(char *s, uint8_t out[16])
{
    struct in_addr a4;
    struct in6_addr a6;
    size_t n = strlen(s);

    if (n >= 2 && s[0] == '[' && s[n - 1] == ']') {
        s[n - 1] = '\0';
        s++;
    }
    if (inet_pton(AF_INET, s, &a4) == 1) {
        pool_ipv4_to_mapped(ntohl(a4.s_addr), out);
        return 0;
    }
    if (inet_pton(AF_INET6, s, &a6) == 1) {
        memcpy(out, &a6, 16);
        return 0;
    }
    return -1;
}

static int shim_parse_peers(const char *env)
{
    char buf[8192];
    char *save = NULL, *tok;

    if (strlen(env) >= sizeof(buf))
        return -1;
    strcpy(buf, env);
    for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        struct shim_peer p;
        char *eq = strrchr(tok, '=');
        const char *who = tok;

        memset(&p, 0, sizeof(p));
        if (eq) {
            *eq = '\0';
            who = eq + 1;
            if (strcmp(tok, "*") != 0) {
                if (shim_parse_host(tok, p.host) < 0)
                    return -1;
                p.host_set = 1;
            }
        }
        if (strcmp(who, "any") == 0)
            p.any = 1;
        else if (shim_parse_addr(who, p.addr) < 0)
            return -1;
        if (shim_peer_count >= POOL_SHIM_MAX_PEERS)
            return -1;
        shim_peers[shim_peer_count++] = p;
    }
    return 0;
}

static int shim_parse_listen(const char *env)
{
    char buf[256];
    char *save = NULL, *tok;

    if (strlen(env) >= sizeof(buf))
        return -1;
    strcpy(buf, env);
    for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        if (strcmp(tok, "ephemeral") == 0)
            shim_listen_flags |= POOL_LISTEN_EPHEMERAL;
        else if (strcmp(tok, "allowlist") == 0)
            shim_listen_flags |= POOL_LISTEN_ALLOWLIST;
        else
            return -1;
    }
    return 0;
}

static void shim_init(void)
{
    const char *env;

    if (shim_initialized)
        return;

    /* Load real functions */
    real_socket = dlsym(RTLD_NEXT, "socket");
    real_bind = dlsym(RTLD_NEXT, "bind");
    real_listen = dlsym(RTLD_NEXT, "listen");
    real_accept = dlsym(RTLD_NEXT, "accept");
    real_accept4 = dlsym(RTLD_NEXT, "accept4");
    real_connect = dlsym(RTLD_NEXT, "connect");
    real_close = dlsym(RTLD_NEXT, "close");
    real_setsockopt = dlsym(RTLD_NEXT, "setsockopt");
    real_getsockopt = dlsym(RTLD_NEXT, "getsockopt");
    real_getpeername = dlsym(RTLD_NEXT, "getpeername");
    real_getsockname = dlsym(RTLD_NEXT, "getsockname");
    real_shutdown = dlsym(RTLD_NEXT, "shutdown");
    real_fcntl = dlsym(RTLD_NEXT, "fcntl");
    real_dup = dlsym(RTLD_NEXT, "dup");
    real_dup2 = dlsym(RTLD_NEXT, "dup2");
    real_dup3 = dlsym(RTLD_NEXT, "dup3");

    /*
     * T8/RT-U03: a wrapped call must never fault on our own bookkeeping, and
     * shim_init() runs from a constructor — before the host process has any
     * chance to look at a return value. So a missing required symbol is
     * reported loudly once and the shim goes to passthrough mode rather than
     * dereferencing NULL on the first socket call. accept4 and dup3 are
     * optional and keep their own guards.
     */
    if (!real_socket || !real_close || !real_connect || !real_accept ||
        !real_bind || !real_listen || !real_shutdown || !real_setsockopt ||
        !real_getsockopt || !real_getpeername || !real_getsockname ||
        !real_fcntl || !real_dup || !real_dup2) {
        POOL_INTEGRITY_ALERT(
            "pool_shim: required libc symbol missing from RTLD_NEXT "
            "(socket=%p close=%p connect=%p accept=%p bind=%p listen=%p "
            "shutdown=%p setsockopt=%p getsockopt=%p getpeername=%p "
            "getsockname=%p fcntl=%p dup=%p dup2=%p) — passthrough only "
            "(RT-U03)",
            (void *)real_socket, (void *)real_close, (void *)real_connect,
            (void *)real_accept, (void *)real_bind, (void *)real_listen,
            (void *)real_shutdown, (void *)real_setsockopt,
            (void *)real_getsockopt, (void *)real_getpeername,
            (void *)real_getsockname, (void *)real_fcntl, (void *)real_dup,
            (void *)real_dup2);
        shim_required_ok = 0;
    }

    memset(shim_fds, 0, sizeof(shim_fds));

    /* Read configuration from environment */
    env = getenv("POOL_SHIM_ENABLE");
    shim_enabled = (!env || atoi(env) != 0) ? 1 : 0;

    env = getenv("POOL_SHIM_LOG");
    shim_log = (env && atoi(env)) ? 1 : 0;

    env = getenv("POOL_SHIM_FALLBACK");
    shim_fallback = (env && atoi(env)) ? 1 : 0;

    env = getenv("POOL_SHIM_PORTS");
    if (env) {
        char buf[256];
        char *tok, *save = NULL;
        strncpy(buf, env, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\0';
        tok = strtok_r(buf, ",", &save);
        while (tok && shim_port_count < POOL_SHIM_MAX_PORTS) {
            char *end;
            long v;
            errno = 0;
            v = strtol(tok, &end, 10);
            if (*tok && *end == '\0' && errno != ERANGE &&
                v >= 1 && v <= 65535) {
                shim_intercept_ports[shim_port_count++] = (uint16_t)v;
            } else {
                SHIM_WARN("POOL_SHIM_PORTS: \"%s\" is not a port in 1..65535",
                          tok);
                shim_config_bad = 1;
            }
            tok = strtok_r(NULL, ",", &save);
        }
    }

    env = getenv("POOL_SHIM_PEER");
    if (env && shim_parse_peers(env) < 0) {
        SHIM_WARN("POOL_SHIM_PEER does not parse: use a POOL address (64 hex "
                  "digits), \"any\", or host=address entries");
        shim_config_bad = 1;
    }
    env = getenv("POOL_SHIM_LISTEN");
    if (env && shim_parse_listen(env) < 0) {
        SHIM_WARN("POOL_SHIM_LISTEN: expected ephemeral and/or allowlist");
        shim_config_bad = 1;
    }
    env = getenv("POOL_SHIM_TRANSPORT");
    if (env) {
        if (strcmp(env, "tcp") == 0) {
            shim_transport = POOL_CONNECT_TCP;
        } else if (strcmp(env, "raw") == 0) {
            shim_transport = POOL_CONNECT_RAW;
        } else if (strcmp(env, "auto") == 0) {
            shim_transport = POOL_CONNECT_TCP | POOL_CONNECT_RAW;
        } else {
            SHIM_WARN("POOL_SHIM_TRANSPORT: expected tcp, raw or auto");
            shim_config_bad = 1;
        }
    }
    if (shim_config_bad)
        SHIM_WARN("intercepted calls will fail until the setting is fixed");

    pthread_atfork(shim_atfork_prepare, shim_atfork_parent, shim_atfork_child);

    /*
     * T8/RT-U03: the shim is itself LD_PRELOAD code, so it cannot forbid
     * preloading — instead it attests itself. Hash our own shared object
     * and report it (stderr + syslog) so an external collector holds the
     * evidence. A mismatch against the pin aborts the host process: better
     * no connection than one silently redirected.
     *
     * The pin resolves from POOL_SHIM_EXPECTED_SHA256, else the sidecar
     * `<libpool_shim.so>.sha256` written post-link beside the object by
     * scripts/stamp-pin.sh (L3-05) — the same order the tools use, for the
     * same reason: the digest is of the linked artifact and cannot be known
     * at compile time. dladdr gives the object's real path, which is both
     * what gets hashed and where its sidecar lives, so a relocated .so is
     * pinned by whatever sits next to it.
     */
    {
        Dl_info info;
        char sidecar_hex[65];

        if (dladdr((void *)&shim_init, &info) && info.dli_fname) {
            char hex[65];
            const char *env_expected = getenv("POOL_SHIM_EXPECTED_SHA256");
            const char *sidecar_expected = NULL;
            const char *expected;

            if (pool_integrity_read_sidecar(info.dli_fname, sidecar_hex) == 0)
                sidecar_expected = sidecar_hex;

            if (env_expected && *env_expected)
                expected = env_expected;
            else if (sidecar_expected)
                expected = sidecar_expected;
            else
                expected = NULL;

            if (pool_integrity_hash_file(info.dli_fname, hex) == 0) {
                if (expected && *expected) {
                    if (pool_integrity_hex_cmp(hex, expected) != 0) {
                        POOL_INTEGRITY_ALERT(
                            "pool_shim: SELF-INTEGRITY FAILED: shim hash "
                            "does not match the pinned digest — aborting "
                            "(RT-U03)");
                        abort();
                    }
                    POOL_INTEGRITY_ALERT("pool_shim: self sha256=%s "
                                         "(pinned, %s)",
                                         hex, info.dli_fname);
                } else {
                    /* RT-U01/L3-05: nothing pinned this shim, so the digest
                     * is evidence with nothing to be measured against. Say so
                     * rather than let it look like a verified attestation. */
                    POOL_INTEGRITY_ALERT(
                        "pool_shim: self sha256=%s (pin=ABSENT — run "
                        "scripts/stamp-pin.sh %s, or set "
                        "POOL_SHIM_EXPECTED_SHA256, to enforce)",
                        hex, info.dli_fname);
                }
            }
        }
    }

    shim_initialized = 1;
    SHIM_LOG("initialized (enabled=%d, fallback=%d, ports=%d, peers=%d, symbols=%s)",
             shim_enabled, shim_fallback, shim_port_count, shim_peer_count,
             shim_required_ok ? "ok" : "passthrough");
}

static int should_intercept_port(uint16_t port)
{
    int i;
    if (shim_port_count == 0)
        return 1; /* intercept all */
    for (i = 0; i < shim_port_count; i++) {
        if (shim_intercept_ports[i] == port)
            return 1;
    }
    return 0;
}

static int open_pool_dev(void)
{
    int fd = open("/dev/pool", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        static int told;

        if (!told) {
            told = 1;
            SHIM_WARN("cannot open /dev/pool: %s%s", strerror(errno),
                      errno == EACCES ? " (is this user in the pool group?)"
                                      : "");
        }
    }
    return fd;
}

/* A copy of fd's state, taken under the lock: 0 when the shim has none */
static int shim_snapshot(int fd, struct pool_shim_fd *out)
{
    int ok = 0;

    if (fd < 0 || fd >= POOL_SHIM_MAX_FDS)
        return 0;
    pthread_mutex_lock(&shim_lock);
    if (shim_fds[fd].active) {
        *out = shim_fds[fd];
        ok = 1;
    }
    pthread_mutex_unlock(&shim_lock);
    return ok;
}

static void shim_store(int fd, const struct pool_shim_fd *st)
{
    if (fd < 0 || fd >= POOL_SHIM_MAX_FDS)
        return;
    pthread_mutex_lock(&shim_lock);
    shim_fds[fd] = *st;
    shim_fds[fd].active = 1;
    pthread_mutex_unlock(&shim_lock);
}

static void shim_forget(int fd)
{
    if (fd < 0 || fd >= POOL_SHIM_MAX_FDS || !shim_fds[fd].active)
        return;
    pthread_mutex_lock(&shim_lock);
    shim_fds[fd].active = 0;
    pthread_mutex_unlock(&shim_lock);
}

/* dup and its kin: the copy is what the original is */
static void shim_copy(int from, int to)
{
    if (to < 0 || to >= POOL_SHIM_MAX_FDS)
        return;
    pthread_mutex_lock(&shim_lock);
    if (from >= 0 && from < POOL_SHIM_MAX_FDS && shim_fds[from].active)
        shim_fds[to] = shim_fds[from];
    else
        shim_fds[to].active = 0;
    pthread_mutex_unlock(&shim_lock);
}

/* An AF_INET/AF_INET6 TCP socket the shim did not see made (one past
 * POOL_SHIM_MAX_FDS, say) */
static int shim_is_tcp(int fd)
{
    int v = 0;
    socklen_t n = sizeof(v);

    if (real_getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &n) < 0 || v != SOCK_STREAM)
        return 0;
#ifdef SO_DOMAIN
    n = sizeof(v);
    if (real_getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &v, &n) < 0 ||
        (v != AF_INET && v != AF_INET6))
        return 0;
#endif
    return 1;
}

/* ---- Addresses ---- */

/* A program's sockaddr as POOL's 16-byte address: 0, or -1 if it is not
 * AF_INET/AF_INET6 or is shorter than its family's */
static int shim_from_sockaddr(const struct sockaddr *sa, socklen_t len,
                              uint8_t a16[16], uint16_t *port, uint8_t *af)
{
    if (!sa)
        return -1;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;

        if (len < (socklen_t)sizeof(*sin))
            return -1;
        pool_ipv4_to_mapped(ntohl(sin->sin_addr.s_addr), a16);
        *port = ntohs(sin->sin_port);
        *af = AF_INET;
        return 0;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;

        if (len < (socklen_t)sizeof(*sin6))
            return -1;
        memcpy(a16, &sin6->sin6_addr, 16);
        *port = ntohs(sin6->sin6_port);
        *af = pool_addr_is_v4mapped(a16) ? AF_INET : AF_INET6;
        return 0;
    }
    return -1;
}

/* The sockaddr for a16/port: sockaddr_in for an IPv4(-mapped) address, as
 * the shim always answered, else sockaddr_in6. Copied as accept() and
 * getpeername() do: truncated to *len, *len set to its whole size. */
static void shim_to_sockaddr(const uint8_t a16[16], uint16_t port, int v6,
                             struct sockaddr *out, socklen_t *len)
{
    struct sockaddr_storage ss;
    socklen_t n;

    if (!out || !len)
        return;
    memset(&ss, 0, sizeof(ss));
    if (!v6 && pool_addr_is_v4mapped(a16)) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;

        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = htonl(pool_mapped_to_ipv4(a16));
        sin->sin_port = htons(port);
        n = sizeof(*sin);
    } else {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;

        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, a16, 16);
        sin6->sin6_port = htons(port);
        n = sizeof(*sin6);
    }
    memcpy(out, &ss, *len < n ? *len : n);
    *len = n;
}

static int shim_is_wildcard(const uint8_t a16[16])
{
    static const uint8_t zero[16];

    return !memcmp(a16, zero, 16) ||
           (pool_addr_is_v4mapped(a16) && pool_mapped_to_ipv4(a16) == 0);
}

/* The bind() the shim held back, made now */
static int shim_real_bind(int fd, const struct pool_shim_fd *sf)
{
    struct sockaddr_storage ss;
    socklen_t n;

    memset(&ss, 0, sizeof(ss));
    if (sf->bind_family == AF_INET6 || sf->domain == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;

        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, sf->bind_addr, 16);
        if (sf->bind_family == AF_INET && shim_is_wildcard(sf->bind_addr))
            memset(&sin6->sin6_addr, 0, 16);
        sin6->sin6_port = htons(sf->bind_port);
        n = sizeof(*sin6);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;

        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = htonl(pool_mapped_to_ipv4(sf->bind_addr));
        sin->sin_port = htons(sf->bind_port);
        n = sizeof(*sin);
    }
    if (real_bind(fd, (struct sockaddr *)&ss, n) < 0)
        return -1;
    pthread_mutex_lock(&shim_lock);
    if (fd < POOL_SHIM_MAX_FDS && shim_fds[fd].active)
        shim_fds[fd].bind_pending = 0;
    pthread_mutex_unlock(&shim_lock);
    return 0;
}

/* POOL_IOC_SESSIONS' record of session idx, while it is established */
static int shim_session_info(int pfd, uint32_t idx, struct pool_session_info *out)
{
    struct pool_session_list list;
    struct pool_session_info *infos;
    uint32_t i;
    int ret = -1;

    infos = calloc(POOL_MAX_SESSIONS, sizeof(*infos));
    if (!infos)
        return -1;
    memset(&list, 0, sizeof(list));
    list.max_sessions = POOL_MAX_SESSIONS;
    list.info_ptr = (uint64_t)(uintptr_t)infos;
    list.info_size = sizeof(*infos);
    if (ioctl(pfd, POOL_IOC_SESSIONS, &list) == 0) {
        /* bound the driver-reported count by the array's real size, as
         * every other tool does */
        if (list.count > POOL_MAX_SESSIONS)
            list.count = POOL_MAX_SESSIONS;
        for (i = 0; i < list.count; i++) {
            if (infos[i].index == idx &&
                infos[i].state == POOL_STATE_ESTABLISHED) {
                *out = infos[i];
                ret = 0;
                break;
            }
        }
    }
    free(infos);
    return ret;
}

/* ---- Pumps ---- */

static int shim_pump_over(struct shim_pump *p)
{
    int over;

    pthread_mutex_lock(&p->lock);
    over = p->over;
    pthread_mutex_unlock(&p->lock);
    return over;
}

static void shim_pump_end(struct shim_pump *p)
{
    pthread_mutex_lock(&p->lock);
    p->over = 1;
    pthread_mutex_unlock(&p->lock);
}

static void shim_pump_put(struct shim_pump *p)
{
    struct shim_pump **pp;
    uint32_t idx = p->idx;
    int last;

    pthread_mutex_lock(&p->lock);
    last = --p->refs == 0;
    pthread_mutex_unlock(&p->lock);
    if (!last)
        return;
    SHIM_LOG("session %u: carried %llu bytes out (%u sends waited again), "
             "%llu in", p->idx, p->up_bytes, p->up_retries, p->down_bytes);
    pthread_mutex_lock(&shim_pumps_lock);
    for (pp = &shim_pumps; *pp; pp = &(*pp)->next) {
        if (*pp == p) {
            *pp = p->next;
            break;
        }
    }
    pthread_mutex_unlock(&shim_pumps_lock);
    /* The file owns only this session; closing it would close the session
     * too, but a copy of it elsewhere would keep it open */
    ioctl(p->pool_fd, POOL_IOC_CLOSE_SESS, &idx);
    real_close(p->pool_fd);
    real_close(p->sock);
    pthread_mutex_destroy(&p->lock);
    free(p);
}

static int shim_write_all(int fd, const char *buf, size_t len)
{
    while (len) {
        ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

/* The program's bytes to the session */
static void *shim_pump_up(void *arg)
{
    struct shim_pump *p = arg;
    struct pool_send_req req;
    char *buf = malloc(POOL_SHIM_CHUNK);
    ssize_t n = -1;

    while (buf) {
        n = read(p->sock, buf, POOL_SHIM_CHUNK);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        memset(&req, 0, sizeof(req));
        req.session_idx = p->idx;
        req.len = (uint32_t)n;
        req.data_ptr = (uint64_t)(uintptr_t)buf;
        /* A send waits for the peer's credit (spec 14), and gives up on
         * the wait now and then; only another error ends the session */
        while (ioctl(p->pool_fd, POOL_IOC_SEND, &req) < 0) {
            if (errno == EINTR || errno == ETIMEDOUT || errno == EAGAIN) {
                SHIM_LOG("session %u: send of %zd waits again (%s)", p->idx,
                         n, strerror(errno));
                p->up_retries++;
                continue;
            }
            SHIM_LOG("session %u: send failed (%s)", p->idx, strerror(errno));
            goto gone;
        }
        p->up_bytes += (unsigned long long)n;
    }
    if (n == 0) {
        /* The program stopped writing: shutdown(SHUT_WR), or it let go of
         * the socket. POOL has no half-close, so the session stays for the
         * other direction until the program lets go entirely (POLLHUP) or
         * the session ends. */
        while (!shim_pump_over(p)) {
            struct pollfd pf = { .fd = p->sock, .events = 0 };

            if (poll(&pf, 1, POOL_SHIM_RECV_MS) > 0 &&
                (pf.revents & (POLLHUP | POLLERR | POLLNVAL)))
                break;
        }
    }
gone:
    free(buf);
    shim_pump_end(p);
    /* Ends the session now, which wakes down out of its RECV; and the
     * program, if it still writes, gets EPIPE */
    {
        uint32_t idx = p->idx;

        ioctl(p->pool_fd, POOL_IOC_CLOSE_SESS, &idx);
    }
    shutdown(p->sock, SHUT_RDWR);
    shim_pump_put(p);
    return NULL;
}

/* The session's bytes to the program */
static void *shim_pump_down(void *arg)
{
    struct shim_pump *p = arg;
    struct pool_recv_req rq;
    char *buf = malloc(POOL_SHIM_CHUNK);

    while (buf) {
        memset(&rq, 0, sizeof(rq));
        rq.session_idx = p->idx;
        rq.timeout_ms = POOL_SHIM_RECV_MS;
        rq.len = POOL_SHIM_CHUNK;
        rq.data_ptr = (uint64_t)(uintptr_t)buf;
        if (ioctl(p->pool_fd, POOL_IOC_RECV, &rq) < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == ETIMEDOUT) {
                if (shim_pump_over(p))
                    break;
                continue;
            }
            break;              /* the session ended */
        }
        if (rq.len > POOL_SHIM_CHUNK)
            break;              /* cannot happen: the module honours len */
        p->down_bytes += rq.len;
        if (shim_write_all(p->sock, buf, rq.len) < 0)
            break;              /* the program let go */
    }
    free(buf);
    shim_pump_end(p);
    /* the program reads the end of the stream */
    shutdown(p->sock, SHUT_WR);
    shim_pump_put(p);
    return NULL;
}

static int shim_spawn(void *(*fn)(void *), void *arg)
{
    pthread_attr_t a;
    pthread_t t;
    sigset_t all, old;
    int rc;

    /* The program's signals are for the program's threads */
    sigfillset(&all);
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, POOL_SHIM_STACK);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    rc = pthread_create(&t, &a, fn, arg);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    pthread_attr_destroy(&a);
    return rc;
}

/*
 * The connection the program will hold for session idx, whose file is
 * pool_fd: a socketpair, the far end pumped. On success the pump owns
 * pool_fd and *app is the program's end (close-on-exec, blocking). On
 * failure pool_fd is closed, which closes the session.
 */
static int shim_pair(int pool_fd, uint32_t idx, int *app)
{
    struct shim_pump *p;
    int sv[2], e;

    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) {
        e = errno;
        real_close(pool_fd);
        errno = e;
        return -1;
    }
    p = calloc(1, sizeof(*p));
    if (!p) {
        real_close(sv[0]);
        real_close(sv[1]);
        real_close(pool_fd);
        errno = ENOMEM;
        return -1;
    }
    p->pool_fd = pool_fd;
    p->idx = idx;
    p->sock = sv[1];
    p->refs = 2;
    pthread_mutex_init(&p->lock, NULL);
    pthread_mutex_lock(&shim_pumps_lock);
    p->next = shim_pumps;
    shim_pumps = p;
    pthread_mutex_unlock(&shim_pumps_lock);

    if (shim_spawn(shim_pump_down, p) != 0) {
        /* neither thread runs: undo it all */
        p->refs = 1;
        real_close(sv[0]);
        shim_pump_put(p);
        errno = EAGAIN;
        return -1;
    }
    if (shim_spawn(shim_pump_up, p) != 0) {
        /* down runs: tell it to stop, and it lets go of the pump */
        pthread_mutex_lock(&p->lock);
        p->refs--;
        p->over = 1;
        pthread_mutex_unlock(&p->lock);
        ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
        real_close(sv[0]);
        errno = EAGAIN;
        return -1;
    }
    *app = sv[0];
    return 0;
}

/* fd, the program's socket, becomes newfd's file, keeping what the program
 * set on fd: O_NONBLOCK, close-on-exec and its timeouts */
static int shim_replace(int newfd, int fd)
{
    int fl = real_fcntl(fd, F_GETFL);
    int fdfl = real_fcntl(fd, F_GETFD);
    struct timeval tv[2];
    socklen_t n;
    int have_tv[2] = { 0, 0 }, i;

    for (i = 0; i < 2; i++) {
        n = sizeof(tv[i]);
        have_tv[i] = real_getsockopt(fd, SOL_SOCKET,
                                     i ? SO_SNDTIMEO : SO_RCVTIMEO,
                                     &tv[i], &n) == 0 &&
                     (tv[i].tv_sec || tv[i].tv_usec);
    }
    if (fl >= 0 && (fl & O_NONBLOCK))
        real_fcntl(newfd, F_SETFL, real_fcntl(newfd, F_GETFL) | O_NONBLOCK);
    for (i = 0; i < 2; i++)
        if (have_tv[i])
            real_setsockopt(newfd, SOL_SOCKET, i ? SO_SNDTIMEO : SO_RCVTIMEO,
                            &tv[i], sizeof(tv[i]));
    if (real_dup3) {
        if (real_dup3(newfd, fd, (fdfl >= 0 && (fdfl & FD_CLOEXEC)) ?
                                 O_CLOEXEC : 0) < 0)
            return -1;
    } else {
        if (real_dup2(newfd, fd) < 0)
            return -1;
        real_fcntl(fd, F_SETFD, (fdfl >= 0) ? (fdfl & FD_CLOEXEC) : 0);
    }
    real_close(newfd);
    return 0;
}

/* ---- Intercepted functions ---- */

int socket(int domain, int type, int protocol)
{
    int fd;
    shim_init();

    if (!shim_required_ok)
        return real_socket(domain, type, protocol);

    fd = real_socket(domain, type, protocol);
    if (fd < 0 || !shim_enabled)
        return fd;

    /* AF_INET and AF_INET6 TCP sockets only. type carries SOCK_NONBLOCK
     * and SOCK_CLOEXEC beside the type itself: SOCK_SEQPACKET & SOCK_STREAM
     * is not zero, so the type is compared whole. */
    if ((domain == AF_INET || domain == AF_INET6) &&
        (type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) == SOCK_STREAM &&
        (protocol == 0 || protocol == IPPROTO_TCP)) {
        if (fd < POOL_SHIM_MAX_FDS) {
            struct pool_shim_fd st;

            memset(&st, 0, sizeof(st));
            st.kind = SHIM_SOCKET;
            st.domain = domain;
            st.session_idx = -1;
            shim_store(fd, &st);
            SHIM_LOG("socket(%d) -> fd %d (intercepted)", domain, fd);
        } else {
            SHIM_LOG("socket(%d) -> fd %d exceeds POOL_SHIM_MAX_FDS, not intercepted",
                     domain, fd);
        }
    }
    return fd;
}

/* connect() as the program asked, over TCP: the bind it made first, then
 * the connect */
static int shim_plain_connect(int fd, const struct pool_shim_fd *sf,
                              const struct sockaddr *addr, socklen_t addrlen)
{
    if (sf && sf->bind_pending && shim_real_bind(fd, sf) < 0)
        return -1;
    shim_forget(fd);
    return real_connect(fd, addr, addrlen);
}

/* A connect POOL could not make: may it go out as plain TCP? Only when
 * POOL_SHIM_FALLBACK asks, and only for a POOL that was not there to be
 * had. A server that answered and then failed to prove the identity asked
 * for (EACCES, EKEYREJECTED, ESTALE, EPROTO, ...), or a shortage here that
 * someone else could cause (ENOSPC, EBUSY, EDQUOT, ENOMEM), is never a
 * reason to send the program's bytes in the clear. */
static int shim_may_fall_back(int err)
{
    if (!shim_fallback)
        return 0;
    switch (err) {
    case EDESTADDRREQ:    /* no POOL identity configured for the host */
    case ENOKEY:          /* this node has no identity loaded */
    case ECONNREFUSED:    /* nothing serves POOL on that port there */
    case ETIMEDOUT:       /* nothing answered */
    case EHOSTUNREACH:
    case ENETUNREACH:
    case ECONNRESET:
    case EPROTONOSUPPORT: /* the server speaks another POOL version */
        return 1;
    default:
        return 0;
    }
}

int connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
    struct pool_shim_fd snap, *sf = NULL;
    struct pool_connect_req req;
    struct pool_session_info info;
    uint8_t dest_addr[16], expect[POOL_ADDR_SIZE];
    uint16_t dest_port;
    uint8_t af;
    int pool_fd, ret, e, any = 0, i, have = 0, app;

    shim_init();
    if (!shim_required_ok || !shim_enabled || !addr)
        return real_connect(fd, addr, addrlen);
    if (shim_snapshot(fd, &snap)) {
        if (snap.kind != SHIM_SOCKET)
            return real_connect(fd, addr, addrlen);
        sf = &snap;
    } else if (fd < POOL_SHIM_MAX_FDS || !shim_is_tcp(fd)) {
        return real_connect(fd, addr, addrlen);
    }

    /* addrlen bounds the header read below: a caller that passes a short
     * addrlen (a truncated sockaddr_in6 in an AF_INET6 header, say) must
     * not have its tail read past the buffer it supplied. */
    if (addr->sa_family != AF_INET && addr->sa_family != AF_INET6)
        return real_connect(fd, addr, addrlen);
    if (shim_from_sockaddr(addr, addrlen, dest_addr, &dest_port, &af) < 0) {
        errno = EINVAL;
        return -1;
    }

    if (!should_intercept_port(dest_port)) {
        SHIM_LOG("connect fd=%d port=%d not intercepted", fd, dest_port);
        return shim_plain_connect(fd, sf, addr, addrlen);
    }
    if (shim_config_bad) {
        errno = EINVAL;
        return -1;
    }
    if (!sf) {
        /* U07: a descriptor past the table cannot be carried; plain TCP
         * in its place only where the operator allowed plain TCP */
        SHIM_LOG("connect fd=%d exceeds POOL_SHIM_MAX_FDS", fd);
        if (shim_fallback)
            return shim_plain_connect(fd, NULL, addr, addrlen);
        errno = EMFILE;
        return -1;
    }

    /* Whom to expect there */
    for (i = 0; i < shim_peer_count && !have; i++)
        if (shim_peers[i].host_set && !memcmp(shim_peers[i].host, dest_addr, 16))
            have = i + 1;
    for (i = 0; i < shim_peer_count && !have; i++)
        if (!shim_peers[i].host_set)
            have = i + 1;
    if (!have) {
        SHIM_LOG("connect fd=%d: no POOL_SHIM_PEER entry for this host", fd);
        e = EDESTADDRREQ;
        goto no_pool;
    }
    any = shim_peers[have - 1].any;
    memcpy(expect, shim_peers[have - 1].addr, POOL_ADDR_SIZE);

    SHIM_LOG("connect fd=%d -> POOL (af=%d, port=%d)", fd, af, dest_port);
    pool_fd = open_pool_dev();
    if (pool_fd < 0) {
        if (shim_fallback) {
            SHIM_LOG("fallback to TCP for fd=%d", fd);
            return shim_plain_connect(fd, sf, addr, addrlen);
        }
        errno = ENETUNREACH;
        return -1;
    }

    /* Connect via POOL, to the program's own port */
    memset(&req, 0, sizeof(req));
    memcpy(req.peer_addr, dest_addr, 16);
    req.addr_family = af;
    req.peer_port = dest_port;
    req.flags = shim_transport;
    if (any)
        req.flags |= POOL_CONNECT_ANY_PEER;
    else
        memcpy(req.expect_addr, expect, POOL_ADDR_SIZE);
    if (sf->bind_pending)
        SHIM_LOG("connect fd=%d: POOL picks its own local port; the bind to "
                 "port %u is not used", fd, sf->bind_port);

    ret = ioctl(pool_fd, POOL_IOC_CONNECT, &req);
    if (ret < 0) {
        e = errno;
        SHIM_LOG("POOL connect failed: %s", strerror(e));
        real_close(pool_fd);
        goto no_pool;
    }

    memset(&info, 0, sizeof(info));
    shim_session_info(pool_fd, (uint32_t)ret, &info);
    if (shim_pair(pool_fd, (uint32_t)ret, &app) < 0)
        return -1;
    if (shim_replace(app, fd) < 0) {
        e = errno;
        real_close(app);        /* the pump sees it go and ends */
        errno = e;
        return -1;
    }

    snap.kind = SHIM_CONN;
    snap.session_idx = ret;
    memcpy(snap.session_id, info.session_id, POOL_SESSION_ID_SIZE);
    memcpy(snap.peer_addr, dest_addr, 16);
    snap.peer_port = dest_port;
    snap.addr_family = af;
    snap.bind_pending = 0;
    shim_store(fd, &snap);
    SHIM_LOG("POOL session %d established for fd=%d", ret, fd);
    return 0;

no_pool:
    if (shim_may_fall_back(e)) {
        SHIM_LOG("POOL connect fd=%d port=%u: %s; plain TCP (POOL_SHIM_FALLBACK)",
                 fd, dest_port, strerror(e));
        return shim_plain_connect(fd, sf, addr, addrlen);
    }
    errno = e;
    return -1;
}

int bind(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
    struct pool_shim_fd snap;
    uint8_t a16[16];
    uint16_t port;
    uint8_t af;
    int ret;

    shim_init();
    if (!shim_required_ok || !shim_enabled)
        return real_bind(fd, addr, addrlen);
    if (!shim_snapshot(fd, &snap) || snap.kind != SHIM_SOCKET ||
        shim_from_sockaddr(addr, addrlen, a16, &port, &af) < 0) {
        if (fd >= POOL_SHIM_MAX_FDS && !shim_fallback &&
            shim_from_sockaddr(addr, addrlen, a16, &port, &af) == 0 &&
            port && should_intercept_port(port) && shim_is_tcp(fd)) {
            /* U07: a listener past the table cannot be carried, and a
             * plain one in its place would be a quiet downgrade */
            SHIM_LOG("bind fd=%d exceeds POOL_SHIM_MAX_FDS", fd);
            errno = EMFILE;
            return -1;
        }
        return real_bind(fd, addr, addrlen);
    }

    snap.bind_family = (addr->sa_family == AF_INET6) ? AF_INET6 : AF_INET;
    memcpy(snap.bind_addr, a16, 16);
    snap.bind_port = port;
    if (port && should_intercept_port(port) && shim_is_wildcard(a16)) {
        /* Held back: a POOL listener binds the port itself, at listen().
         * connect() makes it first if the socket dials instead. */
        snap.bind_pending = 1;
        shim_store(fd, &snap);
        SHIM_LOG("bind fd=%d port=%d af=%d (held for listen)", fd, port,
                 snap.bind_family);
        return 0;
    }
    if (port && should_intercept_port(port))
        SHIM_LOG("bind fd=%d to one address: stays TCP", fd);
    ret = real_bind(fd, addr, addrlen);
    if (ret < 0)
        return ret;
    snap.bind_pending = 0;
    shim_store(fd, &snap);
    SHIM_LOG("bind fd=%d port=%d af=%d", fd, port, snap.bind_family);
    return ret;
}

int listen(int fd, int backlog)
{
    struct pool_shim_fd snap, *sf = &snap;
    struct pool_listen_req lreq;
    int pfd, e, i, other = -1;

    shim_init();
    if (!shim_required_ok || !shim_snapshot(fd, &snap) ||
        snap.kind != SHIM_SOCKET || !snap.bind_pending)
        return real_listen(fd, backlog);
    if (shim_config_bad) {
        errno = EINVAL;
        return -1;
    }

    /* One POOL listener serves both families: an AF_INET6 and an AF_INET
     * socket on the same port share it */
    pthread_mutex_lock(&shim_lock);
    for (i = 0; i < POOL_SHIM_MAX_FDS && other < 0; i++)
        if (shim_fds[i].active && shim_fds[i].kind == SHIM_LISTENER &&
            shim_fds[i].bind_port == snap.bind_port)
            other = i;
    pthread_mutex_unlock(&shim_lock);
    if (other >= 0) {
        pfd = real_fcntl(other, F_DUPFD_CLOEXEC, 0);
        if (pfd < 0)
            return -1;
    } else {
        pfd = open_pool_dev();
        if (pfd < 0) {
            e = errno;
            goto no_pool;
        }
        {
            uint16_t port = sf->bind_port;

            memset(&lreq, 0, sizeof(lreq));
            lreq.port = port;
            lreq.flags = shim_listen_flags;
            /* The module keeps its own queue: backlog has no say */
            if (ioctl(pfd, POOL_IOC_LISTEN_EX, &lreq) < 0) {
                e = errno;
                real_close(pfd);
                goto no_pool;
            }
        }
    }
    if (shim_replace(pfd, fd) < 0) {
        e = errno;
        real_close(pfd);        /* and the listener with it */
        errno = e;
        return -1;
    }
    snap.kind = SHIM_LISTENER;
    snap.bind_pending = 0;
    shim_store(fd, &snap);
    SHIM_LOG("POOL listener on port %d for fd=%d", snap.bind_port, fd);
    return 0;

no_pool:
    SHIM_LOG("POOL listen on port %d failed: %s", snap.bind_port, strerror(e));
    if (shim_fallback) {
        SHIM_LOG("plain TCP listener on port %d (POOL_SHIM_FALLBACK)",
                 snap.bind_port);
        if (shim_real_bind(fd, &snap) < 0)
            return -1;
        shim_forget(fd);
        return real_listen(fd, backlog);
    }
    errno = e;
    return -1;
}

/* accept() on a POOL listener: the next session, owned by a /dev/pool file
 * of its own (POOL_IOC_ACCEPT_INTO) and pumped to a socket for the
 * program */
static int shim_pool_accept(int fd, const struct pool_shim_fd *ls,
                            struct sockaddr *addr, socklen_t *addrlen,
                            int flags)
{
    struct pool_accept_req areq;
    struct pool_session_info info;
    struct pool_shim_fd st;
    int cfd, app, e;

    if (flags & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) {
        errno = EINVAL;
        return -1;
    }
    cfd = open("/dev/pool", O_RDWR | O_CLOEXEC);
    if (cfd < 0)
        return -1;
    for (;;) {
        memset(&areq, 0, sizeof(areq));
        areq.port = ls->bind_port;
        areq.flags = POOL_ACCEPT_INTO;
        areq.into_fd = cfd;
        if (ioctl(fd, POOL_IOC_ACCEPT, &areq) == 0)
            break;
        /* A blocking accept() waits as long as it takes; a non-blocking
         * listener gets EAGAIN from the module, a signal EINTR */
        if (errno == ETIMEDOUT)
            continue;
        e = errno;
        real_close(cfd);
        errno = e;
        return -1;
    }

    memset(&info, 0, sizeof(info));
    shim_session_info(cfd, areq.session_idx, &info);
    if (shim_pair(cfd, areq.session_idx, &app) < 0)
        return -1;
    if (flags & SOCK_NONBLOCK)
        real_fcntl(app, F_SETFL, real_fcntl(app, F_GETFL) | O_NONBLOCK);
    if (!(flags & SOCK_CLOEXEC))
        real_fcntl(app, F_SETFD, 0);

    memset(&st, 0, sizeof(st));
    st.kind = SHIM_CONN;
    st.domain = ls->domain;
    st.session_idx = (int)areq.session_idx;
    memcpy(st.session_id, info.session_id, POOL_SESSION_ID_SIZE);
    memcpy(st.peer_addr, info.peer_addr, 16);
    st.peer_port = info.peer_port;
    st.addr_family = info.addr_family;
    memcpy(st.bind_addr, ls->bind_addr, 16);
    st.bind_port = ls->bind_port;
    st.bind_family = ls->bind_family;
    if (app < POOL_SHIM_MAX_FDS)
        shim_store(app, &st);
    else
        SHIM_LOG("accept fd=%d -> %d exceeds POOL_SHIM_MAX_FDS: its "
                 "getpeername() is the socketpair's", fd, app);

    shim_to_sockaddr(info.peer_addr, info.peer_port,
                     info.addr_family == AF_INET6 &&
                     !pool_addr_is_v4mapped(info.peer_addr),
                     addr, addrlen);
    SHIM_LOG("accept fd=%d -> POOL session %u (fd=%d)", fd,
             areq.session_idx, app);
    return app;
}

/* Shared body of accept() and accept4(). Both entry points have to share
 * it: an app that calls accept4() instead of accept() used to get a raw
 * TCP fd while believing it was on POOL (RT-U03). */
static int shim_accept(int fd, struct sockaddr *addr, socklen_t *addrlen,
                       int flags)
{
    struct pool_shim_fd snap;

    shim_init();
    if (shim_required_ok && shim_snapshot(fd, &snap) &&
        snap.kind == SHIM_LISTENER)
        return shim_pool_accept(fd, &snap, addr, addrlen, flags);
    if (!real_accept4) {
        if (flags) {
            errno = ENOSYS;
            return -1;
        }
        return real_accept(fd, addr, addrlen);
    }
    return real_accept4(fd, addr, addrlen, flags);
}

int accept(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
    return shim_accept(fd, addr, addrlen, 0);
}

int accept4(int fd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
    return shim_accept(fd, addr, addrlen, flags);
}

int close(int fd)
{
    shim_init();
    /* A connection's pump sees the program let go (POLLHUP) and ends the
     * session; a listener's file closing ends the listener */
    shim_forget(fd);
    return real_close(fd);
}

int dup(int oldfd)
{
    int fd;

    shim_init();
    fd = real_dup(oldfd);
    if (fd >= 0)
        shim_copy(oldfd, fd);
    return fd;
}

int dup2(int oldfd, int newfd)
{
    int fd;

    shim_init();
    fd = real_dup2(oldfd, newfd);
    if (fd >= 0 && oldfd != newfd)
        shim_copy(oldfd, fd);
    return fd;
}

int dup3(int oldfd, int newfd, int flags)
{
    int fd;

    shim_init();
    if (!real_dup3) {
        errno = ENOSYS;
        return -1;
    }
    fd = real_dup3(oldfd, newfd, flags);
    if (fd >= 0)
        shim_copy(oldfd, fd);
    return fd;
}

int fcntl(int fd, int cmd, ...)
{
    va_list ap;
    long arg;
    int ret;

    shim_init();

    va_start(ap, cmd);
    arg = va_arg(ap, long);
    va_end(ap);

    if (!real_fcntl) { errno = ENOSYS; return -1; }
    ret = real_fcntl(fd, cmd, arg);
    if (ret >= 0 && (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC))
        shim_copy(fd, ret);
    return ret;
}

static int shim_int_opt(void *optval, socklen_t *optlen, int v)
{
    if (!optval || !optlen || *optlen < (socklen_t)sizeof(int)) {
        errno = EINVAL;
        return -1;
    }
    memcpy(optval, &v, sizeof(v));
    *optlen = sizeof(v);
    return 0;
}

/* getsockopt(SOL_POOL, POOL_SO_PEER) on a connection the shim carries, as
 * pool_takeover.c answers it on a socket the module carries */
static int shim_peer_opt(const struct pool_shim_fd *sf, void *optval,
                         socklen_t *optlen)
{
    struct pool_session_info info;
    struct pool_peer_info pi;
    int pfd, ok;

    if (!optval || !optlen || *optlen < (socklen_t)sizeof(pi)) {
        errno = EINVAL;
        return -1;
    }
    pfd = open_pool_dev();
    if (pfd < 0)
        return -1;
    ok = shim_session_info(pfd, (uint32_t)sf->session_idx, &info) == 0 &&
         !memcmp(info.session_id, sf->session_id, POOL_SESSION_ID_SIZE);
    real_close(pfd);
    if (!ok) {
        errno = ENOTCONN;
        return -1;
    }
    memset(&pi, 0, sizeof(pi));
    memcpy(pi.peer_node_addr, info.peer_node_addr, POOL_ADDR_SIZE);
    pi.peer_kel_sn = info.peer_kel_sn;
    pi.session_idx = info.index;
    pi.service_port = info.service_port;
    pi.transport = info.transport;
    memcpy(optval, &pi, sizeof(pi));
    *optlen = sizeof(pi);
    return 0;
}

int setsockopt(int fd, int level, int optname, const void *optval,
               socklen_t optlen)
{
    struct pool_shim_fd snap;
    int ret;

    shim_init();
    if (!shim_snapshot(fd, &snap) || snap.kind == SHIM_SOCKET)
        return real_setsockopt(fd, level, optname, optval, optlen);
    /* A connection is a socketpair and a listener a /dev/pool file: the
     * TCP and IP options the program sets have nothing under them now,
     * and POOL handles its own transport */
    if (snap.kind == SHIM_CONN && level == SOL_SOCKET) {
        ret = real_setsockopt(fd, level, optname, optval, optlen);
        if (ret == 0 || (errno != ENOPROTOOPT && errno != EOPNOTSUPP))
            return ret;
    }
    return 0;
}

int getsockopt(int fd, int level, int optname, void *optval,
               socklen_t *optlen)
{
    struct pool_shim_fd snap;
    int ret;

    shim_init();
    if (!shim_snapshot(fd, &snap) || snap.kind == SHIM_SOCKET)
        return real_getsockopt(fd, level, optname, optval, optlen);
    if (level == SOL_POOL) {
        if (snap.kind != SHIM_CONN || optname != POOL_SO_PEER) {
            errno = ENOPROTOOPT;
            return -1;
        }
        return shim_peer_opt(&snap, optval, optlen);
    }
    if (level == SOL_SOCKET) {
        switch (optname) {
#ifdef SO_DOMAIN
        case SO_DOMAIN:
            return shim_int_opt(optval, optlen, snap.domain);
#endif
#ifdef SO_PROTOCOL
        case SO_PROTOCOL:
            return shim_int_opt(optval, optlen, IPPROTO_TCP);
#endif
        case SO_TYPE:
            return shim_int_opt(optval, optlen, SOCK_STREAM);
        case SO_ACCEPTCONN:
            return shim_int_opt(optval, optlen, snap.kind == SHIM_LISTENER);
        default:
            break;
        }
        if (snap.kind == SHIM_CONN) {
            ret = real_getsockopt(fd, level, optname, optval, optlen);
            if (ret == 0 || (errno != ENOPROTOOPT && errno != EOPNOTSUPP))
                return ret;
        }
    }
    /* What a listener's file, or TCP under a connection, would have said:
     * nothing is set */
    if (optval && optlen)
        memset(optval, 0, *optlen);
    return 0;
}

int getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
    struct pool_shim_fd snap;

    shim_init();
    if (!shim_snapshot(fd, &snap) || snap.kind == SHIM_SOCKET)
        return real_getpeername(fd, addr, addrlen);
    if (snap.kind == SHIM_LISTENER) {
        errno = ENOTCONN;
        return -1;
    }
    if (!addr || !addrlen) {
        errno = EFAULT;
        return -1;
    }
    shim_to_sockaddr(snap.peer_addr, snap.peer_port,
                     snap.addr_family == AF_INET6 &&
                     !pool_addr_is_v4mapped(snap.peer_addr),
                     addr, addrlen);
    return 0;
}

int getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
    struct pool_shim_fd snap;
    static const uint8_t any6[16];
    uint8_t a16[16];

    shim_init();
    if (!shim_snapshot(fd, &snap) ||
        (snap.kind == SHIM_SOCKET && !snap.bind_pending))
        return real_getsockname(fd, addr, addrlen);
    if (!addr || !addrlen) {
        errno = EFAULT;
        return -1;
    }
    /* The address the program bound, or the wildcard of its family: POOL
     * picks the local end of a session itself */
    if (snap.bind_port || snap.bind_pending || snap.kind == SHIM_LISTENER)
        memcpy(a16, snap.bind_addr, 16);
    else if (snap.domain == AF_INET)
        pool_ipv4_to_mapped(0, a16);
    else
        memcpy(a16, any6, 16);
    shim_to_sockaddr(a16, snap.bind_port, snap.domain == AF_INET6, addr,
                     addrlen);
    return 0;
}

int shutdown(int fd, int how)
{
    struct pool_shim_fd snap;

    shim_init();
    if (shim_snapshot(fd, &snap) && snap.kind == SHIM_LISTENER) {
        /* As on a listening socket: accept() stops (EINVAL), pollers see
         * POLLERR */
        uint16_t uport = snap.bind_port;

        (void)how;
        ioctl(fd, POOL_IOC_UNLISTEN, &uport);
        return 0;
    }
    /* A connection's pump sees the shutdown on the socketpair */
    return real_shutdown(fd, how);
}

/* Constructor */
__attribute__((constructor))
static void pool_shim_ctor(void)
{
    shim_init();
}
