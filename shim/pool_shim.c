/*
 * pool_shim.c - LD_PRELOAD socket shim for POOL protocol
 *
 * Intercepts standard POSIX socket calls and transparently routes
 * TCP connections through the POOL kernel module. Existing applications
 * (curl, nginx, ssh, etc.) work unmodified.
 *
 * Usage:
 *   LD_PRELOAD=/usr/lib/libpool_shim.so curl https://example.com
 *
 * Environment variables:
 *   POOL_SHIM_ENABLE=1      Enable the shim (default: 1)
 *   POOL_SHIM_PORTS=80,443  Only intercept these destination ports (default: all)
 *   POOL_SHIM_LOG=1         Enable debug logging to stderr
 *   POOL_SHIM_LISTEN_PORT=9253  POOL listener port (default: 9253)
 *   POOL_SHIM_FALLBACK=1    Fall back to TCP if POOL fails (default: 0)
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
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/uio.h>
#include <poll.h>

#include "../linux/pool.h"
#include "../common/pool_integrity.h"

/* ---- Configuration ---- */

#define POOL_SHIM_MAX_FDS    65536
#define POOL_SHIM_MAX_PORTS  64

/* ---- Original libc function pointers ---- */

static int (*real_socket)(int, int, int);
static int (*real_bind)(int, const struct sockaddr *, socklen_t);
static int (*real_listen)(int, int);
static int (*real_accept)(int, struct sockaddr *, socklen_t *);
static int (*real_accept4)(int, struct sockaddr *, socklen_t *, int);
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static ssize_t (*real_send)(int, const void *, size_t, int);
static ssize_t (*real_recv)(int, void *, size_t, int);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_read)(int, void *, size_t);
static int (*real_close)(int);
static int (*real_setsockopt)(int, int, int, const void *, socklen_t);
static int (*real_getsockopt)(int, int, int, void *, socklen_t *);
static int (*real_getpeername)(int, struct sockaddr *, socklen_t *);
static int (*real_getsockname)(int, struct sockaddr *, socklen_t *);
static int (*real_shutdown)(int, int);
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
static ssize_t (*real_writev)(int, const struct iovec *, int);
static ssize_t (*real_readv)(int, const struct iovec *, int);
static int (*real_fcntl)(int, int, ...);
static int (*real_poll)(struct pollfd *, nfds_t, int);
static int (*real_select)(int, fd_set *, fd_set *, fd_set *, struct timeval *);

/* ---- Per-FD POOL state ---- */

struct pool_shim_fd {
    int active;             /* is this fd managed by the shim? */
    int pool_fd;            /* file descriptor for /dev/pool */
    int session_idx;        /* POOL session index (-1 if not connected) */
    int is_listener;        /* 1 if this is a listening socket */
    int real_fd;            /* the original socket fd (kept for fallback) */
    uint8_t  bind_addr[16]; /* bound address (IPv4-mapped for v4) */
    uint16_t bind_port;     /* bound port */
    uint8_t  bind_family;   /* AF_INET or AF_INET6 */
    uint8_t  peer_addr[16]; /* connected peer (IPv4-mapped for v4) */
    uint16_t peer_port;     /* connected peer port */
    uint8_t  addr_family;   /* AF_INET or AF_INET6 */
    int fallback_tcp;       /* 1 if we fell back to real TCP */
    int nonblocking;        /* 1 if O_NONBLOCK is set */
    uint64_t last_validate; /* timestamp of last session validation */
    uint64_t send_retry_ms; /* after a send got EAGAIN (no credit), poll()
                               reports POLLOUT again from this time */
};

static struct pool_shim_fd shim_fds[POOL_SHIM_MAX_FDS];
static pthread_mutex_t shim_lock = PTHREAD_MUTEX_INITIALIZER;
static int shim_enabled = -1; /* -1 = uninitialized */
static int shim_log = 0;
static int shim_fallback = 0;
static uint16_t shim_listen_port = POOL_LISTEN_PORT;
static uint16_t shim_intercept_ports[POOL_SHIM_MAX_PORTS];
static int shim_port_count = 0; /* 0 = intercept all ports */
static int shim_initialized = 0;
static int shim_required_ok = 1; /* cleared if a required dlsym was NULL */

/* ---- Logging ---- */

#define SHIM_LOG(fmt, ...) do { \
    if (shim_log) fprintf(stderr, "[pool_shim] " fmt "\n", ##__VA_ARGS__); \
} while (0)

/* ---- Init ---- */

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
    real_send = dlsym(RTLD_NEXT, "send");
    real_recv = dlsym(RTLD_NEXT, "recv");
    real_write = dlsym(RTLD_NEXT, "write");
    real_read = dlsym(RTLD_NEXT, "read");
    real_close = dlsym(RTLD_NEXT, "close");
    real_setsockopt = dlsym(RTLD_NEXT, "setsockopt");
    real_getsockopt = dlsym(RTLD_NEXT, "getsockopt");
    real_getpeername = dlsym(RTLD_NEXT, "getpeername");
    real_getsockname = dlsym(RTLD_NEXT, "getsockname");
    real_shutdown = dlsym(RTLD_NEXT, "shutdown");
    real_sendmsg = dlsym(RTLD_NEXT, "sendmsg");
    real_recvmsg = dlsym(RTLD_NEXT, "recvmsg");
    real_writev = dlsym(RTLD_NEXT, "writev");
    real_readv = dlsym(RTLD_NEXT, "readv");
    real_fcntl = dlsym(RTLD_NEXT, "fcntl");
    real_poll = dlsym(RTLD_NEXT, "poll");
    real_select = dlsym(RTLD_NEXT, "select");

    /*
     * T8/RT-U03: a wrapped call must never fault on our own bookkeeping, and
     * shim_init() runs from a constructor — before the host process has any
     * chance to look at a return value. So a missing required symbol is
     * reported loudly once and the shim goes to passthrough mode rather than
     * dereferencing NULL on the first socket call. Optional symbols
     * (accept4, fcntl, poll, the vector and msg variants) keep their own
     * per-site guards.
     */
    if (!real_socket || !real_close || !real_read || !real_write ||
        !real_connect || !real_accept || !real_bind || !real_listen ||
        !real_send || !real_recv || !real_shutdown || !real_setsockopt ||
        !real_getsockopt || !real_getpeername || !real_getsockname) {
        POOL_INTEGRITY_ALERT(
            "pool_shim: required libc symbol missing from RTLD_NEXT "
            "(socket=%p close=%p read=%p write=%p connect=%p accept=%p "
            "bind=%p listen=%p send=%p recv=%p shutdown=%p setsockopt=%p "
            "getsockopt=%p getpeername=%p getsockname=%p) — passthrough only "
            "(RT-U03)",
            (void *)real_socket, (void *)real_close, (void *)real_read,
            (void *)real_write, (void *)real_connect, (void *)real_accept,
            (void *)real_bind, (void *)real_listen, (void *)real_send,
            (void *)real_recv, (void *)real_shutdown, (void *)real_setsockopt,
            (void *)real_getsockopt, (void *)real_getpeername,
            (void *)real_getsockname);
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

    /* Reject a non-bool flag, a truncated/invalid port, and a port outside
     * 1..65535 instead of truncating through (uint16_t)atoi() — atoi("99999")
     * or atoi("-1") used to silently become a plausible wrong port. */
    env = getenv("POOL_SHIM_LISTEN_PORT");
    if (env) {
        char *end;
        long v;
        errno = 0;
        v = strtol(env, &end, 10);
        if (!*env || *end != '\0' || errno == ERANGE || v < 1 || v > 65535) {
            SHIM_LOG("POOL_SHIM_LISTEN_PORT \"%s\" is not a port in 1..65535; "
                     "keeping default %d", env, (int)shim_listen_port);
        } else {
            shim_listen_port = (uint16_t)v;
        }
    }

    env = getenv("POOL_SHIM_PORTS");
    if (env) {
        char buf[256];
        char *tok;
        strncpy(buf, env, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\0';
        tok = strtok(buf, ",");
        while (tok && shim_port_count < POOL_SHIM_MAX_PORTS) {
            char *end;
            long v;
            errno = 0;
            v = strtol(tok, &end, 10);
            if (*tok && *end == '\0' && errno != ERANGE &&
                v >= 1 && v <= 65535) {
                shim_intercept_ports[shim_port_count++] = (uint16_t)v;
            } else {
                SHIM_LOG("POOL_SHIM_PORTS: ignoring \"%s\" (not a port in "
                         "1..65535)", tok);
            }
            tok = strtok(NULL, ",");
        }
    }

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
    SHIM_LOG("initialized (enabled=%d, fallback=%d, ports=%d, symbols=%s)",
             shim_enabled, shim_fallback, shim_port_count,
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
    int fd = open("/dev/pool", O_RDWR);
    if (fd < 0)
        SHIM_LOG("cannot open /dev/pool: %s", strerror(errno));
    return fd;
}

static struct pool_shim_fd *get_shim(int fd)
{
    if (fd < 0 || fd >= POOL_SHIM_MAX_FDS)
        return NULL;
    if (!shim_fds[fd].active)
        return NULL;
    return &shim_fds[fd];
}

/* ---- Session validation (detect stale sessions after module reload) ---- */

#include <time.h>

#define POOL_VALIDATE_TTL_SEC 1 /* validate at most once per second */

static int validate_session(struct pool_shim_fd *sf)
{
    struct pool_session_list list;
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    struct timespec ts;
    uint64_t now;
    uint32_t i;
    int idx, pfd;

    pthread_mutex_lock(&shim_lock);
    idx = sf->session_idx;
    pfd = sf->pool_fd;
    pthread_mutex_unlock(&shim_lock);
    if (idx < 0 || pfd < 0)
        return 0;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    now = (uint64_t)ts.tv_sec;

    if (sf->last_validate && (now - sf->last_validate) < POOL_VALIDATE_TTL_SEC)
        return 1; /* cached: still valid */

    memset(&list, 0, sizeof(list));
    list.max_sessions = POOL_MAX_SESSIONS;
    list.info_ptr = (uint64_t)(unsigned long)infos;
    if (ioctl(pfd, POOL_IOC_SESSIONS, &list) < 0) {
        SHIM_LOG("session validation failed (ioctl error), marking stale fd=%d",
                 sf->real_fd);
        pthread_mutex_lock(&shim_lock);
        if (sf->active && sf->session_idx == idx)
            sf->session_idx = -1;
        pthread_mutex_unlock(&shim_lock);
        return 0;
    }

    /* infos[] is sized by POOL_MAX_SESSIONS; bound the count independently so
     * a bogus list.count cannot walk off the end of the array — the same clamp
     * bridge/pool_bridge.c, relay/pool_relay.c and vault/pool_vault.c apply.
     * A shim that is LD_PRELoad-ed into an untrusted process must not trust
     * the number a (possibly hostile, possibly newer) driver writes back. */
    if (list.count > POOL_MAX_SESSIONS)
        list.count = POOL_MAX_SESSIONS;

    for (i = 0; i < list.count; i++) {
        if ((int)infos[i].index == idx &&
            infos[i].state == POOL_STATE_ESTABLISHED) {
            pthread_mutex_lock(&shim_lock);
            if (sf->active && sf->session_idx == idx)
                sf->last_validate = now;
            pthread_mutex_unlock(&shim_lock);
            return 1;
        }
    }

    SHIM_LOG("stale session detected (session_idx=%d), falling back for fd=%d",
             idx, sf->real_fd);
    pthread_mutex_lock(&shim_lock);
    if (sf->active && sf->session_idx == idx) {
        sf->session_idx = -1;
        if (shim_fallback)
            sf->fallback_tcp = 1;
    }
    pthread_mutex_unlock(&shim_lock);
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

    /* Only intercept AF_INET and AF_INET6 TCP sockets */
    if ((domain == AF_INET || domain == AF_INET6) && (type & SOCK_STREAM)) {
        if (fd < POOL_SHIM_MAX_FDS) {
            pthread_mutex_lock(&shim_lock);
            memset(&shim_fds[fd], 0, sizeof(shim_fds[fd]));
            shim_fds[fd].active = 1;
            shim_fds[fd].real_fd = fd;
            shim_fds[fd].session_idx = -1;
            shim_fds[fd].pool_fd = -1;
            pthread_mutex_unlock(&shim_lock);
            SHIM_LOG("socket(%d) -> fd %d (intercepted)", domain, fd);
        } else {
            SHIM_LOG("socket(%d) -> fd %d exceeds POOL_SHIM_MAX_FDS, not intercepted",
                     domain, fd);
        }
    }
    return fd;
}

int connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
    struct pool_shim_fd *sf;
    struct pool_connect_req req;
    int pool_fd, ret;
    uint8_t dest_addr[16];
    uint16_t dest_port;
    uint8_t af;

    shim_init();
    if (!shim_required_ok)
        return real_connect(fd, addr, addrlen);
    sf = get_shim(fd);
    if (!sf || !addr)
        return real_connect(fd, addr, addrlen);

    /* addrlen bounds the header read below: a caller that passes a short
     * addrlen (a truncated sockaddr_in6 in an AF_INET6 header, say) must
     * not have its tail read past the buffer it supplied. */
    if (addr->sa_family == AF_INET) {
        struct sockaddr_in *sin;
        if (addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
            errno = EINVAL;
            return -1;
        }
        sin = (struct sockaddr_in *)addr;
        pool_ipv4_to_mapped(ntohl(sin->sin_addr.s_addr), dest_addr);
        dest_port = ntohs(sin->sin_port);
        af = AF_INET;
    } else if (addr->sa_family == AF_INET6) {
        struct sockaddr_in6 *sin6;
        if (addrlen < (socklen_t)sizeof(struct sockaddr_in6)) {
            errno = EINVAL;
            return -1;
        }
        sin6 = (struct sockaddr_in6 *)addr;
        memcpy(dest_addr, &sin6->sin6_addr, 16);
        dest_port = ntohs(sin6->sin6_port);
        if (pool_addr_is_v4mapped(dest_addr))
            af = AF_INET;
        else
            af = AF_INET6;
    } else {
        return real_connect(fd, addr, addrlen);
    }

    if (!should_intercept_port(dest_port)) {
        SHIM_LOG("connect fd=%d port=%d not intercepted", fd, dest_port);
        return real_connect(fd, addr, addrlen);
    }

    SHIM_LOG("connect fd=%d -> POOL (af=%d, port=%d)", fd, af, dest_port);

    /* Open /dev/pool */
    pool_fd = open_pool_dev();
    if (pool_fd < 0) {
        if (shim_fallback) {
            SHIM_LOG("fallback to TCP for fd=%d", fd);
            sf->fallback_tcp = 1;
            return real_connect(fd, addr, addrlen);
        }
        errno = ENETUNREACH;
        return -1;
    }

    /* Connect via POOL */
    memset(&req, 0, sizeof(req));
    memcpy(req.peer_addr, dest_addr, 16);
    req.addr_family = af;
    req.peer_port = shim_listen_port;

    ret = ioctl(pool_fd, POOL_IOC_CONNECT, &req);
    if (ret < 0) {
        SHIM_LOG("POOL connect failed: %s", strerror(errno));
        real_close(pool_fd);
        if (shim_fallback) {
            sf->fallback_tcp = 1;
            return real_connect(fd, addr, addrlen);
        }
        return -1;
    }

    pthread_mutex_lock(&shim_lock);
    sf->pool_fd = pool_fd;
    sf->session_idx = ret;
    memcpy(sf->peer_addr, dest_addr, 16);
    sf->peer_port = dest_port;
    sf->addr_family = af;
    pthread_mutex_unlock(&shim_lock);

    SHIM_LOG("POOL session %d established for fd=%d", ret, fd);
    return 0;
}

int bind(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
    struct pool_shim_fd *sf;
    int ret;

    shim_init();
    if (!shim_required_ok)
        return real_bind(fd, addr, addrlen);

    ret = real_bind(fd, addr, addrlen);
    if (ret < 0)
        return ret;

    sf = get_shim(fd);
    if (sf && addr) {
        if (addr->sa_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)addr;
            pool_ipv4_to_mapped(ntohl(sin->sin_addr.s_addr), sf->bind_addr);
            sf->bind_port = ntohs(sin->sin_port);
            sf->bind_family = AF_INET;
        } else if (addr->sa_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;
            memcpy(sf->bind_addr, &sin6->sin6_addr, 16);
            sf->bind_port = ntohs(sin6->sin6_port);
            sf->bind_family = AF_INET6;
        }
        SHIM_LOG("bind fd=%d port=%d af=%d", fd, sf->bind_port, sf->bind_family);
    }
    return ret;
}

int listen(int fd, int backlog)
{
    struct pool_shim_fd *sf;
    int ret;

    shim_init();
    if (!shim_required_ok)
        return real_listen(fd, backlog);

    ret = real_listen(fd, backlog);
    if (ret < 0)
        return ret;

    sf = get_shim(fd);
    if (sf && should_intercept_port(sf->bind_port)) {
        int pool_fd = open_pool_dev();
        if (pool_fd >= 0) {
            uint16_t port = shim_listen_port;
            if (ioctl(pool_fd, POOL_IOC_LISTEN, &port) >= 0) {
                sf->pool_fd = pool_fd;
                sf->is_listener = 1;
                SHIM_LOG("POOL listener started on port %d for fd=%d", port, fd);
            } else {
                real_close(pool_fd);
            }
        }
    }
    return ret;
}

/* Shared body of accept() and accept4(). A POOL-managed listener answers from
 * the POOL session table; anything else falls through to the real call.
 * Both entry points have to share it: an app that calls accept4() instead of
 * accept() used to get a raw TCP fd while believing it was on POOL, with no
 * shim_fds entry and therefore no interposition on the resulting handle at
 * all (RT-U03). `flags` is only forwarded to the real call. */
static int shim_accept(int fd, struct sockaddr *addr, socklen_t *addrlen,
                       int flags)
{
    struct pool_shim_fd *sf;
    int client_fd;

    shim_init();
    if (!shim_required_ok) {
        if (!real_accept4) {
            if (addrlen && *addrlen < (socklen_t)sizeof(struct sockaddr)) {
                errno = EINVAL;
                return -1;
            }
            return real_accept(fd, addr, addrlen);
        }
        return real_accept4(fd, addr, addrlen, flags);
    }
    sf = get_shim(fd);

    /* If this is a POOL-managed listener, check for new POOL sessions */
    if (sf && sf->is_listener && sf->pool_fd >= 0) {
        struct pool_session_list list;
        struct pool_session_info infos[POOL_MAX_SESSIONS];
        uint32_t i;
        int found_session = -1;
        struct pool_session_info found_info;
        memset(&found_info, 0, sizeof(found_info));

        /* Poll for new POOL sessions */
        memset(&list, 0, sizeof(list));
        list.max_sessions = POOL_MAX_SESSIONS;
        list.info_ptr = (uint64_t)(unsigned long)infos;
        if (ioctl(sf->pool_fd, POOL_IOC_SESSIONS, &list) >= 0) {
            /* Same clamp as validate_session(): bound the driver-reported
             * count against the array's real size before indexing it. */
            if (list.count > POOL_MAX_SESSIONS)
                list.count = POOL_MAX_SESSIONS;
            for (i = 0; i < list.count; i++) {
                if (infos[i].state == POOL_STATE_ESTABLISHED) {
                    /* Check if we already have a shim FD for this session */
                    int already_managed = 0, j;
                    pthread_mutex_lock(&shim_lock);
                    for (j = 0; j < POOL_SHIM_MAX_FDS; j++) {
                        if (shim_fds[j].active &&
                            shim_fds[j].session_idx == (int)infos[i].index &&
                            shim_fds[j].pool_fd == sf->pool_fd) {
                            already_managed = 1;
                            break;
                        }
                    }
                    pthread_mutex_unlock(&shim_lock);
                    if (!already_managed) {
                        found_session = (int)infos[i].index;
                        found_info = infos[i];
                        break;
                    }
                }
            }
        }

        if (found_session >= 0) {
            /* Use the snapshot taken in the search loop, not infos[i]:
             * i is out of scope by this point and the array is no longer
             * guaranteed to hold what the search matched. */
            int sock_af = (found_info.addr_family == AF_INET6) ?
                          AF_INET6 : AF_INET;
            int syn_fd = real_socket(sock_af, SOCK_STREAM, 0);
            if (syn_fd >= 0 && syn_fd < POOL_SHIM_MAX_FDS) {
                pthread_mutex_lock(&shim_lock);
                memset(&shim_fds[syn_fd], 0, sizeof(shim_fds[syn_fd]));
                shim_fds[syn_fd].active = 1;
                shim_fds[syn_fd].real_fd = syn_fd;
                shim_fds[syn_fd].pool_fd = sf->pool_fd;
                shim_fds[syn_fd].session_idx = found_session;
                memcpy(shim_fds[syn_fd].peer_addr, found_info.peer_addr, 16);
                shim_fds[syn_fd].peer_port = found_info.peer_port;
                shim_fds[syn_fd].addr_family = found_info.addr_family;
                pthread_mutex_unlock(&shim_lock);

                if (addr && addrlen) {
                    if (sock_af == AF_INET6 &&
                        *addrlen >= sizeof(struct sockaddr_in6)) {
                        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;
                        memset(sin6, 0, sizeof(*sin6));
                        sin6->sin6_family = AF_INET6;
                        memcpy(&sin6->sin6_addr, found_info.peer_addr, 16);
                        sin6->sin6_port = htons(found_info.peer_port);
                        *addrlen = sizeof(struct sockaddr_in6);
                    } else if (*addrlen >= sizeof(struct sockaddr_in)) {
                        struct sockaddr_in *sin = (struct sockaddr_in *)addr;
                        memset(sin, 0, sizeof(*sin));
                        sin->sin_family = AF_INET;
                        sin->sin_addr.s_addr = htonl(
                            pool_mapped_to_ipv4(found_info.peer_addr));
                        sin->sin_port = htons(found_info.peer_port);
                        *addrlen = sizeof(struct sockaddr_in);
                    }
                }

                SHIM_LOG("accept fd=%d -> POOL session %d (syn_fd=%d)",
                         fd, found_session, syn_fd);
                return syn_fd;
            } else if (syn_fd >= 0) {
                real_close(syn_fd);
            }
        }
    }

    /* Fall through to real accept for TCP connections */
    if (real_accept4)
        client_fd = real_accept4(fd, addr, addrlen, flags);
    else
        client_fd = real_accept(fd, addr, addrlen);
    if (client_fd >= 0 && client_fd < POOL_SHIM_MAX_FDS && sf && sf->is_listener) {
        /* Track accepted TCP connections for potential POOL management */
        pthread_mutex_lock(&shim_lock);
        memset(&shim_fds[client_fd], 0, sizeof(shim_fds[client_fd]));
        shim_fds[client_fd].active = 1;
        shim_fds[client_fd].real_fd = client_fd;
        shim_fds[client_fd].session_idx = -1;
        shim_fds[client_fd].pool_fd = -1;
        shim_fds[client_fd].fallback_tcp = 1;
        pthread_mutex_unlock(&shim_lock);
    }
    return client_fd;
}

int accept(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
    return shim_accept(fd, addr, addrlen, 0);
}

int accept4(int fd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
    return shim_accept(fd, addr, addrlen, flags);
}

static uint64_t shim_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* POLLOUT for a POOL fd. The module does not say how much credit the peer
 * has given (spec 14), so after a send got EAGAIN poll() waits one 10 ms
 * step before it calls the fd writable again, rather than let the caller
 * spin on EAGAIN. */
static int shim_send_ready(const struct pool_shim_fd *sf)
{
    return shim_now_ms() >= sf->send_retry_ms;
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    struct pool_shim_fd *sf;
    struct pool_send_req req;

    shim_init();
    if (!shim_required_ok)
        return real_send(fd, buf, len, flags);
    sf = get_shim(fd);
    if (!sf || sf->session_idx < 0 || sf->fallback_tcp)
        return real_send(fd, buf, len, flags);

    if (!validate_session(sf))
        return real_send(fd, buf, len, flags);

    /* Re-fetch under the lock: validate_session() may have cleared the
     * session, and a concurrent close() may have recycled the slot. */
    {
        int idx, pfd, nonblk;
        pthread_mutex_lock(&shim_lock);
        if (!sf->active) {
            pthread_mutex_unlock(&shim_lock);
            return real_send(fd, buf, len, flags);
        }
        idx = sf->session_idx;
        pfd = sf->pool_fd;
        nonblk = sf->nonblocking;
        pthread_mutex_unlock(&shim_lock);
        if (idx < 0 || pfd < 0)
            return real_send(fd, buf, len, flags);

        memset(&req, 0, sizeof(req));
        req.session_idx = idx;
        req.channel = 0;
        if (nonblk || (flags & MSG_DONTWAIT))
            req.flags = POOL_SEND_NONBLOCK;
        /* Spec 14.1: a send waits for the peer's credit. A non-blocking
         * socket gets EAGAIN instead, as from a full TCP send buffer. */
        /* Reject a length the request cannot carry instead of truncating
         * it: req.len is uint32_t and the module caps a send at
         * POOL_MAX_PAYLOAD, so a size_t past that would otherwise go on
         * the wire as len mod 2^32 while send() returned the full len. */
        if (len > POOL_MAX_PAYLOAD) {
            errno = EMSGSIZE;
            return -1;
        }
        req.len = (uint32_t)len;
        req.data_ptr = (uint64_t)(unsigned long)buf;

        while (ioctl(pfd, POOL_IOC_SEND, &req) < 0) {
            if (errno == ETIMEDOUT && !req.flags)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                pthread_mutex_lock(&shim_lock);
                if (sf->active)
                    sf->send_retry_ms = shim_now_ms() + 10;
                pthread_mutex_unlock(&shim_lock);
                return -1;
            }
            if (errno == EINTR)
                return -1;
            if (shim_fallback) {
                pthread_mutex_lock(&shim_lock);
                if (sf->active)
                    sf->fallback_tcp = 1;
                pthread_mutex_unlock(&shim_lock);
                return real_send(fd, buf, len, flags);
            }
            return -1;
        }
    }

    return (ssize_t)len;
}

ssize_t recv(int fd, void *buf, size_t len, int flags)
{
    struct pool_shim_fd *sf;
    struct pool_recv_req req;

    shim_init();
    if (!shim_required_ok)
        return real_recv(fd, buf, len, flags);
    sf = get_shim(fd);

    if (!sf || sf->session_idx < 0 || sf->fallback_tcp)
        return real_recv(fd, buf, len, flags);

    if (!validate_session(sf))
        return real_recv(fd, buf, len, flags);

    /* Re-fetch under the lock: validate_session() may have cleared the
     * session, and a concurrent close() may have recycled the slot. */
    {
        int idx, pfd, nonblk;
        pthread_mutex_lock(&shim_lock);
        if (!sf->active) {
            pthread_mutex_unlock(&shim_lock);
            return real_recv(fd, buf, len, flags);
        }
        idx = sf->session_idx;
        pfd = sf->pool_fd;
        nonblk = sf->nonblocking;
        pthread_mutex_unlock(&shim_lock);
        if (idx < 0 || pfd < 0)
            return real_recv(fd, buf, len, flags);

        memset(&req, 0, sizeof(req));
        req.session_idx = idx;
        req.channel = 0;
        if (nonblk || (flags & MSG_DONTWAIT))
            req.flags = POOL_SEND_NONBLOCK;
        /* Same bound as send(): req.len is uint32_t and the module caps a
         * receive at POOL_MAX_PAYLOAD, so a size_t past that would
         * truncate and return a lying ssize_t. */
        if (len > POOL_MAX_PAYLOAD) {
            errno = EMSGSIZE;
            return -1;
        }
        req.len = (uint32_t)len;
        req.data_ptr = (uint64_t)(unsigned long)buf;

        /* POOL_IOC_RECV times out after 5 s while idle (or returns
         * -EAGAIN at once when POOL_SEND_NONBLOCK is set); an idle
         * connection is still alive, so blocking callers keep waiting
         * and non-blocking callers get EAGAIN instead of falling back
         * to unencrypted TCP. */
        while (ioctl(pfd, POOL_IOC_RECV, &req) < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (nonblk || (flags & MSG_DONTWAIT)) {
                    errno = EAGAIN;
                    return -1;
                }
                continue;
            }
            if (errno == ETIMEDOUT) {
                if (nonblk || (flags & MSG_DONTWAIT)) {
                    errno = EAGAIN;
                    return -1;
                }
                continue;
            }
            if (errno == EINTR)
                return -1;
            if (errno == ECONNRESET || errno == ENOTCONN)
                return 0;
            if (shim_fallback) {
                pthread_mutex_lock(&shim_lock);
                if (sf->active)
                    sf->fallback_tcp = 1;
                pthread_mutex_unlock(&shim_lock);
                return real_recv(fd, buf, len, flags);
            }
            return -1;
        }
    }

    return (ssize_t)req.len;
}

ssize_t write(int fd, const void *buf, size_t count)
{
    struct pool_shim_fd *sf;

    shim_init();
    if (!shim_required_ok)
        return real_write ? real_write(fd, buf, count) : write(fd, buf, count);
    sf = get_shim(fd);

    if (sf && sf->session_idx >= 0 && !sf->fallback_tcp)
        return send(fd, buf, count, 0);

    return real_write(fd, buf, count);
}

ssize_t read(int fd, void *buf, size_t count)
{
    struct pool_shim_fd *sf;

    shim_init();
    if (!shim_required_ok)
        return real_read ? real_read(fd, buf, count) : read(fd, buf, count);
    sf = get_shim(fd);

    if (sf && sf->session_idx >= 0 && !sf->fallback_tcp)
        return recv(fd, buf, count, 0);

    return real_read(fd, buf, count);
}

/* ---- sendmsg/recvmsg/writev/readv interception ---- */

/*
 * Sum an iovec's lengths, refusing anything the POOL transport could not
 * carry. Two distinct hazards, both previously papered over by the
 * POOL_MAX_PAYLOAD check after the loop:
 *
 *  - The count itself: msg_iovlen is size_t and iovcnt is int, so a
 *    msg_iovlen past IOV_MAX (or an iovcnt past it) walked off the end of
 *    the caller's array before any bound was consulted, and a negative
 *    iovcnt silently skipped the sum. Reject the count first.
 *  - The sum: each iov_len is caller-supplied size_t. On a 32-bit build a
 *    sum near 2^32 wraps, and malloc(wrapped total) followed by memcpys of
 *    the UNWRAPPED lengths is a heap overflow. Check before adding.
 *
 * Returns the total, or -1 with errno set (EINVAL for a bad count, EMSGSIZE
 * for an over-large or overflowing total). IOV_MAX is not defined on every
 * libc this file is built against (it is a sys/uio.h constant on Linux and
 * BSD, absent on MinGW), so bound by UIO_MAXIOV when present and otherwise
 * by a conservative 1024, which matches Linux's IOV_MAX.
 */
#ifndef IOV_MAX
#ifdef UIO_MAXIOV
#define IOV_MAX UIO_MAXIOV
#else
#define IOV_MAX 1024
#endif
#endif

static ssize_t iov_total(const struct iovec *iov, size_t cnt)
{
    size_t total = 0;
    size_t i;

    if (cnt > (size_t)IOV_MAX) {
        errno = EINVAL;
        return -1;
    }
    for (i = 0; i < cnt; i++) {
        /* total <= POOL_MAX_PAYLOAD by induction, so this subtraction
         * cannot underflow, and it catches both a wrapped sum and a
         * total past the transport's cap in one test. */
        if (iov[i].iov_len > POOL_MAX_PAYLOAD - total) {
            errno = EMSGSIZE;
            return -1;
        }
        total += iov[i].iov_len;
    }
    return (ssize_t)total;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    struct pool_shim_fd *sf;
    ssize_t ret;

    shim_init();
    sf = get_shim(fd);

    if (sf && sf->session_idx >= 0 && !sf->fallback_tcp && msg) {
        /* Flatten the iovec into a single buffer and send via POOL */
        ssize_t total_ss;
        size_t total;
        size_t i;
        char *flat;

        if (!msg->msg_iov && msg->msg_iovlen > 0) {
            errno = EINVAL;
            return -1;
        }
        total_ss = iov_total(msg->msg_iov, msg->msg_iovlen);
        if (total_ss < 0)
            return -1;
        total = (size_t)total_ss;

        flat = malloc(total ? total : 1);
        if (!flat) { errno = ENOMEM; return -1; }

        size_t off = 0;
        for (i = 0; i < msg->msg_iovlen; i++) {
            memcpy(flat + off, msg->msg_iov[i].iov_base,
                   msg->msg_iov[i].iov_len);
            off += msg->msg_iov[i].iov_len;
        }

        ret = send(fd, flat, total, flags);
        free(flat);
        return ret;
    }

    if (!real_sendmsg) { errno = ENOSYS; return -1; }
    return real_sendmsg(fd, msg, flags);
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags)
{
    struct pool_shim_fd *sf;
    ssize_t ret;

    shim_init();
    sf = get_shim(fd);

    if (sf && sf->session_idx >= 0 && !sf->fallback_tcp && msg) {
        /* Receive into a flat buffer, then scatter to iovec */
        ssize_t total_ss;
        size_t total;
        size_t i;
        char *flat;

        if (!msg->msg_iov && msg->msg_iovlen > 0) {
            errno = EINVAL;
            return -1;
        }
        total_ss = iov_total(msg->msg_iov, msg->msg_iovlen);
        if (total_ss < 0)
            return -1;
        total = (size_t)total_ss;

        flat = malloc(total ? total : 1);
        if (!flat) { errno = ENOMEM; return -1; }

        ret = recv(fd, flat, total, flags);
        if (ret > 0) {
            size_t off = 0;
            for (i = 0; i < msg->msg_iovlen && off < (size_t)ret; i++) {
                size_t chunk = msg->msg_iov[i].iov_len;
                if (chunk > (size_t)ret - off)
                    chunk = (size_t)ret - off;
                memcpy(msg->msg_iov[i].iov_base, flat + off, chunk);
                off += chunk;
            }
        }

        free(flat);
        return ret;
    }

    if (!real_recvmsg) { errno = ENOSYS; return -1; }
    return real_recvmsg(fd, msg, flags);
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt)
{
    struct pool_shim_fd *sf;
    ssize_t ret;

    shim_init();
    sf = get_shim(fd);

    if (sf && sf->session_idx >= 0 && !sf->fallback_tcp) {
        ssize_t total_ss;
        size_t total;
        size_t i;
        char *flat;

        if (iovcnt < 0) {
            errno = EINVAL;
            return -1;
        }
        if (!iov && iovcnt > 0) {
            errno = EINVAL;
            return -1;
        }
        total_ss = iov_total(iov, (size_t)iovcnt);
        if (total_ss < 0)
            return -1;
        total = (size_t)total_ss;

        flat = malloc(total ? total : 1);
        if (!flat) { errno = ENOMEM; return -1; }

        size_t off = 0;
        for (i = 0; i < (size_t)iovcnt; i++) {
            memcpy(flat + off, iov[i].iov_base, iov[i].iov_len);
            off += iov[i].iov_len;
        }

        ret = send(fd, flat, total, 0);
        free(flat);
        return ret;
    }

    if (!real_writev) { errno = ENOSYS; return -1; }
    return real_writev(fd, iov, iovcnt);
}

ssize_t readv(int fd, const struct iovec *iov, int iovcnt)
{
    struct pool_shim_fd *sf;

    shim_init();
    sf = get_shim(fd);

    if (sf && sf->session_idx >= 0 && !sf->fallback_tcp) {
        ssize_t total_ss;
        size_t total;
        size_t i;
        char *flat;
        ssize_t ret;

        if (iovcnt < 0) {
            errno = EINVAL;
            return -1;
        }
        if (!iov && iovcnt > 0) {
            errno = EINVAL;
            return -1;
        }
        total_ss = iov_total(iov, (size_t)iovcnt);
        if (total_ss < 0)
            return -1;
        total = (size_t)total_ss;

        flat = malloc(total ? total : 1);
        if (!flat) { errno = ENOMEM; return -1; }

        ret = recv(fd, flat, total, 0);
        if (ret > 0) {
            size_t off = 0;
            for (i = 0; i < (size_t)iovcnt && off < (size_t)ret; i++) {
                size_t chunk = iov[i].iov_len;
                if (chunk > (size_t)ret - off)
                    chunk = (size_t)ret - off;
                memcpy(iov[i].iov_base, flat + off, chunk);
                off += chunk;
            }
        }

        free(flat);
        return ret;
    }

    if (!real_readv) { errno = ENOSYS; return -1; }
    return real_readv(fd, iov, iovcnt);
}

/* ---- fcntl interception (track O_NONBLOCK) ---- */

int fcntl(int fd, int cmd, ...)
{
    va_list ap;
    long arg;
    int ret;
    struct pool_shim_fd *sf;

    shim_init();

    va_start(ap, cmd);
    arg = va_arg(ap, long);
    va_end(ap);

    if (!real_fcntl) { errno = ENOSYS; return -1; }
    ret = real_fcntl(fd, cmd, arg);

    sf = get_shim(fd);
    if (sf) {
        if (cmd == F_SETFL) {
            sf->nonblocking = (arg & O_NONBLOCK) ? 1 : 0;
            SHIM_LOG("fcntl fd=%d O_NONBLOCK=%d", fd, sf->nonblocking);
        } else if (cmd == F_GETFL && ret >= 0 && sf->nonblocking) {
            ret |= O_NONBLOCK;
        }
    }

    return ret;
}

/* ---- poll/select interception ---- */

int poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    struct pool_shim_fd *sf;
    nfds_t i;
    int any_pool = 0;

    shim_init();

    /* Check if any FDs are POOL-managed */
    for (i = 0; i < nfds; i++) {
        sf = get_shim(fds[i].fd);
        if (sf && sf->session_idx >= 0 && !sf->fallback_tcp) {
            any_pool = 1;
            break;
        }
    }

    if (!any_pool)
        return real_poll ? real_poll(fds, nfds, timeout) : 0;

    /* For POOL-managed FDs, check session state directly */
    int ready = 0;
    for (i = 0; i < nfds; i++) {
        fds[i].revents = 0;
        sf = get_shim(fds[i].fd);
        if (sf && sf->session_idx >= 0 && !sf->fallback_tcp) {
            /* POOL FD: check if data is available via ioctl */
            if (fds[i].events & POLLIN) {
                struct pool_recv_req rreq;
                char probe;
                memset(&rreq, 0, sizeof(rreq));
                rreq.session_idx = sf->session_idx;
                rreq.channel = 0;
                rreq.len = 0; /* zero-length probe */
                rreq.data_ptr = (uint64_t)(unsigned long)&probe;
                /* Non-destructive check: if EAGAIN, nothing ready */
                if (ioctl(sf->pool_fd, POOL_IOC_RECV, &rreq) >= 0 ||
                    errno != EAGAIN) {
                    fds[i].revents |= POLLIN;
                    ready++;
                }
            }
            if ((fds[i].events & POLLOUT) && shim_send_ready(sf)) {
                fds[i].revents |= POLLOUT;
                ready++;
            }
        } else {
            /* Non-POOL FD: use real poll with 0 timeout to check */
            struct pollfd pfd = fds[i];
            if (!real_poll || real_poll(&pfd, 1, 0) > 0) {
                fds[i].revents = pfd.revents;
                ready++;
            }
        }
    }

    /* If nothing ready and timeout > 0, retry with a short delay */
    if (ready == 0 && timeout != 0) {
        /*
         * A deadline, not an accumulating counter. `elapsed` was a signed
         * int in 10 ms steps: an unbounded wait (timeout < 0) overflowed it
         * after ~59.7 hours of continuous polling -- undefined behaviour,
         * and after the wrap the loop condition `elapsed < timeout` could
         * read true forever against a positive timeout as well. A uint64
         * deadline from shim_now_ms() cannot wrap in any reachable wait.
         */
        uint64_t deadline = (timeout > 0)
            ? shim_now_ms() + (uint64_t)timeout : ~0ULL;
        int step = 10; /* 10ms polling interval */
        while (ready == 0 && shim_now_ms() < deadline) {
            usleep(step * 1000);
            for (i = 0; i < nfds; i++) {
                fds[i].revents = 0;
                sf = get_shim(fds[i].fd);
                if (sf && sf->session_idx >= 0 && !sf->fallback_tcp) {
                    if (fds[i].events & POLLIN) {
                        struct pool_recv_req rreq;
                        char probe;
                        memset(&rreq, 0, sizeof(rreq));
                        rreq.session_idx = sf->session_idx;
                        rreq.channel = 0;
                        rreq.len = 0;
                        rreq.data_ptr = (uint64_t)(unsigned long)&probe;
                        if (ioctl(sf->pool_fd, POOL_IOC_RECV, &rreq) >= 0 ||
                            errno != EAGAIN) {
                            fds[i].revents |= POLLIN;
                            ready++;
                        }
                    }
                    if ((fds[i].events & POLLOUT) && shim_send_ready(sf)) {
                        fds[i].revents |= POLLOUT;
                        ready++;
                    }
                } else {
                    struct pollfd pfd = fds[i];
                    if (!real_poll || real_poll(&pfd, 1, 0) > 0) {
                        fds[i].revents = pfd.revents;
                        ready++;
                    }
                }
            }
        }
    }

    return ready;
}

int close(int fd)
{
    struct pool_shim_fd *sf;

    shim_init();
    sf = get_shim(fd);

    if (sf) {
        int pfd, idx, is_listener;
        /* Re-verify under the lock and snapshot the fields: get_shim()
         * checked `active` without the lock, and another thread's close()
         * could have recycled this slot (memset + a new session) between
         * the check and the ioctl below. Acting on the stale snapshot
         * would close the new session's pool_fd. */
        pthread_mutex_lock(&shim_lock);
        if (!sf->active) {
            pthread_mutex_unlock(&shim_lock);
            goto real_close_only;
        }
        pfd = sf->pool_fd;
        idx = sf->session_idx;
        is_listener = sf->is_listener;
        if (pfd >= 0) {
            if (idx >= 0) {
                uint32_t uidx = (uint32_t)idx;
                ioctl(pfd, POOL_IOC_CLOSE_SESS, &uidx);
                SHIM_LOG("closed POOL session %d for fd=%d", idx, fd);
            }
            if (is_listener)
                ioctl(pfd, POOL_IOC_STOP);
            real_close(pfd);
        }
        sf->active = 0;
        pthread_mutex_unlock(&shim_lock);
    }

real_close_only:
    return real_close(fd);
}

int setsockopt(int fd, int level, int optname, const void *optval,
               socklen_t optlen)
{
    shim_init();
    /* Pass through — POOL handles its own transport parameters */
    return real_setsockopt(fd, level, optname, optval, optlen);
}

int getsockopt(int fd, int level, int optname, void *optval,
               socklen_t *optlen)
{
    shim_init();
    return real_getsockopt(fd, level, optname, optval, optlen);
}

int getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
    struct pool_shim_fd *sf;

    shim_init();
    sf = get_shim(fd);

    if (sf && sf->session_idx >= 0 && addr && addrlen) {
        if (sf->addr_family == AF_INET6 &&
            !pool_addr_is_v4mapped(sf->peer_addr)) {
            if (*addrlen >= sizeof(struct sockaddr_in6)) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;
                memset(sin6, 0, sizeof(*sin6));
                sin6->sin6_family = AF_INET6;
                memcpy(&sin6->sin6_addr, sf->peer_addr, 16);
                sin6->sin6_port = htons(sf->peer_port);
                *addrlen = sizeof(struct sockaddr_in6);
                return 0;
            }
        } else if (*addrlen >= sizeof(struct sockaddr_in)) {
            struct sockaddr_in *sin = (struct sockaddr_in *)addr;
            memset(sin, 0, sizeof(*sin));
            sin->sin_family = AF_INET;
            sin->sin_addr.s_addr = htonl(
                pool_mapped_to_ipv4(sf->peer_addr));
            sin->sin_port = htons(sf->peer_port);
            *addrlen = sizeof(struct sockaddr_in);
            return 0;
        }
    }

    return real_getpeername(fd, addr, addrlen);
}

int getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
    shim_init();
    return real_getsockname(fd, addr, addrlen);
}

int shutdown(int fd, int how)
{
    struct pool_shim_fd *sf;

    shim_init();
    sf = get_shim(fd);

    if (sf) {
        int pfd, idx;
        pthread_mutex_lock(&shim_lock);
        if (!sf->active) {
            pthread_mutex_unlock(&shim_lock);
            goto real_shutdown_only;
        }
        pfd = sf->pool_fd;
        idx = sf->session_idx;
        pthread_mutex_unlock(&shim_lock);
        if (idx >= 0 && pfd >= 0) {
            uint32_t uidx = (uint32_t)idx;
            ioctl(pfd, POOL_IOC_CLOSE_SESS, &uidx);
            SHIM_LOG("shutdown POOL session %d for fd=%d", idx, fd);
        }
    }

real_shutdown_only:
    return real_shutdown(fd, how);
}

/* Constructor/destructor */
__attribute__((constructor))
static void pool_shim_ctor(void)
{
    shim_init();
}

__attribute__((destructor))
static void pool_shim_dtor(void)
{
    int i;
    for (i = 0; i < POOL_SHIM_MAX_FDS; i++) {
        if (shim_fds[i].active && shim_fds[i].pool_fd >= 0) {
            if (shim_fds[i].session_idx >= 0) {
                uint32_t idx = shim_fds[i].session_idx;
                ioctl(shim_fds[i].pool_fd, POOL_IOC_CLOSE_SESS, &idx);
            }
            real_close(shim_fds[i].pool_fd);
        }
    }
}
