/*
 * pool_bridge.c - TCP ↔ POOL bridge daemon
 *
 * Provides dual-stack operation: accepts TCP connections from legacy clients
 * and forwards them over POOL to the destination. Also accepts POOL sessions
 * and proxies them out as TCP connections.
 *
 * This enables incremental migration: deploy POOL on internal servers first,
 * bridge at the edge for TCP clients that haven't migrated yet.
 *
 * Usage:
 *   pool_bridge --tcp-listen 8080 --pool-dest 10.4.4.101 --pool-port 9253
 *   pool_bridge --pool-listen 9253 --tcp-dest 10.4.4.200 --tcp-port 80
 *   pool_bridge --dual 8080 --pool-port 9253 --dest 10.4.4.101
 *
 * Modes:
 *   TCP→POOL:  Accept TCP, forward over POOL (for migrating clients)
 *   POOL→TCP:  Accept POOL, forward over TCP (for migrating servers)
 *   DUAL:      Both directions (edge bridge)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <pthread.h>
#ifndef _WIN32
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#endif
#include <fcntl.h>
#include <limits.h>

#include "../common/pool_win_compat.h"
#include "../linux/pool.h"
#include "../common/pool_integrity.h"

/*
 * Strict port parse: digits only, in range 1..65535, no trailing junk.
 * atoi() would silently turn "99999" or "-1" into a plausible wrong port
 * and "80x" into 80. Returns 0 and sets *out on success, -1 otherwise.
 */
static int parse_port(const char *s, uint16_t *out)
{
    char *end;
    long v;

    if (!s || !*s)
        return -1;
    errno = 0;
    v = strtol(s, &end, 10);
    if (end == s || *end != '\0' || errno == ERANGE || v < 1 || v > 65535)
        return -1;
    *out = (uint16_t)v;
    return 0;
}

/* Nagle off on the bridge's TCP side, as the kernel module does on the POOL
 * side: the bridge forwards each message as it arrives, and holding a small
 * one back until the previous segment is acknowledged only adds the peer's
 * delayed-ACK time (up to ~40 ms) to every small exchange. */
static void bridge_tcp_nodelay(int fd)
{
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
}

#define BRIDGE_BUF_SIZE   POOL_MAX_PAYLOAD
#define MAX_BRIDGES       256

/*
 * The EMSGSIZE clamp in pool_to_tcp_thread() trusts this invariant: the
 * module only ever reports an out-length equal to what we asked for, and
 * that is what makes a clamped forward read initialized bytes at worst.
 * A divergence between the module's cap and BRIDGE_BUF_SIZE would silently
 * forward uninitialized pool_buf contents, so make the invariant a compile
 * error instead of a comment.
 */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(BRIDGE_BUF_SIZE >= POOL_MAX_PAYLOAD,
               "BRIDGE_BUF_SIZE must be at least POOL_MAX_PAYLOAD");
#elif defined(__GNUC__)
typedef char pool_bridge_buf_size_assert[(BRIDGE_BUF_SIZE >= POOL_MAX_PAYLOAD) ? 1 : -1]
    __attribute__((unused));
#endif

static volatile int running = 1;
static uint8_t g_pool_version = POOL_VERSION;  /* POOL protocol version for outbound connections */
static int g_max_bridges = MAX_BRIDGES;        /* configurable active bridge cap (1..MAX_BRIDGES) */

struct bridge_conn {
    volatile int active;
    volatile int closing;
    int tcp_fd;        /* TCP side socket */
    int pool_fd;       /* /dev/pool fd */
    int session_idx;   /* POOL session index */
    pthread_t thread;
    uint64_t bytes_forwarded;
};

static struct bridge_conn bridges[MAX_BRIDGES];
static pthread_mutex_t bridge_lock = PTHREAD_MUTEX_INITIALIZER;

static int pool_fd_global = -1;  /* shared /dev/pool fd for listener */

static void sighandler(int sig)
{
    (void)sig;
    running = 0;
}

static int write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t w = tcp_write(fd, buf + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

/* POOL → TCP thread (full-duplex companion to bidir_thread) */
static void *pool_to_tcp_thread(void *arg)
{
    struct bridge_conn *bc = (struct bridge_conn *)arg;
    const int session_idx = bc->session_idx;
    char *pool_buf = malloc(BRIDGE_BUF_SIZE);
    struct pool_recv_req rreq;

    if (!pool_buf) {
        bc->closing = 1;
        if (bc->tcp_fd >= 0)
            shutdown(bc->tcp_fd, SHUT_RDWR);
        return NULL;
    }
    /* Zeroed once at allocation: the module's POOL_IOC_RECV never writes
     * fewer than the bytes it reports, so every forwarded byte is
     * initialized by construction; the memset is a belt that also zeroes
     * the buffer any future out-of-band read would touch. */
    memset(pool_buf, 0, BRIDGE_BUF_SIZE);

    while (running && bc->active && !bc->closing) {
        memset(&rreq, 0, sizeof(rreq));
        rreq.session_idx = session_idx;
        rreq.channel = 0;
        rreq.len = BRIDGE_BUF_SIZE;
        rreq.data_ptr = (uint64_t)(uintptr_t)pool_buf;
        if (pool_dev_ioctl(bc->pool_fd, POOL_IOC_RECV, &rreq) < 0) {
            if (errno == ETIMEDOUT || errno == EAGAIN || errno == EINTR)
                continue;
            break;
        }
        /* The module reports EMSGSIZE by leaving the queued message's size in
         * rreq.len with the entry still at the queue head, and that size is
         * the peer's own data_len (bounded only by POOL_MAX_PAYLOAD). It is a
         * size, not a delivered length: forwarding it would read past the
         * end of pool_buf. rreq.len is therefore clamped to the buffer's size
         * before use — on the Windows build tcp_write() casts the length to
         * the int recv()/send() take, so a longer size_t would go out as a
         * wrong (possibly negative) count. With the buffer sized to the
         * largest entry the module queues (BRIDGE_BUF_SIZE ==
         * POOL_MAX_PAYLOAD), an EMSGSIZE out-length can only equal the
         * requested size: the forward then reads uninitialised bytes of
         * pool_buf — never out of bounds — and the channel still advances. */
        rreq.len = (rreq.len > BRIDGE_BUF_SIZE) ? BRIDGE_BUF_SIZE
                                                : rreq.len;
        if (rreq.len > 0) {
            if (write_all(bc->tcp_fd, pool_buf, rreq.len) < 0)
                break;
            bc->bytes_forwarded += rreq.len;
        }
    }

    free(pool_buf);
    bc->closing = 1;
    if (bc->tcp_fd >= 0)
        shutdown(bc->tcp_fd, SHUT_RDWR);
    return NULL;
}

/* Tear a connection slot down and release what it holds. Used both at the end
 * of a bridge thread and by the accept path when the thread could not be
 * started at all — in that case no thread ever ran, so the same cleanup has to
 * happen here or the slot stays "active" with a zero thread handle that
 * shutdown then joins. */
static void bridge_conn_release(struct bridge_conn *bc)
{
    if (bc->session_idx >= 0) {
        uint32_t idx = bc->session_idx;
        bc->session_idx = -1;
        pool_dev_ioctl(bc->pool_fd, POOL_IOC_CLOSE_SESS, &idx);
    }
    if (bc->tcp_fd >= 0) {
        shutdown(bc->tcp_fd, SHUT_RDWR);
        tcp_close(bc->tcp_fd);
        bc->tcp_fd = -1;
    }
    if (bc->pool_fd >= 0 && bc->pool_fd != pool_fd_global) {
        pool_dev_close(bc->pool_fd);
        bc->pool_fd = -1;
    }

    pthread_mutex_lock(&bridge_lock);
    bc->active = 0;
    pthread_mutex_unlock(&bridge_lock);
}

/* Bidirectional forwarding: TCP ↔ POOL */
static void *bidir_thread(void *arg)
{
    struct bridge_conn *bc = (struct bridge_conn *)arg;
    char *tcp_buf = malloc(BRIDGE_BUF_SIZE);
    pthread_t rx_tid;
    int rx_started = 0;
    struct pool_send_req sreq;

    if (tcp_buf && pthread_create(&rx_tid, NULL, pool_to_tcp_thread, bc) == 0)
        rx_started = 1;
    else
        bc->closing = 1;

    while (running && bc->active && !bc->closing && tcp_buf) {
        struct pollfd pfd = { .fd = bc->tcp_fd, .events = POLLIN };
        int ret = poll(&pfd, 1, 200);
        if (ret < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (ret == 0)
            continue;
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = tcp_read(bc->tcp_fd, tcp_buf, BRIDGE_BUF_SIZE);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;

            memset(&sreq, 0, sizeof(sreq));
            sreq.session_idx = bc->session_idx;
            sreq.channel = 0;
            sreq.len = (uint32_t)n;
            sreq.data_ptr = (uint64_t)(uintptr_t)tcp_buf;
            /* Spec 14.1: the send waits for the peer's credit. Running out
             * of it means the POOL side is slow, not gone, so keep waiting
             * while the connection lives, as a TCP send would. */
            {
                int sret;
                do {
                    sret = pool_dev_ioctl(bc->pool_fd, POOL_IOC_SEND, &sreq);
                } while (sret < 0 && (errno == ETIMEDOUT || errno == EINTR) &&
                         running && bc->active && !bc->closing);
                if (sret < 0)
                    break;
            }
            bc->bytes_forwarded += (uint64_t)n;
        }
    }

    free(tcp_buf);
    bc->closing = 1;
    if (rx_started)
        pthread_join(rx_tid, NULL);

    bridge_conn_release(bc);
    return NULL;
}

static struct bridge_conn *alloc_bridge(void)
{
    int i;
    pthread_mutex_lock(&bridge_lock);
    for (i = 0; i < g_max_bridges; i++) {
        if (!bridges[i].active) {
            memset(&bridges[i], 0, sizeof(bridges[i]));
            bridges[i].active = 1;
            bridges[i].tcp_fd = -1;
            bridges[i].session_idx = -1;
            pthread_mutex_unlock(&bridge_lock);
            return &bridges[i];
        }
    }
    pthread_mutex_unlock(&bridge_lock);
    return NULL;
}

/* TCP→POOL mode: accept TCP, connect POOL, bridge bidirectionally */
static int run_tcp_to_pool(uint16_t tcp_port,
                           const struct sockaddr_storage *pool_dest,
                           uint16_t pool_port)
{
    int listen_fd, client_fd, opt = 1, v6only = 0;
    struct sockaddr_in6 addr6;
    struct sockaddr_storage client_addr;
    socklen_t clen;
    char dest_str[INET6_ADDRSTRLEN];

    /* Format destination for logging */
    if (pool_dest->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)pool_dest;
        inet_ntop(AF_INET6, &s6->sin6_addr, dest_str, sizeof(dest_str));
    } else {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)pool_dest;
        inet_ntop(AF_INET, &s4->sin_addr, dest_str, sizeof(dest_str));
    }

    /* Dual-stack TCP listener */
    listen_fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (listen_fd < 0) { perror("socket"); return 1; }

    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    setsockopt(listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof(v6only));

    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = in6addr_any;
    addr6.sin6_port = htons(tcp_port);

    if (bind(listen_fd, (struct sockaddr *)&addr6, sizeof(addr6)) < 0) {
        perror("bind"); tcp_close(listen_fd); return 1;
    }
    if (listen(listen_fd, 64) < 0) {
        perror("listen"); tcp_close(listen_fd); return 1;
    }

    printf("pool_bridge: TCP:%d → POOL:%s:%d\n", tcp_port, dest_str, pool_port);

    while (running) {
        struct bridge_conn *bc;
        struct pool_connect_req creq;
        int ret;

        clen = sizeof(client_addr);
        client_fd = accept(listen_fd, (struct sockaddr *)&client_addr, &clen);
        if (client_fd < 0) continue;
        bridge_tcp_nodelay(client_fd);

        bc = alloc_bridge();
        if (!bc) {
            fprintf(stderr, "pool_bridge: connection limit reached (%d/%d)\n",
                    g_max_bridges, g_max_bridges);
            tcp_close(client_fd);
            continue;
        }

        bc->tcp_fd = client_fd;
        bc->pool_fd = pool_dev_open();
        if (bc->pool_fd < 0) {
            fprintf(stderr, "Cannot open /dev/pool\n");
            tcp_close(client_fd);
            bc->active = 0;
            continue;
        }

        /* Connect to POOL peer */
        memset(&creq, 0, sizeof(creq));
        if (pool_dest->ss_family == AF_INET6) {
            const struct sockaddr_in6 *s6 =
                (const struct sockaddr_in6 *)pool_dest;
            memcpy(creq.peer_addr, &s6->sin6_addr, 16);
            creq.addr_family = AF_INET6;
        } else {
            const struct sockaddr_in *s4 =
                (const struct sockaddr_in *)pool_dest;
            pool_ipv4_to_mapped(ntohl(s4->sin_addr.s_addr), creq.peer_addr);
            creq.addr_family = AF_INET;
        }
        creq.peer_port = pool_port;
        creq.pool_version = g_pool_version;

        ret = pool_dev_ioctl(bc->pool_fd, POOL_IOC_CONNECT, &creq);
        if (ret < 0) {
            /* Name the errno. This line used to print a constant, so CI could
             * say "POOL connect failed" 225 times without ever saying why,
             * and the reason (the module's 64-slot session table, doubled by
             * the loopback topology) took three runs to find. :341-343 and
             * :490-492 already do this for pthread_create; the connect gate
             * was the one drop path that stayed silent. */
            fprintf(stderr, "POOL connect failed: %s\n", strerror(errno));
            tcp_close(client_fd);
            pool_dev_close(bc->pool_fd);
            bc->active = 0;
            continue;
        }
        bc->session_idx = ret;

        printf("  bridge: TCP client → POOL session %d\n", ret);
        fflush(stdout);     /* as on the pool2tcp path: readable while running */
        /* The slot is already active, so a failure here would leave an
         * "active" slot with no thread whose handle is 0 for shutdown to
         * join. Run the body here instead: it tears the connection down and
         * clears `active` on the way out. */
        if (pthread_create(&bc->thread, NULL, bidir_thread, bc) != 0) {
            fprintf(stderr, "pool_bridge: cannot start bridge thread: %s\n",
                    strerror(errno));
            bidir_thread(bc);
        }
    }

    /* Clean shutdown: join all active bridge threads */
    running = 0;
    {
        pthread_t threads_to_join[MAX_BRIDGES];
        int join_count = 0, idx;

        pthread_mutex_lock(&bridge_lock);
        for (idx = 0; idx < MAX_BRIDGES; idx++) {
            if (bridges[idx].active) {
                bridges[idx].active = 0;
                threads_to_join[join_count++] = bridges[idx].thread;
            }
        }
        pthread_mutex_unlock(&bridge_lock);

        for (idx = 0; idx < join_count; idx++)
            pthread_join(threads_to_join[idx], NULL);
    }

    tcp_close(listen_fd);
    return 0;
}

/* POOL→TCP mode: accept POOL sessions, forward to TCP destination */
static int run_pool_to_tcp(uint16_t pool_port,
                           const struct sockaddr_storage *tcp_dest,
                           uint16_t tcp_port)
{
    uint16_t port = pool_port;
    char dest_str[INET6_ADDRSTRLEN];

    if (tcp_dest->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)tcp_dest;
        inet_ntop(AF_INET6, &s6->sin6_addr, dest_str, sizeof(dest_str));
    } else {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)tcp_dest;
        inet_ntop(AF_INET, &s4->sin_addr, dest_str, sizeof(dest_str));
    }

    pool_fd_global = pool_dev_open();
    if (pool_fd_global < 0) { perror("/dev/pool"); return 1; }

    if (pool_dev_ioctl(pool_fd_global, POOL_IOC_LISTEN, &port) < 0) {
        perror("POOL listen"); pool_dev_close(pool_fd_global); return 1;
    }

    printf("pool_bridge: POOL:%d → TCP:%s:%d\n",
           pool_port, dest_str, tcp_port);

    /* Poll for new POOL sessions, bridge to TCP */
    while (running) {
        struct pool_session_list list;
        struct pool_session_info infos[POOL_MAX_SESSIONS];
        uint32_t i;

        memset(&list, 0, sizeof(list));
        list.max_sessions = POOL_MAX_SESSIONS;
        list.info_ptr = (uint64_t)(uintptr_t)infos;
        pool_dev_ioctl(pool_fd_global, POOL_IOC_SESSIONS, &list);

        /* infos[] is sized by POOL_MAX_SESSIONS; bound the count independently so
         * a bogus list.count cannot walk off the end of the array (the same
         * clamp vault/pool_vault.c applies). */
        if (list.count > POOL_MAX_SESSIONS)
            list.count = POOL_MAX_SESSIONS;

        for (i = 0; i < list.count; i++) {
            int found = 0, j;
            struct bridge_conn *bc;

            if (infos[i].state != POOL_STATE_ESTABLISHED) continue;

            /* Hold lock across check + allocate to prevent TOCTOU race */
            pthread_mutex_lock(&bridge_lock);

            /* Check if we already have a bridge for this session */
            for (j = 0; j < g_max_bridges; j++) {
                if (bridges[j].active &&
                    bridges[j].session_idx == (int)infos[i].index) {
                    found = 1;
                    break;
                }
            }
            if (found) {
                pthread_mutex_unlock(&bridge_lock);
                continue;
            }

            /* Allocate a bridge slot while still holding the lock */
            bc = NULL;
            for (j = 0; j < g_max_bridges; j++) {
                if (!bridges[j].active) {
                    memset(&bridges[j], 0, sizeof(bridges[j]));
                    bridges[j].active = 1;
                    bc = &bridges[j];
                    break;
                }
            }
            pthread_mutex_unlock(&bridge_lock);

            if (!bc) {
                fprintf(stderr, "pool_bridge: connection limit reached (%d/%d)\n",
                        g_max_bridges, g_max_bridges);
                continue;
            }

            bc->pool_fd = pool_fd_global;
            bc->session_idx = infos[i].index;

            /* Connect to TCP dest */
            bc->tcp_fd = socket(tcp_dest->ss_family, SOCK_STREAM, 0);
            if (bc->tcp_fd < 0) { bc->active = 0; continue; }
            bridge_tcp_nodelay(bc->tcp_fd);

            if (tcp_dest->ss_family == AF_INET6) {
                struct sockaddr_in6 dest6;
                const struct sockaddr_in6 *s6 =
                    (const struct sockaddr_in6 *)tcp_dest;
                memset(&dest6, 0, sizeof(dest6));
                dest6.sin6_family = AF_INET6;
                memcpy(&dest6.sin6_addr, &s6->sin6_addr, 16);
                dest6.sin6_port = htons(tcp_port);
                if (connect(bc->tcp_fd, (struct sockaddr *)&dest6,
                            sizeof(dest6)) < 0) {
                    tcp_close(bc->tcp_fd);
                    bc->active = 0;
                    continue;
                }
            } else {
                struct sockaddr_in dest4;
                const struct sockaddr_in *s4 =
                    (const struct sockaddr_in *)tcp_dest;
                memset(&dest4, 0, sizeof(dest4));
                dest4.sin_family = AF_INET;
                dest4.sin_addr = s4->sin_addr;
                dest4.sin_port = htons(tcp_port);
                if (connect(bc->tcp_fd, (struct sockaddr *)&dest4,
                            sizeof(dest4)) < 0) {
                    tcp_close(bc->tcp_fd);
                    bc->active = 0;
                    continue;
                }
            }

            printf("  bridge: POOL session %d → TCP %s:%d\n",
                   bc->session_idx, dest_str, tcp_port);
            /* The harness counts these lines while the bridge is still
               running, and msvcrt does not flush at the newline the way
               glibc does, so the flush is explicit rather than left to
               setvbuf's mode. */
            fflush(stdout);
            /* Same as the TCP→POOL path: an unstarted thread must not leave an
             * active slot behind with a zero handle to join. */
            if (pthread_create(&bc->thread, NULL, bidir_thread, bc) != 0) {
                fprintf(stderr, "pool_bridge: cannot start bridge thread: %s\n",
                        strerror(errno));
                bidir_thread(bc);
            }
        }

        usleep(100000); /* 100ms poll interval */
    }

    /* Clean shutdown: join all active bridge threads */
    {
        pthread_t threads_to_join[MAX_BRIDGES];
        int join_count = 0, idx;

        pthread_mutex_lock(&bridge_lock);
        for (idx = 0; idx < MAX_BRIDGES; idx++) {
            if (bridges[idx].active) {
                bridges[idx].active = 0;
                threads_to_join[join_count++] = bridges[idx].thread;
            }
        }
        pthread_mutex_unlock(&bridge_lock);

        for (idx = 0; idx < join_count; idx++)
            pthread_join(threads_to_join[idx], NULL);
    }

    pool_dev_ioctl(pool_fd_global, POOL_IOC_STOP);
    pool_dev_close(pool_fd_global);
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
        "pool_bridge - TCP ↔ POOL protocol bridge\n\n"
        "Modes:\n"
        "  pool_bridge tcp2pool <tcp_port> <pool_dest> [pool_port] [--pool-version N]\n"
        "    Accept TCP on <tcp_port>, forward over POOL to <pool_dest>\n\n"
        "  pool_bridge pool2tcp <pool_port> <tcp_dest> <tcp_port>\n"
        "    Accept POOL on <pool_port>, forward to TCP <tcp_dest>:<tcp_port>\n\n"
        "Options:\n"
        "  --pool-version N   POOL protocol version for outbound connections (default: 4)\n"
        "                     4 = v4 (X25519 + ChaCha20-Poly1305, Ed25519 node identity,\n"
        "                         receive credit)\n"
        "  3 = v3 (X25519 + ML-KEM-768; the peer must hold a KEM key)\n"
        "  --max-bridges N    Maximum concurrent bridge connections (1..256, default: 256)\n\n"
        "Addresses can be IPv4 (10.4.4.101) or IPv6 (::1, [2001:db8::1])\n\n"
        "Examples:\n"
        "  pool_bridge tcp2pool 8080 10.4.4.101 9253\n"
        "  pool_bridge tcp2pool 8080 ::1 9253 --pool-version 4\n"
        "Both modes need this node's identity loaded (poolctl identity load).\n"
        "  pool_bridge pool2tcp 9253 127.0.0.1 80\n");
}

/* Resolve an address string (IPv4, IPv6, or hostname) */
static int resolve_addr(const char *host, struct sockaddr_storage *out)
{
    struct addrinfo hints, *res;
    int ret;
    char clean[INET6_ADDRSTRLEN + 1];
    const char *h = host;

    /* Strip brackets from [IPv6] notation */
    if (h[0] == '[') {
        size_t len = strlen(h);
        if (len > 2 && h[len - 1] == ']') {
            /* clean[] is only as large as the widest address a numeric host
             * can be, and the resolution below deliberately retries without
             * AI_NUMERICHOST, so `h` here can be an arbitrary name. Copy the
             * inside of the brackets only while it fits and reject the rest:
             * a bracketed host longer than the buffer is not something this
             * function can address, and truncating it would hand getaddrinfo()
             * a name that silently means something else. */
            if (len - 2 >= sizeof(clean)) {
                fprintf(stderr, "Cannot resolve '%s': host is longer than "
                                "%zu characters\n", host, sizeof(clean) - 1);
                return -1;
            }
            memcpy(clean, h + 1, len - 2);
            clean[len - 2] = '\0';
            h = clean;
        }
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST;

    ret = getaddrinfo(h, NULL, &hints, &res);
    if (ret != 0) {
        /* Try without AI_NUMERICHOST for hostname resolution */
        hints.ai_flags = 0;
        ret = getaddrinfo(h, NULL, &hints, &res);
        if (ret != 0) {
            fprintf(stderr, "Cannot resolve '%s': %s\n",
                    host, gai_strerror(ret));
            return -1;
        }
    }

    /* `out` is a caller sockaddr_storage; bound the copy against its real
     * size so a resolver reporting a longer address than the destination
     * can hold cannot overflow it. */
    if (res->ai_addrlen > sizeof(*out)) {
        freeaddrinfo(res);
        return -1;
    }
    memcpy(out, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    return 0;
}

int main(int argc, char **argv)
{
    struct sockaddr_storage dest_addr;
    int i;

    /* T8/RT-U02: the bridge handles plaintext between decrypt and
     * re-encrypt, so a replaced binary is a full confidentiality loss.
     * Hash ourselves, report it, and refuse to run on mismatch. argv[0]
     * locates the sidecar pin (pool_bridge.sha256); the executable is hashed
     * through /proc/self/exe. */
    if (pool_integrity_selfcheck_ex("pool_bridge", argv[0]) < 0)
        return 1;

    /* Line-buffer stdout, so the BDD suite can read the bridge's log while
     * the bridge is still running. The harness tees the bridge's output
     * through a pipe (bridge_steps.go's io.MultiWriter), and a pipe is not
     * a tty, so stdio fully buffers it: the bridge sat on its own
     * "POOL session N" lines until 4 KiB had accumulated or it exited. A
     * run whose step then timed out logged nothing at all, and CI had to
     * guess whether the sessions had bridged.
     *
     * _IOLBF alone is enough on glibc, which flushes at the newline. msvcrt
     * does not, and the Windows release build links this same file, so the
     * per-line flush is what makes the behaviour the same on both. It costs
     * one syscall per line, and the bridge prints one line per session and
     * per event rather than per byte. */
    setvbuf(stdout, NULL, _IOLBF, 0);

    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);

    /* Parse --pool-version N before positional argument dispatch */
    for (i = 1; i < argc - 1; i++) {
        if (strcmp(argv[i], "--pool-version") == 0) {
            long v = atol(argv[i + 1]);
            /* One fixed suite per version; the bridge picks, the
             * endpoints never negotiate. Versions 1 and 2 are no longer
             * spoken. */
            if (v != POOL_VERSION && v != POOL_VERSION_PQC) {
                fprintf(stderr,
                        "pool_bridge: --pool-version must be %d or %d\n",
                        POOL_VERSION, POOL_VERSION_PQC);
                return 1;
            }
            g_pool_version = (uint8_t)v;
            if (g_pool_version == POOL_VERSION_PQC)
                fprintf(stderr,
                        "pool_bridge: requesting POOL v3 (PQC: X25519 + "
                        "ML-KEM-768) for outbound connections; a module that "
                        "loaded no KEM key refuses the connect\n");
            i++;
        } else if (strcmp(argv[i], "--max-bridges") == 0) {
            long m = atol(argv[i + 1]);
            if (m < 1 || m > MAX_BRIDGES) {
                fprintf(stderr, "pool_bridge: --max-bridges must be 1..%d\n",
                        MAX_BRIDGES);
                return 1;
            }
            g_max_bridges = (int)m;
            i++;
        }
    }

    if (argc < 4) { usage(); return 1; }

    if (strcmp(argv[1], "tcp2pool") == 0) {
        uint16_t tcp_port, pool_port;
        if (parse_port(argv[2], &tcp_port) < 0) {
            fprintf(stderr, "pool_bridge: tcp_port must be 1..65535, not \"%s\"\n",
                    argv[2]);
            return 1;
        }
        if (argc > 4 && argv[4][0] != '-') {
            if (parse_port(argv[4], &pool_port) < 0) {
                fprintf(stderr, "pool_bridge: pool_port must be 1..65535, not \"%s\"\n",
                        argv[4]);
                return 1;
            }
        } else {
            pool_port = POOL_LISTEN_PORT;
        }
        if (resolve_addr(argv[3], &dest_addr) < 0) return 1;
        return run_tcp_to_pool(tcp_port, &dest_addr, pool_port);
    }
    else if (strcmp(argv[1], "pool2tcp") == 0) {
        uint16_t pool_port, tcp_port;
        /* tcp_port has no sensible default — unlike tcp2pool's pool_port,
         * which falls back to the module's listen port, this is the port of an
         * arbitrary TCP service. `if (argc < 4)` above only proved argv[3] is
         * there, so argv[4] was read off the end of the array and handed to
         * atoi(); an omitted TCP port is a usage error, not a guess. */
        if (argc < 5) {
            fprintf(stderr, "pool_bridge: pool2tcp needs a tcp_port "
                            "(pool_bridge pool2tcp <pool_port> <tcp_dest> "
                            "<tcp_port>)\n");
            usage();
            return 1;
        }
        if (parse_port(argv[2], &pool_port) < 0) {
            fprintf(stderr, "pool_bridge: pool_port must be 1..65535, not \"%s\"\n",
                    argv[2]);
            return 1;
        }
        if (parse_port(argv[4], &tcp_port) < 0) {
            fprintf(stderr, "pool_bridge: tcp_port must be 1..65535, not \"%s\"\n",
                    argv[4]);
            return 1;
        }
        if (resolve_addr(argv[3], &dest_addr) < 0) return 1;
        return run_pool_to_tcp(pool_port, &dest_addr, tcp_port);
    }
    else {
        usage();
        return 1;
    }
}
