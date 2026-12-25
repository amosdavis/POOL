/*
 * poolctl.c - POOL Protocol command-line control tool
 *
 * Usage:
 *   poolctl identity ...         - Create, show, rotate, load this node's identity
 *   poolctl listen <port> [--ephemeral] [--allowlist] - Start listening
 *   poolctl connect <ip> <port> <address|any> [--tcp|--raw] - Connect to a
 *                                  remote POOL node that proves <address>
 *   poolctl status               - Show driver, interception, and session status
 *   poolctl sessions             - List active sessions
 *   poolctl send <idx> <data>    - Send data on session
 *   poolctl close <idx>          - Close a session
 *   poolctl stop                 - Stop listener
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <unistd.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#endif
#include <sys/stat.h>

#include "../common/pool_win_compat.h"
#include "pool.h"
#include "../common/pool_integrity.h"
#include "../common/pool_ident.h"
#include "../common/pool_ed25519.h"

static int pool_fd = -1;

static int hex_decode(const char *s, uint8_t *out, size_t n);

static int open_pool(void)
{
    pool_fd = pool_dev_open();
    if (pool_fd < 0) {
        perror("open /dev/pool");
        return -1;
    }
    return 0;
}

/* ---- Numeric arguments ----
 *
 * Both ports and session slots were read with `atoi()` and cast to their
 * narrow target, which bounds nothing and reports nothing: "70000" wrapped to
 * 4464, "abc" and "-1" both became 0, and none of them said so.
 *
 * Out of range is an error rather than a clamp. A clamp is wrong in the
 * direction that matters — `poolctl listen 70000` would come up on 4464 and
 * look healthy while the peer dialled 70000 and was refused.
 *
 * An empty argument is rejected too. strtoul("") consumes nothing, so endptr
 * comes back at the start of the string and *end alone cannot tell that apart
 * from a value; requiring a digit first also keeps `poolctl listen ""` an
 * error rather than a listener on a port nobody named.
 *
 * `what` names the argument in the complaint; the helpers do not know which
 * one they were handed. Returns 0 and stores the value, or -1 with the message
 * already on stderr.
 */
static int parse_port(const char *s, const char *what, uint16_t *out)
{
    char *end;
    unsigned long v;

    if (!*s) {
        fprintf(stderr, "%s is empty; expected a port 0..65535\n", what);
        return -1;
    }
    errno = 0;
    v = strtoul(s, &end, 10);
    if (end == s) {
        fprintf(stderr, "%s must be a port 0..65535, not \"%s\"\n", what, s);
        return -1;
    }
    if (*end != '\0') {
        fprintf(stderr, "%s has trailing junk: \"%s\"\n", what, s);
        return -1;
    }
    if (errno == ERANGE || v > 65535UL) {
        fprintf(stderr, "%s must be 0..65535, not \"%s\"\n", what, s);
        return -1;
    }
    *out = (uint16_t)v;
    return 0;
}

/*
 * A session slot. The module already refuses session_idx >= POOL_MAX_SESSIONS
 * (pool_main.c), so "999" never indexed out of bounds — `poolctl send 999 x`
 * failed in the kernel with EINVAL and said so. The cost of atoi() is the
 * arguments that do NOT fail: "abc" became 0, and that one *acted*.
 * `poolctl close abc` closed session 0 and printed "Session 0 closed" — a
 * success nobody asked for, from a command that named no session. So this is
 * not about the bound the kernel has; it is about the values that parse to
 * something valid and wrong.
 *
 * Accepts non-negative decimal digits below POOL_MAX_SESSIONS and nothing
 * else, so every argument that worked before works exactly as before.
 */
static int parse_idx(const char *s, uint32_t *out)
{
    char *end;
    unsigned long v;

    if (!*s) {
        fprintf(stderr, "session index is empty; expected 0..%d\n",
                POOL_MAX_SESSIONS - 1);
        return -1;
    }
    errno = 0;
    v = strtoul(s, &end, 10);
    if (end == s || *end != '\0') {
        fprintf(stderr, "session index must be 0..%d, not \"%s\"\n",
                POOL_MAX_SESSIONS - 1, s);
        return -1;
    }
    if (errno == ERANGE || v >= (unsigned long)POOL_MAX_SESSIONS) {
        fprintf(stderr, "session index must be 0..%d, not \"%s\"\n",
                POOL_MAX_SESSIONS - 1, s);
        return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

/* A strict base-10 uint64 argument for `identity new` (--org/--segment):
 * digits, nothing after them, in range. Base 0 would also read "0x10" as 16
 * and "010" as 8, and a NULL endptr reads "12x" as 12 and "" as 0 -- the
 * operator would mint an address whose org/segment fields differ from what
 * was typed, silently. Same shape as parse_port/parse_idx, so every numeric
 * argument in this tool is parsed the same way. `what` names the argument in
 * the complaint. */
static int parse_u64(const char *s, const char *what, uint64_t *out)
{
    char *end;
    unsigned long long v;

    if (!*s) {
        fprintf(stderr, "%s is empty; expected a number 0..18446744073709551615\n",
                what);
        return -1;
    }
    errno = 0;
    v = strtoull(s, &end, 10);
    if (end == s || *end != '\0') {
        fprintf(stderr, "%s must be a number 0..18446744073709551615, not \"%s\"\n",
                what, s);
        return -1;
    }
    if (errno == ERANGE) {
        fprintf(stderr, "%s is out of range: \"%s\"\n", what, s);
        return -1;
    }
    *out = (uint64_t)v;
    return 0;
}

static void cmd_listen(int argc, char **argv)
{
    /* Initialised, not merely "about to be assigned": parse_port writes
     * through a pointer, which no compiler is obliged to prove it does on the
     * zero-return path, and these tools build with -Werror. */
    uint16_t port = 0;
    struct pool_listen_req lreq;
    int i, rc;

    if (argc < 3) {
        fprintf(stderr, "Usage: poolctl listen <port> [--ephemeral] [--allowlist]\n");
        return;
    }
    if (parse_port(argv[2], "port", &port) < 0)
        return;
    memset(&lreq, 0, sizeof(lreq));
    lreq.port = port;
    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--ephemeral") == 0) {
            lreq.flags |= POOL_LISTEN_EPHEMERAL;
        } else if (strcmp(argv[i], "--allowlist") == 0) {
            lreq.flags |= POOL_LISTEN_ALLOWLIST;
        } else {
            fprintf(stderr, "Unknown listen option: %s\n", argv[i]);
            return;
        }
    }
    /* This command exits at once, so an operator's listener is made the
     * node's, to last until 'poolctl stop'. Anyone else's closes with
     * this command, which only shows the port could be had. */
    lreq.flags |= POOL_LISTEN_PERSIST;
    rc = pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN_EX, &lreq);
    if (rc < 0 && errno == EPERM) {
        lreq.flags &= (uint8_t)~POOL_LISTEN_PERSIST;
        rc = pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN_EX, &lreq);
        if (rc == 0)
            fprintf(stderr, "Not an operator: this listener closes when "
                            "poolctl exits\n");
    }
    if (rc < 0) {
        int e = errno;

        perror("POOL_IOC_LISTEN_EX");
        if (e == ENOKEY)
            fprintf(stderr, "No identity loaded: run 'poolctl identity load' "
                            "(or 'poolctl identity new' first)\n");
        else if (e == EADDRINUSE)
            fprintf(stderr, "Another program listens on port %d\n", port);
        else if (e == EACCES)
            fprintf(stderr, "Ports below 1024 need CAP_NET_BIND_SERVICE\n");
        else if (e == EDQUOT)
            fprintf(stderr, "This user holds as many listeners as it may\n");
        else if (e == ENOSPC)
            fprintf(stderr, "Every listener slot (%d) is taken\n",
                    POOL_MAX_LISTENERS);
    } else {
        printf("Listening on port %d (IP protocol %d and TCP; admitting %s%s)\n",
               port, POOL_IP_PROTO,
               (lreq.flags & POOL_LISTEN_EPHEMERAL) ? "node and ephemeral clients"
                                                    : "node clients",
               (lreq.flags & POOL_LISTEN_ALLOWLIST) ? " on the allowlist" : "");
    }
}

/* poolctl peers add|remove <pool-address> | clear: the listener's allowlist */
static void cmd_peers(int argc, char **argv)
{
    struct pool_peers_req preq;
    const char *op = argc > 2 ? argv[2] : "";

    memset(&preq, 0, sizeof(preq));
    if (strcmp(op, "add") == 0 || strcmp(op, "remove") == 0) {
        if (argc < 4 || hex_decode(argv[3], preq.addr, POOL_ADDR_SIZE) < 0) {
            fprintf(stderr, "Usage: poolctl peers %s <pool-address (64 hex digits)>\n", op);
            return;
        }
        preq.op = op[0] == 'a' ? POOL_PEERS_ADD : POOL_PEERS_REMOVE;
    } else if (strcmp(op, "clear") == 0) {
        preq.op = POOL_PEERS_CLEAR;
    } else {
        fprintf(stderr, "Usage: poolctl peers add|remove <pool-address> | clear\n");
        return;
    }
    if (pool_dev_ioctl(pool_fd, POOL_IOC_PEERS, &preq) < 0) {
        perror("POOL_IOC_PEERS");
        if (errno == ENOSPC)
            fprintf(stderr, "The allowlist is full (%d addresses)\n", POOL_PEERS_MAX);
    }
}

static void cmd_connect(int argc, char **argv)
{
    struct pool_connect_req req;
    struct addrinfo hints, *res;
    uint16_t port = 0;
    int ret, i;

    if (argc < 4) {
        fprintf(stderr, "Usage: poolctl connect <ip|host> <port> <pool-address|any> [--tcp|--raw]\n");
        return;
    }
    /* Before resolving the host: a bad port should cost nothing, and after the
     * resolution the same "70000" that wrapped to 4464 would already have paid
     * for a DNS lookup it was going to fail on anyway. */
    if (parse_port(argv[3], "port", &port) < 0)
        return;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(argv[2], NULL, &hints, &res) != 0) {
        fprintf(stderr, "Cannot resolve: %s\n", argv[2]);
        return;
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
    req.peer_port = port;
    freeaddrinfo(res);
    /* The POOL address the server must prove (64 hex digits), or "any" to
     * accept whichever identity it proves and check it afterwards with
     * 'poolctl sessions'. Without either the module refuses the connect:
     * mutual authentication means knowing who the other end must be. */
    for (i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--tcp") == 0) {
            req.flags |= POOL_CONNECT_TCP;
        } else if (strcmp(argv[i], "--raw") == 0) {
            req.flags |= POOL_CONNECT_RAW;
        } else if (strcmp(argv[i], "any") == 0) {
            req.flags |= POOL_CONNECT_ANY_PEER;
        } else if (hex_decode(argv[i], req.expect_addr, POOL_ADDR_SIZE) < 0) {
            fprintf(stderr, "pool-address must be 64 hex digits (or 'any')\n");
            return;
        }
    }

    /* An operator's session outlives this command, for the next poolctl
     * to drive by index; anyone else's closes when poolctl exits */
    req.flags |= POOL_CONNECT_PERSIST;
    ret = pool_dev_ioctl(pool_fd, POOL_IOC_CONNECT, &req);
    if (ret < 0 && errno == EPERM) {
        req.flags &= (uint8_t)~POOL_CONNECT_PERSIST;
        ret = pool_dev_ioctl(pool_fd, POOL_IOC_CONNECT, &req);
    }
    if (ret < 0) {
        perror("POOL_IOC_CONNECT");
        if (errno == ENOKEY)
            fprintf(stderr, "No identity loaded: run 'poolctl identity load'\n");
        else if (errno == EDESTADDRREQ)
            fprintf(stderr, "Name the server's POOL address, or 'any' to accept "
                            "whichever identity it proves\n");
        else if (errno == EACCES)
            fprintf(stderr, "The peer did not prove %s\n",
                    (req.flags & POOL_CONNECT_ANY_PEER) ? "an identity"
                                                        : "that address");
        else if (errno == ECONNREFUSED)
            fprintf(stderr, "Nothing listens on service %u there\n", port);
        else if (errno == EDQUOT)
            fprintf(stderr, "This user holds as many sessions as it may\n");
    } else {
        printf("Connected, session index: %d\n", ret);
    }
}

static void cmd_sessions(void)
{
    struct pool_session_list list;
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    uint32_t i;
    int j;
    static const char *state_names[] = {
        "IDLE", "INIT_SENT", "CHALLENGED", "ESTABLISHED", "REKEYING", "CLOSING"
    };

    memset(&list, 0, sizeof(list));
    list.max_sessions = POOL_MAX_SESSIONS;
    list.info_ptr = (uint64_t)(uintptr_t)infos;
    list.info_size = sizeof(infos[0]);

    if (pool_dev_ioctl(pool_fd, POOL_IOC_SESSIONS, &list) < 0) {
        perror("POOL_IOC_SESSIONS");
        return;
    }

    printf("Active sessions: %u\n", list.count);
    printf("%-4s %-40s %-6s %-12s %-12s %-12s %-10s %-5s %-4s %-6s %s\n",
           "IDX", "PEER", "PORT", "STATE", "SENT", "RECV", "RTT(us)",
           "VIA", "ROLE", "SVC", "PEER-ID");
    /* MISC-09: `list.count` is peer/module-supplied, so bound the loop by the
     * size of `infos` as well — pool_test.c already does. */
    for (i = 0; i < list.count && i < POOL_MAX_SESSIONS; i++) {
        struct pool_session_info *s = &infos[i];
        char addr_str[INET6_ADDRSTRLEN];
        if (pool_addr_is_v4mapped(s->peer_addr)) {
            uint32_t ip4 = pool_mapped_to_ipv4(s->peer_addr);
            uint32_t nip = htonl(ip4);
            inet_ntop(AF_INET, &nip, addr_str, sizeof(addr_str));
        } else {
            inet_ntop(AF_INET6, s->peer_addr, addr_str, sizeof(addr_str));
        }
        printf("%-4u %-40s %-6u %-12s %-12llu %-12llu %-10llu %-5s %-4s %-6u ",
               s->index, addr_str, s->peer_port,
               (s->state < 6) ? state_names[s->state] : "?",
               (unsigned long long)s->bytes_sent,
               (unsigned long long)s->bytes_recv,
               (unsigned long long)(s->telemetry.rtt_ns / 1000),
               s->transport == POOL_TRANSPORT_RAW ? "ip253" : "tcp",
               s->role == POOL_ROLE_INITIATOR ? "out" : "in",
               s->service_port);
        /* the identity the handshake proved: what to trust, not peer_addr */
        for (j = 0; j < POOL_ADDR_SIZE; j++)
            printf("%02x", s->peer_node_addr[j]);
        /* the address type byte says which kind of identity was proved */
        printf(s->peer_node_addr[0] == POOL_ADDR_TYPE_NODE ? " (node, event %llu)\n"
                                                           : " (ephemeral)\n",
               (unsigned long long)s->peer_kel_sn);
    }
}

static void cmd_status(void)
{
    struct pool_session_list list;
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    int sessions_ok = 0;

    memset(&list, 0, sizeof(list));
    list.max_sessions = POOL_MAX_SESSIONS;
    list.info_ptr = (uint64_t)(uintptr_t)infos;
    list.info_size = sizeof(infos[0]);
    if (pool_dev_ioctl(pool_fd, POOL_IOC_SESSIONS, &list) == 0)
        sessions_ok = 1;

#ifdef _WIN32
    {
        struct pool_win_intercept ir;
        int rc = pool_win_get_intercept(pool_fd, &ir);

        if (rc == 0) {
            static const char *const mode_names[] = {
                "off", "ports-only", "any-port"
            };
            static const char *const wfp_names[] = {
                "off", "wait-bfe", "active", "failed"
            };
            uint32_t i, pc = ir.port_count;

            if (pc > POOL_INTERCEPT_MAX_PORTS)
                pc = POOL_INTERCEPT_MAX_PORTS;
            printf("Driver: pool.sys (\\\\.\\POOL)\n");
            printf("Intercept mode: %s (%u)\n",
                   ir.enabled < 3 ? mode_names[ir.enabled] : "unknown",
                   ir.enabled);
            printf("WFP state: %s (%u)\n",
                   ir.wfp_state < 4 ? wfp_names[ir.wfp_state] : "unknown",
                   ir.wfp_state);
            printf("Strict ports:");
            if (pc == 0) {
                printf(" (none)");
            } else {
                for (i = 0; i < pc; i++)
                    printf(" %u", ir.ports[i]);
            }
            printf("\n");
            printf("Intercepted flows: active=%u, total=%llu, failed=%llu\n",
                   ir.flows_active,
                   (unsigned long long)ir.flows_total,
                   (unsigned long long)ir.flows_failed);
            if (ir.result < 0)
                printf("Last intercept error: %d\n", ir.result);
        } else if (rc > 0) {
            printf("Backend: POOLProtocol service (\\\\.\\pipe\\pool_control)\n");
            printf("Kernel interception: run as Administrator to query \\\\.\\POOL\n");
        } else {
            printf("Driver: pool.sys (\\\\.\\POOL)\n");
            printf("IOCTL_POOL_INTERCEPT failed: %s\n", strerror(errno));
        }
        if (sessions_ok)
            printf("Direct sessions: %u\n", list.count);
        else
            perror("POOL_IOC_SESSIONS");
    }
#else
    printf("Device: /dev/pool\n");
    if (sessions_ok)
        printf("Active sessions: %u\n", list.count);
    else
        perror("POOL_IOC_SESSIONS");
#endif
}

static void cmd_send(int argc, char **argv)
{
    struct pool_send_req req;

    memset(&req, 0, sizeof(req));
    if (argc < 4) {
        fprintf(stderr, "Usage: poolctl send <session_idx> <data>\n");
        return;
    }
    if (parse_idx(argv[2], &req.session_idx) < 0)
        return;
    req.channel = 0;
    req.flags = 0;
    req.reserved = 0;
    /* req.len is uint32_t, and the module refuses more than POOL_MAX_PAYLOAD
     * bytes in one message (EMSGSIZE, pool_main.c) — the same bound bridge,
     * relay and vault all hold before they send. strlen() is size_t, which
     * is wider than both on 64-bit, so the old assignment could only be
     * reached by an argument the module would then refuse; say what is wrong
     * here instead. */
    {
        size_t dlen = strlen(argv[3]);

        if (dlen == 0 || dlen > POOL_MAX_PAYLOAD) {
            fprintf(stderr,
                    "data must be 1..%d bytes, not %zu\n",
                    POOL_MAX_PAYLOAD, dlen);
            return;
        }
        req.len = (uint32_t)dlen;
    }
    req.data_ptr = (uint64_t)(uintptr_t)argv[3];

    if (pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &req) < 0) {
        perror("POOL_IOC_SEND");
        if (errno == EACCES)
            fprintf(stderr, "Session %u is not this user's\n", req.session_idx);
    } else
        printf("Sent %u bytes on session %u\n", req.len, req.session_idx);
}

static void cmd_close(int argc, char **argv)
{
    uint32_t idx = 0;
    if (argc < 3) {
        fprintf(stderr, "Usage: poolctl close <session_idx>\n");
        return;
    }
    /* The one site where the silent 0 was a lie rather than a shrug: `poolctl
     * close abc` used to close session 0 and print "Session 0 closed" — a
     * success nobody asked for, naming a session the command never mentioned.
     * The module would have refused 999 for us; it had no chance to refuse a
     * word that had already parsed as 0. */
    if (parse_idx(argv[2], &idx) < 0)
        return;
    if (pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx) < 0) {
        perror("POOL_IOC_CLOSE_SESS");
        if (errno == EACCES)
            fprintf(stderr, "Session %u is not this user's\n", idx);
    } else {
        printf("Session %u closed\n", idx);
    }
}

/* poolctl stop [port]: every listener, or the one on port */
static void cmd_stop(int argc, char **argv)
{
    uint16_t port = 0;

    if (argc > 2) {
        if (parse_port(argv[2], "port", &port) < 0)
            return;
        if (pool_dev_ioctl(pool_fd, POOL_IOC_UNLISTEN, &port) < 0) {
            perror("POOL_IOC_UNLISTEN");
            if (errno == ENOENT)
                fprintf(stderr, "Nothing listens on port %d\n", port);
        } else {
            printf("Listener on port %d stopped\n", port);
        }
        return;
    }
    if (pool_dev_ioctl(pool_fd, POOL_IOC_STOP) < 0)
        perror("POOL_IOC_STOP");
    else
        printf("Listener stopped\n");
}

/* poolctl accept [port] [timeout_ms]: take the next session a listener
 * accepted, so no other program takes it. An operator's (CAP_NET_ADMIN)
 * session outlives this command and is driven by index; anyone else's
 * closes when the command exits, so for them this only shows one came. */
static void cmd_accept(int argc, char **argv)
{
    struct pool_accept_req areq;
    uint64_t t = 0;
    int rc;

    memset(&areq, 0, sizeof(areq));
    if (argc > 2 && parse_port(argv[2], "port", &areq.port) < 0)
        return;
    if (argc > 3) {
        if (parse_u64(argv[3], "timeout_ms", &t) < 0)
            return;
        if (t == 0 || t > 65535) {
            fprintf(stderr, "timeout_ms must be 1..65535\n");
            return;
        }
        areq.timeout_ms = (uint16_t)t;
    }
    areq.flags = POOL_ACCEPT_PERSIST;
    rc = pool_dev_ioctl(pool_fd, POOL_IOC_ACCEPT, &areq);
    if (rc < 0 && errno == EPERM) {
        areq.flags = 0;
        rc = pool_dev_ioctl(pool_fd, POOL_IOC_ACCEPT, &areq);
    }
    if (rc < 0) {
        perror("POOL_IOC_ACCEPT");
        if (errno == EINVAL)
            fprintf(stderr, "This program listens on no such port\n");
        return;
    }
    printf("Accepted, session index: %u\n", areq.session_idx);
}

/* ---- v2 node identity: poolctl identity ... ----
 *
 * A node's identity is a key event log (common/pool_ident.h). Its POOL
 * address is derived from the log's first event and never changes. This
 * node keeps the current Ed25519 signing key; the next key (committed to
 * by digest in the log) belongs offline with the owner, who rotates to it
 * if the current key is lost or stolen. The address stays the same.
 *
 * Identity file (mode 0600, directory 0700; on Windows a protected DACL
 * for the user, SYSTEM and Administrators instead):
 *   "POOLID02" | kel_len (u32 BE) | 4 zero bytes | current seed (32) | KEL
 * Key file (poolctl identity keygen; keep it offline):
 *   "POOLKEY2" | Ed25519 seed (32)
 */

#ifdef _WIN32
#define POOL_IDENT_FILE_DEFAULT "C:\\ProgramData\\POOL\\identity"
#else
#define POOL_IDENT_FILE_DEFAULT "/var/lib/pool/identity"
#endif
#define POOL_IDENT_MAGIC        "POOLID02"
#define POOL_KEY_MAGIC          "POOLKEY2"
#define POOL_IDENT_HDR          (8 + 4 + 4 + 32)

/* Platform hook for common/pool_ident.c: SHA-256 from pool_integrity.h */
int pool_ident_sha256(const struct pool_iov *v, int n, uint8_t out[32])
{
    struct pool_sha256_ctx c;
    int i;

    pool_sha256_init(&c);
    for (i = 0; i < n; i++)
        pool_sha256_update(&c, (const uint8_t *)v[i].base, v[i].len);
    pool_sha256_final(&c, out);
    return 0;
}

static const char *ident_path(void)
{
    const char *p = getenv("POOL_IDENTITY_FILE");

    return (p && *p) ? p : POOL_IDENT_FILE_DEFAULT;
}

static int rand_bytes(uint8_t *p, size_t n)
{
    while (n > 0) {
        ssize_t r = getrandom(p, n, 0);

        if (r < 0) {
            if (errno == EINTR)
                continue;
            perror("getrandom");
            return -1;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static void hex_print(const uint8_t *p, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        printf("%02x", p[i]);
}

static int hex_decode(const char *s, uint8_t *out, size_t n)
{
    size_t i;

    if (strlen(s) != 2 * n)
        return -1;
    for (i = 0; i < n; i++) {
        unsigned int b;

        if (!isxdigit((unsigned char)s[2 * i]) ||
            !isxdigit((unsigned char)s[2 * i + 1]) ||
            sscanf(s + 2 * i, "%2x", &b) != 1)
            return -1;
        out[i] = (uint8_t)b;
    }
    return 0;
}

static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;

    while (n--)
        *v++ = 0;
}

static int read_all(const char *path, uint8_t *buf, size_t cap, size_t *len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | POOL_OPEN_BINARY);
    size_t got = 0;

    if (fd < 0)
        return -1;
    for (;;) {
        ssize_t r = read(fd, buf + got, cap - got);

        if (r < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        got += (size_t)r;
        /*
         * Oversize probe, both directions. A file growing between two
         * reads can jump `got` past `cap` (got = cap-1, r = 2), so the
         * probe may not sit behind `got == cap` alone: `got > cap` is
         * already too big and is refused outright, and at exactly `cap`
         * the one-byte probe below still says whether there is more.
         */
        if (got > cap) {
            close(fd);
            errno = EFBIG;
            return -1;
        }
        if (got == cap) {
            uint8_t extra;

            if (read(fd, &extra, 1) > 0) {   /* longer than any valid file */
                close(fd);
                errno = EFBIG;
                return -1;
            }
            break;
        }
    }
    close(fd);
    *len = got;
    return 0;
}

/* Write a secret file: mode 0600, fsync, then rename into place unless
 * exclusive (refuse to replace an existing file). */
static int write_secret(const char *path, const uint8_t *p, size_t n,
                        int exclusive)
{
    char tmp[4096];
    const char *target = path;
    int i, fd;
    int flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | POOL_OPEN_BINARY;

    if (!exclusive) {
        if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        target = tmp;
    }

    /*
     * The old code unlinked the temp name and only then opened it with
     * O_CREAT|O_EXCL: the unlink handed the check back, so the open proved
     * nothing and left a window in which another writer could claim the
     * name first. The name is also predictable, so a pre-existing symlink
     * at it would be opened and written straight through. Opening first —
     * exclusively, with no unlink in front — is the check.
     *
     * A .tmp left behind by a killed run must not wedge the write for ever,
     * so EEXIST is retried exactly once, after clearing the name. Only the
     * temp name is retried: an existing final file still fails on the
     * exclusive path.
     */
    fd = -1;
    for (i = 0; i < 2; i++) {
        fd = pool_open_private(target, flags, 0600);
        if (fd >= 0)
            break;
        if (errno != EEXIST || exclusive)
            break;
        unlink(target);
    }
    if (fd < 0)
        return -1;
    while (n > 0) {
        ssize_t w = write(fd, p, n);

        if (w < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            unlink(target);
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    if (fsync(fd) < 0 || close(fd) < 0) {
        unlink(target);
        return -1;
    }
    if (!exclusive && pool_rename_replace(tmp, path) < 0) {
        /*
         * The temp name is predictable (path + ".tmp"), so the cleanup
         * unlink is not provably aimed at our own file: between our close
         * and this rename another writer in a shared directory can claim
         * the name, and the unlink would then delete the file that
         * replaced ours. Only our own handle can tell the two apart:
         * compare the directory entry's identity against the open handle
         * (GetFileInformationByHandleEx FileIdBothDirectoryInformation on
         * Windows, fstatat/openat + fstat on POSIX) and unlink only on a
         * match. Until then, leave it: a stale .tmp is a mess, an unlink
         * of a stranger's file is damage -- and the EEXIST retry above
         * already sweeps stale temps before the next attempt. The rename
         * failure is reported to the caller either way.
         */
        return -1;
    }
    return 0;
}

static int ensure_private_dir(const char *file_path)
{
    char dir[4096];
    char *p;
    size_t len;

    if (snprintf(dir, sizeof(dir), "%s", file_path) >= (int)sizeof(dir))
        return -1;
    len = strlen(dir);
    while (len > 0 && dir[len - 1] != '/' && dir[len - 1] != '\\')
        len--;
    if (len == 0)
        return 0;   /* no directory part: a bare file name in the cwd */
    dir[len] = '\0';
    for (p = dir + 1; *p; p++) {
        if (*p == '/' || *p == '\\') {
            char saved = *p;
            *p = '\0';
            if (!(p - dir == 2 && dir[1] == ':')) {
                if (pool_mkdir(dir, 0700) < 0 && errno != EEXIST) {
                    *p = saved;
                    return -1;
                }
            }
            *p = saved;
        }
    }
    return 0;
}

static int key_write(const char *path, const uint8_t seed[32])
{
    uint8_t buf[8 + 32];
    int ret;

    memcpy(buf, POOL_KEY_MAGIC, 8);
    memcpy(buf + 8, seed, 32);
    ret = write_secret(path, buf, sizeof(buf), 1);
    wipe(buf, sizeof(buf));
    return ret;
}

static int key_read(const char *path, uint8_t seed[32])
{
    uint8_t buf[8 + 32 + 1];
    size_t len = 0;

    if (read_all(path, buf, sizeof(buf), &len) < 0)
        return -1;
    if (len != 40 || memcmp(buf, POOL_KEY_MAGIC, 8) != 0) {
        wipe(buf, sizeof(buf));
        errno = EINVAL;
        return -1;
    }
    memcpy(seed, buf + 8, 32);
    wipe(buf, sizeof(buf));
    return 0;
}

struct ident_file {
    uint8_t seed[32];               /* current signing key (Ed25519 seed) */
    uint8_t kel[POOL_KEL_MAX_LEN];
    uint32_t kel_len;
    struct pool_kel_state st;       /* what the KEL proves */
};

static int ident_read(const char *path, struct ident_file *id)
{
    /* T1: no `+ 1` here — the file bound must equal the storage bound.
     *
     * POOL_IDENT_HDR is 48 (8 magic + 4 kel_len + 4 reserved + 32 seed) and
     * POOL_KEL_MAX_LEN is 212 * 64 = 13568, so the slack made the buffer
     * 13617 bytes and read_all() would accept a file of exactly that size:
     * `got == cap`, the one-byte probe hits EOF, `len` comes back 13617. The
     * length-consistency test below then permits kel_len = 13617 - 48 =
     * 13569 — one more than id->kel holds.
     *
     * It did not actually overflow, because the explicit `kel_len >
     * POOL_KEL_MAX_LEN` term rejects 13569 first. That is the whole finding:
     * the overrun was held by a SECOND bound, and the bound that ought to
     * carry it — `len == POOL_IDENT_HDR + kel_len`, which is the only test
     * that speaks about the bytes actually in the buffer — did not. Drop the
     * explicit term and the slack version copies 13569 bytes into 13568; the
     * tight version still cannot, because len <= 13616 forces kel_len <=
     * 13568 on its own. One of the two numbers is now redundant, and it is
     * the one that needs no second check.
     *
     * Cost of the change is one message: a 13617-byte file used to be
     * accepted by read_all and then reported "bad key event log length", and
     * is now reported "File too big", which is what it is. The largest
     * accepted log is unchanged at 13568 bytes — 64 events, the count the
     * verifier allows.
     *
     * ident_write() needs no guard of its own: its buffer is sized to exactly
     * POOL_IDENT_HDR + POOL_KEL_MAX_LEN and both callers keep kel_len at or
     * below that ("new" writes 212; "rotate" tests kel_len + POOL_KEL_EVENT_LEN
     * before appending), so n <= sizeof(buf) on every path that reaches it.
     *
     * key_read() keeps its `+ 1` deliberately. Its bound is `len != 40`, an
     * exact size with no arithmetic to keep in step, and the slack is what
     * lets read_all distinguish a 41-byte file from a 40-byte one.
     */
    static uint8_t buf[POOL_IDENT_HDR + POOL_KEL_MAX_LEN];
    uint8_t pk[32], sk[64];
    size_t len = 0;
    int ret = -1;

    if (read_all(path, buf, sizeof(buf), &len) < 0) {
        fprintf(stderr, "Cannot read identity %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (len < POOL_IDENT_HDR || memcmp(buf, POOL_IDENT_MAGIC, 8) != 0) {
        fprintf(stderr, "%s is not a POOL identity file\n", path);
        goto out;
    }
    id->kel_len = pool_get_be32(buf + 8);
    if (id->kel_len == 0 || id->kel_len % POOL_KEL_EVENT_LEN ||
        id->kel_len > POOL_KEL_MAX_LEN ||
        len != POOL_IDENT_HDR + (size_t)id->kel_len) {
        fprintf(stderr, "%s: bad key event log length\n", path);
        goto out;
    }
    memcpy(id->seed, buf + 16, 32);
    memcpy(id->kel, buf + POOL_IDENT_HDR, id->kel_len);
    if (pool_kel_verify(id->kel, id->kel_len, &id->st) != 0) {
        fprintf(stderr, "%s: key event log does not verify\n", path);
        goto out;
    }
    /* The stored key must be the one the log says is current */
    pool_ed25519_keypair(id->seed, pk, sk);
    if (memcmp(pk, id->st.key, 32) != 0) {
        fprintf(stderr, "%s: stored key is not the log's current key\n", path);
        goto out;
    }
    ret = 0;
out:
    wipe(sk, sizeof(sk));
    wipe(buf, sizeof(buf));
    return ret;
}

static int ident_write(const char *path, const struct ident_file *id,
                       int exclusive)
{
    static uint8_t buf[POOL_IDENT_HDR + POOL_KEL_MAX_LEN];
    size_t n = POOL_IDENT_HDR + id->kel_len;
    int ret;

    if (ensure_private_dir(path) < 0) {
        perror("identity directory");
        return -1;
    }
    memset(buf, 0, POOL_IDENT_HDR);
    memcpy(buf, POOL_IDENT_MAGIC, 8);
    pool_put_be32(buf + 8, id->kel_len);
    memcpy(buf + 16, id->seed, 32);
    memcpy(buf + POOL_IDENT_HDR, id->kel, id->kel_len);
    ret = write_secret(path, buf, n, exclusive);
    if (ret < 0)
        fprintf(stderr, "Cannot write %s: %s\n", path, strerror(errno));
    wipe(buf, sizeof(buf));
    return ret;
}

static void ident_print(const struct ident_file *id)
{
    printf("POOL address: ");
    hex_print(id->st.addr, POOL_ADDR_SIZE);
    printf("\nIdentifier (AID): ");
    hex_print(id->st.aid, 32);
    printf("\nKey event: %llu\nCurrent key: ", (unsigned long long)id->st.sn);
    hex_print(id->st.key, 32);
    printf("\nNext key commitment: ");
    hex_print(id->st.next, 32);
    printf("\nsec %u, org 0x%016llx, segment 0x%016llx\n", id->st.sec,
           (unsigned long long)id->st.org,
           (unsigned long long)id->st.segment);
}

/* The next key's public half: 64 hex chars, or a POOLKEY2 file */
static int next_pub_from_arg(const char *arg, uint8_t pk[32])
{
    uint8_t seed[32], sk[64];

    if (hex_decode(arg, pk, 32) == 0)
        return 0;
    if (key_read(arg, seed) < 0) {
        fprintf(stderr, "--next-pub: %s is neither 64 hex digits nor a key file\n",
                arg);
        return -1;
    }
    pool_ed25519_keypair(seed, pk, sk);
    wipe(seed, sizeof(seed));
    wipe(sk, sizeof(sk));
    return 0;
}

/* --next-pub X or --next-out FILE (generate here, write FILE) */
static int next_key_for(const char *next_pub, const char *next_out,
                        uint8_t pk[32])
{
    uint8_t seed[32], sk[64];

    if ((next_pub != NULL) == (next_out != NULL)) {
        fprintf(stderr, "Give exactly one of --next-pub <hex|keyfile> or "
                        "--next-out <file>\n");
        return -1;
    }
    if (next_pub)
        return next_pub_from_arg(next_pub, pk);
    if (rand_bytes(seed, sizeof(seed)) < 0)
        return -1;
    pool_ed25519_keypair(seed, pk, sk);
    if (key_write(next_out, seed) < 0) {
        fprintf(stderr, "Cannot write next key %s: %s\n", next_out,
                strerror(errno));
        wipe(seed, sizeof(seed));
        wipe(sk, sizeof(sk));
        return -1;
    }
    wipe(seed, sizeof(seed));
    wipe(sk, sizeof(sk));
    printf("Next key written to %s. Move it offline: it is the only way to\n"
           "recover this address if the current key is lost or stolen.\n",
           next_out);
    return 0;
}

static const char *opt_value(int argc, char **argv, const char *name)
{
    int i;

    for (i = 3; i < argc - 1; i++)
        if (strcmp(argv[i], name) == 0)
            return argv[i + 1];
    return NULL;
}

/* HSKEY -> sign with the current key -> SET_IDENTITY */
static int ident_load_into_module(const struct ident_file *id)
{
    struct pool_hskey_req hk;
    struct pool_identity_req req;
    uint8_t pk[32], sk[64];
    int ret;

    if (pool_fd < 0 && open_pool() < 0)
        return -1;
    memset(&hk, 0, sizeof(hk));
    if (pool_dev_ioctl(pool_fd, POOL_IOC_HSKEY, &hk) < 0) {
        perror("POOL_IOC_HSKEY");
        return -1;
    }
    memset(&req, 0, sizeof(req));
    pool_ed25519_keypair(id->seed, pk, sk);
    ret = pool_hscert_sign(sk, id->st.aid, id->st.sn, hk.pubkey, req.cert_sig);
    wipe(sk, sizeof(sk));
    if (ret != 0) {
        fprintf(stderr, "Signing the handshake key failed\n");
        return -1;
    }
    req.kel_len = id->kel_len;
    req.kel_ptr = (uint64_t)(uintptr_t)id->kel;
    if (pool_dev_ioctl(pool_fd, POOL_IOC_SET_IDENTITY, &req) < 0) {
        perror("POOL_IOC_SET_IDENTITY");
        return -1;
    }
    return 0;
}

static int cmd_identity(int argc, char **argv)
{
    static struct ident_file id;
    const char *path = ident_path();
    const char *sub = argc > 2 ? argv[2] : "";
    uint8_t sk[64], pk[32], next_pk[32];
    int ret = 1;

    if (strcmp(sub, "keygen") == 0) {
        uint8_t seed[32];

        if (argc < 4) {
            fprintf(stderr, "Usage: poolctl identity keygen <file>\n");
            return 1;
        }
        if (rand_bytes(seed, sizeof(seed)) < 0)
            return 1;
        pool_ed25519_keypair(seed, pk, sk);
        if (key_write(argv[3], seed) < 0) {
            fprintf(stderr, "Cannot write %s: %s\n", argv[3], strerror(errno));
        } else {
            printf("Key written to %s (keep it offline)\nPublic key: ", argv[3]);
            hex_print(pk, 32);
            printf("\n");
            ret = 0;
        }
        wipe(seed, sizeof(seed));
        wipe(sk, sizeof(sk));
        return ret;
    }

    if (strcmp(sub, "new") == 0) {
        const char *s_sec = opt_value(argc, argv, "--sec");
        const char *s_org = opt_value(argc, argv, "--org");
        const char *s_seg = opt_value(argc, argv, "--segment");
        /* MISC-12: strtoul() with a NULL endptr reports nothing about the
         * string it was handed: "2x", "0x10" and "4294967298" all parsed to
         * 2, 16 and 0 the same way "--sec 2" would, and ERANGE went unseen.
         * The wrap mattered because the only bound below compares an
         * unsigned long: on 32-bit, "4294967298" truncated to 2 and sailed
         * through the 0..POOL_ADDR_SEC_MAX check, and pool_kel_make_icp
         * stores sec in a one-byte field, so the event carried a difficulty
         * the log never claimed. Parse strictly the way the port and index
         * arguments already are — digits, nothing after them, in range — and
         * hold the value in a bounded int rather than straight from
         * strtoul's unsigned long. --org/--segment are uint64_t wire fields
         * with no arithmetic on this side, so a truncated high half still
         * names an address; what had to stop is a value that parses to a
         * DIFFERENT sec than the one typed. */
        unsigned long sec_v = 0;
        char *end;
        int sec_i = 1;

        if (s_sec) {
            if (!*s_sec) {
                fprintf(stderr, "--sec is empty; expected 0..%d\n",
                        POOL_ADDR_SEC_MAX);
                return 1;
            }
            errno = 0;
            sec_v = strtoul(s_sec, &end, 10);
            if (end == s_sec || *end != '\0' || errno == ERANGE ||
                sec_v > (unsigned long)POOL_ADDR_SEC_MAX) {
                fprintf(stderr, "--sec must be 0..%d, not \"%s\"\n",
                        POOL_ADDR_SEC_MAX, s_sec);
                return 1;
            }
            sec_i = (int)sec_v;
        }
        /* --org/--segment were the last strtoull(NULL endptr, base 0) left in
         * the tool: "--org" (missing value), "--org ''" and "--org 12x" all
         * parsed to 0 and minted an address whose org/segment fields differ
         * from what the operator typed, and "0x10"/"010" parsed in bases the
         * sibling arguments do not accept. Same strict base-10 shape as
         * parse_port/parse_idx now. */
        uint64_t org = 0, seg = 0;

        if (parse_u64(s_org ? s_org : "0", "--org", &org) < 0 ||
            parse_u64(s_seg ? s_seg : "0", "--segment", &seg) < 0)
            return 1;
        uint8_t ev[POOL_KEL_EVENT_LEN], modifier[16], aid[32];
        unsigned long long tries = 0;

        if (access(path, F_OK) == 0) {
            fprintf(stderr, "%s already exists; this node has an identity.\n"
                            "Remove it yourself first if you mean to replace it.\n",
                    path);
            return 1;
        }
        if (sec_i >= 2)
            fprintf(stderr, "sec %d needs about 2^%d hashes; this may take a long time\n",
                    sec_i, 16 * sec_i);
        if (next_key_for(opt_value(argc, argv, "--next-pub"),
                         opt_value(argc, argv, "--next-out"), next_pk) < 0)
            return 1;
        if (rand_bytes(id.seed, sizeof(id.seed)) < 0 ||
            rand_bytes(modifier, sizeof(modifier)) < 0)
            goto new_out;
        pool_ed25519_keypair(id.seed, pk, sk);

        /* Grind the modifier until the AID meets sec; sign once at the end */
        if (pool_kel_make_icp(ev, sk, next_pk, (uint8_t)sec_i, org, seg,
                              modifier) != 0)
            goto new_out;
        for (;;) {
            memcpy(ev + 124, modifier, 16);
            pool_kel_event_digest(ev, aid);
            if (pool_ident_sec_ok(aid, (uint8_t)sec_i))
                break;
            tries++;
            {
                int b;
                for (b = 0; b < 16 && ++modifier[b] == 0; b++)
                    ;
            }
        }
        if (pool_kel_make_icp(ev, sk, next_pk, (uint8_t)sec_i, org, seg,
                              modifier) != 0)
            goto new_out;
        memcpy(id.kel, ev, POOL_KEL_EVENT_LEN);
        id.kel_len = POOL_KEL_EVENT_LEN;
        if (pool_kel_verify(id.kel, id.kel_len, &id.st) != 0) {
            fprintf(stderr, "Internal error: new key event log does not verify\n");
            goto new_out;
        }
        /* exclusive=1: the access() check above is advisory only — a
         * concurrent `identity new` (or a planted file) between it and the
         * write must fail on EEXIST here, not be silently replaced. */
        if (ident_write(path, &id, 1) < 0)
            goto new_out;
        printf("New identity written to %s (%llu tries)\n", path, tries);
        ident_print(&id);
        ret = 0;
new_out:
        wipe(sk, sizeof(sk));
        wipe(&id, sizeof(id));
        return ret;
    }

    if (strcmp(sub, "show") == 0) {
        if (ident_read(path, &id) == 0) {
            ident_print(&id);
            ret = 0;
        }
        wipe(&id, sizeof(id));
        return ret;
    }

    if (strcmp(sub, "rotate") == 0) {
        const char *next_key = opt_value(argc, argv, "--next-key");
        uint8_t new_seed[32], ev[POOL_KEL_EVENT_LEN];

        if (!next_key) {
            fprintf(stderr, "Usage: poolctl identity rotate --next-key <file> "
                            "(--next-pub <hex|keyfile> | --next-out <file>)\n");
            return 1;
        }
        if (ident_read(path, &id) < 0)
            return 1;
        if (id.kel_len + POOL_KEL_EVENT_LEN > POOL_KEL_MAX_LEN) {
            /* MISC-11: POOL_KEL_MAX_LEN is the largest log the maker and the
             * verifier agree on — POOL_KEL_MAX_EVENTS events, serials 0 to
             * MAX-1 — so report the count the producer enforces. Deriving it
             * from kel_len would understate it on a short log. */
            fprintf(stderr, "The key event log is full (%d events)\n",
                    POOL_KEL_MAX_EVENTS);
            goto rot_out;
        }
        if (key_read(next_key, new_seed) < 0) {
            fprintf(stderr, "Cannot read %s as a key file\n", next_key);
            goto rot_out;
        }
        pool_ed25519_keypair(new_seed, pk, sk);
        {
            uint8_t commit[32];

            pool_ident_next_digest(pk, commit);
            if (memcmp(commit, id.st.next, 32) != 0) {
                fprintf(stderr, "%s is not the key this identity committed to\n",
                        next_key);
                goto rot_out;
            }
        }
        if (next_key_for(opt_value(argc, argv, "--next-pub"),
                         opt_value(argc, argv, "--next-out"), next_pk) < 0)
            goto rot_out;
        if (pool_kel_make_rot(ev, &id.st, sk, next_pk) != 0) {
            fprintf(stderr, "Building the rotation event failed\n");
            goto rot_out;
        }
        memcpy(id.kel + id.kel_len, ev, POOL_KEL_EVENT_LEN);
        id.kel_len += POOL_KEL_EVENT_LEN;
        memcpy(id.seed, new_seed, 32);
        if (pool_kel_verify(id.kel, id.kel_len, &id.st) != 0) {
            fprintf(stderr, "Internal error: rotated key event log does not verify\n");
            goto rot_out;
        }
        if (ident_write(path, &id, 0) < 0)
            goto rot_out;
        printf("Rotated to key event %llu; the address is unchanged.\n",
               (unsigned long long)id.st.sn);
        ident_print(&id);
        if (pool_dev_available()) {
            if (ident_load_into_module(&id) == 0)
                printf("Loaded into the running module.\n");
            else
                fprintf(stderr, "Run 'poolctl identity load' once the module is up.\n");
        }
        ret = 0;
rot_out:
        wipe(new_seed, sizeof(new_seed));
        wipe(sk, sizeof(sk));
        wipe(&id, sizeof(id));
        return ret;
    }

    if (strcmp(sub, "load") == 0) {
        if (ident_read(path, &id) == 0 && ident_load_into_module(&id) == 0) {
            printf("Identity loaded: key event %llu, address ",
                   (unsigned long long)id.st.sn);
            hex_print(id.st.addr, POOL_ADDR_SIZE);
            printf("\n");
            ret = 0;
        }
        wipe(&id, sizeof(id));
        return ret;
    }

    fprintf(stderr,
        "Usage: poolctl identity <command>\n"
        "  keygen <file>                        New key file (for the offline next key)\n"
        "  new [--sec N] [--org X] [--segment Y] (--next-pub <hex|keyfile> | --next-out <file>)\n"
        "                                       Create this node's identity\n"
        "  show                                 Print address, AID and keys\n"
        "  rotate --next-key <file> (--next-pub <hex|keyfile> | --next-out <file>)\n"
        "                                       Rotate to the committed next key\n"
        "  load                                 Load the identity into the module\n"
        "Identity file: %s (override with POOL_IDENTITY_FILE)\n", path);
    return 1;
}

static void usage(void)
{
    fprintf(stderr,
        "Usage: poolctl <command> [args]\n"
        "\n"
        "Commands:\n"
        "  identity <command>         Node identity (run 'poolctl identity')\n"
        "  listen <port> [--ephemeral] [--allowlist]\n"
        "                             Listen on IP protocol 253 and TCP <port>\n"
        "  accept [port] [timeout_ms] Take the next session a listener accepted\n"
        "  peers add|remove <addr> | clear\n"
        "                             The listener's allowlist\n"
        "  connect <ip> <port> <addr|any> [--tcp|--raw]\n"
        "                             Connect to the peer that proves <addr>\n"
        "                             (any: whichever identity it proves)\n"
        "  status                     Show driver, interception, and session status\n"
        "  sessions                   List sessions\n"
        "  send <idx> <data>          Send data\n"
        "  close <idx>                Close session\n"
        "  stop [port]                Stop every listener, or the one on <port>\n"
        "\n"
        "Operators (CAP_NET_ADMIN) may drive any session. Anyone else in the\n"
        "device's group drives only the sessions its program made or took,\n"
        "and they, with its listeners, close when that program exits.\n");
}

int main(int argc, char **argv)
{
    /* T8/RT-U01: refuse to run if tampered with or intercepted.
     *
     * argv[0] is passed so the sidecar pin (poolctl.sha256, written beside the
     * binary by scripts/stamp-pin.sh) is found. The executable itself is still
     * hashed through /proc/self/exe, so a symlinked install path cannot
     * substitute a different file — argv[0] only says where to look. */
    if (pool_integrity_selfcheck_ex("poolctl", argv[0]) < 0)
        return 1;

    if (argc < 2) {
        usage();
        return 1;
    }

    /* Identity commands work on files; only 'load' needs the module */
    if (strcmp(argv[1], "identity") == 0) {
        int rc = cmd_identity(argc, argv);

        if (pool_fd >= 0)
            pool_dev_close(pool_fd);
        return rc;
    }

    if (open_pool() < 0)
        return 1;

    if (strcmp(argv[1], "listen") == 0)
        cmd_listen(argc, argv);
    else if (strcmp(argv[1], "connect") == 0)
        cmd_connect(argc, argv);
    else if (strcmp(argv[1], "peers") == 0)
        cmd_peers(argc, argv);
    else if (strcmp(argv[1], "status") == 0)
        cmd_status();
    else if (strcmp(argv[1], "sessions") == 0)
        cmd_sessions();
    else if (strcmp(argv[1], "send") == 0)
        cmd_send(argc, argv);
    else if (strcmp(argv[1], "close") == 0)
        cmd_close(argc, argv);
    else if (strcmp(argv[1], "stop") == 0)
        cmd_stop(argc, argv);
    else if (strcmp(argv[1], "accept") == 0)
        cmd_accept(argc, argv);
    else {
        fprintf(stderr, "Unknown command: %s\n", argv[1]);
        usage();
        pool_dev_close(pool_fd);
        return 1;
    }

    pool_dev_close(pool_fd);
    return 0;
}
