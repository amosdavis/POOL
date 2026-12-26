/*
 * pool_migrate.c - TCP→POOL migration status and control tool
 *
 * Shows what the module carries and the operator's migration record, and
 * proves that a path to a named peer completes a POOL handshake. It changes
 * nothing: pool_bridge and the shim move the services.
 *
 * Usage:
 *   pool_migrate status                                   Show migration status
 *   pool_migrate test <ip> <port> <pool-address|any> [--tcp|--raw]
 *                                                         Test POOL connectivity
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include <ctype.h>
#ifndef _WIN32
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <netdb.h>
#endif

#include "../common/pool_win_compat.h"
#include "../linux/pool.h"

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

/* 64 hex digits into the 32-byte POOL address; -1 for anything else */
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

static void print_peer_id(const struct pool_session_info *si)
{
    int j;

    for (j = 0; j < POOL_ADDR_SIZE; j++)
        printf("%02x", si->peer_node_addr[j]);
    if (si->peer_node_addr[0] == POOL_ADDR_TYPE_NODE)
        printf(" (node, key event %llu)", (unsigned long long)si->peer_kel_sn);
    else
        printf(" (ephemeral)");
}

static void peer_ip_str(const struct pool_session_info *si, char *out,
                        size_t n)
{
    if (pool_addr_is_v4mapped(si->peer_addr)) {
        uint32_t nip = htonl(pool_mapped_to_ipv4(si->peer_addr));

        inet_ntop(AF_INET, &nip, out, (socklen_t)n);
    } else {
        inet_ntop(AF_INET6, si->peer_addr, out, (socklen_t)n);
    }
}

/* The module's session table; -1 with errno when it cannot be read */
static int list_sessions(int pool_fd, struct pool_session_info *infos,
                         uint32_t *count)
{
    struct pool_session_list list;

    memset(&list, 0, sizeof(list));
    list.max_sessions = POOL_MAX_SESSIONS;
    list.info_ptr = (uint64_t)(uintptr_t)infos;
    list.info_size = sizeof(struct pool_session_info);
    if (pool_dev_ioctl(pool_fd, POOL_IOC_SESSIONS, &list) < 0)
        return -1;
    *count = list.count > POOL_MAX_SESSIONS ? POOL_MAX_SESSIONS : list.count;
    return 0;
}

#ifdef _WIN32
#define MIGRATE_CONF "C:\\ProgramData\\POOL\\migrate.conf"
#else
#define MIGRATE_CONF "/etc/pool/migrate.conf"
#endif

static int cmd_status(void)
{
    int pool_fd;
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    uint32_t i, count = 0;
    FILE *conf;

    printf("=== POOL Migration Status ===\n\n");

    /* Check if POOL module is loaded */
    pool_fd = pool_dev_open();
    if (pool_fd < 0) {
        printf("POOL module: NOT LOADED\n");
        printf("  Run: insmod pool.ko\n");
        return 1;
    }
    printf("POOL module: LOADED\n");

    if (list_sessions(pool_fd, infos, &count) < 0) {
        printf("Cannot list sessions: %s\n", strerror(errno));
        pool_dev_close(pool_fd);
        return 1;
    }
    printf("Active POOL sessions: %u\n\n", count);

    if (count > 0) {
        printf("%-4s %-40s %-6s %-6s %-6s %-10s %-10s %-9s %s\n",
               "IDX", "PEER", "PORT", "VIA", "SVC", "SENT(MB)", "RECV(MB)",
               "RTT(us)", "PEER-ID");
        for (i = 0; i < count; i++) {
            char addr_str[INET6_ADDRSTRLEN];

            peer_ip_str(&infos[i], addr_str, sizeof(addr_str));
            printf("%-4u %-40s %-6u %-6s %-6u %-10.1f %-10.1f %-9llu ",
                   infos[i].index, addr_str, infos[i].peer_port,
                   infos[i].transport == POOL_TRANSPORT_RAW ? "ip253" : "tcp",
                   infos[i].service_port,
                   (double)infos[i].bytes_sent / (1024*1024),
                   (double)infos[i].bytes_recv / (1024*1024),
                   (unsigned long long)(infos[i].telemetry.rtt_ns / 1000));
            print_peer_id(&infos[i]);
            printf("\n");
        }
    }

    /* Show migration config */
    printf("\n=== Migration Configuration ===\n");
    conf = fopen(MIGRATE_CONF, "r");
    if (conf) {
        char line[256];
        printf("%-20s %-10s %-16s %-6s\n",
               "SERVICE", "MODE", "DEST", "PORT");
        while (fgets(line, sizeof(line), conf)) {
            if (line[0] == '#' || line[0] == '\n') continue;
            printf("%s", line);
        }
        fclose(conf);
    } else {
        printf("No migration config found (%s)\n", MIGRATE_CONF);
        printf("  It is the operator's record, written by hand: one line per\n"
               "  service moved (SERVICE MODE DEST PORT)\n");
    }

    pool_dev_close(pool_fd);
    return 0;
}

/*
 * A POOL handshake to ip:port, the server proving the POOL address given (or
 * any identity, with "any", shown afterwards), and the session closed again.
 * 0 when the handshake completed, 1 when it did not.
 */
static int cmd_test(int argc, char **argv)
{
    const char *ip = argv[2], *port_str = argv[3];
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    struct pool_connect_req req;
    struct addrinfo hints, *res;
    uint16_t peer_port;
    uint32_t idx, count = 0, k;
    int pool_fd, ret, i;

    memset(&req, 0, sizeof(req));
    if (parse_port(port_str, &peer_port) < 0) {
        printf("FAIL: port \"%s\" is not a port in 1..65535\n", port_str);
        return 1;
    }
    req.peer_port = peer_port;
    /* Mutual authentication means knowing who the other end must be: its
     * POOL address, or "any" to take whichever identity it proves */
    for (i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--tcp") == 0) {
            req.flags |= POOL_CONNECT_TCP;
        } else if (strcmp(argv[i], "--raw") == 0) {
            req.flags |= POOL_CONNECT_RAW;
        } else if (strcmp(argv[i], "any") == 0) {
            req.flags |= POOL_CONNECT_ANY_PEER;
        } else if (hex_decode(argv[i], req.expect_addr, POOL_ADDR_SIZE) < 0) {
            printf("FAIL: \"%s\": a POOL address is 64 hex digits (or 'any')\n",
                   argv[i]);
            return 1;
        }
    }

    pool_fd = pool_dev_open();
    if (pool_fd < 0) {
        printf("FAIL: Cannot open /dev/pool (module not loaded?)\n");
        return 1;
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(ip, NULL, &hints, &res) != 0) {
        printf("FAIL: Cannot resolve '%s'\n", ip);
        pool_dev_close(pool_fd);
        return 1;
    }

    printf("Testing POOL connectivity to %s:%s...\n", ip, port_str);

    if (res->ai_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)res->ai_addr;
        memcpy(req.peer_addr, &s6->sin6_addr, 16);
        req.addr_family = AF_INET6;
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)res->ai_addr;
        pool_ipv4_to_mapped(ntohl(s4->sin_addr.s_addr), req.peer_addr);
        req.addr_family = AF_INET;
    }
    freeaddrinfo(res);

    ret = pool_dev_ioctl(pool_fd, POOL_IOC_CONNECT, &req);
    if (ret < 0) {
        int e = errno;

        printf("FAIL: POOL handshake failed (%s)\n", strerror(e));
        if (e == EDESTADDRREQ)
            printf("  Name the server's POOL address, or 'any'\n");
        else if (e == EACCES)
            printf("  The server did not prove %s\n",
                   (req.flags & POOL_CONNECT_ANY_PEER) ? "an identity"
                                                       : "that address");
        else if (e == ECONNREFUSED)
            printf("  Nothing listens on service %u there\n", peer_port);
#ifdef ENOKEY /* Linux errno; macOS/BSD builds skip the hint (as relay does) */
        else if (e == ENOKEY)
            printf("  No identity loaded here: run 'poolctl identity load'\n");
#endif
        else if (e == EINVAL)
            printf("  That is not a well-formed POOL address\n");
        pool_dev_close(pool_fd);
        return 1;
    }
    idx = (uint32_t)ret;
    printf("OK: POOL session %u established\n", idx);
    /* What the module negotiated, read back rather than assumed */
    if (list_sessions(pool_fd, infos, &count) == 0) {
        for (k = 0; k < count; k++) {
            if (infos[k].index != idx)
                continue;
            printf("  Transport: %s\n", infos[k].transport == POOL_TRANSPORT_RAW
                   ? "IP protocol 253" : "TCP");
            printf("  Server identity: ");
            print_peer_id(&infos[k]);
            printf("\n");
            break;
        }
    }
    printf("  Handshake: X25519 and ML-KEM-768 (hs2), puzzle proof-of-work\n");
    printf("  Packets: ChaCha20-Poly1305, the header authenticated with each\n");

    pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
    printf("  Test session closed.\n");
    pool_dev_close(pool_fd);
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
        "pool_migrate - TCP→POOL migration control\n\n"
        "Commands:\n"
        "  pool_migrate status\n"
        "      Show what the module carries and the migration record\n"
        "  pool_migrate test <ip> <port> <pool-address|any> [--tcp|--raw]\n"
        "      Prove a POOL handshake to the server that holds that address\n\n"
        "Migration strategy:\n"
        "  1. Load POOL module on all nodes:  insmod pool.ko\n"
        "  2. Give each node an identity:     poolctl identity new; poolctl identity load\n"
        "  3. Start POOL listeners:           poolctl listen 9253\n"
        "  4. Test connectivity:              pool_migrate test <ip> 9253 <its address>\n"
        "  5. Bridge TCP services:            pool_bridge tcp2pool 8080 <ip> 9253 --peer <address>\n"
        "  6. Deploy shim for apps:           POOL_SHIM_PEER=<address> LD_PRELOAD=libpool_shim.so <app>\n"
        "  7. Verify with:                    pool_migrate status\n"
        "  8. Cut over: remove bridge, run apps with shim permanently\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) { usage(); return 1; }

    if (strcmp(argv[1], "status") == 0)
        return cmd_status();
    if (strcmp(argv[1], "test") == 0) {
        if (argc < 5) {
            fprintf(stderr, "Usage: pool_migrate test <ip> <port> "
                            "<pool-address|any> [--tcp|--raw]\n");
            return 1;
        }
        return cmd_test(argc, argv);
    }
    usage();
    return 1;
}
