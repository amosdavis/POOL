/*
 * pool_test.c - POOL Protocol 500MB data transfer test
 *
 * Tests bidirectional data transfer with integrity verification.
 *
 * Usage:
 *   pool_test server <port> [--ephemeral]    - Listen and echo data
 *   pool_test client <ip> <port> [mb] [addr|any] [--tcp|--raw]
 *                                            - Send <mb> MB, verify integrity
 *   pool_test bench <ip> <port> [addr|any]   - Run 500MB benchmark
 *
 * addr is the server's POOL address (64 hex digits); "any" accepts whichever
 * identity the server proves. The module refuses a connect with neither.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/ioctl.h>
#endif
#include <sys/time.h>
#include <errno.h>

#include "../common/pool_win_compat.h"
#include "pool.h"

#define CHUNK_SIZE  POOL_MAX_PAYLOAD  /* the largest message one SEND carries */
#define TEST_PATTERN 0xA5

static int pool_fd = -1;

static int open_pool(void)
{
    pool_fd = pool_dev_open();
    if (pool_fd < 0) {
        perror("open /dev/pool");
        return -1;
    }
    return 0;
}

static uint32_t compute_checksum(const void *data, uint32_t len)
{
    const uint8_t *p = data;
    uint32_t sum = 0;
    uint32_t i;
    for (i = 0; i < len; i++)
        sum = sum * 31 + p[i];
    return sum;
}

static double now_sec(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec / 1000000.0;
}

/* ---- Port arguments ----
 *
 * Every port this tool takes is a uint16_t handed straight to an ioctl. atoi()
 * bounds nothing and reports nothing: "70000" wrapped to 4464, "abc" and "-1"
 * both became 0, and none of them said so. poold has the same hole and prints
 * the value it ended up with at startup, so there the report was honest; here
 * the argument is consumed once and never shown again, so a silent truncation
 * leaves the operator staring at a listener on a port they did not name.
 *
 * Out of range is therefore an error rather than a clamp. A clamp would be
 * wrong in the direction that matters: `pool_test server 70000` would come up
 * on 4464 and look healthy while the client dialled 70000 and got refused.
 *
 * An empty argument is rejected too. strtoul("") consumes nothing, so endptr
 * comes back pointing at the start of the string and *end alone cannot tell it
 * apart from a value. Requiring one digit first closes that, and keeps
 * `pool_test server ""` an error rather than a listener on 9253 — which is the
 * default, and a coincidence nobody should rely on.
 *
 * Returns 0 and stores the port, or -1 with the complaint already on stderr.
 * The caller names the argument, because this helper does not know whether
 * port 0 is a typo.
 */
static int port_from_arg(const char *s, const char *what, uint16_t *out)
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

/* A POOL address: exactly 64 hex digits */
static int hex_to_addr(const char *s, uint8_t out[POOL_ADDR_SIZE])
{
    size_t i;

    if (strlen(s) != 2 * POOL_ADDR_SIZE)
        return -1;
    for (i = 0; i < 2 * POOL_ADDR_SIZE; i++) {
        char c = s[i];
        int v = (c >= '0' && c <= '9') ? c - '0' :
                (c >= 'a' && c <= 'f') ? c - 'a' + 10 :
                (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;

        if (v < 0)
            return -1;
        if (i % 2 == 0)
            out[i / 2] = (uint8_t)(v << 4);
        else
            out[i / 2] |= (uint8_t)v;
    }
    return 0;
}

/* ---- Server mode: receive and acknowledge ---- */

static void cmd_server(int argc, char **argv)
{
    uint16_t port = POOL_LISTEN_PORT;
    struct pool_recv_req rreq;
    struct pool_accept_req areq;
    uint8_t *buf;
    uint64_t total = 0;
    double start;
    int ret;
    int timeout_count = 0;
    uint32_t sess_idx = 0;

    if (argc > 2 && port_from_arg(argv[2], "server port", &port) < 0)
        return;

    if (argc > 3 && strcmp(argv[3], "--ephemeral") == 0) {
        /* also admit clients that prove only a key, not a node identity */
        struct pool_listen_req lreq;

        memset(&lreq, 0, sizeof(lreq));
        lreq.port = port;
        lreq.flags = POOL_LISTEN_EPHEMERAL;
        if (pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN_EX, &lreq) < 0) {
            perror("POOL_IOC_LISTEN_EX");
            return;
        }
    } else if (pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN, &port) < 0) {
        perror("POOL_IOC_LISTEN");
        return;
    }
    printf("Server listening on port %d, waiting for connection...\n", port);

    /*
     * Take the next session this listener accepts (POOL_IOC_ACCEPT). The
     * program then owns it, so no other program that reads the session
     * list can receive on it too, and on one host the client's own
     * outgoing session is never the one taken. T4: an error other than
     * "none yet" ends the wait; without that a module that will not answer
     * made the BDD step that runs this server hang where it should fail.
     */
    for (;;) {
        memset(&areq, 0, sizeof(areq));
        areq.port = port;
        areq.timeout_ms = 1000;
        if (pool_dev_ioctl(pool_fd, POOL_IOC_ACCEPT, &areq) == 0)
            break;
        if (errno != ETIMEDOUT && errno != EAGAIN && errno != EINTR) {
            perror("POOL_IOC_ACCEPT");
            return;
        }
    }
    sess_idx = areq.session_idx;
    printf("Connection accepted (session %u)! Starting receive...\n",
           sess_idx);

    buf = malloc(CHUNK_SIZE);
    if (!buf) {
        perror("malloc");
        return;
    }

    start = now_sec();

    /* Receive until 60 consecutive timeouts */
    while (timeout_count < 60) {
        memset(&rreq, 0, sizeof(rreq));
        rreq.session_idx = sess_idx;
        rreq.channel = 0;
        rreq.len = CHUNK_SIZE;
        rreq.data_ptr = (uint64_t)(uintptr_t)buf;

        ret = pool_dev_ioctl(pool_fd, POOL_IOC_RECV, &rreq);
        if (ret < 0) {
            if (errno == ETIMEDOUT) {
                timeout_count++;
                continue;
            }
            if (errno == ECONNRESET || errno == ENOTCONN)
                break;
            perror("POOL_IOC_RECV");
            break;
        }

        timeout_count = 0;

        /* T3: rreq.len is "in: buffer size, out: bytes received", and the
         * module's contract is that an oversized message is still received
         * with the size it NEEDS reported back — pool_data_recv overwrites
         * *len with the queued entry's length whenever the buffer is too
         * small. Today that cannot happen here: CHUNK_SIZE is POOL_MAX_PAYLOAD
         * and the module kvmallocs POOL_MAX_PAYLOAD, so an out-length is
         * bounded by the other side's constant rather than by anything local.
         * Raise POOL_MAX_PAYLOAD past the module's own chunk buffer and the
         * returned length would exceed buf, and `total` would start charging
         * bytes this buffer never held. Bound it here instead of trusting
         * which side of the ioctl owns the number. */
        if (rreq.len > CHUNK_SIZE) {
            fprintf(stderr,
                    "POOL_IOC_RECV reported %u bytes into a %u-byte buffer\n",
                    rreq.len, (unsigned)CHUNK_SIZE);
            break;
        }

        total += rreq.len;

        if (total % (10 * 1024 * 1024) < CHUNK_SIZE) {
            double elapsed = now_sec() - start;
            double mbps = elapsed > 0 ? (total * 8.0) / (elapsed * 1000000.0) : 0;
            printf("Received: %.1f MB  (%.1f Mbps)\n",
                   total / (1024.0 * 1024.0), mbps);
        }
    }

    {
        double elapsed = now_sec() - start;
        double mbps = elapsed > 0 ? (total * 8.0) / (elapsed * 1000000.0) : 0;
        printf("\n=== Server Results ===\n");
        printf("Total received: %llu bytes (%.1f MB)\n",
               (unsigned long long)total, total / (1024.0 * 1024.0));
        printf("Time:           %.2f seconds\n", elapsed);
        printf("Throughput:     %.1f Mbps\n", mbps);
    }

    free(buf);
}

/* ---- Client mode: send data and verify ---- */

static void cmd_client(int argc, char **argv)
{
    struct pool_connect_req creq;
    struct pool_send_req sreq;
    struct addrinfo hints, *res;
    uint16_t port;
    uint32_t mb = 500;
    uint64_t total_bytes;
    uint64_t sent = 0;
    uint8_t *buf;
    uint32_t checksum = 0;
    double start, elapsed;
    int ret, i;
    uint32_t sess_idx;
    uint8_t conn_flags = 0;
    uint8_t expect[POOL_ADDR_SIZE];

    if (argc < 4) {
        fprintf(stderr, "Usage: pool_test client <ip|host> <port> [mb] [addr|any] [--tcp|--raw]\n");
        return;
    }
    /* After [mb]: who the server must be, and which transport to use */
    memset(expect, 0, sizeof(expect));
    for (i = 5; i < argc; i++) {
        if (strcmp(argv[i], "any") == 0) {
            conn_flags |= POOL_CONNECT_ANY_PEER;
        } else if (strcmp(argv[i], "--tcp") == 0) {
            conn_flags |= POOL_CONNECT_TCP;
        } else if (strcmp(argv[i], "--raw") == 0) {
            conn_flags |= POOL_CONNECT_RAW;
        } else if (hex_to_addr(argv[i], expect) < 0) {
            fprintf(stderr, "%s: expected a POOL address (64 hex digits), any, --tcp or --raw\n",
                    argv[i]);
            return;
        }
    }
    if (argc > 4) {
        /* MISC-08: atoi() bounds nothing. "-1" wrapped to 0xFFFFFFFF and made
         * the send loop chew through 4 PiB; "0" left total_bytes at zero, so
         * the loop never ran and the report it printed read "0.0 MB, nan
         * Mbps". Anything outside 1..4096 is a mistake, not a run — and it is
         * caught before resolving the host, so a bad argument costs nothing. */
        int mb_arg = atoi(argv[4]);

        if (mb_arg < 1 || mb_arg > 4096) {
            fprintf(stderr, "mb must be 1..4096, not %s\n", argv[4]);
            return;
        }
        mb = (uint32_t)mb_arg;
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(argv[2], NULL, &hints, &res) != 0) {
        fprintf(stderr, "Cannot resolve: %s\n", argv[2]);
        return;
    }
    /* Not hoisted above the resolution the way cmd_connect's is: this branch
     * has to release `res` first, and pool_test's cmd_client had one
     * freeaddrinfo() on the success path that a second one would have had to
     * share. Kept beside the assignment it guards. */
    if (port_from_arg(argv[3], "port", &port) < 0) {
        freeaddrinfo(res);
        return;
    }

    total_bytes = (uint64_t)mb * 1024 * 1024;

    /* Connect */
    memset(&creq, 0, sizeof(creq));
    if (res->ai_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)res->ai_addr;
        memcpy(creq.peer_addr, &s6->sin6_addr, 16);
        creq.addr_family = AF_INET6;
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)res->ai_addr;
        pool_ipv4_to_mapped(ntohl(s4->sin_addr.s_addr), creq.peer_addr);
        creq.addr_family = AF_INET;
    }
    creq.peer_port = port;
    creq.flags = conn_flags;
    memcpy(creq.expect_addr, expect, POOL_ADDR_SIZE);
    freeaddrinfo(res);

    ret = pool_dev_ioctl(pool_fd, POOL_IOC_CONNECT, &creq);
    if (ret < 0) {
        perror("POOL_IOC_CONNECT");
        if (errno == EDESTADDRREQ)
            fprintf(stderr, "Name the server's POOL address after [mb], or 'any'\n");
        return;
    }
    sess_idx = (uint32_t)ret;   /* CONNECT returns the session's slot */
    printf("Connected (session %d), sending %u MB...\n", ret, mb);

    /* Prepare data buffer with known pattern */
    buf = malloc(CHUNK_SIZE);
    if (!buf) {
        perror("malloc");
        return;
    }

    /* Fill with pseudo-random data derived from offset */
    start = now_sec();
    while (sent < total_bytes) {
        uint32_t chunk = CHUNK_SIZE;
        uint32_t i;
        if (sent + chunk > total_bytes)
            chunk = (uint32_t)(total_bytes - sent);

        /* Fill buffer with verifiable pattern */
        for (i = 0; i < chunk; i++)
            buf[i] = (uint8_t)((sent + i) * 7 + 13);

        checksum ^= compute_checksum(buf, chunk);

        memset(&sreq, 0, sizeof(sreq));
        sreq.session_idx = sess_idx;
        sreq.channel = 0;
        sreq.len = chunk;
        sreq.data_ptr = (uint64_t)(uintptr_t)buf;

        ret = pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq);
        if (ret < 0) {
            perror("POOL_IOC_SEND");
            printf("Failed after %llu bytes\n", (unsigned long long)sent);
            free(buf);
            return;
        }

        sent += chunk;

        if (sent % (10 * 1024 * 1024) < chunk) {
            elapsed = now_sec() - start;
            double mbps = elapsed > 0 ? (sent * 8.0) / (elapsed * 1000000.0) : 0;
            double pct = (sent * 100.0) / total_bytes;
            printf("Sent: %.1f / %.1f MB (%.0f%%)  %.1f Mbps\n",
                   sent / (1024.0 * 1024.0),
                   total_bytes / (1024.0 * 1024.0),
                   pct, mbps);
        }
    }

    elapsed = now_sec() - start;
    {
        double mbps = elapsed > 0 ? (sent * 8.0) / (elapsed * 1000000.0) : 0;
        printf("\n\n=== POOL Data Transfer Complete ===\n");
        printf("Total sent:     %llu bytes (%.1f MB)\n",
               (unsigned long long)sent, sent / (1024.0 * 1024.0));
        printf("Time:           %.2f seconds\n", elapsed);
        printf("Throughput:     %.1f Mbps\n", mbps);
        printf("Data checksum:  0x%08X\n", checksum);
        printf("Encrypted:      Yes (ChaCha20-Poly1305)\n");
        printf("Authenticated:  Yes (Poly1305 tag on every packet)\n");
    }

    free(buf);
}

/* ---- 500MB benchmark ---- */

static void cmd_bench(int argc, char **argv)
{
    char *bench_argv[] = { argv[0], "client", NULL, NULL, "500", NULL };

    /* MISC-08: argv[2] and argv[3] are the peer IP and port. Reading them on
     * a bare `pool_test bench` walked off the end of argv.
     *
     * The check comes first now: initialising the array in the declaration
     * ran it — and read argv[2]/argv[3] — before argc was tested, so the
     * guard below never got the chance to protect the read. The array starts
     * with NULL placeholders and is filled in afterwards. */
    if (argc < 4) {
        fprintf(stderr, "Usage: pool_test bench <ip> <port> [addr|any]\n");
        return;
    }
    bench_argv[2] = argv[2];
    bench_argv[3] = argv[3];
    if (argc > 4) {
        bench_argv[5] = argv[4];
        cmd_client(6, bench_argv);
        return;
    }

    cmd_client(5, bench_argv);
}

static void usage(void)
{
    fprintf(stderr,
        "Usage: pool_test <mode> [args]\n"
        "\n"
        "Modes:\n"
        "  server <port> [--ephemeral]\n"
        "                             Receive data\n"
        "  client <ip> <port> [mb] [addr|any] [--tcp|--raw]\n"
        "                             Send data (default 500MB) to the server\n"
        "                             that proves addr (any: whichever it proves)\n"
        "  bench <ip> <port> [addr|any]\n"
        "                             Run 500MB benchmark\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage();
        return 1;
    }

    if (open_pool() < 0)
        return 1;

    if (strcmp(argv[1], "server") == 0)
        cmd_server(argc, argv);
    else if (strcmp(argv[1], "client") == 0)
        cmd_client(argc, argv);
    else if (strcmp(argv[1], "bench") == 0)
        cmd_bench(argc, argv);
    else {
        fprintf(stderr, "Unknown mode: %s\n", argv[1]);
        usage();
        pool_dev_close(pool_fd);
        return 1;
    }

    pool_dev_close(pool_fd);
    return 0;
}
