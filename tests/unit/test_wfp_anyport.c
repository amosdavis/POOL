/*
 * test_wfp_anyport.c -- unit tests for the Windows any-port POOL verdict,
 * outbound CHALLENGE probe validation, and peer capability cache
 * (windows/driver/pool_wfp_verdict.h).
 *
 * Includes the exact header pool.sys compiles so the tests exercise the
 * production predicates rather than copies.
 */
#include <stdio.h>
#include <string.h>

#include "../../windows/driver/pool_wfp_verdict.h"

static int checks;
static int failures;

#define CHECK(cond, what) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, what); \
    } \
} while (0)

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}

static void put_be64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v & 0xFF);
}

static void make_hs_hdr(uint8_t hdr[POOL_HEADER_SIZE], uint8_t version,
                        uint8_t pkt_type, uint64_t ts_ns, uint16_t plen)
{
    memset(hdr, 0, POOL_HEADER_SIZE);
    hdr[0] = (uint8_t)((version << 4) | (pkt_type & 0x0F));
    put_be64(hdr + 36, ts_ns);
    put_be16(hdr + 44, plen);
}

static void test_inbound_verdicts(void)
{
    const uint64_t now = 1700000000ULL * 1000000000ULL;
    const uint64_t win = (uint64_t)POOL_HS2_TS_WINDOW_SEC * 1000000000ULL;
    uint8_t hdr[POOL_HEADER_SIZE];
    uint8_t big[128];

    /* Empty / NULL */
    CHECK(pool_wfp_inbound_verdict(NULL, 0, now, 1) == POOL_WFP_V_WAIT,
          "NULL buffer waits");
    CHECK(pool_wfp_inbound_verdict(hdr, 0, now, 1) == POOL_WFP_V_WAIT,
          "zero-length buffer waits");

    /* Valid INIT */
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now,
                (uint16_t)(1200 + POOL_MLKEM768_PKBYTES));
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_POOL,
          "valid INIT accepted");
    memset(big, 0, sizeof(big));
    memcpy(big, hdr, POOL_HEADER_SIZE);
    CHECK(pool_wfp_inbound_verdict(big, sizeof(big), now, 1) == POOL_WFP_V_POOL,
          "valid INIT with trailing payload accepted");

    /* Partial INIT (< 48 bytes) waits */
    CHECK(pool_wfp_inbound_verdict(hdr, 1, now, 1) == POOL_WFP_V_WAIT,
          "1-byte INIT type byte waits");
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE - 1, now, 1) == POOL_WFP_V_WAIT,
          "47-byte INIT waits");

    /* Without its KEM key the node answers no handshake at all */
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 0) == POOL_WFP_V_TCP,
          "INIT treated as TCP when KEM absent");
    CHECK(pool_wfp_inbound_verdict(hdr, 1, now, 0) == POOL_WFP_V_TCP,
          "1-byte INIT treated as TCP when KEM absent");

    /* An INIT of an older version is not one this node answers */
    make_hs_hdr(hdr, POOL_VERSION - 1, POOL_PKT_INIT, now,
                (uint16_t)(1200 + POOL_MLKEM768_PKBYTES));
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "older version INIT is TCP");
    CHECK(pool_wfp_inbound_verdict(hdr, 1, now, 1) == POOL_WFP_V_TCP,
          "1-byte older version INIT is TCP");

    /* Plain protocols -> immediate TCP */
    CHECK(pool_wfp_inbound_verdict((const uint8_t *)"GET / HTTP/1.1\r\n", 16, now, 1) == POOL_WFP_V_TCP,
          "HTTP GET is plain TCP");
    CHECK(pool_wfp_inbound_verdict((const uint8_t *)"SSH-2.0-OpenSSH\r\n", 17, now, 1) == POOL_WFP_V_TCP,
          "SSH banner is plain TCP");
    {
        static const uint8_t tls_ch[5] = { 0x16, 0x03, 0x01, 0x02, 0x00 };
        CHECK(pool_wfp_inbound_verdict(tls_ch, sizeof(tls_ch), now, 1) == POOL_WFP_V_TCP,
              "TLS ClientHello is plain TCP");
    }

    /* Wrong packet type / version */
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_DATA, now, 1200);
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "DATA packet on fresh stream is TCP");
    make_hs_hdr(hdr, 2, POOL_PKT_INIT, now, 1200);
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "version 2 INIT is TCP");

    /* Timestamp window (P10) */
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now + win, 1200);
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_POOL,
          "timestamp at +window edge accepted");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now - win, 1200);
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_POOL,
          "timestamp at -window edge accepted");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now + win + 1, 1200);
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "future timestamp past window is TCP");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now - win - 1, 1200);
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "stale timestamp past window is TCP");

    /* Payload length bounds */
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now, POOL_HS2_INIT_MIN);
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_POOL,
          "min payload_len accepted");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now, POOL_HS2_INIT_MIN - 1);
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "undersized payload_len is TCP");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now, (uint16_t)POOL_WFP_INIT_MAX);
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_POOL,
          "max payload_len accepted");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now, (uint16_t)(POOL_WFP_INIT_MAX + 1));
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "oversized payload_len is TCP");

    /* Non-zero header fields rejected */
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now, 1200);
    hdr[1] = 1;
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "non-zero reserved0 rejected");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now, 1200);
    hdr[3] = 1;
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "non-zero flags rejected");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now, 1200);
    hdr[20] = 0xAA;
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "non-zero session_id rejected");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now, 1200);
    hdr[46] = 1;
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "non-zero channel rejected");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_INIT, now, 1200);
    hdr[47] = 1;
    CHECK(pool_wfp_inbound_verdict(hdr, POOL_HEADER_SIZE, now, 1) == POOL_WFP_V_TCP,
          "non-zero reserved1 rejected");
}

static void test_challenge_validator(void)
{
    const uint64_t now = 1700000000ULL * 1000000000ULL;
    const uint64_t win = (uint64_t)POOL_HS2_TS_WINDOW_SEC * 1000000000ULL;
    uint8_t hdr[POOL_HEADER_SIZE];
    uint8_t http[POOL_HEADER_SIZE];

    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_CHALLENGE, now, 2000);
    CHECK(pool_wfp_challenge_valid(hdr, POOL_HEADER_SIZE, now, POOL_VERSION) == 1,
          "valid CHALLENGE accepted");
    CHECK(pool_wfp_challenge_valid(hdr, POOL_HEADER_SIZE - 1, now, POOL_VERSION) == 0,
          "truncated CHALLENGE rejected");
    CHECK(pool_wfp_challenge_valid(NULL, POOL_HEADER_SIZE, now, POOL_VERSION) == 0,
          "NULL CHALLENGE rejected");

    /* Plain protocol banner padded to 80 bytes */
    memset(http, ' ', sizeof(http));
    memcpy(http, "HTTP/1.1 400 Bad Request\r\n", 26);
    CHECK(pool_wfp_challenge_valid(http, sizeof(http), now, POOL_VERSION) == 0,
          "HTTP response rejected");

    /* Wrong type / wrong version */
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_CLOSE, now, 644);
    CHECK(pool_wfp_challenge_valid(hdr, POOL_HEADER_SIZE, now, POOL_VERSION) == 0,
          "CLOSE packet rejected by probe");
    make_hs_hdr(hdr, POOL_VERSION - 1, POOL_PKT_CHALLENGE, now, 2000);
    CHECK(pool_wfp_challenge_valid(hdr, POOL_HEADER_SIZE, now, POOL_VERSION) == 0,
          "version mismatch rejected by probe");
    CHECK(pool_wfp_challenge_valid(hdr, POOL_HEADER_SIZE, now, POOL_VERSION - 1) == 0,
          "a probe expecting another version accepts nothing");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_CHALLENGE, now, POOL_HS2_CHAL_FIXED);
    CHECK(pool_wfp_challenge_valid(hdr, POOL_HEADER_SIZE, now, POOL_VERSION) == 0,
          "CHALLENGE too short for the KEM key rejected");

    /* Stale CHALLENGE / bad length / non-zero session_id */
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_CHALLENGE, now - win - 1, 2000);
    CHECK(pool_wfp_challenge_valid(hdr, POOL_HEADER_SIZE, now, POOL_VERSION) == 0,
          "stale CHALLENGE rejected");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_CHALLENGE, now, POOL_HS2_CHAL_FIXED_PQ - 1);
    CHECK(pool_wfp_challenge_valid(hdr, POOL_HEADER_SIZE, now, POOL_VERSION) == 0,
          "short CHALLENGE payload rejected");
    make_hs_hdr(hdr, POOL_VERSION, POOL_PKT_CHALLENGE, now, 2000);
    hdr[25] = 0x55;
    CHECK(pool_wfp_challenge_valid(hdr, POOL_HEADER_SIZE, now, POOL_VERSION) == 0,
          "non-zero session_id CHALLENGE rejected");
}

static void make_v4_addr(uint8_t out[16], uint8_t d)
{
    memset(out, 0, 16);
    out[10] = 0xFF;
    out[11] = 0xFF;
    out[12] = 10;
    out[13] = 0;
    out[14] = 0;
    out[15] = d;
}

static void test_peer_cache(void)
{
    struct pool_wfp_peer_cache c;
    uint8_t a1[16], a2[16], v6[16];
    uint64_t t = 1000000000ULL;
    int i;

    pool_wfp_peer_cache_init(&c);
    make_v4_addr(a1, 1);
    make_v4_addr(a2, 2);
    memset(v6, 0x20, sizeof(v6));

    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 80, t) == POOL_WFP_PEER_UNKNOWN,
          "empty cache returns UNKNOWN");

    /* YES entry and TTL */
    pool_wfp_peer_cache_set(&c, a1, 80, POOL_WFP_PEER_YES, t);
    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 80, t + 1000) == POOL_WFP_PEER_YES,
          "cached YES hit");
    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 443, t + 1000) == POOL_WFP_PEER_UNKNOWN,
          "different port on same IP is separate");
    CHECK(pool_wfp_peer_cache_lookup(&c, a2, 80, t + 1000) == POOL_WFP_PEER_UNKNOWN,
          "different IP is separate");
    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 80, t + POOL_WFP_PEER_YES_TTL_NS - 1) == POOL_WFP_PEER_YES,
          "YES valid before TTL");
    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 80, t + POOL_WFP_PEER_YES_TTL_NS) == POOL_WFP_PEER_UNKNOWN,
          "YES expires at TTL");

    /* NO entry and TTL */
    pool_wfp_peer_cache_set(&c, a1, 80, POOL_WFP_PEER_NO, t);
    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 80, t + POOL_WFP_PEER_NO_TTL_NS - 1) == POOL_WFP_PEER_NO,
          "NO valid before TTL");
    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 80, t + POOL_WFP_PEER_NO_TTL_NS) == POOL_WFP_PEER_UNKNOWN,
          "NO expires at TTL");

    /* Invalidation and IPv6 */
    pool_wfp_peer_cache_set(&c, v6, 8443, POOL_WFP_PEER_YES, t);
    CHECK(pool_wfp_peer_cache_lookup(&c, v6, 8443, t + 10) == POOL_WFP_PEER_YES,
          "IPv6 entry cached");
    pool_wfp_peer_cache_invalidate(&c, v6, 8443);
    CHECK(pool_wfp_peer_cache_lookup(&c, v6, 8443, t + 20) == POOL_WFP_PEER_UNKNOWN,
          "invalidated entry cleared");

    /* Fill cache past 256 entries -> LRU evicts oldest unused */
    pool_wfp_peer_cache_init(&c);
    for (i = 0; i < POOL_WFP_PEER_CACHE_SIZE; i++) {
        uint8_t ip[16];
        make_v4_addr(ip, (uint8_t)(i & 0xFF));
        ip[13] = (uint8_t)(i >> 8);
        pool_wfp_peer_cache_set(&c, ip, (uint16_t)(1000 + i),
                                POOL_WFP_PEER_YES, t + (uint64_t)i * 100ULL);
    }
    /* Touch entry 0 so entry 1 becomes the LRU */
    make_v4_addr(a1, 0);
    a1[13] = 0;
    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 1000, t + 50000ULL) == POOL_WFP_PEER_YES,
          "entry 0 refreshed by lookup");

    /* Insert one more entry -> must evict entry 1, keeping entry 0 */
    make_v4_addr(a2, 99);
    a2[13] = 5;
    pool_wfp_peer_cache_set(&c, a2, 9000, POOL_WFP_PEER_NO, t + 60000ULL);

    CHECK(pool_wfp_peer_cache_lookup(&c, a2, 9000, t + 60001ULL) == POOL_WFP_PEER_NO,
          "new entry stored after eviction");
    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 1000, t + 60001ULL) == POOL_WFP_PEER_YES,
          "recently used entry 0 survived eviction");
    make_v4_addr(a1, 1);
    a1[13] = 0;
    CHECK(pool_wfp_peer_cache_lookup(&c, a1, 1001, t + 60001ULL) == POOL_WFP_PEER_UNKNOWN,
          "oldest entry 1 was evicted");
}

int main(void)
{
    test_inbound_verdicts();
    test_challenge_validator();
    test_peer_cache();
    printf("test_wfp_anyport: %d check(s), %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
