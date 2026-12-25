/*
 * test_tko_verdict.c -- the per-connection verdict, run.
 *
 * RT-T01 and RT-T02 (spec/RUNTIME_INTEGRITY.md section 2.7) are about the one
 * decision linux/pool_takeover.c makes per connection: whether the stream a
 * userspace listener just accepted is POOL or plain TCP. That decision is
 * pool_tko_verdict(), and it is `static` in a 1,475-line kernel translation
 * unit, so the only way to run it on a hosted toolchain is to compile the unit
 * itself -- the same reasoning as tests/unit/test_wfp_ports.c, which compiles
 * the header pool.sys includes rather than a copy of what is in it.
 *
 * So this includes linux/pool_takeover.c and calls the real function. Nothing
 * here restates the predicate: every case below feeds it bytes and checks the
 * enum it returns, so a change to the verdict changes this test's result and
 * not merely its wording. Three symbols pool_takeover.c references and no stub
 * defines are supplied here (tcp_prot, tcpv6_prot, pool) plus pool_ident_loaded,
 * which is the same arrangement platform_hooks.c makes for pool_hs2.c.
 *
 * The clock is the interesting part. pool_tko_verdict() compares the INIT's
 * timestamp against ktime_get_real_ns() (P10, the spec 13.8 window), and
 * kstub.h's copy returns a constant zero. Overriding it with a macro -- before
 * the .c is included, so the module's call sites expand to it -- makes the
 * window two-sided testable: "now" becomes a value this file chooses, and the
 * boundary is measured at +-POOL_HS2_TS_WINDOW_SEC exactly rather than argued
 * about. Without that, every timestamp is "in the past by however much" and the
 * upper edge of the window is never exercised.
 *
 * Cases are drawn from the decision table in docs/linux-any-port.md, which is
 * the user-visible statement of the same contract.
 */
#include <stdio.h>
#include <string.h>

/* The stub's ktime_get_real_ns() returns 0. A macro shadowing it lets each
 * case place "now" wherever the boundary it is testing needs. Defined before
 * the include below, which is where every call site lives. */
static uint64_t tko_now_ns;
#define ktime_get_real_ns() (tko_now_ns)

struct proto tcp_prot;
struct proto tcpv6_prot;
struct pool_state pool;

int pool_ident_loaded(void) { return 1; }

#include "../../linux/pool_takeover.c"

#define NSEC 1000000000ULL
#define WIN_NS ((uint64_t)POOL_HS2_TS_WINDOW_SEC * NSEC)

static int checks;
static int failures;

/* A well-formed INIT header the way the module's own listener answers one:
 * ver_type 0x50 (version 5, type INIT), a payload length the handshake
 * buffer can hold, and the timestamp at `ts`.
 *
 * The two multi-byte fields go in through cpu_to_be64/cpu_to_be16 and are
 * memcpy'd at the offsets pool_tko_verdict() reads them from, so the test
 * mirrors the module's own encode/decode pair rather than assuming an
 * endianness. That matters here: kstub.h:450-455 defines cpu_to_be64 and
 * be64_to_cpu as the identity, so a harness that hand-wrote big-endian bytes
 * would read them back swapped on this host and every POOL case would fail for
 * a reason that has nothing to do with the verdict. memcpy also keeps the
 * packed struct's unaligned fields legal. */
static void mk_init(u8 *h, uint16_t plen, uint64_t ts)
{
    __be64 bts = cpu_to_be64(ts);
    __be16 bpl = cpu_to_be16(plen);

    memset(h, 0, POOL_HEADER_SIZE);
    h[0] = (u8)((POOL_VERSION << 4) | POOL_PKT_INIT);
    memcpy(h + offsetof(struct pool_header, timestamp), &bts, sizeof(bts));
    memcpy(h + offsetof(struct pool_header, payload_len), &bpl, sizeof(bpl));
}

static const char *verdict_name(int v)
{
    switch (v) {
    case POOL_TKO_V_WAIT: return "WAIT";
    case POOL_TKO_V_TCP:  return "TCP";
    case POOL_TKO_V_POOL: return "POOL";
    default:              return "?";
    }
}

struct vcase {
    const char *name;
    int n;                 /* how many bytes are on the wire */
    void (*build)(u8 *h);  /* fill the buffer; the tail is zeroed by the runner */
    int want;
    const char *why;
};

static void run_case(const struct vcase *c)
{
    u8 h[POOL_HEADER_SIZE];
    int got;

    checks++;
    memset(h, 0xEE, sizeof(h));       /* a wrong verdict must not pass by luck */
    if (c->build)
        c->build(h);
    got = pool_tko_verdict(h, c->n);

    if (got == c->want) {
        printf("  ok   %-42s n=%-3d -> %s\n", c->name, c->n,
               verdict_name(got));
        return;
    }
    failures++;
    printf("  FAIL %-42s n=%-3d -> %s, wanted %s (%s)\n", c->name, c->n,
           verdict_name(got), verdict_name(c->want), c->why);
}

/* ---- the builders ---- */

static void b_nothing(u8 *h) { (void)h; }

static void b_http(u8 *h) { h[0] = 'G'; }            /* GET / HTTP/1.1 */
static void b_tls(u8 *h) { h[0] = 0x16; }            /* TLS handshake record */
static void b_ssh(u8 *h) { h[0] = 'S'; h[1] = 'S'; } /* SSH-2.0-... */

static void b_init_ok(u8 *h)
{
    mk_init(h, POOL_HS2_INIT_MIN, tko_now_ns);
}

static void b_init_plen_max(u8 *h)
{
    mk_init(h, POOL_HS_BUF_SIZE, tko_now_ns);
}

static void b_init_plen_short(u8 *h)
{
    mk_init(h, POOL_HS2_INIT_MIN - 1, tko_now_ns);
}

static void b_init_plen_huge(u8 *h)
{
    mk_init(h, POOL_HS_BUF_SIZE + 1, tko_now_ns);
}

static void b_init_stale(u8 *h)
{
    mk_init(h, POOL_HS2_INIT_MIN, tko_now_ns - WIN_NS - 1);
}

static void b_init_future(u8 *h)
{
    mk_init(h, POOL_HS2_INIT_MIN, tko_now_ns + WIN_NS + 1);
}

static void b_init_edge_past(u8 *h)
{
    mk_init(h, POOL_HS2_INIT_MIN, tko_now_ns - WIN_NS);
}

static void b_init_edge_future(u8 *h)
{
    mk_init(h, POOL_HS2_INIT_MIN, tko_now_ns + WIN_NS);
}

static void b_wrong_version(u8 *h)
{
    mk_init(h, POOL_HS2_INIT_MIN, tko_now_ns);
    h[0] = (uint8_t)(((POOL_VERSION + 1) << 4) | POOL_PKT_INIT);
}

static void b_right_version_other_pkt(u8 *h)
{
    mk_init(h, POOL_HS2_INIT_MIN, tko_now_ns);
    h[0] = (uint8_t)((POOL_VERSION << 4) | POOL_PKT_DATA);
}

static void b_partial_init(u8 *h)
{
    mk_init(h, POOL_HS2_INIT_MIN, tko_now_ns);   /* the runner trims n */
}

int main(void)
{
    static const struct vcase cases[] = {
        /* The three "not POOL at a glance" rows of the doc's table. */
        { "nothing received yet", 0, b_nothing, POOL_TKO_V_WAIT,
          "an empty stream is not a verdict; the reader waits" },
        { "the first byte is HTTP", 1, b_http, POOL_TKO_V_TCP,
          "a plain client's first byte decides it" },
        { "the first byte is a TLS record", 1, b_tls, POOL_TKO_V_TCP,
          "TLS starts with 0x16, which is not an INIT" },
        { "the first bytes are an SSH banner", 2, b_ssh, POOL_TKO_V_TCP,
          "a server-speaks-first service writes before any INIT" },

        /* A right version but the wrong packet, and the wrong version. */
        { "version 4 but a DATA packet", POOL_HEADER_SIZE,
          b_right_version_other_pkt, POOL_TKO_V_TCP,
          "only INIT starts a handshake" },
        { "INIT but the wrong version", POOL_HEADER_SIZE,
          b_wrong_version, POOL_TKO_V_TCP,
          "the version nibble is compared, not masked off" },

        /* A partial header: WAIT while it is short, POOL once it is whole. */
        { "a partial INIT header", POOL_HEADER_SIZE - 1, b_partial_init,
          POOL_TKO_V_WAIT,
          "the sniff bound exists for exactly this case (RT-T02)" },
        { "a whole INIT header", POOL_HEADER_SIZE, b_init_ok, POOL_TKO_V_POOL,
          "the row that makes any-port work at all" },
        { "payload_len one below the minimum", POOL_HEADER_SIZE,
          b_init_plen_short, POOL_TKO_V_TCP,
          "an INIT the handshake buffer could not serve" },
        { "payload_len at the minimum", POOL_HEADER_SIZE, b_init_ok,
          POOL_TKO_V_POOL, "the lower edge is inclusive" },
        { "payload_len at the buffer size", POOL_HEADER_SIZE,
          b_init_plen_max, POOL_TKO_V_POOL, "the upper edge is inclusive" },
        { "payload_len one above the buffer", POOL_HEADER_SIZE,
          b_init_plen_huge, POOL_TKO_V_TCP,
          "POOL_HS_BUF_SIZE is a bound, not a suggestion" },

        /* P10: the timestamp window, measured at both edges. */
        { "timestamp at -30 s exactly", POOL_HEADER_SIZE, b_init_edge_past,
          POOL_TKO_V_POOL, "the window is closed, not open" },
        { "timestamp at +30 s exactly", POOL_HEADER_SIZE, b_init_edge_future,
          POOL_TKO_V_POOL, "the window is two-sided" },
        { "timestamp 1 ns past -30 s", POOL_HEADER_SIZE, b_init_stale,
          POOL_TKO_V_TCP, "a stale INIT is a replay, or a slow clock" },
        { "timestamp 1 ns past +30 s", POOL_HEADER_SIZE, b_init_future,
          POOL_TKO_V_TCP, "a future INIT is a fast clock, or an attack" },
    };
    size_t i;

    tko_now_ns = 1765000000ULL * NSEC;      /* an arbitrary fixed "now" */

    puts("pool_tko_verdict -- the decision linux/pool_takeover.c makes");
    printf("  POOL_VERSION = %d, POOL_PKT_INIT = 0x%02x, expected ver_type 0x%02x\n",
           POOL_VERSION, POOL_PKT_INIT, (POOL_VERSION << 4) | POOL_PKT_INIT);
    printf("  POOL_HEADER_SIZE = %u, POOL_HS2_INIT_MIN = %u, POOL_HS_BUF_SIZE = %u\n",
           (unsigned)POOL_HEADER_SIZE, (unsigned)POOL_HS2_INIT_MIN,
           (unsigned)POOL_HS_BUF_SIZE);
    printf("  POOL_HS2_TS_WINDOW_SEC = %u, POOL_TKO_SNIFF_MS = %u\n\n",
           (unsigned)POOL_HS2_TS_WINDOW_SEC, (unsigned)POOL_TKO_SNIFF_MS);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        run_case(&cases[i]);

    /* The sniff bound is quoted as 250 ms in RT-T02, in TKO-12's comment and
     * in docs/linux-any-port.md's table. A silent change would leave all three
     * wrong, and none of them would fail. */
    checks++;
    if (POOL_TKO_SNIFF_MS == 250) {
        printf("  ok   %-42s      -> 250\n", "the documented sniff bound");
    } else {
        failures++;
        printf("  FAIL %-42s      -> %u\n", "the documented sniff bound",
               (unsigned)POOL_TKO_SNIFF_MS);
    }

    printf("\n%d case(s), %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}