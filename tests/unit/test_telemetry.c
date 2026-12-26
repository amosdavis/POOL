/*
 * test_telemetry.c -- the per-session telemetry arithmetic, run.
 *
 *   make -C tests/unit check
 *
 * The three helpers at the top of linux/pool_telemetry.c are what fills
 * struct pool_session's telemetry: the EWMA RTT and jitter, the
 * bytes/sec estimate and the loss rate (RTT and loss for IP 253 sessions:
 * a TCP session reports TCP's own figures, pool_telemetry_sample_tcp, and
 * test_tcp() pins that the packet-derived helpers leave those alone), all of which ride every HEARTBEAT
 * in the big-endian struct pool_telemetry that test_credit.c's test_telemetry()
 * checks the *wire format* of. This file checks the other half -- the
 * arithmetic that produces the numbers that go in -- which no test did until
 * now: test_credit.c asserts the fields are where the wire format says and in
 * the byte order the peer expects, and nothing asserted they held a number
 * worth sending.
 *
 * The change being pinned (commit 731d8af, after the security audit, and
 * the follow-up that landed on its own head) is the shape of the two rates,
 * not their order of operations. 731d8af's message says both rates "divided
 * before multiplying" and truncated to zero; that does not match the source
 * it describes. What 731d8af^ actually read was
 *
 *   bps = (bytes_sent * 8ULL * 1000000000ULL) / elapsed_ns;
 *   loss_rate_ppm = (packets_lost * 1000000ULL) / total;
 *
 * i.e. multiply-first already, with no truncation to zero anywhere. The
 * commit's restatement as `bytes_sent * 8000000000ULL` and
 * `packets_lost * 1000000ULL` is the same number written with one constant
 * instead of two, so nothing about the *quotients* changed. What the commit
 * added is the ceiling: both multipliers saturate at the 32-bit wire
 * field's ceiling (4.29 Gbps, 100%) instead of wrapping, because the
 * counters never reset and a wrap corrupts every later sample rather than
 * one. The follow-up then fixed what the ceiling papered over:
 *
 *   - throughput is a PER-INTERVAL delta now, not a cumulative average.
 *     The cumulative form's wrap point is ~0ULL / 8e9 -- 2.3 GB, which the
 *     original comment mislabelled 2.3 EB -- and even below it a cumulative
 *     average pins the field at the wire ceiling for the rest of a
 *     long-lived session's life after any single send large enough to cross
 *     it. The interval form (tput_ns/tput_bytes, as the Windows engine has
 *     always kept) divides the bytes the interval actually carried and
 *     reports the rate the interval actually ran at.
 *   - a clamp on the loss quotient, because packets_lost is fed by the gap
 *     accounting in pool_net_recv_packet() and a gap can overshoot the true
 *     loss, so packets_lost > total is reachable and the ratio must not
 *     exceed the field's 100%.
 *
 * So the cases below are written against THAT, and the divide-first rows the
 * commit message describes are kept anyway -- as guards on a regression
 * nobody has written yet, and as the reason a reader who trusts the message
 * finds out here that it was wrong rather than in the source.
 *
 * How a test catches this: each case below states the number the arithmetic
 * owes at a boundary, at a value chosen so a *wrong* form gives a different
 * answer. 2000 bytes over 2 s is 8000 bps and divide-first would print 0;
 * `packets_lost = 1` of 1000 is 1000 ppm and divide-first would print 0; a
 * saturating counter is 0xFFFFFFFF and a wrapping one is 6. So a regression
 * here is a failing case rather than a 0 or a wrapped number on a screen.
 *
 * `make -C tests/unit check` runs it; the last line is the total.
 *
 * The file INCLUDES linux/pool_telemetry.c rather than linking it, the way
 * test_tko_verdict.c does: the helpers are three of the file's five symbols
 * and the other two (the heartbeat thread) reach into the whole module, so
 * compiling the unit in gives the real functions without a second copy of
 * the arithmetic to drift. The clock is the interesting part --
 * pool_telemetry_record_send() derives elapsed_ns from ktime_get_ns(), and
 * kstub.h's copy returns a constant zero, which would make every case here
 * divide by zero. A macro shadows it before the include, so "now" is a value
 * this file places and the elapsed_ns == 0 guard is a boundary it can reach
 * rather than a line it argues about. The symbols no stub defines
 * (tcp_prot, tcpv6_prot, pool, jiffies, ...) and the eight functions
 * pool_telemetry.c's heartbeat thread calls are supplied here, the same
 * arrangement test_tko_verdict.c makes for its four.
 *
 * Only the three helpers are exercised; pool_heartbeat_fn(),
 * pool_telemetry_init() and pool_telemetry_cleanup() are compiled in and
 * never called, which is what keeps the stub set above small.
 */
#include <stdio.h>
#include <string.h>

/* ---- the clock, shadowed ---- */

/* kstub.h's ktime_get_ns() returns 0 (kstub.h:571). record_send() computes
 * elapsed_ns = ktime_get_ns() - sess->connect_time, so with the stub every
 * elapsed_ns is 0 and the guard skips the whole throughput path -- which is
 * the one path this file is about. The macro is defined before the include
 * below, which is where every call site lives, so the module's own call
 * sites expand to it. */
static uint64_t tko_now_ns;
#define ktime_get_ns() (tko_now_ns)

/* ---- what no stub defines, and what the heartbeat thread calls ---- */

/* Forward-declared here because the stubs below take pointers to it and
 * linux/pool_internal.h -- reached through the include further down -- is
 * what completes the type. Without this the parameter list declares a new
 * struct scoped to itself and the header's prototype then conflicts. */
struct pool_session;

struct proto tcp_prot;
struct proto tcpv6_prot;
struct pool_state pool;
unsigned long jiffies;
struct task_struct *_pool_kstub_current;
struct net_generic_stub init_net;
struct tracepoint *__start___tracepoints_ptrs;
struct tracepoint *__stop___tracepoints_ptrs;

/* What linux/pool_telemetry.c's heartbeat thread calls that no stub defines
 * and no translation unit here provides. Eight functions, all of them
 * reachable only from pool_heartbeat_fn(), pool_telemetry_init() and
 * pool_telemetry_cleanup() -- none of which runs in this file, since the
 * heartbeat thread is compiled in and never started. They exist so the file
 * LINKS; the three helpers under test call none of them.
 *
 * Signatures are linux/pool_internal.h's, which the include below pulls in,
 * so a drift in either direction is a compile error rather than a link that
 * happens to work. pool_journal_head() is the one worth naming: it is
 * declared `uint8_t out[32]` there, so the definition carries the array form
 * too -- a `uint8_t *` here would compile and disagree.
 *
 * `struct pool_session` is forward-declared above for the same reason: these
 * definitions come *before* the include that completes the type. */
int pool_crypto_runtime_selftest(void) { return 0; }
int pool_crypto_spot_check(void) { return 0; }
int pool_crypto_rng(void *buf, size_t len) { (void)buf; (void)len; return 0; }
void pool_journal_head(uint8_t out[32]) { (void)out; }
int pool_journal_degraded(void) { return 0; }
void pool_credit_heartbeat(struct pool_session *s) { (void)s; }
int pool_net_send_packet(struct pool_session *s, uint8_t type, uint16_t flags,
                         uint8_t channel, const void *payload, int payload_len)
{ (void)s; (void)type; (void)flags; (void)channel; (void)payload;
  (void)payload_len; return 0; }
int pool_session_rekey(struct pool_session *s) { (void)s; return 0; }

#include "../../linux/pool_telemetry.c"

/* ---- the constants the arithmetic is written against ----
 *
 * Spelled here rather than taken from the module, so a change to either side
 * is a mismatch this file reports instead of two agreeing wrong numbers.
 */
#define BPS_SCALE      8000000000ULL   /* bytes * 8e9 / ns            */
#define PPM_SCALE      1000000ULL      /* packets * 1e6 / packets     */
#define U32_CEIL       0xFFFFFFFFULL   /* the 32-bit wire field       */
#define SAMPLE_GATE_NS 1000000ULL      /* the 1 s interval gate       */
#define MAX_LOST       (~0ULL / PPM_SCALE)   /* ~1.8e12, the wrap point */

/* ---- the harness ----
 *
 * Same shape as test_credit.c's CHECK and test_tko_verdict.c's per-case
 * report, so `make -C tests/unit check` reads alike and tests/steps can map
 * the two: one line per case, "  ok   <name>" or "  FAIL <name>", and the
 * totals on the last line. */
static int checks;
static int failures;

static void expect_u64(uint64_t got, uint64_t want, const char *what,
                       const char *why)
{
    char g[32], w[32];

    snprintf(g, sizeof(g), "%llu", (unsigned long long)got);
    snprintf(w, sizeof(w), "%llu", (unsigned long long)want);
    checks++;
    if (got == want) {
        printf("  ok   %-46s -> %s\n", what, g);
        return;
    }
    failures++;
    printf("  FAIL %-46s -> %s, wanted %s (%s)\n", what, g, w, why);
}

#define CHECK_U64(got, want, why) expect_u64((uint64_t)(got), (uint64_t)(want), #got, why)

/* A session with nothing accumulated in it and a clock at `now`. Every field
 * the three helpers read starts at zero, which is the state pool_session_alloc
 * leaves them in. */
static struct pool_session sess;

static void sess_at(uint64_t now)
{
    memset(&sess, 0, sizeof(sess));
    /* IP 253: the transport whose RTT and loss these helpers measure. On
     * TCP the stream repairs every loss before a POOL packet is read, and
     * the figures are TCP's own (pool_telemetry_sample_tcp); test_tcp()
     * pins that the helpers leave such a session alone. */
    sess.transport = POOL_TRANSPORT_RAW;
    tko_now_ns = now;
}

/* ---- the cases ---- */

/* Throughput. Each states the session's interval state -- bytes already
 * sent, the interval's start (tput_ns/tput_bytes) -- and the bps the module
 * owes at that clock; the comment says what a wrong form would have
 * printed. record_send() samples per INTERVAL, not per call: a send inside
 * the 1 s gate after the previous sample adds to bytes_sent and waits, and
 * the sample that follows divides the whole interval's delta. That is the
 * shape windows/driver/pool_km_session.c's pool_km_telemetry_update() has
 * always had; the cumulative form it replaced pinned the field at the wire
 * ceiling for the rest of a long-lived session's life after any single send
 * large enough to cross it (see the header of this file). */
static void test_throughput(void)
{
    const uint64_t base = 1765000000ULL * 1000000000ULL;   /* an arbitrary "now" */

    puts("pool_telemetry_record_send -- throughput_bps");

    /* The guard: no connect_time, so no sample at all. This is the only
     * case that says the field is left alone rather than zeroed, and it is
     * the reason connect_time exists as a latch. */
    sess_at(base + 1000000);
    sess.connect_time = 0;
    sess.bytes_sent = 500;
    pool_telemetry_record_send(&sess, 500);
    CHECK_U64(sess.telemetry.throughput_bps, 0,
              "no connect_time: the helper must not sample at all");

    /* The clock gate: a send within 1 s of the interval's start does not
     * sample -- the interval is still open and accumulating. Without this
     * every send inside a second would report a rate over the time since
     * the PREVIOUS send, which is the burst-noise shape the cumulative
     * form had in a different guise. */
    sess_at(base + 500000000ULL);
    sess.connect_time = base;
    sess.bytes_sent = 1000;
    pool_telemetry_record_send(&sess, 1000);
    CHECK_U64(sess.telemetry.throughput_bps, 0,
              "a send inside the 1 s gate does not sample");
    CHECK_U64(sess.bytes_sent, 2000,
              "the gated send still accumulates into bytes_sent");

    /* A row that would have been silent under divide-first. The counter
     * holds 1000 and one more 1000 B lands 2 s after the interval's start,
     * so the sample divides 2000 B by 2 s: 8000 bps; divide-first would
     * have truncated 2000 / 2e9 to 0 and printed 0 bps forever. */
    sess_at(base + 2000000000ULL);
    sess.connect_time = base;
    sess.bytes_sent = 1000;
    pool_telemetry_record_send(&sess, 1000);
    CHECK_U64(sess.telemetry.throughput_bps, 8000,
              "1000 B already sent, 1000 more over 2 s, is 8000 bps");

    /* The scale point: 1 GB in exactly 1 s. 2^30 * 8e9 = 2^63 * 5, which
     * is inside uint64_t, so the multiply is exact and the answer
     * saturates the 32-bit field at 4.29 Gbps. This is the case that says
     * saturation is reached by a *real* quantity rather than only by the
     * wrap bound. */
    sess_at(base + 1000000000ULL);
    sess.connect_time = base;
    sess.bytes_sent = 1024ULL * 1024 * 1024;
    pool_telemetry_record_send(&sess, 1024ULL * 1024 * 1024);
    CHECK_U64(sess.telemetry.throughput_bps, U32_CEIL,
              "1 GB in 1 s is 8.59 Gbps, past the field's ceiling");

    /* Below the ceiling, the value the arithmetic owes exactly. 125000
     * already counted plus 125000 sent in 1 s is 250000 B/s = 2e6 bps, an
     * exact quotient with no saturation and no truncation. */
    sess_at(base + 1000000000ULL);
    sess.connect_time = base;
    sess.bytes_sent = 125000;
    pool_telemetry_record_send(&sess, 125000);
    CHECK_U64(sess.telemetry.throughput_bps, 2000000,
              "250 kB in 1 s is 2 Mbps, exactly");

    /* The other ceiling, and it is the one a real session reaches. With
     * an interval of 1 s the quotient is delta * 8, so the 32-bit field
     * clamps at 2^29 bytes in the interval: one below it the answer is
     * exact and below the ceiling, one above it the clamp takes it. Both
     * are asserted, because the clamp is a bound on the *wire* and the
     * arithmetic still owes the exact number up to that point. */
    sess_at(base + 1000000000ULL);
    sess.connect_time = base;
    sess.bytes_sent = (1u << 29) - 1;
    pool_telemetry_record_send(&sess, 0);
    CHECK_U64(sess.telemetry.throughput_bps, 4294967288ULL,
              "2^29 - 1 bytes in 1 s is 4294967288 bps, exact, not clamped");

    sess_at(base + 1000000000ULL);
    sess.connect_time = base;
    sess.bytes_sent = (1u << 29);
    pool_telemetry_record_send(&sess, 0);
    CHECK_U64(sess.telemetry.throughput_bps, U32_CEIL,
              "2^29 bytes in 1 s is 4294967296 bps, clamped to the field");

    /* The interval, not the session: this is the case the cumulative form
     * could not express. A session sends 5 GB in its first second -- one
     * past the ceiling, so that sample clamps -- and then sends nothing
     * for a second. The cumulative average would still be reporting
     * ~40 Gbps clamped to 4.29 Gbps forever; the interval reports the
     * quiet second's true 0 bps. No sess_at() between the two calls: the
     * interval state has to survive from the first sample to the second,
     * which is exactly what the field is for. */
    sess_at(base + 1000000000ULL);
    sess.connect_time = base;
    sess.bytes_sent = 5ULL * 1024 * 1024 * 1024;
    pool_telemetry_record_send(&sess, 0);
    CHECK_U64(sess.telemetry.throughput_bps, U32_CEIL,
              "5 GB in the first second clamps at the ceiling");
    tko_now_ns = base + 2000000000ULL;
    pool_telemetry_record_send(&sess, 0);
    CHECK_U64(sess.telemetry.throughput_bps, 0,
              "the quiet interval after it reports 0, not a stale average");

    /* The delta cannot wrap where the cumulative counter would: the
     * interval's bytes are bounded by what the interval can carry, so a
     * session whose 5 TiB counter has long since wrapped the cumulative
     * form's 2.3 GB wrap point -- the one a previous comment here
     * mislabelled 2.3 EB -- still reports its true rate. 2 GiB of delta
     * over 10000 s is 1.7 Mbps, exact and under the ceiling; the
     * cumulative form would divide 5 TiB of *counter* by the interval and
     * wrap on the way there. */
    sess_at(base + 10000000000000ULL);          /* 10000 s after base */
    sess.connect_time = base;
    sess.tput_ns = base;                        /* the interval runs from connect */
    sess.tput_bytes = 5ULL * 1024 * 1024 * 1024 * 1024 - (2ULL << 30);
    sess.bytes_sent = 5ULL * 1024 * 1024 * 1024 * 1024 - (2ULL << 30);
    pool_telemetry_record_send(&sess, 2ULL << 30);
    CHECK_U64(sess.telemetry.throughput_bps, 1717986,
              "2 GiB of delta over 10000 s is 1717986 bps, not a wrapped average");

    /* The counter accumulates, and a gated send does not resample: the
     * interval is still open, and the next real sample divides its whole
     * delta. Both halves are pinned: the gate holds the field, and the
     * bytes keep counting. */
    sess_at(base + 1000000000ULL);
    sess.connect_time = base;
    sess.bytes_sent = 0;
    pool_telemetry_record_send(&sess, 62500);
    CHECK_U64(sess.telemetry.throughput_bps, 500000,
              "62.5 kB in 1 s is 500 kbps");
    pool_telemetry_record_send(&sess, 62500);
    CHECK_U64(sess.telemetry.throughput_bps, 500000,
              "a gated send does not resample");
    CHECK_U64(sess.bytes_sent, 125000,
              "the gated send still accumulates");
    /* The same interval, sampled again: the delta is now the whole 125 kB
     * of it. */
    sess.tput_ns = base;
    sess.tput_bytes = 0;
    pool_telemetry_record_send(&sess, 0);
    CHECK_U64(sess.telemetry.throughput_bps, 1000000,
              "the next real sample divides the whole interval: 125 kB / 1 s");

    /* The delta's own bound, as the cumulative form's ceiling was: delta
     * past ~0ULL/8e9 would wrap the multiply, and the 1 s gate makes every
     * such delta a rate past 18.4 Gbps -- past the field's ceiling
     * whatever the elapsed is -- so saturating is exact. One byte past the
     * bound saturates; one below it, 2^29 bytes in 1 s, is exact (already
     * pinned above). */
    sess_at(base + 2000000000ULL);
    sess.connect_time = base;
    sess.tput_ns = base;
    sess.tput_bytes = 0;
    sess.bytes_sent = ~0ULL / 8000000000ULL + 1;
    pool_telemetry_record_send(&sess, 0);
    CHECK_U64(sess.telemetry.throughput_bps, U32_CEIL,
              "delta one past its bound saturates rather than wraps");
}

/* Loss rate. Same shape: (packets_recv, packets_lost) and the ppm owed. */
static void test_loss(void)
{
    puts("");
    puts("pool_telemetry_record_recv -- loss_rate_ppm");

    /* Nothing received and nothing lost: the total is zero and the field is
     * left alone, which is the guard. A division by zero here would be the
     * whole function. */
    sess_at(0);
    sess.packets_recv = 0;
    sess.packets_lost = 0;
    pool_telemetry_record_recv(&sess, 0);
    CHECK_U64(sess.telemetry.loss_rate_ppm, 0,
              "total == 0 leaves the field, divides nothing");

    /* A row that would have been silent under divide-first: 1 loss in 1000
     * packets is 1000 ppm, and packets_lost / total would have truncated
     * 1 / 1000 to 0 and printed 0 ppm -- a session losing one packet in a
     * thousand reporting a perfect path. The tree never had that form; this
     * is the guard against it coming back. */
    sess_at(0);
    sess.packets_recv = 999;
    sess.packets_lost = 1;
    pool_telemetry_record_recv(&sess, 100);
    CHECK_U64(sess.telemetry.loss_rate_ppm, 1000,
              "1 loss in 1000 packets is 1000 ppm; divide-first printed 0");

    /* A tenth: 10000 of 100000, i.e. 100000 ppm = 10%. */
    sess_at(0);
    sess.packets_recv = 90000;
    sess.packets_lost = 10000;
    pool_telemetry_record_recv(&sess, 100);
    CHECK_U64(sess.telemetry.loss_rate_ppm, 100000,
              "10% loss is 100000 ppm");

    /* The ceiling: everything lost. */
    sess_at(0);
    sess.packets_recv = 0;
    sess.packets_lost = 100;
    pool_telemetry_record_recv(&sess, 0);
    CHECK_U64(sess.telemetry.loss_rate_ppm, PPM_SCALE,
              "a total send that was all lost is 1000000 ppm");

    /* The quotient clamp, and what it is worth. The module tests
     * `packets_lost >= max_lost || packets_lost >= total` first and then
     * clamps the quotient again, which looks like belt-and-braces: it is,
     * and this file says which. packets_lost >= total is caught by the first
     * arm, so inside the else branch packets_lost < total always holds and
     * packets_lost * 1e6 / total is therefore < 1e6 -- the inner clamp can
     * never fire. That is an argument, not an observation, so the case below
     * pins the boundary that makes it true: one short of `total`, the
     * quotient is 999999 ppm and the clamp is silent. 90 lost of 100 total
     * is 900000 ppm, an exact quotient, and both forms agree there; what the
     * arithmetic owes at the boundary is the next case. */
    sess_at(0);
    sess.packets_recv = 10;
    sess.packets_lost = 90;
    pool_telemetry_record_recv(&sess, 0);
    CHECK_U64(sess.telemetry.loss_rate_ppm, 900000,
              "9 lost of 100 total is 900000 ppm");

    /* One short of `total`: the last case the exact branch can see, and the
     * one that makes the inner clamp provably dead rather than probably so.
     * packets_lost = 99 of packets_recv + lost = 100 is 990000 ppm. */
    sess_at(0);
    sess.packets_recv = 1;
    sess.packets_lost = 99;
    pool_telemetry_record_recv(&sess, 0);
    CHECK_U64(sess.telemetry.loss_rate_ppm, 990000,
              "one short of `total` is exact, so the clamp never fires");

    /* The saturation bound, one either side of it. MAX_LOST is the point
     * where packets_lost * 1e6 wraps; at it and past it the helper saturates,
     * one below it the quotient is exact and under the ceiling. */
    sess_at(0);
    sess.packets_recv = 1;
    sess.packets_lost = MAX_LOST;
    pool_telemetry_record_recv(&sess, 0);
    CHECK_U64(sess.telemetry.loss_rate_ppm, PPM_SCALE,
              "packets_lost at the wrap point saturates");

    sess_at(0);
    sess.packets_recv = 1;
    sess.packets_lost = MAX_LOST + 1;
    pool_telemetry_record_recv(&sess, 0);
    CHECK_U64(sess.telemetry.loss_rate_ppm, PPM_SCALE,
              "packets_lost past the wrap point saturates, not wraps");

    /* The exact path just below the wrap point. MAX_LOST is ~0ULL / 1e6, so
     * with one packet received and MAX_LOST - 1 lost the ratio is just under
     * 100% and the quotient is 999999 ppm -- one ppm short of the ceiling,
     * which is the whole difference between the saturating branch above and
     * the exact arithmetic here. */
    sess_at(0);
    sess.packets_recv = 1;
    sess.packets_lost = MAX_LOST - 1;
    pool_telemetry_record_recv(&sess, 0);
    CHECK_U64(sess.telemetry.loss_rate_ppm, 999999,
              "one loss under the wrap point is 999999 ppm, not 1000000");

    /* The `bytes` argument is not read: record_recv() counts packets, not
     * bytes. It is in the signature because the call site has one to hand
     * (pool_net.c:456 passes plen), and a test that asserted on it would be
     * asserting on the wrong field. */
    sess_at(0);
    sess.packets_recv = 999;
    sess.packets_lost = 1;
    pool_telemetry_record_recv(&sess, 0);
    CHECK_U64(sess.telemetry.loss_rate_ppm, 1000,
              "the byte count does not enter the loss rate");
}

/* RTT and jitter. The EWMA is 7/8 old + 1/8 new for rtt_ns, and the same
 * smoothing over the mean absolute deviation for jitter_ns. The first sample
 * of each *seeds* rather than smooths -- prev == 0 is the seed condition --
 * which is what makes a session's first heartbeat carry the measured RTT
 * instead of an eighth of it. */
static void test_ewma(void)
{
    puts("");
    puts("pool_telemetry_update_rtt -- EWMA RTT and jitter");

    /* The first sample seeds both fields. A session whose first ACK is
     * 50 ms reports 50 ms, not 6.25 ms. */
    sess_at(0);
    pool_telemetry_update_rtt(&sess, 50000000ULL);
    CHECK_U64(sess.telemetry.rtt_ns, 50000000,
              "the first sample seeds rtt_ns, not an eighth of it");
    CHECK_U64(sess.telemetry.jitter_ns, 0,
              "a seeded RTT has no deviation from itself yet");

    /* The second sample moves the average 7/8 + 1/8: (50e6 * 7 + 60e6) / 8
     * = 51.25e6. Divide-first would have been (50e6 * 7) / 8 = 43.75e6 and
     * then + 7.5e6 -- the same number here, but only because 8 divides 50e6;
     * the truncating form is what this pins. */
    pool_telemetry_update_rtt(&sess, 60000000ULL);
    CHECK_U64(sess.telemetry.rtt_ns, 51250000,
              "the second sample is 7/8 old + 1/8 new");

    /* And jitter: the deviation of 60e6 from the *new* average is 8.75e6,
     * so the seed is that. |rtt - avg| against the already-smoothed average
     * is what the module documents (jitter = |rtt - avg_rtt| EWMA), and a
     * test that assumed deviation-from-the-raw-sample would pass here and
     * fail on the next case. */
    CHECK_U64(sess.telemetry.jitter_ns, 8750000,
              "jitter seeds with the deviation of the new sample");

    /* The smoothing continues, with the arithmetic written out. The new
     * average is (51250000 * 7 + 55000000) / 8 = 413750000 / 8 = 51718750,
     * so the deviation of this sample from it is 3281250; the new jitter is
     * (8750000 * 7 + 3281250) / 8 = 64531250 / 8 = 8066406, truncated from
     * 8066406.25. The truncation is the point of stating it: the EWMA's
     * integer form is what makes a long-steady session's jitter settle on a
     * whole number rather than oscillate. */
    pool_telemetry_update_rtt(&sess, 55000000ULL);
    CHECK_U64(sess.telemetry.rtt_ns, 51718750,
              "the third sample smooths again");
    CHECK_U64(sess.telemetry.jitter_ns, 8066406,
              "and jitter smooths over the deviation, truncating");

    /* A sample *below* the average: the deviation is taken the other way,
     * and jitter must not go negative or underflow the unsigned field.
     *
     *     sample 100e6 -> rtt = 100e6 (seeded), diff = |100e6 - 100e6| = 0
     *     sample   1e6 -> rtt = (100e6 * 7 + 1e6) / 8 = 87625000
     *                     diff = |1e6 - 87625000| = 86625000 seeds jitter
     *
     * 86625000, not 99000000: the deviation is against the average the
     * assignment has just written, which is the point of the case. */
    sess_at(0);
    pool_telemetry_update_rtt(&sess, 100000000ULL);
    pool_telemetry_update_rtt(&sess, 1000000ULL);
    CHECK_U64(sess.telemetry.jitter_ns, 86625000,
              "a fast sample deviates upward too, without underflow");

    /* The same asymmetry at a boundary, where "against the new average" and
     * "against the sample that produced it" give different answers -- the
     * only way to tell the two apart, since the 50/60/55 series above agrees
     * under both. Every deviation in this file is against the average the
     * assignment has just written:
     *
     *     sample 100000 -> rtt = 100000 (seeded), diff = 0, jitter = 0
     *     sample 108000 -> rtt = (100000 * 7 + 108000) / 8 = 101000
     *                      diff = |108000 - 101000| = 7000 seeds jitter
     *                      (against the raw sample it would be 8000)
     *     sample 110000 -> rtt = (101000 * 7 + 110000) / 8 = 102125
     *                      diff = |110000 - 102125| = 7875
     *     jitter = (7000 * 7 + 7875) / 8 = 56875 / 8 = 7109, truncated from
     *             7109.375
     *
     * Both fields are asserted, because the deviation is taken after the
     * assignment and a future reorder of the two statements would move one
     * and not the other -- and a seed of 8000 instead of 7000 is exactly
     * what that reorder would produce.
     */
    sess_at(0);
    pool_telemetry_update_rtt(&sess, 100000ULL);
    pool_telemetry_update_rtt(&sess, 108000ULL);
    pool_telemetry_update_rtt(&sess, 110000ULL);
    CHECK_U64(sess.telemetry.rtt_ns, 102125,
              "the third sample is 7/8 of the second plus 1/8 of the third");
    CHECK_U64(sess.telemetry.jitter_ns, 7109,
              "deviation from the smoothed average, not the raw sample");

    /* The seed condition is on the *field*, not on a flag: a session whose
     * first sample happens to be 0 leaves rtt_ns at 0 and seeds the next one
     * outright. That is what makes the prev == 0 test a seed rather than a
     * division by eight of nothing. */
    sess_at(0);
    pool_telemetry_update_rtt(&sess, 0);
    pool_telemetry_update_rtt(&sess, 40000000ULL);
    CHECK_U64(sess.telemetry.rtt_ns, 40000000,
              "a zero first sample leaves the seed to the next one");

    /* The three helpers read disjoint fields, so they compose: a session can
     * be sending, receiving and measuring at once. This is the case that
     * says so -- record_send() and record_recv() each write one telemetry
     * field and one stats field, and neither clobbers the other's. connect
     * is left at 0 so the throughput guard is what is under test here, not
     * the arithmetic again. */
    sess_at(1000000000ULL);
    sess.connect_time = 0;
    sess.packets_recv = 999;
    sess.packets_lost = 1;
    sess.bytes_sent = 0;
    sess.tput_ns = 0;
    sess.tput_bytes = 0;
    pool_telemetry_update_rtt(&sess, 25000000ULL);
    pool_telemetry_record_send(&sess, 125000);
    pool_telemetry_record_recv(&sess, 1400);
    CHECK_U64(sess.telemetry.rtt_ns, 25000000, "rtt_ns survives a send");
    CHECK_U64(sess.telemetry.loss_rate_ppm, 1000, "loss survives a send");
    CHECK_U64(sess.bytes_sent, 125000, "bytes_sent survives a recv");
}

/* TCP: a POOL sequence gap cannot happen under a stream that repairs
 * every loss, so counting gaps measured nothing, and the RTT POOL could
 * take from its own acknowledgements is TCP's plus queueing. The session
 * reports TCP's numbers instead (pool_telemetry_sample_tcp, from
 * tcp_get_info), and these two helpers must not overwrite them. */
static void test_tcp(void)
{
    puts("TCP sessions -- the packet-derived samples do not apply");

    sess_at(1000000000ULL);
    sess.transport = POOL_TRANSPORT_TCP;
    sess.telemetry.rtt_ns = 30000000ULL;      /* as TCP last reported it */
    pool_telemetry_update_rtt(&sess, 50000000ULL);
    CHECK_U64(sess.telemetry.rtt_ns, 30000000ULL,
              "an acknowledgement's RTT does not replace TCP's own on TCP");
    CHECK_U64(sess.telemetry.jitter_ns, 0,
              "nor does it move the jitter");

    sess.packets_recv = 999;
    sess.packets_lost = 1;
    sess.telemetry.loss_rate_ppm = 250;       /* TCP's retransmit share */
    pool_telemetry_record_recv(&sess, 100);
    CHECK_U64(sess.telemetry.loss_rate_ppm, 250,
              "a sequence gap is not a loss on TCP: the rate stays TCP's");

    /* No socket (a session being torn down): nothing to ask TCP, nothing
     * changed */
    pool_telemetry_sample_tcp(&sess);
    CHECK_U64(sess.telemetry.rtt_ns, 30000000ULL,
              "sample_tcp without a socket leaves the figures alone");
}

int main(void)
{
    printf("pool_telemetry -- the arithmetic behind the HEARTBEAT fields\n");
    printf("  BPS_SCALE = %llu, PPM_SCALE = %llu, wire ceiling = %llu\n",
           (unsigned long long)BPS_SCALE, (unsigned long long)PPM_SCALE,
           (unsigned long long)U32_CEIL);
    printf("  SAMPLE_GATE_NS = %llu, MAX_LOST = %llu (~1.8e12)\n\n",
           (unsigned long long)SAMPLE_GATE_NS, (unsigned long long)MAX_LOST);

    test_throughput();
    test_loss();
    test_ewma();
    test_tcp();

    printf("\n%d case(s), %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}