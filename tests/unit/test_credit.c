/*
 * test_credit.c - userspace checks for POOL receive credit (spec 14),
 * common/pool_credit.c.
 *
 *   make -C tests/unit check
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pool_credit.h"

static int failures;
static int checks;

#define CHECK(cond, what) do { checks++; if (!(cond)) { failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, what); } } while (0)

static struct pool_credit_tx tx[POOL_CREDIT_CHANNELS];
static struct pool_credit_rx rx[POOL_CREDIT_CHANNELS];

static void test_start(void)
{
    pool_credit_tx_init(tx);
    pool_credit_rx_init(rx);
    CHECK(tx[0].max_msgs == 1 && tx[0].max_bytes == 65535, "14.2: starting credit on channel 0");
    CHECK(tx[1].max_msgs == 0 && tx[255].max_bytes == 0, "14.2: no credit on other channels");
    CHECK(rx[0].subscribed && !rx[1].subscribed, "channel 0 subscribed at start");
    CHECK(rx[0].told_bytes == 65535 && rx[0].told_msgs == 1, "starting credit counts as told");
    CHECK(pool_credit_tx_fits(&tx[0], 65535), "one maximum message fits");
    CHECK(!pool_credit_tx_fits(&tx[0], 65536), "a larger one does not");
    CHECK(!pool_credit_tx_fits(&tx[1], 1), "nothing fits without credit");
    pool_credit_tx_charge(&tx[0], 10);
    CHECK(!pool_credit_tx_fits(&tx[0], 1), "message limit holds");
    CHECK(pool_credit_tx_raise(&tx[0], 1, 100) == 0, "lower limits are ignored");
    CHECK(tx[0].max_bytes == 65535, "limits never fall");
    CHECK(pool_credit_tx_raise(&tx[0], 3, 70000) == 1 && pool_credit_tx_fits(&tx[0], 65535), "raised");

    /* tx_fits and rx_take are one rule written twice (see pool_credit.h), so
     * they must answer alike for any state. tx[0] has drifted by now, so each
     * case builds a fresh pair whose byte and message totals and limits match
     * -- only then does "the same answer" mean anything. */
    {
        struct pool_credit_tx st;
        struct pool_credit_rx peer;

        /* 14.2: one maximum-size message fits, and the receiver counts it. */
        memset(&st, 0, sizeof(st));
        st.max_msgs = 1; st.max_bytes = 65535;
        memset(&peer, 0, sizeof(peer));
        peer.max_msgs = 1; peer.max_bytes = 65535;
        CHECK(pool_credit_tx_fits(&st, 65535), "14.2: one maximum message fits");
        CHECK(pool_credit_rx_take(&peer, 65535) == 0, "14.2: the receiver counts the same message");

        /* Now past the message limit: both refuse. */
        pool_credit_tx_charge(&st, 65535);
        CHECK(pool_credit_rx_take(&peer, 65535) < 0, "the receiver refuses the second one");
        CHECK(!pool_credit_tx_fits(&st, 1), "and so does the sender");

        /* Refuse on BYTES alone, the message limit out of the way:
         * 65534 + 2 > 65535 (14.1), so neither side may accept it. */
        memset(&st, 0, sizeof(st));
        st.max_msgs = 4; st.max_bytes = 65535;
        memset(&peer, 0, sizeof(peer));
        peer.max_msgs = 4; peer.max_bytes = 65535;
        pool_credit_tx_charge(&st, 65534);
        CHECK(pool_credit_rx_take(&peer, 65534) == 0, "65534 bytes are within the grant");
        CHECK(!pool_credit_tx_fits(&st, 2), "one byte over the byte grant does not fit");
        CHECK(pool_credit_rx_take(&peer, 2) < 0, "and the receiver refuses it, on bytes alone");

        /* A total past its own limit underflows the subtraction below, and
         * only the `total <= max` term refuses it. Unreachable through
         * fits/charge/raise, but it is what keeps the two sides in agreement
         * if a total ever did pass its limit. */
        memset(&st, 0, sizeof(st));
        st.max_msgs = 1; st.max_bytes = 65535;
        st.sent_bytes = 70000;
        CHECK(!pool_credit_tx_fits(&st, 1), "a sender past its own limit is refused");
        memset(&peer, 0, sizeof(peer));
        peer.max_msgs = 1; peer.max_bytes = 65535;
        peer.got_bytes = 70000;
        CHECK(pool_credit_rx_take(&peer, 1) < 0, "a receiver past its own is refused");
    }
}

static void test_receiver(void)
{
    struct pool_credit_rx c;

    pool_credit_rx_init(rx);
    c = rx[0];
    CHECK(pool_credit_rx_take(&c, 65535) == 0, "a maximum message within the starting credit");
    CHECK(pool_credit_rx_take(&c, 1) < 0, "14.5: past the message limit is an overrun");
    CHECK(c.got_msgs == 1 && c.got_bytes == 65535, "an overrun is not counted");
    CHECK(pool_credit_rx_take(&rx[7], 1) < 0, "a channel without credit is an overrun");
    CHECK(pool_credit_rx_held_bytes(&c) == 65535, "held: granted and not delivered");
    pool_credit_rx_used(&c, 65535);
    CHECK(pool_credit_rx_held_bytes(&c) == POOL_CREDIT_FLOOR_BYTES, "held: the floor while subscribed");
    CHECK(pool_credit_rx_held_msgs(&rx[9]) == 0, "nothing held for an unsubscribed channel");

    /* No budget to spare: the floor still lets one more maximum message in.
     * budget_bytes is the channel's share of the session budget; here it is
     * set above the window so the basic grant semantics are exercised without
     * the share clamp biting (the share clamp is what test_simulation and
     * test_subscribe_busy pin down). */
    pool_credit_rx_grant(&c, 512, 4u << 20, 0, 0, 8u << 20);
    CHECK(c.max_msgs == 2 && c.max_bytes == 2 * 65535ull, "14.3: floor grant once drained");
    /* With budget, up to the window */
    pool_credit_rx_grant(&c, 512, 4u << 20, 1000, 8u << 20, 8u << 20);
    CHECK(c.max_bytes - c.used_bytes == (4u << 20), "grant fills the window");
    CHECK(c.max_msgs - c.used_msgs == 512, "message window");
    pool_credit_rx_grant(&c, 512, 1u << 20, 1000, 8u << 20, 8u << 20);
    CHECK(c.max_bytes - c.used_bytes == (4u << 20), "a smaller window never lowers a limit");

    rx[5].subscribed = 0;
    pool_credit_rx_grant(&rx[5], 512, 1u << 20, 1000, 1u << 20, 8u << 20);
    CHECK(rx[5].max_bytes == 0, "no grants on unsubscribed channels");
}

static void test_tell(void)
{
    struct pool_credit_rx c;
    struct pool_credit_entry e;

    memset(&c, 0, sizeof(c));
    c.subscribed = 1;
    c.max_msgs = c.told_msgs = 512;
    c.max_bytes = c.told_bytes = 4u << 20;
    CHECK(!pool_credit_rx_should_tell(&c, 512, 4u << 20, 1), "nothing new, nothing to tell");
    c.max_bytes += 100;
    CHECK(!pool_credit_rx_should_tell(&c, 512, 4u << 20, 0), "small growth waits");
    CHECK(!pool_credit_rx_should_tell(&c, 512, 4u << 20, 1), "drained, but the sender has plenty left");
    c.got_bytes = c.told_bytes - 1000;
    CHECK(pool_credit_rx_should_tell(&c, 512, 4u << 20, 1), "drained and the sender is near the end");
    c.max_bytes = c.told_bytes + (2u << 20);
    CHECK(pool_credit_rx_should_tell(&c, 512, 4u << 20, 0), "half a window of growth");
    pool_credit_rx_tell(&c, 9, &e);
    CHECK(e.channel == 9 && e.max_bytes == c.max_bytes && c.told_bytes == c.max_bytes, "tell marks told");
}

static void test_block(void)
{
    struct pool_credit_entry e[3], d[3];
    uint8_t buf[POOL_CREDIT_BLOCK_MAX + 8];
    size_t n;

    e[0].channel = 0; e[0].max_msgs = 1; e[0].max_bytes = 65535;
    e[1].channel = 1; e[1].max_msgs = 0x0102030405060708ull; e[1].max_bytes = 0x1112131415161718ull;
    e[2].channel = 255; e[2].max_msgs = 7; e[2].max_bytes = 9;
    n = pool_credit_encode(buf, sizeof(buf), e, 3);
    CHECK(n == 2 + 3 * POOL_CREDIT_ENTRY_LEN, "block length");
    CHECK(buf[0] == 0 && buf[1] == 3 && buf[2 + 17] == 1 && buf[2 + 18] == 0x01 && buf[2 + 25] == 0x08, "big-endian layout");
    CHECK(pool_credit_decode(buf, n, d, 3) == 3 && d[1].max_msgs == e[1].max_msgs &&
          d[1].max_bytes == e[1].max_bytes && d[2].channel == 255, "round trip");
    CHECK(pool_credit_decode(buf, n - 1, d, 3) < 0, "short block refused");
    CHECK(pool_credit_decode(buf, n + 1, d, 3) < 0, "long block refused");
    CHECK(pool_credit_decode(buf, n, d, 2) < 0, "more entries than room refused");
    CHECK(pool_credit_encode(buf, n - 1, e, 3) == 0, "encode needs room");
    buf[0] = 0; buf[1] = 65;
    CHECK(pool_credit_decode(buf, 2 + 65 * 17, d, 3) < 0, "over 64 entries refused");
    n = pool_credit_encode(buf, sizeof(buf), e, 0);
    CHECK(n == 2 && pool_credit_decode(buf, n, d, 3) == 0, "empty block");
}

static void test_telemetry(void)
{
    struct pool_telemetry t, d;
    uint8_t wire[POOL_TELEMETRY_WIRE_LEN];

    memset(&t, 0, sizeof(t));
    t.rtt_ns         = 0x0102030405060708ull;
    t.jitter_ns      = 0x1112131415161718ull;
    t.loss_rate_ppm  = 0x21222324u;
    t.throughput_bps = 0x31323334u;
    t.mtu_current    = 0x4142u;
    t.queue_depth    = 0x5152u;
    t.uptime_ns      = 0x6162636465666768ull;
    t.rekey_count    = 0x71727374u;
    t.config_version = 0x81828384u;
    t.state_digest   = 0x91929394u;
    t.journal_head   = 0xa1a2a3a4a5a6a7a8ull;

    pool_telemetry_encode(wire, &t);
    CHECK(wire[0] == 0x01 && wire[7] == 0x08 &&
          wire[24] == 0x41 && wire[25] == 0x42 &&
          wire[26] == 0x51 && wire[27] == 0x52 &&
          wire[48] == 0xa1 && wire[55] == 0xa8,
          "7: telemetry wire bytes are big-endian");

    memset(&d, 0, sizeof(d));
    pool_telemetry_decode(wire, &d);
    CHECK(d.rtt_ns == t.rtt_ns &&
          d.jitter_ns == t.jitter_ns &&
          d.loss_rate_ppm == t.loss_rate_ppm &&
          d.throughput_bps == t.throughput_bps &&
          d.mtu_current == t.mtu_current &&
          d.queue_depth == t.queue_depth &&
          d.uptime_ns == t.uptime_ns &&
          d.rekey_count == t.rekey_count &&
          d.config_version == t.config_version &&
          d.state_digest == t.state_digest &&
          d.journal_head == t.journal_head,
          "7: telemetry encode/decode round-trip");
}

static void test_window(void)
{
    struct pool_credit_rx c;
    uint64_t wm, wb;

    memset(&c, 0, sizeof(c));
    c.subscribed = 1;
    pool_credit_rx_window(&c, 100, 2u << 20, &wm, &wb);
    CHECK(wm == 25 && wb == (512u << 10), "a new channel's window is a quarter of its share");
    c.used_msgs = 40;
    c.used_bytes = 600u << 10;
    pool_credit_rx_window(&c, 100, 2u << 20, &wm, &wb);
    CHECK(wm == 80 && wb == (1200u << 10), "then twice what the application took");
    c.used_msgs = 1000;
    c.used_bytes = 8u << 20;
    pool_credit_rx_window(&c, 100, 2u << 20, &wm, &wb);
    CHECK(wm == 100 && wb == (2u << 20), "never more than the share");
    pool_credit_rx_window(&c, 0, 0, &wm, &wb);
    CHECK(wm == POOL_CREDIT_FLOOR_MSGS && wb == POOL_CREDIT_FLOOR_BYTES, "never less than the floor");
    c.used_msgs = ~0ull;
    c.used_bytes = ~0ull;
    pool_credit_rx_window(&c, 7, 70000, &wm, &wb);
    CHECK(wm == 7 && wb == 70000, "no overflow on huge totals");
}

/* The engines' policy: n subscribed channels each get a share of the
 * budget in n + 1 parts; subscribing needs one floor from what is spare. */
static uint64_t held_bn(void) { uint64_t s = 0; int i; for (i = 0; i < POOL_CREDIT_CHANNELS; i++) s += pool_credit_rx_held_bytes(&rx[i]); return s; }
static uint64_t held_mn(void) { uint64_t s = 0; int i; for (i = 0; i < POOL_CREDIT_CHANNELS; i++) s += pool_credit_rx_held_msgs(&rx[i]); return s; }

static void policy_grant(int ch)
{
    uint64_t hb = held_bn(), hm = held_mn(), wm, wb, n = 0;
    int i;

    for (i = 0; i < POOL_CREDIT_CHANNELS; i++)
        n += rx[i].subscribed;
    pool_credit_rx_window(&rx[ch], 512ull / (n + 1), (4ull << 20) / (n + 1), &wm, &wb);
    pool_credit_rx_grant(&rx[ch], wm, wb, hm < 512 ? 512 - hm : 0,
                         hb < (4ull << 20) ? (4ull << 20) - hb : 0, wb);
}

static void test_subscribe_busy(void)
{
    struct pool_credit_entry e;
    int ch, round, ok = 0, nospc = 0;
    char m[128];

    pool_credit_tx_init(tx);
    pool_credit_rx_init(rx);
    /* channel 0 is busy: its peer sends maximum messages as fast as it may */
    for (round = 0; round < 200; round++) {
        while (pool_credit_tx_fits(&tx[0], 65535)) {
            pool_credit_tx_charge(&tx[0], 65535);
            CHECK(pool_credit_rx_take(&rx[0], 65535) == 0, "busy channel stays within credit");
        }
        while (rx[0].used_msgs < rx[0].got_msgs) {
            pool_credit_rx_used(&rx[0], 65535);
            policy_grant(0);
        }
        pool_credit_rx_tell(&rx[0], 0, &e);
        pool_credit_tx_raise(&tx[0], e.max_msgs, e.max_bytes);
    }
    CHECK(rx[0].max_bytes - rx[0].used_bytes >= (1u << 20), "the busy channel's window grew past 1 MB");
    /* then idle channels subscribe one after another */
    for (ch = 1; ch < POOL_CREDIT_CHANNELS; ch++) {
        if (held_bn() + POOL_CREDIT_FLOOR_BYTES > (4ull << 20) || held_mn() + 1 > 512) {
            nospc = 1;
            break;
        }
        rx[ch].subscribed = 1;
        policy_grant(ch);
        CHECK(held_bn() <= (4ull << 20) && held_mn() <= 512, "subscriptions never take more than the budget");
        CHECK(rx[ch].max_msgs >= 1 && rx[ch].max_bytes >= 65535, "each subscribed channel gets at least the floor");
        ok++;
    }
    snprintf(m, sizeof(m), "%d idle channels subscribed beside a busy one before the budget ran out", ok);
    printf("%s\n", m);
    CHECK(ok >= 15 && nospc, m);
}

/* A sender and a receiver with several channels, random message sizes and
 * a 4 MB / 512 message budget. Whenever the application has taken all
 * there is on a channel and the receiver has said what it would say, the
 * sender must be able to send at least one more maximum-size message there
 * (14.3): no channel ever waits on another, or on the periodic HEARTBEAT. */
#define SIM_CH 5
#define SB (4ull << 20)
#define SM 512ull

static uint64_t held_b(void) { uint64_t s = 0; int i; for (i = 0; i < SIM_CH; i++) s += pool_credit_rx_held_bytes(&rx[i]); return s; }
static uint64_t held_m(void) { uint64_t s = 0; int i; for (i = 0; i < SIM_CH; i++) s += pool_credit_rx_held_msgs(&rx[i]); return s; }

static void sim_consume(int ch, uint32_t len)
{
    uint64_t hb, hm, sb, sm;
    int drained;

    pool_credit_rx_used(&rx[ch], len);
    hb = held_b(); hm = held_m();
    sb = hb < SB ? SB - hb : 0;
    sm = hm < SM ? SM - hm : 0;
    pool_credit_rx_grant(&rx[ch], SM / SIM_CH, SB / SIM_CH, sm, sb, SB / SIM_CH);
    CHECK(held_b() <= SB && held_m() <= SM, "never holds more than the budget");
    drained = rx[ch].got_msgs == rx[ch].used_msgs;
    if (pool_credit_rx_should_tell(&rx[ch], SM / SIM_CH, SB / SIM_CH, drained)) {
        struct pool_credit_entry e;
        pool_credit_rx_tell(&rx[ch], (uint8_t)ch, &e);
        pool_credit_tx_raise(&tx[e.channel], e.max_msgs, e.max_bytes);
    }
}

static void test_simulation(void)
{
    static uint32_t q[SIM_CH][4096];
    int qn[SIM_CH] = {0}, qh[SIM_CH] = {0};
    int round, ch, stalls = 0;
    unsigned seed = 12345;

    pool_credit_tx_init(tx);
    pool_credit_rx_init(rx);
    for (ch = 1; ch < SIM_CH; ch++) {
        struct pool_credit_entry e;
        uint64_t hb, hm;
        rx[ch].subscribed = 1;      /* subscribe: grant from spare and tell */
        hb = held_b(); hm = held_m();
        pool_credit_rx_grant(&rx[ch], SM / SIM_CH, SB / SIM_CH, SM - hm, SB - hb, SB / SIM_CH);
        pool_credit_rx_tell(&rx[ch], (uint8_t)ch, &e);
        pool_credit_tx_raise(&tx[ch], e.max_msgs, e.max_bytes);
    }
    for (round = 0; round < 4000; round++) {
        ch = (int)((seed = seed * 1103515245u + 12345u) >> 16) % SIM_CH;
        /* the sender sends what fits */
        for (;;) {
            uint32_t len = 1 + ((seed = seed * 1103515245u + 12345u) >> 8) % 65535u;
            if (!pool_credit_tx_fits(&tx[ch], len))
                break;
            pool_credit_tx_charge(&tx[ch], len);
            CHECK(pool_credit_rx_take(&rx[ch], len) == 0, "a sender within credit never overruns");
            q[ch][(qh[ch] + qn[ch]++) % 4096] = len;
        }
        /* the application reads some or all of this channel */
        {
            int k = (round % 3 == 0) ? qn[ch] : qn[ch] / 2;
            while (k-- > 0) {
                uint32_t len = q[ch][qh[ch]];
                qh[ch] = (qh[ch] + 1) % 4096;
                qn[ch]--;
                sim_consume(ch, len);
            }
        }
        if (qn[ch] == 0 && !pool_credit_tx_fits(&tx[ch], 65535))
            stalls++;
    }
    CHECK(stalls == 0, "14.3: a drained channel always takes one more maximum message");
}

static void test_saturation(void)
{
    struct pool_credit_tx c;
    struct pool_credit_rx r;

    /* Counters must saturate at UINT64_MAX, never wrap: a wrapped
     * counter would read as near-zero and reopen spent credit. */
    memset(&c, 0, sizeof(c));
    c.sent_msgs = UINT64_MAX;
    c.sent_bytes = UINT64_MAX;
    pool_credit_tx_charge(&c, 1);
    CHECK(c.sent_msgs == UINT64_MAX && c.sent_bytes == UINT64_MAX,
          "tx_charge saturates at UINT64_MAX");
    c.max_msgs = UINT64_MAX;
    c.max_bytes = UINT64_MAX;
    CHECK(!pool_credit_tx_fits(&c, 1), "a saturated sender fits nothing");

    memset(&r, 0, sizeof(r));
    r.got_msgs = UINT64_MAX;
    r.got_bytes = UINT64_MAX;
    CHECK(pool_credit_rx_take(&r, 1) < 0, "rx_take refuses at UINT64_MAX");
    CHECK(r.got_msgs == UINT64_MAX && r.got_bytes == UINT64_MAX,
          "rx_take leaves saturated counters untouched");

    r.used_msgs = UINT64_MAX;
    r.used_bytes = UINT64_MAX;
    pool_credit_rx_used(&r, 65535);
    CHECK(r.used_msgs == UINT64_MAX && r.used_bytes == UINT64_MAX,
          "rx_used saturates at UINT64_MAX");

    /* Grants against saturated counters must not wrap either. */
    memset(&r, 0, sizeof(r));
    r.subscribed = 1;
    r.used_msgs = UINT64_MAX;
    r.used_bytes = UINT64_MAX;
    pool_credit_rx_grant(&r, 512, 1u << 20, 1000, 1u << 20, 8u << 20);
    CHECK(r.max_msgs == UINT64_MAX && r.max_bytes == UINT64_MAX,
          "rx_grant saturates max_* instead of wrapping");
}

int main(void)
{
    test_start();
    test_receiver();
    test_tell();
    test_block();
    test_telemetry();
    test_window();
    test_subscribe_busy();
    test_simulation();
    test_saturation();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
