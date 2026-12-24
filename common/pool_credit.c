/*
 * pool_credit.c - POOL receive credit (flow control), spec section 14
 *
 * Bookkeeping only; see pool_credit.h. Built into the Linux module and
 * the Windows engine.
 */

#include "pool_credit.h"

static uint64_t pc_min(uint64_t a, uint64_t b) { return a < b ? a : b; }
static uint64_t pc_max(uint64_t a, uint64_t b) { return a > b ? a : b; }
static uint64_t pc_sub(uint64_t a, uint64_t b) { return a > b ? a - b : 0; }

/* Saturating addition: a wrapped counter would read as near-zero and
 * silently reopen credit that was already spent. */
static uint64_t pc_add_sat(uint64_t a, uint64_t b)
{
    return b > ~(uint64_t)0 - a ? ~(uint64_t)0 : a + b;
}

static void pc_put64(uint8_t *p, uint64_t v)
{
    int i;

    for (i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static uint64_t pc_get64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;

    for (i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

static void pc_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t pc_get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void pc_put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t pc_get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

void pool_credit_tx_init(struct pool_credit_tx *tx)
{
    unsigned i;

    for (i = 0; i < POOL_CREDIT_CHANNELS; i++) {
        tx[i].sent_msgs = 0;
        tx[i].sent_bytes = 0;
        tx[i].max_msgs = 0;
        tx[i].max_bytes = 0;
    }
    tx[0].max_msgs = POOL_CREDIT_START_MSGS;
    tx[0].max_bytes = POOL_CREDIT_START_BYTES;
}

void pool_credit_rx_init(struct pool_credit_rx *rx)
{
    unsigned i;

    for (i = 0; i < POOL_CREDIT_CHANNELS; i++) {
        struct pool_credit_rx *c = &rx[i];

        c->max_msgs = 0;
        c->max_bytes = 0;
        c->got_msgs = 0;
        c->got_bytes = 0;
        c->used_msgs = 0;
        c->used_bytes = 0;
        c->told_msgs = 0;
        c->told_bytes = 0;
        c->subscribed = 0;
    }
    rx[0].subscribed = 1;
    rx[0].max_msgs = POOL_CREDIT_START_MSGS;
    rx[0].max_bytes = POOL_CREDIT_START_BYTES;
    rx[0].told_msgs = POOL_CREDIT_START_MSGS;
    rx[0].told_bytes = POOL_CREDIT_START_BYTES;
}

/* The sender's "does this fit" and the receiver's rx_take() are one test,
 * written twice: tx_fits() is exactly NOT(rx_take()'s refusal) with
 * sent_* in place of got_*. The second term is not redundant -- it is
 * what keeps the subtraction below from underflowing once sent_bytes is
 * past max_bytes, which is why rx_take() carries the same guard. */
int pool_credit_tx_fits(const struct pool_credit_tx *c, uint32_t len)
{
    return c->sent_msgs < c->max_msgs &&
           c->sent_bytes <= c->max_bytes &&
           (uint64_t)len <= c->max_bytes - c->sent_bytes;
}

void pool_credit_tx_charge(struct pool_credit_tx *c, uint32_t len)
{
    c->sent_msgs = pc_add_sat(c->sent_msgs, 1);
    c->sent_bytes = pc_add_sat(c->sent_bytes, len);
}

int pool_credit_tx_raise(struct pool_credit_tx *c, uint64_t max_msgs,
                         uint64_t max_bytes)
{
    int raised = 0;

    if (max_msgs > c->max_msgs) {
        c->max_msgs = max_msgs;
        raised = 1;
    }
    if (max_bytes > c->max_bytes) {
        c->max_bytes = max_bytes;
        raised = 1;
    }
    return raised;
}

int pool_credit_rx_take(struct pool_credit_rx *c, uint32_t len)
{
    /* The exact mirror of pool_credit_tx_fits(), comparison for
     * comparison: tx_fits() reads sent_msgs < max_msgs, sent_bytes <=
     * max_bytes, len <= max_bytes - sent_bytes; this reads got_* for
     * sent_*. The older message term here read `>=` against tx_fits()'s
     * `<=`, so the two disagreed at exactly got == max -- the drained-
     * channel state the LRU-eviction and rekey paths leave behind -- and
     * refused a compliant peer's first maximum-size message that
     * tx_fits() had passed, which linux/pool_session.c treats as fatal
     * ("credit-overrun"). */
    if (c->got_msgs >= c->max_msgs || c->got_bytes > c->max_bytes ||
        (uint64_t)len > c->max_bytes - c->got_bytes)
        return -1;
    c->got_msgs = pc_add_sat(c->got_msgs, 1);
    c->got_bytes = pc_add_sat(c->got_bytes, len);
    return 0;
}

void pool_credit_rx_used(struct pool_credit_rx *c, uint32_t len)
{
    c->used_msgs = pc_add_sat(c->used_msgs, 1);
    c->used_bytes = pc_add_sat(c->used_bytes, len);
}

uint64_t pool_credit_rx_held_msgs(const struct pool_credit_rx *c)
{
    uint64_t out = pc_sub(c->max_msgs, c->used_msgs);

    return c->subscribed ? pc_max(out, POOL_CREDIT_FLOOR_MSGS) : out;
}

uint64_t pool_credit_rx_held_bytes(const struct pool_credit_rx *c)
{
    uint64_t out = pc_sub(c->max_bytes, c->used_bytes);

    return c->subscribed ? pc_max(out, POOL_CREDIT_FLOOR_BYTES) : out;
}

void pool_credit_rx_window(const struct pool_credit_rx *c,
                           uint64_t share_msgs, uint64_t share_bytes,
                           uint64_t *win_msgs, uint64_t *win_bytes)
{
    uint64_t m = c->used_msgs > (~(uint64_t)0) / 2 ? ~(uint64_t)0
                                                  : 2 * c->used_msgs;
    uint64_t b = c->used_bytes > (~(uint64_t)0) / 2 ? ~(uint64_t)0
                                                   : 2 * c->used_bytes;

    *win_msgs = pc_max(pc_min(pc_max(m, share_msgs / 4), share_msgs),
                       POOL_CREDIT_FLOOR_MSGS);
    *win_bytes = pc_max(pc_min(pc_max(b, share_bytes / 4), share_bytes),
                        POOL_CREDIT_FLOOR_BYTES);
}

void pool_credit_rx_grant(struct pool_credit_rx *c, uint64_t win_msgs,
                          uint64_t win_bytes, uint64_t spare_msgs,
                          uint64_t spare_bytes, uint64_t budget_bytes)
{
    uint64_t target;

    if (!c->subscribed)
        return;
    target = pc_min(pc_max(win_msgs, POOL_CREDIT_FLOOR_MSGS),
                    pc_add_sat(pool_credit_rx_held_msgs(c), spare_msgs));
    if (pc_add_sat(c->used_msgs, target) > c->max_msgs)
        c->max_msgs = pc_add_sat(c->used_msgs, target);
    target = pc_min(pc_max(win_bytes, POOL_CREDIT_FLOOR_BYTES),
                    pc_add_sat(pool_credit_rx_held_bytes(c), spare_bytes));
    /*
     * spare alone does not bound the new limit: it is the budget less what
     * is held now, and a channel that was UNSUBSCRIBEd while its credit was
     * already granted holds only its raw counters (the floor no longer
     * applies), so held_bytes + spare can still leave used + target past
     * the session share -- up to 65,534 bytes past POOL_RX_SESS_MAX_BYTES,
     * which the Windows rx queue, bounded at exactly that share, cannot
     * hold. Re-clamp to the budget the caller passed -- but ONLY while the
     * channel is within its budget. A channel the application has been
     * reading from has used_bytes past its share, and a busy channel's
     * cumulative delivered bytes run far beyond it (a 4 MB share can carry
     * hundreds of MB over a session); clamping there would pin max_bytes at
     * used + FLOOR and stall the peer, which is the opposite of the grant's
     * job. The window (max - used) is already bounded by target above (via
     * held + spare), so the rx queue cannot be overrun even when the cap is
     * skipped. The clamp may never pull max_bytes below used + FLOOR (nor
     * below the limit it already had): spec 14.3 promises a subscribed
     * channel at least one more maximum message even at zero spare, and
     * "never lowers a limit" is this function's own contract.
     */
    if (pc_add_sat(c->used_bytes, target) > c->max_bytes) {
        uint64_t cap_b = pc_add_sat(c->used_bytes, target);
        uint64_t floor_b = pc_add_sat(c->used_bytes, POOL_CREDIT_FLOOR_BYTES);

        /* Only cap while the channel is within its budget: used + FLOOR must
         * fit under budget_bytes for the cap to be meaningful. Past that the
         * channel has outgrown its share and the window is bounded by target. */
        if (cap_b > budget_bytes && floor_b <= budget_bytes) {
            cap_b = budget_bytes;
            if (cap_b < c->max_bytes)
                cap_b = c->max_bytes;
        }
        if (cap_b > c->max_bytes)
            c->max_bytes = cap_b;
    }
}

int pool_credit_rx_should_tell(const struct pool_credit_rx *c,
                               uint64_t win_msgs, uint64_t win_bytes,
                               int drained)
{
    uint64_t grew_m = pc_sub(c->max_msgs, c->told_msgs);
    uint64_t grew_b = pc_sub(c->max_bytes, c->told_bytes);

    if (grew_m == 0 && grew_b == 0)
        return 0;
    if (grew_m >= pc_max(win_msgs / 2, 1) || grew_b >= pc_max(win_bytes / 2, 1))
        return 1;
    /* A sender that is waiting has less than one message of what it was
     * told left; once everything here is delivered, tell it at once. */
    if (drained &&
        (pc_sub(c->told_msgs, c->got_msgs) <
             pc_max(win_msgs / 2, POOL_CREDIT_FLOOR_MSGS) ||
         pc_sub(c->told_bytes, c->got_bytes) <
             pc_max(win_bytes / 2, POOL_CREDIT_FLOOR_BYTES)))
        return 1;
    return 0;
}

void pool_credit_rx_tell(struct pool_credit_rx *c, uint8_t channel,
                         struct pool_credit_entry *e)
{
    e->channel = channel;
    e->max_msgs = c->max_msgs;
    e->max_bytes = c->max_bytes;
    c->told_msgs = c->max_msgs;
    c->told_bytes = c->max_bytes;
}

size_t pool_credit_encode(uint8_t *out, size_t cap,
                          const struct pool_credit_entry *e, unsigned n)
{
    size_t need = 2 + (size_t)n * POOL_CREDIT_ENTRY_LEN, off = 2;
    unsigned i;

    if (n > POOL_CREDIT_MAX_ENTRIES || cap < need)
        return 0;
    out[0] = (uint8_t)(n >> 8);
    out[1] = (uint8_t)n;
    for (i = 0; i < n; i++) {
        out[off++] = e[i].channel;
        pc_put64(out + off, e[i].max_msgs);
        off += 8;
        pc_put64(out + off, e[i].max_bytes);
        off += 8;
    }
    return need;
}

int pool_credit_decode(const uint8_t *p, size_t len,
                       struct pool_credit_entry *out, unsigned max_n)
{
    unsigned n, i;
    size_t off = 2;

    if (len < 2)
        return -1;
    n = ((unsigned)p[0] << 8) | p[1];
    if (n > POOL_CREDIT_MAX_ENTRIES || n > max_n ||
        len != 2 + (size_t)n * POOL_CREDIT_ENTRY_LEN)
        return -1;
    for (i = 0; i < n; i++) {
        out[i].channel = p[off++];
        out[i].max_msgs = pc_get64(p + off);
        off += 8;
        out[i].max_bytes = pc_get64(p + off);
        off += 8;
    }
    return (int)n;
}

void pool_telemetry_encode(uint8_t out[POOL_TELEMETRY_WIRE_LEN],
                           const struct pool_telemetry *t)
{
    pc_put64(out + 0,  t->rtt_ns);
    pc_put64(out + 8,  t->jitter_ns);
    pc_put32(out + 16, t->loss_rate_ppm);
    pc_put32(out + 20, t->throughput_bps);
    pc_put16(out + 24, t->mtu_current);
    pc_put16(out + 26, t->queue_depth);
    pc_put64(out + 28, t->uptime_ns);
    pc_put32(out + 36, t->rekey_count);
    pc_put32(out + 40, t->config_version);
    pc_put32(out + 44, t->state_digest);
    pc_put64(out + 48, t->journal_head);
}

void pool_telemetry_decode(const uint8_t in[POOL_TELEMETRY_WIRE_LEN],
                           struct pool_telemetry *t)
{
    t->rtt_ns         = pc_get64(in + 0);
    t->jitter_ns      = pc_get64(in + 8);
    t->loss_rate_ppm  = pc_get32(in + 16);
    t->throughput_bps = pc_get32(in + 20);
    t->mtu_current    = pc_get16(in + 24);
    t->queue_depth    = pc_get16(in + 26);
    t->uptime_ns      = pc_get64(in + 28);
    t->rekey_count    = pc_get32(in + 36);
    t->config_version = pc_get32(in + 40);
    t->state_digest   = pc_get32(in + 44);
    t->journal_head   = pc_get64(in + 48);
}
