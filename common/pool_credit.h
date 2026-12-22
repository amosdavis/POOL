/*
 * pool_credit.h - POOL receive credit (flow control), spec section 14
 *
 * Every POOL 4 session keeps, per channel and per direction, running totals
 * of the DATA messages and payload bytes sent, and the limits the receiver
 * has granted on them. A sender never goes past the limits; a receiver
 * never grants more than it can hold. Limits travel in HEARTBEAT after the
 * telemetry block (14.4).
 *
 * This unit is bookkeeping only: no locking, no allocation, no platform
 * calls. The Linux module and the Windows engine hold their own locks
 * around it, so both apply one set of rules.
 */

#ifndef POOL_CREDIT_H
#define POOL_CREDIT_H

#ifndef _POOL_H
#include "pool_proto.h"
#endif

#define POOL_CREDIT_CHANNELS     256

/* 14.2: what each end may send when the session is established: one
 * message of up to POOL_MAX_PAYLOAD bytes, on channel 0 only. */
#define POOL_CREDIT_START_MSGS   1u
#define POOL_CREDIT_START_BYTES  65535u

/* 14.3: once everything that arrived on a subscribed channel has been
 * delivered, its limits allow at least one more maximum-size message. */
#define POOL_CREDIT_FLOOR_MSGS   1u
#define POOL_CREDIT_FLOOR_BYTES  65535u

/* 14.4: credit block layout (big-endian) */
#define POOL_CREDIT_MAX_ENTRIES  64
#define POOL_CREDIT_ENTRY_LEN    17   /* u8 channel, be64 max_msgs, be64 max_bytes */
#define POOL_CREDIT_BLOCK_MAX    (2 + POOL_CREDIT_MAX_ENTRIES * POOL_CREDIT_ENTRY_LEN)
#define POOL_TELEMETRY_WIRE_LEN  56   /* spec section 7 (big-endian) */

struct pool_credit_entry {
    uint8_t  channel;
    uint64_t max_msgs;
    uint64_t max_bytes;
};

/* What this end may send on one channel. */
struct pool_credit_tx {
    uint64_t sent_msgs;
    uint64_t sent_bytes;
    uint64_t max_msgs;     /* highest limits the peer has granted */
    uint64_t max_bytes;
};

/* What this end has granted on one channel. */
struct pool_credit_rx {
    uint64_t max_msgs;     /* granted to the peer */
    uint64_t max_bytes;
    uint64_t got_msgs;     /* arrived; a fragmented message counts in full */
    uint64_t got_bytes;    /*   when its first fragment arrives */
    uint64_t used_msgs;    /* delivered to the application, or discarded */
    uint64_t used_bytes;
    uint64_t told_msgs;    /* limits last sent to the peer */
    uint64_t told_bytes;
    uint8_t  subscribed;   /* the application receives on this channel */
};

/* Starting state for a new session (14.2): tx[0] holds the starting
 * credit, rx[0] is subscribed and has granted (and, by the spec, told)
 * the same. Arrays have POOL_CREDIT_CHANNELS entries. */
void pool_credit_tx_init(struct pool_credit_tx *tx);
void pool_credit_rx_init(struct pool_credit_rx *rx);

/* Sender: 1 if one more message of len bytes is within the limits.
 *
 * This is the SAME test as pool_credit_rx_take()'s, written against
 * sent_* instead of got_*: for any state where the sender's totals match
 * what the receiver has counted, tx_fits(c, len) is 1 exactly when
 * rx_take(c, len) returns 0. A message that fits must therefore never be
 * refused on the far side. Both carry a `total < max` term before the
 * subtraction so a past-the-limit state refuses instead of underflowing
 * the uint64_t difference into a false pass; that term is unreachable
 * today through fits/charge/raise (limits only rise and totals only grow,
 * so a total never passes its limit) but is the only thing that would keep
 * the two in agreement if it ever were.
 *
 * The mirror is exact, comparison for comparison: `sent_msgs < max_msgs`
 * against `got_msgs < max_msgs`, `sent_bytes <= max_bytes` against
 * `got_bytes <= max_bytes`, and the same subtraction bound. The older
 * rx_take() read its message term as `>=` while tx_fits() read `<=`, so a
 * channel sitting at got == max -- reachable: the Linux LRU fragment-
 * eviction path charges pool_credit_used() after take(), and a rekey that
 * re-inits tx while rx keeps its totals leaves the drained channel there
 * -- refused a compliant peer's first maximum-size message that tx_fits()
 * had already passed. One message, one fatal "credit-overrun". The two
 * tests are now literally the same predicate; if one changes, the other
 * must change with it.
 */
int  pool_credit_tx_fits(const struct pool_credit_tx *c, uint32_t len);
void pool_credit_tx_charge(struct pool_credit_tx *c, uint32_t len);
/* Keeps the higher of each limit; returns 1 if either rose. */
int  pool_credit_tx_raise(struct pool_credit_tx *c, uint64_t max_msgs,
                          uint64_t max_bytes);

/* Receiver: counts a message of len bytes against the limits. Returns 0,
 * or -1 if it is past them (an overrun, 14.5: nothing is counted).
 * Must agree with pool_credit_tx_fits(); see there. */
int  pool_credit_rx_take(struct pool_credit_rx *c, uint32_t len);
/* A counted message was delivered to the application or discarded. */
void pool_credit_rx_used(struct pool_credit_rx *c, uint32_t len);
/* Memory the receiver must keep for this channel: what it has granted
 * and not yet delivered, and never less than the floor while subscribed. */
uint64_t pool_credit_rx_held_msgs(const struct pool_credit_rx *c);
uint64_t pool_credit_rx_held_bytes(const struct pool_credit_rx *c);
/* A window for channel c, from share (the part of the receiver's budget
 * the channel may have): a quarter of share to start with, then twice what
 * the application has taken on the channel, never more than share and
 * never less than the floor. A channel whose peer sends little holds
 * little, which keeps the budget open for channels subscribed later. */
void pool_credit_rx_window(const struct pool_credit_rx *c,
                           uint64_t share_msgs, uint64_t share_bytes,
                           uint64_t *win_msgs, uint64_t *win_bytes);
/* Raises the limits of a subscribed channel toward win (its window) using
 * at most spare more of the caller's budget than the channel holds now, and
 * never past budget_bytes -- the caller's whole session share. `spare` alone
 * does not bound the result: it is the budget less what is held now, and a
 * channel that was UNSUBSCRIBEd while its credit was already granted holds
 * only its raw counters, so spare can be large while max_bytes is still
 * granted. Without the budget term the new limit could pass budget_bytes by
 * up to the floor (65,534 bytes), which the Windows engine's rx queue --
 * bounded at exactly POOL_RX_SESS_MAX_BYTES -- cannot hold: a peer sending
 * within its granted credit would hit the enqueue failure that comment
 * calls impossible. Never lowers a limit. The clamp may never pull
 * max_bytes below used + FLOOR either: spec 14.3 promises a subscribed
 * channel at least one more maximum message even at zero spare. */
void pool_credit_rx_grant(struct pool_credit_rx *c, uint64_t win_msgs,
                          uint64_t win_bytes, uint64_t spare_msgs,
                          uint64_t spare_bytes, uint64_t budget_bytes);
/* 1 if the peer should hear this channel's limits now (14.4): they grew
 * by half a window, or everything has been delivered (drained) and the
 * peer is close to the end of what it was told. */
int  pool_credit_rx_should_tell(const struct pool_credit_rx *c,
                                uint64_t win_msgs, uint64_t win_bytes,
                                int drained);
/* Fills e from c and marks those limits told. */
void pool_credit_rx_tell(struct pool_credit_rx *c, uint8_t channel,
                         struct pool_credit_entry *e);

/* Credit block (14.4). encode returns the length written, or 0 if n is
 * over POOL_CREDIT_MAX_ENTRIES or cap is too small; decode returns the
 * number of entries, or -1 if the block is malformed. */
size_t pool_credit_encode(uint8_t *out, size_t cap,
                          const struct pool_credit_entry *e, unsigned n);
int    pool_credit_decode(const uint8_t *p, size_t len,
                          struct pool_credit_entry *out, unsigned max_n);

/* Telemetry wire codec (spec section 7, 56 bytes big-endian). */
void pool_telemetry_encode(uint8_t out[POOL_TELEMETRY_WIRE_LEN],
                           const struct pool_telemetry *t);
void pool_telemetry_decode(const uint8_t in[POOL_TELEMETRY_WIRE_LEN],
                           struct pool_telemetry *t);

#endif /* POOL_CREDIT_H */
