/*
 * pool_data.c - POOL data transfer layer
 *
 * Implements:
 *   - Sending data on channels (with fragmentation if needed)
 *   - Receiving data from RX queue
 *   - Fragment reassembly
 *   - Receive credit (flow control, spec 14)
 */

#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/wait.h>
#include <linux/jiffies.h>
#include <linux/math64.h>

#include "pool_internal.h"

/* Dynamic data MTU based on session's discovered path MTU: the payload one
 * DATA packet can carry once its header, tag and (IP 253) transport header
 * are paid for. pool_data_frag_cap is the fragment-sized form. */
static inline uint16_t pool_data_mtu(struct pool_session *sess)
{
    uint16_t mtu = pool_mtu_effective(sess);
    int over = pool_net_overhead(sess);

    if (mtu < over + 1)
        return 1;
    return mtu - over;
}

/* Largest payload one fragment carries: the data MTU less the fragment
 * header. The subtraction used to happen at the call sites in unsigned
 * arithmetic, so an MTU too small to leave room for a byte of payload
 * wrapped instead of being reported. */
static inline int pool_data_frag_cap(struct pool_session *sess)
{
    int cap = (int)pool_data_mtu(sess) - (int)sizeof(struct pool_frag_header);

    return cap > 0 ? cap : -EINVAL;
}

static int pool_credit_charge(struct pool_session *sess, const uint8_t *want,
                              uint8_t ch, uint32_t len, int nonblock);

/*
 * Round-5 H1: fragment COVERAGE tracking.
 *
 * Completion used to be "LAST_FRAG arrived and received >= total_len",
 * where `received` summed every byte of every fragment with no idea which
 * bytes those were. Zero-length fragments (data_len is plen minus the
 * fragment header and may be 0) and overlapping ones therefore delivered
 * truncated or zero-filled messages -- spec 6 broken by an authenticated
 * peer -- and `received` could wrap its u32 on enough overlaps.
 *
 * Every slot now records WHICH bytes arrived, as a sorted, merged set of
 * half-open byte ranges, and a message is complete only when those ranges
 * cover EVERY byte of [0, total_len). LAST_FRAG no longer gates
 * completion: the sender keeps setting it and it still means "this is the
 * last fragment", but a receiver must not deliver on it alone.
 *
 * total_len travels as be16, so a message is at most 65535 bytes. A slot
 * tracks at most POOL_FRAG_RANGES_MAX disjoint ranges; a peer fragmenting
 * a message into single bytes to exhaust the tracking is refused rather
 * than tracked unboundedly (the slot is dropped, its credit returned).
 *
 * `received` counts only bytes that were NOT already covered, so it is a
 * true covered count by construction: it can never exceed total_len, can
 * never wrap, and credit can be returned for the part of a fragment that
 * repeated bytes already held.
 *
 * The range type and POOL_FRAG_RANGES_MAX live in pool_internal.h, beside
 * the pool_frag_buf that holds them, so there is exactly one definition.
 */

static int pool_frag_range_cmp(const void *a, const void *b)
{
    const struct pool_frag_range *ra = a, *rb = b;

    if (ra->off != rb->off)
        return ra->off < rb->off ? -1 : 1;
    if (ra->len != rb->len)
        return ra->len < rb->len ? -1 : 1;
    return 0;
}

/* Insertion sort, in place, by offset then length. The set is small (a
 * message is at most 65535 bytes and each fragment adds at most one range,
 * and the caller refuses a slot past POOL_FRAG_RANGES_MAX), and the set is
 * re-sorted after every add anyway -- so an O(n^2) sort over at most 64
 * elements costs less than the lib sort() call would, and needs no <linux/
 * sort.h>. This mirrors windows/driver/pool_km_session.c's
 * pool_km_frag_ranges_merge(), which writes its own insertion sort for the
 * same no-libc reason. */
static void pool_frag_ranges_isort(struct pool_frag_range *r,
                                   unsigned int n)
{
    unsigned int i, j;

    for (i = 1; i < n; i++) {
        struct pool_frag_range v = r[i];

        j = i;
        while (j > 0 && pool_frag_range_cmp(&r[j - 1], &v) > 0) {
            r[j] = r[j - 1];
            j--;
        }
        r[j] = v;
    }
}

/* Sort and merge, in place; returns the number of disjoint ranges kept.
 * Adjacent ranges (off == prev end) are merged too, so the set stays
 * canonical and the completion check only has to walk it once. */
static unsigned int pool_frag_ranges_merge(struct pool_frag_range *r,
                                           unsigned int n)
{
    unsigned int i, out = 0;

    if (n < 2)
        return n;
    pool_frag_ranges_isort(r, n);
    out = 1;
    for (i = 1; i < n; i++) {
        uint64_t prev_end = (uint64_t)r[out - 1].off + r[out - 1].len;
        uint64_t this_end = (uint64_t)r[i].off + r[i].len;

        if (r[i].off <= prev_end) {
            /* Overlapping or adjacent: extend the kept range. */
            if (this_end > prev_end)
                r[out - 1].len = (uint32_t)(this_end - r[out - 1].off);
        } else {
            r[out++] = r[i];
        }
    }
    return out;
}

/* 1 when the merged ranges cover every byte of [0, total). */
static int pool_frag_ranges_complete(const struct pool_frag_range *r,
                                     unsigned int n, uint32_t total)
{
    uint64_t covered = 0;
    unsigned int i;

    for (i = 0; i < n; i++) {
        if (r[i].off > covered)
            return 0;   /* a gap before the first range or between two */
        covered = (uint64_t)r[i].off + r[i].len;
        if (covered >= total)
            return 1;
    }
    return covered >= total;
}

/* Add [off, off + len) to the set; returns the bytes NOT already covered
 * (0 when the fragment repeated bytes this slot already held). `n` is the
 * current count and is updated in place; the array must have room for n+1.
 *
 * The insert and the merge are the Windows engine's design (pool_km_session.c
 * pool_km_frag_ranges_add + pool_km_frag_ranges_merge): absorb every range
 * that touches or overlaps the new one into the span [new_off, new_end),
 * keep the rest, then sort+merge the whole set so the completion check can
 * walk it once. `added` is computed against the PRE-EXISTING set, before
 * anything is absorbed: once the new interval is merged into its neighbours
 * the merged span covers the new interval by construction, so any
 * recomputation from the merged set returns len unconditionally and the
 * duplicate-refund path in pool_data_handle_fragment() never runs. */
static uint32_t pool_frag_ranges_add(struct pool_frag_buf *fb, uint32_t off,
                                     uint32_t len)
{
    struct pool_frag_range *r = fb->ranges;
    uint64_t f_off = off, f_end = (uint64_t)off + len;
    uint64_t new_off = f_off, new_end = f_end;
    unsigned int n = fb->nranges, i, w = 0;
    uint32_t added = len;

    /* Bytes this fragment repeats: the part of [f_off, f_end) already
     * covered by the set as it stands. The set is disjoint and sorted
     * (merge() re-canonicalises after every add), so one walk suffices
     * and the overlaps cannot be double-counted. This MUST run before
     * the absorb below — afterwards the merged span covers the whole
     * interval and the subtraction would always yield len. */
    for (i = 0; i < n; i++) {
        uint64_t i_off = r[i].off, i_end = i_off + r[i].len;
        uint64_t lo = i_off > f_off ? i_off : f_off;
        uint64_t hi = i_end < f_end ? i_end : f_end;

        if (hi > lo)
            added -= (uint32_t)(hi - lo);
    }

    /* Every existing interval that touches or overlaps the new one is
     * absorbed; the rest are kept untouched. One pass, in offset order. */
    for (i = 0; i < n; i++) {
        uint64_t i_off = r[i].off, i_end = (uint64_t)r[i].off + r[i].len;

        if (i_end < new_off || i_off > new_end) {
            if (w != i)
                r[w] = r[i];
            w++;
            continue;
        }
        if (i_off < new_off)
            new_off = i_off;
        if (i_end > new_end)
            new_end = i_end;
    }
    if (new_end > new_off) {
        r[w].off = (uint32_t)new_off;
        r[w].len = (uint32_t)(new_end - new_off);
        w++;
    }
    fb->nranges = w;

    /* Sort and merge the set in place; the merged intervals are what the
     * completion check reads. */
    w = pool_frag_ranges_merge(r, w);
    fb->nranges = w;

    return added;
}

/*
 * Send one message, fragmenting if necessary. It waits for the peer's
 * credit on the channel first (spec 14.1), or with POOL_SEND_NONBLOCK in
 * flags fails with -EAGAIN when there is none.
 */
/*
 * Is this still the session sid names? A slot is reused once its session
 * ends, and a caller that checked the session and then waited (for credit,
 * for the socket, for data) must not carry on into the next session the
 * slot holds: that one may belong to someone else (pool_session_use).
 * NULL: the caller holds the session some other way (an application
 * socket, pool_takeover.c, keeps its slot until it closes).
 */
static bool pool_data_same(const struct pool_session *sess, const uint8_t *sid)
{
    return !sid || (READ_ONCE(sess->active) &&
                    !memcmp(sess->session_id, sid, POOL_SESSION_ID_SIZE));
}

int pool_data_send(struct pool_session *sess, const uint8_t *sid,
                   uint8_t channel, const void *data, uint32_t len,
                   uint16_t flags)
{
    int ret;
    uint32_t msg_id;

    /* REKEYING carries traffic too: the keys move between two packets */
    if (!pool_session_usable(sess) || !pool_data_same(sess, sid))
        return -ENOTCONN;
    if (len > 0xFFFF)
        return -EMSGSIZE;

    /* POOL_FLAG_PARTIAL: send only the first fragment, as if the rest of
     * the message never arrived. The peer's reassembly buffer stays
     * incomplete and the rx thread's 5-second sweep frees it, logging
     * "fragment timeout". Used by the BDD fragment-timeout scenario,
     * which needs a message whose send is cut short. */
    if (flags & POOL_FLAG_PARTIAL) {
        uint32_t chunk;
        uint16_t pflags = POOL_FLAG_FRAGMENT | POOL_FLAG_REQUIRE_ACK;
        struct pool_frag_header fhdr;
        uint8_t *pkt_data;
        uint32_t pkt_len;
        int cap;

        cap = pool_data_frag_cap(sess);
        if (cap < 0)
            return cap;

        chunk = len > (uint32_t)cap ? (uint32_t)cap : len;

        /* Charge credit for the fragment that actually goes out */
        ret = pool_credit_charge(sess, sid, channel, chunk,
                                 (flags & POOL_SEND_NONBLOCK) != 0);
        if (ret)
            return ret;

        mutex_lock(&sess->frag_send_lock);
        if (!pool_data_same(sess, sid)) {
            mutex_unlock(&sess->frag_send_lock);
            return -ENOTCONN;
        }
        msg_id = sess->next_msg_id++;

        fhdr.msg_id = cpu_to_be32(msg_id);
        fhdr.frag_offset = 0;
        fhdr.total_len = cpu_to_be16(len > 0xFFFF ? 0xFFFF : len);

        pkt_len = sizeof(fhdr) + chunk;
        pkt_data = kmalloc(pkt_len, GFP_KERNEL);
        if (!pkt_data) {
            mutex_unlock(&sess->frag_send_lock);
            return -ENOMEM;
        }

        memcpy(pkt_data, &fhdr, sizeof(fhdr));
        memcpy(pkt_data + sizeof(fhdr), data, chunk);

        ret = pool_net_send_packet(sess, POOL_PKT_DATA, pflags,
                                   channel, pkt_data, pkt_len);
        kfree(pkt_data);

        mutex_unlock(&sess->frag_send_lock);
        if (ret == 0)
            pool_telemetry_record_send(sess, chunk);
        return ret;
    }

    /* Spec 14.1: the whole message is charged before its first packet goes out
     * (single-packet or fragmented), waiting when the peer has no credit. */
    ret = pool_credit_charge(sess, sid, channel, len,
                             (flags & POOL_SEND_NONBLOCK) != 0);
    if (ret)
        return ret;

    if (len <= pool_data_mtu(sess)) {
        /* Single packet */
        ret = pool_net_send_packet(sess, POOL_PKT_DATA,
                                       POOL_FLAG_REQUIRE_ACK,
                                       channel, data, len);
        if (ret == 0)
            pool_telemetry_record_send(sess, len);
        return ret;
    }

    /* Fragment */
    return pool_data_send_fragmented(sess, sid, channel, data, len);
}

/*
 * Send large data as fragmented packets.
 */
int pool_data_send_fragmented(struct pool_session *sess, const uint8_t *sid,
                              uint8_t channel, const void *data, uint32_t len)
{
    uint32_t offset = 0;
    uint32_t msg_id;
    int ret = 0;
    int cap;

    if (len > 0xFFFF)
        return -EMSGSIZE;

    cap = pool_data_frag_cap(sess);
    if (cap < 0)
        return cap;

    mutex_lock(&sess->frag_send_lock);
    msg_id = sess->next_msg_id++;

    while (offset < len) {
        uint32_t chunk = len - offset;
        uint16_t flags = POOL_FLAG_FRAGMENT | POOL_FLAG_REQUIRE_ACK;
        struct pool_frag_header fhdr;
        uint8_t *pkt_data;
        uint32_t pkt_len;

        if (chunk > (uint32_t)cap)
            chunk = (uint32_t)cap;

        /* each fragment can wait for the socket or the ARQ window, and
         * the session may end meanwhile */
        if (!pool_data_same(sess, sid)) {
            ret = -ENOTCONN;
            break;
        }
        if (offset + chunk >= len)
            flags |= POOL_FLAG_LAST_FRAG;

        fhdr.msg_id = cpu_to_be32(msg_id);
        fhdr.frag_offset = cpu_to_be16(offset > 0xFFFF ? 0xFFFF : offset);
        fhdr.total_len = cpu_to_be16(len > 0xFFFF ? 0xFFFF : len);

        pkt_len = sizeof(fhdr) + chunk;
        pkt_data = kmalloc(pkt_len, GFP_KERNEL);
        if (!pkt_data) {
            ret = -ENOMEM;
            break;
        }

        memcpy(pkt_data, &fhdr, sizeof(fhdr));
        memcpy(pkt_data + sizeof(fhdr), (const char *)data + offset, chunk);

        ret = pool_net_send_packet(sess, POOL_PKT_DATA, flags,
                                   channel, pkt_data, pkt_len);
        kfree(pkt_data);
        if (ret)
            break;

        pool_telemetry_record_send(sess, chunk);
        offset += chunk;
    }

    mutex_unlock(&sess->frag_send_lock);
    return ret;
}

/*
 * Handle an incoming fragment and attempt reassembly.
 *
 * Returns:
 *   1   if reassembly is complete (assembled data is in *out_data / *out_len)
 *   0   if this fragment was accepted but more are needed
 *  <0   on error (errno)
 */
int pool_data_handle_fragment(struct pool_session *sess,
                              const uint8_t *payload, uint32_t plen,
                              uint16_t flags, uint8_t channel,
                              uint8_t **out_data, uint32_t *out_len,
                              uint8_t *out_channel)
{
    struct pool_frag_header fhdr;
    uint32_t msg_id, frag_offset, total_len, data_len, added;
    const uint8_t *frag_data;
    struct pool_frag_buf *fb = NULL;
    int i, free_slot = -1;

    if (plen < sizeof(struct pool_frag_header))
        return -EINVAL;

    memcpy(&fhdr, payload, sizeof(fhdr));
    msg_id     = be32_to_cpu(fhdr.msg_id);
    frag_offset = be16_to_cpu(fhdr.frag_offset);
    total_len  = be16_to_cpu(fhdr.total_len);
    frag_data  = payload + sizeof(struct pool_frag_header);
    data_len   = plen - sizeof(struct pool_frag_header);

    /* Round-5 H1: an empty fragment carries no bytes to cover, so it can
     * never advance reassembly -- and with completion gated on LAST_FRAG
     * alone it could deliver a message whose tail was never sent. Refuse
     * it outright rather than count it. */
    if (data_len == 0)
        return -EINVAL;
    /* Subtract form of frag_offset + data_len > total_len, so the bound
     * cannot wrap even if the field widths ever grow. The frag_offset
     * check must come first: past total_len, the subtraction below would
     * underflow and the comparison would pass. */
    if (total_len == 0 || frag_offset > total_len ||
        data_len > total_len - frag_offset)
        return -EINVAL;

    /* Find existing reassembly buffer for this msg_id, or a free slot */
    for (i = 0; i < ARRAY_SIZE(sess->frags); i++) {
        if (sess->frags[i].data && sess->frags[i].msg_id == msg_id) {
            fb = &sess->frags[i];
            break;
        }
        if (!sess->frags[i].data && free_slot < 0)
            free_slot = i;
    }

    if (!fb) {
        /* Allocate a new reassembly buffer */
        if (free_slot < 0) {
            /* S04: LRU eviction — evict oldest incomplete fragment; its
             * credit comes back as if delivered (spec 14.1) */
            unsigned long oldest_time = jiffies;
            int oldest_slot = -1;
            for (i = 0; i < ARRAY_SIZE(sess->frags); i++) {
                if (sess->frags[i].data &&
                    time_before(sess->frags[i].start_jiffies, oldest_time)) {
                    oldest_time = sess->frags[i].start_jiffies;
                    oldest_slot = i;
                }
            }
            if (oldest_slot >= 0) {
                uint8_t ech = sess->frags[oldest_slot].channel;
                uint32_t etot = sess->frags[oldest_slot].total_len;

                pr_warn("POOL: evicting stale fragment msg_id=%u for new msg_id=%u\n",
                        sess->frags[oldest_slot].msg_id, msg_id);
                kfree(sess->frags[oldest_slot].data);
                memset(&sess->frags[oldest_slot], 0,
                       sizeof(sess->frags[oldest_slot]));
                pool_journal_add(POOL_JOURNAL_ERROR, 0, 0, "frag-drop", 9);
                pool_credit_used(sess, ech, etot);
                free_slot = oldest_slot;
            } else {
                pr_warn("POOL: no free fragment reassembly slot for msg_id=%u\n",
                        msg_id);
                return -ENOSPC;
            }
        }
        /* Spec 14.1: a new message counts in full at its first fragment;
         * -EDQUOT when that is past the channel's credit (an overrun) */
        if (pool_credit_take(sess, channel, total_len) != 0)
            return -EDQUOT;
        fb = &sess->frags[free_slot];
        fb->data = kzalloc(total_len, GFP_KERNEL);
        if (!fb->data) {
            pool_credit_used(sess, channel, total_len);
            return -ENOMEM;
        }
        fb->channel = channel;
        fb->msg_id = msg_id;
        fb->total_len = total_len;
        fb->received = 0;
        fb->nranges = 0;
        fb->complete = 0;
        fb->start_jiffies = jiffies;
    } else if (fb->total_len != total_len) {
        /* Round-5: the slot matched on msg_id alone. A reused id (the
         * sender's counter wraps at 2^32) would otherwise re-charge the
         * channel's credit for a message already resident, and the old
         * per-fragment checks would have compared a new total_len against
         * the buffer allocated for the old one. */
        pr_warn("POOL: fragment msg_id=%u reused with a different total_len "
                "(%u vs %u)\n", msg_id, fb->total_len, total_len);
        return -EINVAL;
    }

    /* Validate consistency: channel must match across fragments (the
     * message was counted on its first fragment's) */
    if (fb->channel != channel) {
        pr_warn("POOL: fragment channel mismatch msg_id=%u (%u vs %u)\n",
                msg_id, fb->channel, channel);
        return -EINVAL;
    }

    /* S03: Validate fragment bounds against allocated buffer size */
    if (frag_offset + data_len > fb->total_len) {
        pr_warn("POOL: fragment overflow msg_id=%u offset=%u len=%u total=%u\n",
                msg_id, frag_offset, data_len, fb->total_len);
        return -EINVAL;
    }

    /* Copy fragment data into reassembly buffer at the correct offset.
     * A fragment that repeats bytes another already delivered overwrites
     * them with the same bytes; that is the peer's own choice and stays in
     * bounds, but it must not be counted twice -- `added` is the part this
     * fragment did not already cover, and it is what `received` grows by
     * and what credit is charged back for. */
    memcpy(fb->data + frag_offset, frag_data, data_len);

    if (fb->nranges == POOL_FRAG_RANGES_MAX) {
        /* Round-5: bounded coverage state. More than POOL_FRAG_RANGES_MAX
         * disjoint ranges for one 65535-byte message means the peer is
         * fragmenting it into single bytes to exhaust the tracking; the
         * slot is dropped rather than tracked unboundedly, and its credit
         * comes back the way an eviction or a timeout returns it. */
        pr_warn("POOL: fragment coverage overflow msg_id=%u (%u ranges)\n",
                msg_id, fb->nranges);
        kfree(fb->data);
        memset(fb, 0, sizeof(*fb));
        pool_journal_add(POOL_JOURNAL_ERROR, 0, 0, "frag-drop", 9);
        pool_credit_used(sess, channel, total_len);
        return -EINVAL;
    }

    added = pool_frag_ranges_add(fb, frag_offset, data_len);
    fb->received += added;
    /* The invariant the old code could not keep: covered bytes never pass
     * the message's own length, so `received` cannot wrap and a peer
     * cannot satisfy an early completion by repeating a range. */
    if (fb->received > fb->total_len)
        fb->received = fb->total_len;

    /* Round-5 H1: completion is COVERAGE, not the LAST_FRAG flag. Every
     * byte of [0, total_len) must have arrived; a peer that sends a
     * LAST_FRAG over a message it has only partly delivered gets nothing
     * until the rest shows up (or the 5 s sweep drops it). LAST_FRAG is
     * still honoured for ordering and timeout, never for completeness. */
    if (pool_frag_ranges_complete(fb->ranges, fb->nranges, fb->total_len)) {
        fb->complete = 1;

        /* Return the assembled message to the caller */
        *out_data = fb->data;
        *out_len = fb->total_len;
        *out_channel = channel;

        /* Clear the slot without freeing data (caller owns it now) */
        fb->data = NULL;
        fb->nranges = 0;
        memset(fb, 0, sizeof(*fb));
        return 1;
    }

    /* Spec 14.1: the message was counted in full on its first fragment.
     * A fragment that added no new bytes is a repeat, not a delivery, so
     * hand back only the credit for what it did not cover. */
    if (added < data_len)
        pool_credit_used(sess, channel, data_len - added);

    return 0;
}

static int pool_rx_has_match(struct pool_session *sess, uint8_t channel)
{
    struct pool_rx_entry *e;
    int match = 0;

    spin_lock(&sess->rx_lock);
    list_for_each_entry(e, &sess->rx_queue, list) {
        if (channel == 0 || e->channel == channel) {
            match = 1;
            break;
        }
    }
    spin_unlock(&sess->rx_lock);
    return match;
}

/*
 * Receive data from session RX queue.
 * Blocks up to timeout_ms milliseconds.
 */
int pool_data_recv(struct pool_session *sess, const uint8_t *sid,
                   uint8_t channel, void *buf, uint32_t *len, int timeout_ms)
{
    struct pool_rx_entry *entry;
    unsigned long deadline = jiffies + msecs_to_jiffies(timeout_ms);
    long ret;

    if (!sess->active)
        return -ENOTCONN;

    for (;;) {
        /* Deliver already-queued messages on this channel even if the
         * peer has already closed (CLOSING). The id is checked under the
         * queue's lock: a reused slot's new session writes its id before
         * its receiver can queue anything. */
        spin_lock(&sess->rx_lock);
        if (!pool_data_same(sess, sid)) {
            spin_unlock(&sess->rx_lock);
            return -ENOTCONN;
        }
        entry = NULL;
        {
            struct pool_rx_entry *e;
            list_for_each_entry(e, &sess->rx_queue, list) {
                if (channel == 0 || e->channel == channel) {
                    entry = e;
                    break;
                }
            }
        }
        if (entry) {
            if (entry->len > *len) {
                /* Buffer too small — report required size, leave entry in queue */
                *len = entry->len;
                spin_unlock(&sess->rx_lock);
                return -EMSGSIZE;
            }
            list_del(&entry->list);
            spin_unlock(&sess->rx_lock);
            break;
        }
        spin_unlock(&sess->rx_lock);

        if (!sess->active)
            return -ENOTCONN;
        if (sess->state == POOL_STATE_CLOSING)
            return -ECONNRESET;
        if (timeout_ms <= 0)
            return -EAGAIN;

        {
            long rem = (long)(deadline - jiffies);
            if (rem <= 0)
                return -ETIMEDOUT;
            ret = wait_event_interruptible_timeout(
                sess->rx_wait,
                pool_rx_has_match(sess, channel) || !sess->active ||
                    sess->state == POOL_STATE_CLOSING,
                rem);
        }
        if (ret < 0)
            return (int)ret;
    }

    memcpy(buf, entry->data, entry->len);
    *len = entry->len;
    /* spec 14.3: the application took it; grant its room again */
    pool_credit_used(sess, entry->channel, entry->len);

    kfree(entry->data);
    kfree(entry);
    return 0;
}

/* ==================================================================
 * Receive credit (spec 14)
 *
 * The rules are common/pool_credit.c's; this part keeps the budget. A
 * session may grant at most POOL_RX_SESS_MAX_BYTES and POOL_RX_QUEUE_MAX
 * messages beyond what its application has taken, and all sessions share
 * POOL_RX_MEM_MAX_BYTES, of which every free session slot keeps channel
 * 0's floor. Each subscribed channel's window starts at a quarter of its
 * share of the session's budget and grows with what the application
 * takes (pool_credit_rx_window). pool.credit_lock, a spin lock and the
 * innermost lock, guards every session's credit; nothing is sent while
 * it is held. The Windows engine (pool_km_session.c) keeps the same.
 * ================================================================== */

/* credit_lock held: channel c held hm0 messages and hb0 bytes before a
 * change; keep the session's and the module's totals */
static void pool_credit_reheld(struct pool_credit_state *cr,
                               const struct pool_credit_rx *c,
                               uint64_t hm0, uint64_t hb0)
{
    uint64_t hm1 = pool_credit_rx_held_msgs(c);
    uint64_t hb1 = pool_credit_rx_held_bytes(c);

    cr->held_msgs = cr->held_msgs - hm0 + hm1;
    cr->held_bytes = cr->held_bytes - hb0 + hb1;
    pool.credit_held_bytes = pool.credit_held_bytes - hb0 + hb1;
}

/* credit_lock held: how much more the session may hold */
static void pool_credit_spare(const struct pool_credit_state *cr,
                              uint64_t *spare_m, uint64_t *spare_b)
{
    uint64_t kept = pool.credit_held_bytes +
                    (uint64_t)(POOL_MAX_SESSIONS - pool.credit_sessions) *
                    POOL_CREDIT_FLOOR_BYTES;
    uint64_t g = POOL_RX_MEM_MAX_BYTES > kept ? POOL_RX_MEM_MAX_BYTES - kept : 0;
    uint64_t s = (uint64_t)POOL_RX_SESS_MAX_BYTES > cr->held_bytes
                 ? (uint64_t)POOL_RX_SESS_MAX_BYTES - cr->held_bytes : 0;

    *spare_m = (uint64_t)POOL_RX_QUEUE_MAX > cr->held_msgs
               ? (uint64_t)POOL_RX_QUEUE_MAX - cr->held_msgs : 0;
    *spare_b = s < g ? s : g;
}

/* credit_lock held: channel c's window. Sessions split the module's
 * budget evenly (less the floors kept for free slots), up to
 * POOL_RX_SESS_MAX_BYTES each. */
static void pool_credit_window(const struct pool_credit_state *cr,
                               const struct pool_credit_rx *c,
                               uint64_t *win_m, uint64_t *win_b)
{
    uint64_t share = POOL_RX_SESS_MAX_BYTES;
    /* The floors must come off the budget before the remainder is split.
     * POOL_MAX_SESSIONS * POOL_CREDIT_FLOOR_BYTES only exceeds the budget
     * above ~512 sessions, so this cannot underflow at today's 64 -- but
     * the day MAX_SESSIONS is raised the subtraction would wrap to ~2^64
     * and every window would revert to the full share, quietly ending the
     * module-wide split. Clamp instead of trusting the constant. */
    uint64_t floors = (uint64_t)POOL_MAX_SESSIONS * POOL_CREDIT_FLOOR_BYTES;
    uint64_t even = div64_u64(POOL_RX_MEM_MAX_BYTES > floors
                              ? POOL_RX_MEM_MAX_BYTES - floors : 0,
                              pool.credit_sessions ? pool.credit_sessions : 1);
    uint64_t parts = (uint64_t)cr->subscribed + 1;

    if (even < share)
        share = even;
    pool_credit_rx_window(c, div64_u64(POOL_RX_QUEUE_MAX, parts),
                          div64_u64(share, parts), win_m, win_b);
}

/* credit_lock held: grants channel ch what its window and the budget
 * allow. Fills *e and returns 1 when the peer should hear the limits:
 * with every set, always (spec 14.4 rule 1), else when rule 2 says so. */
static int pool_credit_grant(struct pool_credit_state *cr, uint8_t ch,
                             int every, struct pool_credit_entry *e)
{
    struct pool_credit_rx *c = &cr->rx[ch];
    uint64_t wm, wb, sm, sb, hm0, hb0;

    if (!c->subscribed)
        return 0;
    pool_credit_window(cr, c, &wm, &wb);
    pool_credit_spare(cr, &sm, &sb);
    hm0 = pool_credit_rx_held_msgs(c);
    hb0 = pool_credit_rx_held_bytes(c);
    /* budget_bytes is this channel's share of the session budget (wb, the
     * window cap pool_credit_rx_window() already bounded at the share): the
     * grant must never push max_bytes past it, or the Windows rx queue --
     * bounded at exactly POOL_RX_SESS_MAX_BYTES -- could not hold it. */
    pool_credit_rx_grant(c, wm, wb, sm, sb, wb);
    pool_credit_reheld(cr, c, hm0, hb0);
    if (!every &&
        !pool_credit_rx_should_tell(c, wm, wb, c->got_msgs == c->used_msgs))
        return 0;
    pool_credit_rx_tell(c, ch, e);
    return 1;
}

/* A HEARTBEAT: our telemetry (spec 7), then a credit block (spec 14.4)
 * of n entries, n <= POOL_CREDIT_MAX_ENTRIES */
static int pool_credit_send_heartbeat(struct pool_session *sess,
                                      const struct pool_credit_entry *e,
                                      unsigned int n)
{
    const size_t tl = sizeof(struct pool_telemetry);
    uint8_t *buf = kmalloc(tl + POOL_CREDIT_BLOCK_MAX, GFP_KERNEL);
    size_t blen;
    int ret = -EINVAL;

    if (!buf)
        return -ENOMEM;
    pool_telemetry_encode(buf, &sess->telemetry);
    blen = pool_credit_encode(buf + tl, POOL_CREDIT_BLOCK_MAX, e, n);
    if (blen)
        ret = pool_net_send_packet(sess, POOL_PKT_HEARTBEAT,
                                   POOL_FLAG_TELEMETRY, 0, buf, tl + blen);
    kfree(buf);
    return ret;
}

/* Spec 14.4 rule 1 (and 14.2 when the session is established): grants
 * and tells every subscribed channel, 64 to a HEARTBEAT. Always sends at
 * least one HEARTBEAT. */
void pool_credit_heartbeat(struct pool_session *sess)
{
    struct pool_credit_entry *e;
    unsigned int ch = 0;

    e = kmalloc_array(POOL_CREDIT_MAX_ENTRIES, sizeof(*e), GFP_KERNEL);
    if (!e) {
        /* telemetry and an empty block; the next beat tells the limits */
        (void)pool_credit_send_heartbeat(sess, NULL, 0);
        return;
    }
    do {
        unsigned int n = 0;

        spin_lock(&pool.credit_lock);
        if (!sess->credit)
            ch = POOL_CREDIT_CHANNELS;
        for (; ch < POOL_CREDIT_CHANNELS && n < POOL_CREDIT_MAX_ENTRIES; ch++)
            n += pool_credit_grant(sess->credit, (uint8_t)ch, 1, &e[n]);
        spin_unlock(&pool.credit_lock);
        if (pool_credit_send_heartbeat(sess, e, n) != 0)
            break;
    } while (ch < POOL_CREDIT_CHANNELS);
    kfree(e);
}

/* Spec 14.2: the starting credit, before the session is established */
int pool_credit_open(struct pool_session *sess)
{
    struct pool_credit_state *cr = kvzalloc(sizeof(*cr), GFP_KERNEL);

    if (!cr)
        return -ENOMEM;
    pool_credit_tx_init(cr->tx);
    pool_credit_rx_init(cr->rx);
    cr->held_msgs = pool_credit_rx_held_msgs(&cr->rx[0]);
    cr->held_bytes = pool_credit_rx_held_bytes(&cr->rx[0]);
    cr->subscribed = 1;
    spin_lock(&pool.credit_lock);
    /* channel 0's floor moves from the free slots' reserve to the session */
    sess->credit = cr;
    pool.credit_sessions++;
    pool.credit_held_bytes += cr->held_bytes;
    spin_unlock(&pool.credit_lock);
    return 0;
}

void pool_credit_close(struct pool_session *sess)
{
    struct pool_credit_state *cr;

    spin_lock(&pool.credit_lock);
    cr = sess->credit;
    sess->credit = NULL;
    if (cr) {
        pool.credit_sessions--;
        pool.credit_held_bytes -= cr->held_bytes;
    }
    spin_unlock(&pool.credit_lock);
    wake_up_all(&sess->credit_wait);
    kvfree(cr);
}

/* Senders waiting for credit look again: the session is ending */
void pool_credit_wake(struct pool_session *sess)
{
    wake_up_all(&sess->credit_wait);
    pool_takeover_wake(sess);
}

/* Spec 14.5: counts a message of len bytes on channel ch against what
 * this end granted. -1: past it (an overrun; nothing is counted). */
int pool_credit_take(struct pool_session *sess, uint8_t ch, uint32_t len)
{
    int rc = -1;

    spin_lock(&pool.credit_lock);
    if (sess->credit)
        rc = pool_credit_rx_take(&sess->credit->rx[ch], len);
    spin_unlock(&pool.credit_lock);
    return rc;
}

/* A message counted on channel ch was delivered to the application or
 * discarded: grant its room again, and tell the peer at once when spec
 * 14.4 rule 2 says so. */
void pool_credit_used(struct pool_session *sess, uint8_t ch, uint32_t len)
{
    struct pool_credit_entry e;
    int tell = 0;

    spin_lock(&pool.credit_lock);
    if (sess->credit) {
        struct pool_credit_state *cr = sess->credit;
        struct pool_credit_rx *c = &cr->rx[ch];
        uint64_t hm0 = pool_credit_rx_held_msgs(c);
        uint64_t hb0 = pool_credit_rx_held_bytes(c);

        pool_credit_rx_used(c, len);
        pool_credit_reheld(cr, c, hm0, hb0);
        tell = pool_credit_grant(cr, ch, 0, &e);
    }
    spin_unlock(&pool.credit_lock);
    if (tell)
        (void)pool_credit_send_heartbeat(sess, &e, 1);
}

/* 0 when channel ch had room for one more message of len bytes (now
 * counted), 1 when it has not, -ENOTCONN once the session with this id
 * has ended */
static int pool_credit_try(struct pool_session *sess,
                           const uint8_t sid[POOL_SESSION_ID_SIZE],
                           uint8_t ch, uint32_t len)
{
    int rc = 1;

    spin_lock(&pool.credit_lock);
    if (!sess->credit || !pool_session_usable(sess) ||
        memcmp(sess->session_id, sid, POOL_SESSION_ID_SIZE) != 0) {
        rc = -ENOTCONN;
    } else if (pool_credit_tx_fits(&sess->credit->tx[ch], len)) {
        pool_credit_tx_charge(&sess->credit->tx[ch], len);
        rc = 0;
    }
    spin_unlock(&pool.credit_lock);
    return rc;
}

/*
 * Spec 14.1: waits until channel ch has credit for one more message of
 * len bytes, and counts the message. Returns 0, -EAGAIN for a
 * non-blocking caller, -ETIMEDOUT after POOL_CREDIT_WAIT_MS, -ERESTARTSYS
 * on a signal, or -ENOTCONN once the session ends. The message is never
 * dropped: the caller is told.
 */
static int pool_credit_charge(struct pool_session *sess, const uint8_t *want,
                              uint8_t ch, uint32_t len, int nonblock)
{
    uint8_t sid[POOL_SESSION_ID_SIZE];
    long left;
    int rc;

    /* the session the caller checked, or the one here now */
    memcpy(sid, want ? want : sess->session_id, sizeof(sid));
    rc = pool_credit_try(sess, sid, ch, len);
    if (rc != 1)
        return rc;
    if (nonblock)
        return -EAGAIN;
    left = wait_event_interruptible_timeout(sess->credit_wait,
               (rc = pool_credit_try(sess, sid, ch, len)) != 1,
               msecs_to_jiffies(POOL_CREDIT_WAIT_MS));
    if (left < 0)
        return (int)left;
    return rc == 1 ? -ETIMEDOUT : rc;
}

/*
 * HEARTBEAT from the peer: its credit block (spec 14.4) after the
 * telemetry. Returns -EPROTO when the payload is not exactly 56 + 2 + 17
 * x count bytes (a protocol error; the HEARTBEAT is otherwise ignored),
 * -ENOMEM when its limits could not be read this time (the next periodic
 * HEARTBEAT repeats them), else 0.
 */
int pool_credit_rx_heartbeat(struct pool_session *sess,
                             const uint8_t *payload, uint32_t plen)
{
    const size_t tl = sizeof(struct pool_telemetry);
    struct pool_credit_entry *e = NULL;
    unsigned int n;
    int i, got, raised = 0;

    if (plen < tl + 2)
        return -EPROTO;
    n = ((unsigned int)payload[tl] << 8) | payload[tl + 1];
    if (n > POOL_CREDIT_MAX_ENTRIES ||
        plen != tl + 2 + (size_t)n * POOL_CREDIT_ENTRY_LEN)
        return -EPROTO;
    if (n) {
        e = kmalloc_array(n, sizeof(*e), GFP_KERNEL);
        if (!e)
            return -ENOMEM;
    }
    got = pool_credit_decode(payload + tl, plen - tl, e, n);
    if (got < 0) {
        kfree(e);
        return -EPROTO;
    }
    spin_lock(&pool.credit_lock);
    if (sess->credit) {
        for (i = 0; i < got; i++)
            raised |= pool_credit_tx_raise(&sess->credit->tx[e[i].channel],
                                           e[i].max_msgs, e[i].max_bytes);
    }
    spin_unlock(&pool.credit_lock);
    kfree(e);
    if (raised) {
        wake_up_all(&sess->credit_wait);
        pool_takeover_wake(sess);
    }
    return 0;
}

/*
 * POOL_IOC_CHANNEL. Only subscribed channels get credit (spec 14.3).
 * Channel 0 is subscribed from the start and stays so: its floor is the
 * part of the budget every session slot keeps. SUBSCRIBE sets aside one
 * maximum message for the channel, or fails with -ENOSPC when the budget
 * cannot; credit already granted stays usable after UNSUBSCRIBE. LIST
 * fills subs (one bit per channel) and returns how many are subscribed.
 */
int pool_credit_channel(struct pool_session *sess, const uint8_t *sid,
                        uint8_t ch, uint8_t op, uint8_t subs[32])
{
    struct pool_credit_state *cr;
    struct pool_credit_entry e;
    int tell = 0, rc = 0;

    /* sid: the session the caller checked (pool_session_use), compared
     * under the lock, so a slot reused since then is not the one changed */
    spin_lock(&pool.credit_lock);
    cr = sess->credit;
    if (!cr || !pool_session_usable(sess) ||
        (sid && memcmp(sess->session_id, sid, POOL_SESSION_ID_SIZE))) {
        rc = -ENOTCONN;
    } else if (op == POOL_CHAN_SUBSCRIBE) {
        struct pool_credit_rx *c = &cr->rx[ch];

        if (!c->subscribed) {
            uint64_t hm0 = pool_credit_rx_held_msgs(c);
            uint64_t hb0 = pool_credit_rx_held_bytes(c);
            uint64_t sm, sb;

            pool_credit_spare(cr, &sm, &sb);
            if ((hm0 < POOL_CREDIT_FLOOR_MSGS &&
                 POOL_CREDIT_FLOOR_MSGS - hm0 > sm) ||
                (hb0 < POOL_CREDIT_FLOOR_BYTES &&
                 POOL_CREDIT_FLOOR_BYTES - hb0 > sb)) {
                rc = -ENOSPC;
            } else {
                c->subscribed = 1;
                cr->subscribed++;
                pool_credit_reheld(cr, c, hm0, hb0);
                tell = pool_credit_grant(cr, ch, 0, &e);
            }
        }
    } else if (op == POOL_CHAN_UNSUBSCRIBE) {
        struct pool_credit_rx *c = &cr->rx[ch];

        if (ch == 0) {
            rc = -EINVAL;
        } else if (c->subscribed) {
            uint64_t hm0 = pool_credit_rx_held_msgs(c);
            uint64_t hb0 = pool_credit_rx_held_bytes(c);

            c->subscribed = 0;
            cr->subscribed--;
            pool_credit_reheld(cr, c, hm0, hb0);
        }
    } else if (op == POOL_CHAN_LIST && subs) {
        unsigned int i;

        memset(subs, 0, 32);
        for (i = 0; i < POOL_CREDIT_CHANNELS; i++)
            if (cr->rx[i].subscribed)
                subs[i / 8] |= (uint8_t)(1u << (i % 8));
        rc = (int)cr->subscribed;
    } else {
        rc = -EINVAL;
    }
    spin_unlock(&pool.credit_lock);
    if (tell)
        (void)pool_credit_send_heartbeat(sess, &e, 1);
    return rc;
}
