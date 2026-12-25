/*
 * pool_arq.c - reliable, ordered delivery for POOL sessions on IP 253
 *
 * On TCP a session gets every packet once and in order from the stream.
 * On IP 253 it gets datagrams, which may be lost, duplicated or
 * reordered, so a raw session carries a selective-repeat ARQ in the first
 * 24 bytes of every packet's plaintext (struct pool_raw_th): sealed with
 * the rest, so nobody but the peer can acknowledge, refuse or resend
 * anything.
 *
 *   rseq   the packet's reliable sequence number, from 1; 0 for a packet
 *          that is never resent (MTU probes, CLOSE, ACK)
 *   rack   every rseq below rack has arrived
 *   rsack  bit i: rseq rack + 1 + i has arrived too
 *
 * Reliable packets wait in txq until the window (POOL_ARQ_WIN, and the
 * congestion window below it) has room, are kept until acknowledged, and
 * are resent when their timer runs out or three acks in a row show later
 * packets arriving without them. A resend is a new POOL packet: new
 * packet sequence number, sealed again under the current key, so the
 * anti-replay window never sees a sequence number twice and a rekey in
 * the middle loses nothing. The receiver delivers each rseq once, in
 * order (pool_session_deliver), holding what arrives early.
 *
 * The timer follows RFC 6298 (initial 1 s, floor 200 ms, ceiling 8 s,
 * doubling on expiry, Karn's rule for samples) and the window opens and
 * closes the way TCP's does: slow start to ssthresh, one packet per
 * window after it, half on a fast retransmit, two on a timeout. Nothing
 * acknowledged for POOL_ARQ_GIVEUP_MS ends the session.
 *
 * Everything but txq belongs to the session's rx thread, which runs all
 * of it between reads; senders only queue (pool_arq_queue).
 */

#include <linux/slab.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/wait.h>
#include <linux/unaligned.h>

#include "pool_internal.h"

#define POOL_ARQ_CWND_INIT    4
/* How long a sender of DATA waits for room, as a TCP send waits under
 * SO_SNDTIMEO (pool_net.c, POOL_SEND_TIMEOUT_SEC) */
#define POOL_ARQ_SEND_WAIT_MS 10000

bool pool_arq_reliable(uint8_t type)
{
    switch (type) {
    case POOL_PKT_ACK:
    case POOL_PKT_CLOSE:
    case POOL_PKT_DISCOVER:
        return false;
    default:
        return true;
    }
}

/* Nothing queued, nothing unacknowledged: all that was sent has arrived.
 * Read from outside the rx thread, so only a hint, for a close to wait on
 * (pool_session_drain). */
bool pool_arq_idle(struct pool_session *sess)
{
    struct pool_arq *a = &sess->arq;
    unsigned long fl;
    bool idle;

    spin_lock_irqsave(&a->txq_lock, fl);
    idle = a->txq_len == 0;
    spin_unlock_irqrestore(&a->txq_lock, fl);
    return idle && READ_ONCE(a->snd_una) == READ_ONCE(a->snd_nxt);
}

int pool_arq_init(struct pool_session *sess)
{
    struct pool_arq *a = &sess->arq;
    unsigned long fl;

    spin_lock_irqsave(&a->txq_lock, fl);
    a->closed = 0;
    a->txq_len = 0;
    spin_unlock_irqrestore(&a->txq_lock, fl);
    memset(a->inflight, 0, sizeof(a->inflight));
    memset(a->rxbuf, 0, sizeof(a->rxbuf));
    a->snd_una = 1;
    a->snd_nxt = 1;
    a->cwnd = POOL_ARQ_CWND_INIT;
    a->cwnd_acc = 0;
    a->ssthresh = POOL_ARQ_WIN;
    a->dupacks = 0;
    a->srtt_ns = 0;
    a->rttvar_ns = 0;
    a->rto_ns = (uint64_t)POOL_ARQ_RTO_INIT_MS * NSEC_PER_MSEC;
    a->last_progress_ns = ktime_get_ns();
    a->rcv_nxt = 1;
    a->rcv_mask = 0;
    a->ack_owed = 0;
    a->ack_due_ns = 0;
    a->retransmits = 0;
    a->dropped_auth = 0;
    return 0;
}

void pool_arq_close(struct pool_session *sess)
{
    struct pool_arq *a = &sess->arq;
    unsigned long fl;

    spin_lock_irqsave(&a->txq_lock, fl);
    a->closed = 1;
    spin_unlock_irqrestore(&a->txq_lock, fl);
    wake_up_all(&a->txq_wait);
}

/* After the rx thread has stopped: nothing else touches the window */
void pool_arq_free(struct pool_session *sess)
{
    struct pool_arq *a = &sess->arq;
    struct pool_arq_pkt *p, *tmp;
    unsigned long fl;
    LIST_HEAD(dead);
    int i;

    spin_lock_irqsave(&a->txq_lock, fl);
    a->closed = 1;
    list_splice_init(&a->txq, &dead);
    a->txq_len = 0;
    spin_unlock_irqrestore(&a->txq_lock, fl);
    wake_up_all(&a->txq_wait);

    list_for_each_entry_safe(p, tmp, &dead, list) {
        list_del(&p->list);
        kfree_sensitive(p);
    }
    for (i = 0; i < POOL_ARQ_WIN; i++) {
        kfree_sensitive(a->inflight[i]);
        a->inflight[i] = NULL;
        kfree_sensitive(a->rxbuf[i].data);
        a->rxbuf[i].data = NULL;
    }
}

int pool_arq_queue(struct pool_session *sess, uint8_t type, uint16_t flags,
                   uint8_t channel, const void *payload, int payload_len)
{
    struct pool_arq *a = &sess->arq;
    long left = msecs_to_jiffies(POOL_ARQ_SEND_WAIT_MS);
    bool self = current == READ_ONCE(sess->rx_thread);
    struct pool_arq_pkt *p;
    unsigned long fl;

    if (payload_len < 0 || (payload_len && !payload) ||
        payload_len > POOL_MAX_PAYLOAD - POOL_TAG_SIZE - POOL_RAW_TH_SIZE)
        return -EMSGSIZE;
    p = kmalloc(struct_size(p, data, payload_len), GFP_KERNEL);
    if (!p)
        return -ENOMEM;
    p->rseq = 0;
    p->sent_ns = 0;
    p->tries = 0;
    p->type = type;
    p->channel = channel;
    p->sacked = 0;
    p->flags = flags;
    p->len = payload_len;
    if (payload_len)
        memcpy(p->data, payload, payload_len);

    spin_lock_irqsave(&a->txq_lock, fl);
    for (;;) {
        if (a->closed) {
            spin_unlock_irqrestore(&a->txq_lock, fl);
            kfree_sensitive(p);
            return -ENOTCONN;
        }
        /*
         * Only DATA waits for room, and never on the rx thread, which is
         * what makes room. Control packets are few and small, and their
         * senders (the heartbeat under sessions_lock, the rx thread) must
         * not block on the network.
         */
        if (type != POOL_PKT_DATA || self || a->txq_len < POOL_ARQ_TXQ_MAX)
            break;
        spin_unlock_irqrestore(&a->txq_lock, fl);
        left = wait_event_interruptible_timeout(a->txq_wait,
                   READ_ONCE(a->closed) ||
                   READ_ONCE(a->txq_len) < POOL_ARQ_TXQ_MAX, left);
        if (left <= 0) {
            kfree_sensitive(p);
            return left ? -EINTR : -EAGAIN;
        }
        spin_lock_irqsave(&a->txq_lock, fl);
    }
    list_add_tail(&p->list, &a->txq);
    a->txq_len++;
    spin_unlock_irqrestore(&a->txq_lock, fl);
    pool_net_raw_kick(sess);
    return 0;
}

/*
 * This end's acknowledgement state, for any packet about to be sealed.
 * Only the rx thread knows it; a packet another thread sends (a CLOSE at
 * teardown, a probe) carries rack 0, which acknowledges nothing.
 */
void pool_arq_fill_th(struct pool_session *sess, uint64_t rseq,
                      struct pool_raw_th *th)
{
    struct pool_arq *a = &sess->arq;
    uint64_t rack = 0, rsack = 0;

    if (current == READ_ONCE(sess->rx_thread)) {
        rack = a->rcv_nxt;
        rsack = a->rcv_mask;
        a->ack_owed = 0;       /* this packet carries it */
    }
    put_unaligned_be64(rseq, &th->rseq);
    put_unaligned_be64(rack, &th->rack);
    put_unaligned_be64(rsack, &th->rsack);
}

static void pool_arq_xmit(struct pool_session *sess, struct pool_arq_pkt *p)
{
    struct pool_raw_th th;

    pool_arq_fill_th(sess, p->rseq, &th);
    p->sent_ns = ktime_get_ns();
    p->tries++;
    pool_net_send_sealed(sess, p->type, p->flags, p->channel, &th, p->data,
                         p->len);
}

static void pool_arq_send_ack(struct pool_session *sess)
{
    struct pool_raw_th th;

    pool_arq_fill_th(sess, 0, &th);
    pool_net_send_sealed(sess, POOL_PKT_ACK, 0, 0, &th, NULL, 0);
}

static uint32_t pool_arq_flight(const struct pool_arq *a)
{
    return (uint32_t)(a->snd_nxt - a->snd_una);
}

/* RFC 6298 */
static void pool_arq_rtt(struct pool_arq *a, uint64_t r)
{
    uint64_t rto;

    if (!a->srtt_ns) {
        a->srtt_ns = r;
        a->rttvar_ns = r / 2;
    } else {
        uint64_t d = a->srtt_ns > r ? a->srtt_ns - r : r - a->srtt_ns;

        a->rttvar_ns = (3 * a->rttvar_ns + d) / 4;
        a->srtt_ns = (7 * a->srtt_ns + r) / 8;
    }
    rto = a->srtt_ns + max_t(uint64_t, 4 * a->rttvar_ns, NSEC_PER_MSEC);
    a->rto_ns = clamp_t(uint64_t, rto,
                        (uint64_t)POOL_ARQ_RTO_MIN_MS * NSEC_PER_MSEC,
                        (uint64_t)POOL_ARQ_RTO_MAX_MS * NSEC_PER_MSEC);
}

static void pool_arq_on_ack(struct pool_session *sess, uint64_t rack,
                            uint64_t rsack)
{
    struct pool_arq *a = &sess->arq;
    uint64_t now = ktime_get_ns();
    bool progress = false, news = false;
    int i;

    /* rack 0 carries nothing; one past what was sent cannot be honest */
    if (!rack || rack > a->snd_nxt)
        return;

    while (a->snd_una < rack) {
        struct pool_arq_pkt *p = a->inflight[a->snd_una % POOL_ARQ_WIN];

        a->inflight[a->snd_una % POOL_ARQ_WIN] = NULL;
        if (p) {
            if (p->tries == 1 && !p->sacked)
                pool_arq_rtt(a, now - p->sent_ns);   /* Karn */
            kfree_sensitive(p);
        }
        a->snd_una++;
        progress = true;
        if (a->cwnd < a->ssthresh) {
            a->cwnd++;
        } else if (++a->cwnd_acc >= a->cwnd) {
            a->cwnd++;
            a->cwnd_acc = 0;
        }
        if (a->cwnd > POOL_ARQ_WIN)
            a->cwnd = POOL_ARQ_WIN;
    }

    for (i = 0; i < 64 && rsack; i++) {
        uint64_t r = rack + 1 + i;
        struct pool_arq_pkt *p;

        if (!(rsack & (1ULL << i)))
            continue;
        if (r >= a->snd_nxt)
            break;
        if (r < a->snd_una)
            continue;
        p = a->inflight[r % POOL_ARQ_WIN];
        if (p && !p->sacked) {
            p->sacked = 1;
            news = true;
            if (p->tries == 1)
                pool_arq_rtt(a, now - p->sent_ns);
        }
    }

    if (progress) {
        a->last_progress_ns = now;
        a->dupacks = 0;
        wake_up_all(&a->txq_wait);
    } else if (news || rsack) {
        /* Later packets keep arriving without the oldest: after three
         * such acks it is resent at once, not when its timer runs out */
        if (++a->dupacks == 3 && a->snd_una < a->snd_nxt) {
            struct pool_arq_pkt *p = a->inflight[a->snd_una % POOL_ARQ_WIN];

            if (p && !p->sacked) {
                a->ssthresh = max_t(uint32_t, pool_arq_flight(a) / 2, 2);
                a->cwnd = a->ssthresh;
                a->retransmits++;
                pool_arq_xmit(sess, p);
            }
        }
    }
}

/* What arrived early is held; bit i of rcv_mask says rcv_nxt + 1 + i is */
static void pool_arq_remask(struct pool_arq *a)
{
    uint64_t m = 0;
    int i;

    for (i = 0; i < POOL_ARQ_WIN - 1; i++) {
        uint64_t r = a->rcv_nxt + 1 + i;
        struct pool_arq_rx *e = &a->rxbuf[r % POOL_ARQ_WIN];

        if (e->data && e->rseq == r)
            m |= 1ULL << i;
    }
    a->rcv_mask = m;
}

static void pool_arq_owe(struct pool_arq *a, uint64_t now, bool at_once)
{
    a->ack_owed++;
    if (at_once || a->ack_owed >= 2)
        a->ack_due_ns = now;
    else if (a->ack_owed == 1)
        a->ack_due_ns = now + (uint64_t)POOL_ARQ_ACK_DELAY_MS * NSEC_PER_MSEC;
}

void pool_arq_on_packet(struct pool_session *sess, struct pool_header *hdr,
                        uint8_t *pt, int pt_len)
{
    struct pool_arq *a = &sess->arq;
    uint8_t type = hdr->ver_type & 0x0F;
    uint64_t now = ktime_get_ns();
    uint64_t rseq, rack, rsack;
    uint8_t *body;
    int blen;

    if (pt_len < POOL_RAW_TH_SIZE)
        return;
    rseq = get_unaligned_be64(pt);
    rack = get_unaligned_be64(pt + 8);
    rsack = get_unaligned_be64(pt + 16);
    body = pt + POOL_RAW_TH_SIZE;
    blen = pt_len - POOL_RAW_TH_SIZE;

    pool_arq_on_ack(sess, rack, rsack);

    if (!pool_arq_reliable(type)) {
        /* Never resent, so never held: an empty ACK is just the
         * acknowledgement above */
        if (!rseq)
            pool_session_deliver(sess, hdr, body, blen);
        return;
    }
    if (!rseq)
        return;               /* a reliable type always has one */

    if (rseq < a->rcv_nxt) {
        /* Delivered already: our ack was lost, send it again now */
        pool_arq_owe(a, now, true);
        return;
    }
    if (rseq >= a->rcv_nxt + POOL_ARQ_WIN)
        return;               /* past any window the sender can have */

    if (rseq != a->rcv_nxt) {
        struct pool_arq_rx *e = &a->rxbuf[rseq % POOL_ARQ_WIN];

        if (!e->data) {
            e->data = kmalloc(max(blen, 1), GFP_KERNEL);
            if (!e->data)
                return;       /* not acknowledged: it comes again */
            memcpy(e->data, body, blen);
            e->len = blen;
            e->hdr = *hdr;
            e->rseq = rseq;
            pool_arq_remask(a);
        }
        /* A gap: say so at once, so the sender can fill it */
        pool_arq_owe(a, now, true);
        return;
    }

    pool_session_deliver(sess, hdr, body, blen);
    a->rcv_nxt++;
    while (sess->state != POOL_STATE_CLOSING) {
        struct pool_arq_rx *e = &a->rxbuf[a->rcv_nxt % POOL_ARQ_WIN];

        if (!e->data || e->rseq != a->rcv_nxt)
            break;
        pool_session_deliver(sess, &e->hdr, e->data, e->len);
        kfree_sensitive(e->data);
        e->data = NULL;
        a->rcv_nxt++;
    }
    pool_arq_remask(a);
    pool_arq_owe(a, now, false);
}

int pool_arq_tick(struct pool_session *sess)
{
    struct pool_arq *a = &sess->arq;
    uint64_t now = ktime_get_ns(), r;
    uint32_t budget;
    bool expired = false;
    unsigned long fl;

    if (a->snd_una < a->snd_nxt) {
        if (now - a->last_progress_ns >
            (uint64_t)POOL_ARQ_GIVEUP_MS * NSEC_PER_MSEC)
            return -ETIMEDOUT;
        /* Resend what timed out, at most a window's worth per pass */
        budget = max_t(uint32_t, a->cwnd, 1);
        for (r = a->snd_una; r < a->snd_nxt && budget; r++) {
            struct pool_arq_pkt *p = a->inflight[r % POOL_ARQ_WIN];

            if (!p || p->sacked || now - p->sent_ns < a->rto_ns)
                continue;
            if (!expired) {
                expired = true;
                a->ssthresh = max_t(uint32_t, pool_arq_flight(a) / 2, 2);
                a->cwnd = 2;
                a->cwnd_acc = 0;
            }
            a->retransmits++;
            pool_arq_xmit(sess, p);
            budget--;
        }
        if (expired)
            a->rto_ns = min_t(uint64_t, a->rto_ns * 2,
                              (uint64_t)POOL_ARQ_RTO_MAX_MS * NSEC_PER_MSEC);
    }

    /* New packets, as the window allows */
    while (pool_arq_flight(a) < min_t(uint32_t, a->cwnd, POOL_ARQ_WIN)) {
        struct pool_arq_pkt *p = NULL;

        spin_lock_irqsave(&a->txq_lock, fl);
        if (!list_empty(&a->txq)) {
            p = list_first_entry(&a->txq, struct pool_arq_pkt, list);
            list_del(&p->list);
            a->txq_len--;
        }
        spin_unlock_irqrestore(&a->txq_lock, fl);
        if (!p)
            break;
        wake_up(&a->txq_wait);
        if (a->snd_una == a->snd_nxt)
            a->last_progress_ns = now;   /* the give-up clock starts */
        p->rseq = a->snd_nxt++;
        a->inflight[p->rseq % POOL_ARQ_WIN] = p;
        pool_arq_xmit(sess, p);
    }

    if (a->ack_owed && now >= a->ack_due_ns)
        pool_arq_send_ack(sess);
    return 0;
}

/* How long the rx thread may wait for a datagram before tick has work */
unsigned int pool_arq_sleep_ms(struct pool_session *sess)
{
    struct pool_arq *a = &sess->arq;
    uint64_t now = ktime_get_ns(), until = now + NSEC_PER_SEC, r;

    if (!list_empty_careful(&a->txq) &&
        pool_arq_flight(a) < min_t(uint32_t, a->cwnd, POOL_ARQ_WIN))
        return 0;
    if (a->ack_owed)
        until = min(until, a->ack_due_ns);
    for (r = a->snd_una; r < a->snd_nxt; r++) {
        struct pool_arq_pkt *p = a->inflight[r % POOL_ARQ_WIN];

        if (p && !p->sacked)
            until = min(until, p->sent_ns + a->rto_ns);
    }
    if (until <= now)
        return 0;
    return max_t(unsigned int, 1,
                 (unsigned int)div_u64(until - now + NSEC_PER_MSEC - 1,
                                       NSEC_PER_MSEC));
}
