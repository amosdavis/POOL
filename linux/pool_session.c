/*
 * pool_session.c - POOL session management
 *
 * Implements:
 *   - Protocol version 2 handshake (INIT/CHALLENGE/RESPONSE/ACK) with
 *     node identity from a key event log (common/pool_ident.h)
 *   - Session lifecycle (connect, accept, close)
 *   - Key rotation (REKEY)
 *   - Receiver thread per session
 */

#include <linux/poll.h>
#include <linux/kthread.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/random.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/tcp.h>
#include <linux/mm.h>
#include <linux/atomic.h>
#include <linux/jiffies.h>
#include <linux/module.h>
#include <linux/ktime.h>
#include <linux/timekeeping.h>
#include <linux/workqueue.h>
#include <linux/unaligned.h>
#include <crypto/algapi.h>

#include "pool_internal.h"

/*
 * The BDD suite's loopback topology: one process holds one end of a
 * session whose other end is also in this module, sends on it, and reads
 * its own data back. loopback_test links the two ends for that: the
 * receiving end also queues channel-0 data on the sending end's session,
 * and closing one end closes the other. Off unless the test harness asks
 * for it: real traffic over loopback, a program and a service on one host,
 * would read its own bytes mixed into the peer's, and lose what the peer
 * had not yet read when the other end closed.
 */
static bool pool_loopback_test;
module_param_named(loopback_test, pool_loopback_test, bool, 0444);
MODULE_PARM_DESC(loopback_test,
                 "Test topology only: link a loopback session's two ends (echo channel 0, close together); corrupts real loopback traffic (default off)");

/* ---- Init/cleanup ---- */

int pool_session_init(void)
{
    int i;
    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        struct pool_session *s = &pool.sessions[i];
        memset(s, 0, sizeof(*s));
        mutex_init(&s->lock);
        mutex_init(&s->send_lock);
        mutex_init(&s->frag_send_lock);
        mutex_init(&s->crypto_lock);
        spin_lock_init(&s->rx_lock);
        init_waitqueue_head(&s->rx_wait);
        INIT_LIST_HEAD(&s->rx_queue);
        init_waitqueue_head(&s->credit_wait);
        /* IP 253: the receive queue the raw receiver fills, and the ARQ */
        skb_queue_head_init(&s->raw_rxq);
        init_waitqueue_head(&s->raw_wait);
        spin_lock_init(&s->arq.txq_lock);
        INIT_LIST_HEAD(&s->arq.txq);
        init_waitqueue_head(&s->arq.txq_wait);
        s->arq.closed = 1;
    }
    spin_lock_init(&pool.credit_lock);
    pool.credit_held_bytes = 0;
    pool.credit_sessions = 0;
    pool.sessions_ready = 1;
    return 0;
}

/* SESS-01/TKO-11: pool_session_close only ends a takeover session; the
 * slot is freed when the application closes its socket, which at rmmod it
 * may never do. Call this once the ULP has quiesced so t is still live. */
void pool_session_close_takeover_all(void)
{
    int i;
    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        struct pool_session *s = &pool.sessions[i];
        if (s->active && s->takeover)
            pool_session_close_takeover(s, s->takeover);
    }
}

void pool_session_cleanup(void)
{
    int i;
    pool_session_close_takeover_all();
    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        if (pool.sessions[i].active)
            pool_session_close(&pool.sessions[i]);
    }
}

/* ---- Session allocation ---- */

/*
 * Reclaim a slot whose session has ended but was never freed.
 *
 * A session whose peer goes away has its rx thread exit (recv error, CLOSE,
 * or kthread_should_stop) and that thread sets sess->state = CLOSING and
 * returns — but nothing clears sess->active. The slot stays taken forever,
 * so a loopback suite that opens and closes hundreds of sessions runs out
 * of them: dmesg fills with "session limit reached" and every later connect
 * is refused.
 *
 * The rx thread cannot free its own slot, because pool_session_free() calls
 * kthread_stop() on it and a thread cannot stop itself. So the reclaim
 * happens here, when someone is looking for a slot: a CLOSING session whose
 * rx thread has exited is dead, and its slot is free.
 *
 * Returns the session, or NULL when no slot was reclaimable.
 */
static void pool_session_stop_rx(struct pool_session *sess);

/*
 * Clear every peer_sess_idx that points at sess, and sess's own pointer
 * back. Runs under sessions_lock: pool_hs_install writes these pointers
 * unlocked, and the old unlocked scan here raced those writes (and a
 * freed slot's own peer_sess_idx was read by the symmetric test while
 * another free could be clearing the same slot). Taking sessions_lock
 * for just this scan serializes the peer-pointer fixups with each
 * other; it does not hold the lock across any send or stop.
 *
 * This is only a fixup, not a guarantee: the rx hot path reads
 * peer_sess_idx unlocked (see the relay comment in pool_rx_thread_fn),
 * and a slot freed and reused in the window between that read and the
 * relay still misdirects. The lock here bounds the window to the
 * fixup itself, it does not close it. In the reclaim/close paths the
 * caller's sess->lock is held for the whole free; on the hs_install
 * failure path it is not, but the slot was just allocated, so its
 * peer_sess_idx is still the -1 alloc set and cannot change here. */
static void pool_session_free_fixup_peers(struct pool_session *sess)
{
    int i;
    int sess_idx = sess - pool.sessions;

    mutex_lock(&pool.sessions_lock);
    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        if (i != sess_idx && pool.sessions[i].active &&
            pool.sessions[i].peer_sess_idx == sess_idx)
            pool.sessions[i].peer_sess_idx = -1;
    }
    mutex_unlock(&pool.sessions_lock);
    sess->peer_sess_idx = -1;
}

static struct pool_session *pool_session_reclaim(void)
{
    int i;

    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        struct pool_session *sess = &pool.sessions[i];

        if (!mutex_trylock(&sess->lock))
            continue;
        if (!sess->active || sess->state != POOL_STATE_CLOSING ||
            !sess->rx_thread || sess->freeing) {
            mutex_unlock(&sess->lock);
            continue;
        }
        sess->freeing = 1;
        mutex_unlock(&sess->lock);

        /* Stop RX before freeing under sess->lock so concurrent close paths
         * cannot invoke kthread_stop() twice on the same rx_thread. */
        pool_session_stop_rx(sess);

        mutex_lock(&sess->lock);
        pool_session_free(sess);
        mutex_unlock(&sess->lock);
        return sess;
    }
    return NULL;
}

/*
 * pool_session_alloc's two NULL returns are different refusals.
 *
 * Integrity compromise (T8/RT-*) is permanent until the operator reloads the
 * module: every later allocation fails the same way, and the caller should stop
 * trying. A full table is transient — one free slot ends it. Both return NULL,
 * so every caller had to guess, and both guessed the same way: -ENOSPC plus a
 * POOL_ERR_OVERLOAD close, which reads as "busy, retry" for a condition that
 * will never clear.
 *
 * pool_session_alloc_reason() lets a caller distinguish them without changing
 * the signature (three call sites, two of them in the handshake path where the
 * close code is chosen before the NULL is inspected).
 */
int pool_session_alloc_refused(void)
{
    return READ_ONCE(pool.integrity_compromised) ? 1 : 0;
}

struct pool_session *pool_session_alloc(void)
{
    int i;

    /* T8: Refuse new sessions when integrity is compromised (RT-*) */
    if (pool.integrity_compromised) {
        pr_crit("POOL: refusing new session — integrity compromised\n");
        return NULL;
    }

    /*
     * Scan for a free slot under sessions_lock. The lock is dropped
     * before any reclaim: pool_session_reclaim() -> pool_session_stop_rx()
     * blocks in kthread_stop() waiting for the rx thread to notice the
     * shutdown, and holding sessions_lock across it stalled every
     * sessions_lock holder (IOC_SESSIONS, the heartbeat sweep, every
     * other pool_session_alloc) behind one dead session's exit latency.
     * The reclaim itself self-guards (trylock + freeing flag, see
     * pool_session_reclaim), so reclaiming unlocked is safe: a slot
     * freed and reused between the scan and the reclaim re-checks
     * active/state/freeing under sess->lock and is skipped. After the
     * reclaim loop, rescan under the lock and only then claim a slot.
     */
    for (;;) {
        int made_progress = 0;

        mutex_lock(&pool.sessions_lock);
        for (i = 0; i < POOL_MAX_SESSIONS; i++) {
            if (!pool.sessions[i].active) {
                pool.sessions[i].active = 1;
                pool.sessions[i].state = POOL_STATE_IDLE;
                pool.sessions[i].peer_sess_idx = -1;
                /* N02/L1-02: an empty anti-replay window for the new slot.
                 * A slot taken after a reclaim goes through
                 * pool_session_reclaim() -> pool_session_free(), which
                 * resets them too, but the two paths must not be allowed
                 * to drift apart — a sequence number left over from the
                 * last tenant would let the new session accept the peer's
                 * first packet as a duplicate. */
                memset(&pool.sessions[i].crypto.rx_cur.replay, 0,
                       sizeof(pool.sessions[i].crypto.rx_cur.replay));
                pool.sessions[i].expected_remote_seq = 0;
                mutex_unlock(&pool.sessions_lock);
                return &pool.sessions[i];
            }
        }
        mutex_unlock(&pool.sessions_lock);

        /*
         * Every slot is taken. Take back the ones whose sessions have
         * already ended — otherwise a suite that opens and closes
         * sessions never sees a slot come free again. pool_session_reclaim
         * frees at most one, so keep calling it until nothing is left to
         * free: a full table used to drain a single slot per refused
         * connect, and a BDD run that opens a couple of hundred sessions
         * logged "session limit reached" on every one of them long after
         * the sessions that filled the table were gone. If a reclaim made
         * progress, loop back and rescan; if none did, the table is
         * genuinely full.
         */
        while (pool_session_reclaim())
            made_progress = 1;
        if (!made_progress)
            break;
    }

    pr_warn("POOL: session limit reached (%d)\n", POOL_MAX_SESSIONS);
    return NULL;
}

void pool_session_free(struct pool_session *sess)
{
    struct pool_rx_entry *entry, *tmp;

    /* Shut down socket FIRST to unblock any pending kernel_recvmsg
     * in the rx_thread before attempting to stop it. */
    if (sess->sock) {
        kernel_sock_shutdown(sess->sock, SHUT_RDWR);
    }

    /* SESS-03: both callers (pool_session_close, pool_session_close_takeover)
     * call pool_session_stop_rx before taking sess->lock, so rx_thread is
     * NULL here and this never stops the receiver under a held lock. Kept
     * as a backstop for any future caller that frees directly. */
    pool_session_stop_rx(sess);

    if (sess->sock) {
        sock_release(sess->sock);
        sess->sock = NULL;
    }

    /* IP 253: off the raw receiver's table first, so nothing more is
     * queued for this slot, then the queue and the ARQ go. Senders waiting
     * for ARQ room return -ENOTCONN. */
    pool_net_raw_unregister(sess);
    pool_arq_free(sess);

    /* Spec 14: the session's credit goes; senders waiting for it return */
    pool_credit_close(sess);

    pool_crypto_cleanup_session(&sess->crypto);

    /* Drain RX queue */
    spin_lock(&sess->rx_lock);
    list_for_each_entry_safe(entry, tmp, &sess->rx_queue, list) {
        list_del(&entry->list);
        kfree(entry->data);
        kfree(entry);
    }
    spin_unlock(&sess->rx_lock);

    /* S02: Free fragment buffers under rx_lock to prevent races
     * with concurrent fragment reassembly in rx_thread */
    spin_lock(&sess->rx_lock);
    {
        int i;
        for (i = 0; i < (int)ARRAY_SIZE(sess->frags); i++) {
            kfree(sess->frags[i].data);
            sess->frags[i].data = NULL;
        }
    }
    spin_unlock(&sess->rx_lock);

    /* If this session had a loopback peer, clear the peer's pointer to us
     * so its rx thread doesn't queue on a slot that is about to be reused.
     * The peer-pointer fixup runs under sessions_lock (see
     * pool_session_free_fixup_peers): pool_hs_install writes these
     * pointers unlocked, and this scan reads them concurrently. The scan
     * runs unconditionally, as before: a stale pointer from another
     * session is possible even when our own pointer is already -1. */
    pool_session_free_fixup_peers(sess);

    sess->takeover = NULL;
    sess->owner = NULL;
    sess->owner_uid = INVALID_UID;
    sess->owner_persist = 0;
    sess->acceptable = 0;
    sess->service_port = 0;
    sess->listen_id = 0;
    sess->peer_closed = 0;
    sess->peer_sess_idx = -1;
    sess->freeing = 0;
    sess->active = 0;
    sess->state = POOL_STATE_IDLE;
    wake_up_interruptible(&sess->rx_wait);
    sess->transport = POOL_TRANSPORT_TCP;  /* default, overridden for raw */
    sess->role = 0;
    sess->version = POOL_VERSION;
    sess->last_rx_ns = 0;
    sess->raw_kick = 0;
    sess->hs_id = 0;
    memzero_explicit(sess->hs_ack, sizeof(sess->hs_ack));
    sess->bytes_sent = 0;
    sess->bytes_recv = 0;
    sess->packets_sent = 0;
    sess->packets_recv = 0;
    sess->expected_remote_seq = 0;
    sess->packets_lost = 0;
    sess->tput_ns = 0;
    sess->tput_bytes = 0;
    sess->tcp_sample_ns = 0;
    /* N02/L1-02: the slot goes back with an empty anti-replay window
     * (pool_crypto_cleanup_session above wiped every key and window) */
    memset(&sess->telemetry, 0, sizeof(sess->telemetry));
    /* Round-5: the slot's own compromise flags and counters go with it,
     * so a reused slot never inherits the last tenant's state. */
    sess->crypto_compromised = 0;
    sess->frag_enospc_count = 0;
    sess->rekey_epoch = 0;
    /* A reused slot must not inherit the last tenant's half of a rekey */
    sess->rekey_state = POOL_REKEY_NONE;
    sess->rekey_wanted = 0;
    sess->rekey_started_ns = 0;
    memzero_explicit(sess->rekey_priv, sizeof(sess->rekey_priv));
    memzero_explicit(sess->rekey_pub, sizeof(sess->rekey_pub));
    pool_mtu_init_session(sess);
    /* ... and none of its configuration */
    pool_config_session_init(sess);
    sess->last_beat_ns = 0;
}

/* ---- Receiver thread ---- */

/* Spec 14.5: DATA past its channel's credit, or no memory for DATA within
 * it, is never dropped quietly: the session ends with CLOSE OVERLOAD.
 * `code` is the CLOSE error code (spec 10) and `why` the journal detail. */
static void pool_rx_error(struct pool_session *sess, uint8_t code,
                          const char *why)
{
    pr_warn_ratelimited("POOL: session %d: %s, closing it\n",
                        (int)(sess - pool.sessions), why);
    pool_journal_add(POOL_JOURNAL_ERROR, 0, 0, why, strlen(why));
    pool_net_send_packet(sess, POOL_PKT_CLOSE, 0, 0, &code, 1);
    sess->state = POOL_STATE_CLOSING;
}

/*
 * Expire stale fragment reassembly buffers (5 second timeout, spec 14.1).
 * A half-received message keeps its slot and its credit until it either
 * completes or times out.
 *
 * Called at the bottom of the rx loop and again before the blocking
 * receive. The second call is what makes the timeout real: a session that
 * receives its last fragment and then nothing more blocks in
 * pool_net_recv_packet and never reaches the bottom of the loop, so the
 * "fragment timeout" the peer is waiting for would never be logged.
 */
static void pool_frag_sweep(struct pool_session *sess)
{
    int fi;

    for (fi = 0; fi < ARRAY_SIZE(sess->frags); fi++) {
        struct pool_frag_buf *fb = &sess->frags[fi];
        if (fb->data && !fb->complete &&
            time_after(jiffies,
                       fb->start_jiffies +
                       msecs_to_jiffies(POOL_FRAG_TIMEOUT_MS))) {
            uint8_t fch = fb->channel;
            uint32_t ftot = fb->total_len;

            pr_warn("POOL: fragment timeout msg_id=%u slot=%d "
                    "(received %u/%u bytes)\n",
                    fb->msg_id, fi, fb->received, fb->total_len);
            kfree(fb->data);
            memset(fb, 0, sizeof(*fb));
            pool_journal_add(POOL_JOURNAL_ERROR, 0, 0, "frag-drop", 9);
            /* spec 14.1: a dropped message's credit comes back */
            pool_credit_used(sess, fch, ftot);
        }
    }
}

static void pool_rx_fatal(struct pool_session *sess, const char *why)
{
    pool_rx_error(sess, POOL_ERR_OVERLOAD, why);
}

static void pool_session_on_rekey(struct pool_session *sess,
                                  const uint8_t *p, int plen);

/*
 * Act on one packet of an established session, in order. Every packet of
 * a TCP session comes here as it is read; on IP 253 the ARQ calls it once
 * per packet, in the order the peer sent them (pool_arq.c). Returns -1
 * when the session has to end now; otherwise the caller checks for
 * POOL_STATE_CLOSING.
 */
int pool_session_deliver(struct pool_session *sess, struct pool_header *hdr_in,
                         uint8_t *payload, int plen)
{
    struct pool_header hdr = *hdr_in;
    uint8_t pkt_type = hdr.ver_type & 0x0F;

    /* RT-S05 / Clean Architecture: validate the packet against the
     * state-machine Entity before dispatching. An invalid packet for
     * the current state is dropped without touching session state. */
    if (!pool_state_valid_pkt(sess->state, pkt_type)) {
        pr_warn_ratelimited("POOL: pkt type %u invalid in state %u\n",
                            pkt_type, sess->state);
        return 0;
    }

    /* Round-5 M4: the send path flags a session whose own counters or
     * crypto checks diverge (pool_net.c). End this session; the
     * module-global flag is not touched, so other sessions and new
     * sessions are unaffected. */
    if (READ_ONCE(sess->crypto_compromised)) {
        pr_crit("POOL: session %d: integrity compromised, closing it\n",
                (int)(sess - pool.sessions));
        pool_rx_fatal(sess, "session-compromised");
        return -1;
    }

    switch (pkt_type) {
    case POOL_PKT_DATA: {
        uint16_t pkt_flags = be16_to_cpu(hdr.flags);

        if (pkt_flags & POOL_FLAG_FRAGMENT) {
            /* Fragmented packet — accumulate and reassemble */
            uint8_t *assembled_data = NULL;
            uint32_t assembled_len = 0;
            uint8_t assembled_channel = 0;
            int fret;

            fret = pool_data_handle_fragment(sess, payload, plen,
                                              pkt_flags, hdr.channel,
                                              &assembled_data,
                                              &assembled_len,
                                              &assembled_channel);
            if (fret == 1) {
                /* Reassembly complete — queue for userspace */
                struct pool_rx_entry *entry;
                entry = kmalloc(sizeof(*entry), GFP_KERNEL);
                if (!entry) {
                    kfree(assembled_data);
                    pool_rx_fatal(sess, "rx-no-memory");
                    break;
                }
                entry->data = assembled_data;
                entry->len = assembled_len;
                entry->channel = assembled_channel;

                spin_lock(&sess->rx_lock);
                list_add_tail(&entry->list, &sess->rx_queue);
                spin_unlock(&sess->rx_lock);
                wake_up_interruptible(&sess->rx_wait);
                pool_takeover_wake(sess);

                pool_telemetry_record_recv(sess, assembled_len);

                /* Loopback relay: also queue on the peer's queue so the
                 * sender can recv() the data back (same module only).
                 *
                 * peer_sess_idx is read here with no lock held. pool_session_free()
                 * clears it (both the peer's pointer to us and any other
                 * session's pointer to it) taking no lock at all -- its
                 * callers hold the CLOSING session's lock, and the two
                 * writes to a peer's field are guarded only by the
                 * `peer->peer_sess_idx == sess_idx` symmetry test -- so
                 * the index can go stale between this read and the
                 * list_add_tail below: if the peer slot is closed and
                 * REUSED in that window the message lands on the new
                 * tenant's queue.
                 *
                 * That is misdirection, not corruption, and it is worth
                 * stating why it cannot be worse. pool.sessions[] is a
                 * static array whose slots are never kfree'd -- free only
                 * resets fields -- so &pool.sessions[idx] is always valid
                 * memory however stale idx is, and the spinlock taken on
                 * peer->rx_lock belongs to a real, initialised session.
                 * The worst case is plaintext arriving at the wrong local
                 * session in the loopback-test topology, which is the only
                 * topology where peer_sess_idx >= 0 at all (it is set in
                 * pool_session_pair() only when both endpoints live in
                 * this module; a real two-node deployment leaves it -1).
                 *
                 * The strict fix is to revalidate that the slot is still
                 * active and still carries the session id this one paired
                 * with, or to hold sessions_lock across the relay. Both are
                 * deliberately not done: the relay runs on the rx hot path,
                 * and buying exactness for a misdirection that only a local
                 * test can observe would put a lock on every fragment. Note
                 * that sessions_lock is not free here either -- the
                 * heartbeat sweep holds it across the whole table, so
                 * taking it per fragment serialises the relay against
                 * unrelated sessions. If this branch ever starts carrying
                 * data for a real remote peer, revalidate first.
                 */
                /* Loopback relay: also queue channel 0 packets on the
                 * peer's queue so single-process loopback callers can
                 * recv() on their own slot. Subscribed channels (!= 0)
                 * belong to independent protocol endpoints (vault, relay)
                 * and must never echo requests back onto the sender. */
                if (assembled_channel == 0 && sess->peer_sess_idx >= 0) {
                    struct pool_session *peer = &pool.sessions[sess->peer_sess_idx];
                    struct pool_rx_entry *peer_entry;

                    peer_entry = kmalloc(sizeof(*peer_entry), GFP_KERNEL);
                    if (peer_entry) {
                        peer_entry->data = kmemdup(assembled_data, assembled_len, GFP_KERNEL);
                        if (peer_entry->data) {
                            peer_entry->len = assembled_len;
                            peer_entry->channel = assembled_channel;
                            spin_lock(&peer->rx_lock);
                            list_add_tail(&peer_entry->list, &peer->rx_queue);
                            spin_unlock(&peer->rx_lock);
                            wake_up_interruptible(&peer->rx_wait);
                        } else {
                            kfree(peer_entry);
                        }
                    }
                }
            } else if (fret == -EDQUOT) {
                pool_rx_fatal(sess, "credit-overrun");
            } else if (fret == -ENOMEM) {
                pool_rx_fatal(sess, "rx-no-memory");
            } else if (fret == -ENOSPC) {
                /* Round-5 M2 (spec 13.4 / P04 shape): a single
                 * exhaustion is one message too many, but a peer that
                 * churns — opens 16 messages, never finishes them,
                 * refills the freed slots — would otherwise stall this
                 * session's reassembly forever. Bound the refusals and
                 * treat sustained exhaustion as a protocol error. */
                if (++sess->frag_enospc_count >= 8) {
                    pr_warn("POOL: fragment slot exhaustion sustained "
                            "(%u refusals), closing session\n",
                            sess->frag_enospc_count);
                    pool_rx_fatal(sess, "frag-slot-exhaustion");
                    break;
                }
                pr_warn("POOL: fragment slot exhaustion (%u), "
                        "message dropped\n", sess->frag_enospc_count);
                pool_journal_add(POOL_JOURNAL_ERROR, 0, 0, "frag-drop", 9);
            } else if (fret < 0) {
                pr_warn("POOL: fragment handling error %d\n", fret);
                pool_journal_add(POOL_JOURNAL_ERROR, 0, 0, "frag-drop", 9);
            }
            /* fret == 0 means more fragments needed, nothing to queue */
        } else {
            /* Non-fragmented packet — counted against the channel's
             * credit (spec 14.1), then queued */
            struct pool_rx_entry *entry;

            if (pool_credit_take(sess, hdr.channel, plen) != 0) {
                pool_rx_fatal(sess, "credit-overrun");
                break;
            }
            entry = kmalloc(sizeof(*entry), GFP_KERNEL);
            if (!entry) {
                pool_rx_fatal(sess, "rx-no-memory");
                break;
            }
            entry->data = kmalloc(plen, GFP_KERNEL);
            if (!entry->data) {
                kfree(entry);
                pool_rx_fatal(sess, "rx-no-memory");
                break;
            }
            memcpy(entry->data, payload, plen);
            entry->len = plen;
            entry->channel = hdr.channel;

            spin_lock(&sess->rx_lock);
            list_add_tail(&entry->list, &sess->rx_queue);
            spin_unlock(&sess->rx_lock);
            wake_up_interruptible(&sess->rx_wait);
            pool_takeover_wake(sess);

            /* Loopback relay on channel 0 only; see fragmented path above. */
            if (hdr.channel == 0 && sess->peer_sess_idx >= 0) {
                struct pool_session *peer = &pool.sessions[sess->peer_sess_idx];
                struct pool_rx_entry *peer_entry;

                peer_entry = kmalloc(sizeof(*peer_entry), GFP_KERNEL);
                if (peer_entry) {
                    peer_entry->data = kmemdup(entry->data, plen, GFP_KERNEL);
                    if (peer_entry->data) {
                        peer_entry->len = plen;
                        peer_entry->channel = hdr.channel;
                        spin_lock(&peer->rx_lock);
                        list_add_tail(&peer_entry->list, &peer->rx_queue);
                        spin_unlock(&peer->rx_lock);
                        wake_up_interruptible(&peer->rx_wait);
                    } else {
                        kfree(peer_entry);
                    }
                }
            }
        }
        break;
    }
    case POOL_PKT_ACK:
        /* ACK already processed in recv_packet (RTT update).
         * POOL_FLAG_CONFIG_CONFIRM_REQ is the peer's confirmation of
         * a tentative config it applied on our CONFIG: confirming is
         * idempotent — pool_config_confirm() no-ops when no tentative
         * config is active — and safe from this rx thread, as it takes
         * only config_lock and sends nothing (config_lock > send_lock
         * ordering is preserved). */
        if (be16_to_cpu(hdr.flags) & POOL_FLAG_CONFIG_CONFIRM_REQ)
            pool_config_confirm(sess);
        break;

    case POOL_PKT_HEARTBEAT: {
        /* Spec 14.4: the peer's credit block follows its telemetry. A
         * HEARTBEAT of the wrong length is a protocol error and is
         * otherwise ignored: no telemetry, no ACK. */
        if (pool_credit_rx_heartbeat(sess, payload, plen) == -EPROTO) {
            pr_warn_ratelimited("POOL: malformed HEARTBEAT (%d bytes) on session %d\n",
                                plen, (int)(sess - pool.sessions));
            pool_journal_add(POOL_JOURNAL_ERROR, 0, 0,
                             "malformed-heartbeat", 19);
            break;
        }
        /* The peer's telemetry. Its RTT, jitter and loss are its own
         * measurements and stay its own: copying them over this end's
         * overwrote what this end measured every few seconds, so the
         * figures shown here alternated between two ends' views. */
        if (plen >= POOL_TELEMETRY_WIRE_LEN) {
            struct pool_telemetry t;
            pool_telemetry_decode(payload, &t);
            /* T7: replicate the peer's journal chain head commitment.
             * Exposed via /proc/pool/attestation so an external
             * verifier can cross-check it against the peer's own
             * journal — divergence means someone rewrote history. */
            sess->peer_journal_head = t.journal_head;
        }
        sess->last_heartbeat = ktime_get_ns();
        /* Send ACK back */
        pool_net_send_packet(sess, POOL_PKT_ACK, 0, 0, NULL, 0);
        break;
    }
    case POOL_PKT_REKEY:
        /* Spec 13.6 (P06): a request for the next epoch, or the answer
         * to ours. The keys move only when the peer is first heard
         * under them (pool_session_rekey_settled). */
        pool_session_on_rekey(sess, payload, plen);
        break;

    case POOL_PKT_CLOSE:
        pr_info("POOL: peer sent CLOSE\n");
        pool_journal_add(POOL_JOURNAL_DISCONNECT, 0, 0, "peer-close", 10);
        sess->peer_closed = 1;
        sess->state = pool_state_transition(sess->state, POOL_PKT_CLOSE);
        break;

    case POOL_PKT_DISCOVER:
        if (be16_to_cpu(hdr.flags) & POOL_FLAG_TELEMETRY)
            pool_discover_handle_exchange(sess, payload, plen);
        else
            pool_mtu_handle_discover(sess, payload, plen,
                                     be16_to_cpu(hdr.flags));
        break;

    case POOL_PKT_CONFIG:
        pool_config_handle_config(sess, payload, plen);
        break;

    case POOL_PKT_ROLLBACK:
        pool_config_handle_rollback(sess, payload, plen);
        break;

    default:
        pr_debug("POOL: unhandled packet type %d\n", pkt_type);
    }
    return 0;
}

/* IP 253: the peer has gone quiet for good. Nothing is sent: there is no
 * one to tell. */
static void pool_rx_peer_lost(struct pool_session *sess, const char *why)
{
    pr_warn_ratelimited("POOL: session %d: %s, closing it\n",
                        (int)(sess - pool.sessions), why);
    pool_journal_add(POOL_JOURNAL_ERROR, 0, 0, why, strlen(why));
    sess->state = POOL_STATE_CLOSING;
}

static void pool_session_rekey_timers(struct pool_session *sess);

static int pool_rx_thread_fn(void *data)
{
    struct pool_session *sess = data;
    bool raw = sess->transport == POOL_TRANSPORT_RAW;
    struct pool_header hdr;
    uint8_t *payload;
    int plen;
    int ret;
    /* Set when the read below timed out rather than returned a packet, so the
     * expiry pass knows the two are different and only one of them needs the
     * idle tick. */
    bool rx_timed_out;

    payload = kmalloc(POOL_MAX_PAYLOAD + POOL_TAG_SIZE, GFP_KERNEL);
    if (!payload)
        return -ENOMEM;

    while (!kthread_should_stop() && sess->active) {
        /* Expire stale fragment reassembly buffers before the blocking
         * receive: a session that receives nothing more would never reach
         * the sweep at the bottom of the loop. */
        pool_frag_sweep(sess);

        plen = POOL_MAX_PAYLOAD + POOL_TAG_SIZE;
        ret = pool_net_recv_packet(sess, &hdr, payload, &plen);
        rx_timed_out = (ret == -EAGAIN || ret == -EINTR);
        if (ret < 0 && !rx_timed_out) {
            /* L1-05 / P13: a packet of another version is refused with
             * CLOSE VERSION_MISMATCH rather than a closed session. (TCP
             * only: on IP 253 such a datagram is dropped unread.) */
            if (ret == -EPROTOTYPE) {
                pr_warn_ratelimited("POOL: version mismatch (got %u, want %d)\n",
                                    (unsigned)(hdr.ver_type >> 4),
                                    sess->version);
                pool_rx_error(sess, POOL_ERR_VERSION_MISMATCH, "version");
                break;
            }
            if (kthread_should_stop())
                break;
            pr_warn("POOL: recv error %d, closing session\n", ret);
            break;
        }

        if (ret == 0) {
            sess->last_rx_ns = ktime_get_ns();
            if (raw) {
                pool_arq_on_packet(sess, &hdr, payload, plen);
            } else if (pool_session_deliver(sess, &hdr, payload, plen) < 0) {
                break;
            }
            if (sess->state == POOL_STATE_CLOSING)
                break;
        }

        if (raw) {
            /* Send what the window allows, resend what timed out, ack */
            if (pool_arq_tick(sess) < 0) {
                pool_rx_peer_lost(sess, "peer-unreachable");
                break;
            }
            if (ktime_get_ns() - sess->last_rx_ns >
                (uint64_t)POOL_RAW_IDLE_MS * NSEC_PER_MSEC) {
                pool_rx_peer_lost(sess, "peer-silent");
                break;
            }
        }

        /* Expire stale fragment reassembly buffers. POOL_FRAG_TIMEOUT_MS is
         * the bound this pass and the RX socket's SO_RCVTIMEO are both set
         * from, so the two cannot drift apart and leave a slot outliving the
         * timeout the feature file asserts.
         *
         * Reached both after a packet and after a read timeout. On IP 253
         * the wait itself is the idle tick, so there is no extra sleep. */
        pool_frag_sweep(sess);
        if (rx_timed_out && !raw)
            msleep(POOL_RX_IDLE_POLL_MS);

        /* TCP: what TCP itself measured is the session's telemetry */
        if (!raw)
            pool_telemetry_sample_tcp(sess);

        /* MTU probe timeout, and the next probe of the search once the
         * peer will echo it (IP 253 only; pool_mtu_send_probe is a no-op
         * once the search has converged) */
        pool_mtu_probe_timeout(sess);
        if (!sess->mtu_probing && sess->mtu_last_probe > 0) {
            uint64_t now = ktime_get_ns();
            if (now - sess->mtu_last_probe >
                (uint64_t)POOL_MTU_PROBE_GAP_MS * NSEC_PER_MSEC)
                pool_mtu_send_probe(sess);
        }

        /* Check config rollback deadlines */
        pool_config_check_deadline(sess);

        /* Retire an old receiving key, give up a rekey nobody answered */
        pool_session_rekey_timers(sess);
    }

    sess->state = POOL_STATE_CLOSING;
    if (sess->sock)
        kernel_sock_shutdown(sess->sock, SHUT_RDWR);
    /* Nothing drains the ARQ any more: senders waiting for room go */
    if (raw)
        pool_arq_close(sess);
    wake_up_interruptible(&sess->rx_wait);
    pool_takeover_wake(sess);
    pool_credit_wake(sess);
    kfree(payload);
    return 0;
}

/* ==================================================================
 * Protocol version 2 handshake (common/pool_hs2.h)
 *
 * A node's identity is its key event log (common/pool_ident.h). Its POOL
 * address is derived from the log's inception, so a peer checks the
 * address against the log, the log's current key against the
 * handshake-key certificate, and the certificate against the handshake
 * key S, all before it spends anything on the puzzle.
 *
 * Server: each accepted socket gets a work item (pool_session_accept).
 * INIT is answered without keeping state: the CHALLENGE seed is an HMAC
 * of the INIT under the epoch's secret (spec 13.2, P02), sealed to the
 * client's ephemeral key. Nothing is stored until a RESPONSE carries a
 * solved puzzle and a valid proof; only then does the server remember
 * the RESPONSE (replay) and take a session slot.
 *
 * Client: pool_session_connect runs the exchange on its own TCP socket
 * and takes a session slot after the server's confirm checks out.
 *
 * The raw IP 253 transport does not carry this handshake.
 * ================================================================== */

#define POOL_HS_NSEC          1000000000ULL
#define POOL_HS_TS_WINDOW_NS  ((uint64_t)POOL_HS2_TS_WINDOW_SEC * POOL_HS_NSEC)

/* Key material for one handshake, heap-allocated to keep it off the
 * stack and wiped before it is freed. */
struct pool_hs_keys {
    uint8_t secret[32], seed[32], th0[32], th1[32], th2[32];
    uint8_t es[32], ss[32], ee[32], se[32], k_seal[32];
    uint8_t proof[32], master[32], confirm[32];
    uint8_t e_priv[32], e_pub[32];
    /* The ML-KEM-768 shared secret, which joins es/ss/ee/se in
     * pool_hs2_master(). Cleared by the memzero in pool_hs_keys_free()
     * like every other secret here. */
    uint8_t kem_ss[POOL_MLKEM768_SSBYTES];
};

static void pool_hs_keys_free(struct pool_hs_keys *k)
{
    if (!k)
        return;
    memzero_explicit(k, sizeof(*k));
    kfree(k);
}

/* |a - b| <= w without overflow */
static int pool_hs_within(uint64_t a, uint64_t b, uint64_t w)
{
    return a > b ? a - b <= w : b - a <= w;
}

/* X25519 that refuses an all-zero result (low-order peer key) */
static int pool_hs_dh(const uint8_t priv[32], const uint8_t pub[32],
                      uint8_t out[32])
{
    int ret = pool_crypto_ecdh(priv, pub, out);

    if (!ret && pool_is_zero(out, 32))
        ret = -EKEYREJECTED;
    return ret;
}

/* ---- node identity (POOL_IOC_SET_IDENTITY) ---- */

void pool_ident_init(void)
{
    mutex_init(&pool.ident_lock);
    mutex_init(&pool.hs_lock);
    mutex_init(&pool.hs_socks_lock);
    spin_lock_init(&pool.hs_bucket_lock);
    atomic_set(&pool.hs_inflight, 0);
    pool.hs_tokens = POOL_HS_CHAL_BURST;
    pool.hs_refill_jiffies = jiffies;
    pool.ident_loaded = 0;
    pool.ident_kel = NULL;
    pool.ident_kel_len = 0;
    memset(pool.node_addr, 0, sizeof(pool.node_addr));
}

void pool_ident_cleanup(void)
{
    mutex_lock(&pool.ident_lock);
    kfree(pool.ident_kel);
    pool.ident_kel = NULL;
    pool.ident_kel_len = 0;
    pool.ident_loaded = 0;
    mutex_unlock(&pool.ident_lock);

    mutex_lock(&pool.hs_lock);
    memzero_explicit(pool.hs_secret, sizeof(pool.hs_secret));
    mutex_unlock(&pool.hs_lock);
}

/*
 * Load or update this node's identity. The log must verify, and its
 * current key must have signed the handshake key this module made at
 * load (RT-C03: that key never leaves RAM). An update must keep the same
 * AID and may not go back to an earlier event.
 */
int pool_ident_set(const uint8_t *kel, uint32_t kel_len,
                   const uint8_t cert_sig[64])
{
    struct pool_kel_state *st;
    uint8_t *copy;
    int ret;

    if (kel_len == 0 || kel_len > POOL_KEL_MAX_LEN ||
        kel_len % POOL_KEL_EVENT_LEN)
        return -EINVAL;

    st = kzalloc(sizeof(*st), GFP_KERNEL);
    if (!st)
        return -ENOMEM;

    ret = pool_kel_verify(kel, kel_len, st);
    if (ret) {
        pr_warn("POOL: identity refused: key event log invalid (%d)\n", ret);
        ret = -EINVAL;
        goto out;
    }
    if (pool_hscert_verify(st, st->sn, pool.node_pubkey, cert_sig)) {
        pr_warn("POOL: identity refused: handshake key certificate invalid\n");
        ret = -EKEYREJECTED;
        goto out;
    }

    copy = kmemdup(kel, kel_len, GFP_KERNEL);
    if (!copy) {
        ret = -ENOMEM;
        goto out;
    }

    mutex_lock(&pool.ident_lock);
    if (pool.ident_loaded) {
        if (crypto_memneq(pool.ident.aid, st->aid, 32)) {
            mutex_unlock(&pool.ident_lock);
            kfree(copy);
            pr_warn("POOL: identity refused: a different identity is loaded\n");
            ret = -EEXIST;
            goto out;
        }
        if (st->sn < pool.ident.sn) {
            mutex_unlock(&pool.ident_lock);
            kfree(copy);
            pr_warn("POOL: identity refused: event %llu is older than %llu\n",
                    st->sn, pool.ident.sn);
            ret = -ESTALE;
            goto out;
        }
    }
    kfree(pool.ident_kel);
    pool.ident_kel = copy;
    pool.ident_kel_len = kel_len;
    pool.ident = *st;
    memcpy(pool.ident_cert, cert_sig, 64);
    memcpy(pool.node_addr, st->addr, POOL_ADDR_SIZE);
    pool.ident_loaded = 1;
    mutex_unlock(&pool.ident_lock);

    pr_info("POOL: node identity loaded (key event %llu)\n", st->sn);
    pool_journal_add(POOL_JOURNAL_CONFIG, 0, 0, "identity", 8);
    ret = 0;
out:
    kfree(st);
    return ret;
}

int pool_ident_loaded(void)
{
    int loaded;

    mutex_lock(&pool.ident_lock);
    loaded = pool.ident_loaded;
    mutex_unlock(&pool.ident_lock);
    return loaded;
}

void pool_ident_status(int *loaded, uint64_t *sn,
                       uint8_t addr[POOL_ADDR_SIZE], uint8_t aid[32])
{
    mutex_lock(&pool.ident_lock);
    *loaded = pool.ident_loaded;
    *sn = pool.ident.sn;
    memcpy(addr, pool.node_addr, POOL_ADDR_SIZE);
    memcpy(aid, pool.ident.aid, 32);
    mutex_unlock(&pool.ident_lock);
}

/*
 * Copy what a handshake needs of our identity: address, KEL sn,
 * certificate, KEL length and up to max KEL bytes from off.
 */
static int pool_ident_snapshot(uint8_t addr[POOL_ADDR_SIZE], uint64_t *sn,
                               uint8_t cert[64], uint32_t *kel_len,
                               uint8_t *kel_out, uint32_t off,
                               uint32_t maxlen, uint32_t *copied)
{
    uint32_t n = 0;
    int ret = 0;

    mutex_lock(&pool.ident_lock);
    if (!pool.ident_loaded) {
        ret = -ENOKEY;
        goto out;
    }
    memcpy(addr, pool.node_addr, POOL_ADDR_SIZE);
    *sn = pool.ident.sn;
    memcpy(cert, pool.ident_cert, 64);
    *kel_len = pool.ident_kel_len;
    if (kel_out) {
        if (off > pool.ident_kel_len) {
            ret = -EINVAL;
            goto out;
        }
        n = min(maxlen, pool.ident_kel_len - off);
        memcpy(kel_out, pool.ident_kel + off, n);
    }
out:
    if (copied)
        *copied = n;
    mutex_unlock(&pool.ident_lock);
    return ret;
}

/* ---- responder tables (pool.hs_lock) ---- */

/* The challenge secret for an epoch. INIT creates the current one;
 * RESPONSE only looks up current, previous and the one before (P02). */
static int pool_hs_secret(uint32_t epoch, int create, uint8_t out[32])
{
    struct pool_hs_secret *s = &pool.hs_secret[epoch % POOL_HS2_EPOCHS_KEPT];
    int ret = 0;

    mutex_lock(&pool.hs_lock);
    if (!s->valid || s->epoch != epoch) {
        if (!create) {
            ret = -ESTALE;
            goto out;
        }
        s->valid = 0;
        ret = pool_crypto_rng(s->key, sizeof(s->key));
        if (ret)
            goto out;
        s->epoch = epoch;
        s->valid = 1;
    }
    memcpy(out, s->key, 32);
out:
    mutex_unlock(&pool.hs_lock);
    return ret;
}

/*
 * Replay cache of accepted RESPONSEs. insert == 0: -EALREADY if tag was
 * seen. insert == 1: record it; -EALREADY if another worker got there
 * first, -EBUSY if every slot is still live (fail closed).
 */
static int pool_hs_replay(const uint8_t tag[16], uint64_t now_sec,
                          uint64_t expires_sec, int insert)
{
    int i, free_slot = -1, ret = 0;

    mutex_lock(&pool.hs_lock);
    for (i = 0; i < POOL_HS_REPLAY_SLOTS; i++) {
        struct pool_hs_replay *e = &pool.hs_replay[i];

        if (e->expires_sec <= now_sec) {
            if (free_slot < 0)
                free_slot = i;
            continue;
        }
        if (!crypto_memneq(e->tag, tag, 16)) {
            ret = -EALREADY;
            goto out;
        }
    }
    if (insert) {
        if (free_slot < 0) {
            ret = -EBUSY;
            goto out;
        }
        memcpy(pool.hs_replay[free_slot].tag, tag, 16);
        pool.hs_replay[free_slot].expires_sec = expires_sec;
        pool.hs_replay[free_slot].sess_idx = -1;
        memset(pool.hs_replay[free_slot].sid, 0, POOL_SESSION_ID_SIZE);
    }
out:
    mutex_unlock(&pool.hs_lock);
    return ret;
}

/* The session an accepted RESPONSE made, recorded beside its replay tag */
static void pool_hs_replay_link(const uint8_t tag[16], int sess_idx,
                                const uint8_t sid[POOL_SESSION_ID_SIZE])
{
    int i;

    mutex_lock(&pool.hs_lock);
    for (i = 0; i < POOL_HS_REPLAY_SLOTS; i++) {
        struct pool_hs_replay *e = &pool.hs_replay[i];

        if (e->expires_sec && !crypto_memneq(e->tag, tag, 16)) {
            e->sess_idx = sess_idx;
            memcpy(e->sid, sid, POOL_SESSION_ID_SIZE);
            break;
        }
    }
    mutex_unlock(&pool.hs_lock);
}

/* 0 and the session, for a live tag that has one */
static int pool_hs_replay_find(const uint8_t tag[16], uint64_t now_sec,
                               int *sess_idx,
                               uint8_t sid[POOL_SESSION_ID_SIZE])
{
    int i, ret = -ENOENT;

    mutex_lock(&pool.hs_lock);
    for (i = 0; i < POOL_HS_REPLAY_SLOTS; i++) {
        struct pool_hs_replay *e = &pool.hs_replay[i];

        if (e->expires_sec <= now_sec || crypto_memneq(e->tag, tag, 16))
            continue;
        if (e->sess_idx >= 0 && e->sess_idx < POOL_MAX_SESSIONS) {
            *sess_idx = e->sess_idx;
            memcpy(sid, e->sid, POOL_SESSION_ID_SIZE);
            ret = 0;
        }
        break;
    }
    mutex_unlock(&pool.hs_lock);
    return ret;
}

/*
 * Anti-rollback: the highest key event we have verified for an AID. A
 * peer showing an older event (a log cut before a rotation, signed by a
 * retired key) is refused. update == 1 raises the floor.
 */
static int pool_kel_floor(const uint8_t aid[32], uint64_t sn, int update)
{
    int i, slot = -1, ret = 0;

    mutex_lock(&pool.hs_lock);
    for (i = 0; i < POOL_KEL_FLOORS; i++) {
        if (pool.kel_floor[i].used &&
            !crypto_memneq(pool.kel_floor[i].aid, aid, 32)) {
            slot = i;
            break;
        }
    }
    if (slot >= 0 && sn < pool.kel_floor[slot].sn) {
        ret = -ESTALE;
    } else if (update) {
        if (slot < 0) {
            slot = pool.kel_floor_next;
            pool.kel_floor_next = (slot + 1) % POOL_KEL_FLOORS;
            memcpy(pool.kel_floor[slot].aid, aid, 32);
            pool.kel_floor[slot].used = 1;
            pool.kel_floor[slot].sn = sn;
        } else if (sn > pool.kel_floor[slot].sn) {
            pool.kel_floor[slot].sn = sn;
        }
    }
    mutex_unlock(&pool.hs_lock);
    return ret;
}

/* CHALLENGE token bucket: X25519 per INIT is the server's cost */
static int pool_hs_take_token(void)
{
    unsigned long now = jiffies;
    int ok = 0;

    spin_lock(&pool.hs_bucket_lock);
    if (time_after(now, pool.hs_refill_jiffies)) {
        uint64_t add = (uint64_t)(now - pool.hs_refill_jiffies) *
                       POOL_HS_CHAL_RATE / HZ;

        if (add > 0) {
            pool.hs_tokens = (uint32_t)min_t(uint64_t, POOL_HS_CHAL_BURST,
                                             pool.hs_tokens + add);
            pool.hs_refill_jiffies = now;
        }
    }
    if (pool.hs_tokens > 0) {
        pool.hs_tokens--;
        ok = 1;
    }
    spin_unlock(&pool.hs_bucket_lock);
    return ok;
}

/* Spec 13.8 (P11): at least 16 bits; more as handshakes pile up */
static uint16_t pool_hs_difficulty(void)
{
    int busy = atomic_read(&pool.hs_inflight) / 8;

    return POOL_HS2_DIFF_MIN + min(busy, POOL_HS2_DIFF_MAX - POOL_HS2_DIFF_MIN);
}

/* Handshake refusal: CLOSE with a one-byte error code. It is not
 * authenticated, so a client treats it as a reason, never as proof. */
/*
 * A refusal is stamped with this module's own version, not with the version
 * the peer asked for: the peer reads only the error byte, and what the
 * header says is which suite the refusing side speaks.  A CLOSE never
 * carries a session, so there is no session version to match.
 */
static void pool_hs_send_close(struct socket *sock, uint8_t err)
{
    pool_net_send_plain(sock, POOL_PKT_CLOSE, POOL_VERSION, NULL, &err, 1,
                        NULL);
}

/*
 * Where a responder's answers go: the accepted TCP socket, or on IP 253
 * the client's address and the handshake id its packets carry in
 * hdr.seq, which the client's receiver files the answer under.
 */
struct pool_hs_path {
    struct socket *sock;       /* TCP; NULL on IP 253 */
    uint8_t  ip[16];           /* the client, ::ffff:a.b.c.d for IPv4 */
    uint64_t hs_id;            /* IP 253 */
    uint16_t local_port;       /* TCP: the port the connection reached */
    bool     takeover;         /* TCP: an application's listener took it */
};

/* The local port of a connected or listening TCP socket */
static int pool_hs_local_port(struct socket *sock, uint16_t *port)
{
    struct sockaddr_storage ss;
    int len;

    memset(&ss, 0, sizeof(ss));
    len = kernel_getsockname(sock, (struct sockaddr *)&ss);
    if (len < 0)
        return len;
    if (ss.ss_family == AF_INET)
        *port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
    else if (ss.ss_family == AF_INET6)
        *port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
    else
        return -EAFNOSUPPORT;
    return 0;
}

/* The service a handshake is for, as pool_hs_service resolved it */
struct pool_hs_svc {
    uint16_t port;
    uint8_t  flags;            /* its admission policy, POOL_LISTEN_* */
    uint64_t listen_id;        /* 0: an any-port (takeover) connection */
};

/*
 * Which service a handshake is for (pool_hs2.h: INIT and RESPONSE name
 * it, th0 binds it). On IP protocol 253 the client's word is all there
 * is, and a listener must have that port. On TCP the port the connection
 * reached decides, as a firewall saw it: a client naming another port
 * that this node also listens on came in through one door asking for
 * another and is refused, and one naming a port the node does not listen
 * on is taken to have dialled through a port mapping onto this one. An
 * any-port (takeover) connection belongs to the application that accepted
 * it, so its port is the service, admitted by the takeover_admit policy.
 */
static int pool_hs_service(const struct pool_hs_path *p, uint16_t asked,
                           struct pool_hs_svc *svc)
{
    memset(svc, 0, sizeof(*svc));
    if (!p->sock) {
        svc->port = asked;
        return pool_net_listener_lookup(asked, &svc->listen_id, &svc->flags,
                                        NULL);
    }
    if (asked != p->local_port &&
        !pool_net_listener_lookup(asked, NULL, NULL, NULL))
        return -ENOENT;
    svc->port = p->local_port;
    if (p->takeover) {
        svc->flags = pool_takeover_admit_flags();
        return 0;
    }
    return pool_net_listener_lookup(p->local_port, &svc->listen_id,
                                    &svc->flags, NULL);
}

static int pool_hs_path_send(const struct pool_hs_path *p, uint8_t type,
                             uint8_t version,
                             const uint8_t sid[POOL_SESSION_ID_SIZE],
                             const void *payload, int len)
{
    if (p->sock)
        return pool_net_send_plain(p->sock, type, version, sid, payload,
                                   len, NULL);
    return pool_net_raw_send_plain(p->ip, p->hs_id, type, version, sid,
                                   payload, len, NULL);
}

/* A refusal, on either transport. One byte, never more than what it
 * answers, so on IP 253 it cannot amplify a spoofed packet. */
static void pool_hs_path_close(const struct pool_hs_path *p, uint8_t err)
{
    pool_hs_path_send(p, POOL_PKT_CLOSE, POOL_VERSION, NULL, &err, 1);
}

/* ---- admission (POOL_IOC_LISTEN_EX, POOL_IOC_PEERS) ---- */

/*
 * Whom a listener lets in once the handshake has proven who they are,
 * by its own flags. By default only node identities, whose address their
 * KEL proves: an ephemeral client's address is just its key, so it proves
 * only that the client holds that key. POOL_LISTEN_EPHEMERAL admits those
 * too; POOL_LISTEN_ALLOWLIST admits only the addresses POOL_IOC_PEERS
 * added (one list for the node).
 */
static bool pool_admit_ok(const uint8_t addr[POOL_ADDR_SIZE], int is_node,
                          uint8_t flags)
{
    bool ok;
    uint32_t i;

    mutex_lock(&pool.admit_lock);
    ok = is_node || (flags & POOL_LISTEN_EPHEMERAL);
    if (ok && (flags & POOL_LISTEN_ALLOWLIST)) {
        ok = false;
        for (i = 0; i < pool.admit.npeers; i++) {
            if (!crypto_memneq(pool.admit.peers[i], addr, POOL_ADDR_SIZE)) {
                ok = true;
                break;
            }
        }
    }
    mutex_unlock(&pool.admit_lock);
    return ok;
}

int pool_admit_peers(const struct pool_peers_req *req)
{
    uint32_t i;
    int ret = 0;

    if (req->op != POOL_PEERS_CLEAR && pool_addr_check(req->addr))
        return -EINVAL;
    mutex_lock(&pool.admit_lock);
    switch (req->op) {
    case POOL_PEERS_ADD:
        for (i = 0; i < pool.admit.npeers; i++)
            if (!memcmp(pool.admit.peers[i], req->addr, POOL_ADDR_SIZE))
                goto out;          /* already there */
        if (pool.admit.npeers >= POOL_PEERS_MAX) {
            ret = -ENOSPC;
            goto out;
        }
        memcpy(pool.admit.peers[pool.admit.npeers++], req->addr,
               POOL_ADDR_SIZE);
        break;
    case POOL_PEERS_REMOVE:
        ret = -ENOENT;
        for (i = 0; i < pool.admit.npeers; i++) {
            if (memcmp(pool.admit.peers[i], req->addr, POOL_ADDR_SIZE))
                continue;
            pool.admit.npeers--;
            memmove(pool.admit.peers[i], pool.admit.peers[i + 1],
                    (pool.admit.npeers - i) * POOL_ADDR_SIZE);
            memzero_explicit(pool.admit.peers[pool.admit.npeers],
                             POOL_ADDR_SIZE);
            ret = 0;
            break;
        }
        break;
    case POOL_PEERS_CLEAR:
        memzero_explicit(&pool.admit.peers, sizeof(pool.admit.peers));
        pool.admit.npeers = 0;
        break;
    default:
        ret = -EINVAL;
    }
out:
    mutex_unlock(&pool.admit_lock);
    return ret;
}

static int pool_hs_close_errno(const uint8_t *p, int plen)
{
    if (plen < 1)
        return -ECONNRESET;
    switch (p[0]) {
    case POOL_ERR_OVERLOAD:
        return -EBUSY;
    case POOL_ERR_SESSION_FULL:
        return -ENOSPC;
    case POOL_ERR_VERSION_MISMATCH:
        return -EPROTONOSUPPORT;
    case POOL_ERR_AUTH_FAIL:
        return -EACCES;
    case POOL_ERR_NO_SERVICE:
        return -ECONNREFUSED;
    default:
        return -ECONNRESET;
    }
}

/* Sockets of in-flight server handshakes and the ports they reached, so
 * stopping a listener can shut its ones and unblock their workers. */
static int pool_hs_track(struct socket *sock, uint16_t port)
{
    int i, ret = -EBUSY;

    mutex_lock(&pool.hs_socks_lock);
    for (i = 0; i < POOL_HS_MAX_INFLIGHT; i++) {
        if (!pool.hs_socks[i]) {
            pool.hs_socks[i] = sock;
            pool.hs_ports[i] = port;
            ret = 0;
            break;
        }
    }
    mutex_unlock(&pool.hs_socks_lock);
    return ret;
}

static void pool_hs_untrack(struct socket *sock)
{
    int i;

    mutex_lock(&pool.hs_socks_lock);
    for (i = 0; i < POOL_HS_MAX_INFLIGHT; i++)
        if (pool.hs_socks[i] == sock)
            pool.hs_socks[i] = NULL;
    mutex_unlock(&pool.hs_socks_lock);
}

void pool_session_hs_abort(uint16_t port)
{
    int i;

    mutex_lock(&pool.hs_socks_lock);
    for (i = 0; i < POOL_HS_MAX_INFLIGHT; i++)
        if (pool.hs_socks[i] && (!port || pool.hs_ports[i] == port))
            kernel_sock_shutdown(pool.hs_socks[i], SHUT_RDWR);
    mutex_unlock(&pool.hs_socks_lock);
}

/* ---- session install (both sides) ---- */

/*
 * Turn a finished handshake into an ESTABLISHED session. On TCP it takes
 * ownership of sock: on failure the session is freed and the socket
 * released. On IP 253 sock is NULL and raw_ip is the peer's address.
 * role is this end's: the initiator is the end that sent the INIT.
 */
/* Who a CONNECT's session belongs to (struct pool_session) */
struct pool_owner {
    struct file *f;
    kuid_t   uid;
    bool     persist;
};

/* Sessions a non-admin uid owns, made or taken. sessions_lock held. */
static int pool_session_count_uid(kuid_t uid)
{
    int i, n = 0;

    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        const struct pool_session *s = &pool.sessions[i];

        if (s->active && s->owner && !s->owner_persist &&
            uid_eq(s->owner_uid, uid))
            n++;
    }
    return n;
}

static int pool_hs_install(struct pool_session *sess, struct socket *sock,
                           const uint8_t *raw_ip, uint8_t role,
                           uint8_t version,
                           const uint8_t sid[POOL_SESSION_ID_SIZE],
                           const struct pool_hs_keys *k,
                           const uint8_t remote_pub[32],
                           const uint8_t peer_node_addr[POOL_ADDR_SIZE],
                           uint64_t peer_kel_sn, uint16_t service,
                           uint64_t listen_id, const struct pool_owner *own)
{
    int sess_idx = sess - pool.sessions;
    uint8_t st;
    int ret;

    sess->sock = sock;
    /* any-port: NULL otherwise */
    sess->takeover = sock ? pool_takeover_of(sock) : NULL;
    sess->transport = sock ? POOL_TRANSPORT_TCP : POOL_TRANSPORT_RAW;
    sess->role = role;
    sess->crypto.role = role;
    /* The version the handshake ran at, fixed for the life of the session:
     * every packet this session sends carries it and every packet it
     * receives is checked against it. */
    sess->version = version;

    ret = pool_crypto_init_session(&sess->crypto);
    if (ret)
        goto fail;

    memcpy(sess->crypto.local_privkey, k->e_priv, POOL_KEY_SIZE);
    memcpy(sess->crypto.local_pubkey, k->e_pub, POOL_KEY_SIZE);
    memcpy(sess->crypto.remote_pubkey, remote_pub, POOL_KEY_SIZE);
    memcpy(sess->crypto.shared_secret, k->master, POOL_KEY_SIZE);

    /* The first epoch's two traffic keys, one per direction, and a random
     * first sequence number (P01) */
    ret = pool_crypto_derive_keys(&sess->crypto);
    if (ret)
        goto fail;
    /* T2: derive_keys picked a random first sequence number; the shadow
     * counter starts from the same value (RT-S02). N02/L1-02: the
     * anti-replay window starts empty with it (derive_keys). */
    sess->shadow_local_seq = sess->crypto.local_seq;
    sess->expected_remote_seq = 0;

    memcpy(sess->session_id, sid, POOL_SESSION_ID_SIZE);
    memcpy(sess->peer_node_addr, peer_node_addr, POOL_ADDR_SIZE);
    sess->peer_kel_sn = peer_kel_sn;
    sess->service_port = service;

    if (sock) {
        ret = pool_net_peer_ip(sock, sess->peer_addr, &sess->peer_port,
                               &sess->addr_family);
        if (ret)
            goto fail;
    } else {
        memcpy(sess->peer_addr, raw_ip, 16);
        sess->peer_port = 0;
        sess->addr_family =
            pool_addr_is_v4mapped(raw_ip) ? AF_INET : AF_INET6;
        ret = pool_arq_init(sess);
        if (ret)
            goto fail;
        sess->last_rx_ns = ktime_get_ns();
    }

    /* RT-S05: the state machine Entity walks the handshake to ESTABLISHED */
    st = pool_state_transition(POOL_STATE_IDLE, POOL_PKT_INIT);
    st = pool_state_transition(st, POOL_PKT_CHALLENGE);
    st = pool_state_transition(st, POOL_PKT_ACK);
    if (st != POOL_STATE_ESTABLISHED) {
        ret = -EPROTO;
        goto fail;
    }
    /* Spec 14.2: the starting credit, in place before anything arrives */
    ret = pool_credit_open(sess);
    if (ret)
        goto fail;
    sess->state = st;
    sess->connect_time = ktime_get_ns();
    sess->last_heartbeat = sess->connect_time;
    /* The throughput interval starts with the session, as on Windows:
     * pool_telemetry_record_send() divides the delta since here. */
    sess->tput_ns = sess->connect_time;
    sess->tput_bytes = 0;
    /*
     * Spec 6.1: MTU starts at POOL_DEFAULT_MTU on establishment, before
     * anything is sent. pool_mtu_init_session is also called from
     * pool_session_free, which resets the slot for its next life — but a
     * slot taken straight out of a module that memset it to zero had
     * mtu == 0, and pool_data_mtu answers 1 for anything below the header
     * plus tag. Every message then took the fragmenting path with an
     * unclamped chunk, so a 65535-byte send went out as one packet whose
     * ciphertext overflowed hdr.payload_len (be16) and failed its own
     * HMAC on the far side. It also stamps telemetry.mtu_current and the
     * probe bounds, which is what the line it replaces did.
     */
    pool_mtu_init_session(sess);
    /* The node's defaults, version 1, until the peer proposes otherwise */
    pool_config_session_init(sess);
    sess->last_beat_ns = 0;
    /* Probe from now, not from whenever the slot was last freed: the first
     * re-probe is 60 seconds after establishment (pool_mtu.c). */
    sess->mtu_last_probe = sess->connect_time;
    /* T3: Extend PCR with session establishment */
    pool_tpm_extend(sess->session_id, POOL_SESSION_ID_SIZE);

    /*
     * Bound the RX read so an idle peer cannot freeze reassembly.
     *
     * The fragment expiry pass runs at the bottom of the receive loop, and
     * with no traffic the thread blocks forever in kernel_recvmsg. A peer
     * that sent a first fragment and then went quiet therefore held its
     * reassembly slot, its credit and its journal entry indefinitely —
     * "fragment timeout" only ever reached dmesg while the peer kept talking.
     *
     * POOL_FRAG_TIMEOUT_MS (5 s, linux/pool.h) is the bound the feature file
     * already asserts, so the socket now answers EAGAIN at that point and the
     * loop runs its expiry pass instead of parking. An application socket's
     * own SO_RCVTIMEO is left alone: pool_net_set_sock_rcvtimeo hands a
     * takeover socket to pool_takeover and returns, which is correct because
     * an application sets that timeout and expects its own reads to honour it.
     */
    /* Wake every 1 s on idle sockets so fragment expiry (POOL_FRAG_TIMEOUT_MS,
     * 5 s) and MTU probe timeout (2 s) fire promptly instead of having their
     * 5 s socket wait reset by periodic heartbeats or probes. */
    if (sock)
        pool_net_set_sock_rcvtimeo(sock, 1);
    {
        struct task_struct *rx_task;

        rx_task = kthread_create(pool_rx_thread_fn, sess,
                                 "pool_rx_%d", sess_idx);
        if (IS_ERR(rx_task)) {
            pool_session_free(sess);
            return -ENOMEM;
        }
        get_task_struct(rx_task);
        sess->rx_thread = rx_task;
        /* IP 253: the receiver files this session's datagrams from now */
        if (!sock)
            pool_net_raw_register(sess);
        wake_up_process(rx_task);
    }
    /* Spec 14.2: this end's limits, as soon as the session is established */
    pool_credit_heartbeat(sess);

    /* Loopback pairing: when both endpoints of a session live in this
     * module (the BDD loopback topology), DATA sent by one end is received
     * by the other end's rx thread and queued on *that* session's queue.
     * The sending application, however, recv()s on its own slot. Link the
     * two sessions so the receiver's rx thread can also queue on the
     * sender's queue and the round trip closes.
     *
     * Pairing is found by matching this session's peer address/port
     * against every other session's local address/port: the client's
     * socket's local ephemeral port is the server's peer port, and vice
     * versa. On non-loopback (the peer is a different process) no other
     * session matches and peer_sess_idx stays -1. */
    /* On IP 253 there is no socket name: the two halves of one loopback
     * session share its session_id and hold opposite roles.
     *
     * Only with loopback_test: a program talking to a service on its own
     * host through POOL is loopback too, and each end would read its own
     * bytes mixed into the other's. */
    if (pool_loopback_test && !sock) {
        int i;

        for (i = 0; i < POOL_MAX_SESSIONS; i++) {
            struct pool_session *other = &pool.sessions[i];

            if (i == sess_idx || !pool_session_usable(other) ||
                other->transport != POOL_TRANSPORT_RAW ||
                other->role == role || other->peer_sess_idx >= 0 ||
                memcmp(other->session_id, sid, POOL_SESSION_ID_SIZE))
                continue;
            sess->peer_sess_idx = i;
            other->peer_sess_idx = sess_idx;
            pr_info("POOL: loopback pairing: sess %d <-> sess %d\n",
                    sess_idx, i);
            break;
        }
    }
    if (pool_loopback_test && sock) {
        int i;
        for (i = 0; i < POOL_MAX_SESSIONS; i++) {
            struct pool_session *other = &pool.sessions[i];
            struct sockaddr_storage ss;
            int len;

            if (i == sess_idx)
                continue;
            if (!other->active || other->state != POOL_STATE_ESTABLISHED)
                continue;
            if (!other->sock)
                continue;

            memset(&ss, 0, sizeof(ss));
            len = kernel_getsockname(other->sock, (struct sockaddr *)&ss);
            if (len < 0)
                continue;

            /* Match: other's local addr:port == sess's peer addr:port.
             * peer_port is in host byte order (pool_net_peer_ip ntohs's
             * it), so compare against the sockname port converted too.
             *
             * An already-paired session is skipped. On loopback the client
             * and the accepted side of one connect are both in this module
             * and the accepted side's peer address is the client's, so
             * without this the first match wins for every later session too
             * — twenty simultaneous connects all paired with sess 7 while
             * the other nineteen pairs went unlinked and their data went
             * nowhere. */
            if (other->peer_sess_idx >= 0)
                continue;
            if (ss.ss_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
                if (ntohs(sin->sin_port) == sess->peer_port &&
                    memcmp(&sess->peer_addr[12], &sin->sin_addr, 4) == 0) {
                    sess->peer_sess_idx = i;
                    other->peer_sess_idx = sess_idx;
                    pr_info("POOL: loopback pairing: sess %d <-> sess %d\n",
                            sess_idx, i);
                    break;
                }
            } else if (ss.ss_family == AF_INET6) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
                if (ntohs(sin6->sin6_port) == sess->peer_port &&
                    memcmp(sess->peer_addr, &sin6->sin6_addr, 16) == 0) {
                    sess->peer_sess_idx = i;
                    other->peer_sess_idx = sess_idx;
                    pr_info("POOL: loopback pairing: sess %d <-> sess %d\n",
                            sess_idx, i);
                    break;
                }
            }
        }
    }

    /*
     * Its owner: a CONNECT's caller (held to POOL_USER_SESSIONS_MAX unless
     * an admin), or for a listener's session nobody until POOL_IOC_ACCEPT,
     * and only while the listener is there to be taken from: one stopped
     * since this handshake began (its file closed) is refused, as TCP
     * resets what was in the accept queue of a listener that closes.
     * pool_session_release_file takes sessions_lock too, after it stops
     * the listener, so a session is either seen and closed there or
     * refused here. Until this, only an admin can reach the session.
     */
    mutex_lock(&pool.sessions_lock);
    ret = 0;
    if (own) {
        if (!own->persist &&
            pool_session_count_uid(own->uid) >= POOL_USER_SESSIONS_MAX) {
            pr_warn_ratelimited("POOL: session limit reached (%d per user)\n",
                                POOL_USER_SESSIONS_MAX);
            ret = -EDQUOT;
        } else {
            sess->owner = own->f;
            sess->owner_uid = own->uid;
            sess->owner_persist = own->persist;
        }
    } else if (listen_id) {
        if (pool_net_listener_live(listen_id, NULL)) {
            sess->listen_id = listen_id;
            sess->acceptable = 1;
        } else {
            ret = -ECONNREFUSED;
        }
    }
    /* else any-port: the application's socket has it */
    mutex_unlock(&pool.sessions_lock);
    if (ret) {
        pool_session_close(sess);     /* tells the peer */
        return ret;
    }

    if (sess->acceptable) {
        atomic_inc(&pool.accept_seq);
        wake_up_interruptible_all(&pool.accept_wait);
    }
    return sess_idx;

fail:
    pool_session_free(sess);
    return ret;
}

/* ---- server: one accepted socket ---- */

static int pool_hs_on_init(const struct pool_hs_path *p,
                           const struct pool_header *hdr,
                           uint8_t *rx, int plen,
                           uint8_t *tx, struct pool_hs_keys *k,
                           uint8_t version)
{
    const uint8_t *ip = p->ip;
    struct pool_hs2_init in;
    struct pool_hs2_chal ch;
    uint64_t ts = be64_to_cpu(hdr->timestamp);
    uint64_t now_ns = ktime_get_real_ns();
    uint32_t kel_len, n, cap;
    uint16_t chal_fixed;
    size_t clen;
    int ret;

    if (pool_hs2_init_parse(rx, plen, &in))
        return -EPROTO;

    /* Spec 13.8 (P10): INIT carries a nanosecond timestamp, +-30 s */
    if (!pool_hs_within(ts, now_ns, POOL_HS_TS_WINDOW_NS)) {
        pr_warn_ratelimited("POOL: INIT timestamp outside +-%d s\n",
                            POOL_HS2_TS_WINDOW_SEC);
        return -ETIME;
    }
    if (pool_addr_check(in.addr_c))
        return -EPROTO;
    if (in.addr_c[0] == POOL_ADDR_TYPE_EPHEMERAL) {
        uint8_t want[POOL_ADDR_SIZE];

        if (pool_addr_ephemeral(in.c, want) ||
            crypto_memneq(want, in.addr_c, POOL_ADDR_SIZE))
            return -EPROTO;
    }

    /* Nothing listens on the service asked for: a one-byte refusal, as
     * TCP answers a closed port with a reset */
    {
        struct pool_hs_svc svc;

        if (pool_hs_service(p, in.service, &svc)) {
            pr_debug("POOL: INIT for service %u, which nothing serves\n",
                     in.service);
            pool_hs_path_close(p, POOL_ERR_NO_SERVICE);
            return -ECONNREFUSED;
        }
    }

    if (!pool_hs_take_token()) {
        pr_warn_ratelimited("POOL: CHALLENGE rate limit reached\n");
        pool_hs_path_close(p, POOL_ERR_OVERLOAD);
        return -EBUSY;
    }

    /*
     * The CHALLENGE carries the responder's ML-KEM-768 key beside its
     * X25519 static, so it is 1184 bytes longer than the X25519-only
     * layout and the amplification bound below moves with it. The client
     * opens its INITs 1184 bytes longer for the same reason.
     */
    chal_fixed = POOL_HS2_CHAL_FIXED_PQ;
    if ((uint32_t)plen < chal_fixed) {
        pr_warn_ratelimited("POOL: INIT of %d bytes cannot carry a CHALLENGE\n",
                            plen);
        return -EPROTO;
    }

    /* No amplification: the CHALLENGE is never longer than this INIT.
     * rx is free now that the INIT is parsed; the chunk goes there. */
    cap = min_t(uint32_t, (uint32_t)plen - chal_fixed, 0xFFFF);
    memset(&ch, 0, sizeof(ch));
    ret = pool_ident_snapshot(ch.addr_s, &ch.cert_sn, ch.cert_sig, &kel_len,
                              rx, in.kel_offset, cap, &n);
    if (ret)
        return ret;
    memcpy(ch.s, pool.node_pubkey, 32);
    ch.difficulty = pool_hs_difficulty();
    ch.epoch = pool_hs2_epoch_of(now_ns / POOL_HS_NSEC);
    memcpy(ch.client_ip, ip, 16);
    ch.kel_total = kel_len;
    ch.kel_offset = in.kel_offset;
    ch.chunk_len = (uint16_t)n;
    ch.chunk = rx;
    /*
     * The responder's KEM key rides in the CHALLENGE next to its X25519
     * static, and points into the buffer the snapshot just wrote rather
     * than copying 1184 bytes.  It is bound into th0 below, so a swapped
     * key fails the seal open instead of passing unnoticed.
     */
    ch.kem_pk = pool.node_kem_pk;

    ret = pool_hs_secret(ch.epoch, 1, k->secret);
    if (!ret)
        ret = pool_hs2_seed(k->secret, ip, ts, in.e_c, in.c, in.addr_c,
                            ch.difficulty, ch.epoch, k->seed);
    if (!ret)
        ret = pool_hs2_th0(in.e_c, in.c, in.addr_c, ts, ch.s, ch.addr_s,
                           ch.cert_sn, ch.cert_sig, ch.difficulty, ch.epoch,
                           ip, in.service, ch.kem_pk, k->th0);
    if (!ret)
        ret = pool_hs_dh(pool.node_privkey, in.e_c, k->es);
    if (!ret)
        ret = pool_hs2_seal_key(k->th0, k->es, k->k_seal);
    if (!ret)
        ret = pool_crypto_seal(k->k_seal, k->th0, 32, k->seed, 32,
                               ch.sealed);
    if (ret)
        return ret;

    clen = pool_hs2_chal_build(version, tx, POOL_HS_BUF_SIZE, &ch);
    if (clen == 0 || clen > (size_t)plen)
        return -EPROTO;
    return pool_hs_path_send(p, POOL_PKT_CHALLENGE, version, NULL, tx,
                             (int)clen);
}

/*
 * IP 253: a RESPONSE that was accepted before arrives again. The client
 * repeats it when the ACK was lost, so the session it made gets the same
 * ACK again, to the address and handshake id that RESPONSE came from.
 */
static void pool_hs_resend_ack(const struct pool_hs_path *p,
                               const uint8_t th1[32], uint64_t now_sec)
{
    uint8_t sid[POOL_SESSION_ID_SIZE], ack[POOL_HS2_ACK_LEN];
    struct pool_session *s;
    uint8_t version = POOL_VERSION;
    int idx;
    bool ok;

    if (pool_hs_replay_find(th1, now_sec, &idx, sid))
        return;
    s = &pool.sessions[idx];
    mutex_lock(&s->lock);
    ok = s->active && !s->freeing && s->transport == POOL_TRANSPORT_RAW &&
         s->role == POOL_ROLE_RESPONDER && s->hs_id == p->hs_id &&
         !memcmp(s->session_id, sid, POOL_SESSION_ID_SIZE) &&
         !memcmp(s->peer_addr, p->ip, 16);
    if (ok) {
        memcpy(ack, s->hs_ack, sizeof(ack));
        version = s->version;
    }
    mutex_unlock(&s->lock);
    if (ok)
        pool_net_raw_send_plain(p->ip, p->hs_id, POOL_PKT_ACK, version, sid,
                                ack, sizeof(ack), NULL);
    memzero_explicit(ack, sizeof(ack));
}

static int pool_hs_on_response(const struct pool_hs_path *p,
                               const uint8_t *rx, int plen,
                               struct pool_hs_keys *k, int *sock_owned,
                               uint8_t version)
{
    const uint8_t *ip = p->ip;
    struct pool_hs2_resp r;
    struct pool_hs_svc svc;
    struct pool_kel_state *cst = NULL;
    struct pool_session *sess;
    uint8_t me_addr[POOL_ADDR_SIZE], me_cert[64], sid[POOL_SESSION_ID_SIZE];
    uint8_t ack[POOL_HS2_ACK_LEN];
    uint64_t me_sn, peer_sn = 0;
    uint64_t now_ns = ktime_get_real_ns(), now_sec = now_ns / POOL_HS_NSEC;
    uint32_t me_kel_len;
    int is_node, ret;

    if (pool_hs2_resp_parse(version, rx, plen, &r))
        return -EPROTO;

    /* The INIT's timestamp, echoed: P10 window plus solving time. The
     * epoch must still have its secret (P02: current + 600 s grace). */
    if (r.ts > now_ns + POOL_HS_TS_WINDOW_NS ||
        (r.ts < now_ns &&
         now_ns - r.ts > (uint64_t)POOL_HS_REPLAY_SEC * POOL_HS_NSEC))
        return -ETIME;
    if (!pool_hs2_epoch_ok(r.epoch, now_sec))
        return -ETIME;
    if (r.difficulty < POOL_HS2_DIFF_MIN || r.difficulty > POOL_HS2_DIFF_MAX)
        return -EPROTO;
    /* The service may have stopped listening since its CHALLENGE */
    if (pool_hs_service(p, r.service, &svc)) {
        pool_hs_path_close(p, POOL_ERR_NO_SERVICE);
        return -ECONNREFUSED;
    }

    ret = pool_hs_secret(r.epoch, 0, k->secret);
    if (ret)
        return ret;
    ret = pool_hs2_seed(k->secret, ip, r.ts, r.e_c, r.c, r.addr_c,
                        r.difficulty, r.epoch, k->seed);
    if (ret)
        return ret;
    if (!pool_hs2_puzzle_ok(k->seed, r.nonce, r.difficulty)) {
        pr_warn_ratelimited("POOL: puzzle verification failed\n");
        return -EACCES;
    }

    ret = pool_ident_snapshot(me_addr, &me_sn, me_cert, &me_kel_len,
                              NULL, 0, 0, NULL);
    if (!ret)
        ret = pool_hs2_th0(r.e_c, r.c, r.addr_c, r.ts, pool.node_pubkey,
                           me_addr, me_sn, me_cert, r.difficulty, r.epoch,
                           ip, r.service, pool.node_kem_pk, k->th0);
    if (!ret)
        ret = pool_hs2_th1(k->th0, k->seed, r.nonce, k->th1);
    if (ret)
        return ret;

    /* Cheap replay check before any X25519 */
    ret = pool_hs_replay(k->th1, now_sec, 0, 0);
    if (ret) {
        if (!p->sock && ret == -EALREADY)
            pool_hs_resend_ack(p, k->th1, now_sec);
        return ret;
    }

    ret = pool_hs_dh(pool.node_privkey, r.e_c, k->es);
    if (!ret)
        ret = pool_hs_dh(pool.node_privkey, r.c, k->ss);
    if (!ret)
        ret = pool_hs2_client_proof(k->th1, k->es, k->ss, k->proof);
    if (ret)
        return ret;
    /* P03 / RT-C02: constant-time proof comparison */
    if (crypto_memneq(k->proof, r.proof, POOL_HMAC_SIZE)) {
        pr_warn_ratelimited("POOL: proof verification failed\n");
        pool_hs_path_close(p, POOL_ERR_AUTH_FAIL);
        return -EACCES;
    }

    /*
     * The KEM half.  The ciphertext was sealed to the public key this
     * module published in its own CHALLENGE, so decapsulating with the
     * matching secret key recovers the initiator's secret -- and a
     * ciphertext that was not sealed to that key recovers a different one,
     * which shows up as a master secret the ACK's confirm will not match.
     *
     * It is not compared here: FIPS 203 §7.3 makes Decaps total, so there
     * is no error to check.  The binding is the same one the X25519 results
     * get, one step later, through pool_hs2_master().
     */
    if (!r.kem_ct)
        return -EPROTO;
    ret = pool_pqc_decaps(pool.node_kem_sk, r.kem_ct, k->kem_ss);
    if (ret)
        return ret;

    /* The client's identity: a node proves its address with its KEL and
     * a certificate for C; an ephemeral client's address is its key. */
    if (pool_addr_check(r.addr_c))
        return -EPROTO;
    is_node = r.addr_c[0] == POOL_ADDR_TYPE_NODE;
    if (is_node) {
        cst = kzalloc(sizeof(*cst), GFP_KERNEL);
        if (!cst)
            return -ENOMEM;
        if (pool_kel_verify(r.kel, r.kel_len, cst) ||
            crypto_memneq(cst->addr, r.addr_c, POOL_ADDR_SIZE) ||
            r.cert_sn != cst->sn ||
            pool_hscert_verify(cst, r.cert_sn, r.c, r.cert_sig)) {
            pr_warn_ratelimited("POOL: client identity does not verify\n");
            pool_hs_path_close(p, POOL_ERR_AUTH_FAIL);
            ret = -EACCES;
            goto out;
        }
        if (pool_kel_floor(cst->aid, cst->sn, 0)) {
            pr_warn_ratelimited("POOL: client showed an old key event\n");
            pool_hs_path_close(p, POOL_ERR_AUTH_FAIL);
            ret = -ESTALE;
            goto out;
        }
        peer_sn = cst->sn;
    } else {
        uint8_t want[POOL_ADDR_SIZE];

        if (pool_addr_ephemeral(r.c, want) ||
            crypto_memneq(want, r.addr_c, POOL_ADDR_SIZE)) {
            ret = -EPROTO;
            goto out;
        }
    }

    /* Proven is not the same as welcome: the listener's policy decides
     * whether this identity may have a session (POOL_IOC_LISTEN_EX) */
    if (!pool_admit_ok(r.addr_c, is_node, svc.flags)) {
        pr_warn_ratelimited("POOL: %s client refused by the listen policy\n",
                            is_node ? "node" : "ephemeral");
        pool_hs_path_close(p, POOL_ERR_AUTH_FAIL);
        ret = -EACCES;
        goto out;
    }

    /* Only now does the server keep anything: the replay tag ... */
    ret = pool_hs_replay(k->th1, now_sec,
                         r.ts / POOL_HS_NSEC + POOL_HS_REPLAY_SEC + 1, 1);
    if (ret == -EBUSY) {
        pr_warn_ratelimited("POOL: replay cache full, refusing handshake\n");
        pool_hs_path_close(p, POOL_ERR_OVERLOAD);
    }
    if (ret)
        goto out;
    if (is_node)
        pool_kel_floor(cst->aid, cst->sn, 1);

    /* ... and a session slot */
    sess = pool_session_alloc();
    if (!sess) {
        /* A compromised module is not overloaded, and telling the peer
         * "OVERLOAD, retry" invites a retry that cannot succeed. -EBUSY is
         * what the ioctl layer already returns for a refused-while-compromised
         * request, and it matches pool_hs_close_errno's mapping.
         *
         * The wire close code stays POOL_ERR_OVERLOAD in both cases: it is the
         * only capacity code in the on-wire set (common/pool_proto.h:92-100),
         * and adding one would be a wire change the fixed suite does not
         * permit. The distinction the peer can act on is in the errno. */
        if (pool_session_alloc_refused()) {
            ret = -EBUSY;
        } else {
            ret = -ENOSPC;
        }
        pool_hs_path_close(p, POOL_ERR_OVERLOAD);
        goto out;
    }

    ret = pool_crypto_gen_keypair(k->e_priv, k->e_pub);
    if (!ret)
        ret = pool_crypto_rng(sid, sizeof(sid));
    if (!ret)
        ret = pool_hs2_th2(k->th1, r.proof, k->e_pub, sid, k->th2);
    if (!ret)
        ret = pool_hs_dh(k->e_priv, r.e_c, k->ee);
    if (!ret)
        ret = pool_hs_dh(k->e_priv, r.c, k->se);
    if (!ret)
        ret = pool_hs2_master(k->th2, k->es, k->ss, k->ee, k->se,
                              k->kem_ss, k->master);
    if (!ret)
        ret = pool_hs2_confirm(k->th2, k->master, k->confirm);
    if (ret) {
        pool_session_free(sess);
        goto out;
    }

    /* ACK goes out in plaintext before the session is ESTABLISHED */
    memcpy(ack, k->e_pub, 32);
    memcpy(ack + 32, k->confirm, 32);
    ret = pool_hs_path_send(p, POOL_PKT_ACK, version, sid, ack, sizeof(ack));
    if (ret) {
        pool_session_free(sess);
        goto out;
    }

    if (p->sock) {
        /* The socket now belongs to the session: stop tracking it first */
        pool_hs_untrack(p->sock);
        *sock_owned = 1;
    } else {
        /* Kept for a client whose copy of this ACK is lost */
        memcpy(sess->hs_ack, ack, sizeof(ack));
        sess->hs_id = p->hs_id;
    }
    ret = pool_hs_install(sess, p->sock, p->sock ? NULL : p->ip,
                          POOL_ROLE_RESPONDER, version, sid, k, r.e_c,
                          r.addr_c, peer_sn, svc.port, svc.listen_id,
                          NULL);
    if (ret >= 0 && !p->sock)
        pool_hs_replay_link(k->th1, ret, sid);
out:
    memzero_explicit(ack, sizeof(ack));
    kfree(cst);
    return ret;
}

/*
 * Server-side handshake on one accepted socket. Reads INITs (each answered
 * with a CHALLENGE, so a client can fetch a long KEL in pieces) until a
 * RESPONSE ends it. Returns the session index, or a negative error with
 * the socket still the caller's unless *sock_owned is set.
 */
static int pool_hs_serve(struct socket *sock, int *sock_owned)
{
    struct pool_hs_path path = { .sock = sock };
    struct pool_hs_keys *k;
    struct pool_header hdr;
    uint8_t *rx, *tx;
    unsigned long deadline = jiffies + POOL_HS_TOTAL_SEC * HZ;
    int npkt, plen, ret;

    *sock_owned = 0;
    ret = pool_net_peer_ip(sock, path.ip, NULL, NULL);
    if (!ret)
        ret = pool_hs_local_port(sock, &path.local_port);
    if (ret)
        return ret;
    path.takeover = pool_takeover_of(sock) != NULL;

    k = kzalloc(sizeof(*k), GFP_KERNEL);
    rx = kmalloc(POOL_HS_BUF_SIZE, GFP_KERNEL);
    tx = kmalloc(POOL_HS_BUF_SIZE, GFP_KERNEL);
    if (!k || !rx || !tx) {
        ret = -ENOMEM;
        goto out;
    }

    ret = -EPROTO;
    for (npkt = 0; npkt < POOL_HS_MAX_PACKETS; npkt++) {
        long left = (long)(deadline - jiffies);
        long wait;
        uint8_t version;

        if (left <= 0) {
            ret = -ETIMEDOUT;
            break;
        }
        wait = DIV_ROUND_UP(left, HZ);
        if (npkt == 0 && wait > POOL_HS_INIT_WAIT_SEC)
            wait = POOL_HS_INIT_WAIT_SEC;
        pool_net_set_sock_rcvtimeo(sock, (int)wait);

        ret = pool_net_recv_plain(sock, &hdr, rx, POOL_HS_BUF_SIZE, &plen);
        if (ret)
            break;
        /*
         * L1-05 / P13: one version is spoken, POOL_VERSION, whose
         * handshake is X25519 and ML-KEM-768 together. Anything else is
         * refused with VERSION_MISMATCH on the packet that says so; the
         * module does not load without its KEM key pair (pool_main.c), so
         * every CHALLENGE can name one.
         */
        version = (hdr.ver_type >> 4) & 0x0F;
        if (version != POOL_VERSION || !pool.kem_present) {
            pr_warn_ratelimited("POOL: handshake version %u refused\n",
                                version);
            pool_hs_send_close(sock, POOL_ERR_VERSION_MISMATCH);
            ret = -EPROTONOSUPPORT;
            break;
        }

        switch (hdr.ver_type & 0x0F) {
        case POOL_PKT_INIT:
            ret = pool_hs_on_init(&path, &hdr, rx, plen, tx, k, version);
            memzero_explicit(k, sizeof(*k));
            if (ret)
                goto out;
            continue;
        case POOL_PKT_RESPONSE:
            ret = pool_hs_on_response(&path, rx, plen, k, sock_owned,
                                      version);
            goto out;
        default:
            ret = -EPROTO;
            goto out;
        }
    }
out:
    pool_hs_keys_free(k);
    kfree(rx);
    kfree(tx);
    return ret;
}

struct pool_accept_work {
    struct work_struct work;
    struct socket *sock;
};

/* ---- Server-side accept (INIT/CHALLENGE ... RESPONSE/ACK) ---- */

/* Runs on pool.wq. Owns client_sock: hands it to a session or releases it. */
int pool_session_accept(struct socket *client_sock)
{
    uint16_t port = 0;
    int owned = 0;
    int ret;

    /* 0 if unknown: then only a stop of every listener shuts it */
    (void)pool_hs_local_port(client_sock, &port);
    ret = pool_hs_track(client_sock, port);
    if (ret) {
        sock_release(client_sock);
        return ret;
    }
    ret = pool_hs_serve(client_sock, &owned);
    if (!owned) {
        pool_hs_untrack(client_sock);
        sock_release(client_sock);
    }
    if (ret < 0) {
        pr_debug("POOL: handshake from accepted socket failed: %d\n", ret);
        return ret;
    }

    pr_info("POOL: session %d accepted from %pI6c:%d\n",
            ret, pool.sessions[ret].peer_addr, pool.sessions[ret].peer_port);
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    /* Initiate MTU discovery */
    pool_mtu_send_probe(&pool.sessions[ret]);
    return ret;
}

static void pool_accept_work_fn(struct work_struct *work)
{
    struct pool_accept_work *w =
        container_of(work, struct pool_accept_work, work);
    struct socket *sock = w->sock;

    kfree(w);
    pool_session_accept(sock);
    atomic_dec(&pool.hs_inflight);
}

/*
 * Called by the listener thread for each accepted socket. The handshake
 * runs on the workqueue, so one slow or silent client cannot hold up the
 * listener; at most POOL_HS_MAX_INFLIGHT run at once. On error the
 * socket is still the caller's.
 */
int pool_session_accept_async(struct socket *client_sock)
{
    struct pool_accept_work *w;

    if (atomic_inc_return(&pool.hs_inflight) > POOL_HS_MAX_INFLIGHT) {
        atomic_dec(&pool.hs_inflight);
        pr_warn_ratelimited("POOL: %d handshakes in flight, refusing connection\n",
                            POOL_HS_MAX_INFLIGHT);
        pool_hs_send_close(client_sock, POOL_ERR_OVERLOAD);
        return -EBUSY;
    }
    w = kmalloc(sizeof(*w), GFP_KERNEL);
    if (!w) {
        atomic_dec(&pool.hs_inflight);
        return -ENOMEM;
    }
    INIT_WORK(&w->work, pool_accept_work_fn);
    w->sock = client_sock;
    queue_work(pool.wq, &w->work);
    return 0;
}

/*
 * The handshake on a connection a userspace listener accepted
 * (pool_takeover.c), run by the caller on pool.wq. Counted with the
 * listener's against POOL_HS_MAX_INFLIGHT. Owns client_sock.
 */
int pool_session_accept_now(struct socket *client_sock)
{
    int ret;

    if (atomic_inc_return(&pool.hs_inflight) > POOL_HS_MAX_INFLIGHT) {
        atomic_dec(&pool.hs_inflight);
        pr_warn_ratelimited("POOL: %d handshakes in flight, refusing connection\n",
                            POOL_HS_MAX_INFLIGHT);
        pool_hs_send_close(client_sock, POOL_ERR_OVERLOAD);
        sock_release(client_sock);
        return -EBUSY;
    }
    ret = pool_session_accept(client_sock);
    atomic_dec(&pool.hs_inflight);
    return ret;
}

/* ---- server: IP 253 ---- */

struct pool_raw_hs_work {
    struct work_struct work;
    struct sk_buff *skb;
    uint8_t ip[16];
};

/* A RESPONSE does the expensive half (KEL, two X25519, the KEM, a session)
 * so it runs on the workqueue, counted against POOL_HS_MAX_INFLIGHT with
 * the TCP handshakes, rather than on the receiver thread */
static void pool_raw_hs_response_fn(struct work_struct *work)
{
    struct pool_raw_hs_work *w =
        container_of(work, struct pool_raw_hs_work, work);
    const struct pool_header *hdr = (const struct pool_header *)w->skb->data;
    struct pool_hs_path path = { .sock = NULL };
    struct pool_hs_keys *k;
    int owned = 0, ret;

    memcpy(path.ip, w->ip, 16);
    path.hs_id = be64_to_cpu(hdr->seq);
    k = kzalloc(sizeof(*k), GFP_KERNEL);
    if (k) {
        ret = pool_hs_on_response(&path, w->skb->data + POOL_HEADER_SIZE,
                                  (int)w->skb->len - POOL_HEADER_SIZE, k,
                                  &owned, POOL_VERSION);
        if (ret >= 0) {
            pr_info("POOL: session %d accepted from %pI6c over IP 253\n",
                    ret, path.ip);
            pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
            pool_mtu_send_probe(&pool.sessions[ret]);
        } else {
            pr_debug("POOL: IP 253 handshake from %pI6c failed: %d\n",
                     path.ip, ret);
        }
        pool_hs_keys_free(k);
    }
    kfree_skb(w->skb);
    kfree(w);
    atomic_dec(&pool.hs_inflight);
}

/*
 * The IP 253 receiver's handshake input: an INIT or RESPONSE from ip16
 * (the datagram's source), header and payload in skb, which this owns.
 * An INIT is answered here, statelessly, as on TCP; nothing is kept for
 * it, so a resent INIT just earns the same CHALLENGE again.
 */
void pool_session_raw_hs(const uint8_t ip16[16], struct sk_buff *skb)
{
    const struct pool_header *hdr;
    struct pool_hs_path path = { .sock = NULL };
    uint8_t version, type;
    int plen;

    if (skb->len < POOL_HEADER_SIZE || !READ_ONCE(pool.raw_listening))
        goto drop;
    hdr = (const struct pool_header *)skb->data;
    plen = be16_to_cpu(hdr->payload_len);
    if (plen != (int)skb->len - POOL_HEADER_SIZE)
        goto drop;
    version = (hdr->ver_type >> 4) & 0x0F;
    type = hdr->ver_type & 0x0F;
    memcpy(path.ip, ip16, 16);
    path.hs_id = be64_to_cpu(hdr->seq);

    /* L1-05 / P13, as on TCP */
    if (version != POOL_VERSION || !pool.kem_present) {
        pr_warn_ratelimited("POOL: handshake version %u refused\n", version);
        pool_hs_path_close(&path, POOL_ERR_VERSION_MISMATCH);
        goto drop;
    }

    switch (type) {
    case POOL_PKT_INIT: {
        struct pool_hs_keys *k = kzalloc(sizeof(*k), GFP_KERNEL);
        uint8_t *tx = kmalloc(POOL_HS_BUF_SIZE, GFP_KERNEL);

        if (k && tx)
            pool_hs_on_init(&path, hdr, skb->data + POOL_HEADER_SIZE, plen,
                            tx, k, version);
        pool_hs_keys_free(k);
        kfree(tx);
        break;
    }
    case POOL_PKT_RESPONSE: {
        struct pool_raw_hs_work *w;

        if (atomic_inc_return(&pool.hs_inflight) > POOL_HS_MAX_INFLIGHT) {
            atomic_dec(&pool.hs_inflight);
            pr_warn_ratelimited("POOL: %d handshakes in flight, refusing one\n",
                                POOL_HS_MAX_INFLIGHT);
            pool_hs_path_close(&path, POOL_ERR_OVERLOAD);
            break;
        }
        w = kmalloc(sizeof(*w), GFP_KERNEL);
        if (!w) {
            atomic_dec(&pool.hs_inflight);
            break;
        }
        INIT_WORK(&w->work, pool_raw_hs_response_fn);
        w->skb = skb;
        memcpy(w->ip, ip16, 16);
        queue_work(pool.wq, &w->work);
        return;
    }
    default:
        break;
    }
drop:
    kfree_skb(skb);
}

/* ---- Client-initiated handshake (INIT/CHALLENGE ... RESPONSE/ACK) ---- */

struct pool_hs_client {
    struct pool_hs_keys k;
    struct pool_kel_state st;                /* the server's verified KEL */
    struct pool_hs2_chal ch;                 /* the CHALLENGE being answered */
    uint8_t s0[32], addr0[POOL_ADDR_SIZE], cert0[64];
    /* The server's KEM public key, copied out of the first CHALLENGE: rx is
     * reused by every later round, and the later rounds have to be checked
     * against the first one's the same way s0/cert0 are. */
    uint8_t kem_pk0[POOL_MLKEM768_PKBYTES];
    /* Our ciphertext, sealed to that key. It leaves in the RESPONSE, which
     * is built after the loop, so it cannot live in rx. */
    uint8_t kem_ct[POOL_MLKEM768_CTBYTES];
    uint64_t sn0;
    uint8_t me_addr[POOL_ADDR_SIZE], me_cert[64];
    uint64_t me_sn;
    uint32_t me_kel_len;
    uint8_t me_kel[POOL_KEL_MAX_LEN];        /* ours, sent in RESPONSE */
    uint8_t kel[POOL_KEL_MAX_LEN];           /* the server's, in chunks */
    uint8_t rx[POOL_HS_BUF_SIZE];
    uint8_t tx[POOL_HS_BUF_SIZE];
    /* IP 253: the whole packet last sent, kept to be sent again */
    uint8_t pkt[POOL_HEADER_SIZE + POOL_HS_BUF_SIZE];
};

/*
 * The client's transport for one handshake attempt. On TCP the stream does
 * the work. IP 253 is datagrams: each packet carries the handshake id in
 * hdr.seq, the receiver files answers to it under that id and the
 * server's address (pool_net_raw.c), and a packet that is not answered is
 * sent again, byte for byte, with doubling waits, until its budget is
 * spent. Byte for byte matters: the INIT's timestamp is bound into the
 * server's puzzle seed and into th0, so a resent INIT with a new
 * timestamp would not match the CHALLENGE the first one earned.
 */
struct pool_hs_link {
    struct socket *sock;          /* TCP */
    int      slot;                /* IP 253: the receiver's slot, or -1 */
    uint64_t hs_id;
    uint8_t  ip[16];
    uint8_t *pkt;                 /* IP 253: the packet, for resending */
    int      pkt_len;
    unsigned int budget_ms;       /* IP 253: per packet, resends included */
    uint64_t deadline_ns, resend_ns, rto_ns;
};

#define POOL_HS_RAW_RTO_MS     1000   /* first resend; doubles after */
/* AUTO: how long the first INIT waits on IP 253 before TCP is tried */
#define POOL_RAW_AUTO_WAIT_MS  1500

static int pool_hs_link_tcp(struct pool_hs_link *l, const uint8_t addr[16],
                            uint8_t family, uint16_t port)
{
    memset(l, 0, sizeof(*l));
    l->slot = -1;
    return pool_net_tcp_connect(addr, family, port, &l->sock);
}

static int pool_hs_link_raw(struct pool_hs_link *l, struct pool_hs_client *c,
                            const uint8_t addr[16], uint8_t family,
                            unsigned int budget_ms)
{
    int ret;

    memset(l, 0, sizeof(*l));
    l->slot = -1;
    if (family == AF_INET6 && !pool_addr_is_v4mapped(addr))
        memcpy(l->ip, addr, 16);
    else
        pool_ipv4_to_mapped(pool_mapped_to_ipv4(addr), l->ip);
    ret = pool_net_raw_start();
    if (ret)
        return ret;
    ret = pool_net_raw_hs_open(l->ip, &l->hs_id);
    if (ret < 0)
        return ret;
    l->slot = ret;
    l->pkt = c->pkt;
    l->budget_ms = budget_ms;
    return 0;
}

static void pool_hs_link_close(struct pool_hs_link *l)
{
    if (l->sock)
        sock_release(l->sock);
    l->sock = NULL;
    if (l->slot >= 0)
        pool_net_raw_hs_close(l->slot);
    l->slot = -1;
}

static int pool_hs_link_send(struct pool_hs_link *l, uint8_t type,
                             uint8_t version, const void *payload, int len,
                             uint64_t *ts_out)
{
    uint64_t now;
    int ret;

    if (l->sock)
        return pool_net_send_plain(l->sock, type, version, NULL, payload,
                                   len, ts_out);
    ret = pool_net_build_plain(l->pkt, POOL_HEADER_SIZE + POOL_HS_BUF_SIZE,
                               type, version, l->hs_id, NULL, payload, len,
                               ts_out);
    if (ret < 0)
        return ret;
    l->pkt_len = ret;
    now = ktime_get_ns();
    l->deadline_ns = now + (uint64_t)l->budget_ms * NSEC_PER_MSEC;
    l->rto_ns = (uint64_t)min_t(unsigned int, POOL_HS_RAW_RTO_MS,
                                l->budget_ms / 2) * NSEC_PER_MSEC;
    l->resend_ns = now + l->rto_ns;
    ret = pool_net_raw_sendto(l->ip, l->pkt, l->pkt_len);
    /* A full send queue is a lost datagram: the resend covers it */
    return (ret == -EAGAIN || ret == -ENOBUFS) ? 0 : ret;
}

/* The next answer, whatever its type: the caller decides whether it is
 * the one it waits for, and on IP 253 asks again if it is not */
static int pool_hs_link_recv(struct pool_hs_link *l, struct pool_header *hdr,
                             uint8_t *buf, int cap, int *plen)
{
    if (l->sock) {
        pool_net_set_sock_rcvtimeo(l->sock, POOL_HS_INIT_WAIT_SEC);
        return pool_net_recv_plain(l->sock, hdr, buf, cap, plen);
    }
    for (;;) {
        uint64_t now = ktime_get_ns(), until;
        struct sk_buff *skb;
        int n;

        if (now >= l->deadline_ns)
            return -ETIMEDOUT;
        until = min(l->resend_ns, l->deadline_ns);
        skb = pool_net_raw_hs_wait(l->slot,
                                   max_t(unsigned int, 1,
                                         div_u64(until - min(until, now),
                                                 NSEC_PER_MSEC)));
        if (skb) {
            if (skb->len >= POOL_HEADER_SIZE) {
                memcpy(hdr, skb->data, POOL_HEADER_SIZE);
                n = be16_to_cpu(hdr->payload_len);
                if (n == (int)skb->len - POOL_HEADER_SIZE && n <= cap) {
                    memcpy(buf, skb->data + POOL_HEADER_SIZE, n);
                    *plen = n;
                    kfree_skb(skb);
                    return 0;
                }
            }
            kfree_skb(skb);
            continue;
        }
        if (fatal_signal_pending(current))
            return -EINTR;
        now = ktime_get_ns();
        if (now >= l->resend_ns && now < l->deadline_ns) {
            pool_net_raw_sendto(l->ip, l->pkt, l->pkt_len);
            l->rto_ns *= 2;
            l->resend_ns = now + l->rto_ns;
        }
    }
}

/*
 * One handshake attempt over one transport: the session index, or an
 * error. *answered is set once the server has answered at all, which is
 * what AUTO's fallback goes by (pool_session_connect).
 */
static int pool_hs_client_run(struct pool_hs_client *c,
                              struct pool_hs_link *l, uint8_t version,
                              const uint8_t expect_addr[POOL_ADDR_SIZE],
                              uint16_t service,
                              const struct pool_owner *own, bool *answered)
{
    struct pool_hs2_init in;
    struct pool_hs2_resp r;
    struct pool_header hdr;
    struct pool_session *sess;
    uint8_t sid[POOL_SESSION_ID_SIZE];
    uint32_t have = 0, init_len, kel_total = 0;
    uint64_t init_ts = 0, nonce = 0;
    uint16_t chal_fixed;
    size_t len;
    int plen, ret, round, sess_idx;
    bool raw = !l->sock;

    /*
     * The CHALLENGE is never longer than the INIT that asked for it, and
     * it carries the server's 1184-byte ML-KEM-768 key. So the client
     * opens with room for four KEL events (1200 - 220 = 980 bytes) plus
     * the room the KEM key needs.
     */
    chal_fixed = POOL_HS2_CHAL_FIXED_PQ;
    init_len = POOL_HS_INIT_LEN + POOL_MLKEM768_PKBYTES;

    /* One consistent copy of our identity for the whole handshake */
    ret = pool_ident_snapshot(c->me_addr, &c->me_sn, c->me_cert,
                              &c->me_kel_len, c->me_kel, 0,
                              POOL_KEL_MAX_LEN, NULL);
    if (ret)
        return ret;

    ret = pool_crypto_gen_keypair(c->k.e_priv, c->k.e_pub);
    if (ret)
        return ret;

    memset(&in, 0, sizeof(in));
    memcpy(in.e_c, c->k.e_pub, 32);
    memcpy(in.c, pool.node_pubkey, 32);
    memcpy(in.addr_c, c->me_addr, POOL_ADDR_SIZE);
    in.service = service;

    /* INIT; more INITs, larger each time, until the KEL is all here */
    for (round = 0; round < POOL_HS_MAX_PACKETS - 1; round++) {
        in.kel_offset = have;
        if (pool_hs2_init_build(c->tx, init_len, &in))
            return -EINVAL;
        ret = pool_hs_link_send(l, POOL_PKT_INIT, version, c->tx,
                                (int)init_len, &init_ts);
        if (ret)
            return ret;

        /* The CHALLENGE to this INIT. On IP 253 an answer to an earlier
         * INIT (a resend crossed it) is passed over; on TCP anything but
         * the CHALLENGE asked for ends the handshake. */
        for (;;) {
            ret = pool_hs_link_recv(l, &hdr, c->rx, POOL_HS_BUF_SIZE, &plen);
            if (ret)
                return ret;
            if ((hdr.ver_type & 0x0F) == POOL_PKT_CLOSE) {
                *answered = true;
                ret = pool_hs_close_errno(c->rx, plen);
                pr_warn("POOL: server refused the handshake (%d)\n", ret);
                return ret;
            }
            if (((hdr.ver_type >> 4) & 0x0F) == version &&
                (hdr.ver_type & 0x0F) == POOL_PKT_CHALLENGE &&
                !pool_hs2_chal_parse(version, c->rx, plen, &c->ch) &&
                c->ch.kel_offset == have)
                break;
            if (raw)
                continue;
            pr_err("POOL: expected a v%d CHALLENGE, got type %d\n",
                   version, hdr.ver_type & 0x0F);
            return -EPROTO;
        }
        if (!*answered) {
            *answered = true;
            /* The server speaks IP 253: every later packet gets the full
             * wait, not AUTO's short first one */
            l->budget_ms = POOL_HS_INIT_WAIT_SEC * 1000;
        }

        if (round == 0) {
            kel_total = c->ch.kel_total;
            if (kel_total == 0 || kel_total > POOL_KEL_MAX_LEN ||
                kel_total % POOL_KEL_EVENT_LEN)
                return -EPROTO;
            /* The address we were asked to reach, before anything else */
            if (expect_addr && !pool_is_zero(expect_addr, POOL_ADDR_SIZE) &&
                crypto_memneq(expect_addr, c->ch.addr_s, POOL_ADDR_SIZE)) {
                pr_warn("POOL: the server is not the POOL address asked for\n");
                return -EACCES;
            }
            memcpy(c->s0, c->ch.s, 32);
            memcpy(c->addr0, c->ch.addr_s, POOL_ADDR_SIZE);
            memcpy(c->cert0, c->ch.cert_sig, 64);
            if (c->ch.kem_pk)
                memcpy(c->kem_pk0, c->ch.kem_pk, POOL_MLKEM768_PKBYTES);
            c->sn0 = c->ch.cert_sn;
        } else if (c->ch.kel_total != kel_total ||
                   c->ch.cert_sn != c->sn0 ||
                   crypto_memneq(c->ch.s, c->s0, 32) ||
                   crypto_memneq(c->ch.addr_s, c->addr0, POOL_ADDR_SIZE) ||
                   crypto_memneq(c->ch.cert_sig, c->cert0, 64)) {
            pr_warn("POOL: server identity changed between CHALLENGEs\n");
            return -EPROTO;
        } else if (!c->ch.kem_pk ||
                   crypto_memneq(c->ch.kem_pk, c->kem_pk0,
                                 POOL_MLKEM768_PKBYTES)) {
            pr_warn("POOL: server KEM key changed between CHALLENGEs\n");
            return -EPROTO;
        }

        memcpy(c->kel + have, c->ch.chunk, c->ch.chunk_len);
        have += c->ch.chunk_len;
        if (have == kel_total)
            break;
        if (c->ch.chunk_len == 0)
            return -EPROTO;
        /* Ask for the rest at once: a CHALLENGE may be as long as its INIT */
        init_len = min_t(uint32_t, chal_fixed + (kel_total - have),
                         POOL_HS_BUF_SIZE);
        init_len = max_t(uint32_t, init_len, POOL_HS2_INIT_MIN);
    }
    if (have != kel_total)
        return -EPROTO;

    /* The KEL proves addr_S, and its current key certified S */
    if (pool_kel_verify(c->kel, have, &c->st) ||
        crypto_memneq(c->st.addr, c->ch.addr_s, POOL_ADDR_SIZE) ||
        c->ch.cert_sn != c->st.sn ||
        pool_hscert_verify(&c->st, c->ch.cert_sn, c->ch.s, c->ch.cert_sig)) {
        pr_warn("POOL: server identity does not verify\n");
        return -EACCES;
    }
    ret = pool_kel_floor(c->st.aid, c->st.sn, 0);
    if (ret) {
        pr_warn("POOL: server showed key event %llu, older than one seen before\n",
                c->st.sn);
        return ret;
    }

    /* The seal opens only for the holder of S: check before solving */
    ret = pool_hs_dh(c->k.e_priv, c->ch.s, c->k.es);
    if (!ret)
        ret = pool_hs2_th0(in.e_c, in.c, in.addr_c, init_ts, c->ch.s,
                           c->ch.addr_s, c->ch.cert_sn, c->ch.cert_sig,
                           c->ch.difficulty, c->ch.epoch, c->ch.client_ip,
                           service, c->ch.kem_pk, c->k.th0);
    if (!ret)
        ret = pool_hs2_seal_key(c->k.th0, c->k.es, c->k.k_seal);
    if (ret)
        return ret;
    if (pool_crypto_open(c->k.k_seal, c->k.th0, 32, c->ch.sealed,
                         POOL_HS2_SEALED_LEN, c->k.seed)) {
        pr_warn("POOL: CHALLENGE seal does not open\n");
        return -EACCES;
    }

    /*
     * Seal to the KEM key the server just proved. th0 already binds it, so
     * the seal opening above is what makes this ciphertext one the right
     * secret key can open: a server that swapped its KEM key between the
     * CHALLENGEs would have failed the consistency check in the loop.
     */
    if (!c->ch.kem_pk)
        return -EPROTO;
    ret = pool_pqc_encaps(c->ch.kem_pk, c->kem_ct, c->k.kem_ss);
    if (ret)
        return ret;

    /* Spec 13.8 (P11): difficulty 16 or more; 24 caps our work */
    if (c->ch.difficulty < POOL_HS2_DIFF_MIN ||
        c->ch.difficulty > POOL_HS2_DIFF_MAX)
        return -EPROTO;
    ret = pool_crypto_solve_puzzle(c->k.seed, c->ch.difficulty, &nonce);
    if (!ret)
        ret = pool_hs_dh(pool.node_privkey, c->ch.s, c->k.ss);
    if (!ret)
        ret = pool_hs2_th1(c->k.th0, c->k.seed, nonce, c->k.th1);
    if (!ret)
        ret = pool_hs2_client_proof(c->k.th1, c->k.es, c->k.ss, c->k.proof);
    if (ret)
        return ret;

    /* RESPONSE, with our KEL and certificate: we are a node */
    memset(&r, 0, sizeof(r));
    memcpy(r.e_c, in.e_c, 32);
    memcpy(r.c, in.c, 32);
    memcpy(r.addr_c, in.addr_c, POOL_ADDR_SIZE);
    r.ts = init_ts;
    r.epoch = c->ch.epoch;
    r.difficulty = c->ch.difficulty;
    r.service = service;
    r.nonce = nonce;
    memcpy(r.proof, c->k.proof, 32);
    r.cert_sn = c->me_sn;
    memcpy(r.cert_sig, c->me_cert, 64);
    r.kel_len = (uint16_t)c->me_kel_len;
    r.kel = c->me_kel;
    r.kem_ct = c->kem_ct;
    len = pool_hs2_resp_build(version, c->tx, POOL_HS_BUF_SIZE, &r);
    if (!len)
        return -EINVAL;
    ret = pool_hs_link_send(l, POOL_PKT_RESPONSE, version, c->tx, (int)len,
                            NULL);
    if (ret)
        return ret;

    /* ACK: E_s and the server's confirm; the header has the session id.
     * On IP 253 a CHALLENGE still arriving for a resent INIT is passed
     * over, as is anything that is not an ACK of the right shape. */
    for (;;) {
        ret = pool_hs_link_recv(l, &hdr, c->rx, POOL_HS_BUF_SIZE, &plen);
        if (ret) {
            pr_err("POOL: handshake completion failed: %d\n", ret);
            return ret;
        }
        if ((hdr.ver_type & 0x0F) == POOL_PKT_CLOSE) {
            ret = pool_hs_close_errno(c->rx, plen);
            pr_warn("POOL: server refused the RESPONSE (%d)\n", ret);
            return ret;
        }
        if ((hdr.ver_type & 0x0F) == POOL_PKT_ACK &&
            plen == POOL_HS2_ACK_LEN &&
            ((hdr.ver_type >> 4) & 0x0F) == version)
            break;
        if (!raw)
            return -EPROTO;
    }
    memcpy(sid, hdr.session_id, POOL_SESSION_ID_SIZE);

    ret = pool_hs2_th2(c->k.th1, c->k.proof, c->rx, sid, c->k.th2);
    if (!ret)
        ret = pool_hs_dh(c->k.e_priv, c->rx, c->k.ee);
    if (!ret)
        ret = pool_hs_dh(pool.node_privkey, c->rx, c->k.se);
    if (!ret)
        ret = pool_hs2_master(c->k.th2, c->k.es, c->k.ss, c->k.ee, c->k.se,
                              c->k.kem_ss, c->k.master);
    if (!ret)
        ret = pool_hs2_confirm(c->k.th2, c->k.master, c->k.confirm);
    if (ret)
        return ret;
    /* RT-C02: constant-time comparison of the server's confirm */
    if (crypto_memneq(c->k.confirm, c->rx + 32, 32)) {
        pr_warn("POOL: server confirm does not verify\n");
        return -EACCES;
    }

    pool_kel_floor(c->st.aid, c->st.sn, 1);

    sess = pool_session_alloc();
    if (!sess) {
        /* Outbound side: same distinction as the server path above. */
        return pool_session_alloc_refused() ? -EBUSY : -ENOSPC;
    }
    sess_idx = pool_hs_install(sess, l->sock, raw ? l->ip : NULL,
                               POOL_ROLE_INITIATOR, version, sid, &c->k,
                               c->rx, c->ch.addr_s, c->st.sn, service, 0,
                               own);
    l->sock = NULL;    /* the session owns it now, even on failure */
    if (sess_idx < 0)
        return sess_idx;

    pr_info("POOL: session %d established to %pI6c over %s\n",
            sess_idx, sess->peer_addr, raw ? "IP 253" : "TCP");
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "connect", 7);

    /* Initiate MTU discovery */
    pool_mtu_send_probe(sess);
    return sess_idx;
}

/*
 * Connect to a POOL node and prove both identities. See pool_internal.h.
 *
 * The transport is the caller's to choose (POOL_CONNECT_TCP, _RAW, both
 * for AUTO), or the module's transport_mode. AUTO tries IP 253 first and
 * falls back to TCP only when nothing at all answered there: a server
 * that answers on IP 253 and then refuses has refused, and is not asked
 * again over TCP.
 */
int pool_session_connect(const uint8_t peer_addr[16], uint8_t addr_family,
                         uint16_t port, uint8_t version, uint8_t flags,
                         const uint8_t expect_addr[POOL_ADDR_SIZE],
                         struct file *owner, kuid_t uid, bool persist)
{
    struct pool_hs_client *c;
    struct pool_hs_link l;
    struct pool_owner own = { .f = owner, .uid = uid, .persist = persist };
    bool any = flags & POOL_CONNECT_ANY_PEER;
    bool named = expect_addr && !pool_is_zero(expect_addr, POOL_ADDR_SIZE);
    bool answered = false;
    uint8_t mode;
    int ret;

    if (version != POOL_VERSION)
        return -EPROTONOSUPPORT;
    if (flags & ~POOL_CONNECT_FLAGS_ALL)
        return -EINVAL;
    /* The service: TCP dials it, and the handshake names it (IP 253 has
     * no ports of its own) */
    if (!port)
        port = POOL_LISTEN_PORT;
    /* A user at its session limit is told before a handshake is spent;
     * pool_hs_install checks again, under the lock. Both refusals warn
     * (rate-limited: a client in a reconnect loop must not fill dmesg),
     * so the operator can see why the connect was refused. */
    if (!persist) {
        mutex_lock(&pool.sessions_lock);
        ret = pool_session_count_uid(uid) >= POOL_USER_SESSIONS_MAX ?
              -EDQUOT : 0;
        mutex_unlock(&pool.sessions_lock);
        if (ret) {
            pr_warn_ratelimited("POOL: session limit reached (%d per user)\n",
                                POOL_USER_SESSIONS_MAX);
            return ret;
        }
    }
    /*
     * Mutual authentication has to know whom it authenticates. The server
     * always proves an identity; the caller says which one it wants, or
     * says that any proven identity will do and reads the one it got from
     * pool_session_info.peer_node_addr.
     */
    if (!named && !any)
        return -EDESTADDRREQ;
    if (named && pool_addr_check(expect_addr))
        return -EINVAL;

    switch (flags & (POOL_CONNECT_TCP | POOL_CONNECT_RAW)) {
    case POOL_CONNECT_TCP:
        mode = POOL_TRANSPORT_TCP;
        break;
    case POOL_CONNECT_RAW:
        mode = POOL_TRANSPORT_RAW;
        break;
    case POOL_CONNECT_TCP | POOL_CONNECT_RAW:
        mode = POOL_TRANSPORT_AUTO;
        break;
    default:
        mode = READ_ONCE(pool.transport_mode);
        break;
    }

    c = kvzalloc(sizeof(*c), GFP_KERNEL);
    if (!c)
        return -ENOMEM;

    if (mode != POOL_TRANSPORT_TCP) {
        ret = pool_hs_link_raw(&l, c, peer_addr, addr_family,
                               mode == POOL_TRANSPORT_AUTO ?
                               POOL_RAW_AUTO_WAIT_MS :
                               POOL_HS_INIT_WAIT_SEC * 1000);
        if (!ret)
            ret = pool_hs_client_run(c, &l, version, expect_addr, port,
                                     &own, &answered);
        pool_hs_link_close(&l);
        if (mode == POOL_TRANSPORT_RAW || ret >= 0 || answered)
            goto out;
        pr_info("POOL: no answer over IP 253 from %pI6c (%d), trying TCP\n",
                peer_addr, ret);
        memzero_explicit(c, sizeof(*c));
    }

    ret = pool_hs_link_tcp(&l, peer_addr, addr_family, port);
    if (!ret)
        ret = pool_hs_client_run(c, &l, version, expect_addr, port, &own,
                                 &answered);
    pool_hs_link_close(&l);
out:
    memzero_explicit(c, sizeof(*c));
    kvfree(c);
    return ret;
}

/* ---- Close ---- */

/*
 * Close the loopback peer of a session too, if it is still up.
 *
 * On the BDD loopback topology one connect makes two sessions in this
 * module: the client's and the one the module's own listener accepts. Only
 * the client's index ever reaches userspace — pool_session_accept's return
 * is dropped by pool_accept_work_fn — so closing the client's slot left the
 * accepted one holding a slot with nothing to free it. Two sessions in, one
 * out, and 64 slots ran out inside a handful of scenarios.
 *
 * The peer link is symmetric (pool_hs_install sets both directions), so
 * this finds the accepted side by the same pointer that relays its data.
 * sess_idx is taken first because pool_session_free clears the link.
 */
static void pool_session_close_peer(int peer_idx,
                                    const uint8_t sid[POOL_SESSION_ID_SIZE])
{
    struct pool_session *peer;
    bool same;

    if (peer_idx < 0 || peer_idx >= POOL_MAX_SESSIONS)
        return;
    peer = &pool.sessions[peer_idx];
    mutex_lock(&peer->lock);
    same = peer->active &&
           memcmp(peer->session_id, sid, POOL_SESSION_ID_SIZE) == 0;
    mutex_unlock(&peer->lock);
    if (!same)
        return;

    pool_session_close(peer);
}

void pool_session_close_sid(int idx, const uint8_t sid[POOL_SESSION_ID_SIZE])
{
    pool_session_close_peer(idx, sid);
}

/*
 * Everything this end sent has been acknowledged: on IP 253 by the ARQ,
 * on TCP by the stream (write_seq is the next byte to be written, snd_una
 * the first one the peer has not acknowledged). Read without the socket's
 * lock, so a hint for a close to wait on and nothing more. The caller
 * holds s->lock with the session live, which keeps the socket from being
 * released under it: pool_session_free runs under that lock.
 */
static bool pool_session_tx_idle(struct pool_session *s)
{
    struct sock *sk;

    if (s->transport == POOL_TRANSPORT_RAW)
        return pool_arq_idle(s);
    sk = s->sock ? s->sock->sk : NULL;
    if (!sk || sk->sk_protocol != IPPROTO_TCP)
        return true;
    return READ_ONCE(tcp_sk(sk)->snd_una) == READ_ONCE(tcp_sk(sk)->write_seq);
}

/* An owner's close waits, until the deadline at most, for what it sent to
 * have been acknowledged, so ending the session does not end the data.
 * On IP 253 the CLOSE would otherwise overtake it (datagrams do not keep
 * their order, and a session that ends takes its retransmissions with
 * it). On TCP, releasing a socket that holds unread input -- the peer's
 * heartbeats and acknowledgements, once the receiver has stopped -- sends
 * a reset and drops whatever was still queued to send. */
static void pool_session_drain(int idx, const uint8_t sid[POOL_SESSION_ID_SIZE],
                               unsigned long until)
{
    struct pool_session *s;

    if (idx < 0 || idx >= POOL_MAX_SESSIONS)
        return;
    s = &pool.sessions[idx];
    for (;;) {
        bool going;

        mutex_lock(&s->lock);
        going = s->active && !s->freeing &&
                !memcmp(s->session_id, sid, POOL_SESSION_ID_SIZE) &&
                pool_session_usable(s) && !pool_session_tx_idle(s);
        mutex_unlock(&s->lock);
        if (!going || !time_before(jiffies, until))
            return;
        msleep(10);
    }
}

void pool_session_close_owned(int idx, const uint8_t sid[POOL_SESSION_ID_SIZE])
{
    pool_session_drain(idx, sid, jiffies + msecs_to_jiffies(POOL_ARQ_LINGER_MS));
    pool_session_close_peer(idx, sid);
}

/* SESS-03: claim rx_thread atomically so concurrent close/reclaim callers
 * never invoke kthread_stop() twice on the same kthread. */
static void pool_session_stop_rx(struct pool_session *sess)
{
    struct task_struct *rx = xchg(&sess->rx_thread, NULL);

    if (!rx)
        return;

    if (sess->sock)
        kernel_sock_shutdown(sess->sock, SHUT_RDWR);
    kthread_stop(rx);
    put_task_struct(rx);
}

/*
 * SESS-05: send_lock is never taken under sess->lock, and sess->lock is
 * never taken under sessions_lock.
 *
 * pool_net_send_packet() writes the socket, so it blocks for as long as the
 * peer takes to read — and the buffer is bounded, so a peer that stops
 * reading parks the caller inside kernel_sendmsg indefinitely. Two threads
 * reach it from opposite sides of the same pair of locks:
 *
 *   pool_heartbeat_fn    sessions_lock -> send_lock   (pool_telemetry.c)
 *   pool_session_close   sess->lock    -> send_lock
 *
 * so an rx thread or the heartbeat thread holding send_lock on a stalled
 * socket makes every later CLOSE wait on a lock it cannot have, and every
 * later connect wait on sessions_lock behind it. POOL_IOC_CLOSE_SESS then
 * never returns: the BDD suite ran 660 s and the runner's own 10-minute
 * watchdog fired with closeSessionsOnDevice blocked in kthread_stop.
 *
 * The state test moves out from under the lock rather than the send moving
 * under it, because the two threads above are the ones that cannot be
 * reordered — the heartbeat sweep needs sessions_lock held across the whole
 * sweep (SESS-02) and pool_session_close is the caller that must not hold
 * sess->lock while it stops the receiver (SESS-03).
 */
void pool_session_close(struct pool_session *sess)
{
    int peer_idx = -1;
    uint8_t sid[POOL_SESSION_ID_SIZE];
    uint8_t established;

    mutex_lock(&sess->lock);
    if (!sess->active || sess->freeing) {
        mutex_unlock(&sess->lock);
        return;
    }
    if (sess->takeover) {
        /* An application's socket reads this slot: the session ends now,
         * the slot stays the application's until it closes the socket
         * (pool_session_close_takeover), so it never sees another
         * session's data. */
        established = pool_session_usable(sess);
        if (established)
            sess->state = POOL_STATE_CLOSING;
        if (sess->sock)
            kernel_sock_shutdown(sess->sock, SHUT_RDWR);
        mutex_unlock(&sess->lock);
        if (established) {
            pool_net_send_packet(sess, POOL_PKT_CLOSE, 0, 0, NULL, 0);
            pool_journal_add(POOL_JOURNAL_DISCONNECT, 0, 0, "close", 5);
        }
        pool_takeover_wake(sess);
        return;
    }
    sess->freeing = 1;
    peer_idx = sess->peer_sess_idx;
    memcpy(sid, sess->session_id, POOL_SESSION_ID_SIZE);
    /* Asked now, not after the receiver stops: its exit moves the state to
     * CLOSING, so the question asked afterwards was always "no", and on IP
     * 253 the peer never heard the session end. */
    established = pool_session_usable(sess);
    mutex_unlock(&sess->lock);

    pool_session_stop_rx(sess);

    /* SESS-05: no lock is held across the send. The receiver has already
     * been stopped, so nothing can move this session's state between the
     * test and the send, and pool_session_free() takes the lock itself. */
    if (established) {
        /* On IP 253 the CLOSE is the only end the peer sees: best effort,
         * and a lost one leaves the peer to POOL_RAW_IDLE_MS. On TCP the
         * receiver's shutdown has already ended the stream, which is the
         * peer's close, and a write after it would only fail. */
        if (sess->transport == POOL_TRANSPORT_RAW)
            pool_net_send_packet(sess, POOL_PKT_CLOSE, 0, 0, NULL, 0);
        pool_journal_add(POOL_JOURNAL_DISCONNECT, 0, 0, "close", 5);
    }

    mutex_lock(&sess->lock);
    pool_session_free(sess);
    mutex_unlock(&sess->lock);
    pool_session_close_peer(peer_idx, sid);
}

/* The application closed the socket that carried the session */
void pool_session_close_takeover(struct pool_session *sess, struct pool_tko *t)
{
    bool free_it;
    uint8_t established;

    mutex_lock(&sess->lock);
    free_it = sess->active && sess->takeover == t && !sess->freeing;
    if (free_it)
        sess->freeing = 1;
    established = free_it && pool_session_usable(sess);
    mutex_unlock(&sess->lock);

    /* SESS-05: the CLOSE packet goes out without sess->lock held, for the
     * reason given at pool_session_close(). */
    if (established) {
        pool_net_send_packet(sess, POOL_PKT_CLOSE, 0, 0, NULL, 0);
        pool_journal_add(POOL_JOURNAL_DISCONNECT, 0, 0, "close", 5);
    }

    if (free_it) {
        pool_session_stop_rx(sess);
        mutex_lock(&sess->lock);
        pool_session_free(sess);
        mutex_unlock(&sess->lock);
    }
}

/* ---- Ownership: POOL_IOC_ACCEPT, and who may drive a session ---- */

int pool_session_use(struct pool_session *sess, struct file *f, bool admin,
                     uint8_t sid[POOL_SESSION_ID_SIZE])
{
    int ret = 0;

    mutex_lock(&sess->lock);
    if (!sess->active || sess->freeing)
        ret = -ENOTCONN;
    else if (sess->takeover)
        ret = -EBUSY;          /* an application socket owns it */
    else if (!admin && READ_ONCE(sess->owner) != f)
        ret = -EACCES;         /* someone else's, or nobody's yet */
    else
        memcpy(sid, sess->session_id, POOL_SESSION_ID_SIZE);
    mutex_unlock(&sess->lock);
    return ret;
}

/* A session f may take, now taken by owner: its index, -EAGAIN for none,
 * or -EDQUOT. sessions_lock held. A non-admin takes only from the
 * listeners its own file opened; an admin from any, a stopped one's
 * included. */
static int pool_session_take_one(struct file *f, struct file *owner,
                                 bool admin, bool persist, kuid_t uid,
                                 uint16_t port)
{
    int i;

    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        struct pool_session *s = &pool.sessions[i];
        struct file *lowner = NULL;

        if (!s->active || !s->acceptable || s->freeing)
            continue;
        if (port && s->service_port != port)
            continue;
        if (!admin && (!pool_net_listener_live(s->listen_id, &lowner) ||
                       lowner != f))
            continue;
        if (!admin &&
            pool_session_count_uid(uid) >= POOL_USER_SESSIONS_MAX)
            return -EDQUOT;
        s->acceptable = 0;
        s->owner = owner;
        s->owner_uid = uid;
        s->owner_persist = persist;
        return i;
    }
    return -EAGAIN;
}

/* pool_main.c's poll: may f take a session now, and has it a listener */
__poll_t pool_session_accept_poll(struct file *f)
{
    struct pool_listener ls[POOL_MAX_LISTENERS];
    uint64_t ids[POOL_MAX_LISTENERS];
    int i, j, n = pool_net_listeners_copy(ls, POOL_MAX_LISTENERS), nids = 0;
    __poll_t mask = 0;

    for (i = 0; i < n; i++)
        if (ls[i].owner == f)
            ids[nids++] = ls[i].id;
    if (!nids)
        return EPOLLERR;
    mutex_lock(&pool.sessions_lock);
    for (i = 0; i < POOL_MAX_SESSIONS && !mask; i++) {
        const struct pool_session *s = &pool.sessions[i];

        if (!s->active || !s->acceptable || s->freeing)
            continue;
        for (j = 0; j < nids; j++)
            if (s->listen_id == ids[j])
                mask = EPOLLIN | EPOLLRDNORM;
    }
    mutex_unlock(&pool.sessions_lock);
    return mask;
}

int pool_session_take(struct file *f, struct file *owner, bool admin,
                      bool persist, kuid_t uid, uint16_t port,
                      unsigned int timeout_ms)
{
    unsigned long deadline = jiffies + msecs_to_jiffies(timeout_ms);
    int ret;

    /* A non-admin takes from its own listeners: say so at once when it
     * has none there, as accept() on a socket that is not listening does */
    if (!admin) {
        struct pool_listener ls[POOL_MAX_LISTENERS];
        int i, n = pool_net_listeners_copy(ls, POOL_MAX_LISTENERS);
        bool mine = false, other = false;

        for (i = 0; i < n; i++) {
            if (port && ls[i].port != port)
                continue;
            if (ls[i].owner == f)
                mine = true;
            else
                other = true;
        }
        if (!mine)
            return other ? -EACCES : -EINVAL;
    }

    for (;;) {
        int seq = atomic_read(&pool.accept_seq);
        long left;

        mutex_lock(&pool.sessions_lock);
        ret = pool_session_take_one(f, owner, admin, persist, uid, port);
        mutex_unlock(&pool.sessions_lock);
        if (ret != -EAGAIN)
            return ret;
        if (!timeout_ms)
            return -EAGAIN;
        left = (long)(deadline - jiffies);
        if (left <= 0)
            return -ETIMEDOUT;
        left = wait_event_interruptible_timeout(pool.accept_wait,
                   atomic_read(&pool.accept_seq) != seq, left);
        if (left < 0)
            return (int)left;
    }
}

/*
 * f is closed (pool_main.c's release). Its listeners stop first, so
 * nothing more is filed under them, and the sessions they accepted that
 * nobody took close; then every session f owned closes too, as a socket's
 * connection does, unless f was an admin's, whose sessions go on, orphaned
 * (only an admin may drive them), as every session did before sessions
 * had owners. The slot of a session that ended meanwhile may hold another
 * by the time it is closed here, so each is closed by its id.
 */
static void pool_session_close_unowned(struct file *f, const uint64_t *ids,
                                       int nids)
{
    struct pool_gone {
        int idx;
        uint8_t sid[POOL_SESSION_ID_SIZE];
    } *gone;
    unsigned long until;
    int n = 0, i, j;

    /* 1.3 KB, and a release cannot fail */
    gone = kmalloc_array(POOL_MAX_SESSIONS, sizeof(*gone),
                         GFP_KERNEL | __GFP_NOFAIL);
    mutex_lock(&pool.sessions_lock);
    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        struct pool_session *s = &pool.sessions[i];
        bool close_it = false;

        if (!s->active)
            continue;
        if (f && s->owner == f) {
            s->owner = NULL;
            close_it = !s->owner_persist;
        } else if (s->acceptable) {
            for (j = 0; j < nids; j++)
                if (s->listen_id == ids[j])
                    close_it = true;
            if (close_it)
                s->acceptable = 0;
        }
        if (close_it) {
            gone[n].idx = i;
            memcpy(gone[n].sid, s->session_id, POOL_SESSION_ID_SIZE);
            n++;
        }
    }
    mutex_unlock(&pool.sessions_lock);

    /* one deadline for them all: a file that owned many does not wait
     * for each in turn */
    until = jiffies + msecs_to_jiffies(POOL_ARQ_LINGER_MS);
    for (i = 0; i < n; i++) {
        pool_session_drain(gone[i].idx, gone[i].sid, until);
        pool_session_close_peer(gone[i].idx, gone[i].sid);
    }
    kfree(gone);
}

void pool_session_release_file(struct file *f)
{
    uint64_t ids[POOL_MAX_LISTENERS];
    int nids = pool_net_unlisten_file(f, ids);

    pool_session_close_unowned(f, ids, nids);
}

int pool_session_unlisten(uint16_t port, struct file *f, bool admin)
{
    uint64_t id = 0;
    int ret = pool_net_unlisten_port(port, f, admin, &id);

    if (!ret) {
        pool_session_close_unowned(NULL, &id, 1);
        /* a descriptor polling the listener sees it go (POLLERR) */
        wake_up_interruptible_all(&pool.accept_wait);
    }
    return ret;
}

/* ---- Rekey (spec 13.6, P06) ----
 *
 * REKEY payloads, sealed like every other session packet:
 *
 *   REQUEST  be64 epoch || 0x01 || pub_a                  (41 bytes)
 *   ANSWER   be64 epoch || 0x02 || pub_b || pub_a         (73 bytes)
 *
 * epoch is rekey_epoch + 1, the epoch the exchange moves the session to;
 * a REKEY naming any other epoch is stale and ignored. The ANSWER echoes
 * the request's key, so it can only complete the request it answers.
 *
 * Neither end changes the key it receives with until the peer is heard
 * under the new one, so no packet is ever sealed under a key the other end
 * cannot yet open:
 *
 *   requester   on ANSWER: derive, seal under the new key at once, and
 *               accept the peer's next key beside its current one
 *   answerer    on REQUEST: derive, keep sealing under the current key,
 *               send the ANSWER under it, accept the requester's next key
 *               beside the current one; seal under the new key from the
 *               first packet the requester sends under its new key
 *
 * Simultaneous requests: the initiator's wins. The responder answers it
 * with the key pair of its own request; the initiator ignores the
 * responder's request while its own is outstanding.
 */
#define POOL_REKEY_REQUEST      0x01
#define POOL_REKEY_ANSWER       0x02
#define POOL_REKEY_REQUEST_LEN  (8 + 1 + POOL_KEY_SIZE)
#define POOL_REKEY_ANSWER_LEN   (8 + 1 + 2 * POOL_KEY_SIZE)
/* A request nobody answered is given up after this; the session goes on
 * under the keys it has and the next trigger tries again */
#define POOL_REKEY_GIVEUP_MS    30000

int pool_session_install_keys(struct pool_session *sess,
                              const uint8_t peer_pub[POOL_KEY_SIZE],
                              int switch_tx_now)
{
    uint8_t dh[POOL_KEY_SIZE];
    int ret;

    /*
     * SESS-04: both halves of a rekey install the next epoch's keys here,
     * so the requester and the answerer cannot drift apart.
     *
     * The new chain secret is HKDF(this epoch's secret, X25519 of our
     * rekey key with the peer's), and pool_crypto_stage_next() expands it
     * into the two traffic keys of the next epoch, as the handshake's
     * master secret was expanded (pool_crypto_derive_keys()). The new
     * receiving key gets an empty anti-replay window of its own (L1-02):
     * its sequence space starts at a fresh random point, below or above
     * the old one, and the old key keeps its own window for the packets
     * still in flight under it (RT-K05's rule on this engine).
     *
     * crypto_lock is taken over the install: the send and receive paths
     * read the keys and the windows under the same lock, and the AEAD is
     * keyed per operation under it (pool_crypto_packet_op).
     */
    mutex_lock(&sess->crypto_lock);
    ret = pool_crypto_ecdh(sess->rekey_priv, peer_pub, dh);
    if (!ret)
        ret = pool_crypto_rekey_secret(sess->crypto.shared_secret, dh,
                                       sess->crypto.next_secret);
    if (!ret)
        ret = pool_crypto_stage_next(&sess->crypto, switch_tx_now);
    if (!ret) {
        sess->expected_remote_seq = 0;
        /* T2: a new random sequence start; resync the shadow counter
         * (RT-S02). The answerer's start waits in tx_next and is resynced
         * when it is adopted (pool_session_rekey_settled). */
        if (switch_tx_now)
            sess->shadow_local_seq = sess->crypto.local_seq;
        /* SESS-04: the exchange is half done until the peer is heard
         * under the new keys */
        sess->state = POOL_STATE_REKEYING;
    } else {
        memzero_explicit(sess->crypto.next_secret, POOL_KEY_SIZE);
    }
    mutex_unlock(&sess->crypto_lock);
    memzero_explicit(dh, sizeof(dh));
    return ret;
}

/* SESS-04: the peer sends under the new keys, so the rekey has settled.
 * Called by the receive path for the first packet that opened under the
 * next epoch's receiving key. */
void pool_session_rekey_settled(struct pool_session *sess)
{
    int tx_changed;

    if (sess->state != POOL_STATE_REKEYING)
        return;
    mutex_lock(&sess->crypto_lock);
    tx_changed = pool_crypto_rx_promote(&sess->crypto);
    if (tx_changed)
        sess->shadow_local_seq = sess->crypto.local_seq;
    mutex_unlock(&sess->crypto_lock);

    sess->rekey_epoch++;
    sess->rekey_state = POOL_REKEY_NONE;
    memzero_explicit(sess->rekey_priv, sizeof(sess->rekey_priv));
    memzero_explicit(sess->rekey_pub, sizeof(sess->rekey_pub));
    sess->state = POOL_STATE_ESTABLISHED;
    sess->telemetry.rekey_count++;
    pr_info("POOL: session %d: rekey settled (epoch %llu)\n",
            (int)(sess - pool.sessions), sess->rekey_epoch);
    pool_journal_add(POOL_JOURNAL_REKEY, 0, 0, "settled", 7);

    /* The answerer has just started sealing under the new key: tell the
     * requester at once, rather than when it next has data, so that its
     * side settles too and the old receiving key goes. */
    if (tx_changed)
        pool_net_send_packet(sess, POOL_PKT_ACK, 0, 0, NULL, 0);
}

static int pool_session_rekey_start(struct pool_session *sess);

/* rx thread: start a rekey that was asked for, retire what one left behind */
static void pool_session_rekey_timers(struct pool_session *sess)
{
    if (READ_ONCE(sess->rekey_wanted)) {
        WRITE_ONCE(sess->rekey_wanted, 0);
        if (sess->state == POOL_STATE_ESTABLISHED &&
            sess->rekey_state == POOL_REKEY_NONE)
            pool_session_rekey_start(sess);
    }

    mutex_lock(&sess->crypto_lock);
    pool_crypto_rx_expire(&sess->crypto);
    mutex_unlock(&sess->crypto_lock);

    /* Only the requester gives up: once an answer is out, the requester
     * may switch at any moment, and the answerer must still be able to
     * open what it sends. */
    if (sess->rekey_state == POOL_REKEY_REQUESTED &&
        ktime_get_ns() - sess->rekey_started_ns >
        (uint64_t)POOL_REKEY_GIVEUP_MS * NSEC_PER_MSEC) {
        pr_warn_ratelimited("POOL: session %d: rekey unanswered, keeping the current keys\n",
                            (int)(sess - pool.sessions));
        sess->rekey_state = POOL_REKEY_NONE;
        memzero_explicit(sess->rekey_priv, sizeof(sess->rekey_priv));
        memzero_explicit(sess->rekey_pub, sizeof(sess->rekey_pub));
        if (sess->state == POOL_STATE_REKEYING)
            sess->state = POOL_STATE_ESTABLISHED;
    }
}

static int pool_session_send_answer(struct pool_session *sess,
                                    const uint8_t pub_a[POOL_KEY_SIZE])
{
    uint8_t ans[POOL_REKEY_ANSWER_LEN];

    put_unaligned_be64(sess->rekey_epoch + 1, ans);
    ans[8] = POOL_REKEY_ANSWER;
    memcpy(ans + 9, sess->rekey_pub, POOL_KEY_SIZE);
    memcpy(ans + 9 + POOL_KEY_SIZE, pub_a, POOL_KEY_SIZE);
    return pool_net_send_packet(sess, POOL_PKT_REKEY, 0, 0, ans, sizeof(ans));
}

/* rx thread: a REKEY arrived (pool_session_deliver) */
static void pool_session_on_rekey(struct pool_session *sess,
                                  const uint8_t *p, int plen)
{
    uint64_t epoch;
    int ret;

    if (plen < 9)
        return;
    epoch = get_unaligned_be64(p);
    /* P06: only the next epoch; anything else is stale or invented */
    if (epoch != sess->rekey_epoch + 1) {
        pr_debug("POOL: REKEY for epoch %llu ignored (at %llu)\n",
                 epoch, sess->rekey_epoch);
        return;
    }

    if (p[8] == POOL_REKEY_REQUEST && plen == POOL_REKEY_REQUEST_LEN) {
        const uint8_t *pub_a = p + 9;

        if (sess->rekey_state == POOL_REKEY_REQUESTED &&
            sess->role == POOL_ROLE_INITIATOR) {
            /* Both ends asked at once: ours stands, the peer answers it */
            pr_debug("POOL: simultaneous rekey, the initiator's stands\n");
            return;
        }
        if (sess->rekey_state == POOL_REKEY_SWITCHED)
            return;   /* we already seal under the next epoch's key */
        /* The responder's own request, if any, yields: its key pair
         * answers the initiator's. Otherwise a fresh pair. A repeated or
         * replacing request on an ANSWERED session is answered again, from
         * the same pair, against the key it now names. */
        if (sess->rekey_state == POOL_REKEY_NONE) {
            /* RT-C06: a rejected health test leaves the session on its
             * current keys; the peer gives up on the request */
            ret = pool_crypto_gen_keypair(sess->rekey_priv, sess->rekey_pub);
            if (ret) {
                pr_warn("POOL: rekey keygen failed (%d)\n", ret);
                return;
            }
        }
        ret = pool_session_install_keys(sess, pub_a, 0);
        if (ret) {
            pr_warn("POOL: rekey install failed (%d)\n", ret);
            return;
        }
        sess->rekey_state = POOL_REKEY_ANSWERED;
        ret = pool_session_send_answer(sess, pub_a);
        if (ret)
            pr_warn_ratelimited("POOL: rekey answer not sent (%d)\n", ret);
        pool_journal_add(POOL_JOURNAL_REKEY, 0, 0, "answer", 6);
        return;
    }

    if (p[8] == POOL_REKEY_ANSWER && plen == POOL_REKEY_ANSWER_LEN) {
        const uint8_t *pub_b = p + 9;

        /* Only the answer to the request still outstanding */
        if (sess->rekey_state != POOL_REKEY_REQUESTED ||
            crypto_memneq(p + 9 + POOL_KEY_SIZE, sess->rekey_pub,
                          POOL_KEY_SIZE))
            return;
        ret = pool_session_install_keys(sess, pub_b, 1);
        if (ret) {
            pr_warn("POOL: rekey install failed (%d)\n", ret);
            return;
        }
        sess->rekey_state = POOL_REKEY_SWITCHED;
        /* The first packet under the new key is what moves the answerer:
         * send one now rather than whenever the application next does */
        pool_net_send_packet(sess, POOL_PKT_ACK, 0, 0, NULL, 0);
        return;
    }
}

/* rx thread: send our request. All of a session's rekey state is the rx
 * thread's: pool_session_rekey() only asks for one. */
static int pool_session_rekey_start(struct pool_session *sess)
{
    uint8_t rp[POOL_REKEY_REQUEST_LEN];
    uint64_t epoch;
    int ret;

    if (sess->state != POOL_STATE_ESTABLISHED ||
        sess->rekey_state != POOL_REKEY_NONE)
        return -EINVAL;

    /* The next epoch for this session (P06): strictly increasing, and the
     * receive side refuses anything else */
    epoch = sess->rekey_epoch + 1;

    /* RT-C06: a rejected health test leaves the keys as they are and
     * retries at the next trigger */
    ret = pool_crypto_gen_keypair(sess->rekey_priv, sess->rekey_pub);
    if (ret) {
        pr_warn("POOL: rekey keygen failed (%d)\n", ret);
        return ret;
    }

    /* The request is outstanding before it is on the wire: the answer can
     * arrive on the rx thread before pool_net_send_packet() returns. */
    sess->rekey_state = POOL_REKEY_REQUESTED;
    sess->rekey_started_ns = ktime_get_ns();
    sess->state = pool_state_transition(POOL_STATE_ESTABLISHED,
                                        POOL_PKT_REKEY);

    put_unaligned_be64(epoch, rp);
    rp[8] = POOL_REKEY_REQUEST;
    memcpy(rp + 9, sess->rekey_pub, POOL_KEY_SIZE);
    ret = pool_net_send_packet(sess, POOL_PKT_REKEY, 0, 0, rp, sizeof(rp));
    if (ret) {
        sess->rekey_state = POOL_REKEY_NONE;
        memzero_explicit(sess->rekey_priv, sizeof(sess->rekey_priv));
        memzero_explicit(sess->rekey_pub, sizeof(sess->rekey_pub));
        if (sess->state == POOL_STATE_REKEYING)
            sess->state = POOL_STATE_ESTABLISHED;
        return ret;
    }

    /* C04: the trigger is reset by the request, not by its completion, so
     * the heartbeat does not ask again every beat while this one runs */
    sess->crypto.last_rekey_jiffies = jiffies;
    pr_info("POOL: rekey requested (epoch %llu)\n", epoch);
    pool_journal_add(POOL_JOURNAL_REKEY, 0, 0, "initiate", 8);
    return 0;
}

/*
 * Ask for a rekey (the heartbeat's C04 trigger). Only an established
 * session starts one; its rx thread sends the request within a second,
 * and a rekey already under way absorbs the ask.
 */
int pool_session_rekey(struct pool_session *sess)
{
    if (!sess->active || sess->state != POOL_STATE_ESTABLISHED)
        return -EINVAL;
    WRITE_ONCE(sess->rekey_wanted, 1);
    pool_net_raw_kick(sess);
    return 0;
}

bool pool_session_usable(const struct pool_session *sess)
{
    uint8_t st = READ_ONCE(sess->state);

    return READ_ONCE(sess->active) &&
           (st == POOL_STATE_ESTABLISHED || st == POOL_STATE_REKEYING);
}
