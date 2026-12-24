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

#include <linux/kthread.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/random.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/mm.h>
#include <linux/atomic.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/timekeeping.h>
#include <linux/workqueue.h>
#include <linux/unaligned.h>
#include <crypto/algapi.h>

#include "pool_internal.h"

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
                memset(&pool.sessions[i].rx_replay, 0,
                       sizeof(pool.sessions[i].rx_replay));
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
    sess->peer_closed = 0;
    sess->peer_sess_idx = -1;
    sess->freeing = 0;
    sess->active = 0;
    sess->state = POOL_STATE_IDLE;
    wake_up_interruptible(&sess->rx_wait);
    sess->transport = POOL_TRANSPORT_TCP;  /* default, overridden for raw */
    /* No session and no version: pool_hs_install pins it, and a slot handed
     * out again must not inherit the version its last tenant negotiated. */
    sess->version = POOL_VERSION;
    sess->bytes_sent = 0;
    sess->bytes_recv = 0;
    sess->packets_sent = 0;
    sess->packets_recv = 0;
    sess->expected_remote_seq = 0;
    sess->packets_lost = 0;
    sess->tput_ns = 0;
    sess->tput_bytes = 0;
    /* N02/L1-02: the slot goes back with an empty anti-replay window */
    memset(&sess->rx_replay, 0, sizeof(sess->rx_replay));
    memset(&sess->telemetry, 0, sizeof(sess->telemetry));
    /* Round-5: the slot's own compromise flags and counters go with it,
     * so a reused slot never inherits the last tenant's state. */
    sess->crypto_compromised = 0;
    sess->frag_enospc_count = 0;
    sess->rekey_epoch = 0;
    /* A reused slot must not inherit the last tenant's pending challenge:
     * the telemetry thread sends it only when the flag is clear, and the
     * rx thread would verify a response against a nonce from a dead
     * session. Wipe the nonce as well, not just the flag. */
    sess->integrity_challenge_pending = 0;
    memzero_explicit(sess->integrity_challenge,
                     sizeof(sess->integrity_challenge));
    sess->last_integrity_challenge = 0;
    pool_mtu_init_session(sess);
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

static int pool_rx_thread_fn(void *data)
{
    struct pool_session *sess = data;
    struct pool_header hdr;
    uint8_t *payload;
    int plen;
    int ret;
    uint8_t pkt_type;
    uint8_t integrity_resp[16 + POOL_TAG_SIZE];
    int int_resp_len = 0;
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
        if (ret < 0) {
            if (rx_timed_out) {
                /* A read timeout is not an error, and it is not a reason to
                 * give up on the session either. It is the tick that lets
                 * the expiry pass below run while the peer is silent, which
                 * is the whole point of the SO_RCVTIMEO set when this
                 * session was established. */
                goto expire;
            }
            /* L1-05 / P13: a packet of another version is refused with
             * CLOSE VERSION_MISMATCH rather than a closed session. */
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

        pkt_type = hdr.ver_type & 0x0F;

        /* RT-S05 / Clean Architecture: validate the packet against the
         * state-machine Entity before dispatching. An invalid packet for
         * the current state is dropped without touching session state. */
        if (!pool_state_valid_pkt(sess->state, pkt_type)) {
            pr_warn_ratelimited("POOL: pkt type %u invalid in state %u\n",
                                pkt_type, sess->state);
            continue;
        }

        /* SESS-04: any packet from the peer proves it is sending under the
         * new keys, so the rekey has settled */
        pool_session_rekey_settled(sess);

        /* Round-5 M4: the send path flags a session whose own counters or
         * crypto checks diverge (pool_net.c). End this session; the
         * module-global flag is not touched, so other sessions and new
         * sessions are unaffected. */
        if (READ_ONCE(sess->crypto_compromised)) {
            pr_crit("POOL: session %d: integrity compromised, closing it\n",
                    (int)(sess - pool.sessions));
            pool_rx_fatal(sess, "session-compromised");
            break;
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
            /* Update peer telemetry */
            if (plen >= POOL_TELEMETRY_WIRE_LEN) {
                struct pool_telemetry t;
                pool_telemetry_decode(payload, &t);
                sess->telemetry.rtt_ns = t.rtt_ns;
                sess->telemetry.jitter_ns = t.jitter_ns;
                sess->telemetry.loss_rate_ppm = t.loss_rate_ppm;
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
        case POOL_PKT_REKEY: {
            /* The peer's half of a rekey has arrived. Its public key is
             * the new remote half; deriving from it alone would pair it
             * with the key this end generated for the PREVIOUS rekey, so
             * the half we owe is generated and sent first (SESS-04).
             *
             * Round-5 H2 (spec 13.6 / P06): the payload is now
             * be64(epoch) || 32-byte pubkey. The epoch is the peer's
             * monotonically increasing rekey counter; a REKEY with an
             * equal or older epoch is a replay (or a peer that rolled
             * back) and is ignored rather than installed, so a recorded
             * old REKEY cannot force the session onto keys it cannot
             * settle.
             *
             * If our own rekey is still outstanding the session is in
             * POOL_STATE_REKEYING and this packet is our answer: the keys
             * it carries are the ones we asked for. Otherwise it starts a
             * new rekey and we owe the peer our own. */
            if (plen == sizeof(uint64_t) + POOL_KEY_SIZE) {
                uint64_t epoch;
                const uint8_t *pub;
                int answered = sess->state == POOL_STATE_REKEYING;

                /* payload is an offset into the decrypted receive buffer,
                 * so its 8-byte alignment is not guaranteed; read the
                 * epoch unaligned (the sender wrote cpu_to_be64 into a
                 * kmalloc'd buffer). */
                epoch = get_unaligned_be64(payload);
                pub = payload + sizeof(uint64_t);

                if (epoch <= sess->rekey_epoch) {
                    pr_warn("POOL: stale REKEY epoch %llu (last %llu) "
                            "ignored\n", epoch, sess->rekey_epoch);
                    break;
                }
                sess->rekey_epoch = epoch;
                memcpy(sess->crypto.remote_pubkey, pub, POOL_KEY_SIZE);
                ret = pool_session_install_keys(sess);
                if (ret) {
                    pr_warn("POOL: rekey derivation failed (%d)\n", ret);
                    pool_journal_add(POOL_JOURNAL_ERROR, 0, 0,
                                     "rekey-derive", 12);
                    break;
                }
                if (answered) {
                    pr_info("POOL: rekey completed (initiated by peer)\n");
                    pool_journal_add(POOL_JOURNAL_REKEY, 0, 0, "peer", 4);
                    break;
                }
                /* Answer with our own half, under the next epoch (P06):
                 * the peer accepted this one, so it owes us an answer at
                 * epoch+1. */
                {
                    uint8_t rp[8 + POOL_KEY_SIZE];
                    uint64_t ans_epoch = epoch + 1;

                    put_unaligned_be64(ans_epoch, rp);
                    memcpy(rp + 8, sess->crypto.local_pubkey, POOL_KEY_SIZE);
                    ret = pool_net_send_packet(sess, POOL_PKT_REKEY, 0, 0,
                                               rp, sizeof(rp));
                }
                if (ret) {
                    /* The peer rekeys again on its own trigger; the
                     * keys stay usable in the meantime. */
                    pr_warn("POOL: could not answer rekey (%d)\n", ret);
                    break;
                }
                sess->rekey_epoch = epoch + 1;
                sess->telemetry.rekey_count++;
                pr_info("POOL: rekey completed (initiated by peer)\n");
                pool_journal_add(POOL_JOURNAL_REKEY, 0, 0, "peer", 4);
            }
            break;
        }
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

        case POOL_PKT_INTEGRITY: {
            /*
             * T2/T4: Peer crypto challenge-response (RT-C02, RT-C04).
             * If we receive a 16-byte challenge, encrypt it with session
             * key and return it. If we receive a 32-byte response (16
             * nonce + 16 tag), verify against our pending challenge.
             *
             * The response is one packet inside another: pool_net_send_packet
             * encrypts the 32 bytes we hand it under the seq it stamps on
             * the header, and pool_net_recv_packet decrypts that outer
             * layer before we get here — so `payload` is the *inner*
             * ciphertext, and the inner nonce has to match the seq the
             * response will travel under. The AEAD nonce is
             * hmac_key || seq and nothing else (pool_crypto.c C01).
             *
             * pool_crypto_next_seq() increments before returning, so the
             * send stamps local_seq + 1. Seeding the inner encryption
             * with bare local_seq — one lower — built a different nonce
             * at each end.
             *
             * send_lock is held across both, not just the encryption:
             * pool_credit_heartbeat and the peer's own INTEGRITY challenge
             * send on this session from the heartbeat thread, and either
             * could take the seq in between, leaving the response stamped
             * one higher than the nonce it was sealed under.
             */
            if (plen == 16) {
                /* Incoming challenge: encrypt the nonce and return it.
                 * pool_net_send_packet_locked picks the sequence number AND
                 * seals the payload in one step, so sealing first under
                 * local_seq + 1 is exactly the (seq, key, nonce) the
                 * outgoing header will carry — no second use of the pair
                 * that pool_crypto_next_seq just handed out (C01).
                 *
                 * send_lock is held across both, not just the encryption:
                 * pool_credit_heartbeat and the peer's own INTEGRITY challenge
                 * send on this session from the heartbeat thread, and either
                 * could take the seq in between, leaving the response stamped
                 * one higher than the nonce it was sealed under. */
                mutex_lock(&sess->send_lock);
                mutex_lock(&sess->crypto_lock);
                ret = pool_crypto_encrypt(&sess->crypto, payload, 16,
                                          integrity_resp, &int_resp_len,
                                          sess->crypto.local_seq + 1);
                mutex_unlock(&sess->crypto_lock);
                if (!ret)
                    pool_net_send_packet_locked(sess, POOL_PKT_INTEGRITY,
                                                POOL_FLAG_REQUIRE_ACK, 0,
                                                integrity_resp,
                                                int_resp_len);
                mutex_unlock(&sess->send_lock);
            } else if (plen > 16 + POOL_TAG_SIZE &&
                       sess->integrity_challenge_pending) {
                /*
                 * Incoming response: verify against our pending challenge.
                 * pool_net_recv_packet stripped the *outer* layer, so
                 * payload is the responder's inner ciphertext — it sealed
                 * our 16-byte nonce, which is why the packet is 32 bytes
                 * and not 16. Open that inner layer before comparing,
                 * under the same sequence number it was sealed with.
                 * Comparing the ciphertext against the nonce could never
                 * match, so every challenge failed and T8 then refused
                 * every session for the life of the module.
                 *
                 * The bound is plen == 16 + POOL_TAG_SIZE, not merely
                 * "> 16": pool_crypto_decrypt() writes
                 * cipher_len - POOL_TAG_SIZE bytes into `decrypted`
                 * before the caller can look at dec_len (pool_crypto.c),
                 * and plen is peer-controlled up to 65535. A 16 K-byte
                 * INTEGRITY packet therefore overflowed this 16-byte
                 * stack array by 16 KB — past the frame and into the next
                 * one, with no canary to catch it, because
                 * -fstack-protector only instruments frames that have
                 * arrays the compiler saw being written past. Anything
                 * larger than the response we could have sent is a
                 * protocol error now, and says so.
                 */
                uint8_t decrypted[16];
                int dec_len = 0;
                int rc;

                if (plen != 16 + POOL_TAG_SIZE) {
                    pr_crit("POOL: peer integrity response is %d bytes, "
                            "want %d — crypto behavior mismatch\n",
                            plen, 16 + (int)POOL_TAG_SIZE);
                    sess->integrity_challenge_pending = 0;
                    /*
                     * Round-5 M4: the mismatch is the PEER's, so it is
                     * scoped to this session. Latching the module-global
                     * flag here let one bad peer refuse every new session
                     * node-wide for the life of the module; the rx thread
                     * sees the session flag and ends this session.
                     */
                    sess->crypto_compromised = 1;
                    break;
                }

                mutex_lock(&sess->crypto_lock);
                rc = pool_crypto_decrypt(&sess->crypto,
                                         payload, plen,
                                         decrypted, &dec_len,
                                         be64_to_cpu(hdr.seq));
                mutex_unlock(&sess->crypto_lock);
                sess->integrity_challenge_pending = 0;
                if (rc || dec_len != 16 ||
                    crypto_memneq(decrypted, sess->integrity_challenge, 16)) {
                    pr_crit("POOL: peer integrity challenge failed — "
                            "crypto behavior mismatch (rc=%d, plen=%d, "
                            "dec=%d, wire_seq=%llu)\n",
                            rc, plen, dec_len,
                            (unsigned long long)be64_to_cpu(hdr.seq));
                    /* Round-5 M4: session-scoped, not module-global. */
                    sess->crypto_compromised = 1;
                }
            }
            break;
        }

        default:
            pr_debug("POOL: unhandled packet type %d\n", pkt_type);
        }

        if (sess->state == POOL_STATE_CLOSING)
            break;

        /* Expire stale fragment reassembly buffers. POOL_FRAG_TIMEOUT_MS is
         * the bound this pass and the RX socket's SO_RCVTIMEO are both set
         * from, so the two cannot drift apart and leave a slot outliving the
         * timeout the feature file asserts.
         *
         * Reached both after a packet and after a read timeout. */
expire:
        pool_frag_sweep(sess);
        if (rx_timed_out)
            msleep(POOL_RX_IDLE_POLL_MS);

        /* MTU probe timeout and periodic re-probing */
        pool_mtu_probe_timeout(sess);
        if (!sess->mtu_probing && sess->mtu_last_probe > 0) {
            uint64_t now = ktime_get_ns();
            if (now - sess->mtu_last_probe > 60ULL * 1000000000ULL)
                pool_mtu_send_probe(sess);
        }

        /* Check config rollback deadlines */
        pool_config_check_deadline(sess);
    }

    sess->state = POOL_STATE_CLOSING;
    if (sess->sock)
        kernel_sock_shutdown(sess->sock, SHUT_RDWR);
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
    /* v3 only: the ML-KEM-768 shared secret, which joins es/ss/ee/se in
     * pool_hs2_master().  NULL for a v2 handshake, and the length of the
     * ikm is what tells the two forms apart.  Cleared by the memzero in
     * pool_hs_keys_free() like every other secret here. */
    uint8_t kem_ss[POOL_MLKEM768_SSBYTES];
    int     kem_used;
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
    }
out:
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
    default:
        return -ECONNRESET;
    }
}

/* Sockets of in-flight server handshakes, so stopping the listener can
 * shut them and unblock their workers. */
static int pool_hs_track(struct socket *sock)
{
    int i, ret = -EBUSY;

    mutex_lock(&pool.hs_socks_lock);
    for (i = 0; i < POOL_HS_MAX_INFLIGHT; i++) {
        if (!pool.hs_socks[i]) {
            pool.hs_socks[i] = sock;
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

void pool_session_hs_abort_all(void)
{
    int i;

    mutex_lock(&pool.hs_socks_lock);
    for (i = 0; i < POOL_HS_MAX_INFLIGHT; i++)
        if (pool.hs_socks[i])
            kernel_sock_shutdown(pool.hs_socks[i], SHUT_RDWR);
    mutex_unlock(&pool.hs_socks_lock);
}

/* ---- session install (both sides) ---- */

/*
 * Turn a finished handshake into an ESTABLISHED session. Takes ownership
 * of sock: on failure the session is freed and the socket released.
 */
static int pool_hs_install(struct pool_session *sess, struct socket *sock,
                           uint8_t version,
                           const uint8_t sid[POOL_SESSION_ID_SIZE],
                           const struct pool_hs_keys *k,
                           const uint8_t remote_pub[32],
                           const uint8_t peer_node_addr[POOL_ADDR_SIZE],
                           uint64_t peer_kel_sn)
{
    int sess_idx = sess - pool.sessions;
    uint8_t st;
    int ret;

    sess->sock = sock;
    sess->takeover = pool_takeover_of(sock);   /* any-port: NULL otherwise */
    sess->transport = POOL_TRANSPORT_TCP;
    /* The version the handshake ran at, fixed for the life of the session:
     * every packet this session sends carries it and every packet it
     * receives is checked against it. */
    sess->version = version;

    ret = pool_crypto_init_session(&sess->crypto);
    if (ret)
        goto fail;

    /* The ephemeral pair stays for REKEY, which runs ECDH on it */
    memcpy(sess->crypto.local_privkey, k->e_priv, POOL_KEY_SIZE);
    memcpy(sess->crypto.local_pubkey, k->e_pub, POOL_KEY_SIZE);
    memcpy(sess->crypto.remote_pubkey, remote_pub, POOL_KEY_SIZE);
    memcpy(sess->crypto.shared_secret, k->master, POOL_KEY_SIZE);

    ret = pool_crypto_derive_keys(&sess->crypto);
    if (ret)
        goto fail;
    ret = crypto_aead_setkey(sess->crypto.aead, sess->crypto.session_key,
                             POOL_KEY_SIZE);
    if (ret)
        goto fail;
    ret = crypto_shash_setkey(sess->crypto.hmac, sess->crypto.hmac_key,
                              POOL_KEY_SIZE);
    if (ret)
        goto fail;
    /* T2: derive_keys picked a random first sequence number; the shadow
     * counter starts from the same value (RT-S02). N02/L1-02: the
     * anti-replay window starts empty with it. */
    sess->shadow_local_seq = sess->crypto.local_seq;
    sess->expected_remote_seq = 0;
    memset(&sess->rx_replay, 0, sizeof(sess->rx_replay));

    memcpy(sess->session_id, sid, POOL_SESSION_ID_SIZE);
    memcpy(sess->peer_node_addr, peer_node_addr, POOL_ADDR_SIZE);
    sess->peer_kel_sn = peer_kel_sn;
    ret = pool_net_peer_ip(sock, sess->peer_addr, &sess->peer_port,
                           &sess->addr_family);
    if (ret)
        goto fail;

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
    {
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

    return sess_idx;

fail:
    pool_session_free(sess);
    return ret;
}

/* ---- server: one accepted socket ---- */

static int pool_hs_on_init(struct socket *sock, const struct pool_header *hdr,
                           uint8_t *rx, int plen, const uint8_t ip[16],
                           uint8_t *tx, struct pool_hs_keys *k,
                           uint8_t version)
{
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

    if (!pool_hs_take_token()) {
        pr_warn_ratelimited("POOL: CHALLENGE rate limit reached\n");
        pool_hs_send_close(sock, POOL_ERR_OVERLOAD);
        return -EBUSY;
    }

    /*
     * The v3 CHALLENGE introduces a second public key beside the X25519
     * static, so it is 1184 bytes longer and the amplification bound below
     * moves with it.  pool.c is the other half of that: a v3 client opens
     * its INITs 1184 bytes longer for the same reason.
     */
    chal_fixed = pool_hs2_is_pq(version) ? POOL_HS2_CHAL_FIXED_V3
                                         : POOL_HS2_CHAL_FIXED;
    if ((uint32_t)plen < chal_fixed) {
        pr_warn_ratelimited("POOL: INIT of %d bytes cannot carry a v%d CHALLENGE\n",
                            plen, version);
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
    if (pool_hs2_is_pq(version))
        ch.kem_pk = pool.node_kem_pk;

    ret = pool_hs_secret(ch.epoch, 1, k->secret);
    if (!ret)
        ret = pool_hs2_seed(k->secret, ip, ts, in.e_c, in.c, in.addr_c,
                            ch.difficulty, ch.epoch, k->seed);
    if (!ret)
        ret = pool_hs2_th0(in.e_c, in.c, in.addr_c, ts, ch.s, ch.addr_s,
                           ch.cert_sn, ch.cert_sig, ch.difficulty, ch.epoch,
                           ip, ch.kem_pk, k->th0);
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
    return pool_net_send_plain(sock, POOL_PKT_CHALLENGE, version, NULL, tx,
                               (int)clen, NULL);
}

static int pool_hs_on_response(struct socket *sock, const uint8_t *rx,
                               int plen, const uint8_t ip[16],
                               struct pool_hs_keys *k, int *sock_owned,
                               uint8_t version)
{
    struct pool_hs2_resp r;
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
                           ip,
                           pool_hs2_is_pq(version) ? pool.node_kem_pk : NULL,
                           k->th0);
    if (!ret)
        ret = pool_hs2_th1(k->th0, k->seed, r.nonce, k->th1);
    if (ret)
        return ret;

    /* Cheap replay check before any X25519 */
    ret = pool_hs_replay(k->th1, now_sec, 0, 0);
    if (ret)
        return ret;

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
        pool_hs_send_close(sock, POOL_ERR_AUTH_FAIL);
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
    if (pool_hs2_is_pq(version)) {
        if (!r.kem_ct)
            return -EPROTO;
        ret = pool_pqc_decaps(pool.node_kem_sk, r.kem_ct, k->kem_ss);
        if (ret)
            return ret;
        k->kem_used = 1;
    }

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
            pool_hs_send_close(sock, POOL_ERR_AUTH_FAIL);
            ret = -EACCES;
            goto out;
        }
        if (pool_kel_floor(cst->aid, cst->sn, 0)) {
            pr_warn_ratelimited("POOL: client showed an old key event\n");
            pool_hs_send_close(sock, POOL_ERR_AUTH_FAIL);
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

    /* Only now does the server keep anything: the replay tag ... */
    ret = pool_hs_replay(k->th1, now_sec,
                         r.ts / POOL_HS_NSEC + POOL_HS_REPLAY_SEC + 1, 1);
    if (ret == -EBUSY) {
        pr_warn_ratelimited("POOL: replay cache full, refusing handshake\n");
        pool_hs_send_close(sock, POOL_ERR_OVERLOAD);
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
        pool_hs_send_close(sock, POOL_ERR_OVERLOAD);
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
                              k->kem_used ? k->kem_ss : NULL, k->master);
    if (!ret)
        ret = pool_hs2_confirm(k->th2, k->master, k->confirm);
    if (ret) {
        pool_session_free(sess);
        goto out;
    }

    /* ACK goes out in plaintext before the session is ESTABLISHED */
    memcpy(ack, k->e_pub, 32);
    memcpy(ack + 32, k->confirm, 32);
    ret = pool_net_send_plain(sock, POOL_PKT_ACK, version, sid, ack,
                              sizeof(ack), NULL);
    if (ret) {
        pool_session_free(sess);
        goto out;
    }

    /* The socket now belongs to the session: stop tracking it first */
    pool_hs_untrack(sock);
    *sock_owned = 1;
    ret = pool_hs_install(sess, sock, version, sid, k, r.e_c, r.addr_c,
                          peer_sn);
out:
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
    struct pool_hs_keys *k;
    struct pool_header hdr;
    uint8_t *rx, *tx;
    uint8_t ip[16];
    uint8_t hs_version = 0;   /* the version the peer opened with */
    unsigned long deadline = jiffies + POOL_HS_TOTAL_SEC * HZ;
    int npkt, plen, ret;

    *sock_owned = 0;
    ret = pool_net_peer_ip(sock, ip, NULL, NULL);
    if (ret)
        return ret;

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
         * L1-05 / P13: the version is the peer's opening statement, and it
         * is checked on the first packet and then held for the rest of the
         * handshake.  v4 is X25519 alone; v3 is that handshake plus
         * ML-KEM-768, and asking for it requires a responder keypair --
         * without one the CHALLENGE could not name a KEM key at all.
         */
        version = (hdr.ver_type >> 4) & 0x0F;
        if (npkt == 0 && version != POOL_VERSION &&
            !(version == POOL_VERSION_PQC && pool.kem_present)) {
            pr_warn_ratelimited("POOL: handshake version %u refused\n",
                                version);
            pool_hs_send_close(sock, POOL_ERR_VERSION_MISMATCH);
            ret = -EPROTONOSUPPORT;
            break;
        }
        if (npkt > 0 && version != hs_version) {
            pr_warn_ratelimited("POOL: handshake version changed mid-flight (%u then %u)\n",
                                hs_version, version);
            pool_hs_send_close(sock, POOL_ERR_VERSION_MISMATCH);
            ret = -EPROTONOSUPPORT;
            break;
        }
        hs_version = version;

        switch (hdr.ver_type & 0x0F) {
        case POOL_PKT_INIT:
            ret = pool_hs_on_init(sock, &hdr, rx, plen, ip, tx, k, version);
            memzero_explicit(k, sizeof(*k));
            if (ret)
                goto out;
            continue;
        case POOL_PKT_RESPONSE:
            ret = pool_hs_on_response(sock, rx, plen, ip, k, sock_owned,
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
    int owned = 0;
    int ret;

    ret = pool_hs_track(client_sock);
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
};

/*
 * Connect to a POOL node and prove both identities. expect_addr, when not
 * all zero, is the POOL address the caller means to reach: the server
 * must prove that address with its key event log or the connect fails
 * before any puzzle work. version is POOL_VERSION or POOL_VERSION_PQC and
 * is asked for, not negotiated: a server answering with the other one is
 * refused. Returns the session index.
 */
int pool_session_connect(const uint8_t peer_addr[16], uint8_t addr_family,
                         uint16_t port, uint8_t version,
                         const uint8_t expect_addr[POOL_ADDR_SIZE])
{
    struct pool_hs_client *c;
    struct pool_hs2_init in;
    struct pool_hs2_resp r;
    struct pool_header hdr;
    struct pool_session *sess;
    struct socket *sock = NULL;
    uint8_t sid[POOL_SESSION_ID_SIZE];
    uint32_t have = 0, init_len, kel_total = 0;
    uint64_t init_ts = 0, nonce = 0;
    uint16_t chal_fixed;
    size_t len;
    int plen, ret, round, sess_idx;

    /* The v2 handshake runs over TCP only (raw IP 253 does not carry it) */
    if (pool.transport_mode == POOL_TRANSPORT_RAW)
        return -EPROTONOSUPPORT;

    c = kvzalloc(sizeof(*c), GFP_KERNEL);
    if (!c)
        return -ENOMEM;

    /*
     * The CHALLENGE is never longer than the INIT that asked for it, and a
     * v3 CHALLENGE is 1184 bytes longer than a v2 one.  So a v3 client
     * opens with the same KEL budget a v2 client would have had (1200 -
     * 220 = 980 bytes, four events) plus the room the KEM key now needs.
     */
    chal_fixed = pool_hs2_is_pq(version) ? POOL_HS2_CHAL_FIXED_V3
                                         : POOL_HS2_CHAL_FIXED;
    init_len = POOL_HS_INIT_LEN +
               (pool_hs2_is_pq(version) ? POOL_MLKEM768_PKBYTES : 0);

    /* One consistent copy of our identity for the whole handshake */
    ret = pool_ident_snapshot(c->me_addr, &c->me_sn, c->me_cert,
                              &c->me_kel_len, c->me_kel, 0,
                              POOL_KEL_MAX_LEN, NULL);
    if (ret)
        goto out;

    ret = pool_crypto_gen_keypair(c->k.e_priv, c->k.e_pub);
    if (ret)
        goto out;

    ret = pool_net_tcp_connect(peer_addr, addr_family, port, &sock);
    if (ret)
        goto out;

    memset(&in, 0, sizeof(in));
    memcpy(in.e_c, c->k.e_pub, 32);
    memcpy(in.c, pool.node_pubkey, 32);
    memcpy(in.addr_c, c->me_addr, POOL_ADDR_SIZE);

    /* INIT; more INITs, larger each time, until the KEL is all here */
    for (round = 0; round < POOL_HS_MAX_PACKETS - 1; round++) {
        in.kel_offset = have;
        if (pool_hs2_init_build(c->tx, init_len, &in)) {
            ret = -EINVAL;
            goto out;
        }
        ret = pool_net_send_plain(sock, POOL_PKT_INIT, version, NULL, c->tx,
                                  (int)init_len, &init_ts);
        if (ret)
            goto out;

        /* Receive CHALLENGE (with timeout to avoid blocking forever) */
        pool_net_set_sock_rcvtimeo(sock, POOL_HS_INIT_WAIT_SEC);
        ret = pool_net_recv_plain(sock, &hdr, c->rx, POOL_HS_BUF_SIZE, &plen);
        if (ret)
            goto out;
        if ((hdr.ver_type & 0x0F) == POOL_PKT_CLOSE) {
            ret = pool_hs_close_errno(c->rx, plen);
            pr_warn("POOL: server refused the handshake (%d)\n", ret);
            goto out;
        }
        if (((hdr.ver_type >> 4) & 0x0F) != version ||
            (hdr.ver_type & 0x0F) != POOL_PKT_CHALLENGE ||
            pool_hs2_chal_parse(version, c->rx, plen, &c->ch) ||
            c->ch.kel_offset != have) {
            pr_err("POOL: expected a v%d CHALLENGE, got type %d\n",
                   version, hdr.ver_type & 0x0F);
            ret = -EPROTO;
            goto out;
        }

        if (round == 0) {
            kel_total = c->ch.kel_total;
            if (kel_total == 0 || kel_total > POOL_KEL_MAX_LEN ||
                kel_total % POOL_KEL_EVENT_LEN) {
                ret = -EPROTO;
                goto out;
            }
            /* The address we were asked to reach, before anything else */
            if (expect_addr && !pool_is_zero(expect_addr, POOL_ADDR_SIZE) &&
                crypto_memneq(expect_addr, c->ch.addr_s, POOL_ADDR_SIZE)) {
                pr_warn("POOL: %pI6c:%d is not the POOL address asked for\n",
                        peer_addr, port);
                ret = -EACCES;
                goto out;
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
            ret = -EPROTO;
            goto out;
        } else if (pool_hs2_is_pq(version) &&
                   (!c->ch.kem_pk ||
                    crypto_memneq(c->ch.kem_pk, c->kem_pk0,
                                  POOL_MLKEM768_PKBYTES))) {
            pr_warn("POOL: server KEM key changed between CHALLENGEs\n");
            ret = -EPROTO;
            goto out;
        }

        memcpy(c->kel + have, c->ch.chunk, c->ch.chunk_len);
        have += c->ch.chunk_len;
        if (have == kel_total)
            break;
        if (c->ch.chunk_len == 0) {
            ret = -EPROTO;
            goto out;
        }
        /* Ask for the rest at once: a CHALLENGE may be as long as its INIT,
         * and at v3 that CHALLENGE is 1184 bytes longer. */
        init_len = min_t(uint32_t, chal_fixed + (kel_total - have),
                         POOL_HS_BUF_SIZE);
        init_len = max_t(uint32_t, init_len, POOL_HS2_INIT_MIN);
    }
    if (have != kel_total) {
        ret = -EPROTO;
        goto out;
    }

    /* The KEL proves addr_S, and its current key certified S */
    if (pool_kel_verify(c->kel, have, &c->st) ||
        crypto_memneq(c->st.addr, c->ch.addr_s, POOL_ADDR_SIZE) ||
        c->ch.cert_sn != c->st.sn ||
        pool_hscert_verify(&c->st, c->ch.cert_sn, c->ch.s, c->ch.cert_sig)) {
        pr_warn("POOL: server identity does not verify\n");
        ret = -EACCES;
        goto out;
    }
    ret = pool_kel_floor(c->st.aid, c->st.sn, 0);
    if (ret) {
        pr_warn("POOL: server showed key event %llu, older than one seen before\n",
                c->st.sn);
        goto out;
    }

    /* The seal opens only for the holder of S: check before solving */
    ret = pool_hs_dh(c->k.e_priv, c->ch.s, c->k.es);
    if (!ret)
        ret = pool_hs2_th0(in.e_c, in.c, in.addr_c, init_ts, c->ch.s,
                           c->ch.addr_s, c->ch.cert_sn, c->ch.cert_sig,
                           c->ch.difficulty, c->ch.epoch, c->ch.client_ip,
                           c->ch.kem_pk, c->k.th0);
    if (!ret)
        ret = pool_hs2_seal_key(c->k.th0, c->k.es, c->k.k_seal);
    if (ret)
        goto out;
    if (pool_crypto_open(c->k.k_seal, c->k.th0, 32, c->ch.sealed,
                         POOL_HS2_SEALED_LEN, c->k.seed)) {
        pr_warn("POOL: CHALLENGE seal does not open\n");
        ret = -EACCES;
        goto out;
    }

    /*
     * Seal to the KEM key the server just proved.  th0 already binds it, so
     * the seal opening above is what makes this ciphertext one the right
     * secret key can open: a server that swapped its KEM key between the
     * CHALLENGEs would have failed the consistency check in the loop.
     */
    if (pool_hs2_is_pq(version)) {
        if (!c->ch.kem_pk) {
            ret = -EPROTO;
            goto out;
        }
        ret = pool_pqc_encaps(c->ch.kem_pk, c->kem_ct, c->k.kem_ss);
        if (ret)
            goto out;
        c->k.kem_used = 1;
    }

    /* Spec 13.8 (P11): difficulty 16 or more; 24 caps our work */
    if (c->ch.difficulty < POOL_HS2_DIFF_MIN ||
        c->ch.difficulty > POOL_HS2_DIFF_MAX) {
        ret = -EPROTO;
        goto out;
    }
    ret = pool_crypto_solve_puzzle(c->k.seed, c->ch.difficulty, &nonce);
    if (!ret)
        ret = pool_hs_dh(pool.node_privkey, c->ch.s, c->k.ss);
    if (!ret)
        ret = pool_hs2_th1(c->k.th0, c->k.seed, nonce, c->k.th1);
    if (!ret)
        ret = pool_hs2_client_proof(c->k.th1, c->k.es, c->k.ss, c->k.proof);
    if (ret)
        goto out;

    /* RESPONSE, with our KEL and certificate: we are a node */
    memset(&r, 0, sizeof(r));
    memcpy(r.e_c, in.e_c, 32);
    memcpy(r.c, in.c, 32);
    memcpy(r.addr_c, in.addr_c, POOL_ADDR_SIZE);
    r.ts = init_ts;
    r.epoch = c->ch.epoch;
    r.difficulty = c->ch.difficulty;
    r.nonce = nonce;
    memcpy(r.proof, c->k.proof, 32);
    r.cert_sn = c->me_sn;
    memcpy(r.cert_sig, c->me_cert, 64);
    r.kel_len = (uint16_t)c->me_kel_len;
    r.kel = c->me_kel;
    if (pool_hs2_is_pq(version))
        r.kem_ct = c->kem_ct;
    len = pool_hs2_resp_build(version, c->tx, POOL_HS_BUF_SIZE, &r);
    if (!len) {
        ret = -EINVAL;
        goto out;
    }
    ret = pool_net_send_plain(sock, POOL_PKT_RESPONSE, version, NULL, c->tx,
                              (int)len, NULL);
    if (ret)
        goto out;

    /* ACK: E_s and the server's confirm; the header has the session id */
    pool_net_set_sock_rcvtimeo(sock, POOL_HS_INIT_WAIT_SEC);
    ret = pool_net_recv_plain(sock, &hdr, c->rx, POOL_HS_BUF_SIZE, &plen);
    if (ret) {
        pr_err("POOL: handshake completion failed: %d\n", ret);
        goto out;
    }
    if ((hdr.ver_type & 0x0F) == POOL_PKT_CLOSE) {
        ret = pool_hs_close_errno(c->rx, plen);
        pr_warn("POOL: server refused the RESPONSE (%d)\n", ret);
        goto out;
    }
    if ((hdr.ver_type & 0x0F) != POOL_PKT_ACK || plen != POOL_HS2_ACK_LEN ||
        ((hdr.ver_type >> 4) & 0x0F) != version) {
        ret = -EPROTO;
        goto out;
    }
    memcpy(sid, hdr.session_id, POOL_SESSION_ID_SIZE);

    ret = pool_hs2_th2(c->k.th1, c->k.proof, c->rx, sid, c->k.th2);
    if (!ret)
        ret = pool_hs_dh(c->k.e_priv, c->rx, c->k.ee);
    if (!ret)
        ret = pool_hs_dh(pool.node_privkey, c->rx, c->k.se);
    if (!ret)
        ret = pool_hs2_master(c->k.th2, c->k.es, c->k.ss, c->k.ee, c->k.se,
                              c->k.kem_used ? c->k.kem_ss : NULL,
                              c->k.master);
    if (!ret)
        ret = pool_hs2_confirm(c->k.th2, c->k.master, c->k.confirm);
    if (ret)
        goto out;
    /* RT-C02: constant-time comparison of the server's confirm */
    if (crypto_memneq(c->k.confirm, c->rx + 32, 32)) {
        pr_warn("POOL: server confirm does not verify\n");
        ret = -EACCES;
        goto out;
    }

    pool_kel_floor(c->st.aid, c->st.sn, 1);

    sess = pool_session_alloc();
    if (!sess) {
        /* Outbound side: same distinction as the server path above. */
        ret = pool_session_alloc_refused() ? -EBUSY : -ENOSPC;
        goto out;
    }
    sess_idx = pool_hs_install(sess, sock, version, sid, &c->k, c->rx,
                               c->ch.addr_s, c->st.sn);
    sock = NULL;    /* the session owns it now, even on failure */
    if (sess_idx < 0) {
        ret = sess_idx;
        goto out;
    }

    pr_info("POOL: session %d established to %pI6c:%d\n",
            sess_idx, sess->peer_addr, port);
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "connect", 7);

    /* Initiate MTU discovery */
    pool_mtu_send_probe(sess);
    ret = sess_idx;

out:
    if (sock)
        sock_release(sock);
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
        established = sess->state == POOL_STATE_ESTABLISHED;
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
    mutex_unlock(&sess->lock);

    pool_session_stop_rx(sess);

    /* SESS-05: no lock is held across the send. The receiver has already
     * been stopped, so nothing can move this session's state between the
     * test and the send, and pool_session_free() takes the lock itself. */
    if (sess->state == POOL_STATE_ESTABLISHED) {
        /* Send CLOSE packet (best effort) */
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
    established = free_it && sess->state == POOL_STATE_ESTABLISHED;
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

/* ---- Rekey ---- */

int pool_session_install_keys(struct pool_session *sess)
{
    int ret;

    /* SESS-04: install fresh traffic keys derived from whatever the
     * ephemeral keys now in cs hold, and mark the session REKEYING while
     * the peer's half of the exchange is still outstanding. Both halves
     * of a rekey run through here — see pool_session_rekey().
     *
     * L1-02: pool_crypto_derive_keys() re-randomises the sequence start
     * from the CSPRNG on every call, so the anti-replay floor and window
     * belong to the PREVIOUS key epoch and are dropped with it —
     * otherwise roughly half of rekeys draw a start below the old floor
     * and every post-rekey packet is silently discarded. The Windows
     * engine does the same (RtlZeroMemory(&sess->rx_win, ...) in
     * pool_km_rekey_install).
     *
     * crypto_lock is taken over the install: the receive path reads the
     * window, the keys and the AEAD under the same lock.
     */
    mutex_lock(&sess->crypto_lock);
    ret = pool_crypto_ecdh(sess->crypto.local_privkey,
                           sess->crypto.remote_pubkey,
                           sess->crypto.shared_secret);
    if (!ret)
        ret = pool_crypto_derive_keys(&sess->crypto);
    if (!ret)
        ret = crypto_aead_setkey(sess->crypto.aead,
                                 sess->crypto.session_key, POOL_KEY_SIZE);
    if (!ret) {
        /* L1-02: the window belongs to the epoch that just ended */
        sess->expected_remote_seq = 0;
        memset(&sess->rx_replay, 0, sizeof(sess->rx_replay));
        /* T2: derive_keys picked a new random sequence start; resync the
         * shadow counter (RT-S02) */
        sess->shadow_local_seq = sess->crypto.local_seq;
        /* SESS-04: the exchange is half done until the peer answers */
        sess->state = POOL_STATE_REKEYING;
    }
    mutex_unlock(&sess->crypto_lock);

    return ret;
}

/* SESS-04: the peer sends under the new keys, so the rekey has settled.
 * Called for every authenticated packet of the session. */
void pool_session_rekey_settled(struct pool_session *sess)
{
    if (sess->state != POOL_STATE_REKEYING)
        return;
    sess->state = POOL_STATE_ESTABLISHED;
}

int pool_session_rekey(struct pool_session *sess)
{
    uint8_t new_priv[POOL_KEY_SIZE], new_pub[POOL_KEY_SIZE];
    uint8_t old_priv[POOL_KEY_SIZE], old_pub[POOL_KEY_SIZE];
    uint8_t rp[8 + POOL_KEY_SIZE];
    uint64_t epoch;
    int ret;

    if (sess->state != POOL_STATE_ESTABLISHED)
        return -EINVAL;

    /*
     * Round-5 H2 (spec 13.6 / P06): when both ends start a rekey at the
     * same moment there is no way to tell whose REKEY answers whose, so
     * one end yields. The yield test compares this end's ephemeral public
     * key against the peer's: both ends hold the same pair in swapped
     * order, so exactly one end sees local > remote and stands down, and
     * the other sends. The peer's REKEY then answers the sender's, which
     * the receiver treats as the answer because the session is REKEYING.
     * (Comparing session_ids would need the peer's id stored locally; the
     * key pair is already here and is symmetric.)
     */
    if (memcmp(sess->crypto.local_pubkey, sess->crypto.remote_pubkey,
               POOL_KEY_SIZE) > 0) {
        pr_debug("POOL: rekey deferred — this end yields the "
                 "tie-break (P06)\n");
        return 0;
    }

    /* The next epoch for this session (P06): strictly increasing, and the
     * receive side refuses anything at or below what it last accepted. */
    epoch = sess->rekey_epoch + 1;

    memcpy(old_priv, sess->crypto.local_privkey, POOL_KEY_SIZE);
    memcpy(old_pub, sess->crypto.local_pubkey, POOL_KEY_SIZE);

    /* RT-C06: a rejected health test leaves the old keypair in place and
     * retries at the next trigger */
    ret = pool_crypto_gen_keypair(new_priv, new_pub);
    if (ret) {
        pr_warn("POOL: rekey keygen failed (%d)\n", ret);
        return ret;
    }

    /* Update the local half BEFORE the packet goes out: the peer may
     * answer with its own REKEY while ours is still on the wire, and that
     * answer is answered by pool_session_install_keys() pairing our new
     * public key with its new private key. */
    memcpy(sess->crypto.local_privkey, new_priv, POOL_KEY_SIZE);
    memcpy(sess->crypto.local_pubkey, new_pub, POOL_KEY_SIZE);

    /* Send our new public key, prefixed by the epoch (P06) */
    put_unaligned_be64(epoch, rp);
    memcpy(rp + 8, new_pub, POOL_KEY_SIZE);
    ret = pool_net_send_packet(sess, POOL_PKT_REKEY, 0, 0, rp, sizeof(rp));
    if (ret) {
        /* Our half is not on the wire; put the old pair back so a later
         * rekey does not derive against a key the peer never saw. */
        memcpy(sess->crypto.local_privkey, old_priv, POOL_KEY_SIZE);
        memcpy(sess->crypto.local_pubkey, old_pub, POOL_KEY_SIZE);
        return ret;
    }

    sess->crypto.last_rekey_jiffies = jiffies;
    /* The epoch is only ours to claim once the packet is on the wire: a
     * failed send above must not burn an epoch number. */
    sess->rekey_epoch = epoch;
    sess->telemetry.rekey_count++;

    pr_info("POOL: rekey initiated (epoch %llu)\n", epoch);
    pool_journal_add(POOL_JOURNAL_REKEY, 0, 0, "initiate", 8);

    return 0;
}
