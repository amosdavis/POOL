/*
 * pool_telemetry.c - POOL built-in telemetry and heartbeat
 *
 * Implements:
 *   - Per-session RTT, jitter, loss, throughput tracking
 *   - Periodic HEARTBEAT packets with embedded telemetry
 *
 * SESS-02: lock order of the heartbeat sweep. The sweep snapshots the
 * established sessions under sessions_lock, then drops the lock before
 * any send, so the sends (send_lock, crypto_lock), the credit grants
 * (credit_lock) and the journal/PCR work below it take no lock that
 * sessions_lock was holding. No lock is held while the sweep sleeps.
 * The snapshot is re-checked before each session is used, because
 * pool_session_free() clears s->active without sessions_lock and
 * pool_session_alloc() can hand a freed slot to a new session while the
 * sweep works unlocked. */

#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/crc32.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/version.h>
#include <net/tcp.h>    /* tcp_get_info: what TCP measured */

#include "pool_internal.h"

/* ---- Telemetry update helpers ---- */

void pool_telemetry_update_rtt(struct pool_session *sess, uint64_t rtt_ns)
{
    uint64_t prev_rtt = sess->telemetry.rtt_ns;

    /* TCP: TCP's own estimate is used (pool_telemetry_sample_tcp) */
    if (sess->transport != POOL_TRANSPORT_RAW)
        return;

    /* EWMA: rtt = 7/8 * old + 1/8 * new */
    if (prev_rtt == 0)
        sess->telemetry.rtt_ns = rtt_ns;
    else
        sess->telemetry.rtt_ns = (prev_rtt * 7 + rtt_ns) / 8;

    /* Jitter = |rtt - avg_rtt| EWMA */
    {
        uint64_t diff = (rtt_ns > sess->telemetry.rtt_ns) ?
                         rtt_ns - sess->telemetry.rtt_ns :
                         sess->telemetry.rtt_ns - rtt_ns;
        if (sess->telemetry.jitter_ns == 0)
            sess->telemetry.jitter_ns = diff;
        else
            sess->telemetry.jitter_ns =
                (sess->telemetry.jitter_ns * 7 + diff) / 8;
    }
}

void pool_telemetry_record_send(struct pool_session *sess, uint32_t bytes)
{
    /*
     * bps over the last interval, as windows/driver/pool_km_session.c's
     * pool_km_telemetry_update() computes it.
     *
     * The multiply must come first: bytes_sent / elapsed_ns is zero for
     * every session slower than one byte per nanosecond. That is the
     * arithmetic the audit's first commit (731d8af) restored; this is the
     * other half of it, the shape the Windows engine always had.
     *
     * A cumulative counter is the wrong thing to divide. bytes_sent passes
     * ~0ULL / 8e9 -- 2.3 GB, not the 2.3 EB a previous comment here claimed
     * -- at which the multiply wraps and the sample is wrong for the rest
     * of the session's life; and below that, a cumulative average pins the
     * field at the wire's 4.29 Gbps ceiling forever after any single send
     * large enough to push it past the ceiling, so a session that sent
     * 5 GB in its first second reports 4.29 Gbps every second for the rest
     * of its life no matter what it does afterwards. Dividing a per-
     * interval delta instead removes both: the delta is bounded by what
     * the interval can carry, so the multiply cannot wrap, and the rate
     * describes the interval rather than the session's whole history.
     *
     * The interval state is per session (tput_ns/tput_bytes) and advanced
     * here, exactly as the Windows engine advances its own on each
     * heartbeat sweep: the first sample is the session's own average since
     * connect, every later sample is the rate since the previous one.
     * tput_bytes is not part of the wire struct, so the HEARTBEAT payload
     * does not grow.
     *
     * ~0ULL, not UINT64_MAX: this is a kernel translation unit and the
     * kernel's headers declare no UINT64_MAX -- <stdint.h> is not in the
     * kernel's include chain, so the identifier is simply undeclared.
     * ~0ULL is the same constant written the way the kernel writes
     * constants.
     */
    uint64_t now = ktime_get_ns();
    uint64_t delta, elapsed, bps;

    sess->bytes_sent += bytes;
    if (!sess->connect_time)
        return;                     /* not established: no sample yet */
    if (!sess->tput_ns) {
        sess->tput_ns = sess->connect_time;
        sess->tput_bytes = 0;
    }
    /* Sample at heartbeat scale, not on every send: a burst of sends inside
     * one interval accumulates into that interval's sample instead of each
     * send reporting a rate over the time since the previous one. Same 1 s
     * gate windows/driver/pool_km_session.c applies before its sweep
     * advances the interval. Strict <: a send exactly one interval old is
     * one that owes a sample. */
    if (now < sess->tput_ns + 1000000000ULL)
        return;
    elapsed = now - sess->tput_ns;
    delta = sess->bytes_sent - sess->tput_bytes;
    /*
     * Bound the multiply as the cumulative form's ceiling did, and as
     * windows/driver/pool_km_session.c bounds its own: delta past ~0ULL/8e9
     * -- 2.3 GB -- would wrap. The gate above guarantees elapsed >= 1 s, so
     * delta past 2.3 GB in one interval is a rate past 18.4 Gbps, past the
     * 32-bit field's ceiling whatever the elapsed is; saturating is the
     * exact answer, not an approximation of it.
     */
    if (delta > ~0ULL / 8000000000ULL)
        bps = 0xFFFFFFFFULL;
    else
        bps = (delta * 8000000000ULL) / elapsed;
    sess->telemetry.throughput_bps = (uint32_t)(bps > 0xFFFFFFFFULL ?
                                     0xFFFFFFFFU : bps);
    sess->tput_ns = now;
    sess->tput_bytes = sess->bytes_sent;
}

/*
 * On TCP a POOL sequence gap never happens: the stream below repairs every
 * loss before a POOL packet is read, so counting gaps measured nothing and
 * always said 0. What exists is TCP's own view: its smoothed RTT and its
 * variance, the share of its segments it had to send again, and the path
 * MTU it uses. Read from the session's rx thread, which owns the socket
 * (pool_session_free stops the thread before it releases the socket), at
 * most once a second; tcp_get_info takes the socket lock itself.
 *
 * On IP 253 the session measures for itself: sequence gaps
 * (pool_telemetry_record_recv), RTT from acknowledgements, and the path
 * MTU by probing (pool_mtu.c).
 */
void pool_telemetry_sample_tcp(struct pool_session *sess)
{
    struct tcp_info ti;
    uint64_t now = ktime_get_ns(), ppm = 0;

    if (sess->transport == POOL_TRANSPORT_RAW || !sess->sock ||
        !sess->sock->sk || sess->sock->sk->sk_protocol != IPPROTO_TCP)
        return;
    if (sess->tcp_sample_ns && now - sess->tcp_sample_ns < NSEC_PER_SEC)
        return;
    sess->tcp_sample_ns = now;

    memset(&ti, 0, sizeof(ti));
    tcp_get_info(sess->sock->sk, &ti);
    sess->telemetry.rtt_ns = (uint64_t)ti.tcpi_rtt * NSEC_PER_USEC;
    sess->telemetry.jitter_ns = (uint64_t)ti.tcpi_rttvar * NSEC_PER_USEC;
    if (ti.tcpi_segs_out)
        ppm = min_t(uint64_t, 1000000ULL,
                    (uint64_t)ti.tcpi_total_retrans * 1000000ULL /
                    ti.tcpi_segs_out);
    sess->telemetry.loss_rate_ppm = (uint32_t)ppm;
    if (ti.tcpi_pmtu)
        sess->telemetry.mtu_current = ti.tcpi_pmtu;
}

void pool_telemetry_record_recv(struct pool_session *sess, uint32_t bytes)
{
    uint64_t total;

    /* TCP: see pool_telemetry_sample_tcp */
    if (sess->transport != POOL_TRANSPORT_RAW)
        return;

    /* Update loss rate (parts per million).
     * Total expected = packets_recv + packets_lost.
     * Loss = packets_lost / (packets_recv + packets_lost) * 1,000,000 */
    /* Saturating add: the two counters wrap near 2^64 together (theoretical
     * at 10^9 packets/s -- ~58,000 years -- but the guard below divides by
     * this sum, and a wrapped sum is a wrong number, not a big one). */
    total = (~0ULL - sess->packets_recv < sess->packets_lost)
            ? ~0ULL
            : sess->packets_recv + sess->packets_lost;

    if (total > 0) {
        /*
         * loss_ppm = packets_lost * 1e6 / total. The multiply must come
         * first: dividing first would truncate packets_lost / total to zero
         * for every session that has not lost its entire send.
         *
         * The multiply wraps once packets_lost passes UINT64_MAX / 1e6, and
         * because the counter is cumulative every later sample would be
         * wrong, not just one. Bound it as above: past that point the ratio
         * is what the 32-bit wire field carries anyway (100%), so saturate
         * rather than wrap. The quotient is clamped too, because
         * packets_lost is fed by the gap accounting in
         * pool_net_recv_packet() and a gap can overshoot the true loss.
         */
        const uint64_t max_lost = ~0ULL / 1000000ULL;
        uint64_t ppm;

        if (sess->packets_lost >= max_lost ||
            sess->packets_lost >= total)
            ppm = 1000000ULL;          /* everything lost: the field's 100% */
        else {
            ppm = (sess->packets_lost * 1000000ULL) / total;
            if (ppm > 1000000ULL)
                ppm = 1000000ULL;
        }
        sess->telemetry.loss_rate_ppm = (uint32_t)ppm;
    }
}

/* ---- Heartbeat thread ---- */

static int pool_heartbeat_fn(void *data)
{
    /*
     * M05: Wait for subsystems to be ready. The heartbeat thread may
     * start before session_init completes. Check that session array
     * is initialized by waiting for sessions_lock to be valid.
     */
    while (!kthread_should_stop() && !pool.sessions_ready) {
        /* Interruptible like the beat sleep below: an unload that lands
         * here waits out at most 100 ms instead of a full slice. */
        set_current_state(TASK_INTERRUPTIBLE);
        if (!kthread_should_stop())
            schedule_timeout(msecs_to_jiffies(100));
        __set_current_state(TASK_RUNNING);
    }

    while (!kthread_should_stop()) {
        int i;

        /* T1/T2: Periodic runtime integrity checks (every 12 beats ≈ 60s) */
        pool.heartbeat_count++;
        if (pool.heartbeat_count % 12 == 0 && !pool.integrity_compromised) {
            int rc = pool_crypto_runtime_selftest();
            if (rc) {
                pool.integrity_compromised = 1;
                pr_crit("POOL: runtime self-test failed, module integrity compromised\n");
            }
            rc = pool_crypto_spot_check();
            if (rc) {
                pool.integrity_compromised = 1;
                pr_crit("POOL: crypto spot-check failed, module integrity compromised\n");
            }
            /*
             * T1: re-read the module .text CRC32 (RT-C01) and REPORT a
             * change; never refuse sessions over it. The kernel itself
             * rewrites module text: ftrace and kprobes patch function
             * entries, jump labels and static calls flip branches, live
             * patching redirects functions. Latching
             * integrity_compromised here turned every one of those into a
             * node that refused all new sessions until the module was
             * reloaded. And a CRC computed by the code it covers is no
             * tamper defence: whoever can rewrite this text can rewrite
             * this check. So a change is logged once per new value,
             * counted in /proc/pool/integrity and journalled; the crypto
             * self-tests above, which test what the code computes, are
             * what refuse sessions.
             */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 5, 0)
            if (pool.text_crc32 != 0) {
                struct module *mod = THIS_MODULE;
                const void *text_base = NULL;
                unsigned int text_size = 0;
                uint32_t current_crc;
                uint32_t last = pool.text_crc32_last ?
                                pool.text_crc32_last : pool.text_crc32;

                pool_module_text(mod, &text_base, &text_size);
                current_crc = crc32(0, text_base, text_size);
                if (current_crc != last) {
                    pool.text_crc32_last = current_crc;
                    pool.text_changes++;
                    pr_warn("POOL: module .text CRC32 changed: 0x%08x at load, "
                            "0x%08x now (reported only: tracing, jump labels and "
                            "live patching change module text too)\n",
                            pool.text_crc32, current_crc);
                    pool_journal_add(POOL_JOURNAL_ERROR, 0, 0,
                                     "text-changed", 12);
                }
            }
#endif
            pool.last_integrity_check = ktime_get_ns();

            /* T7: publish the journal Merkle chain head to syslog as an
             * external commitment. With remote syslog configured, this
             * lands outside the modifiable domain — a retroactively
             * rewritten journal no longer matches the published heads.
             * MISC-01: a degraded chain says so, next to the head it
             * publishes, instead of printing 32 zero bytes. */
            {
                uint8_t head[32];
                pool_journal_head(head);
                if (pool_journal_degraded())
                    pr_warn("POOL: journal chain head %*phN DEGRADED "
                            "(entries=%d)\n",
                            32, head, atomic_read(&pool.journal_count));
                else
                    pr_notice("POOL: journal chain head %*phN (entries=%d)\n",
                              32, head, atomic_read(&pool.journal_count));
            }
        }

        /* Snapshot the established sessions under sessions_lock, then drop
         * the lock before any send. The sweep used to hold the lock across
         * the whole loop, so a send parked in kernel_sendmsg (a peer that
         * stops reading, on a ksock with no SO_SNDTIMEO) blocked every
         * session_alloc/close behind it. The snapshot is a plain array of
         * pointers into pool.sessions[]: a slot can be freed and reused
         * underneath, so each entry is re-checked (active/state/freeing)
         * before use, and the telemetry writes are guarded by the same
         * re-check. The array is fixed-size: no allocation can fail here. */
        struct pool_session *snap[POOL_MAX_SESSIONS];
        int n_snap = 0;
        int j;

        mutex_lock(&pool.sessions_lock);
        for (i = 0; i < POOL_MAX_SESSIONS; i++) {
            struct pool_session *s = &pool.sessions[i];

            if (pool_session_usable(s) && !s->freeing)
                snap[n_snap++] = s;
        }
        mutex_unlock(&pool.sessions_lock);

        for (j = 0; j < n_snap; j++) {
            struct pool_session *s = snap[j];

            /* Re-check: pool_session_free() clears active/state/freeing
             * without sessions_lock, and pool_session_alloc() can hand a
             * freed slot to a new session while we work unlocked. Skip
             * anything that is no longer the session we snapshotted. */
            if (!pool_session_usable(s) || s->freeing)
                continue;

            /* Send heartbeat with our telemetry */
            s->telemetry.uptime_ns = ktime_get_ns() - s->connect_time;

            /* T4: Compute state digest for cross-peer verification (RT-S01, RT-S03) */
            {
                uint32_t crc = crc32(0, (const uint8_t *)&s->crypto.local_seq,
                                     sizeof(s->crypto.local_seq));
                crc = crc32(crc, (const uint8_t *)&s->crypto.remote_seq,
                            sizeof(s->crypto.remote_seq));
                crc = crc32(crc, (const uint8_t *)&s->crypto.packets_since_rekey,
                            sizeof(s->crypto.packets_since_rekey));
                crc = crc32(crc, (const uint8_t *)&s->state,
                            sizeof(s->state));
                s->telemetry.state_digest = crc;
            }

            /* T7: carry our journal chain head (truncated) so the peer
             * keeps an independent replica of our audit log commitment.
             * MISC-01: the sentinel is what a degraded chain sends, so the
             * peer's replica cannot agree with ours by default. */
            {
                uint8_t head[32];
                uint64_t head64 = 0;
                int b;

                pool_journal_head(head);
                for (b = 0; b < 8; b++)
                    head64 = (head64 << 8) | head[b];
                s->telemetry.journal_head = head64;
            }

            /* Telemetry, then every subscribed channel's limits (spec
             * 14.4 rule 1: repairs any lost credit HEARTBEAT). This
             * thread wakes every POOL_HEARTBEAT_SEC; a session configured
             * for a longer interval (pool_config.c) beats on the first
             * wake that reaches it, within half a period. */
            {
                uint64_t now = ktime_get_ns();
                uint64_t every = (uint64_t)pool_config_heartbeat_sec(s) *
                                 NSEC_PER_SEC;

                if (!s->last_beat_ns ||
                    now - s->last_beat_ns +
                    (uint64_t)POOL_HEARTBEAT_SEC * NSEC_PER_SEC / 2 >= every) {
                    s->last_beat_ns = now;
                    pool_credit_heartbeat(s);
                }
            }

            /* C04: rekey after the session's packet or time limit under
             * one key (POOL_REKEY_PACKETS and POOL_REKEY_SEC unless its
             * configuration lowered them). pool_session_rekey only
             * asks: the session's rx thread sends the request, and the
             * session is REKEYING until the peer is heard under the new
             * keys (pool_session_rekey_settled) or the request is given
             * up. Either end may ask; spec 13.6 settles a collision. */
            if (s->crypto.packets_since_rekey >= pool_config_rekey_packets(s) ||
                time_after(jiffies, s->crypto.last_rekey_jiffies +
                           (unsigned long)pool_config_rekey_sec(s) * HZ)) {
                pool_session_rekey(s);
            }
        }

        /*
         * Sleep until the next beat, interruptibly. msleep() here was the
         * module's whole unload budget: kthread_stop() waits for the thread
         * to leave the sleep and msleep() does not check for a pending
         * stop, so an unload mid-beat sat out the rest of POOL_HEARTBEAT_SEC.
         * Every unload measured ~5.0 s against a 5 s limit whatever state
         * the module was in — 66.32 s to 71.34 s with one session up,
         * 71.47 s to 76.46 s with nothing but a listener — which is the
         * signature of a fixed sleep, not of teardown work.
         */
        set_current_state(TASK_INTERRUPTIBLE);
        if (!kthread_should_stop())
            schedule_timeout(POOL_HEARTBEAT_SEC * HZ);
        __set_current_state(TASK_RUNNING);
    }
    return 0;
}

int pool_telemetry_init(void)
{
    /*
     * Hold a reference on the heartbeat thread's task. kthread_run() does
     * not, so a thread that exits on its own can have its task freed before
     * kthread_stop() reaches it; the reference keeps the pointer valid until
     * pool_telemetry_cleanup() has stopped it. Same pattern as
     * pool_discover.c:596 and pool_session.c:1286.
     */
    pool.heartbeat_thread = kthread_run(pool_heartbeat_fn, NULL,
                                        "pool_heartbeat");
    if (IS_ERR(pool.heartbeat_thread)) {
        int ret = PTR_ERR(pool.heartbeat_thread);
        pool.heartbeat_thread = NULL;
        return ret;
    }
    get_task_struct(pool.heartbeat_thread);
    return 0;
}

void pool_telemetry_cleanup(void)
{
    if (pool.heartbeat_thread) {
        kthread_stop(pool.heartbeat_thread);
        put_task_struct(pool.heartbeat_thread);
        pool.heartbeat_thread = NULL;
    }
}
