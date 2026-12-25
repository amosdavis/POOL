/*
 * pool_mtu.c - POOL Path MTU Discovery
 *
 * Implements DISCOVER packet (type 0xA) for active MTU probing
 * using binary search as specified in PROTOCOL.md §6.
 *
 * IP 253 only. A POOL session over TCP rides a byte stream that segments
 * POOL packets itself and finds the path MTU on its own, so there is
 * nothing for a probe to measure there; such a session reports TCP's path
 * MTU instead (pool_telemetry_sample_tcp). On IP 253 each probe is sent
 * with DF (pool_net_raw_sendto_df), so a hop that cannot carry it drops it
 * and the search moves down, rather than the IP layer fragmenting it into
 * pieces that arrive and say the size works.
 *
 * Probing algorithm:
 *   1. On session establishment, MTU starts at POOL_DEFAULT_MTU
 *   2. Binary search between POOL_MIN_MTU and POOL_DEFAULT_MTU
 *   3. Send DISCOVER packet padded to probe size
 *   4. If ACK received → increase lower bound
 *   5. If timeout (2s) → decrease upper bound, use lower bound as MTU
 *   6. Re-probe every 60 seconds or on loss detection
 */

#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/unaligned.h>

#include "pool_internal.h"

#define POOL_MTU_PROBE_TIMEOUT_NS  (2ULL * 1000000000ULL)  /* 2 seconds */
#define POOL_MTU_REPROBE_NS       (60ULL * 1000000000ULL)  /* 60 seconds */
#define POOL_MTU_CONVERGE_MARGIN   16  /* stop probing when range < 16 bytes */

/* Round-5 M3 (spec 13.5 / P05): at most one probe RESPONSE per peer per
 * second. A peer that floods DISCOVER must not be able to force an echo
 * per packet — an amplification within an authenticated session. */
#define POOL_MTU_ECHO_MIN_NS      (1000ULL * 1000000ULL)   /* 1 second */

/* DISCOVER payload: just the probe size as a 16-bit BE value, padded */
struct pool_discover_payload {
    uint16_t probe_mtu;  /* network byte order */
    uint8_t  padding[];  /* padded to probe_mtu - header - tag */
} __attribute__((packed));

void pool_mtu_init_session(struct pool_session *sess)
{
    sess->mtu = POOL_DEFAULT_MTU;
    sess->mtu_probe_lo = POOL_MIN_MTU;
    sess->mtu_probe_hi = POOL_DEFAULT_MTU;
    sess->mtu_probing = 0;
    sess->mtu_last_probe = 0;
    sess->mtu_probe_size = 0;
    sess->telemetry.mtu_current = POOL_DEFAULT_MTU;
}

void pool_mtu_send_probe(struct pool_session *sess)
{
    uint16_t probe_size;
    uint8_t *probe_data;
    uint16_t payload_len;
    int ret;

    if (sess->mtu_probing || sess->transport != POOL_TRANSPORT_RAW)
        return;

    /* Paced to the peer's echo budget: it answers one probe a second, and
     * a probe sent sooner is dropped there and reads here as a timeout,
     * which moves the search down. mtu_last_probe starts at the connect
     * time, so the first probe goes out from the rx thread's timer. */
    if (sess->mtu_last_probe &&
        ktime_get_ns() - sess->mtu_last_probe <
        (uint64_t)POOL_MTU_PROBE_GAP_MS * NSEC_PER_MSEC)
        return;

    /* S06: Handle lo==hi edge case to prevent infinite loop */
    if (sess->mtu_probe_hi <= sess->mtu_probe_lo)
        return;  /* MTU discovery complete — range collapsed */

    if (sess->mtu_probe_hi - sess->mtu_probe_lo < POOL_MTU_CONVERGE_MARGIN)
        return;  /* converged */

    /* Binary search midpoint */
    probe_size = (sess->mtu_probe_lo + sess->mtu_probe_hi) / 2;

    /* Payload size = probe_size minus this session's fixed overhead
     * (header, tag and, on IP 253, the transport header) */
    if (probe_size <= pool_net_overhead(sess) + sizeof(uint16_t))
        return;  /* probe too small */

    payload_len = probe_size - pool_net_overhead(sess);

    probe_data = kzalloc(payload_len, GFP_KERNEL);
    if (!probe_data)
        return;

    /* Embed the probe MTU value at the start */
    *(uint16_t *)probe_data = cpu_to_be16(probe_size);

    sess->mtu_probing = 1;
    sess->mtu_probe_size = probe_size;
    sess->mtu_last_probe = ktime_get_ns();

    /* REQUIRE_ACK marks this as a probe for the peer to echo; the echo
     * comes back without it. Sent with no flag, the peer read every probe
     * as an echo of one it had not sent and dropped it, so no probe ever
     * succeeded and every session settled on POOL_MIN_MTU. */
    ret = pool_net_send_packet(sess, POOL_PKT_DISCOVER, POOL_FLAG_REQUIRE_ACK,
                               0, probe_data, payload_len);
    kfree(probe_data);

    /* Larger than a hop this host already knows of (an IPv6 path MTU, or
     * the interface's): too big, known now rather than in two seconds */
    if (ret == -EMSGSIZE) {
        sess->mtu_probe_hi = probe_size;
        sess->mtu_probing = 0;
    }
}

void pool_mtu_handle_discover(struct pool_session *sess,
                              const uint8_t *payload, uint32_t plen,
                              uint16_t flags)
{
    uint16_t probe_mtu;

    /* Nothing is probed over TCP (see the top of this file) */
    if (sess->transport != POOL_TRANSPORT_RAW || plen < sizeof(uint16_t))
        return;

    /*
     * payload is an offset into the decrypted receive buffer, not a struct
     * the allocator laid out, so its 2-byte alignment is not guaranteed —
     * an odd offset through a `*(const uint16_t *)` is a load that faults on
     * some ARM and is UB everywhere. get_unaligned_be16() reads the same two
     * bytes either way and the byte order is unchanged: the sender writes
     * cpu_to_be16(probe_size) into a kzalloc'd buffer at
     * pool_mtu_send_probe().
     */
    probe_mtu = get_unaligned_be16(payload);

    /*
     * Bind the probe to its packet. The sender pads the payload to
     * probe_mtu - header - tag (pool_mtu_send_probe), and the binary
     * search only ever probes [POOL_MIN_MTU, POOL_DEFAULT_MTU], so a
     * probe_mtu outside that range, or one whose implied payload length
     * does not match plen exactly, is not a probe at all — accepting it
     * on the two payload bytes alone would let a peer move sess->mtu
     * (and echo arbitrary payloads back) with a packet that never
     * measured anything.
     */
    if (probe_mtu < POOL_MIN_MTU || probe_mtu > POOL_DEFAULT_MTU ||
        (uint32_t)plen != (uint32_t)probe_mtu -
                           (uint32_t)pool_net_overhead(sess))
        return;

    if (flags & POOL_FLAG_REQUIRE_ACK) {
        /*
         * This is a probe request — echo it back as an ACK.
         *
         * Round-5 M3 (spec 13.5 / P05): rate-limit the echoes to one per
         * second per peer. The packet is authenticated (its AEAD tag), so the
         * sender is an established peer, but a peer that floods DISCOVER must not
         * be able to force an echo per packet (amplification within the
         * session). The timestamp is per-session, so every peer gets its
         * own budget.
         */
        uint64_t now = ktime_get_ns();

        if (sess->mtu_last_echo &&
            now - sess->mtu_last_echo < POOL_MTU_ECHO_MIN_NS) {
            pr_warn_ratelimited("POOL: MTU probe echo rate-limited\n");
            return;
        }
        sess->mtu_last_echo = now;
        pool_net_send_packet(sess, POOL_PKT_DISCOVER,
                             0, 0, payload, plen);
        return;
    }

    /* Round-5 M3: bind the response to the probe it answers. The probe's
     * distinguishing field is its size, and the response carries the same
     * size back; requiring an exact match against the outstanding probe
     * means a stale or spoofed response (a different probe_mtu, or one
     * from a probe that already timed out) is ignored rather than moving
     * the MTU. */
    if (sess->mtu_probing && probe_mtu == sess->mtu_probe_size) {
        sess->mtu_probe_lo = probe_mtu;
        sess->mtu = probe_mtu;
        sess->telemetry.mtu_current = probe_mtu;
        sess->mtu_probing = 0;

        /* The search continues upward from the rx thread's timer, not
         * from here: the peer echoes one probe a second, and a probe sent
         * the moment this echo arrived was dropped by that limit, timed
         * out, and moved the search down instead of up */
    }
}

void pool_mtu_probe_timeout(struct pool_session *sess)
{
    uint64_t now;

    if (!sess->mtu_probing)
        return;

    now = ktime_get_ns();
    if (now - sess->mtu_last_probe < POOL_MTU_PROBE_TIMEOUT_NS)
        return;

    /* Probe timed out — the probe size is too large */
    sess->mtu_probe_hi = sess->mtu_probe_size;
    sess->mtu_probing = 0;

    /* Use conservative (lower) MTU */
    sess->mtu = sess->mtu_probe_lo;
    sess->telemetry.mtu_current = sess->mtu_probe_lo;

    pr_info("POOL: MTU probe timeout at %u, using %u\n",
            sess->mtu_probe_size, sess->mtu);

    /* Continue binary search downward */
    pool_mtu_send_probe(sess);
}

uint16_t pool_mtu_effective(struct pool_session *sess)
{
    return sess->mtu;
}

/*
 * A session's configured MTU window (pool_config.c). The search starts over
 * inside it: a probe in flight, and the bounds already measured, describe
 * the old window. The MTU in use is clamped into the new one at once. Runs
 * on the session's rx thread, which owns the MTU state, as every caller
 * here does.
 */
void pool_mtu_apply_window(struct pool_session *sess, uint16_t lo, uint16_t hi)
{
    if (lo < POOL_MIN_MTU)
        lo = POOL_MIN_MTU;
    if (hi > POOL_DEFAULT_MTU)
        hi = POOL_DEFAULT_MTU;
    if (hi < lo)
        hi = lo;
    sess->mtu_probing = 0;
    sess->mtu_probe_size = 0;
    sess->mtu_probe_lo = lo;
    sess->mtu_probe_hi = hi;
    if (sess->mtu > hi)
        sess->mtu = hi;
    else if (sess->mtu < lo)
        sess->mtu = lo;
    sess->telemetry.mtu_current = sess->mtu;
}
