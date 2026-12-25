#ifndef POOL_WFP_VERDICT_H
#define POOL_WFP_VERDICT_H

/*
 * Pure C99 protocol verdict, probe-response validator, and peer capability
 * cache for Windows any-port POOL interception.
 *
 * Included by both pool.sys (pool_km_wfp.c / pool_km_flow.c /
 * pool_km_session.c) and tests/unit/test_wfp_anyport.c so the unit tests
 * execute the exact logic the kernel driver runs (matching the pattern in
 * pool_wfp_ports.h).
 *
 * Deliberately free of WDK and Win32 types; callers provide their own lock
 * around struct pool_wfp_peer_cache and their own wall-clock / monotonic
 * nanosecond timestamps.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../common/pool_hs2.h"

/* Inbound first-segment verdicts */
#define POOL_WFP_V_WAIT 0   /* partial INIT header; wait for more bytes */
#define POOL_WFP_V_TCP  1   /* not a valid POOL INIT; pass through as plain TCP */
#define POOL_WFP_V_POOL 2   /* valid POOL INIT; accept POOL handshake */

/* Maximum handshake payload size accepted on the wire (matches POOL_HS_BUF_SIZE) */
#define POOL_WFP_INIT_MAX ((size_t)(POOL_HS2_RESP_ID_FIXED_PQ + POOL_KEL_MAX_LEN))

/* Outbound peer capability cache states */
#define POOL_WFP_PEER_UNKNOWN 0
#define POOL_WFP_PEER_YES     1
#define POOL_WFP_PEER_NO      2

#define POOL_WFP_PEER_CACHE_SIZE 256
#define POOL_WFP_PEER_YES_TTL_NS (15ULL * 60ULL * 1000000000ULL)
#define POOL_WFP_PEER_NO_TTL_NS  (5ULL * 60ULL * 1000000000ULL)

static inline uint16_t pool_wfp_get_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint64_t pool_wfp_get_be64(const uint8_t *p)
{
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           (uint64_t)p[7];
}

/*
 * Check common invariants of a 48-byte handshake header (INIT or CHALLENGE):
 * reserved0 == 0, flags == 0, session_id (20..35) all zero, channel == 0,
 * reserved1 == 0, timestamp within POOL_HS2_TS_WINDOW_SEC of now_ns, and
 * payload_len inside [min_plen, POOL_WFP_INIT_MAX].
 */
static inline int pool_wfp_hs_hdr_valid(const uint8_t *buf, uint64_t now_ns,
                                        size_t min_plen, size_t max_plen)
{
    uint64_t ts, diff, window;
    uint16_t plen;
    size_t i;

    if (buf[1] != 0 || buf[2] != 0 || buf[3] != 0)
        return 0;
    for (i = 20; i < 36; i++) {
        if (buf[i] != 0)
            return 0;
    }
    if (buf[46] != 0 || buf[47] != 0)
        return 0;

    ts = pool_wfp_get_be64(buf + 36);
    diff = (ts > now_ns) ? (ts - now_ns) : (now_ns - ts);
    window = (uint64_t)POOL_HS2_TS_WINDOW_SEC * 1000000000ULL;
    if (diff > window)
        return 0;

    plen = pool_wfp_get_be16(buf + 44);
    if ((size_t)plen < min_plen || (size_t)plen > max_plen)
        return 0;

    return 1;
}

/*
 * Decide whether an inbound client stream on any port starts with a POOL
 * handshake INIT that this node's responder will answer: one of
 * POOL_VERSION, and only when kem_present != 0, since every handshake
 * carries the ML-KEM-768 exchange and a node without its KEM key answers
 * none (the stream then stays the application's plain TCP).
 *
 * Mirrors pool_tko_verdict() in linux/pool_takeover.c.
 */
static inline int pool_wfp_inbound_verdict(const uint8_t *buf, size_t len,
                                           uint64_t now_ns, int kem_present)
{
    uint8_t b0;

    if (!buf || len < 1)
        return POOL_WFP_V_WAIT;

    b0 = buf[0];
    if (!kem_present || b0 != (uint8_t)((POOL_VERSION << 4) | POOL_PKT_INIT))
        return POOL_WFP_V_TCP;

    if (len < POOL_HEADER_SIZE)
        return POOL_WFP_V_WAIT;

    if (!pool_wfp_hs_hdr_valid(buf, now_ns, (size_t)POOL_HS2_INIT_MIN,
                               POOL_WFP_INIT_MAX))
        return POOL_WFP_V_TCP;

    return POOL_WFP_V_POOL;
}

/*
 * Validate the 48-byte response header returned by an outbound WSK probe.
 * Returns 1 if the header is a well-formed CHALLENGE of expect_version
 * (which must be POOL_VERSION) inside the P10 timestamp window, with a
 * payload long enough for the responder's KEM key, 0 otherwise.
 */
static inline int pool_wfp_challenge_valid(const uint8_t *buf, size_t len,
                                           uint64_t now_ns,
                                           uint8_t expect_version)
{
    size_t min_plen;

    if (!buf || len < POOL_HEADER_SIZE)
        return 0;

    if (expect_version != POOL_VERSION ||
        buf[0] != (uint8_t)((expect_version << 4) | POOL_PKT_CHALLENGE))
        return 0;

    min_plen = (size_t)POOL_HS2_CHAL_FIXED_PQ;

    return pool_wfp_hs_hdr_valid(buf, now_ns, min_plen, POOL_WFP_INIT_MAX);
}

/* ---- Peer capability cache (caller provides synchronization) ---- */

struct pool_wfp_peer_entry {
    uint8_t  addr[16];
    uint16_t port;
    uint8_t  state;
    uint8_t  used;
    uint64_t expires_ns;
    uint64_t last_used_ns;
};

struct pool_wfp_peer_cache {
    struct pool_wfp_peer_entry entries[POOL_WFP_PEER_CACHE_SIZE];
};

static inline void pool_wfp_peer_cache_init(struct pool_wfp_peer_cache *c)
{
    if (c)
        memset(c, 0, sizeof(*c));
}

static inline int pool_wfp_peer_cache_lookup(struct pool_wfp_peer_cache *c,
                                             const uint8_t addr[16],
                                             uint16_t port, uint64_t now_ns)
{
    int i;

    if (!c || !addr)
        return POOL_WFP_PEER_UNKNOWN;

    for (i = 0; i < POOL_WFP_PEER_CACHE_SIZE; i++) {
        struct pool_wfp_peer_entry *e = &c->entries[i];
        if (!e->used)
            continue;
        if (e->port == port && memcmp(e->addr, addr, 16) == 0) {
            if (now_ns >= e->expires_ns) {
                memset(e, 0, sizeof(*e));
                return POOL_WFP_PEER_UNKNOWN;
            }
            e->last_used_ns = now_ns;
            return (int)e->state;
        }
    }
    return POOL_WFP_PEER_UNKNOWN;
}

static inline void pool_wfp_peer_cache_set(struct pool_wfp_peer_cache *c,
                                           const uint8_t addr[16],
                                           uint16_t port, uint8_t state,
                                           uint64_t now_ns)
{
    int i;
    int target = -1;
    int lru = 0;
    uint64_t ttl;

    if (!c || !addr)
        return;
    if (state != POOL_WFP_PEER_YES && state != POOL_WFP_PEER_NO)
        return;

    ttl = (state == POOL_WFP_PEER_YES) ? POOL_WFP_PEER_YES_TTL_NS
                                       : POOL_WFP_PEER_NO_TTL_NS;

    for (i = 0; i < POOL_WFP_PEER_CACHE_SIZE; i++) {
        struct pool_wfp_peer_entry *e = &c->entries[i];
        if (e->used && e->port == port && memcmp(e->addr, addr, 16) == 0) {
            target = i;
            break;
        }
        if (!e->used || now_ns >= e->expires_ns) {
            if (!e->used) {
                if (target < 0)
                    target = i;
            } else {
                memset(e, 0, sizeof(*e));
                if (target < 0)
                    target = i;
            }
        } else if (e->last_used_ns < c->entries[lru].last_used_ns) {
            lru = i;
        }
    }

    if (target < 0)
        target = lru;

    memcpy(c->entries[target].addr, addr, 16);
    c->entries[target].port = port;
    c->entries[target].state = state;
    c->entries[target].used = 1;
    c->entries[target].expires_ns = now_ns + ttl;
    c->entries[target].last_used_ns = now_ns;
}

static inline void pool_wfp_peer_cache_invalidate(struct pool_wfp_peer_cache *c,
                                                  const uint8_t addr[16],
                                                  uint16_t port)
{
    int i;

    if (!c || !addr)
        return;

    for (i = 0; i < POOL_WFP_PEER_CACHE_SIZE; i++) {
        struct pool_wfp_peer_entry *e = &c->entries[i];
        if (e->used && e->port == port && memcmp(e->addr, addr, 16) == 0) {
            memset(e, 0, sizeof(*e));
            return;
        }
    }
}

#endif /* POOL_WFP_VERDICT_H */
