/*
 * pool_config.c - POOL per-session configuration and rollback
 *
 * Implements the CONFIG (0x8) and ROLLBACK (0x9) handlers of PROTOCOL.md
 * section 8. Each session carries its own versioned configuration
 * (struct pool_session_config, pool_internal.h): the rekey limits, the
 * heartbeat interval and the MTU window that session runs with. A CONFIG
 * proposes a new version for the session it arrived on and no other. It is
 * applied tentatively; the peer's echo of POOL_FLAG_CONFIG_CONFIRM_REQ
 * confirms it, and so does silence at the deadline (P07, section 13.7);
 * only an explicit ROLLBACK restores the last confirmed version.
 *
 * The values are the peer's proposal, so each one is bounded before it is
 * stored, and the bounds only let a session become stricter than the
 * node's defaults: rekey limits at most POOL_REKEY_PACKETS and
 * POOL_REKEY_SEC, an MTU window inside [POOL_MIN_MTU, POOL_DEFAULT_MTU],
 * and a heartbeat no faster than the heartbeat thread runs
 * (POOL_HEARTBEAT_SEC) and no slower than POOL_CFG_HB_MAX_SEC, well inside
 * the 90 s a silent IP 253 peer is given. The payload's puzzle_difficulty
 * is read and ignored: the puzzle is this node's admission policy for
 * every client, which no peer sets.
 *
 * This implementation applies CONFIG proposals; it does not originate them.
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <crypto/hash.h>
#include <crypto/algapi.h>   /* crypto_memneq() (crypto/utils.h on newer kernels) */

#include "pool_internal.h"

/* On-wire CONFIG payload */
struct pool_config_payload {
    uint32_t version;
    uint32_t prev_version;
    uint8_t  config_hash[POOL_HMAC_SIZE];
    uint8_t  prev_hash[POOL_HMAC_SIZE];
    uint64_t timestamp;
    uint64_t rollback_deadline_ns;
    uint8_t  puzzle_difficulty;   /* ignored: see the top of this file */
    uint8_t  reserved;
    uint16_t heartbeat_sec;
    uint32_t rekey_packets;
    uint32_t rekey_sec;
    uint16_t mtu_min;
    uint16_t mtu_max;
} __attribute__((packed));

/*
 * Bounds on the proposed fields. A proposal outside them is clamped, and
 * the clamp only ever moves a value toward the node's own default, so no
 * peer can make its session rekey less often or probe past the default MTU.
 * The rekey floors keep a peer from asking for a rekey storm: a rekey is a
 * fresh X25519 exchange, and 2^16 packets or 60 s is still far more often
 * than the defaults.
 */
#define POOL_CFG_HB_MIN_SEC     POOL_HEARTBEAT_SEC  /* the heartbeat thread's period */
#define POOL_CFG_HB_MAX_SEC     30
#define POOL_CFG_REKEY_PKTS_MIN ((uint32_t)1 << 16)
#define POOL_CFG_REKEY_PKTS_MAX POOL_REKEY_PACKETS
#define POOL_CFG_REKEY_SEC_MIN  60
#define POOL_CFG_REKEY_SEC_MAX  POOL_REKEY_SEC
#define POOL_CFG_MTU_LO         POOL_MIN_MTU
#define POOL_CFG_MTU_HI         POOL_DEFAULT_MTU

/*
 * The version ceiling. version only rises (the next CONFIG must be strictly
 * greater), so a peer that sent 0xFFFFFFFF would park its session at the
 * top and every later CONFIG on it would be refused. 1<<24 is five years of
 * one config every ten seconds, and the field stays uint32_t on the wire.
 * The floor of 1 is the initial version pool_config_session_init() stores.
 */
#define POOL_CFG_VERSION_MIN    1
#define POOL_CFG_VERSION_MAX    ((uint32_t)1 << 24)

/*
 * The deadline is an absolute ktime instant. It must lie strictly in the
 * future and no more than 24 hours out: long enough for any confirmation
 * round-trip, short enough that a tentative config cannot stay unconfirmed
 * for the life of the session. One already past, or one too far out, is
 * refused, not clamped: clamping it changes what the proposal means.
 */
#define POOL_CFG_DEADLINE_MAX  (24ULL * 3600ULL * 1000000000ULL) /* 24 h */

/* Clamp one field into range; the warning is the "peer had to be overruled"
 * signal, so it is emitted only when the value actually moved. */
static uint32_t pool_cfg_clamp(uint32_t val, uint32_t lo, uint32_t hi,
                               const char *what)
{
    uint32_t v = val;

    if (v < lo)
        v = lo;
    else if (v > hi)
        v = hi;
    if (v != val)
        pr_warn_ratelimited("POOL: CONFIG %s %u out of range [%u, %u] - clamped\n",
                            what, val, lo, hi);
    return v;
}

/*
 * S05: config_lock serializes every configuration operation. A session's
 * CONFIG and ROLLBACK run on its rx thread, its deadline check on the
 * heartbeat thread; the lock keeps the two from interleaving on the same
 * session's state. It sits above send_lock: nothing here sends while
 * holding it.
 */
static DEFINE_MUTEX(config_lock);

/* The configuration a session starts with: the node's defaults, version 1,
 * confirmed. Called when a slot is set up for a session and when it is
 * reset for the next one, so a tenant never inherits the last one's. */
void pool_config_session_init(struct pool_session *sess)
{
    struct pool_session_config *c = &sess->config;

    mutex_lock(&config_lock);
    memset(c, 0, sizeof(*c));
    c->cur.version = 1;
    c->cur.heartbeat_sec = POOL_HEARTBEAT_SEC;
    c->cur.rekey_packets = POOL_REKEY_PACKETS;
    c->cur.rekey_sec = POOL_REKEY_SEC;
    c->cur.mtu_min = POOL_MIN_MTU;
    c->cur.mtu_max = POOL_DEFAULT_MTU;
    c->cur.timestamp = ktime_get_ns();
    c->last_confirmed = c->cur;
    c->tentative = 0;
    mutex_unlock(&config_lock);
}

/*
 * Parse one CONFIG payload into cfg.
 *
 * Returns 0 when the payload is usable, -EINVAL when the version fields or
 * the deadline are out of range (refused whole: see above). The other
 * fields are clamped.
 */
static int payload_to_config(const struct pool_config_payload *pl,
                             struct pool_runtime_config *cfg)
{
    uint32_t mtu_min, mtu_max;
    uint32_t version = be32_to_cpu(pl->version);
    uint32_t prev_version = be32_to_cpu(pl->prev_version);
    uint64_t deadline = be64_to_cpu(pl->rollback_deadline_ns);
    uint64_t now = ktime_get_ns();

    if (version < POOL_CFG_VERSION_MIN || version > POOL_CFG_VERSION_MAX) {
        pr_warn_ratelimited("POOL: CONFIG version %u out of range [%u, %u] - rejected\n",
                            version, POOL_CFG_VERSION_MIN,
                            POOL_CFG_VERSION_MAX);
        return -EINVAL;
    }
    if (prev_version < POOL_CFG_VERSION_MIN ||
        prev_version > POOL_CFG_VERSION_MAX) {
        pr_warn_ratelimited("POOL: CONFIG prev_version %u out of range [%u, %u] - rejected\n",
                            prev_version, POOL_CFG_VERSION_MIN,
                            POOL_CFG_VERSION_MAX);
        return -EINVAL;
    }
    if (deadline <= now || deadline > now + POOL_CFG_DEADLINE_MAX) {
        pr_warn_ratelimited("POOL: CONFIG rollback_deadline_ns %llu not in (now, now + %llu] - rejected\n",
                            deadline, POOL_CFG_DEADLINE_MAX);
        return -EINVAL;
    }

    cfg->version = version;
    cfg->prev_version = prev_version;
    memcpy(cfg->config_hash, pl->config_hash, POOL_HMAC_SIZE);
    memcpy(cfg->prev_hash, pl->prev_hash, POOL_HMAC_SIZE);
    cfg->timestamp = be64_to_cpu(pl->timestamp);
    cfg->rollback_deadline_ns = deadline;
    cfg->heartbeat_sec = (uint16_t)pool_cfg_clamp(
        be16_to_cpu(pl->heartbeat_sec), POOL_CFG_HB_MIN_SEC,
        POOL_CFG_HB_MAX_SEC, "heartbeat_sec");
    cfg->rekey_packets = pool_cfg_clamp(be32_to_cpu(pl->rekey_packets),
        POOL_CFG_REKEY_PKTS_MIN, POOL_CFG_REKEY_PKTS_MAX, "rekey_packets");
    cfg->rekey_sec = pool_cfg_clamp(be32_to_cpu(pl->rekey_sec),
        POOL_CFG_REKEY_SEC_MIN, POOL_CFG_REKEY_SEC_MAX, "rekey_sec");

    mtu_min = pool_cfg_clamp(be16_to_cpu(pl->mtu_min), POOL_CFG_MTU_LO,
                             POOL_CFG_MTU_HI, "mtu_min");
    mtu_max = pool_cfg_clamp(be16_to_cpu(pl->mtu_max), POOL_CFG_MTU_LO,
                             POOL_CFG_MTU_HI, "mtu_max");
    /* An inverted window is meaningless: widen mtu_max up to mtu_min. */
    if (mtu_max < mtu_min) {
        pr_warn_ratelimited("POOL: CONFIG mtu window inverted (min %u > max %u)\n",
                            mtu_min, mtu_max);
        mtu_max = mtu_min;
    }
    cfg->mtu_min = (uint16_t)mtu_min;
    cfg->mtu_max = (uint16_t)mtu_max;
    return 0;
}

/*
 * Verify that a ROLLBACK names the config it is rolling back from.
 * config_hash / prev_hash are the wire hashes of the config that was
 * applied and of the one it replaced (PROTOCOL.md section 8), compared in
 * constant time. A mismatch means the peer's view of the chain is not
 * ours, so the rollback is refused rather than restoring a config the peer
 * never proposed.
 */
static int config_hashes_match(const struct pool_config_payload *pl,
                               const struct pool_runtime_config *cur)
{
    return !crypto_memneq(pl->config_hash, cur->config_hash,
                          POOL_HMAC_SIZE) &&
           !crypto_memneq(pl->prev_hash, cur->prev_hash, POOL_HMAC_SIZE);
}

void pool_config_handle_config(struct pool_session *sess,
                               const uint8_t *payload, uint32_t plen)
{
    struct pool_session_config *c = &sess->config;
    struct pool_config_payload pl;
    /* Zeroed so a field payload_to_config() ever leaves unset can never
     * reach the session's config as stack garbage */
    struct pool_runtime_config proposed = {};
    uint32_t before;

    if (plen < sizeof(pl)) {
        pr_warn("POOL: CONFIG packet too short (%u < %zu)\n",
                plen, sizeof(pl));
        return;
    }

    memcpy(&pl, payload, sizeof(pl));
    if (payload_to_config(&pl, &proposed)) {
        pr_warn("POOL: CONFIG rejected: payload out of range\n");
        return;
    }

    mutex_lock(&config_lock);

    /* Validate: version must be strictly increasing */
    if (proposed.version <= c->cur.version) {
        pr_warn("POOL: CONFIG rejected: version %u <= current %u\n",
                proposed.version, c->cur.version);
        mutex_unlock(&config_lock);
        return;
    }

    /* Validate: prev_version must match current */
    if (proposed.prev_version != c->cur.version) {
        pr_warn("POOL: CONFIG rejected: prev_version %u != current %u\n",
                proposed.prev_version, c->cur.version);
        mutex_unlock(&config_lock);
        return;
    }

    /* The one it replaces is kept for the journal and the hash check;
     * the rollback target is last_confirmed, which only moves on a
     * confirmation, so a second unconfirmed apply cannot launder the
     * first into "the previous one". */
    c->prev = c->cur;
    before = c->cur.version;
    c->cur = proposed;
    c->tentative = 1;

    mutex_unlock(&config_lock);

    /* The MTU search moves into the new window (rx thread: it owns the
     * MTU state) */
    pool_mtu_apply_window(sess, proposed.mtu_min, proposed.mtu_max);
    sess->telemetry.config_version = proposed.version;

    pr_info("POOL: session %d config v%u applied tentatively\n",
            (int)(sess - pool.sessions), proposed.version);

    pool_journal_add(POOL_JOURNAL_CONFIG, before, proposed.version,
                     "config-apply", 12);

    /* Send ACK to confirm receipt, and request confirmation of the
     * tentative apply: the peer echoes POOL_FLAG_CONFIG_CONFIRM_REQ back
     * in its own ACK, which is what pool_config_confirm() runs on. */
    pool_net_send_packet(sess, POOL_PKT_ACK,
                         POOL_FLAG_CONFIG_LOCK | POOL_FLAG_CONFIG_CONFIRM_REQ,
                         0, NULL, 0);
}

void pool_config_handle_rollback(struct pool_session *sess,
                                 const uint8_t *payload, uint32_t plen)
{
    struct pool_session_config *c = &sess->config;
    uint32_t from_version, to_version;
    uint16_t mtu_min, mtu_max;
    struct pool_config_payload pl;

    /*
     * A ROLLBACK that carries a payload names the config it is rolling
     * back from. It is checked under the lock, against the config actually
     * in force on this session, before anything is restored.
     */
    mutex_lock(&config_lock);

    if (!c->tentative) {
        pr_warn("POOL: ROLLBACK received but no tentative config active\n");
        mutex_unlock(&config_lock);
        return;
    }
    if (payload && plen >= sizeof(pl)) {
        memcpy(&pl, payload, sizeof(pl));
        if (be32_to_cpu(pl.version) != c->cur.version ||
            !config_hashes_match(&pl, &c->cur)) {
            pr_warn("POOL: ROLLBACK rejected: names v%u (current v%u) or "
                    "hash mismatch\n", be32_to_cpu(pl.version),
                    c->cur.version);
            mutex_unlock(&config_lock);
            return;
        }
    }

    /* Restore the last CONFIRMED configuration, never prev, which may
     * itself be an unconfirmed apply. Its deadline is gone. */
    from_version = c->cur.version;
    c->cur = c->last_confirmed;
    c->cur.rollback_deadline_ns = 0;
    c->tentative = 0;
    to_version = c->cur.version;
    mtu_min = c->cur.mtu_min;
    mtu_max = c->cur.mtu_max;

    mutex_unlock(&config_lock);

    pool_mtu_apply_window(sess, mtu_min, mtu_max);
    sess->telemetry.config_version = to_version;

    pr_info("POOL: session %d config rolled back v%u -> v%u\n",
            (int)(sess - pool.sessions), from_version, to_version);
    pool_journal_add(POOL_JOURNAL_CONFIG, from_version, to_version,
                     "rollback", 8);

    /* ACK the rollback */
    pool_net_send_packet(sess, POOL_PKT_ACK, POOL_FLAG_ROLLBACK_RDY,
                         0, NULL, 0);
}

/* Commit the tentative config as confirmed; config_lock held. The one
 * place last_confirmed moves. */
static uint32_t pool_config_commit_locked(struct pool_session_config *c)
{
    c->cur.rollback_deadline_ns = 0;
    c->last_confirmed = c->cur;
    c->tentative = 0;
    return c->cur.version;
}

void pool_config_check_deadline(struct pool_session *sess)
{
    struct pool_session_config *c = &sess->config;
    uint32_t confirmed;

    mutex_lock(&config_lock);
    /* A tentative config always has a deadline in the future when it is
     * applied (payload_to_config refuses any other), so it is never 0
     * here. Silence is confirmation, not failure: P07 forbids forcing a
     * rollback by suppressing a single packet. */
    if (!c->tentative || ktime_get_ns() < c->cur.rollback_deadline_ns) {
        mutex_unlock(&config_lock);
        return;
    }
    confirmed = pool_config_commit_locked(c);
    mutex_unlock(&config_lock);

    sess->telemetry.config_version = confirmed;
    pr_info("POOL: session %d config v%u deadline passed with no CONFIRM - "
            "silence treated as confirmation (P07, spec 13.7)\n",
            (int)(sess - pool.sessions), confirmed);
    pool_journal_add(POOL_JOURNAL_CONFIG, confirmed, confirmed,
                     "config-confirm", 14);
}

void pool_config_confirm(struct pool_session *sess)
{
    struct pool_session_config *c = &sess->config;
    uint32_t confirmed;

    mutex_lock(&config_lock);
    if (!c->tentative) {
        mutex_unlock(&config_lock);
        return;
    }
    confirmed = pool_config_commit_locked(c);
    mutex_unlock(&config_lock);

    pr_info("POOL: session %d config v%u confirmed\n",
            (int)(sess - pool.sessions), confirmed);
    pool_journal_add(POOL_JOURNAL_CONFIG, confirmed, confirmed,
                     "config-confirm", 14);
}
