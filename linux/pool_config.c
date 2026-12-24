/*
 * pool_config.c - POOL Atomic Configuration & Rollback
 *
 * Implements CONFIG (0x8) and ROLLBACK (0x9) packet handlers as specified
 * in PROTOCOL.md §8. Provides versioned configuration with automatic
 * rollback on deadline expiry.
 *
 * Config state is per-session and includes:
 *   - Puzzle difficulty
 *   - Heartbeat interval
 *   - Rekey interval/threshold
 *   - MTU constraints
 *
 * Changes are tentatively applied and auto-rolled-back if not confirmed.
 *
 * MISC-02: current_config is GLOBAL across every session, and the CONFIG
 * payload is peer-controlled. payload_to_config() therefore bounds each
 * field against a compile-time range before anything is stored, so one
 * peer cannot set the world for the others — in particular it cannot push
 * the puzzle difficulty under P11's minimum or shrink the MTU window below
 * what a fragmented DATA packet still needs.
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <crypto/hash.h>

#include "pool_internal.h"

/* Configuration parameters that can be changed at runtime */
struct pool_runtime_config {
    uint32_t version;
    uint32_t prev_version;
    uint8_t  config_hash[POOL_HMAC_SIZE];
    uint8_t  prev_hash[POOL_HMAC_SIZE];
    uint64_t timestamp;
    uint64_t rollback_deadline_ns;
    uint8_t  puzzle_difficulty;
    uint16_t heartbeat_sec;
    uint32_t rekey_packets;
    uint32_t rekey_sec;
    uint16_t mtu_min;
    uint16_t mtu_max;
};

/* On-wire CONFIG payload */
struct pool_config_payload {
    uint32_t version;
    uint32_t prev_version;
    uint8_t  config_hash[POOL_HMAC_SIZE];
    uint8_t  prev_hash[POOL_HMAC_SIZE];
    uint64_t timestamp;
    uint64_t rollback_deadline_ns;
    uint8_t  puzzle_difficulty;
    uint8_t  reserved;
    uint16_t heartbeat_sec;
    uint32_t rekey_packets;
    uint32_t rekey_sec;
    uint16_t mtu_min;
    uint16_t mtu_max;
} __attribute__((packed));

/*
 * MISC-02: compile-time bounds on the peer-controlled fields. Every one of
 * them lands in current_config, which is global across all sessions, so an
 * out-of-range value from one peer would otherwise apply to all of them.
 */
#define POOL_CFG_PUZZLE_MIN     POOL_PUZZLE_DIFFICULTY   /* P11 floor, §13.8 */
#define POOL_CFG_PUZZLE_MAX     32
#define POOL_CFG_HB_MIN_SEC     1
#define POOL_CFG_HB_MAX_SEC     3600
#define POOL_CFG_REKEY_PKTS_MIN ((uint32_t)1 << 8)
#define POOL_CFG_REKEY_PKTS_MAX 0xFFFFFFFFu
#define POOL_CFG_REKEY_SEC_MIN  1
#define POOL_CFG_REKEY_SEC_MAX  86400
#define POOL_CFG_MTU_CEIL       POOL_MAX_PAYLOAD

/*
 * The version ceiling. version and prev_version were the two fields
 * payload_to_config() stored raw, and version is the one that pins the
 * global: current_config.version only ever rises and the next CONFIG is
 * accepted only when its version is strictly greater, so a peer sending
 * 0xFFFFFFFF would park the whole module at 4294967295 and every later
 * CONFIG from every peer would be rejected for the life of the module --
 * one peer's out-of-range field, exactly the leak MISC-02 is about.
 *
 * 1<<24 is not a guess at a workload: at one config every ten seconds it is
 * five years of configs, and the field is uint32_t so nothing on the wire
 * changes. The floor of 1 is the initial value pool_config_init() stores; a
 * version of 0 is below it, so no peer can hand back a version this module
 * has already passed. For prev_version the floor has one live effect -- a
 * peer that counts from 0 has its 0 lifted to the module's own initial
 * version, which is the only case where the two readings of "this is my
 * first config" differ, and it reverts as soon as the first config applies.
 */
#define POOL_CFG_VERSION_MIN    1
#define POOL_CFG_VERSION_MAX    ((uint32_t)1 << 24)

/*
 * The MTU floor. The audit asks for at least sizeof(struct pool_frag_header)
 * + 1, which is well below the header+tag+1 the fragmenter and the takeover
 * chunker subtract. Use the stricter of the two, so a peer-configured window
 * can never make pool_data_mtu() wrap or collapse onto its degenerate 1-byte
 * path — which is what L1-03's fix in pool_data.c relies on.
 */
#define POOL_CFG_MTU_LO  ((sizeof(struct pool_frag_header) + 1 > \
                            POOL_HEADER_SIZE + POOL_TAG_SIZE + 1)      \
                          ? (sizeof(struct pool_frag_header) + 1)      \
                          : (POOL_HEADER_SIZE + POOL_TAG_SIZE + 1))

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
        pr_warn_ratelimited("POOL: CONFIG %s %u out of range [%u, %u] — clamped\n",
                            what, val, lo, hi);
    return v;
}

/*
 * S05: Global config is shared across all sessions. Protect with a
 * mutex to prevent concurrent modification races.
 */
static struct pool_runtime_config current_config;
/*
 * The last CONFIRMED configuration — the only target a rollback may
 * restore. It is updated in exactly one place, pool_config_confirm(),
 * and never by handle_config: saving "whatever is current" as the
 * rollback target made a second tentative config launder the first one,
 * so a rollback after two unconfirmed applies restored the first
 * unconfirmed config and cleared config_tentative, leaving it in force
 * forever. prev_config (below) keeps the immediately preceding config
 * for the journal's before/after versions and for hash verification.
 */
static struct pool_runtime_config last_confirmed;
static struct pool_runtime_config prev_config;
static int config_tentative;  /* 1 if a tentative config is active */
static DEFINE_MUTEX(config_lock);

/*
 * Round 5 (MISC-02, the two fields the clamp pass forgot): the CONFIG
 * deadline is an absolute ktime ns instant, so it is bounded by ktime's own
 * ceiling rather than by an arbitrary number. A peer that sends one below
 * "now" gets an immediate auto-rollback of every session's tentative
 * config; one that sends a huge value gets no rollback at all, defeating
 * the P11/spec guarantee. 0 means "no deadline" — pool_config_confirm()
 * uses exactly that.
 *
 * Round 6: 0 was also the floor of the clamp, and the expiry test only
 * fired when deadline > 0, so a deadline of 0 — or of any instant already
 * past — never expired at all. A deadline is now validated, not clamped,
 * and must lie strictly in the future and no more than 24 hours out:
 * long enough for any confirmation round-trip, short enough that a
 * tentative config cannot sit unconfirmed for the life of the module.
 */
#define POOL_CFG_DEADLINE_MAX  (24ULL * 3600ULL * 1000000000ULL) /* 24 h */

void pool_config_init(void)
{
    memset(&current_config, 0, sizeof(current_config));
    current_config.version = 1;
    current_config.puzzle_difficulty = POOL_PUZZLE_DIFFICULTY;
    current_config.heartbeat_sec = POOL_HEARTBEAT_SEC;
    current_config.rekey_packets = POOL_REKEY_PACKETS;
    current_config.rekey_sec = POOL_REKEY_SEC;
    current_config.mtu_min = POOL_MIN_MTU;
    current_config.mtu_max = POOL_DEFAULT_MTU;
    current_config.timestamp = ktime_get_ns();
    /* The initial config is the first confirmed one: it is what the
     * first tentative config rolls back to. */
    last_confirmed = current_config;
    config_tentative = 0;
}

static void config_to_payload(const struct pool_runtime_config *cfg,
                              struct pool_config_payload *pl)
{
    pl->version = cpu_to_be32(cfg->version);
    pl->prev_version = cpu_to_be32(cfg->prev_version);
    memcpy(pl->config_hash, cfg->config_hash, POOL_HMAC_SIZE);
    memcpy(pl->prev_hash, cfg->prev_hash, POOL_HMAC_SIZE);
    pl->timestamp = cpu_to_be64(cfg->timestamp);
    pl->rollback_deadline_ns = cpu_to_be64(cfg->rollback_deadline_ns);
    pl->puzzle_difficulty = cfg->puzzle_difficulty;
    pl->reserved = 0;
    pl->heartbeat_sec = cpu_to_be16(cfg->heartbeat_sec);
    pl->rekey_packets = cpu_to_be32(cfg->rekey_packets);
    pl->rekey_sec = cpu_to_be32(cfg->rekey_sec);
    pl->mtu_min = cpu_to_be16(cfg->mtu_min);
    pl->mtu_max = cpu_to_be16(cfg->mtu_max);
}

/*
 * Parse one CONFIG payload into `cfg`.
 *
 * Returns 0 when the payload is usable, -EINVAL when a peer-controlled
 * field is out of range. The version fields and the rollback deadline
 * are rejected rather than clamped (round 6): clamping a version of
 * 0xFFFFFFFF down to 1<<24 still let a peer park the global at the
 * ceiling and reject every later CONFIG, and clamping a deadline to
 * 0 made it never expire (pool_config_check_deadline only fired when
 * deadline > 0). The other fields keep the MISC-02 clamp — overruling
 * a peer's puzzle difficulty or heartbeat is safe; overruling its
 * version or deadline changes what the config MEANS, so the whole
 * proposal is refused instead.
 *
 * The deadline is checked against now here, under no lock (ktime_get_ns
 * needs none), so a peer that sends an instant already past — or one
 * more than 24 h out, which would defeat auto-rollback — is refused
 * before anything is stored.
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
        pr_warn_ratelimited("POOL: CONFIG version %u out of range [%u, %u] — rejected\n",
                            version, POOL_CFG_VERSION_MIN,
                            POOL_CFG_VERSION_MAX);
        return -EINVAL;
    }
    if (prev_version < POOL_CFG_VERSION_MIN ||
        prev_version > POOL_CFG_VERSION_MAX) {
        pr_warn_ratelimited("POOL: CONFIG prev_version %u out of range [%u, %u] — rejected\n",
                            prev_version, POOL_CFG_VERSION_MIN,
                            POOL_CFG_VERSION_MAX);
        return -EINVAL;
    }
    if (deadline <= now || deadline > now + POOL_CFG_DEADLINE_MAX) {
        pr_warn_ratelimited("POOL: CONFIG rollback_deadline_ns %llu not in (now, now + %llu] — rejected\n",
                            deadline, POOL_CFG_DEADLINE_MAX);
        return -EINVAL;
    }

    /* MISC-02: bound the peer-controlled fields before storing them.
     * These reach current_config, which every session reads. The two
     * version fields are peer-controlled too and were stored raw; the
     * ceiling on them is what stops one peer's version from pinning the
     * global for the life of the module. */
    cfg->version = version;
    cfg->prev_version = prev_version;
    memcpy(cfg->config_hash, pl->config_hash, POOL_HMAC_SIZE);
    memcpy(cfg->prev_hash, pl->prev_hash, POOL_HMAC_SIZE);
    /*
     * Round 5 (MISC-02, the two fields the clamp pass forgot): timestamp
     * and rollback_deadline_ns are peer-controlled too, and they used to be
     * left unset here — the caller memcpy'd the uninitialized `proposed`
     * into the GLOBAL current_config, so pool_config_check_deadline() acted
     * on stack garbage: a random huge deadline skipped the P11 auto-rollback
     * for every session, a random small one forced an immediate rollback,
     * and the garbage was pr_info'd to dmesg. Both now come off the wire,
     * the deadline bounded like every other field.
     */
    cfg->timestamp = be64_to_cpu(pl->timestamp);
    cfg->rollback_deadline_ns = deadline;
    cfg->puzzle_difficulty = (uint8_t)pool_cfg_clamp(pl->puzzle_difficulty,
        POOL_CFG_PUZZLE_MIN, POOL_CFG_PUZZLE_MAX, "puzzle_difficulty");
    cfg->heartbeat_sec = (uint16_t)pool_cfg_clamp(
        be16_to_cpu(pl->heartbeat_sec), POOL_CFG_HB_MIN_SEC,
        POOL_CFG_HB_MAX_SEC, "heartbeat_sec");
    cfg->rekey_packets = pool_cfg_clamp(be32_to_cpu(pl->rekey_packets),
        POOL_CFG_REKEY_PKTS_MIN, POOL_CFG_REKEY_PKTS_MAX, "rekey_packets");
    cfg->rekey_sec = pool_cfg_clamp(be32_to_cpu(pl->rekey_sec),
        POOL_CFG_REKEY_SEC_MIN, POOL_CFG_REKEY_SEC_MAX, "rekey_sec");

    mtu_min = pool_cfg_clamp(be16_to_cpu(pl->mtu_min), POOL_CFG_MTU_LO,
                             POOL_CFG_MTU_CEIL, "mtu_min");
    mtu_max = pool_cfg_clamp(be16_to_cpu(pl->mtu_max), POOL_CFG_MTU_LO,
                             POOL_CFG_MTU_CEIL, "mtu_max");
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
 * Verify that a rollback target's hashes line up with the config being
 * rolled back from. config_hash / prev_hash are the wire hashes of the
 * config that was applied and of the one it replaced (PROTOCOL.md §8).
 * The comparison is constant-time, like every other hash check in this
 * module. A mismatch means the peer's view of the chain does not match
 * ours, so the rollback is refused rather than restoring a config the
 * peer never actually proposed.
 *
 * Only the hashes the payload carried can be checked: the local
 * current_config and prev_config hashes are what we stored from the
 * CONFIG that applied, so a peer whose prev_hash does not equal the
 * hash of the config it claims to be rolling back from is lying about
 * the chain.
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
    struct pool_config_payload pl;
    /* Zeroed so a field payload_to_config() ever leaves unset can never
     * reach current_config (which is global across every session) as stack
     * garbage — the round-5 timestamp/deadline bug's second half. */
    struct pool_runtime_config proposed = {};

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

    /* MISC-02: the bounds are applied before the lock, so the lock only
     * guards the swap of current_config. pool_config_handle_rollback() and
     * pool_config_check_deadline() below may call pool_net_send_packet(),
     * which takes sess->send_lock, so config_lock sits above send_lock and
     * never below it. */
    mutex_lock(&config_lock);

    /* Validate: version must be strictly increasing */
    if (proposed.version <= current_config.version) {
        pr_warn("POOL: CONFIG rejected: version %u <= current %u\n",
                proposed.version, current_config.version);
        mutex_unlock(&config_lock);
        return;
    }

    /* Validate: prev_version must match current */
    if (proposed.prev_version != current_config.version) {
        pr_warn("POOL: CONFIG rejected: prev_version %u != current %u\n",
                proposed.prev_version, current_config.version);
        mutex_unlock(&config_lock);
        return;
    }

    /* Save current as previous (journal before/after and hash
     * verification only — NOT the rollback target: last_confirmed is
     * the only target a rollback may restore, and it only moves on
     * CONFIRM, so an unconfirmed apply cannot launder a previous
     * tentative config into "the previous one"). */
    memcpy(&prev_config, &current_config, sizeof(prev_config));

    /* Apply tentatively */
    memcpy(&current_config, &proposed, sizeof(current_config));
    config_tentative = 1;

    mutex_unlock(&config_lock);

    /* Update the session's telemetry config version */
    sess->telemetry.config_version = proposed.version;

    pr_info("POOL: config v%u applied tentatively (deadline in %llu ns)\n",
            proposed.version, proposed.rollback_deadline_ns);

    /* Record in journal */
    pool_journal_add(POOL_JOURNAL_CONFIG,
                     prev_config.version, proposed.version,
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
    uint32_t from_version, to_version;
    struct pool_config_payload pl;

    /*
     * A ROLLBACK that carries a payload names the config it is rolling
     * back from. It is checked under the lock, against the config
     * actually installed, before anything is restored: an unconditional
     * rollback (or one verified against a stale snapshot read after an
     * unlock) would let a peer roll back a config it never proposed.
     * The deadline path calls this with no payload and skips the check.
     */
    mutex_lock(&config_lock);

    if (!config_tentative) {
        pr_warn("POOL: ROLLBACK received but no tentative config active\n");
        mutex_unlock(&config_lock);
        return;
    }
    if (payload && plen >= sizeof(pl)) {
        memcpy(&pl, payload, sizeof(pl));
        if (be32_to_cpu(pl.version) != current_config.version ||
            !config_hashes_match(&pl, &current_config)) {
            pr_warn("POOL: ROLLBACK rejected: names v%u (current v%u) or "
                    "hash mismatch\n", be32_to_cpu(pl.version),
                    current_config.version);
            mutex_unlock(&config_lock);
            return;
        }
    }

    pr_info("POOL: rolling back config v%u → v%u\n",
            current_config.version, last_confirmed.version);

    /* Restore the last CONFIRMED configuration — never prev_config,
     * which may itself be an unconfirmed apply. */
    from_version = current_config.version;
    memcpy(&current_config, &last_confirmed, sizeof(current_config));
    /* The restored config is confirmed by definition; its deadline is
     * gone (last_confirmed was snapshotted with the deadline cleared). */
    current_config.rollback_deadline_ns = 0;
    config_tentative = 0;
    to_version = current_config.version;

    mutex_unlock(&config_lock);

    sess->telemetry.config_version = to_version;

    pool_journal_add(POOL_JOURNAL_CONFIG, from_version, to_version,
                     "rollback", 8);

    /* ACK the rollback */
    pool_net_send_packet(sess, POOL_PKT_ACK, POOL_FLAG_ROLLBACK_RDY,
                         0, NULL, 0);
}

void pool_config_check_deadline(struct pool_session *sess)
{
    uint64_t now;

    mutex_lock(&config_lock);
    if (!config_tentative) {
        mutex_unlock(&config_lock);
        return;
    }

    now = ktime_get_ns();
    /* A tentative config always has a deadline: payload_to_config
     * rejects one that is not strictly in the future, so the deadline
     * is never 0 here. The > 0 test that used to gate this is gone —
     * it let a clamped-to-0 deadline never expire. */
    if (now >= current_config.rollback_deadline_ns) {
        uint32_t expired = current_config.version;

        pr_info("POOL: config v%u deadline expired, no CONFIRM — "
                "silence treated as confirmation (P07, spec §13.7)\n",
                expired);
        /*
         * Silence is confirmation, not failure: P07 forbids forcing a
         * rollback by suppressing a single packet, so deadline expiry
         * confirms the tentative config rather than rolling it back.
         * The commit is performed under this same lock, not by unlocking
         * and re-entering through pool_config_confirm(): that function
         * takes config_lock itself, and the re-check below would race
         * with a CONFIRM landing between the unlock and the re-lock.
         * The version captured above is re-checked inside the lock, and
         * the commit is the same three lines pool_config_confirm()
         * performs, plus the telemetry/journal bookkeeping.
         */
        if (config_tentative &&
            current_config.version == expired &&
            current_config.rollback_deadline_ns <= now) {
            current_config.rollback_deadline_ns = 0;
            last_confirmed = current_config;
            config_tentative = 0;
            sess->telemetry.config_version = current_config.version;
            pool_journal_add(POOL_JOURNAL_CONFIG, expired,
                             current_config.version, "config-confirm",
                             14);
        }
        mutex_unlock(&config_lock);
        return;
    }
    mutex_unlock(&config_lock);
}

void pool_config_confirm(struct pool_session *sess)
{
    uint32_t confirmed;

    mutex_lock(&config_lock);
    if (!config_tentative) {
        pr_debug("POOL: config confirm but no tentative config\n");
        mutex_unlock(&config_lock);
        return;
    }

    /*
     * CONFIRM is the one and only place last_confirmed moves. Clearing
     * the deadline alone would leave the rollback target wherever it
     * last was, so a CONFIRM followed by a ROLLBACK would restore a
     * config that was never confirmed at all.
     */
    current_config.rollback_deadline_ns = 0;
    last_confirmed = current_config;
    config_tentative = 0;
    confirmed = current_config.version;
    mutex_unlock(&config_lock);

    pr_info("POOL: config v%u confirmed\n", confirmed);
    pool_journal_add(POOL_JOURNAL_CONFIG, confirmed, confirmed,
                     "config-confirm", 14);
}

uint32_t pool_config_version(void)
{
    uint32_t version;

    mutex_lock(&config_lock);
    version = current_config.version;
    mutex_unlock(&config_lock);
    return version;
}
