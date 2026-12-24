/*
 * pool_journal.c - POOL change journal (audit trail)
 *
 * Append-only journal of all state changes for compliance
 * and forensic analysis.
 *
 * Lock order (journal is the innermost lock):
 *   sessions_lock > journal_lock > pool_pcr_mutex
 * Nothing taken here is ever taken while journal_lock is held, so the
 * journal can be entered from under a session, a session table or a
 * procfs read. pool_tpm_extend() takes pool_pcr_mutex on the way out of
 * the hashing block, below journal_lock.
 */

#include <linux/slab.h>
#include <linux/atomic.h>
#include <linux/time.h>
#include <crypto/hash.h>

#include "pool_internal.h"

#define POOL_JOURNAL_MAX 1024

/*
 * The ceiling detail_length can carry. The field is a uint16_t (linux/pool.h)
 * and detail_len is an int used raw in both the store below and the hash, so
 * an argument over 65535 would wrap the stored length while the hash still
 * consumed all of it — a verifier recomputing the chain would read an entry
 * whose declared length disagrees with the bytes it covers. Every caller in
 * the tree passes a short literal today; this is the guard that keeps the
 * next one from being the first, and it is what the Windows driver already
 * does (windows/driver/pool_km_session.c:414).
 */
#define POOL_JOURNAL_DETAIL_MAX 0xFFFF

int pool_journal_init(void)
{
    pool.journal = kzalloc(sizeof(struct pool_journal_entry) * POOL_JOURNAL_MAX,
                           GFP_KERNEL);
    if (!pool.journal)
        return -ENOMEM;
    atomic_set(&pool.journal_count, 0);
    pool.journal_degraded = 0;
    pool.journal_max = POOL_JOURNAL_MAX;
    mutex_init(&pool.journal_lock);
    return 0;
}

void pool_journal_cleanup(void)
{
    kfree(pool.journal);
    pool.journal = NULL;
    atomic_set(&pool.journal_count, 0);
    pool.journal_degraded = 0;
}

void pool_journal_add(uint16_t change_type, uint32_t ver_before,
                      uint32_t ver_after, const void *detail, int detail_len)
{
    struct pool_journal_entry *e;
    struct crypto_shash *sha;
    SHASH_DESC_ON_STACK(desc, NULL);
    int count;
    int hashed = 0;
    int degraded;
    /*
     * Clamped here, above the lock and before either use, so the stored
     * length and the hashed length are the same number by construction.
     * Truncated, not dropped: the first POOL_JOURNAL_DETAIL_MAX bytes are
     * still worth recording, and the hash then covers exactly what the
     * entry declares. Clamping only at the store would have the hash run
     * past the bytes the entry says it contains.
     */
    int dlen = detail_len;

    if (dlen > (int)POOL_JOURNAL_DETAIL_MAX) {
        pr_warn_ratelimited("POOL: journal detail %d bytes exceeds %d — truncated\n",
                            dlen, (int)POOL_JOURNAL_DETAIL_MAX);
        dlen = (int)POOL_JOURNAL_DETAIL_MAX;
    }
    if (dlen < 0)
        dlen = 0;

    mutex_lock(&pool.journal_lock);

    count = atomic_read(&pool.journal_count);
    if (count >= pool.journal_max) {
        /* Wrap around (overwrite oldest) */
        memmove(pool.journal, pool.journal + 1,
                sizeof(struct pool_journal_entry) * (pool.journal_max - 1));
        count = pool.journal_max - 1;
    }

    e = &pool.journal[count];
    e->timestamp = ktime_get_real_ns();
    e->config_ver_before = ver_before;
    e->config_ver_after = ver_after;
    e->change_type = change_type;
    e->detail_length = (uint16_t)dlen;

    /* Compute change hash (T5: Merkle chain — includes previous entry hash) */
    sha = crypto_alloc_shash("sha256", 0, 0);
    if (!IS_ERR(sha)) {
        desc->tfm = sha;
        if (crypto_shash_init(desc)) {
            pr_warn_ratelimited("POOL: journal shash init failed\n");
        } else {
            if (count > 0) {
                const uint8_t *prev_hash = pool.journal[count - 1].change_hash;
                if (crypto_shash_update(desc, prev_hash, 32))
                    goto unhashed;
            }
            if (crypto_shash_update(desc, (uint8_t *)&e->timestamp, 8) ||
                crypto_shash_update(desc, (uint8_t *)&change_type, 2))
                goto unhashed;
            if (detail && dlen > 0 &&
                crypto_shash_update(desc, detail, dlen))
                goto unhashed;
            if (crypto_shash_final(desc, e->change_hash))
                goto unhashed;
            hashed = 1;
        }
unhashed:
        crypto_free_shash(sha);
    }

    /*
     * MISC-01: an entry nobody hashed is not an unhashed zero — it is a
     * marker, so a remote verifier comparing chain heads can never read
     * "our chains agree" out of a journal that stopped being hashed.
     * journal_degraded makes the loss visible in procfs and syslog too;
     * the first occurrence warns, later ones stay quiet.
     *
     * The sentinel must be stamped BEFORE the PCR extend: the extend
     * feeds e->change_hash into the TPM chain, and stamping after it fed
     * the stale (zeroed) hash from a failed shash_init into the PCR
     * instead of the sentinel the entry actually carries.
     */
    if (!hashed) {
        memset(e->change_hash, 0xA5, 32);
        degraded = !pool.journal_degraded;
        pool.journal_degraded = 1;
        if (degraded)
            pr_warn_ratelimited("POOL: journal chain degraded — sha256 "
                                "unavailable, entries are no longer hashed "
                                "(T7 commitment is void from entry %d)\n",
                                count);
    }

    /* T3: Extend PCR with this journal entry's hash (only when a
     * transform was allocated, as before; a failed alloc has no hash
     * to extend, sentinel or otherwise). */
    if (!IS_ERR(sha))
        pool_tpm_extend(e->change_hash, 32);

    atomic_set(&pool.journal_count, count + 1);
    mutex_unlock(&pool.journal_lock);
}

/*
 * pool_journal_head - Copy the Merkle chain head (hash of the newest entry).
 * Zeroes out if the journal is empty. out must be a 32-byte buffer.
 *
 * T7: the chain head is a commitment to the entire journal history. It is
 * periodically published to syslog and to peers (heartbeat journal_head
 * field) so retroactive rewrites of the local journal are detectable from
 * outside the modifiable domain.
 */
void pool_journal_head(uint8_t out[32])
{
    int count;

    mutex_lock(&pool.journal_lock);
    count = atomic_read(&pool.journal_count);
    if (count > 0)
        memcpy(out, pool.journal[count - 1].change_hash, 32);
    else
        memset(out, 0, 32);
    mutex_unlock(&pool.journal_lock);
}

/* MISC-01: T7 visibility for a chain that stopped being hashed. */
int pool_journal_degraded(void)
{
    return pool.journal_degraded;
}
