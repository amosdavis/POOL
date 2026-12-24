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
 * The hash input is fixed little-endian, not native-endian: the same entry
 * hashes the same on any host, which is what makes the chain recomputable
 * from /proc/pool/journal by a verifier that was not there. The field
 * order, pinned by pool_journal_hash() below and by the unit test, is:
 *
 *     [prev.change_hash (32 bytes), only when count > 0]
 *     timestamp          (8 bytes, LE)
 *     change_type        (2 bytes, LE)
 *     config_ver_before  (4 bytes, LE)
 *     config_ver_after   (4 bytes, LE)
 *     detail_length      (2 bytes, LE)
 *     detail             (detail_length bytes)
 *
 * The versions and the length are hashed now because they were stored and
 * printed but not protected: an entry whose versions had been rewritten
 * verified just as well as one that had not. Entry 0 has no prev hash and
 * hashes only the fields above.
 */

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

/*
 * pool_journal_hash - compute the chain hash of one entry, into `out`.
 *
 * The ONE hash definition: pool_journal_add() stamps a new entry with it
 * and pool_journal_verify() recomputes with it, so the two cannot drift.
 * `prev_hash` is the stored change_hash of the previous entry, or NULL for
 * entry 0. `detail` is the entry's stored bytes (already clamped to
 * POOL_JOURNAL_DETAIL_MAX and already copied into e->detail by the caller),
 * `detail_length` its stored length. Returns 0 on success, -ENOMEM when
 * no transform could be allocated (the caller distinguishes it: the PCR
 * extend runs only when an allocation succeeded), and -EIO for every
 * other failure. Writes `out` only on success.
 *
 * Callers hold journal_lock, so `prev_hash` and the entry's own fields are
 * stable for the duration of the walk.
 */
static int pool_journal_hash(const uint8_t *prev_hash,
                             uint64_t timestamp, uint16_t change_type,
                             uint32_t ver_before, uint32_t ver_after,
                             const uint8_t *detail, uint16_t detail_length,
                             uint8_t out[32])
{
    struct crypto_shash *sha;
    SHASH_DESC_ON_STACK(desc, NULL);
    uint8_t le64[8], le16[2], le32[4];
    int ret = -EIO;

    sha = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(sha))
        return -ENOMEM;
    desc->tfm = sha;
    if (crypto_shash_init(desc)) {
        pr_warn_ratelimited("POOL: journal shash init failed\n");
        goto out;
    }

    if (prev_hash && crypto_shash_update(desc, prev_hash, 32))
        goto out;

    /* Fixed LE encodings, written byte by byte: the hash must not depend
     * on the host's endianness. */
    le64[0] = (uint8_t)timestamp;
    le64[1] = (uint8_t)(timestamp >> 8);
    le64[2] = (uint8_t)(timestamp >> 16);
    le64[3] = (uint8_t)(timestamp >> 24);
    le64[4] = (uint8_t)(timestamp >> 32);
    le64[5] = (uint8_t)(timestamp >> 40);
    le64[6] = (uint8_t)(timestamp >> 48);
    le64[7] = (uint8_t)(timestamp >> 56);
    if (crypto_shash_update(desc, le64, 8))
        goto out;

    le16[0] = (uint8_t)change_type;
    le16[1] = (uint8_t)(change_type >> 8);
    if (crypto_shash_update(desc, le16, 2))
        goto out;

    le32[0] = (uint8_t)ver_before;
    le32[1] = (uint8_t)(ver_before >> 8);
    le32[2] = (uint8_t)(ver_before >> 16);
    le32[3] = (uint8_t)(ver_before >> 24);
    if (crypto_shash_update(desc, le32, 4))
        goto out;

    le32[0] = (uint8_t)ver_after;
    le32[1] = (uint8_t)(ver_after >> 8);
    le32[2] = (uint8_t)(ver_after >> 16);
    le32[3] = (uint8_t)(ver_after >> 24);
    if (crypto_shash_update(desc, le32, 4))
        goto out;

    le16[0] = (uint8_t)detail_length;
    le16[1] = (uint8_t)(detail_length >> 8);
    if (crypto_shash_update(desc, le16, 2))
        goto out;

    if (detail && detail_length > 0 &&
        crypto_shash_update(desc, detail, detail_length))
        goto out;

    if (crypto_shash_final(desc, out))
        goto out;
    ret = 0;

out:
    crypto_free_shash(sha);
    return ret;
}

void pool_journal_add(uint16_t change_type, uint32_t ver_before,
                      uint32_t ver_after, const void *detail, int detail_len)
{
    struct pool_journal_entry *e;
    int count;
    int hashed = 0;
    int alloc_failed = 0;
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
    /* Copy BEFORE hashing, so the hash covers the bytes the entry
     * actually stores -- and a verifier can recompute from them. The
     * old code hashed the caller's `detail` and never stored it. */
    if (dlen > 0 && detail)
        memcpy(e->detail, detail, (size_t)dlen);
    else
        memset(e->detail, 0, sizeof(e->detail));

    /* Compute change hash (T5: Merkle chain — includes previous entry hash).
     * The helper reports -ENOMEM for a failed alloc and -EIO for
     * init/update/final failures; only the former means "no transform was
     * allocated", so only it gates the PCR extend below. */
    switch (pool_journal_hash(count > 0 ? pool.journal[count - 1].change_hash
                                        : NULL,
                              e->timestamp, e->change_type,
                              e->config_ver_before, e->config_ver_after,
                              e->detail, e->detail_length,
                              e->change_hash)) {
    case 0:
        hashed = 1;
        break;
    case -ENOMEM:
        alloc_failed = 1;
        break;
    default:
        break;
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
    if (!alloc_failed)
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

/*
 * pool_journal_verify - re-walk the chain and recompute every hash.
 *
 * Returns 0 when the journal is empty or every entry recomputes to its
 * stored change_hash. Returns -EPROTO on the first mismatch and sets
 * *bad_idx (when non-NULL) to that entry's index; returns -EIO if an
 * entry cannot be rehashed at all, which is a hashing failure, not a
 * tamper signal. Entries stamped with the 0xA5 sentinel (sha256 was
 * unavailable when they were added) are skipped: they were never hashed,
 * so there is nothing to recompute, and the chain is already flagged
 * degraded by pool_journal_degraded(). The entry following a sentinel
 * hashes over the sentinel bytes exactly as add() did, so it still
 * verifies.
 *
 * This is a self-check only: a verifier inside the modifiable domain
 * proves nothing about the chain (Tenet T4). It catches accidental
 * corruption and gives operators a signal in /proc/pool/journal; the
 * external check is recomputing the chain from the exported rows, which
 * the stored detail and hash now make possible.
 */
int pool_journal_verify(int *bad_idx)
{
    int i, count;
    uint8_t recomputed[32];

    if (bad_idx)
        *bad_idx = -1;

    mutex_lock(&pool.journal_lock);
    count = atomic_read(&pool.journal_count);
    for (i = 0; i < count; i++) {
        const struct pool_journal_entry *e = &pool.journal[i];
        int rc;

        if (e->detail_length > POOL_JOURNAL_DETAIL_MAX) {
            /* A length add() could never have stored. */
            if (bad_idx)
                *bad_idx = i;
            mutex_unlock(&pool.journal_lock);
            return -EPROTO;
        }
        /* Sentinel: all 32 bytes 0xA5, stamped by add() when hashing
         * failed. A real SHA-256 output is never all-0xA5. */
        {
            int j, is_sentinel = 1;
            for (j = 0; j < 32; j++) {
                if (e->change_hash[j] != 0xA5) {
                    is_sentinel = 0;
                    break;
                }
            }
            if (is_sentinel)
                continue;
        }

        rc = pool_journal_hash(i > 0 ? pool.journal[i - 1].change_hash : NULL,
                               e->timestamp, e->change_type,
                               e->config_ver_before, e->config_ver_after,
                               e->detail, e->detail_length, recomputed);
        if (rc != 0) {
            mutex_unlock(&pool.journal_lock);
            return -EIO;
        }
        if (memcmp(recomputed, e->change_hash, 32) != 0) {
            if (bad_idx)
                *bad_idx = i;
            mutex_unlock(&pool.journal_lock);
            return -EPROTO;
        }
    }
    mutex_unlock(&pool.journal_lock);
    return 0;
}
