/*
 * pool_tpm.c - POOL software measurement chain (T3 TPM/PCR hook)
 *
 * Implements a software PCR (Platform Configuration Register) that
 * accumulates a rolling SHA-256 measurement of key module events.
 *
 * This is a *software measurement chain*, not a hardware TPM attestation.
 * It satisfies the T3 tenet requirement to "provide TPM/attestation hooks
 * even if hardware is not yet available". The PCR value can be read from
 * /proc/pool/tpm_pcr and compared against externally computed expected
 * values to detect runtime state tampering.
 *
 * Extension algorithm (TPM PCR Extend):
 *   pcr_new = SHA-256(pcr_old || measurement_data)
 *
 * This mirrors the TPM 2.0 PCR_Extend operation. If a real TPM is present
 * (CONFIG_TCG_TPM and a registered chip), every extension is additionally
 * forwarded to hardware PCR POOL_TPM_HW_PCR, giving a true hardware root
 * of trust (T3): an external verifier can request a TPM quote over that
 * PCR and detect any divergence from the expected measurement sequence,
 * even if the module itself is overlaid.
 */

#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <crypto/hash.h>
#if IS_ENABLED(CONFIG_TCG_TPM)
#include <linux/tpm.h>
#endif

#include "pool_internal.h"

/* Hardware PCR index for POOL measurements. PCR 16 is the debug/application
 * PCR in the TCG PC Client profile and is resettable, which suits a loadable
 * module whose measurement chain restarts on every insmod. */
#define POOL_TPM_HW_PCR 16

static uint8_t pool_pcr[32];          /* Current PCR value (SHA-256 width) */
static uint32_t pool_pcr_extend_count; /* Number of extensions performed */
static DEFINE_MUTEX(pool_pcr_mutex);

#if IS_ENABLED(CONFIG_TCG_TPM)
static struct tpm_chip *pool_tpm_chip;

/* Forward a SHA-256 measurement to the hardware TPM. The kernel API wants
 * one digest per allocated bank; replicate the SHA-256 value (truncated or
 * zero-padded) into each bank so the extend is accepted on any TPM 2.0. */
static void pool_tpm_hw_extend(const uint8_t sha256_digest[32])
{
    struct tpm_digest *digests;
    int i, rc;

    if (!pool_tpm_chip)
        return;

    digests = kcalloc(pool_tpm_chip->nr_allocated_banks,
                      sizeof(*digests), GFP_KERNEL);
    if (!digests)
        return;

    for (i = 0; i < pool_tpm_chip->nr_allocated_banks; i++) {
        digests[i].alg_id = pool_tpm_chip->allocated_banks[i].alg_id;
        memcpy(digests[i].digest, sha256_digest,
               min_t(size_t, 32, sizeof(digests[i].digest)));
    }

    rc = tpm_pcr_extend(pool_tpm_chip, POOL_TPM_HW_PCR, digests);
    if (rc)
        pr_warn_ratelimited("POOL: hardware TPM PCR extend failed (%d)\n", rc);
    kfree(digests);
}
#endif

int pool_tpm_hw_present(void)
{
#if IS_ENABLED(CONFIG_TCG_TPM)
    return pool_tpm_chip != NULL;
#else
    return 0;
#endif
}

int pool_tpm_init(void)
{
    mutex_lock(&pool_pcr_mutex);
    memset(pool_pcr, 0, sizeof(pool_pcr));
    pool_pcr_extend_count = 0;
    mutex_unlock(&pool_pcr_mutex);

#if IS_ENABLED(CONFIG_TCG_TPM)
    pool_tpm_chip = tpm_default_chip();
    if (pool_tpm_chip)
        pr_info("POOL: hardware TPM found — forwarding measurements to PCR %d (T3)\n",
                POOL_TPM_HW_PCR);
    else
        pr_info("POOL: no hardware TPM — software PCR only (T3 hook)\n");
#else
    pr_info("POOL: kernel built without CONFIG_TCG_TPM — software PCR only\n");
#endif

    pr_info("POOL: software PCR initialized (T3 TPM hook)\n");
    return 0;
}

void pool_tpm_cleanup(void)
{
    mutex_lock(&pool_pcr_mutex);
    memset(pool_pcr, 0, sizeof(pool_pcr));
    pool_pcr_extend_count = 0;
    mutex_unlock(&pool_pcr_mutex);

#if IS_ENABLED(CONFIG_TCG_TPM)
    if (pool_tpm_chip) {
        put_device(&pool_tpm_chip->dev);
        pool_tpm_chip = NULL;
    }
#endif
}

/*
 * pool_tpm_extend - Extend the software PCR with new measurement data.
 * pcr_new = SHA-256(pcr_old || data)
 *
 * May sleep (allocates crypto transform). Must not be called from atomic
 * or interrupt context.
 *
 * L3-07: the lock is held across the hashing, not just around the copy.
 * A TPM PCR is a strict chain — reading the old value, hashing outside
 * the lock and storing afterwards lets two concurrent extends read the
 * same PCR_old and one of them is lost, so the register silently diverges
 * from the expected chain that an external verifier recomputes. Serial
 * extends are the point; the transform is allocated outside so the sleep
 * it may take is not held while other extends queue.
 */
void pool_tpm_extend(const uint8_t *data, size_t len)
{
    struct crypto_shash *sha256;
    SHASH_DESC_ON_STACK(desc, NULL);
    uint8_t new_pcr[32];
    int ret;

    sha256 = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(sha256)) {
        pr_warn("POOL: TPM extend: sha256 alloc failed (%ld)\n",
                PTR_ERR(sha256));
        return;
    }

    mutex_lock(&pool_pcr_mutex);

    desc->tfm = sha256;
    ret = crypto_shash_init(desc);
    if (!ret)
        ret = crypto_shash_update(desc, pool_pcr, sizeof(pool_pcr));
    if (!ret && data && len > 0)
        ret = crypto_shash_update(desc, data, len);
    if (!ret)
        ret = crypto_shash_final(desc, new_pcr);
    if (!ret) {
        memcpy(pool_pcr, new_pcr, sizeof(pool_pcr));
        pool_pcr_extend_count++;
    }

    mutex_unlock(&pool_pcr_mutex);

    if (ret) {
        pr_warn_ratelimited("POOL: TPM extend failed (%d)\n", ret);
    } else {
#if IS_ENABLED(CONFIG_TCG_TPM)
        /* T3: mirror the measurement into the hardware TPM when present */
        pool_tpm_hw_extend(new_pcr);
#endif
    }

    crypto_free_shash(sha256);
}

/*
 * pool_tpm_get_pcr - Copy the current PCR value (thread-safe).
 * out must point to a 32-byte buffer.
 */
void pool_tpm_get_pcr(uint8_t out[32])
{
    mutex_lock(&pool_pcr_mutex);
    memcpy(out, pool_pcr, 32);
    mutex_unlock(&pool_pcr_mutex);
}

/*
 * pool_tpm_get_extend_count - Return number of PCR extensions performed.
 */
uint32_t pool_tpm_get_extend_count(void)
{
    uint32_t count;

    mutex_lock(&pool_pcr_mutex);
    count = pool_pcr_extend_count;
    mutex_unlock(&pool_pcr_mutex);
    return count;
}
