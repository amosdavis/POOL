/*
 * pool_tpm.c - POOL software measurement chain (T3 TPM/PCR hook)
 *
 * Implements a software PCR (Platform Configuration Register) that
 * accumulates a rolling SHA-256 measurement of key module events.
 *
 * This is a *software measurement chain*, not a hardware TPM attestation.
 * It satisfies the T3 tenet requirement to "provide TPM/attestation hooks
 * even if hardware is not yet available". The PCR value can be read from
 * /proc/pool/tpm_pcr and compared against a value recomputed from the
 * events it records.
 *
 * Extension algorithm (TPM PCR Extend):
 *   pcr_new = SHA-256(pcr_old || measurement_data)
 *
 * This mirrors the TPM 2.0 PCR_Extend operation. If a real TPM is present
 * (CONFIG_TCG_TPM and a registered chip), every extension is additionally
 * forwarded to hardware PCR POOL_TPM_HW_PCR.
 *
 * What this is not: a root of trust. The chain is kept by the module it
 * describes and records events (journal entries, spot-check passes, session
 * establishments), not code, so whoever controls pool.ko writes it too. The
 * hardware mirror moves the chain out of module memory but not out of the
 * module's control: pool.ko still decides what is extended, and PCR 16 is
 * the debug PCR, which software at locality 0 can reset, so a quote over it
 * shows what was extended since the last reset. A reader can check the
 * events it is shown against the chain; it cannot learn from it that
 * pool.ko is unmodified. That measurement belongs to the kernel: IMA
 * (measure func=MODULE_CHECK, PCR 10) hashes the module file before it
 * runs, and module signature enforcement refuses a modified one.
 */

#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <crypto/hash.h>

/*
 * T3 asks for the hardware attestation *hooks* to exist even when the hardware
 * does not. IS_ENABLED(CONFIG_TCG_TPM) alone does not deliver that: it is true
 * when TCG_TPM is y **or m**, and in the m case tpm_default_chip and
 * tpm_pcr_extend live in a separate module. pool.ko then builds clean and
 * fails at insmod with "Unknown symbol in module", because nothing pulls the
 * tpm module in first -- which is what every insmod on the Linux CI job was
 * hitting.
 *
 * So both entry points are declared weak. A kernel with CONFIG_TCG_TPM=y binds
 * them for real; one with it =m or unset leaves them NULL and
 * pool_tpm_hw_present() reports 0, which is the documented "software PCR only"
 * path this file already has. The module loads either way, and the tenet is
 * satisfied by the hook rather than by a hard dependency.
 *
 * The declarations are weak, not the definitions -- tpm_default_chip and
 * tpm_pcr_extend belong to the kernel, so this only tells the linker that
 * their absence is acceptable.
 */
#include <linux/tpm.h>

/* Mark the kernel's own prototypes weak rather than redeclaring them. The
 * third parameter is `struct tpm_digest *`, not `const struct tpm_digest *`:
 * adding the const is a different type as far as the linker is concerned, and
 * it broke the modules build. Match linux/tpm.h:475 exactly. */
__attribute__((weak)) extern struct tpm_chip *tpm_default_chip(void);
__attribute__((weak)) extern int tpm_pcr_extend(struct tpm_chip *chip,
                                                u32 pcr_idx,
                                                struct tpm_digest *digests);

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
    unsigned int nr, i;
    int rc;

    /* Both guards matter. pool_tpm_chip being NULL means no chip was found;
     * tpm_pcr_extend being NULL means the kernel resolved the weak reference
     * to nothing, i.e. CONFIG_TCG_TPM was =m and the tpm module was never
     * loaded. The second case only arises when the first passes, because
     * tpm_default_chip is the only thing that sets pool_tpm_chip. */
    if (!pool_tpm_chip || !tpm_pcr_extend)
        return;

    /*
     * The bank count is read ONCE. It used to be read twice — once for the
     * allocation and again in the loop bound, outside any lock — so a bank
     * hot-add landing in between would have the loop write past the end of
     * an allocation sized for the smaller count. The saved copy is also what
     * the zero case below can be answered from: kcalloc(0, ...) returns
     * ZERO_SIZE_PTR, which is not NULL, so the `if (!digests)` guard let it
     * through and tpm_pcr_extend() was then handed a pointer into the middle
     * of the zero page with a count of zero banks to walk.
     */
    nr = pool_tpm_chip->nr_allocated_banks;
    if (nr == 0)
        return;

    digests = kcalloc(nr, sizeof(*digests), GFP_KERNEL);
    if (!digests)
        return;

    for (i = 0; i < nr; i++) {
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
    if (!tpm_default_chip) {
        /* CONFIG_TCG_TPM=m and the tpm module is not loaded. Not an error:
         * this is the T3 "hook without hardware" case, and the software PCR
         * above is the whole of what pool.ko owes. */
        pr_info("POOL: tpm module not loaded — software PCR only (T3 hook)\n");
    } else {
        pool_tpm_chip = tpm_default_chip();
        if (pool_tpm_chip)
            pr_info("POOL: hardware TPM found — forwarding measurements to PCR %d (T3)\n",
                    POOL_TPM_HW_PCR);
        else
            pr_info("POOL: no hardware TPM — software PCR only (T3 hook)\n");
    }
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

    /*
     * T3: mirror the measurement into the hardware TPM while still holding
     * pool_pcr_mutex. The extend used to happen after the unlock, so two
     * concurrent extends could commit the software chain in one order and
     * the hardware chain in the other, and the two chains diverged.
     * pool_tpm_hw_extend() may sleep (GFP_KERNEL allocation, blocking TPM
     * ioctl), which is exactly what a mutex is for: pool_pcr_mutex is a
     * DEFINE_MUTEX, not a spinlock, and no caller takes it from atomic
     * context. The hash, the chain commit and the hardware mirror all
     * happen in this one critical section, so they cannot interleave
     * with another extend.
     */
    if (!ret) {
#if IS_ENABLED(CONFIG_TCG_TPM)
        pool_tpm_hw_extend(new_pcr);
#endif
    }
    mutex_unlock(&pool_pcr_mutex);

    if (ret)
        pr_warn_ratelimited("POOL: TPM extend failed (%d)\n", ret);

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
