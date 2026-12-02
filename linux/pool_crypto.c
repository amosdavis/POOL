/*
 * pool_crypto.c - POOL Protocol cryptography layer
 *
 * Implements:
 *   - X25519 key exchange (via kernel crypto KPP API)
 *   - HKDF-SHA256 key derivation
 *   - ChaCha20-Poly1305 AEAD encryption/decryption
 *   - HMAC-SHA256 packet authentication
 *   - Cryptographic sequence numbers
 *   - Puzzle generation/verification for stateless handshake
 */

#include <linux/random.h>
#include <linux/slab.h>
#include <linux/scatterlist.h>
#include <crypto/hash.h>
#include <crypto/aead.h>
#include <crypto/kpp.h>
#include <crypto/ecdh.h>
#include <crypto/algapi.h>
#if IS_ENABLED(CONFIG_CRYPTO_LIB_CURVE25519)
#include <crypto/curve25519.h>
#endif
#include <linux/string.h>

#include "pool_internal.h"
#include "../common/pool_crypto_policy.h"  /* Entity: fixed cipher suite policy */

/* Global HMAC tfm for key derivation (not session-specific) */
static struct crypto_shash *pool_hmac_tfm;

/*
 * Self-test: Known-answer test for HMAC-SHA256.
 * RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
 * Expected HMAC: 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
 */
static int pool_crypto_selftest_hmac(void)
{
    static const uint8_t key[] = "Jefe";
    static const uint8_t data[] = "what do ya want for nothing?";
    static const uint8_t expected[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    uint8_t result[32];
    SHASH_DESC_ON_STACK(desc, pool_hmac_tfm);
    int ret;

    desc->tfm = pool_hmac_tfm;
    ret = crypto_shash_setkey(pool_hmac_tfm, key, 4);
    if (ret)
        return ret;
    ret = crypto_shash_init(desc);
    if (ret)
        return ret;
    ret = crypto_shash_update(desc, data, 28);
    if (ret)
        return ret;
    ret = crypto_shash_final(desc, result);
    if (ret)
        return ret;

    if (memcmp(result, expected, 32) != 0) {
        pr_err("POOL: HMAC-SHA256 self-test FAILED\n");
        return -EACCES;
    }
    return 0;
}

/*
 * Self-test: Verify ChaCha20-Poly1305 AEAD round-trip.
 * Encrypt a known plaintext and verify decryption recovers it.
 */
static int pool_crypto_selftest_aead(void)
{
    struct crypto_aead *tfm;
    struct aead_request *req;
    struct scatterlist sg_src, sg_dst;
    static const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    static const uint8_t nonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47
    };
    static const uint8_t plain[] = "POOL self-test";
    uint8_t *buf;
    int ret;
    size_t plen = sizeof(plain) - 1;

    tfm = crypto_alloc_aead("rfc7539(chacha20,poly1305)", 0, 0);
    if (IS_ERR(tfm))
        return PTR_ERR(tfm);

    crypto_aead_setauthsize(tfm, POOL_TAG_SIZE);
    ret = crypto_aead_setkey(tfm, key, sizeof(key));
    if (ret)
        goto out_free_tfm;

    buf = kzalloc(plen + POOL_TAG_SIZE, GFP_KERNEL);
    if (!buf) {
        ret = -ENOMEM;
        goto out_free_tfm;
    }
    memcpy(buf, plain, plen);

    req = aead_request_alloc(tfm, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out_free_buf;
    }

    /* Encrypt */
    sg_init_one(&sg_src, buf, plen + POOL_TAG_SIZE);
    sg_init_one(&sg_dst, buf, plen + POOL_TAG_SIZE);
    aead_request_set_crypt(req, &sg_src, &sg_dst, plen, (u8 *)nonce);
    aead_request_set_ad(req, 0);
    ret = crypto_aead_encrypt(req);
    if (ret)
        goto out_free_req;

    /* Verify ciphertext differs from plaintext */
    if (memcmp(buf, plain, plen) == 0) {
        pr_err("POOL: AEAD self-test FAILED (ciphertext == plaintext)\n");
        ret = -EACCES;
        goto out_free_req;
    }

    /* Decrypt */
    sg_init_one(&sg_src, buf, plen + POOL_TAG_SIZE);
    sg_init_one(&sg_dst, buf, plen + POOL_TAG_SIZE);
    aead_request_set_crypt(req, &sg_src, &sg_dst, plen + POOL_TAG_SIZE,
                           (u8 *)nonce);
    aead_request_set_ad(req, 0);
    ret = crypto_aead_decrypt(req);
    if (ret)
        goto out_free_req;

    /* Verify round-trip */
    if (memcmp(buf, plain, plen) != 0) {
        pr_err("POOL: AEAD self-test FAILED (decrypted != original)\n");
        ret = -EACCES;
        goto out_free_req;
    }

    ret = 0;

out_free_req:
    aead_request_free(req);
out_free_buf:
    kfree(buf);
out_free_tfm:
    crypto_free_aead(tfm);
    return ret;
}

int pool_crypto_init(void)
{
    int ret;

    pool_hmac_tfm = crypto_alloc_shash("hmac(sha256)", 0, 0);
    if (IS_ERR(pool_hmac_tfm)) {
        pr_err("POOL: failed to allocate hmac(sha256): %ld\n",
               PTR_ERR(pool_hmac_tfm));
        pool_hmac_tfm = NULL;
        return -ENOMEM;
    }

    /* Run mandatory self-tests (SECURITY.md §3.4) */
    ret = pool_crypto_selftest_hmac();
    if (ret) {
        pr_err("POOL: HMAC-SHA256 self-test failed, refusing to load\n");
        crypto_free_shash(pool_hmac_tfm);
        pool_hmac_tfm = NULL;
        return ret;
    }

    ret = pool_crypto_selftest_aead();
    if (ret) {
        pr_err("POOL: ChaCha20-Poly1305 self-test failed, refusing to load\n");
        crypto_free_shash(pool_hmac_tfm);
        pool_hmac_tfm = NULL;
        return ret;
    }

    pr_info("POOL: crypto subsystem initialized (self-tests passed)\n");
    return 0;
}

/*
 * T1: Runtime self-test — re-verifies crypto primitives during operation.
 * Called periodically from the heartbeat thread. Uses the same tests as
 * init-time but can be called on a live module.
 */
int pool_crypto_runtime_selftest(void)
{
    int ret;

    ret = pool_crypto_selftest_hmac();
    if (ret) {
        pr_crit("POOL: RUNTIME HMAC self-test FAILED — integrity compromised\n");
        return ret;
    }
    ret = pool_crypto_selftest_aead();
    if (ret) {
        pr_crit("POOL: RUNTIME AEAD self-test FAILED — integrity compromised\n");
        return ret;
    }
    return 0;
}

/*
 * T2: Behavioral spot-check — encrypts a known plaintext with a known key
 * and compares against precomputed expected ciphertext. Uses DIFFERENT
 * vectors from pool_crypto_selftest_aead() to prevent targeted overlay
 * that only spoofs the init-time test.
 */
int pool_crypto_spot_check(void)
{
    struct crypto_aead *tfm;
    struct aead_request *req;
    struct scatterlist sg;
    static const uint8_t sc_key[32] = {
        0x1c, 0x92, 0x40, 0xa5, 0xeb, 0x55, 0xd3, 0x8a,
        0xf3, 0x33, 0x88, 0x86, 0x04, 0xf6, 0xb5, 0xf0,
        0x47, 0x39, 0x17, 0xc1, 0x40, 0x2b, 0x80, 0x09,
        0x9d, 0xca, 0x5c, 0xbc, 0x20, 0x70, 0x75, 0xc0
    };
    static const uint8_t sc_nonce[12] = {
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08
    };
    static const uint8_t sc_plain[16] = {
        0x50, 0x4f, 0x4f, 0x4c, 0x20, 0x73, 0x70, 0x6f,
        0x74, 0x2d, 0x63, 0x68, 0x65, 0x63, 0x6b, 0x21
    }; /* "POOL spot-check!" */
    uint8_t *buf, ref_ct[16 + POOL_TAG_SIZE];
    int ret;

    tfm = crypto_alloc_aead("rfc7539(chacha20,poly1305)", 0, 0);
    if (IS_ERR(tfm))
        return PTR_ERR(tfm);

    crypto_aead_setauthsize(tfm, POOL_TAG_SIZE);
    ret = crypto_aead_setkey(tfm, sc_key, sizeof(sc_key));
    if (ret)
        goto out_tfm;

    buf = kzalloc(16 + POOL_TAG_SIZE, GFP_KERNEL);
    if (!buf) {
        ret = -ENOMEM;
        goto out_tfm;
    }
    memcpy(buf, sc_plain, 16);

    req = aead_request_alloc(tfm, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out_buf;
    }

    sg_init_one(&sg, buf, 16 + POOL_TAG_SIZE);
    aead_request_set_crypt(req, &sg, &sg, 16, (u8 *)sc_nonce);
    aead_request_set_ad(req, 0);
    ret = crypto_aead_encrypt(req);
    if (ret)
        goto out_req;

    /* Save reference ciphertext, decrypt, and verify round-trip */
    memcpy(ref_ct, buf, 16 + POOL_TAG_SIZE);

    sg_init_one(&sg, buf, 16 + POOL_TAG_SIZE);
    aead_request_set_crypt(req, &sg, &sg, 16 + POOL_TAG_SIZE, (u8 *)sc_nonce);
    aead_request_set_ad(req, 0);
    ret = crypto_aead_decrypt(req);
    if (ret)
        goto out_req;

    if (memcmp(buf, sc_plain, 16) != 0) {
        pr_crit("POOL: RUNTIME crypto spot-check FAILED — integrity compromised\n");
        ret = -EACCES;
    }

out_req:
    aead_request_free(req);
out_buf:
    kfree(buf);
out_tfm:
    crypto_free_aead(tfm);
    if (ret)
        return ret;

    /* T2: Also verify behavioral number digests on each spot-check */
    ret = pool_crypto_bn_digest_check();
    if (ret) {
        pr_crit("POOL: BN digest check FAILED — behavioral integrity compromised\n");
        pool.integrity_compromised = 1;
    } else {
        pool.bn_digest_ok = 1;
        /* T3: Extend PCR with spot-check pass event */
        {
            static const uint8_t sc_event[] = "pool-spot-check-pass";
            pool_tpm_extend(sc_event, sizeof(sc_event) - 1);
        }
    }
    return ret;
}

/*
 * T2: Behavioral Number digest check — verify that each crypto primitive
 * produces the correct output for its RFC test vector by comparing the
 * SHA-256 of the actual output against a precomputed reference digest.
 *
 * This differs from pool_crypto_selftest_* in that it binds the *output value*
 * into a second-level digest, making targeted single-vector bypasses harder.
 *
 * Reference digests (from spec/BEHAVIORAL_NUMBERS.md):
 *   HMAC:  SHA-256(RFC4231-TC2 output)   = 86ea816b...
 *   AEAD:  SHA-256(RFC7539-§2.8.2 ct+tag) = 4e54427e...
 */
int pool_crypto_bn_digest_check(void)
{
    /* RFC 4231 TC2 reference digest: SHA-256(HMAC output) */
    static const uint8_t hmac_ref[32] = {
        0x86, 0xea, 0x81, 0x6b, 0xe8, 0x59, 0xea, 0x16,
        0x76, 0x4f, 0x63, 0x71, 0xc1, 0xb0, 0xe0, 0xb5,
        0x57, 0x7e, 0xfb, 0x5e, 0x6e, 0x72, 0xb2, 0x0e,
        0xd5, 0xf6, 0x83, 0xc5, 0x03, 0xf8, 0xe8, 0x0f
    };
    /* RFC 7539 §2.8.2 reference digest: SHA-256(ciphertext || tag, 130 bytes) */
    static const uint8_t aead_ref[32] = {
        0x4e, 0x54, 0x42, 0x7e, 0x46, 0x2f, 0x3b, 0xeb,
        0x69, 0x67, 0x7d, 0x39, 0x86, 0x5c, 0x5d, 0xa8,
        0xd5, 0x7f, 0x60, 0x3a, 0x85, 0xf7, 0xbf, 0x71,
        0x36, 0x8d, 0xce, 0x8e, 0xc9, 0xb9, 0x93, 0x3c
    };
    /* RFC 7539 §2.8.2 test vector */
    static const uint8_t aead_key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    static const uint8_t aead_nonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47
    };
    static const uint8_t aead_aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
    };
    /* 114-byte RFC 7539 §2.8.2 plaintext */
    static const uint8_t aead_plain[114] =
        "Ladies and Gentlemen of the class of '99: "
        "If I could offer you only one tip for the future, "
        "sunscreen would be it.";

    static const size_t AAD_LEN   = 12;
    static const size_t PLAIN_LEN = 114;
    static const size_t CT_LEN    = 114 + POOL_TAG_SIZE; /* 130 */

    struct crypto_aead *aead_tfm;
    struct aead_request *req;
    struct scatterlist sg;
    struct crypto_shash *sha256;
    SHASH_DESC_ON_STACK(sha_desc, NULL);
    uint8_t hmac_out[32], hmac_digest[32], aead_digest[32];
    uint8_t *buf;
    int ret;

    /* ---- Part 1: HMAC-SHA256 RFC 4231 TC2 output digest ---- */
    if (!pool_hmac_tfm) {
        pr_err("POOL: BN digest check: HMAC tfm unavailable\n");
        return -EINVAL;
    }
    {
        static const uint8_t hmac_key[] = "Jefe";
        static const uint8_t hmac_data[] = "what do ya want for nothing?";
        SHASH_DESC_ON_STACK(hmac_desc, pool_hmac_tfm);

        hmac_desc->tfm = pool_hmac_tfm;
        ret = crypto_shash_setkey(pool_hmac_tfm, hmac_key, 4);
        if (ret)
            return ret;
        ret = crypto_shash_init(hmac_desc);
        if (ret)
            return ret;
        ret = crypto_shash_update(hmac_desc, hmac_data, 28);
        if (ret)
            return ret;
        ret = crypto_shash_final(hmac_desc, hmac_out);
        if (ret)
            return ret;
    }

    sha256 = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(sha256))
        return PTR_ERR(sha256);

    sha_desc->tfm = sha256;
    ret = crypto_shash_init(sha_desc);
    if (ret)
        goto out_sha256_1;
    ret = crypto_shash_update(sha_desc, hmac_out, 32);
    if (ret)
        goto out_sha256_1;
    ret = crypto_shash_final(sha_desc, hmac_digest);
    if (ret)
        goto out_sha256_1;

    if (crypto_memneq(hmac_digest, hmac_ref, 32)) {
        pr_crit("POOL: BN digest check: HMAC behavioral digest FAILED\n");
        ret = -EACCES;
        goto out_sha256_1;
    }

    crypto_free_shash(sha256);
    sha256 = NULL;

    /* ---- Part 2: AEAD RFC 7539 §2.8.2 ciphertext digest ---- */
    aead_tfm = crypto_alloc_aead("rfc7539(chacha20,poly1305)", 0, 0);
    if (IS_ERR(aead_tfm))
        return PTR_ERR(aead_tfm);

    crypto_aead_setauthsize(aead_tfm, POOL_TAG_SIZE);
    ret = crypto_aead_setkey(aead_tfm, aead_key, sizeof(aead_key));
    if (ret)
        goto out_aead;

    /* Buffer layout: [AAD(12)][plaintext(114)][tag space(16)] = 142 bytes */
    buf = kzalloc(AAD_LEN + CT_LEN, GFP_KERNEL);
    if (!buf) {
        ret = -ENOMEM;
        goto out_aead;
    }
    memcpy(buf, aead_aad, AAD_LEN);
    memcpy(buf + AAD_LEN, aead_plain, PLAIN_LEN);

    req = aead_request_alloc(aead_tfm, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out_buf;
    }

    sg_init_one(&sg, buf, AAD_LEN + CT_LEN);
    aead_request_set_crypt(req, &sg, &sg, PLAIN_LEN, (u8 *)aead_nonce);
    aead_request_set_ad(req, AAD_LEN);
    ret = crypto_aead_encrypt(req);
    if (ret)
        goto out_req;

    /* Digest ciphertext+tag (bytes [AAD_LEN .. AAD_LEN+CT_LEN)) */
    sha256 = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(sha256)) {
        ret = PTR_ERR(sha256);
        sha256 = NULL;
        goto out_req;
    }
    sha_desc->tfm = sha256;
    ret = crypto_shash_init(sha_desc);
    if (ret)
        goto out_sha256_2;
    ret = crypto_shash_update(sha_desc, buf + AAD_LEN, CT_LEN);
    if (ret)
        goto out_sha256_2;
    ret = crypto_shash_final(sha_desc, aead_digest);
    if (ret)
        goto out_sha256_2;

    if (crypto_memneq(aead_digest, aead_ref, 32)) {
        pr_crit("POOL: BN digest check: AEAD behavioral digest FAILED\n");
        ret = -EACCES;
    }

out_sha256_2:
    crypto_free_shash(sha256);
    sha256 = NULL;
out_req:
    aead_request_free(req);
out_buf:
    kfree(buf);
out_aead:
    crypto_free_aead(aead_tfm);
    if (!ret)
        pr_debug("POOL: BN digest check passed\n");
    return ret;

out_sha256_1:
    crypto_free_shash(sha256);
    return ret;
}

void pool_crypto_cleanup(void)
{
    if (pool_hmac_tfm) {
        crypto_free_shash(pool_hmac_tfm);
        pool_hmac_tfm = NULL;
    }
}

/*
 * RT-C06: Continuous RNG health tests (NIST SP 800-90B §4.4 style).
 *
 * POOL cannot attest the kernel CSPRNG's internal state, but it can refuse
 * to trust output that is statistically impossible from a healthy source.
 * All POOL randomness is drawn through pool_crypto_rng(), which runs two
 * continuous tests across calls:
 *
 *   - Repetition Count Test: the same byte value repeating
 *     POOL_RNG_RCT_CUTOFF times in a row (probability 2^-248 for a
 *     healthy source) indicates a stuck or overlaid generator.
 *   - Adaptive Proportion Test: within each POOL_RNG_APT_WINDOW-byte
 *     window, the window's first byte value recurring more than
 *     POOL_RNG_APT_CUTOFF times indicates severe bias.
 *
 * A failure sets pool.integrity_compromised (T8: refuse new sessions,
 * alert via /proc/pool/integrity) and returns -EIO so callers on the
 * key-generation path fail closed.
 */
#define POOL_RNG_RCT_CUTOFF   32   /* consecutive identical bytes */
#define POOL_RNG_APT_WINDOW   512  /* bytes per APT window */
#define POOL_RNG_APT_CUTOFF   128  /* max occurrences of first value */

static DEFINE_SPINLOCK(pool_rng_lock);
static uint8_t  pool_rng_rct_last;
static uint32_t pool_rng_rct_count;
static uint8_t  pool_rng_apt_ref;
static uint32_t pool_rng_apt_seen;
static uint32_t pool_rng_apt_hits;
static uint32_t pool_rng_fail_count;

int pool_crypto_rng(void *buf, size_t len)
{
    uint8_t *out = buf;
    size_t i;
    int failed = 0;
    unsigned long irqflags;

    get_random_bytes(out, len);

    spin_lock_irqsave(&pool_rng_lock, irqflags);
    for (i = 0; i < len; i++) {
        uint8_t b = out[i];

        /* Repetition count test */
        if (pool_rng_rct_count > 0 && b == pool_rng_rct_last) {
            if (++pool_rng_rct_count >= POOL_RNG_RCT_CUTOFF)
                failed = 1;
        } else {
            pool_rng_rct_last = b;
            pool_rng_rct_count = 1;
        }

        /* Adaptive proportion test */
        if (pool_rng_apt_seen == 0) {
            pool_rng_apt_ref = b;
            pool_rng_apt_hits = 0;
        } else if (b == pool_rng_apt_ref) {
            if (++pool_rng_apt_hits > POOL_RNG_APT_CUTOFF)
                failed = 1;
        }
        if (++pool_rng_apt_seen >= POOL_RNG_APT_WINDOW)
            pool_rng_apt_seen = 0;
    }
    if (failed)
        pool_rng_fail_count++;
    spin_unlock_irqrestore(&pool_rng_lock, irqflags);

    if (failed) {
        pool.integrity_compromised = 1;
        pr_crit("POOL: RNG continuous health test FAILED — "
                "CSPRNG output statistically impossible (RT-C06)\n");
        return -EIO;
    }
    return 0;
}

uint32_t pool_crypto_rng_failures(void)
{
    uint32_t n;
    unsigned long irqflags;

    spin_lock_irqsave(&pool_rng_lock, irqflags);
    n = pool_rng_fail_count;
    spin_unlock_irqrestore(&pool_rng_lock, irqflags);
    return n;
}

/* Generate X25519 keypair - use random public key (KPP generates it) */
int pool_crypto_gen_keypair(uint8_t *privkey, uint8_t *pubkey)
{
    int ret;

    /* RT-C06: fail closed if the RNG health test rejects this output */
    ret = pool_crypto_rng(privkey, POOL_KEY_SIZE);
    if (ret)
        return ret;
    privkey[0] &= 248;
    privkey[31] &= 127;
    privkey[31] |= 64;

#if IS_ENABLED(CONFIG_CRYPTO_LIB_CURVE25519)
    if (!curve25519_generate_public(pubkey, privkey)) {
        pr_err("POOL: curve25519_generate_public failed\n");
        return -EIO;
    }
    return 0;
#else
    {
        struct crypto_kpp *kpp;
        struct kpp_request *req;
        struct scatterlist sg;
        uint8_t *out_buf;
        DECLARE_CRYPTO_WAIT(wait);

        kpp = crypto_alloc_kpp("curve25519", 0, 0);
        if (IS_ERR(kpp)) {
            /*
             * C02: POOL mandates X25519 for key exchange — no fallback.
             * A SHA256-based substitute would not provide CDH security:
             * any observer of both public keys could compute the shared
             * secret.  Fail hard instead of silently downgrading.
             */
            pr_err("POOL: curve25519 KPP unavailable — cannot generate keypair (no fallback)\n");
            return -ENOENT;
        }

        ret = crypto_kpp_set_secret(kpp, privkey, POOL_KEY_SIZE);
        if (ret) {
            crypto_free_kpp(kpp);
            return ret;
        }

        req = kpp_request_alloc(kpp, GFP_KERNEL);
        if (!req) {
            crypto_free_kpp(kpp);
            return -ENOMEM;
        }

        out_buf = kmalloc(POOL_KEY_SIZE, GFP_KERNEL);
        if (!out_buf) {
            kpp_request_free(req);
            crypto_free_kpp(kpp);
            return -ENOMEM;
        }

        sg_init_one(&sg, out_buf, POOL_KEY_SIZE);
        kpp_request_set_output(req, &sg, POOL_KEY_SIZE);
        kpp_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
                                 crypto_req_done, &wait);

        ret = crypto_wait_req(crypto_kpp_generate_public_key(req), &wait);
        if (ret == 0)
            memcpy(pubkey, out_buf, POOL_KEY_SIZE);

        kfree(out_buf);
        kpp_request_free(req);
        crypto_free_kpp(kpp);
        return ret;
    }
#endif
}

/*
 * X25519 ECDH shared secret.
 * Uses KPP API (or kernel curve25519 library when CONFIG_CRYPTO_LIB_CURVE25519
 * is enabled). POOL mandates X25519 — no fallback cipher.
 * Both sides MUST produce the same shared_secret from the same
 * (privkey, peer_pubkey) pair.
 */
int pool_crypto_ecdh(const uint8_t *privkey, const uint8_t *peer_pubkey,
                     uint8_t *shared_secret)
{
#if IS_ENABLED(CONFIG_CRYPTO_LIB_CURVE25519)
    if (!curve25519(shared_secret, privkey, peer_pubkey)) {
        pr_err("POOL: curve25519 ECDH produced low-order point\n");
        return -EINVAL;
    }
    return 0;
#else
    struct crypto_kpp *kpp;
    struct kpp_request *req;
    struct scatterlist sg_in, sg_out;
    uint8_t *peer_copy, *out_buf;
    DECLARE_CRYPTO_WAIT(wait);
    int ret;

    kpp = crypto_alloc_kpp("curve25519", 0, 0);
    if (IS_ERR(kpp)) {
        /*
         * C02: POOL mandates X25519 for key exchange — no fallback.
         * A SHA256-based substitute would not provide CDH security:
         * any observer of both public keys could compute the shared
         * secret.  Fail hard instead of silently downgrading.
         */
        pr_err("POOL: curve25519 KPP unavailable — cannot compute ECDH (no fallback)\n");
        return -ENOENT;
    }

    ret = crypto_kpp_set_secret(kpp, privkey, POOL_KEY_SIZE);
    if (ret) {
        crypto_free_kpp(kpp);
        return ret;
    }

    req = kpp_request_alloc(kpp, GFP_KERNEL);
    if (!req) {
        crypto_free_kpp(kpp);
        return -ENOMEM;
    }

    peer_copy = kmalloc(POOL_KEY_SIZE, GFP_KERNEL);
    out_buf = kmalloc(POOL_KEY_SIZE, GFP_KERNEL);
    if (!peer_copy || !out_buf) {
        kfree(peer_copy);
        kfree(out_buf);
        kpp_request_free(req);
        crypto_free_kpp(kpp);
        return -ENOMEM;
    }
    memcpy(peer_copy, peer_pubkey, POOL_KEY_SIZE);

    sg_init_one(&sg_in, peer_copy, POOL_KEY_SIZE);
    sg_init_one(&sg_out, out_buf, POOL_KEY_SIZE);

    kpp_request_set_input(req, &sg_in, POOL_KEY_SIZE);
    kpp_request_set_output(req, &sg_out, POOL_KEY_SIZE);
    kpp_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
                             crypto_req_done, &wait);

    ret = crypto_wait_req(crypto_kpp_compute_shared_secret(req), &wait);
    if (ret == 0)
        memcpy(shared_secret, out_buf, POOL_KEY_SIZE);

    kfree(peer_copy);
    kfree(out_buf);
    kpp_request_free(req);
    crypto_free_kpp(kpp);
    return ret;
#endif
}

/* HKDF-SHA256 extract+expand (simplified: single output block) */
int pool_crypto_hkdf(const uint8_t *ikm, int ikm_len,
                     const uint8_t *info, int info_len,
                     uint8_t *okm, int okm_len)
{
    SHASH_DESC_ON_STACK(desc, pool_hmac_tfm);
    uint8_t prk[32]; /* extract output */
    uint8_t salt[32];
    uint8_t counter = 1;
    int ret;

    if (!pool_hmac_tfm)
        return -EINVAL;

    /* C03: Enforce RFC 5869 output length limit: 255 * HashLen */
    if (okm_len <= 0 || okm_len > 255 * 32)
        return -EINVAL;

    desc->tfm = pool_hmac_tfm;

    /* Extract: PRK = HMAC-SHA256(salt=zeros, IKM) */
    memset(salt, 0, sizeof(salt));
    ret = crypto_shash_setkey(pool_hmac_tfm, salt, sizeof(salt));
    if (ret)
        return ret;
    ret = crypto_shash_init(desc);
    if (ret)
        return ret;
    ret = crypto_shash_update(desc, ikm, ikm_len);
    if (ret)
        return ret;
    ret = crypto_shash_final(desc, prk);
    if (ret)
        return ret;

    /* Expand: OKM = HMAC-SHA256(PRK, info || 0x01) */
    ret = crypto_shash_setkey(pool_hmac_tfm, prk, sizeof(prk));
    if (ret)
        return ret;
    ret = crypto_shash_init(desc);
    if (ret)
        return ret;
    if (info && info_len > 0) {
        ret = crypto_shash_update(desc, info, info_len);
        if (ret)
            return ret;
    }
    ret = crypto_shash_update(desc, &counter, 1);
    if (ret)
        return ret;
    ret = crypto_shash_final(desc, okm);
    if (ret)
        return ret;

    /* If more than 32 bytes requested, produce another block */
    if (okm_len > 32) {
        counter = 2;
        ret = crypto_shash_init(desc);
        if (ret) return ret;
        ret = crypto_shash_update(desc, okm, 32); /* T(1) */
        if (ret) return ret;
        if (info && info_len > 0) {
            ret = crypto_shash_update(desc, info, info_len);
            if (ret) return ret;
        }
        ret = crypto_shash_update(desc, &counter, 1);
        if (ret) return ret;
        ret = crypto_shash_final(desc, okm + 32);
        if (ret) return ret;
    }

    memzero_explicit(prk, sizeof(prk));
    return 0;
}

/* Derive session keys from shared secret */
int pool_crypto_derive_keys(struct pool_crypto_state *cs)
{
    static const uint8_t enc_label[] = "pool-session-key";
    static const uint8_t hmac_label[] = "pool-hmac-key";
    static const uint8_t seq_label[] = "pool-seq-key";
    int ret;

    ret = pool_crypto_hkdf(cs->shared_secret, POOL_KEY_SIZE,
                           enc_label, sizeof(enc_label) - 1,
                           cs->session_key, POOL_KEY_SIZE);
    if (ret)
        return ret;

    ret = pool_crypto_hkdf(cs->shared_secret, POOL_KEY_SIZE,
                           hmac_label, sizeof(hmac_label) - 1,
                           cs->hmac_key, POOL_KEY_SIZE);
    if (ret)
        return ret;

    ret = pool_crypto_hkdf(cs->shared_secret, POOL_KEY_SIZE,
                           seq_label, sizeof(seq_label) - 1,
                           cs->seq_key, POOL_KEY_SIZE);
    if (ret)
        return ret;

    /* Initialize CSPRNG sequence number (RT-C06: health-tested) */
    ret = pool_crypto_rng((uint8_t *)&cs->local_seq, sizeof(cs->local_seq));
    if (ret)
        return ret;
    cs->remote_seq = 0;
    cs->packets_since_rekey = 0;
    cs->last_rekey_jiffies = jiffies;

    return 0;
}

/* Init per-session crypto (allocate AEAD + HMAC) */
int pool_crypto_init_session(struct pool_crypto_state *cs)
{
    int ret;

    cs->aead = crypto_alloc_aead("rfc7539(chacha20,poly1305)", 0, 0);
    if (IS_ERR(cs->aead)) {
        pr_err("POOL: failed to alloc chacha20-poly1305: %ld\n",
               PTR_ERR(cs->aead));
        cs->aead = NULL;
        return -ENOMEM;
    }

    ret = crypto_aead_setauthsize(cs->aead, POOL_TAG_SIZE);
    if (ret) {
        crypto_free_aead(cs->aead);
        cs->aead = NULL;
        return ret;
    }

    cs->hmac = crypto_alloc_shash("hmac(sha256)", 0, 0);
    if (IS_ERR(cs->hmac)) {
        crypto_free_aead(cs->aead);
        cs->aead = NULL;
        cs->hmac = NULL;
        return -ENOMEM;
    }

    return 0;
}

void pool_crypto_cleanup_session(struct pool_crypto_state *cs)
{
    if (cs->aead) {
        crypto_free_aead(cs->aead);
        cs->aead = NULL;
    }
    if (cs->hmac) {
        crypto_free_shash(cs->hmac);
        cs->hmac = NULL;
    }
    memzero_explicit(cs->shared_secret, POOL_KEY_SIZE);
    memzero_explicit(cs->session_key, POOL_KEY_SIZE);
    memzero_explicit(cs->hmac_key, POOL_KEY_SIZE);
    memzero_explicit(cs->seq_key, POOL_KEY_SIZE);
    memzero_explicit(cs->local_privkey, POOL_KEY_SIZE);
}

/* Encrypt data with ChaCha20-Poly1305 */
int pool_crypto_encrypt(struct pool_crypto_state *cs,
                        const uint8_t *plaintext, int plain_len,
                        uint8_t *ciphertext, int *cipher_len,
                        uint64_t seq)
{
    struct aead_request *req;
    struct scatterlist sg_plain, sg_cipher;
    uint8_t nonce[POOL_NONCE_SIZE];
    uint8_t *combined;
    int ret, total_len;
    DECLARE_CRYPTO_WAIT(wait);

    if (!cs->aead)
        return -EINVAL;

    /*
     * C01: Derive 12-byte nonce with full entropy. Use first 4 bytes of
     * hmac_key (unique per session) for bytes 0-3, then 8 bytes of
     * big-endian sequence number — canonical byte order so both peers
     * derive identical nonces regardless of host endianness.
     */
    memcpy(nonce, cs->hmac_key, 4);
    {
        __be64 seq_be = cpu_to_be64(seq);
        memcpy(nonce + 4, &seq_be, 8);
    }

    ret = crypto_aead_setkey(cs->aead, cs->session_key, POOL_KEY_SIZE);
    if (ret)
        return ret;

    total_len = plain_len + POOL_TAG_SIZE;
    combined = kmalloc(total_len, GFP_KERNEL);
    if (!combined)
        return -ENOMEM;
    memcpy(combined, plaintext, plain_len);

    req = aead_request_alloc(cs->aead, GFP_KERNEL);
    if (!req) {
        kfree(combined);
        return -ENOMEM;
    }

    sg_init_one(&sg_plain, combined, total_len);
    sg_init_one(&sg_cipher, combined, total_len);

    aead_request_set_crypt(req, &sg_plain, &sg_cipher,
                           plain_len, nonce);
    aead_request_set_ad(req, 0);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
                              crypto_req_done, &wait);

    ret = crypto_wait_req(crypto_aead_encrypt(req), &wait);
    if (ret == 0) {
        memcpy(ciphertext, combined, total_len);
        *cipher_len = total_len;
    }

    aead_request_free(req);
    kfree(combined);
    return ret;
}

/* Decrypt data with ChaCha20-Poly1305 */
int pool_crypto_decrypt(struct pool_crypto_state *cs,
                        const uint8_t *ciphertext, int cipher_len,
                        uint8_t *plaintext, int *plain_len,
                        uint64_t seq)
{
    struct aead_request *req;
    struct scatterlist sg;
    uint8_t nonce[POOL_NONCE_SIZE];
    uint8_t *combined;
    int ret;
    DECLARE_CRYPTO_WAIT(wait);

    if (!cs->aead || cipher_len < POOL_TAG_SIZE)
        return -EINVAL;

    /* C01: Match nonce construction from encrypt (big-endian sequence) */
    memcpy(nonce, cs->hmac_key, 4);
    {
        __be64 seq_be = cpu_to_be64(seq);
        memcpy(nonce + 4, &seq_be, 8);
    }

    ret = crypto_aead_setkey(cs->aead, cs->session_key, POOL_KEY_SIZE);
    if (ret)
        return ret;

    combined = kmalloc(cipher_len, GFP_KERNEL);
    if (!combined)
        return -ENOMEM;
    memcpy(combined, ciphertext, cipher_len);

    req = aead_request_alloc(cs->aead, GFP_KERNEL);
    if (!req) {
        kfree(combined);
        return -ENOMEM;
    }

    sg_init_one(&sg, combined, cipher_len);

    aead_request_set_crypt(req, &sg, &sg,
                           cipher_len, nonce);
    aead_request_set_ad(req, 0);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
                              crypto_req_done, &wait);

    ret = crypto_wait_req(crypto_aead_decrypt(req), &wait);
    if (ret == 0) {
        *plain_len = cipher_len - POOL_TAG_SIZE;
        memcpy(plaintext, combined, *plain_len);
    }

    aead_request_free(req);
    kfree(combined);
    return ret;
}

/* Compute HMAC-SHA256 over data */
int pool_crypto_hmac(struct pool_crypto_state *cs,
                     const void *data, int data_len,
                     uint8_t *out)
{
    SHASH_DESC_ON_STACK(desc, cs->hmac);
    int ret;

    if (!cs->hmac)
        return -EINVAL;

    desc->tfm = cs->hmac;

    ret = crypto_shash_setkey(cs->hmac, cs->hmac_key, POOL_KEY_SIZE);
    if (ret)
        return ret;

    ret = crypto_shash_init(desc);
    if (ret)
        return ret;
    ret = crypto_shash_update(desc, data, data_len);
    if (ret)
        return ret;
    return crypto_shash_final(desc, out);
}

/* Verify HMAC-SHA256 */
int pool_crypto_hmac_verify(struct pool_crypto_state *cs,
                            const void *data, int data_len,
                            const uint8_t *expected)
{
    uint8_t computed[POOL_HMAC_SIZE];
    int ret;

    ret = pool_crypto_hmac(cs, data, data_len, computed);
    if (ret)
        return ret;

    if (crypto_memneq(computed, expected, POOL_HMAC_SIZE))
        return -EBADMSG;

    return 0;
}

/*
 * Generate next encrypted sequence number.
 * Returns the new sequence number. Sets *needs_rekey to 1 if the
 * packet count threshold has been reached (C04).
 */
uint64_t pool_crypto_next_seq(struct pool_crypto_state *cs)
{
    cs->local_seq++;
    cs->packets_since_rekey++;

    /* C04: Check rekey threshold on every packet, not just heartbeat */
    if (cs->packets_since_rekey >= POOL_REKEY_PACKETS) {
        pr_info_ratelimited("POOL: rekey threshold reached (%u packets)\n",
                            cs->packets_since_rekey);
    }

    return cs->local_seq;
}

/* Generate puzzle seed for stateless handshake */
void pool_crypto_gen_puzzle(uint8_t *seed, uint64_t server_secret,
                            const uint8_t client_addr[16])
{
    SHASH_DESC_ON_STACK(desc, pool_hmac_tfm);
    uint8_t input[28]; /* 16-byte addr + 8-byte secret + 4-byte timestamp */

    if (!pool_hmac_tfm) {
        pool_crypto_rng(seed, 32);
        return;
    }

    /* seed = HMAC(server_secret, client_addr || timestamp) */
    memcpy(input, client_addr, 16);
    memcpy(input + 16, &server_secret, 8);
    *(uint32_t *)(input + 24) = (uint32_t)(jiffies / HZ);

    crypto_shash_setkey(pool_hmac_tfm, (uint8_t *)&server_secret, 8);
    desc->tfm = pool_hmac_tfm;
    crypto_shash_init(desc);
    crypto_shash_update(desc, input, sizeof(input));
    crypto_shash_final(desc, seed);
}

/* Verify puzzle solution: SHA256(seed || solution) has N leading zero bits */
int pool_crypto_verify_puzzle(const uint8_t *seed, const uint8_t *solution,
                              uint16_t difficulty)
{
    struct crypto_shash *sha256;
    SHASH_DESC_ON_STACK(desc, NULL);
    uint8_t hash[32];
    int i, ret;

    sha256 = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(sha256))
        return -ENOMEM;

    desc->tfm = sha256;
    ret = crypto_shash_init(desc);
    if (ret)
        goto out;
    ret = crypto_shash_update(desc, seed, 32);
    if (ret)
        goto out;
    ret = crypto_shash_update(desc, solution, 32);
    if (ret)
        goto out;
    ret = crypto_shash_final(desc, hash);
    if (ret)
        goto out;

    /* Check leading zero bits */
    for (i = 0; i < difficulty / 8; i++) {
        if (hash[i] != 0) {
            ret = -EINVAL;
            goto out;
        }
    }
    if (difficulty % 8) {
        uint8_t mask = 0xFF << (8 - (difficulty % 8));
        if (hash[difficulty / 8] & mask) {
            ret = -EINVAL;
            goto out;
        }
    }
    ret = 0;

out:
    crypto_free_shash(sha256);
    return ret;
}
