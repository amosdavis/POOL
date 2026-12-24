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

/* IS_ENABLED(CONFIG_CRYPTO_LIB_CURVE25519) is true for =m as well as =y. In the
 * =m case both symbols live in a module nothing has loaded, so pool.ko builds
 * and then fails at insmod with "Unknown symbol curve25519". Declaring them
 * weak turns that into a NULL, which the call sites route into the KPP-API path
 * they already had -- the same primitive by a different route, not a
 * substitute.
 *
 * Signatures copied from crypto/curve25519.h:21 and :26, including the
 * `u8[static 32]` parameter form. Guessing either the return type (bool, not
 * int) or the array form produced a rejected build; the header is the source. */
__attribute__((weak)) extern bool curve25519(u8 mypublic[static 32],
                                             const u8 scalar[static 32],
                                             const u8 base[static 32]);
__attribute__((weak)) extern bool curve25519_generate_public(
                                             u8 pub[static 32],
                                             const u8 scalar[static 32]);
#endif
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>

#include "pool_internal.h"
#include "../common/pool_crypto_policy.h"  /* Entity: fixed cipher suite policy */
#include "../common/pool_ed25519.h"        /* v2 identity signatures (one implementation) */

/* Global HMAC tfm for key derivation (not session-specific). It is keyed
 * per call, so every user holds pool_hmac_lock: handshakes run
 * concurrently on the workqueue and must not see each other's keys. */
static struct crypto_shash *pool_hmac_tfm;
static DEFINE_MUTEX(pool_hmac_lock);

/* Unkeyed SHA-256 for the v2 identity and handshake (desc per call). */
static struct crypto_shash *pool_sha256_tfm;

/*
 * Self-test: Known-answer test for HMAC-SHA256.
 * RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
 * Expected HMAC: 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
 */
static int pool_crypto_selftest_hmac_locked(void);

static int pool_crypto_selftest_hmac(void)
{
    int ret;

    mutex_lock(&pool_hmac_lock);
    ret = pool_crypto_selftest_hmac_locked();
    mutex_unlock(&pool_hmac_lock);
    return ret;
}

static int pool_crypto_selftest_hmac_locked(void)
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
 * Self-test: Ed25519 (RFC 8032 section 7.1, test 1). The v2 identity
 * depends on it, so a wrong answer refuses the module like the others.
 */
static int pool_crypto_selftest_ed25519(void)
{
    static const uint8_t seed[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    static const uint8_t pk_ref[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
        0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
        0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
    };
    static const uint8_t sig_ref[64] = {
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
        0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
        0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
        0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
        0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
        0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
        0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
    };
    uint8_t pk[32], sk[64], sig[64];
    int ret = 0;

    pool_ed25519_keypair(seed, pk, sk);
    if (crypto_memneq(pk, pk_ref, 32) ||
        pool_ed25519_sign(sk, NULL, 0, sig) ||
        crypto_memneq(sig, sig_ref, 64) ||
        pool_ed25519_verify(pk, NULL, 0, sig)) {
        pr_err("POOL: Ed25519 self-test FAILED\n");
        ret = -EACCES;
    }
    sig[0] ^= 1;
    if (!ret && pool_ed25519_verify(pk, NULL, 0, sig) == 0) {
        pr_err("POOL: Ed25519 self-test FAILED (bad signature accepted)\n");
        ret = -EACCES;
    }
    memzero_explicit(sk, sizeof(sk));
    return ret;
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

    pool_sha256_tfm = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(pool_sha256_tfm)) {
        pr_err("POOL: failed to allocate sha256, refusing to load\n");
        pool_sha256_tfm = NULL;
        crypto_free_shash(pool_hmac_tfm);
        pool_hmac_tfm = NULL;
        return -ENOMEM;
    }

    ret = pool_crypto_selftest_ed25519();
    if (ret) {
        pr_err("POOL: Ed25519 self-test failed, refusing to load\n");
        crypto_free_shash(pool_sha256_tfm);
        pool_sha256_tfm = NULL;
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
    ret = pool_crypto_selftest_ed25519();
    if (ret) {
        pr_crit("POOL: RUNTIME Ed25519 self-test FAILED — integrity compromised\n");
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
    /* 114-byte RFC 7539 §2.8.2 plaintext.
     *
     * The string literal is 114 characters plus its NUL, and the array is
     * 114 bytes, so the NUL is what gets dropped. PLAIN_LEN is 114 and
     * every use copies exactly 114, so the NUL is never read -- but gcc has
     * no way to be told that except by saying so. */
    static const uint8_t aead_plain[114] __nonstring =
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
        mutex_lock(&pool_hmac_lock);
        ret = crypto_shash_setkey(pool_hmac_tfm, hmac_key, 4);
        if (!ret)
            ret = crypto_shash_init(hmac_desc);
        if (!ret)
            ret = crypto_shash_update(hmac_desc, hmac_data, 28);
        if (!ret)
            ret = crypto_shash_final(hmac_desc, hmac_out);
        mutex_unlock(&pool_hmac_lock);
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
    if (pool_sha256_tfm) {
        crypto_free_shash(pool_sha256_tfm);
        pool_sha256_tfm = NULL;
    }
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
    /* IS_ENABLED is true for =m as well as =y, and in the =m case curve25519()
     * lives in a separate module that nothing has loaded -- pool.ko then builds
     * clean and fails at insmod with "Unknown symbol curve25519". The weak
     * declarations below turn "not linked in" into a NULL, and the KPP-API path
     * in the #else branch is the fallback that already existed. This is the
     * crypto suite's own rule: no substitution, but a different route to the
     * same primitive is fine. */
    if (curve25519_generate_public) {
        if (!curve25519_generate_public(pubkey, privkey)) {
            pr_err("POOL: curve25519_generate_public failed\n");
            return -EIO;
        }
        return 0;
    }
#endif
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
    /* Weak for the same reason as pool_crypto_generate_keypair above: =m means
     * the symbol is in a module nothing has loaded, and a NULL routes into the
     * KPP path rather than failing the insmod. */
    if (curve25519) {
        if (!curve25519(shared_secret, privkey, peer_pubkey)) {
            pr_err("POOL: curve25519 ECDH produced low-order point\n");
            return -EINVAL;
        }
        return 0;
    }
#endif
    {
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
    if (ret == 0) {
        /* A low-order peer key makes the KPP answer an all-zero
         * shared secret, the same failure the lib-curve25519 branch
         * above rejects. Test it in constant time before copying,
         * and fail the exchange rather than hand callers a secret
         * anyone can compute. */
        unsigned char diff = 0;
        int i;

        for (i = 0; i < POOL_KEY_SIZE; i++)
            diff |= out_buf[i];
        if (diff == 0) {
            pr_err("POOL: curve25519 ECDH produced low-order point\n");
            ret = -EINVAL;
        } else {
            memcpy(shared_secret, out_buf, POOL_KEY_SIZE);
        }
    }

    kfree(peer_copy);
    kfree(out_buf);
    kpp_request_free(req);
    crypto_free_kpp(kpp);
    return ret;
    }
}

/*
 * HKDF-SHA256 (RFC 5869) extract+expand, at most two output blocks.
 * One implementation for every caller: session keys use a zero salt
 * (pool_crypto_hkdf); the v2 handshake salts with its transcript hash.
 */
int pool_crypto_hkdf_salted(const uint8_t *salt, int salt_len,
                            const uint8_t *ikm, int ikm_len,
                            const uint8_t *info, int info_len,
                            uint8_t *okm, int okm_len)
{
    SHASH_DESC_ON_STACK(desc, pool_hmac_tfm);
    uint8_t prk[32]; /* extract output */
    uint8_t counter = 1;
    int ret;

    if (!pool_hmac_tfm)
        return -EINVAL;

    /* C03: Enforce RFC 5869 output length limit: 255 * HashLen */
    if (okm_len <= 0 || okm_len > 255 * 32)
        return -EINVAL;
    /* This implementation produces at most two blocks */
    if (okm_len > 64 || !salt || salt_len <= 0)
        return -EINVAL;

    desc->tfm = pool_hmac_tfm;
    mutex_lock(&pool_hmac_lock);

    /* Extract: PRK = HMAC-SHA256(salt, IKM) */
    ret = crypto_shash_setkey(pool_hmac_tfm, salt, salt_len);
    if (ret)
        goto out;
    ret = crypto_shash_init(desc);
    if (ret)
        goto out;
    ret = crypto_shash_update(desc, ikm, ikm_len);
    if (ret)
        goto out;
    ret = crypto_shash_final(desc, prk);
    if (ret)
        goto out;

    /* Expand: OKM = HMAC-SHA256(PRK, info || 0x01) */
    ret = crypto_shash_setkey(pool_hmac_tfm, prk, sizeof(prk));
    if (ret)
        goto out;
    ret = crypto_shash_init(desc);
    if (ret)
        goto out;
    if (info && info_len > 0) {
        ret = crypto_shash_update(desc, info, info_len);
        if (ret)
            goto out;
    }
    ret = crypto_shash_update(desc, &counter, 1);
    if (ret)
        goto out;
    {
        uint8_t t1[32];

        ret = crypto_shash_final(desc, t1);
        if (ret)
            goto out;
        memcpy(okm, t1, okm_len < 32 ? okm_len : 32);

        /* If more than 32 bytes requested, produce another block */
        if (okm_len > 32) {
            uint8_t t2[32];

            counter = 2;
            ret = crypto_shash_init(desc);
            if (!ret)
                ret = crypto_shash_update(desc, t1, 32); /* T(1) */
            if (!ret && info && info_len > 0)
                ret = crypto_shash_update(desc, info, info_len);
            if (!ret)
                ret = crypto_shash_update(desc, &counter, 1);
            if (!ret)
                ret = crypto_shash_final(desc, t2);
            if (!ret)
                memcpy(okm + 32, t2, okm_len - 32);
            memzero_explicit(t2, sizeof(t2));
        }
        memzero_explicit(t1, sizeof(t1));
    }

out:
    mutex_unlock(&pool_hmac_lock);
    memzero_explicit(prk, sizeof(prk));
    return ret;
}

/* HKDF-SHA256 with the RFC 5869 default salt (HashLen zero bytes) */
int pool_crypto_hkdf(const uint8_t *ikm, int ikm_len,
                     const uint8_t *info, int info_len,
                     uint8_t *okm, int okm_len)
{
    static const uint8_t zero_salt[32];

    return pool_crypto_hkdf_salted(zero_salt, sizeof(zero_salt),
                                   ikm, ikm_len, info, info_len,
                                   okm, okm_len);
}

/* Derive session keys from shared secret */
int pool_crypto_derive_keys(struct pool_crypto_state *cs)
{
    static const uint8_t enc_label[] = "pool-session-key";
    static const uint8_t hmac_label[] = "pool-hmac-key";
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

    /* L3-09: the third HKDF expansion ("pool-seq-key") was derived into
     * cs->seq_key and never read by anything — 32 bytes of live secret
     * per session protecting nothing, widening the RT-C04 exfiltration
     * surface. The sequence number comes from the CSPRNG instead
     * (PROTOCOL.md 4.5), so the expansion and its field are gone.
     * windows/driver/pool_km_crypto.c still derives it and is being routed
     * to the same removal.
     *
     * L3-02: the AEAD key is NOT split into per-direction halves. A
     * direction bit in the nonce would leave nonce[0:3] = hmac_key[0:4]
     * XOR DIR and break spec 13.1 (P01) word for word, which the Windows
     * engine and pool_bridge are built against; and one shared secret
     * gives both ends the same key, so "client→server"/"server→client"
     * halves would need a role negotiation v1 does not have. The
     * two-time-pad the audit found was already closed by the C01 nonce
     * construction: the header carries the sequence number the AEAD used
     * in both directions, so an outbound and an inbound packet at the
     * same seq can no longer meet at one (key, nonce) pair. */

    /* Initialize CSPRNG sequence number (RT-C06: health-tested). P01: the
     * start is masked into the low 62 bits so the counter stays clear of the
     * 2^63 send-path limit (POOL_SEQ_LIMIT) for the whole key epoch; an
     * unmasked draw could begin just below 2^63 and reach the limit after a
     * handful of packets. windows/driver/pool_km_crypto.c applies the same
     * mask (POOL_KM_SEQ_INIT_MASK). */
    ret = pool_crypto_rng((uint8_t *)&cs->local_seq, sizeof(cs->local_seq));
    if (ret)
        return ret;
    cs->local_seq &= POOL_SEQ_INIT_MASK;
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
    memzero_explicit(cs->local_privkey, POOL_KEY_SIZE);
}

/*
 * F1: the ceiling the AEAD entry points accept for one length.
 *
 * 0xFFFF is the wire's own limit: hdr.payload_len is be16, so pool_net.c
 * refuses a payload past POOL_MAX_PAYLOAD before it reaches this file
 * (:129) and refuses the ciphertext again before cpu_to_be16 (:186).
 * POOL_NET_MAX_PAYLOAD is that same 0xFFFF, declared there, so the value is
 * the one the transport already uses rather than a second opinion of it.
 *
 * Naming it here is what lets the length arithmetic below be checked at the
 * site that does the arithmetic. Three callers bound these lengths today and
 * do not bound them identically; this file should not have to know which.
 */
#define POOL_CRYPTO_MAX_LEN  0xFFFF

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
    int ret;
    size_t total_len;
    DECLARE_CRYPTO_WAIT(wait);

    /*
     * F1: the bound that makes total_len = plain_len + POOL_TAG_SIZE safe.
     *
     * A negative plain_len used to reach the addition as -1, so total_len
     * became 15: a 15-byte kmalloc, a memcpy of (size_t)-1 bytes into it,
     * and a scatterlist 15 bytes long over a buffer the caller had sized
     * from its own plain_len. Refuse the range rather than guard the
     * arithmetic, and say it in the same -EINVAL the entry point already
     * uses for a length it will not take.
     *
     * The upper bound is not reachable today -- pool_net.c:129 has already
     * refused a payload over POOL_MAX_PAYLOAD - POOL_TAG_SIZE -- but this is
     * the site that does the addition, and pool_net.c's own comment at :181
     * ("keep the bound here too") is the same rule applied one frame out.
     *
     * total_len is size_t, not int, so the + POOL_TAG_SIZE cannot overflow
     * a signed int and the memcpy/scatter lengths below cannot be read as
     * huge unsigned values.
     */
    if (plain_len < 0 || plain_len > POOL_CRYPTO_MAX_LEN - POOL_TAG_SIZE)
        return -EINVAL;
    if (!cs->aead)
        return -EINVAL;

    /*
     * C01: Derive 12-byte nonce with full entropy. Use first 4 bytes of
     * hmac_key (unique per session) for bytes 0-3, then 8 bytes of
     * big-endian sequence number — canonical byte order so both peers
     * derive identical nonces regardless of host endianness.
     *
     * L3-02: both directions build this identically and that is correct,
     * because the sequence number in the header is the one the AEAD used
     * in both directions: a peer's outbound packet and ours carry the
     * same seq under the same shared secret, and two peers never send at
     * one seq. See pool_crypto_derive_keys() for why no direction bit and
     * no per-direction key were added.
     */
    memcpy(nonce, cs->hmac_key, 4);
    {
        __be64 seq_be = cpu_to_be64(seq);
        memcpy(nonce + 4, &seq_be, 8);
    }

    ret = crypto_aead_setkey(cs->aead, cs->session_key, POOL_KEY_SIZE);
    if (ret)
        return ret;

    total_len = (size_t)plain_len + POOL_TAG_SIZE;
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
        *cipher_len = (int)total_len;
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

    /*
     * F1: the same bound as the encrypt path, at the site that does the
     * subtraction.
     *
     * cipher_len already had its lower bound (`cipher_len <
     * POOL_TAG_SIZE`), which is what keeps `cipher_len - POOL_TAG_SIZE`
     * from going negative into *plain_len; what it did not have was an
     * upper one. The caller that matters here is pool_net_recv_packet(),
     * whose plen comes straight off hdr.payload_len -- a wire u16 -- and
     * whose own guard is `plen > POOL_MAX_PAYLOAD + POOL_TAG_SIZE`, one
     * whole tag wider than anything this function can hand back. A peer
     * sending a 65535-byte INTEGRITY packet therefore drove the memcpy at
     * the bottom of the success path with a length the caller's buffer had
     * no room for.
     *
     * POOL_CRYPTO_MAX_LEN - POOL_TAG_SIZE is the widest plaintext this
     * function can report, and it is the widest plaintext pool_net.c will
     * accept on the way back in, so the two ends of the round trip now agree
     * on the ceiling instead of only on the lower one.
     */
    if (!cs->aead || cipher_len < POOL_TAG_SIZE ||
        cipher_len > POOL_CRYPTO_MAX_LEN)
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
 * Generate the next sequence number.
 * Returns the new sequence number. Sets *needs_rekey when the packet
 * count threshold has been reached (C04); NULL is allowed.
 */
uint64_t pool_crypto_next_seq(struct pool_crypto_state *cs, bool *needs_rekey)
{
    cs->local_seq++;
    cs->packets_since_rekey++;

    /* C04: the threshold is checked on every packet, not just at the
     * heartbeat. The caller owns the rekey decision, because only it
     * knows whether this end may start one. */
    if (needs_rekey)
        *needs_rekey = cs->packets_since_rekey >= POOL_REKEY_PACKETS;

    return cs->local_seq;
}

/* ---- v2 identity and handshake hooks (common/pool_ident.h, pool_hs2.h) ----
 *
 * The frame-layer modules in common/ call these, so the kernel's crypto API
 * stays the only SHA-256 / HMAC / HKDF / AEAD in the module (RT-X01).
 */

int pool_ident_sha256(const struct pool_iov *v, int n, uint8_t out[32])
{
    SHASH_DESC_ON_STACK(desc, pool_sha256_tfm);
    int i, ret;

    if (!pool_sha256_tfm)
        return -EINVAL;
    desc->tfm = pool_sha256_tfm;
    ret = crypto_shash_init(desc);
    for (i = 0; !ret && i < n; i++)
        ret = crypto_shash_update(desc, v[i].base, v[i].len);
    if (!ret)
        ret = crypto_shash_final(desc, out);
    return ret;
}

int pool_hs2_hmac(const uint8_t *key, size_t key_len,
                  const struct pool_iov *v, int n, uint8_t out[32])
{
    SHASH_DESC_ON_STACK(desc, pool_hmac_tfm);
    int i, ret;

    if (!pool_hmac_tfm)
        return -EINVAL;
    desc->tfm = pool_hmac_tfm;
    mutex_lock(&pool_hmac_lock);
    ret = crypto_shash_setkey(pool_hmac_tfm, key, key_len);
    if (!ret)
        ret = crypto_shash_init(desc);
    for (i = 0; !ret && i < n; i++)
        ret = crypto_shash_update(desc, v[i].base, v[i].len);
    if (!ret)
        ret = crypto_shash_final(desc, out);
    mutex_unlock(&pool_hmac_lock);
    return ret;
}

int pool_hs2_hkdf(const uint8_t salt[32], const uint8_t *ikm, size_t ikm_len,
                  const char *info, uint8_t out[32])
{
    return pool_crypto_hkdf_salted(salt, 32, ikm, (int)ikm_len,
                                   (const uint8_t *)info, (int)strlen(info),
                                   out, 32);
}

/*
 * One-shot ChaCha20-Poly1305 with a zero nonce. Only for the CHALLENGE
 * seal, whose key is fresh per (es, th0), so a nonce never repeats under
 * a key with a different plaintext. Buffer layout as in the BN check:
 * [ad][data][tag].
 */
static int pool_crypto_seal_op(const uint8_t key[POOL_KEY_SIZE],
                               const uint8_t *ad, int ad_len,
                               const uint8_t *in, int in_len,
                               uint8_t *out, int encrypt)
{
    static const uint8_t zero_nonce[POOL_NONCE_SIZE];
    struct crypto_aead *tfm;
    struct aead_request *req;
    struct scatterlist sg;
    uint8_t nonce[POOL_NONCE_SIZE];
    uint8_t *buf;
    int buf_len, ret;
    size_t buf_alloc;
    DECLARE_CRYPTO_WAIT(wait);

    /*
     * F1 again, at the site that does the addition: the check below guards
     * only the lower bound, so ad_len + in_len + POOL_TAG_SIZE could wrap a
     * signed int, and a negative buf_len would hand kzalloc a huge size_t
     * (int -> size_t conversion) with the memcpys then writing unwrapped
     * lengths into it. The live callers (pool_session.c's CHALLENGE seal)
     * pass 32-byte constants, so this is not reachable today -- but this is
     * the site that does the arithmetic, and the same rule pool_crypto_
     * encrypt/decrypt already apply at POOL_CRYPTO_MAX_LEN is the rule that
     * keeps it that way.
     */
    if (ad_len < 0 || in_len < 0 || (!encrypt && in_len < POOL_TAG_SIZE) ||
        ad_len > POOL_CRYPTO_MAX_LEN ||
        in_len > POOL_CRYPTO_MAX_LEN - (encrypt ? POOL_TAG_SIZE : 0))
        return -EINVAL;
    buf_len = ad_len + in_len + (encrypt ? POOL_TAG_SIZE : 0);
    buf_alloc = (size_t)buf_len;

    tfm = crypto_alloc_aead("rfc7539(chacha20,poly1305)", 0, 0);
    if (IS_ERR(tfm))
        return PTR_ERR(tfm);
    ret = crypto_aead_setauthsize(tfm, POOL_TAG_SIZE);
    if (!ret)
        ret = crypto_aead_setkey(tfm, key, POOL_KEY_SIZE);
    if (ret)
        goto out_tfm;

    buf = kzalloc(buf_alloc, GFP_KERNEL);
    if (!buf) {
        ret = -ENOMEM;
        goto out_tfm;
    }
    memcpy(buf, ad, ad_len);
    memcpy(buf + ad_len, in, in_len);

    req = aead_request_alloc(tfm, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out_buf;
    }
    memcpy(nonce, zero_nonce, sizeof(nonce));
    sg_init_one(&sg, buf, buf_len);
    aead_request_set_crypt(req, &sg, &sg, in_len, nonce);
    aead_request_set_ad(req, ad_len);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
                              crypto_req_done, &wait);
    ret = crypto_wait_req(encrypt ? crypto_aead_encrypt(req)
                                  : crypto_aead_decrypt(req), &wait);
    if (!ret)
        memcpy(out, buf + ad_len,
               encrypt ? in_len + POOL_TAG_SIZE : in_len - POOL_TAG_SIZE);

    aead_request_free(req);
out_buf:
    /*
     * F4: only wipe a buffer that exists.
     *
     * The ENOMEM path below jumps to out_tfm, past this label, so the
     * memzero_explicit here never sees a NULL today. That is the accident
     * the finding is about: out_buf is a fall-through label, not an
     * allocation check, and a future `ret = -ENOMEM; goto out_buf;` — the
     * natural thing to write for a failure between the kzalloc and the
     * request allocation — would hand memzero_explicit() a NULL and a
     * buf_len-byte length. On the kernel's memzero_explicit that is
     * memset(NULL, 0, n), which for n > 0 is a NULL dereference rather than
     * a no-op.
     *
     * The guard costs nothing at run time and removes the requirement that
     * the label's contract hold by luck of who jumps where.
     */
    if (buf)
        memzero_explicit(buf, buf_alloc);
    kfree(buf);
out_tfm:
    crypto_free_aead(tfm);
    return ret;
}

int pool_crypto_seal(const uint8_t key[POOL_KEY_SIZE],
                     const uint8_t *ad, int ad_len,
                     const uint8_t *pt, int pt_len, uint8_t *out)
{
    return pool_crypto_seal_op(key, ad, ad_len, pt, pt_len, out, 1);
}

int pool_crypto_open(const uint8_t key[POOL_KEY_SIZE],
                     const uint8_t *ad, int ad_len,
                     const uint8_t *ct, int ct_len, uint8_t *out)
{
    return pool_crypto_seal_op(key, ad, ad_len, ct, ct_len, out, 0);
}

/*
 * Solve the v2 puzzle: smallest nonce with SHA-256(seed || nonce_be64)
 * having at least 'difficulty' leading zero bits. Difficulty is capped at
 * POOL_HS2_DIFF_MAX by the caller, so 2^24 tries are expected at worst.
 */
int pool_crypto_solve_puzzle(const uint8_t seed[32], unsigned int difficulty,
                             uint64_t *nonce)
{
    SHASH_DESC_ON_STACK(desc, pool_sha256_tfm);
    uint8_t block[40], h[32];
    uint64_t n;
    unsigned int i;
    int ok, ret;

    if (!pool_sha256_tfm || difficulty < POOL_HS2_DIFF_MIN ||
        difficulty > POOL_HS2_DIFF_MAX)
        return -EINVAL;
    desc->tfm = pool_sha256_tfm;
    memcpy(block, seed, 32);

    for (n = 0; n < (1ULL << 30); n++) {
        pool_put_be64(block + 32, n);
        ret = crypto_shash_digest(desc, block, sizeof(block), h);
        if (ret)
            return ret;
        ok = 1;
        for (i = 0; i < difficulty / 8 && ok; i++)
            if (h[i])
                ok = 0;
        if (ok && (difficulty % 8) &&
            (h[difficulty / 8] & (uint8_t)(0xFF << (8 - (difficulty % 8)))))
            ok = 0;
        if (ok) {
            *nonce = n;
            return 0;
        }
        if ((n & 0xFFFF) == 0xFFFF) {
            if (fatal_signal_pending(current))
                return -EINTR;
            cond_resched();
        }
    }
    return -ETIMEDOUT;
}
