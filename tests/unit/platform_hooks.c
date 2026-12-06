/*
 * platform_hooks.c - the three primitives common/ declares but does not define.
 *
 * pool_hs2.h and pool_ident.h leave pool_ident_sha256(), pool_hs2_hmac() and
 * pool_hs2_hkdf() to the platform. In the kernel they live in
 * linux/pool_crypto.c (shaped crypto API); in the driver,
 * windows/driver/pool_km_crypto.c. A userspace test that links common/pool_hs2.c
 * or common/pool_ident.c therefore has to supply them itself, or the link fails.
 *
 * test_v2_identity.c used to carry its own copy, so test_credit.c and
 * test_replay.c -- which reach the same headers transitively -- failed to link
 * with three undefined references while the third test passed, which reads
 * like a bug in those two tests rather than in the shared setup. One copy here
 * is linked into all of them.
 *
 * The implementation is the portable reference: SHA-256 from common/pool_hs2.c's
 * own context type, HMAC-SHA256 built on it, HKDF-SHA256 on that. It is only
 * ever exercised by the tests, so speed is irrelevant and matching the kernel's
 * shaped-crypto speed is not required -- matching its OUTPUT is.
 */
#include <string.h>

#include "pool_hs2.h"
#include "pool_ident.h"
/* pool_sha256_ctx and the pool_sha256_* inline helpers live here, not in
 * pool_hs2.h -- the SHA-256 used by the identity layer is the integrity
 * module's, so the two share one implementation. */
#include "pool_integrity.h"

int pool_ident_sha256(const struct pool_iov *v, int n, uint8_t out[32])
{
    struct pool_sha256_ctx c;
    int i;

    pool_sha256_init(&c);
    for (i = 0; i < n; i++)
        pool_sha256_update(&c, (const uint8_t *)v[i].base, v[i].len);
    pool_sha256_final(&c, out);
    return 0;
}

int pool_hs2_hmac(const uint8_t *key, size_t key_len,
                  const struct pool_iov *v, int n, uint8_t out[32])
{
    uint8_t k[64], ipad[64], opad[64], inner[32];
    struct pool_iov iv[17], ov[2];
    int i;

    if (n > 16)
        return -1;
    memset(k, 0, sizeof(k));
    if (key_len > 64) {
        /* Long keys are hashed down, per RFC 2104. */
        struct pool_iov kv = { key, key_len };
        pool_ident_sha256(&kv, 1, k);
    } else {
        memcpy(k, key, key_len);
    }
    for (i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    iv[0].base = ipad;
    iv[0].len = 64;
    for (i = 0; i < n; i++)
        iv[i + 1] = v[i];
    pool_ident_sha256(iv, n + 1, inner);
    ov[0].base = opad;
    ov[0].len = 64;
    ov[1].base = inner;
    ov[1].len = 32;
    return pool_ident_sha256(ov, 2, out);
}

int pool_hs2_hkdf(const uint8_t salt[32], const uint8_t *ikm, size_t ikm_len,
                  const char *info, uint8_t out[32])
{
    uint8_t prk[32], one = 1;
    struct pool_iov v[2];

    /* Extract: PRK = HMAC(salt, ikm). */
    v[0].base = ikm;
    v[0].len = ikm_len;
    pool_hs2_hmac(salt, 32, v, 1, prk);
    /* Expand one block: OKM = HMAC(PRK, info || 0x01). */
    v[0].base = info;
    v[0].len = strlen(info);
    v[1].base = &one;
    v[1].len = 1;
    return pool_hs2_hmac(prk, 32, v, 2, out);
}