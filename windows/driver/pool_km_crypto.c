/*
 * pool_km_crypto.c - Windows Kernel CNG + X25519 cryptography for pool.sys
 *
 * Implements:
 *   - Windows CNG (bcrypt.h / ksecdd.sys) SHA-256, HMAC-SHA256, HKDF-SHA256,
 *     ChaCha20-Poly1305 AEAD, and CSPRNG
 *   - Constant-time RFC 7748 X25519 (GF(2^255-19) Montgomery ladder)
 *   - Hooks required by common/pool_ident.c and common/pool_hs2.c
 *   - Mandatory known-answer startup self-tests (RFC 4231, RFC 7748,
 *     RFC 8032 Ed25519, RFC 8439 ChaCha20-Poly1305)
 */

#include "pool_km_internal.h"

#ifndef BCRYPT_OBJECT_LENGTH
#define BCRYPT_OBJECT_LENGTH L"ObjectLength"
#endif
#ifndef BCRYPT_HASH_REUSABLE_FLAG
#define BCRYPT_HASH_REUSABLE_FLAG 0x00000020
#endif

static BCRYPT_ALG_HANDLE g_sha256_alg = NULL;
static BCRYPT_ALG_HANDLE g_hmac_alg = NULL;
static BCRYPT_ALG_HANDLE g_aead_alg = NULL;

/* ---- Constant-time RFC 7748 X25519 (16-limb radix 2^16) ---- */

typedef int64_t km_gf[16];

static const km_gf km_gf_121665 = { 0xDB41, 1 };

static void km_car25519(km_gf o)
{
    int i;
    int64_t c;
    for (i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static void km_sel25519(km_gf p, km_gf q, int b)
{
    int64_t t, c = ~(b - 1);
    int i;
    for (i = 0; i < 16; ++i) {
        t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void km_pack25519(uint8_t *o, const km_gf n)
{
    int i, j, b;
    km_gf m, t;
    for (i = 0; i < 16; ++i)
        t[i] = n[i];
    km_car25519(t);
    km_car25519(t);
    km_car25519(t);
    for (j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        km_sel25519(t, m, 1 - b);
    }
    for (i = 0; i < 16; ++i) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
    RtlSecureZeroMemory(m, sizeof(m));
    RtlSecureZeroMemory(t, sizeof(t));
}

static void km_unpack25519(km_gf o, const uint8_t *n)
{
    int i;
    for (i = 0; i < 16; ++i)
        o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void km_A(km_gf o, const km_gf a, const km_gf b)
{
    int i;
    for (i = 0; i < 16; ++i)
        o[i] = a[i] + b[i];
}

static void km_Z(km_gf o, const km_gf a, const km_gf b)
{
    int i;
    for (i = 0; i < 16; ++i)
        o[i] = a[i] - b[i];
}

static void km_M(km_gf o, const km_gf a, const km_gf b)
{
    int i, j;
    int64_t t[31];
    for (i = 0; i < 31; ++i)
        t[i] = 0;
    for (i = 0; i < 16; ++i) {
        for (j = 0; j < 16; ++j)
            t[i + j] += a[i] * b[j];
    }
    for (i = 0; i < 15; ++i)
        t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; ++i)
        o[i] = t[i];
    km_car25519(o);
    km_car25519(o);
    RtlSecureZeroMemory(t, sizeof(t));
}

static void km_S(km_gf o, const km_gf a)
{
    km_M(o, a, a);
}

static void km_inv25519(km_gf o, const km_gf in)
{
    km_gf c;
    int a;
    for (a = 0; a < 16; ++a)
        c[a] = in[a];
    for (a = 253; a >= 0; --a) {
        km_S(c, c);
        if (a != 2 && a != 4)
            km_M(c, c, in);
    }
    for (a = 0; a < 16; ++a)
        o[a] = c[a];
    RtlSecureZeroMemory(c, sizeof(c));
}

static void km_x25519_scalarmult(uint8_t q[32], const uint8_t n[32],
                                 const uint8_t p[32])
{
    uint8_t z[32];
    km_gf x, a, b, c, d, e, f;
    int i, r;

    for (i = 0; i < 32; ++i)
        z[i] = n[i];
    z[31] = (uint8_t)((n[31] & 127) | 64);
    z[0] &= 248;

    km_unpack25519(x, p);
    for (i = 0; i < 16; ++i) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

    for (i = 254; i >= 0; --i) {
        r = (z[i >> 3] >> (i & 7)) & 1;
        km_sel25519(a, b, r);
        km_sel25519(c, d, r);
        km_A(e, a, c);
        km_Z(a, a, c);
        km_A(c, b, d);
        km_Z(b, b, d);
        km_S(d, e);
        km_S(f, a);
        km_M(a, c, a);
        km_M(c, b, e);
        km_A(e, a, c);
        km_Z(a, a, c);
        km_S(b, a);
        km_Z(c, d, f);
        km_M(a, c, km_gf_121665);
        km_A(a, a, d);
        km_M(c, c, a);
        km_M(a, d, f);
        km_M(d, b, x);
        km_S(b, e);
        km_sel25519(a, b, r);
        km_sel25519(c, d, r);
    }

    km_inv25519(c, c);
    km_M(a, a, c);
    km_pack25519(q, a);

    RtlSecureZeroMemory(z, sizeof(z));
    RtlSecureZeroMemory(x, sizeof(x));
    RtlSecureZeroMemory(a, sizeof(a));
    RtlSecureZeroMemory(b, sizeof(b));
    RtlSecureZeroMemory(c, sizeof(c));
    RtlSecureZeroMemory(d, sizeof(d));
    RtlSecureZeroMemory(e, sizeof(e));
    RtlSecureZeroMemory(f, sizeof(f));
}

/* ---- CNG Initialization & Cleanup ---- */

NTSTATUS pool_km_crypto_init(void)
{
    NTSTATUS st;

    st = BCryptOpenAlgorithmProvider(&g_sha256_alg, BCRYPT_SHA256_ALGORITHM,
                                     NULL, 0);
    if (!NT_SUCCESS(st))
        goto fail;

    st = BCryptOpenAlgorithmProvider(&g_hmac_alg, BCRYPT_SHA256_ALGORITHM,
                                     NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!NT_SUCCESS(st))
        goto fail;

    st = BCryptOpenAlgorithmProvider(&g_aead_alg,
                                     BCRYPT_CHACHA20_POLY1305_ALGORITHM,
                                     NULL, 0);
    if (!NT_SUCCESS(st))
        goto fail;

    return STATUS_SUCCESS;

fail:
    pool_km_crypto_cleanup();
    return st;
}

void pool_km_crypto_cleanup(void)
{
    if (g_aead_alg) {
        BCryptCloseAlgorithmProvider(g_aead_alg, 0);
        g_aead_alg = NULL;
    }
    if (g_hmac_alg) {
        BCryptCloseAlgorithmProvider(g_hmac_alg, 0);
        g_hmac_alg = NULL;
    }
    if (g_sha256_alg) {
        BCryptCloseAlgorithmProvider(g_sha256_alg, 0);
        g_sha256_alg = NULL;
    }
}

int pool_km_random(uint8_t *buf, size_t len)
{
    NTSTATUS st;
    if (!buf && len > 0)
        return -1;
    if (len == 0)
        return 0;
    st = BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len,
                         BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return NT_SUCCESS(st) ? 0 : -1;
}

int pool_km_x25519_keypair(uint8_t priv[32], uint8_t pub[32])
{
    static const uint8_t base[32] = { 9 };
    if (pool_km_random(priv, 32) != 0)
        return -1;
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
    km_x25519_scalarmult(pub, priv, base);
    return 0;
}

int pool_km_x25519_shared(const uint8_t priv[32], const uint8_t pub[32],
                          uint8_t out[32])
{
    km_x25519_scalarmult(out, priv, pub);
    if (pool_is_zero(out, 32)) {
        RtlSecureZeroMemory(out, 32);
        return -1;
    }
    return 0;
}

/* ---- Hooks required by common/pool_ident.c & common/pool_hs2.c ---- */

int pool_ident_sha256(const struct pool_iov *v, int n, uint8_t out[32])
{
    BCRYPT_HASH_HANDLE hash = NULL;
    NTSTATUS st;
    int i;

    if (!g_sha256_alg)
        return -1;

    st = BCryptCreateHash(g_sha256_alg, &hash, NULL, 0, NULL, 0, 0);
    if (!NT_SUCCESS(st))
        return -1;

    for (i = 0; i < n; i++) {
        if (v[i].len > 0) {
            st = BCryptHashData(hash, (PUCHAR)v[i].base, (ULONG)v[i].len, 0);
            if (!NT_SUCCESS(st)) {
                BCryptDestroyHash(hash);
                return -1;
            }
        }
    }

    st = BCryptFinishHash(hash, out, 32, 0);
    BCryptDestroyHash(hash);
    return NT_SUCCESS(st) ? 0 : -1;
}

int pool_hs2_hmac(const uint8_t *key, size_t key_len,
                  const struct pool_iov *v, int n, uint8_t out[32])
{
    BCRYPT_HASH_HANDLE hash = NULL;
    NTSTATUS st;
    int i;

    if (!g_hmac_alg)
        return -1;

    st = BCryptCreateHash(g_hmac_alg, &hash, NULL, 0,
                          (PUCHAR)key, (ULONG)key_len, 0);
    if (!NT_SUCCESS(st))
        return -1;

    for (i = 0; i < n; i++) {
        if (v[i].len > 0) {
            st = BCryptHashData(hash, (PUCHAR)v[i].base, (ULONG)v[i].len, 0);
            if (!NT_SUCCESS(st)) {
                BCryptDestroyHash(hash);
                return -1;
            }
        }
    }

    st = BCryptFinishHash(hash, out, 32, 0);
    BCryptDestroyHash(hash);
    return NT_SUCCESS(st) ? 0 : -1;
}

static int pool_km_hkdf_raw(const uint8_t *salt, size_t salt_len,
                            const uint8_t *ikm, size_t ikm_len,
                            const uint8_t *info, size_t info_len,
                            uint8_t *okm, size_t okm_len)
{
    uint8_t zero_salt[32];
    uint8_t prk[32];
    uint8_t t_block[32];
    struct pool_iov v[3];
    uint8_t counter;
    size_t offset = 0;
    int ret = -1;

    if (okm_len == 0 || okm_len > 255 * 32)
        return -1;

    if (!salt || salt_len == 0) {
        RtlZeroMemory(zero_salt, sizeof(zero_salt));
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }

    v[0].base = ikm;
    v[0].len = ikm_len;
    if (pool_hs2_hmac(salt, salt_len, v, 1, prk) != 0)
        return -1;

    counter = 1;
    while (offset < okm_len) {
        int n = 0;
        size_t copy_len;

        if (counter > 1) {
            v[n].base = t_block;
            v[n].len = sizeof(t_block);
            n++;
        }
        if (info && info_len > 0) {
            v[n].base = info;
            v[n].len = info_len;
            n++;
        }
        v[n].base = &counter;
        v[n].len = 1;
        n++;

        if (pool_hs2_hmac(prk, sizeof(prk), v, n, t_block) != 0)
            goto out;

        copy_len = okm_len - offset;
        if (copy_len > sizeof(t_block))
            copy_len = sizeof(t_block);
        memcpy(okm + offset, t_block, copy_len);
        offset += copy_len;
        counter++;
    }
    ret = 0;

out:
    RtlSecureZeroMemory(prk, sizeof(prk));
    RtlSecureZeroMemory(t_block, sizeof(t_block));
    return ret;
}

int pool_hs2_hkdf(const uint8_t salt[32], const uint8_t *ikm, size_t ikm_len,
                  const char *info, uint8_t out[32])
{
    return pool_km_hkdf_raw(salt, 32, ikm, ikm_len,
                            (const uint8_t *)info,
                            info ? strlen(info) : 0,
                            out, 32);
}

int pool_km_hkdf_zero(const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *okm, size_t okm_len)
{
    return pool_km_hkdf_raw(NULL, 0, ikm, ikm_len, info, info_len,
                            okm, okm_len);
}

/* ---- Session Key Derivation ---- */

/* session, HMAC and sequence keys from shared_secret (HKDF, zero salt) */
int pool_km_derive_traffic_keys(POOL_KM_CRYPTO *cs)
{
    static const uint8_t enc_label[]  = "pool-session-key";
    static const uint8_t hmac_label[] = "pool-hmac-key";
    static const uint8_t seq_label[]  = "pool-seq-key";

    if (pool_km_hkdf_zero(cs->shared_secret, POOL_KEY_SIZE,
                          enc_label, sizeof(enc_label) - 1,
                          cs->session_key, POOL_KEY_SIZE) != 0)
        return -1;

    if (pool_km_hkdf_zero(cs->shared_secret, POOL_KEY_SIZE,
                          hmac_label, sizeof(hmac_label) - 1,
                          cs->hmac_key, POOL_KEY_SIZE) != 0)
        return -1;

    if (pool_km_hkdf_zero(cs->shared_secret, POOL_KEY_SIZE,
                          seq_label, sizeof(seq_label) - 1,
                          cs->seq_key, POOL_KEY_SIZE) != 0)
        return -1;

    return 0;
}

/* Session start: traffic keys plus a random first sequence number. It is
 * drawn below 2^62 so the counter stays clear of 2^63 (P01). */
int pool_km_derive_keys(POOL_KM_CRYPTO *cs)
{
    if (pool_km_derive_traffic_keys(cs) != 0)
        return -1;

    if (pool_km_random((uint8_t *)&cs->local_seq, sizeof(cs->local_seq)) != 0)
        return -1;
    cs->local_seq &= POOL_KM_SEQ_INIT_MASK;

    cs->remote_seq = 0;
    cs->packets_since_rekey = 0;
    return 0;
}

/* ---- ChaCha20-Poly1305 AEAD ---- */

int pool_km_aead_encrypt(const uint8_t key[POOL_KEY_SIZE],
                         const uint8_t nonce[POOL_NONCE_SIZE],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plain, size_t plain_len,
                         uint8_t *cipher_and_tag)
{
    static uint8_t empty_buf[1] = { 0 };
    BCRYPT_KEY_HANDLE bkey = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    NTSTATUS st;
    ULONG ct_len = 0;
    uint8_t *out_ct = plain_len > 0 ? cipher_and_tag : empty_buf;
    uint8_t *out_tag = cipher_and_tag + plain_len;

    if (!g_aead_alg)
        return -1;

    st = BCryptGenerateSymmetricKey(g_aead_alg, &bkey, NULL, 0,
                                    (PUCHAR)key, POOL_KEY_SIZE, 0);
    if (!NT_SUCCESS(st))
        return -1;

    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = (PUCHAR)nonce;
    auth.cbNonce = POOL_NONCE_SIZE;
    auth.pbAuthData = (PUCHAR)(aad_len > 0 ? aad : NULL);
    auth.cbAuthData = (ULONG)aad_len;
    auth.pbTag = out_tag;
    auth.cbTag = POOL_TAG_SIZE;

    st = BCryptEncrypt(bkey,
                       (PUCHAR)(plain_len > 0 ? plain : empty_buf),
                       (ULONG)plain_len,
                       &auth, NULL, 0,
                       out_ct, (ULONG)plain_len, &ct_len, 0);

    BCryptDestroyKey(bkey);
    return NT_SUCCESS(st) ? 0 : -1;
}

int pool_km_aead_decrypt(const uint8_t key[POOL_KEY_SIZE],
                         const uint8_t nonce[POOL_NONCE_SIZE],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *cipher_and_tag, size_t cipher_tag_len,
                         uint8_t *plain)
{
    static uint8_t empty_buf[1] = { 0 };
    BCRYPT_KEY_HANDLE bkey = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    NTSTATUS st;
    ULONG pt_len = 0;
    size_t ct_len;

    if (!g_aead_alg || cipher_tag_len < POOL_TAG_SIZE)
        return -1;

    ct_len = cipher_tag_len - POOL_TAG_SIZE;

    st = BCryptGenerateSymmetricKey(g_aead_alg, &bkey, NULL, 0,
                                    (PUCHAR)key, POOL_KEY_SIZE, 0);
    if (!NT_SUCCESS(st))
        return -1;

    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = (PUCHAR)nonce;
    auth.cbNonce = POOL_NONCE_SIZE;
    auth.pbAuthData = (PUCHAR)(aad_len > 0 ? aad : NULL);
    auth.cbAuthData = (ULONG)aad_len;
    auth.pbTag = (PUCHAR)(cipher_and_tag + ct_len);
    auth.cbTag = POOL_TAG_SIZE;

    st = BCryptDecrypt(bkey,
                       (PUCHAR)(ct_len > 0 ? cipher_and_tag : empty_buf),
                       (ULONG)ct_len,
                       &auth, NULL, 0,
                       (PUCHAR)(ct_len > 0 && plain ? plain : empty_buf),
                       (ULONG)ct_len, &pt_len, 0);

    BCryptDestroyKey(bkey);
    return NT_SUCCESS(st) ? 0 : -1;
}

int pool_km_seal(const uint8_t key[POOL_KEY_SIZE],
                 const uint8_t *ad, size_t ad_len,
                 const uint8_t *pt, size_t pt_len,
                 uint8_t *out)
{
    static const uint8_t zero_nonce[POOL_NONCE_SIZE] = { 0 };
    return pool_km_aead_encrypt(key, zero_nonce, ad, ad_len, pt, pt_len, out);
}

int pool_km_open(const uint8_t key[POOL_KEY_SIZE],
                 const uint8_t *ad, size_t ad_len,
                 const uint8_t *ct, size_t ct_len,
                 uint8_t *out)
{
    static const uint8_t zero_nonce[POOL_NONCE_SIZE] = { 0 };
    return pool_km_aead_decrypt(key, zero_nonce, ad, ad_len, ct, ct_len, out);
}

static void pool_km_build_nonce(const POOL_KM_CRYPTO *cs, uint64_t seq,
                                uint8_t nonce[POOL_NONCE_SIZE])
{
    uint64_t seq_be = pool_km_be64(seq);
    memcpy(nonce, cs->hmac_key, 4);
    memcpy(nonce + 4, &seq_be, 8);
}

int pool_km_packet_encrypt(POOL_KM_CRYPTO *cs,
                           const uint8_t *plain, uint32_t plain_len,
                           uint8_t *cipher, uint32_t *cipher_len,
                           uint64_t seq)
{
    uint8_t nonce[POOL_NONCE_SIZE];
    int rc;

    pool_km_build_nonce(cs, seq, nonce);
    rc = pool_km_aead_encrypt(cs->session_key, nonce, NULL, 0,
                              plain, plain_len, cipher);
    RtlSecureZeroMemory(nonce, sizeof(nonce));
    if (rc == 0)
        *cipher_len = plain_len + POOL_TAG_SIZE;
    return rc;
}

int pool_km_packet_decrypt(POOL_KM_CRYPTO *cs,
                           const uint8_t *cipher, uint32_t cipher_len,
                           uint8_t *plain, uint32_t *plain_len,
                           uint64_t seq)
{
    uint8_t nonce[POOL_NONCE_SIZE];
    int rc;

    if (cipher_len < POOL_TAG_SIZE)
        return -1;
    pool_km_build_nonce(cs, seq, nonce);
    rc = pool_km_aead_decrypt(cs->session_key, nonce, NULL, 0,
                              cipher, cipher_len, plain);
    RtlSecureZeroMemory(nonce, sizeof(nonce));
    if (rc == 0)
        *plain_len = cipher_len - POOL_TAG_SIZE;
    return rc;
}

int pool_km_packet_hmac(const POOL_KM_CRYPTO *cs,
                        const void *data, size_t data_len,
                        uint8_t out[POOL_HMAC_SIZE])
{
    struct pool_iov v[1];
    v[0].base = data;
    v[0].len = data_len;
    return pool_hs2_hmac(cs->hmac_key, POOL_KEY_SIZE, v, 1, out);
}

int pool_km_packet_hmac_verify(const POOL_KM_CRYPTO *cs,
                               const void *data, size_t data_len,
                               const uint8_t expected[POOL_HMAC_SIZE])
{
    uint8_t computed[POOL_HMAC_SIZE];
    if (pool_km_packet_hmac(cs, data, data_len, computed) != 0)
        return -1;
    if (!pool_ct_eq(computed, expected, POOL_HMAC_SIZE))
        return -1;
    return 0;
}

/* ---- Handshake Proof-of-Work Puzzle Solver ---- */

int pool_km_solve_puzzle(const uint8_t seed[32], unsigned int difficulty,
                         uint64_t *nonce)
{
    BCRYPT_HASH_HANDLE hash = NULL;
    ULONG obj_len = 0, cb_res = 0;
    uint8_t *hash_obj = NULL;
    uint8_t block[40], h[32];
    uint64_t n;
    NTSTATUS st;
    int reusable = 0;

    if (!g_sha256_alg || difficulty < POOL_HS2_DIFF_MIN ||
        difficulty > POOL_HS2_DIFF_MAX)
        return -1;

    st = BCryptGetProperty(g_sha256_alg, BCRYPT_OBJECT_LENGTH,
                           (PUCHAR)&obj_len, sizeof(obj_len), &cb_res, 0);
    if (NT_SUCCESS(st) && obj_len > 0)
        hash_obj = (uint8_t *)pool_km_alloc(obj_len);

    if (hash_obj) {
        st = BCryptCreateHash(g_sha256_alg, &hash, hash_obj, obj_len,
                              NULL, 0, BCRYPT_HASH_REUSABLE_FLAG);
        if (NT_SUCCESS(st))
            reusable = 1;
        else
            hash = NULL;
    }

    memcpy(block, seed, 32);

    for (n = 0; n < (1ULL << 30); n++) {
        unsigned int i;
        int ok = 1;

        pool_put_be64(block + 32, n);

        if (reusable) {
            st = BCryptHashData(hash, block, sizeof(block), 0);
            if (NT_SUCCESS(st))
                st = BCryptFinishHash(hash, h, sizeof(h), 0);
            if (!NT_SUCCESS(st))
                break;
        } else {
            BCRYPT_HASH_HANDLE h1 = NULL;
            st = BCryptCreateHash(g_sha256_alg, &h1, hash_obj, hash_obj ? obj_len : 0,
                                  NULL, 0, 0);
            if (!NT_SUCCESS(st))
                break;
            st = BCryptHashData(h1, block, sizeof(block), 0);
            if (NT_SUCCESS(st))
                st = BCryptFinishHash(h1, h, sizeof(h), 0);
            BCryptDestroyHash(h1);
            if (!NT_SUCCESS(st))
                break;
        }

        for (i = 0; i < difficulty / 8 && ok; i++) {
            if (h[i])
                ok = 0;
        }
        if (ok && (difficulty % 8) &&
            (h[difficulty / 8] & (uint8_t)(0xFF << (8 - (difficulty % 8)))))
            ok = 0;

        if (ok) {
            *nonce = n;
            if (hash)
                BCryptDestroyHash(hash);
            if (hash_obj)
                pool_km_free(hash_obj);
            return 0;
        }

        if ((n & 0xFFFF) == 0xFFFF) {
            LARGE_INTEGER zero;
            if (InterlockedCompareExchange(&g_pool.unloading, 0, 0) != 0)
                break;
            zero.QuadPart = 0;
            KeDelayExecutionThread(KernelMode, FALSE, &zero);
        }
    }

    if (hash)
        BCryptDestroyHash(hash);
    if (hash_obj)
        pool_km_free(hash_obj);
    return -1;
}

/* ---- Mandatory Startup Self-Tests ---- */

int pool_km_crypto_selftest(void)
{
    /* 1. RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?") */
    {
        static const uint8_t key[] = "Jefe";
        static const uint8_t data[] = "what do ya want for nothing?";
        static const uint8_t expected[32] = {
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
            0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
            0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
            0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
        };
        struct pool_iov v[1];
        uint8_t out[32];

        v[0].base = data;
        v[0].len = 28;
        if (pool_hs2_hmac(key, 4, v, 1, out) != 0 ||
            !pool_ct_eq(out, expected, 32)) {
            KdPrint(("POOL: RFC 4231 HMAC-SHA256 self-test FAILED\n"));
            return -1;
        }
    }

    /* 2. ChaCha20-Poly1305 AEAD round-trip + tamper rejection */
    {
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
        uint8_t buf[32], dec[32];
        size_t plen = sizeof(plain) - 1;

        if (pool_km_aead_encrypt(key, nonce, NULL, 0, plain, plen, buf) != 0 ||
            memcmp(buf, plain, plen) == 0) {
            KdPrint(("POOL: ChaCha20-Poly1305 encrypt self-test FAILED\n"));
            return -1;
        }
        if (pool_km_aead_decrypt(key, nonce, NULL, 0, buf, plen + POOL_TAG_SIZE, dec) != 0 ||
            !pool_ct_eq(dec, plain, plen)) {
            KdPrint(("POOL: ChaCha20-Poly1305 decrypt self-test FAILED\n"));
            return -1;
        }
        buf[plen] ^= 0x01;
        if (pool_km_aead_decrypt(key, nonce, NULL, 0, buf, plen + POOL_TAG_SIZE, dec) == 0) {
            KdPrint(("POOL: ChaCha20-Poly1305 tamper rejection FAILED\n"));
            return -1;
        }
    }

    /* 3. RFC 8032 section 7.1 test 1 Ed25519 */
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

        pool_ed25519_keypair(seed, pk, sk);
        if (!pool_ct_eq(pk, pk_ref, 32) ||
            pool_ed25519_sign(sk, NULL, 0, sig) != 0 ||
            !pool_ct_eq(sig, sig_ref, 64) ||
            pool_ed25519_verify(pk, NULL, 0, sig) != 0) {
            RtlSecureZeroMemory(sk, sizeof(sk));
            KdPrint(("POOL: RFC 8032 Ed25519 self-test FAILED\n"));
            return -1;
        }
        sig[0] ^= 1;
        if (pool_ed25519_verify(pk, NULL, 0, sig) == 0) {
            RtlSecureZeroMemory(sk, sizeof(sk));
            KdPrint(("POOL: Ed25519 bad signature check FAILED\n"));
            return -1;
        }
        RtlSecureZeroMemory(sk, sizeof(sk));
    }

    /* 4. RFC 7748 section 6.1 X25519 vector */
    {
        static const uint8_t base[32] = { 9 };
        static const uint8_t a_priv[32] = {
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
            0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
            0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
        };
        static const uint8_t a_pub_ref[32] = {
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
            0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
            0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
            0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
        };
        static const uint8_t b_priv[32] = {
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
            0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
            0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
            0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb
        };
        static const uint8_t b_pub_ref[32] = {
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
            0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
            0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
            0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f
        };
        static const uint8_t ss_ref[32] = {
            0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
            0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
            0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
            0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42
        };
        uint8_t a_pub[32], b_pub[32], ss1[32], ss2[32];

        km_x25519_scalarmult(a_pub, a_priv, base);
        km_x25519_scalarmult(b_pub, b_priv, base);
        if (!pool_ct_eq(a_pub, a_pub_ref, 32) ||
            !pool_ct_eq(b_pub, b_pub_ref, 32)) {
            KdPrint(("POOL: RFC 7748 X25519 keygen self-test FAILED\n"));
            return -1;
        }
        if (pool_km_x25519_shared(a_priv, b_pub, ss1) != 0 ||
            pool_km_x25519_shared(b_priv, a_pub, ss2) != 0 ||
            !pool_ct_eq(ss1, ss_ref, 32) ||
            !pool_ct_eq(ss2, ss_ref, 32)) {
            KdPrint(("POOL: RFC 7748 X25519 DH self-test FAILED\n"));
            return -1;
        }
    }

    KdPrint(("POOL: kernel crypto self-tests passed\n"));
    return 0;
}
