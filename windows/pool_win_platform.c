/*
 * pool_win_platform.c - Windows Platform Implementation for POOL
 *
 * Implements the pool_platform.h abstraction layer using Windows APIs:
 *
 *   - Crypto: Windows CNG (bcrypt) for X25519, ChaCha20-Poly1305,
 *     HMAC-SHA256, HKDF-SHA256, SHA-256 and the RNG. This is the only
 *     crypto code on Windows (RT-X01): the POOL engine in pool.sys
 *     (kernel CNG, cng.sys) and in pool_service.exe (bcrypt.dll) calls it
 *     for every session, and its known-answer self-tests run against it.
 *   - Networking: Winsock2 TCP sockets
 *   - Threading: Windows threads + CRITICAL_SECTION
 *   - Time: QueryPerformanceCounter
 *   - Logging: OutputDebugString + stderr
 *
 * The kernel build (pool.sys, _KERNEL_MODE) compiles the crypto part only.
 *
 * Build with: cl /O2 /W4 pool_win_platform.c /link bcrypt.lib ws2_32.lib
 */

#ifdef _WIN32

#ifdef _KERNEL_MODE
#include <ntddk.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ws2_32.lib")
#endif

/*
 * MinGW headers may lack newer BCrypt algorithm identifiers.
 * These are available at runtime on Windows 10 1903+ but the
 * cross-compiler headers may not define the string constants.
 */
#ifndef BCRYPT_ECDH_ALGORITHM
#define BCRYPT_ECDH_ALGORITHM           L"ECDH"
#endif
#ifndef BCRYPT_ECC_CURVE_NAME
#define BCRYPT_ECC_CURVE_NAME           L"ECCCurveName"
#endif
#ifndef BCRYPT_ECC_CURVE_25519
#define BCRYPT_ECC_CURVE_25519          L"curve25519"
#endif
#ifndef BCRYPT_CHACHA20_POLY1305_ALGORITHM
#define BCRYPT_CHACHA20_POLY1305_ALGORITHM L"CHACHA20_POLY1305"
#endif
#ifndef BCRYPT_SHA256_ALGORITHM
#define BCRYPT_SHA256_ALGORITHM         L"SHA256"
#endif
#ifndef BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC
#define BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC  0x504B4345  /* ECKP */
#endif
#ifndef BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC
#define BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC 0x564B4345  /* ECKV */
#endif
#ifndef BCRYPT_KDF_RAW_SECRET
#define BCRYPT_KDF_RAW_SECRET           L"TRUNCATE"
#endif
#ifndef BCRYPT_ALG_HANDLE_HMAC_FLAG
#define BCRYPT_ALG_HANDLE_HMAC_FLAG     0x00000008
#endif
#ifndef BCRYPT_HASH_REUSABLE_FLAG
#define BCRYPT_HASH_REUSABLE_FLAG       0x00000020
#endif
#ifndef BCRYPT_USE_SYSTEM_PREFERRED_RNG
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002
#endif

#include "../common/pool_proto.h"
#include "../common/pool_platform.h"
#include "pool_win_crypto.h"

#ifndef _KERNEL_MODE

/* ---- Memory ---- */

void *pool_alloc(size_t size)
{
    return HeapAlloc(GetProcessHeap(), 0, size);
}

void *pool_zalloc(size_t size)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
}

void pool_free(void *ptr)
{
    if (ptr)
        HeapFree(GetProcessHeap(), 0, ptr);
}

#endif /* !_KERNEL_MODE */

/* ---- Crypto: providers ----
 *
 * One provider handle per primitive, opened once by pool_win_crypto_init()
 * and shared by every caller (CNG algorithm handles may be used from any
 * thread). Every function below fails (returns -1) until init succeeds.
 */

static BCRYPT_ALG_HANDLE g_sha256_alg;
static BCRYPT_ALG_HANDLE g_hmac_alg;
static BCRYPT_ALG_HANDLE g_aead_alg;
static BCRYPT_ALG_HANDLE g_x25519_alg;

void pool_win_crypto_cleanup(void)
{
    if (g_x25519_alg) {
        BCryptCloseAlgorithmProvider(g_x25519_alg, 0);
        g_x25519_alg = NULL;
    }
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

/*
 * W01/W02: POOL has one cipher suite and no negotiation. If this Windows
 * lacks any of SHA-256, ChaCha20-Poly1305 or X25519 (curve25519 ECDH),
 * there is no fallback: init fails and POOL does not start. ChaCha20-
 * Poly1305 needs Windows 10 version 1903 or later.
 */
int pool_win_crypto_init(void)
{
    NTSTATUS st;

    if (g_sha256_alg && g_hmac_alg && g_aead_alg && g_x25519_alg)
        return 0;
    pool_win_crypto_cleanup();

    st = BCryptOpenAlgorithmProvider(&g_sha256_alg, BCRYPT_SHA256_ALGORITHM,
                                     NULL, 0);
    if (!BCRYPT_SUCCESS(st))
        goto fail;
    st = BCryptOpenAlgorithmProvider(&g_hmac_alg, BCRYPT_SHA256_ALGORITHM,
                                     NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!BCRYPT_SUCCESS(st))
        goto fail;
    st = BCryptOpenAlgorithmProvider(&g_aead_alg,
                                     BCRYPT_CHACHA20_POLY1305_ALGORITHM,
                                     NULL, 0);
    if (!BCRYPT_SUCCESS(st))
        goto fail;
    st = BCryptOpenAlgorithmProvider(&g_x25519_alg, BCRYPT_ECDH_ALGORITHM,
                                     NULL, 0);
    if (!BCRYPT_SUCCESS(st))
        goto fail;
    st = BCryptSetProperty(g_x25519_alg, BCRYPT_ECC_CURVE_NAME,
                           (PUCHAR)BCRYPT_ECC_CURVE_25519,
                           (ULONG)sizeof(BCRYPT_ECC_CURVE_25519), 0);
    if (!BCRYPT_SUCCESS(st))
        goto fail;
    return 0;

fail:
    pool_win_crypto_cleanup();
    return -1;
}

/* ---- Crypto: Secure Zeroize ---- */

void pool_crypto_zeroize(void *buf, size_t len)
{
    if (buf && len)
        RtlSecureZeroMemory(buf, len);
}

/* ---- Crypto: Random ----
 *
 * RT-C06: every byte goes through two continuous health tests (NIST
 * SP 800-90B 4.4 style, the same cut-offs as linux/pool_crypto.c):
 *   - repetition count: one byte value POOL_RNG_RCT_CUTOFF times in a row
 *   - adaptive proportion: in each POOL_RNG_APT_WINDOW bytes, the first
 *     byte's value recurring more than POOL_RNG_APT_CUTOFF times
 * A failure returns -1 (key generation fails closed) and is counted;
 * the engine treats a non-zero count as compromise (T8).
 */
#define POOL_RNG_RCT_CUTOFF  32
#define POOL_RNG_APT_WINDOW  512
#define POOL_RNG_APT_CUTOFF  128

static volatile LONG g_rng_busy;
static uint8_t  g_rng_rct_last;
static uint32_t g_rng_rct_count;
static uint8_t  g_rng_apt_ref;
static uint32_t g_rng_apt_seen;
static uint32_t g_rng_apt_hits;
static volatile LONG g_rng_failures;

int pool_crypto_random(uint8_t *buf, size_t len)
{
    NTSTATUS st;
    size_t i;
    int failed = 0;

    if (len == 0)
        return 0;
    if (!buf || len > 0xFFFFFFFFu)
        return -1;
    st = BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(st))
        return -1;

    while (InterlockedCompareExchange(&g_rng_busy, 1, 0) != 0)
        YieldProcessor();
    for (i = 0; i < len; i++) {
        uint8_t b = buf[i];

        if (g_rng_rct_count > 0 && b == g_rng_rct_last) {
            if (++g_rng_rct_count >= POOL_RNG_RCT_CUTOFF)
                failed = 1;
        } else {
            g_rng_rct_last = b;
            g_rng_rct_count = 1;
        }

        if (g_rng_apt_seen == 0) {
            g_rng_apt_ref = b;
            g_rng_apt_hits = 0;
        } else if (b == g_rng_apt_ref) {
            if (++g_rng_apt_hits > POOL_RNG_APT_CUTOFF)
                failed = 1;
        }
        if (++g_rng_apt_seen >= POOL_RNG_APT_WINDOW)
            g_rng_apt_seen = 0;
    }
    InterlockedExchange(&g_rng_busy, 0);

    if (failed) {
        InterlockedIncrement(&g_rng_failures);
        pool_crypto_zeroize(buf, len);
        return -1;
    }
    return 0;
}

uint32_t pool_win_crypto_rng_failures(void)
{
    /* W-T: a health test, not a lifetime total. The integrity tick runs
     * every POOL_KM_INTEGRITY_BEATS heartbeats and refuses new sessions on
     * any non-zero count, which latches integrity_compromised for good; read
     * without clearing, one transient BCryptGenRandom failure would refuse
     * every session the driver ever goes on to accept. Taking the count
     * clears it, so each tick measures the interval since the last one. */
    return (uint32_t)InterlockedExchange(&g_rng_failures, 0);
}

/* ---- Crypto: SHA-256 and HMAC-SHA256 over a list of buffers ---- */

static int pool_win_hash_iov(BCRYPT_ALG_HANDLE alg,
                             const uint8_t *key, size_t key_len,
                             const struct pool_iov *v, int n,
                             uint8_t out[32])
{
    BCRYPT_HASH_HANDLE h = NULL;
    NTSTATUS st;
    int i, ok = 1;

    if (!alg || n < 0 || key_len > 0xFFFFFFFFu)
        return -1;
    st = BCryptCreateHash(alg, &h, NULL, 0, (PUCHAR)key, (ULONG)key_len, 0);
    if (!BCRYPT_SUCCESS(st))
        return -1;
    for (i = 0; i < n && ok; i++) {
        if (v[i].len > 0xFFFFFFFFu)
            ok = 0;
        else if (v[i].len > 0)
            ok = BCRYPT_SUCCESS(BCryptHashData(h, (PUCHAR)v[i].base,
                                               (ULONG)v[i].len, 0));
    }
    if (ok)
        ok = BCRYPT_SUCCESS(BCryptFinishHash(h, out, 32, 0));
    BCryptDestroyHash(h);
    return ok ? 0 : -1;
}

int pool_win_sha256_iov(const struct pool_iov *v, int n, uint8_t out[32])
{
    return pool_win_hash_iov(g_sha256_alg, NULL, 0, v, n, out);
}

int pool_win_hmac_sha256_iov(const uint8_t *key, size_t key_len,
                             const struct pool_iov *v, int n,
                             uint8_t out[32])
{
    return pool_win_hash_iov(g_hmac_alg, key, key_len, v, n, out);
}

/*
 * The handshake puzzle search: the first n below limit for which
 * SHA-256(prefix || be64(n)) starts with zero_bits zero bits. keep_going,
 * when set, is called every 65536 tries and stops the search by returning
 * 0. One reusable hash object serves all the tries where the system has
 * them (Windows 8 and later).
 */
int pool_win_sha256_search(const uint8_t prefix[32], unsigned int zero_bits,
                           uint64_t limit, int (*keep_going)(void),
                           uint64_t *found)
{
    BCRYPT_HASH_HANDLE h = NULL;
    uint8_t block[40], d[32];
    uint64_t n;
    NTSTATUS st;
    int ret = -1, ok;

    if (!g_sha256_alg || zero_bits == 0 || zero_bits > 64 || !found)
        return -1;
    st = BCryptCreateHash(g_sha256_alg, &h, NULL, 0, NULL, 0,
                          BCRYPT_HASH_REUSABLE_FLAG);
    if (!BCRYPT_SUCCESS(st))
        h = NULL;

    memcpy(block, prefix, 32);
    for (n = 0; n < limit; n++) {
        unsigned int i;
        int b;

        for (b = 0; b < 8; b++)
            block[32 + b] = (uint8_t)(n >> (56 - 8 * b));
        if (h) {
            ok = BCRYPT_SUCCESS(BCryptHashData(h, block, sizeof(block), 0)) &&
                 BCRYPT_SUCCESS(BCryptFinishHash(h, d, sizeof(d), 0));
        } else {
            struct pool_iov v;
            v.base = block;
            v.len = sizeof(block);
            ok = pool_win_sha256_iov(&v, 1, d) == 0;
        }
        if (!ok)
            break;

        for (i = 0; i < zero_bits / 8 && ok; i++)
            if (d[i])
                ok = 0;
        if (ok && (zero_bits % 8) &&
            (d[zero_bits / 8] & (uint8_t)(0xFF << (8 - (zero_bits % 8)))))
            ok = 0;
        if (ok) {
            *found = n;
            ret = 0;
            break;
        }
        if ((n & 0xFFFF) == 0xFFFF && keep_going && !keep_going())
            break;
    }
    if (h)
        BCryptDestroyHash(h);
    return ret;
}

/* ---- Crypto: X25519 ----
 *
 * CNG keeps X25519 keys in ECC blobs in RFC 7748 byte order: X is the
 * u-coordinate, Y is unused (zero) and d is the scalar, which CNG only
 * accepts clamped. The raw shared secret (BCRYPT_KDF_RAW_SECRET) comes
 * back in reverse byte order. The startup self-tests check all of this
 * against the RFC 7748 section 6.1 vectors.
 */
#define POOL_X25519_PUB_BLOB  (sizeof(BCRYPT_ECCKEY_BLOB) + 2 * POOL_KEY_SIZE)
#define POOL_X25519_PRIV_BLOB (sizeof(BCRYPT_ECCKEY_BLOB) + 3 * POOL_KEY_SIZE)

static int pool_win_x25519_import_priv(const uint8_t priv[POOL_KEY_SIZE],
                                       BCRYPT_KEY_HANDLE *out)
{
    UCHAR blob[POOL_X25519_PRIV_BLOB];
    BCRYPT_ECCKEY_BLOB *hdr = (BCRYPT_ECCKEY_BLOB *)blob;
    uint8_t *d = blob + sizeof(BCRYPT_ECCKEY_BLOB) + 2 * POOL_KEY_SIZE;
    NTSTATUS st;

    memset(blob, 0, sizeof(blob));
    hdr->dwMagic = BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC;
    hdr->cbKey = POOL_KEY_SIZE;
    memcpy(d, priv, POOL_KEY_SIZE);
    d[0] &= 248;                    /* RFC 7748 section 5 clamping */
    d[31] &= 127;
    d[31] |= 64;
    st = BCryptImportKeyPair(g_x25519_alg, NULL, BCRYPT_ECCPRIVATE_BLOB, out,
                             blob, (ULONG)sizeof(blob), 0);
    pool_crypto_zeroize(blob, sizeof(blob));
    return BCRYPT_SUCCESS(st) ? 0 : -1;
}

static int pool_win_x25519_import_pub(const uint8_t pub[POOL_KEY_SIZE],
                                      BCRYPT_KEY_HANDLE *out)
{
    UCHAR blob[POOL_X25519_PUB_BLOB];
    BCRYPT_ECCKEY_BLOB *hdr = (BCRYPT_ECCKEY_BLOB *)blob;
    uint8_t *x = blob + sizeof(BCRYPT_ECCKEY_BLOB);
    NTSTATUS st;

    memset(blob, 0, sizeof(blob));
    hdr->dwMagic = BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC;
    hdr->cbKey = POOL_KEY_SIZE;
    memcpy(x, pub, POOL_KEY_SIZE);
    x[31] &= 127;                   /* RFC 7748 section 5: ignore bit 255 */
    st = BCryptImportKeyPair(g_x25519_alg, NULL, BCRYPT_ECCPUBLIC_BLOB, out,
                             blob, (ULONG)sizeof(blob), 0);
    return BCRYPT_SUCCESS(st) ? 0 : -1;
}

int pool_crypto_x25519_keypair(uint8_t pub[POOL_KEY_SIZE],
                               uint8_t priv[POOL_KEY_SIZE])
{
    BCRYPT_KEY_HANDLE key = NULL;
    UCHAR blob[POOL_X25519_PUB_BLOB];
    ULONG got = 0;
    NTSTATUS st;
    int ret = -1;

    /* No curve25519 means no key: there is no substitute (W02) */
    if (!g_x25519_alg)
        return -1;
    if (pool_crypto_random(priv, POOL_KEY_SIZE) != 0)
        return -1;
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;

    if (pool_win_x25519_import_priv(priv, &key) != 0)
        goto out;
    st = BCryptExportKey(key, NULL, BCRYPT_ECCPUBLIC_BLOB, blob,
                         (ULONG)sizeof(blob), &got, 0);
    if (BCRYPT_SUCCESS(st) && got == sizeof(blob) &&
        ((BCRYPT_ECCKEY_BLOB *)blob)->cbKey == POOL_KEY_SIZE) {
        memcpy(pub, blob + sizeof(BCRYPT_ECCKEY_BLOB), POOL_KEY_SIZE);
        ret = 0;
    }
out:
    if (key)
        BCryptDestroyKey(key);
    if (ret != 0)
        pool_crypto_zeroize(priv, POOL_KEY_SIZE);
    return ret;
}

int pool_crypto_x25519_shared(uint8_t shared[POOL_KEY_SIZE],
                              const uint8_t priv[POOL_KEY_SIZE],
                              const uint8_t peer_pub[POOL_KEY_SIZE])
{
    /*
     * W02: Real X25519 ECDH via BCrypt. A hash of the two public keys
     * would NOT be Diffie-Hellman -- an eavesdropper could compute it.
     * Import our private key and the peer's public key and derive the
     * shared secret with BCryptSecretAgreement.
     */
    BCRYPT_KEY_HANDLE our_key = NULL, peer_key = NULL;
    BCRYPT_SECRET_HANDLE secret = NULL;
    uint8_t raw[POOL_KEY_SIZE], acc = 0;
    ULONG got = 0;
    NTSTATUS st;
    int i, ret = -1;

    if (!g_x25519_alg)
        return -1;
    if (pool_win_x25519_import_priv(priv, &our_key) != 0 ||
        pool_win_x25519_import_pub(peer_pub, &peer_key) != 0)
        goto out;

    st = BCryptSecretAgreement(our_key, peer_key, &secret, 0);
    if (!BCRYPT_SUCCESS(st))
        goto out;
    st = BCryptDeriveKey(secret, BCRYPT_KDF_RAW_SECRET, NULL, raw,
                         (ULONG)sizeof(raw), &got, 0);
    if (!BCRYPT_SUCCESS(st) || got != sizeof(raw))
        goto out;

    for (i = 0; i < POOL_KEY_SIZE; i++) {
        shared[i] = raw[POOL_KEY_SIZE - 1 - i];
        acc |= raw[i];
    }
    /* RFC 7748 section 6.1: all zeros means a low-order peer key */
    ret = acc ? 0 : -1;

out:
    if (ret != 0)
        pool_crypto_zeroize(shared, POOL_KEY_SIZE);
    pool_crypto_zeroize(raw, sizeof(raw));
    if (secret)
        BCryptDestroySecret(secret);
    if (peer_key)
        BCryptDestroyKey(peer_key);
    if (our_key)
        BCryptDestroyKey(our_key);
    return ret;
}

/* ---- Crypto: ChaCha20-Poly1305 AEAD ---- */

int pool_crypto_aead_encrypt(const uint8_t key[POOL_KEY_SIZE],
                             const uint8_t nonce[POOL_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *plain, size_t plain_len,
                             uint8_t *cipher, uint8_t tag[POOL_TAG_SIZE])
{
    static UCHAR empty[1];
    BCRYPT_KEY_HANDLE bkey = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
    NTSTATUS status;
    ULONG ct_len = 0;

    /*
     * W01: POOL v1 mandates ChaCha20-Poly1305 as the sole AEAD cipher.
     * No fallback to AES-GCM — a silent cipher switch would produce
     * packets incompatible with Linux/macOS peers (no cipher negotiation).
     * Minimum requirement: Windows 10 version 1903.
     */
    if (!g_aead_alg)
        return -1;
    if (plain_len > 0xFFFFFFFFu || aad_len > 0xFFFFFFFFu)
        return -1;

    status = BCryptGenerateSymmetricKey(g_aead_alg, &bkey, NULL, 0,
                                        (PUCHAR)key, POOL_KEY_SIZE, 0);
    if (!BCRYPT_SUCCESS(status))
        return -1;

    BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
    auth_info.pbNonce = (PUCHAR)nonce;
    auth_info.cbNonce = POOL_NONCE_SIZE;
    auth_info.pbAuthData = (PUCHAR)(aad_len > 0 ? aad : NULL);
    auth_info.cbAuthData = (ULONG)aad_len;
    auth_info.pbTag = tag;
    auth_info.cbTag = POOL_TAG_SIZE;

    status = BCryptEncrypt(bkey, (PUCHAR)(plain_len > 0 ? plain : empty),
                           (ULONG)plain_len, &auth_info, NULL, 0,
                           plain_len > 0 ? cipher : empty, (ULONG)plain_len,
                           &ct_len, 0);
    BCryptDestroyKey(bkey);
    return BCRYPT_SUCCESS(status) ? 0 : -1;
}

int pool_crypto_aead_decrypt(const uint8_t key[POOL_KEY_SIZE],
                             const uint8_t nonce[POOL_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *cipher_in, size_t cipher_len,
                             const uint8_t tag[POOL_TAG_SIZE],
                             uint8_t *plain)
{
    static UCHAR empty[1];
    BCRYPT_KEY_HANDLE bkey = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
    NTSTATUS status;
    ULONG pt_len = 0;

    /* W01: No fallback — ChaCha20-Poly1305 is mandatory (see encrypt) */
    if (!g_aead_alg)
        return -1;
    if (cipher_len > 0xFFFFFFFFu || aad_len > 0xFFFFFFFFu)
        return -1;

    status = BCryptGenerateSymmetricKey(g_aead_alg, &bkey, NULL, 0,
                                        (PUCHAR)key, POOL_KEY_SIZE, 0);
    if (!BCRYPT_SUCCESS(status))
        return -1;

    BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
    auth_info.pbNonce = (PUCHAR)nonce;
    auth_info.cbNonce = POOL_NONCE_SIZE;
    auth_info.pbAuthData = (PUCHAR)(aad_len > 0 ? aad : NULL);
    auth_info.cbAuthData = (ULONG)aad_len;
    auth_info.pbTag = (PUCHAR)tag;
    auth_info.cbTag = POOL_TAG_SIZE;

    status = BCryptDecrypt(bkey, (PUCHAR)(cipher_len > 0 ? cipher_in : empty),
                           (ULONG)cipher_len, &auth_info, NULL, 0,
                           (cipher_len > 0 && plain) ? plain : empty,
                           (ULONG)cipher_len, &pt_len, 0);
    BCryptDestroyKey(bkey);
    return BCRYPT_SUCCESS(status) ? 0 : -1;
}

/* ---- Crypto: HMAC-SHA256 ---- */

int pool_crypto_hmac_sha256(const uint8_t *key_data, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            uint8_t out[POOL_HMAC_SIZE])
{
    struct pool_iov v;

    v.base = data;
    v.len = data_len;
    return pool_win_hmac_sha256_iov(key_data, key_len, &v, 1, out);
}

/* ---- Crypto: HKDF-SHA256 (RFC 5869) ---- */

int pool_crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                            const uint8_t *salt, size_t salt_len,
                            const uint8_t *info, size_t info_len,
                            uint8_t *okm, size_t okm_len)
{
    static const uint8_t zero_salt[POOL_HMAC_SIZE] = { 0 };
    uint8_t prk[POOL_HMAC_SIZE];
    uint8_t t_block[POOL_HMAC_SIZE];
    struct pool_iov v[3];
    uint8_t counter = 1;
    size_t offset = 0;
    int ret = -1;

    /* HKDF expands at most 255 hash blocks (RFC 5869 Appendix A, line 1);
     * the counter is a uint8_t and wraps past 255, so an okm_len past
     * 255 * POOL_HMAC_SIZE would loop forever re-deriving block 1. Refuse
     * it rather than wrap. */
    if (okm_len == 0 || okm_len > 255 * POOL_HMAC_SIZE)
        return -1;

    /* Extract: PRK = HMAC-SHA256(salt, IKM); no salt means HashLen zeros */
    if (!salt || salt_len == 0) {
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }
    v[0].base = ikm;
    v[0].len = ikm_len;
    if (pool_win_hmac_sha256_iov(salt, salt_len, v, 1, prk) != 0)
        goto out;

    /* Expand: T(n) = HMAC-SHA256(PRK, T(n-1) || info || n) */
    while (offset < okm_len) {
        size_t copy_len;
        int n = 0;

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
        if (pool_win_hmac_sha256_iov(prk, sizeof(prk), v, n, t_block) != 0)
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
    pool_crypto_zeroize(prk, sizeof(prk));
    pool_crypto_zeroize(t_block, sizeof(t_block));
    return ret;
}

#ifndef _KERNEL_MODE

/* ---- Networking ---- */

static int winsock_initialized = 0;

static int ensure_winsock(void)
{
    if (!winsock_initialized) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
            return -1;
        winsock_initialized = 1;
    }
    return 0;
}

int pool_net_tcp_connect(pool_socket_t *sock, uint32_t ip, uint16_t port)
{
    struct sockaddr_in addr;
    SOCKET s;

    if (ensure_winsock())
        return -1;

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(ip);
    addr.sin_port = htons(port);

    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        closesocket(s);
        return -1;
    }

    *sock = (pool_socket_t)(uintptr_t)s;
    return 0;
}

int pool_net_tcp_listen(pool_socket_t *sock, uint16_t port, int backlog)
{
    struct sockaddr_in addr;
    SOCKET s;
    int opt = 1;

    if (ensure_winsock())
        return -1;

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return -1;

    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        closesocket(s);
        return -1;
    }

    if (listen(s, backlog) != 0) {
        closesocket(s);
        return -1;
    }

    *sock = (pool_socket_t)(uintptr_t)s;
    return 0;
}

int pool_net_tcp_accept(pool_socket_t listen_sock, pool_socket_t *client_sock)
{
    SOCKET ls = (SOCKET)(uintptr_t)listen_sock;
    SOCKET cs;
    struct sockaddr_in addr;
    int addrlen = sizeof(addr);

    cs = accept(ls, (struct sockaddr *)&addr, &addrlen);
    if (cs == INVALID_SOCKET)
        return -1;

    *client_sock = (pool_socket_t)(uintptr_t)cs;
    return 0;
}

/*
 * Both return int and cast the running total through (int)(len - total) per
 * chunk, so a len past INT_MAX would truncate the per-call length and the
 * loop would move the wrong number of bytes. The in-tree callers pass lens
 * bounded by POOL_MAX_PAYLOAD, but the platform header's contract is int, so
 * the bound belongs here: refuse what cannot be carried rather than truncate
 * it silently.
 */
int pool_net_send(pool_socket_t sock, const void *buf, size_t len)
{
    SOCKET s = (SOCKET)(uintptr_t)sock;
    int total = 0;
    if (len > (size_t)INT_MAX) {
        WSASetLastError(WSAENOBUFS);
        return -1;
    }
    while ((size_t)total < len) {
        int sent = send(s, (const char *)buf + total,
                        (int)(len - total), 0);
        if (sent < 0)
            break;              /* preserve the error; report below */
        if (sent == 0)
            break;              /* peer shut the write side mid-transfer */
        total += sent;
    }
    /* Mirror pool_darwin_platform.c: a mid-transfer failure reports what
     * actually moved (0..len-1) rather than -1, so a caller that retried
     * on -1 would re-send bytes already on the wire. -1 keeps the
     * "no bytes moved" meaning for a first-write failure. */
    if ((size_t)total < len)
        return total > 0 ? total : -1;
    return total;
}

int pool_net_recv(pool_socket_t sock, void *buf, size_t len)
{
    SOCKET s = (SOCKET)(uintptr_t)sock;
    int total = 0;
    if (len > (size_t)INT_MAX) {
        WSASetLastError(WSAENOBUFS);
        return -1;
    }
    while ((size_t)total < len) {
        int rcvd = recv(s, (char *)buf + total,
                        (int)(len - total), 0);
        if (rcvd < 0)
            break;              /* preserve the error; report below */
        if (rcvd == 0)
            break;              /* peer closed mid-message */
        total += rcvd;
    }
    if ((size_t)total < len)
        return total > 0 ? total : -1;
    return total;
}

void pool_net_close(pool_socket_t sock)
{
    SOCKET s = (SOCKET)(uintptr_t)sock;
    if (s != INVALID_SOCKET)
        closesocket(s);
}

int pool_net_set_timeout(pool_socket_t sock, int recv_ms, int send_ms)
{
    SOCKET s = (SOCKET)(uintptr_t)sock;
    DWORD timeout;

    if (recv_ms >= 0) {
        timeout = (DWORD)recv_ms;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
                   (const char *)&timeout, sizeof(timeout));
    }
    if (send_ms >= 0) {
        timeout = (DWORD)send_ms;
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
                   (const char *)&timeout, sizeof(timeout));
    }
    return 0;
}

/* ---- Threading ---- */

typedef struct {
    HANDLE handle;
    int (*fn)(void *);
    void *arg;
    volatile LONG should_stop;
} pool_win_thread_t;

/* Thread-local storage for "should stop" flag */
static __thread pool_win_thread_t *tls_current_thread = NULL;

static DWORD WINAPI pool_thread_wrapper(LPVOID param)
{
    pool_win_thread_t *t = (pool_win_thread_t *)param;
    DWORD ret;
    tls_current_thread = t;
    ret = (DWORD)t->fn(t->arg);
    tls_current_thread = NULL;
    return ret;
}

int pool_thread_create(pool_thread_t *thread, int (*fn)(void *), void *arg)
{
    pool_win_thread_t *t = (pool_win_thread_t *)pool_zalloc(sizeof(*t));
    if (!t)
        return -1;

    t->fn = fn;
    t->arg = arg;
    t->should_stop = 0;

    t->handle = CreateThread(NULL, 0, pool_thread_wrapper, t, 0, NULL);
    if (!t->handle) {
        pool_free(t);
        return -1;
    }

    *thread = (pool_thread_t)t;
    return 0;
}

int pool_thread_stop(pool_thread_t thread)
{
    pool_win_thread_t *t = (pool_win_thread_t *)thread;
    if (!t)
        return -1;

    InterlockedExchange(&t->should_stop, 1);
    WaitForSingleObject(t->handle, INFINITE);
    CloseHandle(t->handle);
    pool_free(t);
    return 0;
}

int pool_thread_should_stop(void)
{
    if (tls_current_thread)
        return (int)tls_current_thread->should_stop;
    return 0;
}

int pool_mutex_init(pool_mutex_t *mutex)
{
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)pool_alloc(sizeof(*cs));
    if (!cs)
        return -1;
    InitializeCriticalSection(cs);
    *mutex = (pool_mutex_t)cs;
    return 0;
}

void pool_mutex_lock(pool_mutex_t mutex)
{
    EnterCriticalSection((CRITICAL_SECTION *)mutex);
}

void pool_mutex_unlock(pool_mutex_t mutex)
{
    LeaveCriticalSection((CRITICAL_SECTION *)mutex);
}

void pool_mutex_destroy(pool_mutex_t mutex)
{
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)mutex;
    if (cs) {
        DeleteCriticalSection(cs);
        pool_free(cs);
    }
}

/* ---- Time ---- */

uint64_t pool_time_ns(void)
{
    LARGE_INTEGER freq, count;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&count);
    return (uint64_t)((double)count.QuadPart / (double)freq.QuadPart *
                      1000000000.0);
}

void pool_sleep_ms(uint32_t ms)
{
    Sleep(ms);
}

/* ---- Logging ---- */

static void pool_log_msg(const char *level, const char *fmt, va_list args)
{
    char buf[1024];
    int offset = snprintf(buf, sizeof(buf), "POOL [%s]: ", level);
    vsnprintf(buf + offset, sizeof(buf) - offset, fmt, args);
    OutputDebugStringA(buf);
    fprintf(stderr, "%s\n", buf);
}

void pool_log_info(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    pool_log_msg("INFO", fmt, args);
    va_end(args);
}

void pool_log_warn(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    pool_log_msg("WARN", fmt, args);
    va_end(args);
}

void pool_log_error(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    pool_log_msg("ERROR", fmt, args);
    va_end(args);
}

void pool_log_debug(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    pool_log_msg("DEBUG", fmt, args);
    va_end(args);
}

#endif /* !_KERNEL_MODE */

#endif /* _WIN32 */
