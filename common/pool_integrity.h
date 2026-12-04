/*
 * pool_integrity.h - Userspace self-integrity checks (T8; RT-U01, RT-U02, RT-U03)
 *
 * Header-only, no external dependencies. Linked into every POOL userspace
 * tool (poolctl, poold, pool_bridge, libpool_shim) to raise the bar against
 * on-disk binary replacement and LD_PRELOAD interception:
 *
 *   1. LD_PRELOAD detection: a POOL tool started with LD_PRELOAD set warns
 *      loudly (stderr + syslog) and refuses to run when
 *      POOL_STRICT_INTEGRITY=1. Set POOL_ALLOW_PRELOAD=1 to acknowledge an
 *      intentional preload (e.g. running under libpool_shim itself).
 *
 *   2. Self-hash attestation: the tool computes the SHA-256 of its own
 *      executable (/proc/self/exe) at startup and reports it to stderr and
 *      syslog. Operators pin a known-good hash via POOL_EXPECTED_SHA256;
 *      any mismatch is a hard failure. Because the hash is reported through
 *      syslog, a remote log collector keeps the evidence outside the
 *      modifiable domain (T7/T8).
 *
 * This cannot stop an attacker who overlays the running process *after*
 * startup (that is the kernel module's T1/T2 territory), but it closes the
 * simplest RT-U01/RT-U03 path: swapping the binary or preloading a
 * malicious library and having the tool run silently.
 */

#ifndef _POOL_INTEGRITY_H
#define _POOL_INTEGRITY_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <ctype.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#if defined(__GNUC__)
#define POOL_INTEGRITY_UNUSED __attribute__((unused))
#else
#define POOL_INTEGRITY_UNUSED
#endif

#if defined(__linux__) && !defined(POOL_INTEGRITY_NO_SYSLOG)
#include <syslog.h>
#define POOL_INTEGRITY_ALERT(fmt, ...) do { \
    fprintf(stderr, fmt "\n", ##__VA_ARGS__); \
    syslog(LOG_WARNING, fmt, ##__VA_ARGS__); \
} while (0)
#else
#define POOL_INTEGRITY_ALERT(fmt, ...) \
    fprintf(stderr, fmt "\n", ##__VA_ARGS__)
#endif

/* ---- Minimal SHA-256 (FIPS 180-4) ---- */

struct pool_sha256_ctx {
    uint32_t h[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_len;
};

static const uint32_t pool_sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static inline uint32_t pool_sha256_ror(uint32_t x, int r)
{
    return (x >> r) | (x << (32 - r));
}

static void pool_sha256_block(struct pool_sha256_ctx *c, const uint8_t *p)
{
    uint32_t w[64];
    uint32_t a, b, cc, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = pool_sha256_ror(w[i - 15], 7) ^
                      pool_sha256_ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = pool_sha256_ror(w[i - 2], 17) ^
                      pool_sha256_ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];

    for (i = 0; i < 64; i++) {
        uint32_t s1 = pool_sha256_ror(e, 6) ^ pool_sha256_ror(e, 11) ^
                      pool_sha256_ror(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + pool_sha256_k[i] + w[i];
        uint32_t s0 = pool_sha256_ror(a, 2) ^ pool_sha256_ror(a, 13) ^
                      pool_sha256_ror(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }

    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void pool_sha256_init(struct pool_sha256_ctx *c)
{
    c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85;
    c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
    c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c;
    c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
    c->total_len = 0;
    c->buf_len = 0;
}

static void pool_sha256_update(struct pool_sha256_ctx *c,
                               const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    c->total_len += len;
    while (len > 0) {
        size_t take = 64 - c->buf_len;
        if (take > len)
            take = len;
        memcpy(c->buf + c->buf_len, p, take);
        c->buf_len += take;
        p += take;
        len -= take;
        if (c->buf_len == 64) {
            pool_sha256_block(c, c->buf);
            c->buf_len = 0;
        }
    }
}

static void pool_sha256_final(struct pool_sha256_ctx *c, uint8_t out[32])
{
    uint64_t bit_len = c->total_len * 8;
    int i;

    /* Append 0x80, pad with zeros, append 64-bit big-endian bit length */
    {
        static const uint8_t pad80 = 0x80;
        static const uint8_t zero = 0x00;
        uint8_t len_be[8];

        pool_sha256_update(c, &pad80, 1);
        c->total_len -= 1; /* padding does not count */
        while (c->buf_len != 56) {
            pool_sha256_update(c, &zero, 1);
            c->total_len -= 1;
        }
        for (i = 0; i < 8; i++)
            len_be[i] = (uint8_t)(bit_len >> (56 - i * 8));
        pool_sha256_update(c, len_be, 8);
    }

    for (i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(c->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(c->h[i]);
    }
}

static void pool_integrity_hex(const uint8_t digest[32], char out[65])
{
    static const char hexd[] = "0123456789abcdef";
    int i;

    for (i = 0; i < 32; i++) {
        out[i * 2]     = hexd[digest[i] >> 4];
        out[i * 2 + 1] = hexd[digest[i] & 0x0f];
    }
    out[64] = '\0';
}

/* Case-insensitive comparison of two 64-char hex digests. Returns 0 on match. */
static POOL_INTEGRITY_UNUSED int pool_integrity_hex_cmp(const char *a, const char *b)
{
    int i;

    if (strlen(a) != 64 || strlen(b) != 64)
        return -1;
    for (i = 0; i < 64; i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i]))
            return -1;
    return 0;
}

/* SHA-256 a file. Returns 0 on success, -1 if the file cannot be read. */
static POOL_INTEGRITY_UNUSED int pool_integrity_hash_file(const char *path, char hex_out[65])
{
    struct pool_sha256_ctx ctx;
    uint8_t digest[32];
    uint8_t buf[4096];
    size_t n;
    FILE *f;

    f = fopen(path, "rb");
    if (!f)
        return -1;

    pool_sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        pool_sha256_update(&ctx, buf, n);
    fclose(f);

    pool_sha256_final(&ctx, digest);
    pool_integrity_hex(digest, hex_out);
    return 0;
}

/*
 * Startup self-check for POOL executables (RT-U01, RT-U02).
 * Returns 0 to proceed, -1 if the caller must exit.
 */
static POOL_INTEGRITY_UNUSED int pool_integrity_selfcheck(const char *tool_name)
{
    const char *preload = getenv("LD_PRELOAD");
    const char *strict = getenv("POOL_STRICT_INTEGRITY");
    const char *expected = getenv("POOL_EXPECTED_SHA256");
    int strict_on = (strict && atoi(strict) != 0);
    char hex[65];

    /* RT-U03: environment-based code injection into this tool */
    if (preload && *preload && !getenv("POOL_ALLOW_PRELOAD")) {
        POOL_INTEGRITY_ALERT(
            "%s: WARNING: LD_PRELOAD is set (%s) — loaded code may be "
            "intercepted (RT-U03)", tool_name, preload);
        if (strict_on) {
            POOL_INTEGRITY_ALERT(
                "%s: POOL_STRICT_INTEGRITY=1 — refusing to run under "
                "LD_PRELOAD", tool_name);
            return -1;
        }
    }

    /* RT-U01/RT-U02: on-disk binary replacement */
#ifdef _WIN32
    {
        char exe_path[MAX_PATH];
        DWORD n = GetModuleFileNameA(NULL, exe_path, (DWORD)sizeof(exe_path));
        if (n > 0 && n < (DWORD)sizeof(exe_path) &&
            pool_integrity_hash_file(exe_path, hex) == 0) {
            POOL_INTEGRITY_ALERT("%s: self sha256=%s", tool_name, hex);
            if (expected && *expected) {
                if (pool_integrity_hex_cmp(hex, expected) != 0) {
                    POOL_INTEGRITY_ALERT(
                        "%s: SELF-INTEGRITY FAILED: binary hash does not match "
                        "POOL_EXPECTED_SHA256 — refusing to run (RT-U01)",
                        tool_name);
                    return -1;
                }
                POOL_INTEGRITY_ALERT("%s: self-integrity verified", tool_name);
            }
        } else if (strict_on) {
            POOL_INTEGRITY_ALERT(
                "%s: cannot hash executable — refusing to run "
                "(POOL_STRICT_INTEGRITY=1)", tool_name);
            return -1;
        }
    }
#else
    if (pool_integrity_hash_file("/proc/self/exe", hex) == 0) {
        POOL_INTEGRITY_ALERT("%s: self sha256=%s", tool_name, hex);
        if (expected && *expected) {
            if (pool_integrity_hex_cmp(hex, expected) != 0) {
                POOL_INTEGRITY_ALERT(
                    "%s: SELF-INTEGRITY FAILED: binary hash does not match "
                    "POOL_EXPECTED_SHA256 — refusing to run (RT-U01)",
                    tool_name);
                return -1;
            }
            POOL_INTEGRITY_ALERT("%s: self-integrity verified", tool_name);
        }
    } else if (strict_on) {
        POOL_INTEGRITY_ALERT(
            "%s: cannot hash /proc/self/exe — refusing to run "
            "(POOL_STRICT_INTEGRITY=1)", tool_name);
        return -1;
    }
#endif

    return 0;
}

#endif /* _POOL_INTEGRITY_H */
