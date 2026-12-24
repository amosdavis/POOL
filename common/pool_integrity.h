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
 *      syslog. The expected digest resolves from POOL_EXPECTED_SHA256, else
 *      the `<binary>.sha256` sidecar written post-link by
 *      scripts/stamp-pin.sh; any mismatch is a hard failure. Because the hash
 *      is reported through syslog, a remote log collector keeps the evidence
 *      outside the modifiable domain (T7/T8).
 *
 * This cannot stop an attacker who overlays the running process *after*
 * startup (that is the kernel module's T1/T2 territory), but it closes the
 * simplest RT-U01/RT-U03 path: swapping the binary or preloading a
 * malicious library and having the tool run silently.
 */

#ifndef _POOL_INTEGRITY_H
#define _POOL_INTEGRITY_H

#ifndef _WIN32
    /*
     * readlink() and ssize_t for pool_integrity_self_path() below, and
     * getc_unlocked() for the inline in <bits/stdio2.h> that <stdio.h>
     * reaches.
     *
     * tests/unit compiles with -std=c99 -Werror, and strict C99 asks glibc
     * for a feature set that leaves both of those out. The command line
     * passes -D_DEFAULT_SOURCE, which is where a feature macro has to be:
     * glibc picks its mode at the first header it sees, and every
     * translation unit here reaches <string.h> or <stdio.h> before it
     * reaches this header.
     *
     * What is left is only the belt for a build that does not pass it.
     * __USE_MISC is the flag <unistd.h> itself tests when it declares
     * readlink(), so it does take effect from this position. Guarded so a
     * build already in that mode is untouched.
     */
    #if !defined(__USE_MISC)
    #define __USE_MISC 1
    #endif
#endif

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
#else
/* readlink() for /proc/self/exe; ssize_t comes with it.
 *
 * <unistd.h> declares readlink() only when a feature-test macro asks for POSIX,
 * and tests/unit/Makefile compiles with -std=c99 (strict ISO C, which defines
 * none), so without this the declaration vanishes and -Werror turns
 * "implicit declaration of function 'readlink'" into a build failure. gnu99 or
 * a caller that defines _POSIX_C_SOURCE would not need it; defining it here
 * makes the header work under any -std. Defining a macro that is already set is
 * harmless, and _DEFAULT_SOURCE is what pulls in the rest of the POSIX surface
 * the header may come to rely on. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#include <unistd.h>
#endif

#if defined(__GNUC__)
#define POOL_INTEGRITY_UNUSED __attribute__((unused))
#else
#define POOL_INTEGRITY_UNUSED
#endif

/*
 * Resolve the running executable's own path into buf (NUL-terminated, at
 * most bufsize bytes), returning 0 on success or -1 if it cannot.
 *
 * Linux reads /proc/self/exe directly. Windows reaches the same answer
 * through GetModuleFileNameA() in the _WIN32 branches below (no hook
 * needed there). The Apple/BSD platforms have no /proc, so they MUST
 * define this themselves — macos/ overrides it with
 * _NSGetExecutablePath / KERN_PROC_PATHNAME — by defining
 * POOL_INTEGRITY_EXEC_PATH_DEFINED in the including TU before this header
 * and providing `static int pool_integrity_exec_path(char *buf, size_t)`.
 *
 * Where no definition is supplied the fallback below returns -1 ("no pin"
 * and "cannot hash"), which is the honest answer: a platform whose
 * executable path cannot be resolved gets no attestation rather than a
 * silently wrong one. An override is supplied by defining
 * POOL_INTEGRITY_EXEC_PATH_DEFINED in the including TU before this header
 * (no weak symbol: the header is linked into every tool, and a weak
 * static in a header would collide across TUs).
 */
#if !defined(POOL_INTEGRITY_EXEC_PATH_DEFINED)
#if defined(__linux__) && !defined(__APPLE__) && !defined(__FreeBSD__) && \
    !defined(__NetBSD__) && !defined(__OpenBSD__)
#define POOL_INTEGRITY_EXEC_PATH_DEFINED
POOL_INTEGRITY_UNUSED
static int pool_integrity_exec_path(char *buf, size_t bufsize)
{
    ssize_t n;

    if (buf == NULL || bufsize == 0)
        return -1;
    n = readlink("/proc/self/exe", buf, bufsize - 1);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    return 0;
}
#else
/* Apple/BSD with no override: no way to find the executable, so no pin. */
#define POOL_INTEGRITY_EXEC_PATH_DEFINED
POOL_INTEGRITY_UNUSED
static int pool_integrity_exec_path(char *buf, size_t bufsize)
{
    (void)buf;
    (void)bufsize;
    return -1;
}
#endif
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

    /* Append 0x80, pad with zeros, append 64-bit big-endian bit length.
     *
     * The padding is one explicit update() of a computed count, not a loop
     * that runs until c->buf_len happens to read 56. FIPS 180-4 wants the
     * length field to start at the first offset >= 56 congruent to 56 mod 64,
     * so with b the residual length on entry the zero count is
     *
     *     k = (55 - b) mod 64
     *
     * -- 55 rather than 56, because the 0x80 already took one byte of it:
     *
     *   b <  56 -> 55 - b   (0..55; the 0x80 stays inside the current block)
     *   b >= 56 -> 119 - b  (56..63; the 0x80 landed in the next block, which
     *                        now carries the length field, so it can hold at
     *                        most 63 zeros)
     *
     * The b >= 56 branch is not two cases: at b == 56 the residual is 57 and
     * the count is 63 -- which is what `119 - b` gives, and what the `56 - b`
     * a first reading suggests would underflow a size_t on. k is 0..63
     * throughout, so ONE update() always finishes the padding; it may straddle
     * the flush internally, which is exactly what the old per-byte loop did
     * across iterations. That is what makes the loop impossible rather than
     * merely bounded.
     *
     * The old form was `while (c->buf_len != 56)`. It yields the same k
     * (traced both branches: 55 - b short of a boundary, or 63 - b + 56 past
     * one), but only because the update's flush-and-reset makes buf_len pass
     * through 56 by accident -- an equality test, not a bound. Change that
     * flush rule and the loop never ends. */
    {
        /* 64 bytes so one update() covers the whole padding without reading
         * past a one-byte object: the old loop passed &zero with length 1 for
         * precisely that reason. */
        static const uint8_t pad80 = 0x80;
        static const uint8_t zeros[64] = { 0 };
        uint8_t len_be[8];
        size_t b = c->buf_len;
        size_t k;

        pool_sha256_update(c, &pad80, 1);
        c->total_len -= 1; /* padding does not count */
        k = (b < 56) ? (55 - b) : (119 - b);
        if (k > 0)
            pool_sha256_update(c, zeros, k);
        c->total_len -= k;  /* padding does not count, as above */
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
    /* Both callers reach this only after reporting "pin=ABSENT", i.e. with
     * expected == NULL, so strlen(NULL) was the first thing that ran. That
     * made every unpinned build of every tool crash on startup rather than
     * report its digest -- and it only showed up once scripts/stamp-pin.sh
     * stopped guaranteeing a sidecar for a debug build. Guarding here rather
     * than at the two call sites keeps the two #ifdef branches identical. */
    if (a == NULL || b == NULL)
        return -1;
    if (strlen(a) != 64 || strlen(b) != 64)
        return -1;
    /* Constant-time: fold every character's difference into `diff`
     * and decide only after the full pass, so the running time does
     * not reveal the length of the common prefix. */
    {
        unsigned char diff = 0;
        int i;

        for (i = 0; i < 64; i++)
            diff |= (unsigned char)(tolower((unsigned char)a[i]) ^
                                    tolower((unsigned char)b[i]));
        return diff ? -1 : 0;
    }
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

/* Decode 64 hex digits into 32 raw bytes. Returns 0 on success. */
static POOL_INTEGRITY_UNUSED int pool_sha256_unhex(const char *hex, uint8_t out[32])
{
    int i;

    if (!hex || strlen(hex) != 64)
        return -1;

    for (i = 0; i < 32; i++) {
        int c0 = tolower((unsigned char)hex[i * 2]);
        int c1 = tolower((unsigned char)hex[i * 2 + 1]);
        int h0 = (c0 >= '0' && c0 <= '9') ? c0 - '0' : c0 - 'a' + 10;
        int h1 = (c1 >= '0' && c1 <= '9') ? c1 - '0' : c1 - 'a' + 10;

        if (h0 < 0 || h0 > 15 || h1 < 0 || h1 > 15)
            return -1;
        out[i] = (uint8_t)((h0 << 4) | h1);
    }
    return 0;
}

#ifndef _WIN32
/* /proc/self/exe resolves to the executable the kernel actually ran, which is
 * what we want to hash; the sidecar sits beside it. */
#define POOL_INTEGRITY_SELF_PATH_MAX 256
#else
#define POOL_INTEGRITY_SELF_PATH_MAX _MAX_PATH
#endif

/* Longest path we will build a sidecar name for: /proc/self/exe and argv[0]
 * can both outlast PATH_MAX on Linux. */
#define POOL_INTEGRITY_PATH_MAX 512

/*
 * Resolve this executable's own path, so a caller that has nothing better to
 * offer can still locate its sidecar. Returns the path in `buf`, or NULL.
 *
 * The OS answers "where am I" more reliably than argv[0] does — a shell that
 * re-execs through a symlink, or a caller that passes a bare "poold", would
 * otherwise point the sidecar lookup at the wrong file. So this is tried
 * first and argv[0] is the fallback for the platforms with no equivalent
 * (/proc on Linux, the module filename on Windows).
 */
static POOL_INTEGRITY_UNUSED const char *pool_integrity_self_path(char *buf,
                                                                  size_t bufsize)
{
#ifdef _WIN32
    DWORD n = GetModuleFileNameA(NULL, buf, (DWORD)bufsize);

    if (n > 0 && n < (DWORD)bufsize)
        return buf;
    return NULL;
#else
    if (pool_integrity_exec_path(buf, bufsize) == 0)
        return buf;
    return NULL;
#endif
}

/*
 * Locate the sidecar digest file that pins this tool. Returns 0 and fills
 * `out` (65 bytes) with the digest, or -1 if there is no sidecar.
 *
 * `self_path` is the executable's own path, exactly as the caller knows it.
 * NULL means "the caller does not know", and the resolver above supplies one —
 * so a NULL-passing caller still finds its sidecar rather than reporting
 * pin=ABSENT for a pin that is on disk. Only a platform with neither a
 * /proc nor a module filename yields no pin.
 *
 * L3-05: this is the shipped pin. An earlier revision promised a
 * POOL_BUILTIN_EXPECTED_SHA256 baked in by each tool's Makefile, but the
 * digest is the tool's own SHA-256 — knowable only after the link, and
 * changed by the link itself (build path, timestamps, -static-libgcc), so a
 * -D could never have carried a digest any artifact of that build had. The
 * sidecar is written post-link, in place, by scripts/stamp-pin.sh, and five
 * call sites run it: debian/rules override_dh_auto_install, and the `install:`
 * target of linux/, bridge/, relay/ and vault/'s Makefiles.
 *
 * A bare `make` in a fresh tree therefore yields pin=ABSENT until something
 * installs — which is the honest answer, and the attestation says so rather
 * than implying a verification that did not happen. stamp-pin.sh --check is
 * the release-gate form of the same claim: it fails the build when a sidecar
 * has drifted from the binary beside it.
 */
static POOL_INTEGRITY_UNUSED int pool_integrity_read_sidecar(const char *self_path,
                                                            char out[65])
{
    char resolved[POOL_INTEGRITY_SELF_PATH_MAX];
    char sidecar[POOL_INTEGRITY_PATH_MAX + 8];
    char line[POOL_INTEGRITY_PATH_MAX + 96];
    const char *exe;
    FILE *f;

    /* A NULL-passing caller is the normal case on Linux and Windows, where the
     * OS knows the executable's path. Falling back to the resolver rather than
     * to "no pin" is what makes a stamped tool actually pinned: debian/rules
     * stamps poold, which attests through the convenience macro. */
    exe = (self_path && self_path[0]) ?
          self_path : pool_integrity_self_path(resolved, sizeof(resolved));
    if (!exe)
        return -1;
    if (snprintf(sidecar, sizeof(sidecar), "%s.sha256", exe)
            >= (int)sizeof(sidecar))
        return -1;

    f = fopen(sidecar, "r");
    if (!f)
        return -1;

    /* Accept either bare hex or the `sha256sum` two-column form. Take field 1
     * and require it to be exactly 64 hex characters, which is what both forms
     * put there — so a sidecar naming some other file can never be mistaken for
     * a digest, and a field that is merely 64 characters of something else is
     * rejected rather than trusted.
     *
     * Field 1 specifically, not "the first 64-char field": a two-column
     * sidecar's filename can itself be 64 characters long, and the earlier scan
     * accepted it.
     *
     * Written out longhand rather than as a loop that remembers "the last
     * field", because that compact form looked correct and was not: on a
     * two-column sidecar it selected the *filename* (14 characters), failed the
     * 64-character test, and made every pin look absent — silently, because a
     * parser returning -1 is indistinguishable from one that found no file.
     * This is the rule scripts/stamp-pin.sh implements on the shell side, and
     * the two must agree. */
    out[0] = '\0';
    while (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line);
        const char *field;

        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';

        n = 0;
        while (line[n] == ' ' || line[n] == '\t')
            n++;
        if (line[n] == '\0')
            continue;                  /* blank line: keep looking */

        field = &line[n];
        for (n = 0; field[n]; n++) {
            if (field[n] == ' ' || field[n] == '\t')
                break;
        }

        /* Validate rather than copy: require 64 characters that are all hex,
         * which is what pool_sha256_unhex already tests for. A short field, a
         * non-hex field, and a 64-character field that is not a digest all read
         * as "no pin" rather than as a pin that silently matches nothing. The
         * hex characters go straight into `out` — the caller wants the text, and
         * the digest comparison downstream is textual, so there is nothing to
         * gain from decoding to raw bytes here. */
        if (n == 64) {
            int i;
            int ok = 1;

            for (i = 0; i < 64; i++) {
                char c = tolower((unsigned char)field[i]);

                if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) {
                    ok = 0;
                    break;
                }
            }
            if (ok) {
                memcpy(out, field, 64);
                out[64] = '\0';
                fclose(f);
                return 0;
            }
        }
        break;                         /* first field present, not a digest */
    }
    fclose(f);
    return -1;
}

/*
 * Startup self-check for POOL executables (RT-U01, RT-U02).
 * Returns 0 to proceed, -1 if the caller must exit.
 *
 * `self_path` is where this executable lives, if the caller knows: pass NULL
 * on Linux/Windows (the header finds it itself) and an argv[0]-derived path on
 * macOS/BSD, which has no /proc. Every shipped entry point already has
 * argv[0]; where it does not, the tool passes NULL and gets no sidecar pin.
 *
 * The expected digest is resolved in this order:
 *   1. POOL_EXPECTED_SHA256 from the environment — an operator override, or a
 *      test harness pinning a known-good build.
 *   2. The sidecar digest file beside the executable (`<self>.sha256`),
 *      written post-link by scripts/stamp-pin.sh. This is the shipped path,
 *      and it is what makes RT-U01's refusal branch live rather than dead
 *      code: L3-05 found the digest relied on an environment variable that no
 *      env file, service unit, install target or CI step ever set, so every
 *      tool merely *printed* its hash and proceeded.
 *   3. Neither: the attestation says pin=ABSENT instead of looking verified.
 *
 * The sidecar is untrusted input like any other file on disk — it is read to
 * learn what the binary is supposed to be, not to prove it. The evidence is
 * the tool's own computed hash, which goes to syslog (T7) and is compared
 * against the pin here.
 *
 * Only tools that call this find a sidecar at all. stamp-pin.sh may stamp any
 * binary it is pointed at, but a stamped tool that never attests simply never
 * reads its pin: pool_test and pool_migrate are stamped by debian/rules and
 * carry no self-check, so their sidecars are inert. That is deliberate — the
 * stamper is cheap and the attestation is what costs.
 */
static POOL_INTEGRITY_UNUSED int pool_integrity_selfcheck_ex(const char *tool_name,
                                                            const char *self_path)
{
    const char *preload = getenv("LD_PRELOAD");
    const char *strict = getenv("POOL_STRICT_INTEGRITY");
    const char *env_expected = getenv("POOL_EXPECTED_SHA256");
    const char *sidecar_expected = NULL;
    const char *expected;
    char sidecar_hex[65];
    int strict_on = (strict && atoi(strict) != 0);
    int pin_present = 0;
    char hex[65];

    if (pool_integrity_read_sidecar(self_path, sidecar_hex) == 0)
        sidecar_expected = sidecar_hex;

    if (env_expected && *env_expected)
        expected = env_expected;
    else if (sidecar_expected)
        expected = sidecar_expected;
    else
        expected = NULL;

    if (expected && *expected)
        pin_present = 1;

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

    /* RT-U01/RT-U02: on-disk binary replacement.
     *
     * The executable is hashed through the OS's own answer to "where am I" so
     * a symlink or hardlink cannot substitute a different file; `self_path` is
     * used only to *find* the pin. The two may legitimately differ — a package
     * manager can install under a versioned path and expose a symlink — so the
     * pin is matched against the computed digest, never against the path. */
#ifdef _WIN32
    {
        char exe_path[POOL_INTEGRITY_SELF_PATH_MAX];
        DWORD n = GetModuleFileNameA(NULL, exe_path, (DWORD)sizeof(exe_path));

        if (n > 0 && n < (DWORD)sizeof(exe_path) &&
            pool_integrity_hash_file(exe_path, hex) == 0) {
            POOL_INTEGRITY_ALERT("%s: self sha256=%s (%s)", tool_name, hex,
                                 pin_present ? "pinned" : "pin=ABSENT");
            /* Only a mismatch is a failure. With no pin there is nothing to
             * compare against, and refusing every unpinned build made a plain
             * debug build unrunnable -- the digest is still reported above,
             * which is the attestation; the refusal is the pin's job. */
            if (pin_present && pool_integrity_hex_cmp(hex, expected) != 0) {
                POOL_INTEGRITY_ALERT(
                    "%s: SELF-INTEGRITY FAILED: binary hash does not match "
                    "the pinned digest — refusing to run (RT-U01)",
                    tool_name);
                return -1;
            }
            if (pin_present)
                POOL_INTEGRITY_ALERT("%s: self-integrity verified", tool_name);
        } else if (strict_on) {
            POOL_INTEGRITY_ALERT(
                "%s: cannot hash executable — refusing to run "
                "(POOL_STRICT_INTEGRITY=1)", tool_name);
            return -1;
        }
    }
#else
    {
        /* Resolved through the platform hook so a non-Linux build that
         * overrides pool_integrity_exec_path() (macOS: _NSGetExecutablePath /
         * KERN_PROC_PATHNAME) hashes the real executable instead of a
         * /proc/self/exe that does not exist there. */
        char exe_path[POOL_INTEGRITY_SELF_PATH_MAX];

        if (pool_integrity_exec_path(exe_path, sizeof(exe_path)) == 0 &&
            pool_integrity_hash_file(exe_path, hex) == 0) {
            POOL_INTEGRITY_ALERT("%s: self sha256=%s (%s)", tool_name, hex,
                                 pin_present ? "pinned" : "pin=ABSENT");
            /* Same rule as the _WIN32 branch: absent pin means "report, do not
             * refuse". */
            if (pin_present && pool_integrity_hex_cmp(hex, expected) != 0) {
                POOL_INTEGRITY_ALERT(
                    "%s: SELF-INTEGRITY FAILED: binary hash does not match "
                    "the pinned digest — refusing to run (RT-U01)",
                    tool_name);
                return -1;
            }
            if (pin_present)
                POOL_INTEGRITY_ALERT("%s: self-integrity verified", tool_name);
        } else if (strict_on) {
            POOL_INTEGRITY_ALERT(
                "%s: cannot hash executable — refusing to run "
                "(POOL_STRICT_INTEGRITY=1)", tool_name);
            return -1;
        }
    }
#endif

    return 0;
}

/* Convenience wrapper for the entry points that have no path to pass. */
#define pool_integrity_selfcheck(tool_name) \
    pool_integrity_selfcheck_ex((tool_name), NULL)

#endif /* _POOL_INTEGRITY_H */
