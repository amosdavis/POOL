/*
 * test_journal.c -- the journal Merkle chain, run.
 *
 *   make -C tests/unit check
 *
 * linux/pool_journal.c is the module's audit trail (spec section 9, Tenet T5,
 * RT-A02): pool_journal_add() stamps each entry with a SHA-256 over the
 * previous entry's hash plus the entry's fixed-LE fields and detail, and
 * pool_journal_verify() re-walks the chain recomputing each hash. Before this
 * file, nothing exercised either function, and the chain was not even
 * recomputable: detail was hashed and then discarded, the versions were
 * stored but unhashed, and the hash input was native-endian.
 *
 * The file INCLUDES linux/pool_journal.c, the way test_telemetry.c includes
 * linux/pool_telemetry.c: pool_journal_verify() and pool_journal_hash() are
 * the unit under test and the hash helper is static, so compiling the unit
 * in is the only way to run the real code rather than a copy of it.
 *
 * kstub.h's crypto API is a no-op (crypto_alloc_shash() returns NULL and
 * crypto_shash_final() leaves the output untouched), and its kzalloc()
 * returns (void *)n -- neither can hash. So, as test_telemetry.c shadows
 * ktime_get_ns(), this file shadows the shash entry points with a real
 * backend built on common/pool_integrity.h's SHA-256: the alloc returns a
 * real tfm, init/update/final feed a pool_sha256_ctx, and the failure
 * modes are switchable so the 0xA5 sentinel path is reachable. The journal
 * code itself is unchanged by this -- it calls the same names.
 *
 * The clock is shadowed the same way: ktime_get_real_ns() returns 0 in
 * kstub.h, so each add() gets a timestamp this file places and the chain
 * is deterministic. kzalloc() is shadowed with malloc() because the stub's
 * (void *)n would segfault the ring.
 *
 * Cases are chosen so a wrong shape gives a different answer:
 *   - a chain that verifies after several adds, including version changes
 *     and a NULL/empty detail;
 *   - tampering with a stored detail byte, a version, a timestamp or a
 *     stored hash each breaks verify() and localises to that index;
 *   - detail longer than POOL_JOURNAL_DETAIL_MAX is clamped to 64 bytes
 *     and the truncated chain still verifies;
 *   - with the shash forced to fail, the entry is stamped 0xA5, the chain
 *     is flagged degraded, the next entry still chains over the sentinel
 *     and verify() still passes (sentinels are skipped, not recomputed);
 *   - with the alloc forced to fail, the sentinel is still stamped but
 *     pool_tpm_extend() is not called for the entry;
 *   - an independent recomputation in this file, written against the
 *     documented formula, reproduces the stored hashes byte for byte.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* ---- the clock and allocation, shadowed ---- */

static uint64_t j_now_ns;
#define ktime_get_real_ns() (j_now_ns)

static void *j_kzalloc(size_t n, int f)
{
    void *p;
    (void)f;
    p = malloc(n);
    if (p)
        memset(p, 0, n);
    return p;
}
#define kzalloc(n, f) j_kzalloc((n), (f))

/* ---- what no stub defines ---- */

/* pool_journal.c reaches pool_internal.h, which declares extern
 * struct pool_state pool; the test supplies it, as test_telemetry.c does. */
struct pool_state pool;

/* pool_tpm_extend() is pool_tpm.c's; the journal only calls it. Count
 * calls and remember the last hash, so the alloc-failure case can assert
 * the extend gate. */
static int tpm_extend_calls;
static uint8_t tpm_extend_last[32];

void pool_tpm_extend(const uint8_t *data, size_t len)
{
    if (len == 32)
        memcpy(tpm_extend_last, data, 32);
    tpm_extend_calls++;
}

/* ---- a real shash backend over common/pool_integrity.h's SHA-256 ---- */

#include "pool_integrity.h"

struct j_tfm {
    int id;
};

struct j_desc {
    struct crypto_shash *tfm;
    struct pool_sha256_ctx ctx;
    unsigned char buf[64];
};

static int j_alloc_fails;
static int j_init_fails;
static int j_update_fails;
static int j_final_fails;

/* The struct the module's SHASH_DESC_ON_STACK macro points at. The macro
 * (kstub.h) calls _pool_kstub_shash(tfm, 64) and stores the result in a
 * `struct shash_desc *` local; this returns a struct whose first member is
 * `tfm`, so desc->tfm is the same field. */
struct shash_desc *_pool_kstub_shash(struct crypto_shash *tfm,
                                     unsigned int descsize)
{
    static struct j_desc d;
    (void)descsize;
    memset(&d, 0, sizeof(d));
    d.tfm = tfm;
    return (struct shash_desc *)&d;
}

static struct crypto_shash *j_alloc_shash(const char *n, unsigned a, unsigned f)
{
    static struct j_tfm tfm;
    (void)n; (void)a; (void)f;
    if (j_alloc_fails)
        return (struct crypto_shash *)(uintptr_t)-1; /* IS_ERR in the real
                                                       kernel; below */
    tfm.id = 1;
    return (struct crypto_shash *)&tfm;
}
#define crypto_alloc_shash(n, a, f) j_alloc_shash((n), (a), (f))

static void j_free_shash(struct crypto_shash *a) { (void)a; }
#define crypto_free_shash(a) j_free_shash((a))

static int j_shash_init(struct shash_desc *d)
{
    if (j_init_fails)
        return -1;
    pool_sha256_init(&((struct j_desc *)d)->ctx);
    return 0;
}
#define crypto_shash_init(d) j_shash_init((d))

static int j_shash_update(struct shash_desc *d, const uint8_t *p, size_t l)
{
    if (j_update_fails)
        return -1;
    pool_sha256_update(&((struct j_desc *)d)->ctx, p, l);
    return 0;
}
#define crypto_shash_update(d, p, l) j_shash_update((d), (p), (l))

static int j_shash_final(struct shash_desc *d, uint8_t *out)
{
    if (j_final_fails)
        return -1;
    pool_sha256_final(&((struct j_desc *)d)->ctx, out);
    return 0;
}
#define crypto_shash_final(d, o) j_shash_final((d), (o))

/* IS_ERR(p) in kstub.h is (0) -- never true -- so a failed alloc would
 * look like success. This test's alloc returns -1 as a pointer, and
 * add() must see that as an error. */
#undef IS_ERR
#define IS_ERR(p) ((uintptr_t)(p) > (uintptr_t)-4096)

/* ---- the unit under test ---- */

#include "../../linux/pool_journal.c"

/* ---- the harness ----
 *
 * Same shape as test_credit.c's CHECK and test_telemetry.c's per-case
 * report: one line per case, "  ok   <name>" or "  FAIL <name>", and the
 * totals on the last line. */
static int checks;
static int failures;

static void expect(int cond, const char *what, const char *why)
{
    checks++;
    if (cond) {
        printf("  ok   %s\n", what);
        return;
    }
    failures++;
    printf("  FAIL %s (%s)\n", what, why);
}

#define CHECK(cond, why) expect((cond), #cond, why)

static void fresh_journal(void)
{
    pool_journal_cleanup();
    memset(&pool, 0, sizeof(pool));
    if (pool_journal_init() != 0) {
        printf("  FAIL pool_journal_init (returned non-zero)\n");
        failures++;
    }
}

/* ---- the documented formula, written independently ----
 *
 * SHA-256([prev (32, only if non-NULL)] ‖ ts (8, LE) ‖ type (2, LE) ‖
 * before (4, LE) ‖ after (4, LE) ‖ detail_length (2, LE) ‖ detail).
 * Written from the spec text, not by copying pool_journal_hash(), so a
 * drift in either is a mismatch this file reports. */
static void expect_hash(const uint8_t *prev, uint64_t ts, uint16_t type,
                        uint32_t before, uint32_t after,
                        const uint8_t *detail, uint16_t dlen, uint8_t out[32])
{
    struct pool_sha256_ctx c;
    uint8_t le[8];
    int i;

    pool_sha256_init(&c);
    if (prev)
        pool_sha256_update(&c, prev, 32);
    for (i = 0; i < 8; i++)
        le[i] = (uint8_t)(ts >> (8 * i));
    pool_sha256_update(&c, le, 8);
    le[0] = (uint8_t)type;
    le[1] = (uint8_t)(type >> 8);
    pool_sha256_update(&c, le, 2);
    for (i = 0; i < 4; i++)
        le[i] = (uint8_t)(before >> (8 * i));
    pool_sha256_update(&c, le, 4);
    for (i = 0; i < 4; i++)
        le[i] = (uint8_t)(after >> (8 * i));
    pool_sha256_update(&c, le, 4);
    le[0] = (uint8_t)dlen;
    le[1] = (uint8_t)(dlen >> 8);
    pool_sha256_update(&c, le, 2);
    if (detail && dlen > 0)
        pool_sha256_update(&c, detail, dlen);
    pool_sha256_final(&c, out);
}

static int all_a5(const uint8_t *h)
{
    int i;
    for (i = 0; i < 32; i++)
        if (h[i] != 0xA5)
            return 0;
    return 1;
}

static void test_basic_chain(void)
{
    int bad = -99;
    uint8_t want[32];

    puts("pool_journal_add / pool_journal_verify -- a clean chain");

    fresh_journal();
    CHECK(pool_journal_verify(&bad) == 0, "an empty journal verifies");
    CHECK(bad == -1, "bad_idx is reset on entry");

    j_now_ns = 1000;
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    j_now_ns = 2000;
    pool_journal_add(POOL_JOURNAL_CONFIG, 1, 2, "config-confirm", 14);
    j_now_ns = 3000;
    pool_journal_add(POOL_JOURNAL_REKEY, 2, 2, "peer", 4);
    j_now_ns = 4000;
    pool_journal_add(POOL_JOURNAL_ERROR, 0, 0, NULL, 0);

    CHECK(atomic_read(&pool.journal_count) == 4, "four entries stored");
    CHECK(pool_journal_verify(&bad) == 0, "a clean chain verifies");
    CHECK(pool_journal_degraded() == 0, "a clean chain is not degraded");
    CHECK(tpm_extend_calls == 4, "each hashed entry extended the PCR once");

    /* Stored fields survive, including the detail bytes. */
    CHECK(pool.journal[0].timestamp == 1000, "first entry timestamp stored");
    CHECK(pool.journal[1].config_ver_before == 1 &&
          pool.journal[1].config_ver_after == 2,
          "config versions stored");
    CHECK(pool.journal[0].detail_length == 6 &&
          memcmp(pool.journal[0].detail, "accept", 6) == 0,
          "first entry detail stored");
    CHECK(pool.journal[3].detail_length == 0, "empty detail stores length 0");

    /* Independent recomputation of entry 0 (no prev) and entry 1. */
    expect_hash(NULL, 1000, POOL_JOURNAL_CONNECT, 0, 0,
                (const uint8_t *)"accept", 6, want);
    CHECK(memcmp(want, pool.journal[0].change_hash, 32) == 0,
          "entry 0 hash matches the documented formula");
    expect_hash(pool.journal[0].change_hash, 2000, POOL_JOURNAL_CONFIG, 1, 2,
                (const uint8_t *)"config-confirm", 14, want);
    CHECK(memcmp(want, pool.journal[1].change_hash, 32) == 0,
          "entry 1 hash chains over entry 0");
}

static void test_tamper(void)
{
    int bad = -99;

    puts("");
    puts("pool_journal_verify -- tampering localises");

    /* Detail byte. */
    fresh_journal();
    j_now_ns = 10;
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    j_now_ns = 20;
    pool_journal_add(POOL_JOURNAL_REKEY, 0, 0, "peer", 4);
    pool.journal[0].detail[0] ^= 0x01;
    CHECK(pool_journal_verify(&bad) == -EPROTO,
          "a tampered detail byte fails verification");
    CHECK(bad == 0, "the mismatch localises to the tampered entry");
    pool.journal[0].detail[0] ^= 0x01;
    CHECK(pool_journal_verify(&bad) == 0, "restoring the detail verifies again");

    /* Version (stored but formerly unhashed). */
    fresh_journal();
    j_now_ns = 10;
    pool_journal_add(POOL_JOURNAL_CONFIG, 1, 2, "config-confirm", 14);
    pool.journal[0].config_ver_after = 99;
    CHECK(pool_journal_verify(&bad) == -EPROTO,
          "a tampered config version fails verification");
    CHECK(bad == 0, "the version mismatch localises to the entry");
    pool.journal[0].config_ver_after = 2;
    CHECK(pool_journal_verify(&bad) == 0, "restoring the version verifies");

    /* Timestamp and change type. */
    fresh_journal();
    j_now_ns = 10;
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    pool.journal[0].timestamp += 1;
    CHECK(pool_journal_verify(&bad) == -EPROTO,
          "a tampered timestamp fails verification");
    pool.journal[0].timestamp -= 1;
    pool.journal[0].change_type = POOL_JOURNAL_DISCONNECT;
    CHECK(pool_journal_verify(&bad) == -EPROTO,
          "a tampered change_type fails verification");

    /* Stored hash itself. */
    fresh_journal();
    j_now_ns = 10;
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    pool.journal[0].change_hash[0] ^= 0x80;
    CHECK(pool_journal_verify(&bad) == -EPROTO,
          "a tampered stored hash fails verification");

    /* Tampering with a later entry breaks from there, not from entry 0. */
    fresh_journal();
    j_now_ns = 10;
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    j_now_ns = 20;
    pool_journal_add(POOL_JOURNAL_REKEY, 0, 0, "peer", 4);
    pool.journal[1].detail[1] ^= 0x01;
    CHECK(pool_journal_verify(&bad) == -EPROTO &&
          bad == 1, "a later tamper localises to its own entry");
}

static void test_clamp(void)
{
    uint8_t big[200];
    int bad = -99;
    int i;

    puts("");
    puts("pool_journal_add -- detail clamping");

    for (i = 0; i < (int)sizeof(big); i++)
        big[i] = (uint8_t)('a' + (i % 26));

    fresh_journal();
    j_now_ns = 10;
    pool_journal_add(POOL_JOURNAL_DATA, 0, 0, big, (int)sizeof(big));
    CHECK(pool.journal[0].detail_length == POOL_JOURNAL_DETAIL_MAX,
          "a 200-byte detail is clamped to POOL_JOURNAL_DETAIL_MAX");
    CHECK(memcmp(pool.journal[0].detail, big, POOL_JOURNAL_DETAIL_MAX) == 0,
          "the clamped entry keeps the first 64 bytes");
    CHECK(pool_journal_verify(&bad) == 0,
          "a clamped chain still verifies");
}

static void test_sentinel(void)
{
    int bad = -99;
    int before;

    puts("");
    puts("pool_journal_add -- the 0xA5 sentinel path");

    fresh_journal();
    j_now_ns = 10;
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    CHECK(pool_journal_verify(&bad) == 0, "one hashed entry verifies");

    j_init_fails = 1;
    before = tpm_extend_calls;
    j_now_ns = 20;
    pool_journal_add(POOL_JOURNAL_REKEY, 0, 0, "peer", 4);
    j_init_fails = 0;
    CHECK(all_a5(pool.journal[1].change_hash),
          "an unhashable entry is stamped 0xA5");
    CHECK(pool_journal_degraded() != 0, "the chain is flagged degraded");
    CHECK(tpm_extend_calls == before + 1,
          "a shash-init failure still extends the PCR (alloc succeeded)");
    CHECK(pool.journal[1].detail_length == 4 &&
          memcmp(pool.journal[1].detail, "peer", 4) == 0,
          "the sentinel entry still stores its detail");

    /* The next entry chains over the sentinel and verifies. */
    j_now_ns = 30;
    pool_journal_add(POOL_JOURNAL_DISCONNECT, 0, 0, "close", 5);
    CHECK(pool_journal_verify(&bad) == 0,
          "sentinels are skipped, successors verify over them");

    /* Alloc failure: sentinel, but no PCR extend. */
    fresh_journal();
    j_alloc_fails = 1;
    before = tpm_extend_calls;
    j_now_ns = 40;
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    j_alloc_fails = 0;
    CHECK(all_a5(pool.journal[0].change_hash),
          "an alloc failure also stamps 0xA5");
    CHECK(tpm_extend_calls == before,
          "an alloc failure does not extend the PCR");
    CHECK(pool_journal_verify(&bad) == 0,
          "an all-sentinel journal verifies (nothing was hashed)");

    /* Update failure. */
    fresh_journal();
    j_update_fails = 1;
    j_now_ns = 50;
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    j_update_fails = 0;
    CHECK(all_a5(pool.journal[0].change_hash),
          "an update failure stamps 0xA5");

    /* Final failure. */
    fresh_journal();
    j_final_fails = 1;
    j_now_ns = 60;
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "accept", 6);
    j_final_fails = 0;
    CHECK(all_a5(pool.journal[0].change_hash),
          "a final failure stamps 0xA5");
}

int main(void)
{
    printf("pool_journal -- the Merkle chain behind /proc/pool/journal\n");
    printf("  POOL_JOURNAL_DETAIL_MAX = %d\n\n", POOL_JOURNAL_DETAIL_MAX);

    test_basic_chain();
    test_tamper();
    test_clamp();
    test_sentinel();

    printf("\n%d case(s), %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
