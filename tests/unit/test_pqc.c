/*
 * test_pqc.c - behavioural checks for POOL's ML-KEM-768 core,
 * linux/pool_mlkem.c.
 *
 *   make -C tests/unit check
 *
 * The first half diffs linux/pool_mlkem.c against the PQClean reference
 * implementation of FIPS 203, byte for byte (mlkem768_golden.h).  The second
 * half checks properties the reference need not be asked about: that the KEM
 * round-trips at all, that implicit rejection yields a different secret
 * rather than an error, that Encaps is bound to its public key, and that the
 * caller-owned workspace carries no state between operations.
 *
 * This file is the reason linux/pool_mlkem.c exists as a separate
 * translation unit.  The arithmetic used to live inside linux/pool_pqc.c,
 * which reaches for the crypto API and an allocator, so nothing could execute
 * it off-kernel and its only test was a grep over its own source.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pool_mlkem.h"
#include "mlkem768_golden.h"

static int failures;
static int checks;

/*
 * CHECK reports on stdout rather than stderr so that the per-suite lines
 * below interleave with the failures that caused them in one ordered stream.
 * tests/steps/mlkem_unit_steps.go reads that stream.
 */
#define CHECK(cond, what) do { checks++; if (!(cond)) { failures++; \
    printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, what); } } while (0)

/*
 * Run one suite and print `ok <fn>` or `FAIL <fn>`.  tests/steps maps the
 * four steps of kernel_module.feature's round-trip scenario onto individual
 * suites, so a regression names the property it broke instead of only
 * moving a total.
 */
#define RUN(fn) do {                                                      \
	int mlkem_before = failures;                                      \
	fn();                                                             \
	printf("%s %s\n", failures == mlkem_before ? "ok" : "FAIL", #fn); \
} while (0)

/* Decode n bytes of hex into out. Returns 0 on success. */
static int unhex(const char *s, uint8_t *out, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        unsigned v;

        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

/* Compare n bytes of computed output against a reference vector. */
static void eq_hex(const uint8_t *got, const char *hex, int n, const char *what)
{
    uint8_t want[POOL_MLKEM768_SKBYTES];
    int i, bad = -1;

    checks++;
    if (unhex(hex, want, n)) {
        failures++;
        printf("FAIL %s: truncated vector\n", what);
        return;
    }
    for (i = 0; i < n; i++) {
        if (got[i] != want[i]) {
            bad = i;
            break;
        }
    }
    if (bad >= 0) {
        failures++;
        printf("FAIL %s: byte %d is %02x, reference says %02x\n",
               what, bad, got[bad], want[bad]);
    }
}

/*
 * Bit-exact agreement with FIPS 203.  A single differing bit means the
 * transform, a twiddle factor, or a rounding boundary is wrong.
 */
static void test_golden_vectors(void)
{
    struct pool_mlkem768_ws *ws = calloc(1, sizeof(*ws));
    uint8_t kgcoins[POOL_MLKEM768_COINS_KG];
    uint8_t enccoins[POOL_MLKEM768_COINS_ENC];
    uint8_t pk[POOL_MLKEM768_PKBYTES];
    uint8_t sk[POOL_MLKEM768_SKBYTES];
    uint8_t ct[POOL_MLKEM768_CTBYTES];
    uint8_t ss[POOL_MLKEM768_SSBYTES];
    int t;

    CHECK(ws != NULL, "workspace allocates");
    if (!ws)
        return;

    for (t = 0; t < POOL_MLKEM768_NVECTORS; t++) {
        const struct mlkem768_vector *v = &mlkem768_vectors[t];
        char label[64];

        if (unhex(v->kgcoins, kgcoins, sizeof(kgcoins)) ||
            unhex(v->enccoins, enccoins, sizeof(enccoins))) {
            CHECK(0, "vector decodes");
            continue;
        }

        snprintf(label, sizeof(label), "vector %d: keygen", t);
        pool_mlkem768_keygen(pk, sk, kgcoins, ws);
        eq_hex(pk, v->pk, sizeof(pk), label);
        eq_hex(sk, v->sk, sizeof(sk), label);

        snprintf(label, sizeof(label), "vector %d: encaps", t);
        pool_mlkem768_encaps(ct, ss, pk, enccoins, ws);
        eq_hex(ct, v->ct, sizeof(ct), label);
        eq_hex(ss, v->ss, sizeof(ss), label);

        snprintf(label, sizeof(label), "vector %d: decaps", t);
        pool_mlkem768_decaps(ss, ct, sk, ws);
        eq_hex(ss, v->ss, sizeof(ss), label);

        ct[500] ^= 0x01;
        snprintf(label, sizeof(label), "vector %d: implicit reject", t);
        pool_mlkem768_decaps(ss, ct, sk, ws);
        eq_hex(ss, v->ss_reject, sizeof(ss), label);
        ct[500] ^= 0x01;
    }

    free(ws);
}

/*
 * The KEM has to round-trip.  This is the check the file exists for: before
 * the rewrite the decapsulator recovered a matching shared secret in 0 of 25
 * attempts, and no test noticed.
 */
#define SWEEP 64

static void test_round_trip(void)
{
    struct pool_mlkem768_ws *ws = calloc(1, sizeof(*ws));
    uint8_t kgcoins[POOL_MLKEM768_COINS_KG];
    uint8_t enccoins[POOL_MLKEM768_COINS_ENC];
    uint8_t pk[POOL_MLKEM768_PKBYTES];
    uint8_t sk[POOL_MLKEM768_SKBYTES];
    uint8_t ct[POOL_MLKEM768_CTBYTES];
    uint8_t ss_enc[POOL_MLKEM768_SSBYTES];
    uint8_t ss_dec[POOL_MLKEM768_SSBYTES];
    int t, i, mismatches = 0;

    CHECK(ws != NULL, "workspace allocates");
    if (!ws)
        return;

    for (t = 0; t < SWEEP; t++) {
        for (i = 0; i < (int)sizeof(kgcoins); i++)
            kgcoins[i] = (uint8_t)(i * 37 + t * 11 + 3);
        for (i = 0; i < (int)sizeof(enccoins); i++)
            enccoins[i] = (uint8_t)(i * 53 + t * 7 + 29);

        pool_mlkem768_keygen(pk, sk, kgcoins, ws);
        pool_mlkem768_encaps(ct, ss_enc, pk, enccoins, ws);
        pool_mlkem768_decaps(ss_dec, ct, sk, ws);
        if (memcmp(ss_enc, ss_dec, sizeof(ss_enc)) != 0)
            mismatches++;
    }

    CHECK(mismatches == 0, "every generated keypair round-trips");
    free(ws);
}

/*
 * Implicit rejection (FIPS 203 §7.3): a ciphertext that does not re-encrypt
 * to the same value must still produce a secret — a visible failure would
 * tell an attacker which ciphertexts were genuine.
 */
static void test_implicit_rejection(void)
{
    struct pool_mlkem768_ws *ws = calloc(1, sizeof(*ws));
    uint8_t kgcoins[POOL_MLKEM768_COINS_KG] = { 0 };
    uint8_t enccoins[POOL_MLKEM768_COINS_ENC] = { 0 };
    uint8_t pk[POOL_MLKEM768_PKBYTES];
    uint8_t sk[POOL_MLKEM768_SKBYTES];
    uint8_t ct[POOL_MLKEM768_CTBYTES];
    uint8_t good[POOL_MLKEM768_SSBYTES];
    uint8_t bad[POOL_MLKEM768_SSBYTES];
    uint8_t again[POOL_MLKEM768_SSBYTES];
    int i;

    CHECK(ws != NULL, "workspace allocates");
    if (!ws)
        return;

    for (i = 0; i < (int)sizeof(kgcoins); i++)
        kgcoins[i] = (uint8_t)(i + 101);
    pool_mlkem768_keygen(pk, sk, kgcoins, ws);
    pool_mlkem768_encaps(ct, good, pk, enccoins, ws);

    pool_mlkem768_decaps(bad, ct, sk, ws);
    CHECK(memcmp(good, bad, sizeof(good)) == 0, "intact ciphertext recovers the secret");

    ct[7] ^= 0x40;
    pool_mlkem768_decaps(bad, ct, sk, ws);
    CHECK(memcmp(good, bad, sizeof(good)) != 0, "a corrupted ciphertext yields a different secret");

    pool_mlkem768_decaps(again, ct, sk, ws);
    CHECK(memcmp(bad, again, sizeof(bad)) == 0, "implicit rejection is deterministic");

    free(ws);
}

/*
 * Encaps must bind its message to the public key (finding #8).  Feeding the
 * same coins to two different keys has to produce two different
 * ciphertexts; without H(pk) in the G input it would not.
 */
static void test_key_binding(void)
{
    struct pool_mlkem768_ws *ws = calloc(1, sizeof(*ws));
    uint8_t kgcoins[POOL_MLKEM768_COINS_KG];
    uint8_t enccoins[POOL_MLKEM768_COINS_ENC];
    uint8_t pk1[POOL_MLKEM768_PKBYTES], sk1[POOL_MLKEM768_SKBYTES];
    uint8_t pk2[POOL_MLKEM768_PKBYTES], sk2[POOL_MLKEM768_SKBYTES];
    uint8_t ct1[POOL_MLKEM768_CTBYTES], ct2[POOL_MLKEM768_CTBYTES];
    uint8_t ss1[POOL_MLKEM768_SSBYTES], ss2[POOL_MLKEM768_SSBYTES];
    uint8_t recovered1[POOL_MLKEM768_SSBYTES], recovered2[POOL_MLKEM768_SSBYTES];
    int i;

    CHECK(ws != NULL, "workspace allocates");
    if (!ws)
        return;

    for (i = 0; i < (int)sizeof(enccoins); i++)
        enccoins[i] = (uint8_t)(i * 3 + 7);

    for (i = 0; i < (int)sizeof(kgcoins); i++)
        kgcoins[i] = (uint8_t)(i * 5 + 1);
    pool_mlkem768_keygen(pk1, sk1, kgcoins, ws);
    pool_mlkem768_encaps(ct1, ss1, pk1, enccoins, ws);

    for (i = 0; i < (int)sizeof(kgcoins); i++)
        kgcoins[i] = (uint8_t)(i * 5 + 2);
    pool_mlkem768_keygen(pk2, sk2, kgcoins, ws);
    pool_mlkem768_encaps(ct2, ss2, pk2, enccoins, ws);

    CHECK(memcmp(pk1, pk2, sizeof(pk1)) != 0, "different coins give different keys");
    CHECK(memcmp(ct1, ct2, sizeof(ct1)) != 0, "the same coins against different keys give different ciphertexts");
    CHECK(memcmp(ss1, ss2, sizeof(ss1)) != 0, "and different shared secrets");

    /* Each key must still decrypt its own ciphertext.  The results go to
     * separate buffers because ss1 and ss2 are both still needed. */
    pool_mlkem768_decaps(recovered1, ct1, sk1, ws);
    CHECK(memcmp(ss1, recovered1, sizeof(recovered1)) == 0,
          "key 1 recovers secret 1 from ciphertext 1");
    pool_mlkem768_decaps(recovered2, ct2, sk2, ws);
    CHECK(memcmp(ss2, recovered2, sizeof(recovered2)) == 0,
          "key 2 recovers secret 2 from ciphertext 2");

    free(ws);
}

/*
 * The workspace belongs to the caller and is reused.  A coefficient left
 * behind by a previous operation would surface here instead of as a
 * mysterious mismatch much later.
 */
static void test_workspace_is_reusable(void)
{
    struct pool_mlkem768_ws *ws = calloc(1, sizeof(*ws));
    struct pool_mlkem768_ws *fresh = calloc(1, sizeof(*fresh));
    uint8_t kgcoins[POOL_MLKEM768_COINS_KG];
    uint8_t enccoins[POOL_MLKEM768_COINS_ENC];
    uint8_t pk_a[POOL_MLKEM768_PKBYTES], sk_a[POOL_MLKEM768_SKBYTES];
    uint8_t ct_a[POOL_MLKEM768_CTBYTES], ss_a[POOL_MLKEM768_SSBYTES];
    uint8_t pk_b[POOL_MLKEM768_PKBYTES], sk_b[POOL_MLKEM768_SKBYTES];
    uint8_t ct_b[POOL_MLKEM768_CTBYTES], ss_b[POOL_MLKEM768_SSBYTES];
    int i;

    CHECK(ws != NULL && fresh != NULL, "workspaces allocate");
    if (!ws || !fresh)
        return;

    memset(ws, 0, sizeof(*ws));
    memset(fresh, 0, sizeof(*fresh));

    for (i = 0; i < (int)sizeof(kgcoins); i++)
        kgcoins[i] = (uint8_t)(i * 13 + 200);
    for (i = 0; i < (int)sizeof(enccoins); i++)
        enccoins[i] = (uint8_t)(i * 29 + 40);

    /* Poison the reused workspace first, so staleness cannot hide. */
    memset(ws, 0xA5, sizeof(*ws));

    pool_mlkem768_keygen(pk_a, sk_a, kgcoins, ws);
    pool_mlkem768_encaps(ct_a, ss_a, pk_a, enccoins, ws);

    /* Interleave an unrelated operation on the same workspace. */
    pool_mlkem768_decaps(ss_b, ct_b, sk_b, ws);

    pool_mlkem768_keygen(pk_b, sk_b, kgcoins, ws);
    pool_mlkem768_encaps(ct_b, ss_b, pk_b, enccoins, ws);

    CHECK(memcmp(pk_a, pk_b, sizeof(pk_a)) == 0, "keygen repeats on a reused workspace");
    CHECK(memcmp(sk_a, sk_b, sizeof(sk_a)) == 0, "the secret key repeats too");
    CHECK(memcmp(ct_a, ct_b, sizeof(ct_a)) == 0, "encaps repeats on a reused workspace");
    CHECK(memcmp(ss_a, ss_b, sizeof(ss_a)) == 0, "and yields the same secret");

    /* Same again against a virgin workspace, to be sure the reuse is safe. */
    pool_mlkem768_keygen(pk_b, sk_b, kgcoins, fresh);
    pool_mlkem768_encaps(ct_b, ss_b, pk_b, enccoins, fresh);
    CHECK(memcmp(ct_a, ct_b, sizeof(ct_a)) == 0, "a fresh workspace agrees with a reused one");

    free(ws);
    free(fresh);
}

int main(void)
{
    RUN(test_golden_vectors);
    RUN(test_round_trip);
    RUN(test_implicit_rejection);
    RUN(test_key_binding);
    RUN(test_workspace_is_reusable);

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}