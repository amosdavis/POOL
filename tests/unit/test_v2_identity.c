/*
 * test_v2_identity.c - userspace checks for the POOL v2 identity and
 * handshake code in common/ (pool_ed25519.c, pool_ident.c, pool_hs2.c)
 * against tests/vectors/hs2_vectors.h, which node:crypto generated.
 *
 *   make -C tests/unit check
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pool_integrity.h"     /* userspace SHA-256 */
#include "pool_ed25519.h"
#include "pool_ident.h"
#include "pool_hs2.h"
#include "../vectors/hs2_vectors.h"

static int failures;
static int checks;

#define CHECK(cond, what) do { checks++; if (!(cond)) { failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, what); } } while (0)

/* ---- platform hooks ---- */
/* pool_ident_sha256 / pool_hs2_hmac / pool_hs2_hkdf come from
 * platform_hooks.c, which is linked into every test in this directory. They
 * used to be a private copy here, which left the two tests that also reach
 * pool_hs2.c / pool_ident.c failing to link. */

/* ---- helpers ---- */

static size_t unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = strlen(s) / 2, i;

    if (n > cap) {
        fprintf(stderr, "vector too long\n");
        exit(2);
    }
    for (i = 0; i < n; i++) {
        unsigned int b;
        sscanf(s + 2 * i, "%2x", &b);
        out[i] = (uint8_t)b;
    }
    return n;
}

static int eqhex(const uint8_t *p, size_t n, const char *s)
{
    static uint8_t buf[POOL_KEL_MAX_LEN];
    size_t m = unhex(s, buf, sizeof(buf));

    return m == n && memcmp(p, buf, n) == 0;
}

/* ---- Ed25519 ---- */

static void test_ed25519_rfc(const char *seed_h, const char *pk_h,
                             const char *msg_h, const char *sig_h)
{
    uint8_t seed[32], pk[32], sk[64], msg[8], sig[64], bad[64];
    size_t mlen;
    int i, carry;
    static const uint8_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 };

    unhex(seed_h, seed, 32);
    mlen = unhex(msg_h, msg, sizeof(msg));
    pool_ed25519_keypair(seed, pk, sk);
    CHECK(eqhex(pk, 32, pk_h), "RFC 8032 public key");
    CHECK(pool_ed25519_sign(sk, msg, mlen, sig) == 0, "sign");
    CHECK(eqhex(sig, 64, sig_h), "RFC 8032 signature");
    CHECK(pool_ed25519_verify(pk, msg, mlen, sig) == 0, "verify");

    memcpy(bad, sig, 64);
    bad[10] ^= 1;
    CHECK(pool_ed25519_verify(pk, msg, mlen, bad) != 0, "flipped R rejected");
    memcpy(bad, sig, 64);
    bad[40] ^= 1;
    CHECK(pool_ed25519_verify(pk, msg, mlen, bad) != 0, "flipped S rejected");

    /* S + L is the same scalar mod L but non-canonical: must be rejected */
    memcpy(bad, sig, 64);
    carry = 0;
    for (i = 0; i < 32; i++) {
        int t = bad[32 + i] + L[i] + carry;
        bad[32 + i] = (uint8_t)t;
        carry = t >> 8;
    }
    CHECK(pool_ed25519_verify(pk, msg, mlen, bad) != 0, "non-canonical S rejected");
}

/* Small-order keys must not verify: [8]A == identity means A is in
 * the cofactor-8 subgroup, and a signature against one leaks nothing
 * about the signer's secret. The three encodings below are torsion
 * points: the identity (y=1, x=0), the order-2 point (y=0), and the
 * order-2 point (x=0, y=-1). */
static void test_ed25519_small_order(void)
{
    static const uint8_t msg[] = "POOL small-order key check";
    static const uint8_t sig[64] = { 0 };
    uint8_t identity[32] = { 1 };
    uint8_t order2[32] = { 0 };
    uint8_t neg_one[32] = {
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
    };

    CHECK(pool_ed25519_verify(identity, msg, sizeof(msg) - 1, sig) != 0,
          "identity key rejected");
    CHECK(pool_ed25519_verify(order2, msg, sizeof(msg) - 1, sig) != 0,
          "order-2 (all-zero) key rejected");
    CHECK(pool_ed25519_verify(neg_one, msg, sizeof(msg) - 1, sig) != 0,
          "order-2 (y=-1) key rejected");
}

/* ---- identity ---- */

static uint8_t kel[POOL_KEL_MAX_LEN];
static size_t kel_len;

static void keypair_from(const char *seed_h, uint8_t pk[32], uint8_t sk[64])
{
    uint8_t seed[32];

    unhex(seed_h, seed, 32);
    pool_ed25519_keypair(seed, pk, sk);
}

static void test_kel(void)
{
    struct pool_kel_state st, st1;
    uint8_t pk0[32], sk0[64], pk1[32], sk1[64], pk2[32], sk2[64], pk3[32], sk3[64];
    uint8_t ev[POOL_KEL_EVENT_LEN], mod[16], tmp[POOL_KEL_MAX_LEN];
    static const int spots[] = { 0, 1, 2, 3, 4, 11, 12, 43, 44, 75, 76, 107,
                                 108, 116, 124, 139, 140, 147, 148, 200, 211 };
    size_t e, i;

    kel_len = unhex(V_KEL, kel, sizeof(kel));
    CHECK(kel_len == 3 * POOL_KEL_EVENT_LEN, "vector KEL has three events");
    CHECK(pool_kel_verify(kel, kel_len, &st) == 0, "vector KEL verifies");
    CHECK(eqhex(st.aid, 32, V_AID), "AID");
    CHECK(eqhex(st.addr, 32, V_ADDR), "address");
    CHECK(eqhex(st.tip, 32, V_TIP), "tip digest");
    CHECK(eqhex(st.next, 32, V_NEXT), "next commitment");
    CHECK(st.sn == 2 && st.sec == V_SEC, "sn and sec");
    CHECK(st.org == V_ORG && st.segment == V_SEGMENT, "org and segment");
    CHECK(pool_addr_check(st.addr) == 0, "address well formed");

    /* Our builders make the same bytes as node:crypto (Ed25519 is deterministic) */
    keypair_from(V_SEED_K0, pk0, sk0);
    keypair_from(V_SEED_K1, pk1, sk1);
    keypair_from(V_SEED_K2, pk2, sk2);
    keypair_from(V_SEED_K3, pk3, sk3);
    unhex(V_MODIFIER, mod, 16);
    CHECK(pool_kel_make_icp(ev, sk0, pk1, V_SEC, V_ORG, V_SEGMENT, mod) == 0, "make icp");
    CHECK(memcmp(ev, kel, POOL_KEL_EVENT_LEN) == 0, "icp bytes match node:crypto");
    CHECK(pool_kel_verify(kel, POOL_KEL_EVENT_LEN, &st1) == 0, "inception alone verifies");
    CHECK(pool_kel_make_rot(ev, &st1, sk1, pk2) == 0, "make rot 1");
    CHECK(memcmp(ev, kel + POOL_KEL_EVENT_LEN, POOL_KEL_EVENT_LEN) == 0, "rot 1 bytes match");
    CHECK(pool_kel_make_rot(ev, &st1, sk2, pk3) != 0, "rotation to an uncommitted key refused");

    /* A shorter prefix is an older, still valid log (peers refuse it by sn) */
    CHECK(pool_kel_verify(kel, 2 * POOL_KEL_EVENT_LEN, &st1) == 0 && st1.sn == 1, "prefix verifies at sn 1");
    CHECK(memcmp(st1.addr, st.addr, 32) == 0, "same address after rotation");

    for (e = 0; e < 3; e++) {
        for (i = 0; i < sizeof(spots) / sizeof(spots[0]); i++) {
            memcpy(tmp, kel, kel_len);
            tmp[e * POOL_KEL_EVENT_LEN + spots[i]] ^= 0x01;
            if (pool_kel_verify(tmp, kel_len, &st1) == 0) {
                fprintf(stderr, "event %u byte %d\n", (unsigned)e, spots[i]);
                CHECK(0, "tampered KEL rejected");
            } else {
                checks++;
            }
        }
    }

    memcpy(tmp, kel, POOL_KEL_EVENT_LEN);
    memcpy(tmp + POOL_KEL_EVENT_LEN, kel + 2 * POOL_KEL_EVENT_LEN, POOL_KEL_EVENT_LEN);
    memcpy(tmp + 2 * POOL_KEL_EVENT_LEN, kel + POOL_KEL_EVENT_LEN, POOL_KEL_EVENT_LEN);
    CHECK(pool_kel_verify(tmp, kel_len, &st1) != 0, "reordered rotations rejected");
    memcpy(tmp, kel + POOL_KEL_EVENT_LEN, POOL_KEL_EVENT_LEN);
    CHECK(pool_kel_verify(tmp, POOL_KEL_EVENT_LEN, &st1) != 0, "log must start with inception");
    CHECK(pool_kel_verify(kel, kel_len - 1, &st1) != 0, "partial event rejected");
    CHECK(pool_kel_verify(kel, 0, &st1) != 0, "empty log rejected");
}

/* MISC-11: the producer's bound and the verifier's bound must be the same
 * bound, or a log is accepted at full length that pool_kel_make_rot() could
 * not have written. Rotate a synthetic key chain to the producer's limit and
 * prove the verifier accepts exactly that log — and refuses the next event. */
static void test_kel_bounds(void)
{
    struct pool_kel_state st;
    static uint8_t log[POOL_KEL_MAX_LEN + POOL_KEL_EVENT_LEN];
    uint8_t ev[POOL_KEL_EVENT_LEN], mod[16];
    static uint8_t sk[POOL_KEL_MAX_EVENTS + 4][64];
    static uint8_t pk[POOL_KEL_MAX_EVENTS + 4][32];
    size_t len = POOL_KEL_EVENT_LEN;
    uint64_t i;
    int r;

    for (i = 0; i < POOL_KEL_MAX_EVENTS + 4; i++) {
        uint8_t seed[32];

        memset(seed, (uint8_t)(i + 1), sizeof(seed));
        pool_ed25519_keypair(seed, pk[i], sk[i]);
    }
    memset(mod, 0x5A, sizeof(mod));

    CHECK(pool_kel_make_icp(ev, sk[0], pk[1], 0, 0, 0, mod) == 0,
          "bounds: make icp");
    memcpy(log, ev, POOL_KEL_EVENT_LEN);
    CHECK(pool_kel_verify(log, len, &st) == 0, "bounds: inception verifies");

    /* Each rotation carries the key the log committed to and commits the one
     * after it, so the chain is k_0, H(k_0), H(k_1), ... — rotation i is made
     * with sk[i + 1] and commits pk[i + 2]. pool_kel_make_rot() leaves st at
     * the event it wrote, so re-verify the log after every append to advance
     * st to the next commitment. */
    for (i = 0; i < POOL_KEL_MAX_EVENTS + 4; i++) {
        r = pool_kel_make_rot(ev, &st, sk[i + 1], pk[i + 2]);
        if (r != 0)
            break;
        memcpy(log + len, ev, POOL_KEL_EVENT_LEN);
        len += POOL_KEL_EVENT_LEN;
        if (pool_kel_verify(log, len, &st) != 0) {
            CHECK(0, "bounds: a log the producer wrote must verify");
            break;
        }
    }

    /* MISC-11: both sides must stop at the same event. The producer refuses
     * serial POOL_KEL_MAX_EVENTS, so the full-length log is exactly
     * POOL_KEL_MAX_EVENTS events (serials 0 .. POOL_KEL_MAX_EVENTS-1) and
     * pool_kel_verify() — which rejects `count > POOL_KEL_MAX_EVENTS` —
     * accepts it at full length and nothing beyond. */
    CHECK(len / POOL_KEL_EVENT_LEN == POOL_KEL_MAX_EVENTS,
          "bounds: producer and verifier stop at the same event count");
    CHECK(len == POOL_KEL_MAX_LEN,
          "bounds: the full-length log fills POOL_KEL_MAX_LEN exactly");
    CHECK(pool_kel_verify(log, len, &st) == 0,
          "bounds: the full-length log verifies");
    CHECK(st.sn == POOL_KEL_MAX_EVENTS - 1,
          "bounds: full-length log reports the last serial");
    CHECK(pool_kel_verify(log, len + POOL_KEL_EVENT_LEN, &st) != 0,
          "bounds: one event past the maximum is refused");
    CHECK(pool_kel_make_rot(ev, &st, sk[POOL_KEL_MAX_EVENTS + 1],
                            pk[POOL_KEL_MAX_EVENTS + 2]) != 0,
          "bounds: the producer refuses to extend a full-length log");
}

static void test_cert_and_addr(void)
{
    struct pool_kel_state st, st1;
    uint8_t hs[32], sig[64], pk2[32], sk2[64], a[32], c[32];

    pool_kel_verify(kel, kel_len, &st);
    unhex(V_HS_PUB, hs, 32);
    unhex(V_CERT_SIG, sig, 64);
    CHECK(pool_hscert_verify(&st, 2, hs, sig) == 0, "certificate verifies");
    CHECK(pool_hscert_verify(&st, 1, hs, sig) != 0, "certificate sn must be the tip");
    hs[0] ^= 1;
    CHECK(pool_hscert_verify(&st, 2, hs, sig) != 0, "certificate bound to the handshake key");
    hs[0] ^= 1;
    pool_kel_verify(kel, 2 * POOL_KEL_EVENT_LEN, &st1);
    CHECK(pool_hscert_verify(&st1, 1, hs, sig) != 0, "certificate from a later key fails on an old log");

    keypair_from(V_SEED_K2, pk2, sk2);
    CHECK(pool_hscert_sign(sk2, st.aid, 2, hs, sig) == 0 && eqhex(sig, 64, V_CERT_SIG),
          "certificate bytes match node:crypto");

    unhex(V_HS_C, c, 32);
    CHECK(pool_addr_ephemeral(c, a) == 0 && eqhex(a, 32, V_HS_ADDR_C), "ephemeral address");
    CHECK(pool_addr_check(a) == 0, "ephemeral address well formed");
    a[31] ^= 1;
    CHECK(pool_addr_check(a) != 0, "CRC mismatch rejected");
    a[31] ^= 1;
    a[4] = 1;
    a[31] = 0;
    CHECK(pool_addr_check(a) != 0, "ephemeral address with org rejected");
    CHECK(pool_ident_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u, "CRC-32 check value");
}

/* ---- handshake ---- */

static void test_hs2(void)
{
    uint8_t secret[32], ip[16], e_c[32], c[32], addr_c[32], s[32], addr_s[32];
    uint8_t cert[64], seed[32], th0[32], es[32], k[32], th1[32], ss[32];
    uint8_t proof[32], e_s[32], sid[16], th2[32], ee[32], se[32], master[32];
    uint8_t th0_v3[32], master_v3[32], kem_ss[POOL_MLKEM768_SSBYTES];
    uint8_t kem_pk[POOL_MLKEM768_PKBYTES], kem_ct[POOL_MLKEM768_CTBYTES];
    uint8_t buf[2048], init[POOL_HS2_INIT_MIN];
    struct pool_hs2_init mi;
    struct pool_hs2_chal mc;
    struct pool_hs2_resp mr;
    uint64_t n;
    size_t len;
    int all_fail = 1;

    unhex(V_HS_SECRET, secret, 32);
    unhex(V_HS_CLIENT_IP, ip, 16);
    unhex(V_HS_E_C, e_c, 32);
    unhex(V_HS_C, c, 32);
    unhex(V_HS_ADDR_C, addr_c, 32);
    unhex(V_HS_PUB, s, 32);
    unhex(V_ADDR, addr_s, 32);
    unhex(V_CERT_SIG, cert, 64);
    unhex(V_HS_ES, es, 32);
    unhex(V_HS_SS, ss, 32);
    unhex(V_HS_EE, ee, 32);
    unhex(V_HS_SE, se, 32);
    unhex(V_HS_E_S, e_s, 32);
    unhex(V_HS_SESSION_ID, sid, 16);

    CHECK(pool_hs2_seed(secret, ip, V_HS_TS, e_c, c, addr_c, V_HS_DIFFICULTY,
                        V_HS_EPOCH, seed) == 0 && eqhex(seed, 32, V_HS_SEED), "seed");
    CHECK(pool_hs2_th0(e_c, c, addr_c, V_HS_TS, s, addr_s, 2, cert,
                       V_HS_DIFFICULTY, V_HS_EPOCH, ip, NULL, th0) == 0 &&
          eqhex(th0, 32, V_HS_TH0), "th0");
    CHECK(pool_hs2_seal_key(th0, es, k) == 0 && eqhex(k, 32, V_HS_K_SEAL), "seal key");
    CHECK(pool_hs2_puzzle_ok(seed, V_HS_NONCE, V_HS_DIFFICULTY), "puzzle solution");
    for (n = 0; n < V_HS_NONCE; n++)
        if (pool_hs2_puzzle_ok(seed, n, V_HS_DIFFICULTY))
            all_fail = 0;
    CHECK(all_fail, "no smaller nonce solves the puzzle");
    CHECK(!pool_hs2_puzzle_ok(seed, V_HS_NONCE, 15), "difficulty below 16 refused");
    CHECK(!pool_hs2_puzzle_ok(seed, V_HS_NONCE, 25), "difficulty above 24 refused");
    CHECK(pool_hs2_th1(th0, seed, V_HS_NONCE, th1) == 0 && eqhex(th1, 32, V_HS_TH1), "th1");
    CHECK(pool_hs2_client_proof(th1, es, ss, proof) == 0 && eqhex(proof, 32, V_HS_PROOF), "client proof");
    CHECK(pool_hs2_th2(th1, proof, e_s, sid, th2) == 0 && eqhex(th2, 32, V_HS_TH2), "th2");
    CHECK(pool_hs2_master(th2, es, ss, ee, se, NULL, master) == 0 &&
          eqhex(master, 32, V_HS_MASTER), "master");
    CHECK(pool_hs2_confirm(th2, master, k) == 0 && eqhex(k, 32, V_HS_CONFIRM), "confirm");

    /*
     * v3: the KEM key is bound into th0 and the KEM secret into the master
     * derivation.  The KEM values themselves are derived, not encapsulated
     * (node:crypto has no KEM), but they are published, so these are real
     * vectors: an edit to the v3 layout or the v3 key schedule changes them.
     */
    unhex(V_HS_KEM_PK, kem_pk, POOL_MLKEM768_PKBYTES);
    unhex(V_HS_KEM_CT, kem_ct, POOL_MLKEM768_CTBYTES);
    unhex(V_HS_KEM_SS, kem_ss, POOL_MLKEM768_SSBYTES);

    CHECK(pool_hs2_th0(e_c, c, addr_c, V_HS_TS, s, addr_s, 2, cert,
                       V_HS_DIFFICULTY, V_HS_EPOCH, ip, kem_pk,
                       th0_v3) == 0 &&
          eqhex(th0_v3, 32, V_HS_TH0_V3), "v3 th0");
    CHECK(pool_hs2_th0(e_c, c, addr_c, V_HS_TS, s, addr_s, 2, cert,
                       V_HS_DIFFICULTY, V_HS_EPOCH, ip, NULL,
                       th0) == 0 && !eqhex(th0, 32, V_HS_TH0_V3),
          "v3 th0 is not the v2 th0");
    kem_pk[0] ^= 0xFF;
    CHECK(pool_hs2_th0(e_c, c, addr_c, V_HS_TS, s, addr_s, 2, cert,
                       V_HS_DIFFICULTY, V_HS_EPOCH, ip, kem_pk,
                       th0_v3) == 0 && memcmp(th0_v3, th0, 32) != 0,
          "a different kem_pk gives a different th0");
    kem_pk[0] ^= 0xFF;

    CHECK(pool_hs2_master(th2, es, ss, ee, se, kem_ss, master_v3) == 0 &&
          eqhex(master_v3, 32, V_HS_MASTER_V3), "v3 master");
    CHECK(memcmp(master, master_v3, 32) != 0, "kem_ss actually reaches master");
    CHECK(pool_hs2_master(th2, es, ss, ee, se, kem_ss, master) == 0 &&
          !memcmp(master, master_v3, 32), "master is a function");
    memset(k, 0, sizeof(k));
    CHECK(pool_hs2_confirm(th2, master_v3, k) == 0 && !eqhex(k, 32, V_HS_CONFIRM),
          "confirm follows master");

    /* INIT */
    len = unhex(V_HS_INIT, buf, sizeof(buf));
    CHECK(pool_hs2_init_parse(buf, len, &mi) == 0, "INIT parses");
    CHECK(memcmp(mi.e_c, e_c, 32) == 0 && memcmp(mi.addr_c, addr_c, 32) == 0 &&
          mi.kel_offset == 0, "INIT fields");
    CHECK(pool_hs2_init_build(init, sizeof(init), &mi) == 0 && memcmp(init, buf, len) == 0, "INIT builds");
    buf[200] = 1;
    CHECK(pool_hs2_init_parse(buf, len, &mi) != 0, "INIT padding must be zero");
    CHECK(pool_hs2_init_parse(buf, POOL_HS2_INIT_MIN - 1, &mi) != 0, "short INIT refused");

    /* CHALLENGE */
    memset(&mc, 0, sizeof(mc));
    memcpy(mc.s, s, 32);
    memcpy(mc.addr_s, addr_s, 32);
    mc.cert_sn = 2;
    memcpy(mc.cert_sig, cert, 64);
    mc.difficulty = V_HS_DIFFICULTY;
    mc.epoch = V_HS_EPOCH;
    memcpy(mc.client_ip, ip, 16);
    unhex(V_HS_SEALED, mc.sealed, POOL_HS2_SEALED_LEN);
    mc.kel_total = (uint32_t)kel_len;
    mc.kel_offset = 0;
    mc.chunk_len = 2 * POOL_KEL_EVENT_LEN;
    mc.chunk = kel;
    len = pool_hs2_chal_build(POOL_VERSION, buf, sizeof(buf), &mc);
    CHECK(len == POOL_HS2_CHAL_FIXED + 424 && eqhex(buf, len, V_HS_CHALLENGE), "CHALLENGE builds");
    memset(&mc, 0, sizeof(mc));
    CHECK(pool_hs2_chal_parse(POOL_VERSION, buf, len, &mc) == 0 && mc.kel_total == kel_len &&
          mc.chunk_len == 424 && memcmp(mc.chunk, kel, 424) == 0, "CHALLENGE parses");
    CHECK(pool_hs2_chal_parse(POOL_VERSION, buf, len - 1, &mc) != 0, "CHALLENGE chunk length checked");
    CHECK(pool_hs2_chal_parse(POOL_VERSION, buf, len, &mc) == 0 && mc.kem_pk == NULL,
          "a v2 CHALLENGE carries no KEM key");
    /* Unknown versions are not v2: they are refused, not parsed as the
     * v2 layout (is_pq() is false for them). */
    CHECK(pool_hs2_chal_parse(2, buf, len, &mc) != 0, "unknown version 2 CHALLENGE refused");
    CHECK(pool_hs2_chal_parse(0, buf, len, &mc) != 0, "version 0 CHALLENGE refused");
    CHECK(pool_hs2_chal_parse(5, buf, len, &mc) != 0, "future version CHALLENGE refused");

    /* v3 CHALLENGE: the same fields plus the responder's KEM key, and the
     * KEL chunk still last, so a v3 message read as v2 fails its length
     * check rather than misreading the key as a chunk.
     *
     * The v2 build is kept aside first: what the v3 layout owes the v2 one
     * is that every byte before the insertion point is unchanged, and that
     * is only checkable against a copy.  The chunk is `kel` rather than a
     * pointer into buf because the builder writes the key into buf before
     * it copies the chunk, and a chunk pointing into buf would then be
     * read back after being overwritten. */
    memcpy(init, buf, POOL_HS2_CHAL_FIXED);
    memset(&mc, 0, sizeof(mc));
    memcpy(mc.s, s, 32);
    memcpy(mc.addr_s, addr_s, 32);
    mc.cert_sn = 2;
    memcpy(mc.cert_sig, cert, 64);
    mc.difficulty = V_HS_DIFFICULTY;
    mc.epoch = V_HS_EPOCH;
    memcpy(mc.client_ip, ip, 16);
    memcpy(mc.sealed, buf + 160, POOL_HS2_SEALED_LEN);
    mc.kel_total = (uint32_t)kel_len;
    mc.kel_offset = 0;
    mc.chunk_len = 2 * POOL_KEL_EVENT_LEN;
    mc.chunk = kel;
    mc.kem_pk = kem_pk;
    len = pool_hs2_chal_build(POOL_VERSION_PQC, buf, sizeof(buf), &mc);
    CHECK(len == POOL_HS2_CHAL_FIXED_V3 + 424, "v3 CHALLENGE length");
    CHECK(eqhex(buf, len, V_HS_CHALLENGE_V3), "v3 CHALLENGE matches the vector");
    CHECK(memcmp(buf + POOL_HS2_CHAL_FIXED, kem_pk, POOL_MLKEM768_PKBYTES) == 0,
          "v3 CHALLENGE carries the KEM key");
    CHECK(memcmp(buf, init, POOL_HS2_CHAL_FIXED) == 0,
          "the KEM key does not disturb the v2 prefix");
    memset(&mc, 0, sizeof(mc));
    CHECK(pool_hs2_chal_parse(POOL_VERSION_PQC, buf, len, &mc) == 0 &&
          mc.kel_total == kel_len && mc.chunk_len == 424 &&
          memcmp(mc.chunk, kel, 424) == 0 &&
          mc.kem_pk == buf + POOL_HS2_CHAL_FIXED,
          "v3 CHALLENGE parses");
    CHECK(pool_hs2_chal_parse(POOL_VERSION_PQC, buf, len - 1, &mc) != 0,
          "v3 CHALLENGE chunk length checked");
    CHECK(pool_hs2_chal_parse(POOL_VERSION, buf, len, &mc) != 0,
          "a v3 CHALLENGE is not a v2 CHALLENGE");
    mc.kem_pk = NULL;
    CHECK(pool_hs2_chal_build(POOL_VERSION_PQC, buf, sizeof(buf), &mc) == 0,
          "a v3 CHALLENGE with no KEM key is refused");

    /* RESPONSE (ephemeral client) and ACK */
    memset(&mr, 0, sizeof(mr));
    memcpy(mr.e_c, e_c, 32);
    memcpy(mr.c, c, 32);
    memcpy(mr.addr_c, addr_c, 32);
    mr.ts = V_HS_TS;
    mr.epoch = V_HS_EPOCH;
    mr.difficulty = V_HS_DIFFICULTY;
    mr.nonce = V_HS_NONCE;
    memcpy(mr.proof, proof, 32);
    len = pool_hs2_resp_build(POOL_VERSION, buf, sizeof(buf), &mr);
    CHECK(len == POOL_HS2_RESP_BASE && eqhex(buf, len, V_HS_RESPONSE), "RESPONSE builds");
    memset(&mr, 0, sizeof(mr));
    CHECK(pool_hs2_resp_parse(POOL_VERSION, buf, len, &mr) == 0 && mr.nonce == V_HS_NONCE &&
          mr.ts == V_HS_TS && memcmp(mr.proof, proof, 32) == 0, "RESPONSE parses");
    CHECK(pool_hs2_resp_parse(POOL_VERSION, buf, len + 4, &mr) != 0, "ephemeral RESPONSE has no identity tail");
    CHECK(pool_hs2_resp_parse(2, buf, len, &mr) != 0, "unknown version 2 RESPONSE refused");
    CHECK(pool_hs2_resp_parse(0, buf, len, &mr) != 0, "version 0 RESPONSE refused");

    /* v3 RESPONSE: the ciphertext goes in after the proof and before the
     * node identity block, which shifts that whole block by 1088.  As with
     * the CHALLENGE, the v2 build is kept aside to prove the shift is the
     * only difference. */
    memcpy(init, buf, POOL_HS2_RESP_BASE);
    mr.kem_ct = kem_ct;
    len = pool_hs2_resp_build(POOL_VERSION_PQC, buf, sizeof(buf), &mr);
    CHECK(len == POOL_HS2_RESP_BASE_V3, "v3 ephemeral RESPONSE length");
    CHECK(eqhex(buf, len, V_HS_RESPONSE_V3), "v3 ephemeral RESPONSE matches the vector");
    CHECK(memcmp(buf + POOL_HS2_RESP_BASE, kem_ct, POOL_MLKEM768_CTBYTES) == 0,
          "v3 RESPONSE carries the ciphertext");
    CHECK(memcmp(buf, init, POOL_HS2_RESP_BASE) == 0,
          "the ciphertext does not disturb the pre-proof bytes");
    memset(&mr, 0, sizeof(mr));
    CHECK(pool_hs2_resp_parse(POOL_VERSION_PQC, buf, len, &mr) == 0 &&
          mr.nonce == V_HS_NONCE && mr.kem_ct == buf + POOL_HS2_RESP_BASE &&
          memcmp(mr.kem_ct, kem_ct, POOL_MLKEM768_CTBYTES) == 0,
          "v3 ephemeral RESPONSE parses");
    CHECK(pool_hs2_resp_parse(POOL_VERSION, buf, len, &mr) != 0,
          "a v3 RESPONSE is not a v2 RESPONSE");

    /* Node-client RESPONSE round trip */
    memcpy(mr.addr_c, addr_s, 32);
    mr.cert_sn = 2;
    memcpy(mr.cert_sig, cert, 64);
    mr.kel = kel;
    mr.kel_len = (uint16_t)kel_len;
    len = pool_hs2_resp_build(POOL_VERSION, buf, sizeof(buf), &mr);
    CHECK(len == POOL_HS2_RESP_ID_FIXED + kel_len, "node RESPONSE length");
    memset(&mr, 0, sizeof(mr));
    CHECK(pool_hs2_resp_parse(POOL_VERSION, buf, len, &mr) == 0 && mr.kel_len == kel_len &&
          memcmp(mr.kel, kel, kel_len) == 0 && mr.cert_sn == 2, "node RESPONSE parses");

    /* ... and the same at v3, where the identity tail is 1088 bytes later.
     * mr.kel is reset to the vector rather than left pointing into buf,
     * which the memset at the top of the builder has just overwritten. */
    memset(&mr, 0, sizeof(mr));
    memcpy(mr.e_c, e_c, 32);
    memcpy(mr.c, c, 32);
    memcpy(mr.addr_c, addr_s, 32);
    mr.ts = V_HS_TS;
    mr.epoch = V_HS_EPOCH;
    mr.difficulty = V_HS_DIFFICULTY;
    mr.nonce = V_HS_NONCE;
    memcpy(mr.proof, proof, 32);
    mr.cert_sn = 2;
    memcpy(mr.cert_sig, cert, 64);
    mr.kel = kel;
    mr.kel_len = (uint16_t)kel_len;
    mr.kem_ct = kem_ct;
    len = pool_hs2_resp_build(POOL_VERSION_PQC, buf, sizeof(buf), &mr);
    CHECK(len == POOL_HS2_RESP_ID_FIXED_V3 + kel_len, "v3 node RESPONSE length");
    CHECK(pool_get_be16(buf + POOL_HS2_RESP_ID_FIXED_V3 - 4) == kel_len,
          "the v3 KEL length field sits after the ciphertext");
    memset(&mr, 0, sizeof(mr));
    CHECK(pool_hs2_resp_parse(POOL_VERSION_PQC, buf, len, &mr) == 0 &&
          mr.kel_len == kel_len && memcmp(mr.kel, kel, kel_len) == 0 &&
          mr.cert_sn == 2 && mr.kem_ct == buf + POOL_HS2_RESP_BASE &&
          memcmp(mr.kem_ct, kem_ct, POOL_MLKEM768_CTBYTES) == 0,
          "v3 node RESPONSE parses");
    CHECK(pool_hs2_resp_parse(POOL_VERSION_PQC, buf, len - 1, &mr) != 0,
          "v3 node RESPONSE KEL length checked");

    /* Epochs: current plus 600 s of grace (spec 13.2) */
    CHECK(pool_hs2_epoch_of(600) == 2, "epoch of 600 s");
    CHECK(pool_hs2_epoch_ok(10, 10 * 300 + 5), "current epoch accepted");
    CHECK(pool_hs2_epoch_ok(8, 10 * 300 + 299), "epoch two back accepted");
    CHECK(!pool_hs2_epoch_ok(7, 10 * 300), "epoch three back refused");
    CHECK(!pool_hs2_epoch_ok(11, 10 * 300), "future epoch refused");
}

int main(void)
{
    test_ed25519_rfc(V_RFC0_SEED, V_RFC0_PK, V_RFC0_MSG, V_RFC0_SIG);
    test_ed25519_rfc(V_RFC1_SEED, V_RFC1_PK, V_RFC1_MSG, V_RFC1_SIG);
    test_ed25519_small_order();
    test_kel();
    test_kel_bounds();
    test_cert_and_addr();
    test_hs2();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
