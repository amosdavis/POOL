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

/* ---- platform hooks for userspace ---- */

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

    v[0].base = ikm;
    v[0].len = ikm_len;
    pool_hs2_hmac(salt, 32, v, 1, prk);
    v[0].base = info;
    v[0].len = strlen(info);
    v[1].base = &one;
    v[1].len = 1;
    return pool_hs2_hmac(prk, 32, v, 2, out);
}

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
                       V_HS_DIFFICULTY, V_HS_EPOCH, ip, th0) == 0 &&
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
    CHECK(pool_hs2_master(th2, es, ss, ee, se, master) == 0 && eqhex(master, 32, V_HS_MASTER), "master");
    CHECK(pool_hs2_confirm(th2, master, k) == 0 && eqhex(k, 32, V_HS_CONFIRM), "confirm");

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
    len = pool_hs2_chal_build(buf, sizeof(buf), &mc);
    CHECK(len == POOL_HS2_CHAL_FIXED + 424 && eqhex(buf, len, V_HS_CHALLENGE), "CHALLENGE builds");
    memset(&mc, 0, sizeof(mc));
    CHECK(pool_hs2_chal_parse(buf, len, &mc) == 0 && mc.kel_total == kel_len &&
          mc.chunk_len == 424 && memcmp(mc.chunk, kel, 424) == 0, "CHALLENGE parses");
    CHECK(pool_hs2_chal_parse(buf, len - 1, &mc) != 0, "CHALLENGE chunk length checked");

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
    len = pool_hs2_resp_build(buf, sizeof(buf), &mr);
    CHECK(len == POOL_HS2_RESP_BASE && eqhex(buf, len, V_HS_RESPONSE), "RESPONSE builds");
    memset(&mr, 0, sizeof(mr));
    CHECK(pool_hs2_resp_parse(buf, len, &mr) == 0 && mr.nonce == V_HS_NONCE &&
          mr.ts == V_HS_TS && memcmp(mr.proof, proof, 32) == 0, "RESPONSE parses");
    CHECK(pool_hs2_resp_parse(buf, len + 4, &mr) != 0, "ephemeral RESPONSE has no identity tail");

    /* Node-client RESPONSE round trip */
    memcpy(mr.addr_c, addr_s, 32);
    mr.cert_sn = 2;
    memcpy(mr.cert_sig, cert, 64);
    mr.kel = kel;
    mr.kel_len = (uint16_t)kel_len;
    len = pool_hs2_resp_build(buf, sizeof(buf), &mr);
    CHECK(len == POOL_HS2_RESP_ID_FIXED + kel_len, "node RESPONSE length");
    memset(&mr, 0, sizeof(mr));
    CHECK(pool_hs2_resp_parse(buf, len, &mr) == 0 && mr.kel_len == kel_len &&
          memcmp(mr.kel, kel, kel_len) == 0 && mr.cert_sn == 2, "node RESPONSE parses");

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
    test_kel();
    test_cert_and_addr();
    test_hs2();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
