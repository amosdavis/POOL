/*
 * test_v5_vectors.c - POOL v5 traffic-key vectors against the Windows
 * crypto (tests/vectors/gen-v5-vectors.mjs, derived from
 * linux/pool_crypto.c). Test only: never shipped.
 *
 * Checks, per epoch and direction:
 *   - pool_km_epoch_keys gives the vector's key and nonce prefix
 *   - pool_km_seal_packet reproduces the vector's ciphertext byte-for-byte
 *     (the header is the AEAD's associated data)
 *   - pool_km_open_packet opens the vector's packet
 *   - pool_km_open_session_packet refuses a flipped byte, the wrong
 *     direction's key, a replayed packet, and a packet whose RESPONDER
 *     flag was reflected
 *   - pool_km_rekey_secret gives the vector's next epoch, and the next
 *     epoch's keys follow
 *
 * Build (from windows/, as the Makefile does for the engine):
 *   gcc ... -DPOOL_KM_USERMODE -D_WIN32_WINNT=0x0A00 -Idriver \
 *       test_v5_vectors.c pool_win_platform.c driver/pool_km_session.c \
 *       driver/pool_km_crypto.c driver/pool_km_umsock.c driver/pool_km_flow.c \
 *       ../linux/pool_mlkem.c ../common/pool_ed25519.c ../common/pool_ident.c \
 *       ../common/pool_hs2.c ../common/pool_state.c ../common/pool_credit.c \
 *       -static -lbcrypt -lws2_32 -ladvapi32
 */

#include "driver/pool_km_internal.h"
#include "pool_win_crypto.h"
#include "../tests/vectors/v5_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks;
static int g_failures;

#define CHECK(cond, what) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failures++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, what); \
    } \
} while (0)

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;
    for (i = 0; i < out_len; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static int hex_len(const char *hex, size_t *n)
{
    size_t len = strlen(hex);
    if (len % 2 != 0)
        return -1;
    *n = len / 2;
    return 0;
}

static int hex_eq(const char *hex, const uint8_t *buf, size_t len)
{
    uint8_t expect[2048];
    if (len > sizeof(expect) || hex_to_bytes(hex, expect, len) != 0)
        return 0;
    return pool_ct_eq(expect, buf, len);
}

static void check_key(const struct pool_km_traffic_key *k, const char *key_hex,
                      const char *prefix_hex)
{
    CHECK(k->valid == 1, "traffic key valid");
    CHECK(hex_eq(key_hex, k->key, POOL_KEY_SIZE), "key matches vector");
    CHECK(hex_eq(prefix_hex, k->prefix, 4), "nonce prefix matches vector");
}

/* One vector packet, sealed by the given role's tx key and opened by the
 * other role's rx key. The crypto state is built by hand: no handshake. */
struct vec_pkt {
    const char *id;
    const char *header, *cipher, *plaintext;
    uint64_t seq;
    int sender_responder;   /* the sender set POOL_FLAG_RESPONDER */
};

static void make_crypto(POOL_KM_CRYPTO *cs, const uint8_t secret[POOL_KEY_SIZE],
                        uint8_t role)
{
    RtlZeroMemory(cs, sizeof(*cs));
    memcpy(cs->shared_secret, secret, POOL_KEY_SIZE);
    cs->role = role;
    CHECK(pool_km_epoch_keys(secret, role, &cs->tx, &cs->rx_cur.k) == 0,
          "epoch keys derive");
    RtlZeroMemory(&cs->rx_cur.replay, sizeof(cs->rx_cur.replay));
    cs->rx_alt_state = POOL_KM_RXK_NONE;
}

static int decode_sid(uint8_t sid[POOL_SESSION_ID_SIZE])
{
    return hex_to_bytes(V5_SESSION_ID, sid, POOL_SESSION_ID_SIZE) == 0;
}

/* Seal hdr with the given role's tx key and compare against the vector. */
static void check_seal(const struct vec_pkt *p, uint8_t role)
{
    uint8_t secret[POOL_KEY_SIZE], hdr[POOL_HEADER_SIZE], pt[1024];
    uint8_t ct[1024 + POOL_TAG_SIZE];
    uint32_t pt_len = 0, ct_len = 0;
    size_t n;
    uint64_t seq;
    POOL_KM_CRYPTO cs;

    CHECK(hex_to_bytes(V5_SECRET0, secret, sizeof(secret)) == 0,
          "secret0 hex ok");
    CHECK(hex_to_bytes(p->header, hdr, sizeof(hdr)) == 0, "header hex ok");
    if (hex_len(p->plaintext, &n) != 0 || n > sizeof(pt)) {
        CHECK(0, "plaintext hex length");
        return;
    }
    CHECK(hex_to_bytes(p->plaintext, pt, n) == 0, "plaintext hex ok");
    pt_len = (uint32_t)n;
    seq = pool_km_be64(*(const uint64_t *)(hdr + 4));
    CHECK(seq == p->seq, "vector seq matches header");

    make_crypto(&cs, secret, role);
    CHECK(pool_km_seal_packet(&cs, (const struct pool_header *)hdr, pt,
                              pt_len, ct, &ct_len, seq) == 0, "seal ok");
    if (hex_len(p->cipher, &n) != 0 || n > sizeof(ct)) {
        CHECK(0, "cipher hex length");
        RtlSecureZeroMemory(&cs, sizeof(cs));
        return;
    }
    CHECK(ct_len == (uint32_t)n, "seal length");
    CHECK(hex_eq(p->cipher, ct, ct_len), "seal byte-for-byte");
    RtlSecureZeroMemory(&cs, sizeof(cs));
}

static int check_open(const struct vec_pkt *p, uint8_t role)
{
    uint8_t secret[POOL_KEY_SIZE], hdr[POOL_HEADER_SIZE], ct[1024 + POOL_TAG_SIZE];
    uint8_t pt[1024], sid[POOL_SESSION_ID_SIZE];
    uint32_t ct_len = 0, pt_len = 0;
    size_t n;
    int alt = -1, rc;
    POOL_KM_CRYPTO cs;

    CHECK(hex_to_bytes(V5_SECRET0, secret, sizeof(secret)) == 0,
          "secret0 hex ok");
    CHECK(hex_to_bytes(p->header, hdr, sizeof(hdr)) == 0, "header hex ok");
    if (hex_len(p->cipher, &n) != 0 || n > sizeof(ct)) {
        CHECK(0, "cipher hex length");
        return -1;
    }
    CHECK(hex_to_bytes(p->cipher, ct, n) == 0, "cipher hex ok");
    CHECK(decode_sid(sid), "sid hex ok");
    ct_len = (uint32_t)n;

    make_crypto(&cs, secret, role);
    rc = pool_km_open_session_packet(&cs, sid,
                                     (const struct pool_header *)hdr, ct, ct_len,
                                     pt, &pt_len, &alt);
    CHECK(rc == 0, "open ok");
    if (rc == 0) {
        CHECK(hex_eq(p->plaintext, pt, pt_len), "open plaintext matches");
        CHECK(alt == 0, "opened under the current key");
    }
    RtlSecureZeroMemory(&cs, sizeof(cs));
    return rc;
}

static void check_open_refusals(const struct vec_pkt *p, uint8_t role)
{
    uint8_t secret[POOL_KEY_SIZE], hdr[POOL_HEADER_SIZE], ct[1024 + POOL_TAG_SIZE];
    uint8_t bad[1024 + POOL_TAG_SIZE], pt[1024], sid[POOL_SESSION_ID_SIZE];
    uint32_t ct_len = 0, pt_len = 0;
    size_t n;
    int alt = -1;
    POOL_KM_CRYPTO cs;

    CHECK(hex_to_bytes(V5_SECRET0, secret, sizeof(secret)) == 0,
          "secret0 hex ok");
    CHECK(hex_to_bytes(p->header, hdr, sizeof(hdr)) == 0, "header hex ok");
    if (hex_len(p->cipher, &n) != 0 || n > sizeof(ct)) {
        CHECK(0, "cipher hex length");
        return;
    }
    CHECK(hex_to_bytes(p->cipher, ct, n) == 0, "cipher hex ok");
    CHECK(decode_sid(sid), "sid hex ok");
    ct_len = (uint32_t)n;

    /* a flipped byte in the ciphertext */
    memcpy(bad, ct, ct_len);
    bad[0] ^= 0x01;
    make_crypto(&cs, secret, role);
    CHECK(pool_km_open_session_packet(&cs, sid,
                                      (const struct pool_header *)hdr, bad,
                                      ct_len, pt, &pt_len, &alt) != 0,
          "flipped ciphertext byte refused");
    RtlSecureZeroMemory(&cs, sizeof(cs));

    /* the wrong direction's key: a responder packet opened by a responder */
    if (p->sender_responder) {
        make_crypto(&cs, secret, POOL_ROLE_RESPONDER);
        CHECK(pool_km_open_session_packet(&cs, sid,
                                          (const struct pool_header *)hdr,
                                          ct, ct_len, pt, &pt_len, &alt) != 0,
              "wrong-direction key refused");
        RtlSecureZeroMemory(&cs, sizeof(cs));
    }

    /* a replay: open once, then the same packet again */
    make_crypto(&cs, secret, role);
    CHECK(pool_km_open_session_packet(&cs, sid,
                                      (const struct pool_header *)hdr, ct,
                                      ct_len, pt, &pt_len, &alt) == 0,
          "first open ok");
    CHECK(pool_km_open_session_packet(&cs, sid,
                                      (const struct pool_header *)hdr, ct,
                                      ct_len, pt, &pt_len, &alt) ==
              POOL_KM_OPEN_REPLAYED,
          "replayed packet refused");
    RtlSecureZeroMemory(&cs, sizeof(cs));

    /* a reflected RESPONDER flag: flip bit 12 of the header flags */
    hdr[3] ^= 0x10;
    make_crypto(&cs, secret, role);
    CHECK(pool_km_open_session_packet(&cs, sid,
                                      (const struct pool_header *)hdr, ct,
                                      ct_len, pt, &pt_len, &alt) != 0,
          "reflected RESPONDER flag refused");
    RtlSecureZeroMemory(&cs, sizeof(cs));
}

int main(void)
{
    static const struct vec_pkt pkts[] = {
        { "data_i2r_0",       V5_DATA_I2R_0_HEADER,       V5_DATA_I2R_0_CIPHER,       V5_DATA_I2R_0_PLAINTEXT,       42ULL, 0 },
        { "data_i2r_empty",   V5_DATA_I2R_EMPTY_HEADER,   V5_DATA_I2R_EMPTY_CIPHER,   V5_DATA_I2R_EMPTY_PLAINTEXT,   43ULL, 0 },
        { "data_i2r_channel", V5_DATA_I2R_CHANNEL_HEADER, V5_DATA_I2R_CHANNEL_CIPHER, V5_DATA_I2R_CHANNEL_PLAINTEXT, 1000000000ULL, 0 },
        { "data_i2r_fragment",V5_DATA_I2R_FRAGMENT_HEADER, V5_DATA_I2R_FRAGMENT_CIPHER, V5_DATA_I2R_FRAGMENT_PLAINTEXT, 44ULL, 0 },
        { "data_r2i_responder", V5_DATA_R2I_RESPONDER_HEADER, V5_DATA_R2I_RESPONDER_CIPHER, V5_DATA_R2I_RESPONDER_PLAINTEXT, 99ULL, 1 },
        { "ack_r2i",          V5_ACK_R2I_HEADER,          V5_ACK_R2I_CIPHER,          V5_ACK_R2I_PLAINTEXT,          100ULL, 1 },
        { "heartbeat_i2r",    V5_HEARTBEAT_I2R_HEADER,    V5_HEARTBEAT_I2R_CIPHER,    V5_HEARTBEAT_I2R_PLAINTEXT,    55ULL, 0 },
        { "rekey_r2i",        V5_REKEY_R2I_HEADER,        V5_REKEY_R2I_CIPHER,        V5_REKEY_R2I_PLAINTEXT,        101ULL, 1 },
        { "config_i2r",       V5_CONFIG_I2R_HEADER,       V5_CONFIG_I2R_CIPHER,       V5_CONFIG_I2R_PLAINTEXT,       56ULL, 0 },
        { "data_r2i_large",   V5_DATA_R2I_LARGE_HEADER,   V5_DATA_R2I_LARGE_CIPHER,   V5_DATA_R2I_LARGE_PLAINTEXT,   1000000001ULL, 1 },
    };
    uint8_t secret[POOL_KEY_SIZE], dh[POOL_KEY_SIZE], next[POOL_KEY_SIZE];
    POOL_KM_CRYPTO cs;
    unsigned i;

    if (!NT_SUCCESS(pool_km_crypto_init()))
        return 2;
    if (pool_km_crypto_selftest() != 0) {
        fprintf(stderr, "crypto self-test failed\n");
        return 2;
    }

    CHECK(hex_to_bytes(V5_SECRET0, secret, sizeof(secret)) == 0,
          "secret0 hex ok");
    CHECK(hex_to_bytes(V5_DH, dh, sizeof(dh)) == 0, "dh hex ok");

    /* Epoch 0: initiator's tx is i2r, rx is r2i; responder's the other way. */
    make_crypto(&cs, secret, POOL_ROLE_INITIATOR);
    check_key(&cs.tx, V5_I2R_KEY, V5_I2R_PREFIX);
    check_key(&cs.rx_cur.k, V5_R2I_KEY, V5_R2I_PREFIX);
    RtlSecureZeroMemory(&cs, sizeof(cs));
    make_crypto(&cs, secret, POOL_ROLE_RESPONDER);
    check_key(&cs.tx, V5_R2I_KEY, V5_R2I_PREFIX);
    check_key(&cs.rx_cur.k, V5_I2R_KEY, V5_I2R_PREFIX);
    RtlSecureZeroMemory(&cs, sizeof(cs));

    /* Rekey: the next epoch's chain secret and keys. */
    CHECK(pool_km_rekey_secret(secret, dh, next) == 0, "rekey secret ok");
    CHECK(hex_eq(V5_NEXT_SECRET, next, sizeof(next)), "next secret matches");
    make_crypto(&cs, next, POOL_ROLE_INITIATOR);
    check_key(&cs.tx, V5_NEXT_I2R_KEY, V5_NEXT_I2R_PREFIX);
    check_key(&cs.rx_cur.k, V5_NEXT_R2I_KEY, V5_NEXT_R2I_PREFIX);
    RtlSecureZeroMemory(&cs, sizeof(cs));
    make_crypto(&cs, next, POOL_ROLE_RESPONDER);
    check_key(&cs.tx, V5_NEXT_R2I_KEY, V5_NEXT_R2I_PREFIX);
    check_key(&cs.rx_cur.k, V5_NEXT_I2R_KEY, V5_NEXT_I2R_PREFIX);
    RtlSecureZeroMemory(&cs, sizeof(cs));

    for (i = 0; i < sizeof(pkts) / sizeof(pkts[0]); i++) {
        uint8_t sender = pkts[i].sender_responder ? POOL_ROLE_RESPONDER
                                                  : POOL_ROLE_INITIATOR;
        uint8_t receiver = pkts[i].sender_responder ? POOL_ROLE_INITIATOR
                                                    : POOL_ROLE_RESPONDER;
        check_seal(&pkts[i], sender);
        check_open(&pkts[i], receiver);
        check_open_refusals(&pkts[i], receiver);
    }

    if (g_failures) {
        fprintf(stderr, "test_v5_vectors: %d check(s), %d failure(s)\n",
                g_checks, g_failures);
        return 1;
    }
    printf("test_v5_vectors: %d check(s), 0 failure(s)\n", g_checks);
    return 0;
}
