/*
 * pool_km_crypto.c - session crypto for the POOL engine: pool.sys, and
 * pool_service.exe when built with POOL_KM_USERMODE
 *
 * Every primitive comes from the Windows crypto port, ../pool_win_platform.c
 * (CNG: X25519, ChaCha20-Poly1305, HMAC-SHA256, HKDF-SHA256, SHA-256 and
 * the RNG). This file has no crypto of its own (RT-X01). It holds what POOL
 * builds on those primitives:
 *   - the hooks common/pool_ident.c and common/pool_hs2.c call
 *   - the v5 session keys (one per direction and epoch), the packet nonce,
 *     packet seal/open with the header as associated data, and the
 *     per-key anti-replay windows
 *   - the handshake puzzle solver
 *   - known-answer self-tests (RFC 4231, RFC 5869, RFC 7748, RFC 8032,
 *     RFC 8439, FIPS 180-2) run at start, where a failure stops the engine
 *     from starting, and again every minute while it runs (T1, T2)
 */

#include "pool_km_internal.h"
#include "../pool_win_crypto.h"

/* ---- Set-up ---- */

NTSTATUS pool_km_crypto_init(void)
{
    if (pool_win_crypto_init() != 0) {
        pool_km_alert("CNG lacks SHA-256, ChaCha20-Poly1305 or curve25519; "
                      "POOL needs Windows 10 1903 or later (no fallback)");
        return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

void pool_km_crypto_cleanup(void)
{
    pool_win_crypto_cleanup();
}

/* RT-C06: an output the RNG health tests reject marks the engine
 * compromised (T8) as well as failing the caller */
static void pool_km_rng_check(void)
{
    if (pool_win_crypto_rng_failures() != 0)
        pool_km_integrity_fail("RNG health test failed (RT-C06)");
}

int pool_km_random(uint8_t *buf, size_t len)
{
    if (len == 0)
        return 0;
    if (!buf)
        return -1;
    if (pool_crypto_random(buf, len) != 0) {
        pool_km_rng_check();
        return -1;
    }
    return 0;
}

int pool_km_x25519_keypair(uint8_t priv[32], uint8_t pub[32])
{
    if (pool_crypto_x25519_keypair(pub, priv) != 0) {
        pool_km_rng_check();
        return -1;
    }
    return 0;
}

int pool_km_x25519_shared(const uint8_t priv[32], const uint8_t pub[32],
                          uint8_t out[32])
{
    return pool_crypto_x25519_shared(out, priv, pub);
}

/* ---- ML-KEM-768 (v3 hybrid) ----
 *
 * The arithmetic is linux/pool_mlkem.c, compiled into this engine (see
 * ENGINE_SRCS in windows/Makefile).  It is deliberately dependency-free:
 * it takes its randomness as an argument, allocates nothing and asks for no
 * CNG algorithm, so all three of these wrappers do is draw the randomness,
 * own the workspace and erase it.  That is the same division linux/pool_pqc.c
 * makes, and it is why the FIPS 203 vectors are checked once against both.
 *
 * Unlike the CNG primitives above there is no health test to fail: the core
 * is deterministic in its coins, so a bad draw is a wrong keypair rather
 * than an error.
 */

int pool_km_mlkem_keygen(uint8_t pk[POOL_MLKEM768_PKBYTES],
                         uint8_t sk[POOL_MLKEM768_SKBYTES])
{
    struct pool_mlkem768_ws *ws;
    uint8_t coins[POOL_MLKEM768_COINS_KG];
    int rc = 0;

    ws = (struct pool_mlkem768_ws *)pool_km_zalloc(sizeof(*ws));
    if (!ws)
        return -1;
    if (pool_km_random(coins, sizeof(coins)) != 0)
        rc = -1;
    else
        pool_mlkem768_keygen(pk, sk, coins, ws);

    RtlSecureZeroMemory(coins, sizeof(coins));
    RtlSecureZeroMemory(ws, sizeof(*ws));
    pool_km_free(ws);
    return rc;
}

int pool_km_mlkem_encaps(const uint8_t pk[POOL_MLKEM768_PKBYTES],
                         uint8_t ct[POOL_MLKEM768_CTBYTES],
                         uint8_t ss[POOL_MLKEM768_SSBYTES])
{
    struct pool_mlkem768_ws *ws;
    uint8_t coins[POOL_MLKEM768_COINS_ENC];
    int rc = 0;

    ws = (struct pool_mlkem768_ws *)pool_km_zalloc(sizeof(*ws));
    if (!ws)
        return -1;
    if (pool_km_random(coins, sizeof(coins)) != 0)
        rc = -1;
    else
        pool_mlkem768_encaps(ct, ss, pk, coins, ws);

    RtlSecureZeroMemory(coins, sizeof(coins));
    RtlSecureZeroMemory(ws, sizeof(*ws));
    pool_km_free(ws);
    return rc;
}

/*
 * FIPS 203 §7.3 makes Decaps total: a ciphertext that does not re-encrypt
 * cleanly still yields the fallback secret derived from z and ct.  There is
 * nothing here to fail, and the binding is checked one step later, when a
 * wrong secret changes the master secret and the ACK's confirm stops
 * matching.
 */
int pool_km_mlkem_decaps(const uint8_t sk[POOL_MLKEM768_SKBYTES],
                         const uint8_t ct[POOL_MLKEM768_CTBYTES],
                         uint8_t ss[POOL_MLKEM768_SSBYTES])
{
    struct pool_mlkem768_ws *ws;

    ws = (struct pool_mlkem768_ws *)pool_km_zalloc(sizeof(*ws));
    if (!ws)
        return -1;
    pool_mlkem768_decaps(ss, ct, sk, ws);
    RtlSecureZeroMemory(ws, sizeof(*ws));
    pool_km_free(ws);
    return 0;
}

/* ---- Hooks required by common/pool_ident.c & common/pool_hs2.c ---- */

int pool_ident_sha256(const struct pool_iov *v, int n, uint8_t out[32])
{
    return pool_win_sha256_iov(v, n, out);
}

int pool_hs2_hmac(const uint8_t *key, size_t key_len,
                  const struct pool_iov *v, int n, uint8_t out[32])
{
    return pool_win_hmac_sha256_iov(key, key_len, v, n, out);
}

int pool_hs2_hkdf(const uint8_t salt[32], const uint8_t *ikm, size_t ikm_len,
                  const char *info, uint8_t out[32])
{
    return pool_crypto_hkdf_sha256(ikm, ikm_len, salt, 32,
                                   (const uint8_t *)info,
                                   info ? strlen(info) : 0, out, 32);
}

int pool_km_hkdf_salted(const uint8_t *salt, size_t salt_len,
                        const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *okm, size_t okm_len)
{
    if (!salt || salt_len == 0)
        return -1;
    return pool_crypto_hkdf_sha256(ikm, ikm_len, salt, salt_len, info,
                                   info_len, okm, okm_len) == 0 ? 0 : -1;
}

/* HKDF-SHA256 with a salt of 32 zero bytes, written out (RFC 5869 2.2
 * would use the same when no salt is given) */
int pool_km_hkdf_zero(const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *okm, size_t okm_len)
{
    static const uint8_t zero_salt[32];

    return pool_km_hkdf_salted(zero_salt, sizeof(zero_salt), ikm, ikm_len,
                               info, info_len, okm, okm_len);
}

/* ---- v5 session keys (linux/pool_crypto.c) ----
 *
 * Each epoch's chain secret -- the handshake's master secret, then each
 * rekey's -- expands into one key per direction:
 *
 *   okm = HKDF-SHA256(salt = 32 zero bytes, ikm = secret, info = label, 36)
 *   key = okm[0:32], nonce prefix = okm[32:36]
 *
 * The initiator seals with "pool v5 i2r" and opens with "pool v5 r2i"; the
 * responder the other way round. The nonce of a packet is prefix ||
 * be64(seq), and the whole 48-byte header is the AEAD's associated data,
 * so no other MAC is needed (there is none: v5 has no HMAC).
 */
static const char pool_km_v5_i2r[] = "pool v5 i2r";
static const char pool_km_v5_r2i[] = "pool v5 r2i";
static const char pool_km_v5_rekey[] = "pool v5 rekey";

static int pool_km_dir_key(const uint8_t secret[POOL_KEY_SIZE],
                           const char *label,
                           struct pool_km_traffic_key *k)
{
    uint8_t okm[POOL_KEY_SIZE + 4];
    int rc;

    rc = pool_km_hkdf_zero(secret, POOL_KEY_SIZE, (const uint8_t *)label,
                           strlen(label), okm, sizeof(okm));
    if (rc == 0) {
        memcpy(k->key, okm, POOL_KEY_SIZE);
        memcpy(k->prefix, okm + POOL_KEY_SIZE, 4);
        k->valid = 1;
    }
    RtlSecureZeroMemory(okm, sizeof(okm));
    return rc;
}

int pool_km_epoch_keys(const uint8_t secret[POOL_KEY_SIZE], uint8_t role,
                       struct pool_km_traffic_key *tx,
                       struct pool_km_traffic_key *rx)
{
    const char *txl, *rxl;
    int rc;

    if (role == POOL_ROLE_INITIATOR) {
        txl = pool_km_v5_i2r;
        rxl = pool_km_v5_r2i;
    } else if (role == POOL_ROLE_RESPONDER) {
        txl = pool_km_v5_r2i;
        rxl = pool_km_v5_i2r;
    } else {
        return -1;
    }
    rc = pool_km_dir_key(secret, txl, tx);
    if (rc == 0)
        rc = pool_km_dir_key(secret, rxl, rx);
    if (rc != 0) {
        RtlSecureZeroMemory(tx, sizeof(*tx));
        RtlSecureZeroMemory(rx, sizeof(*rx));
    }
    return rc;
}

/* P01: a random first sequence number below 2^62 for every key */
static int pool_km_seq_start(uint64_t *seq)
{
    if (pool_km_random((uint8_t *)seq, sizeof(*seq)) != 0)
        return -1;
    *seq &= POOL_KM_SEQ_INIT_MASK;
    return 0;
}

/* The first epoch: role and shared_secret (the master secret) are set */
int pool_km_derive_keys(POOL_KM_CRYPTO *cs)
{
    if (pool_km_epoch_keys(cs->shared_secret, cs->role, &cs->tx,
                           &cs->rx_cur.k) != 0)
        return -1;
    RtlZeroMemory(&cs->rx_cur.replay, sizeof(cs->rx_cur.replay));
    RtlSecureZeroMemory(&cs->rx_alt, sizeof(cs->rx_alt));
    RtlSecureZeroMemory(&cs->tx_next, sizeof(cs->tx_next));
    cs->rx_alt_state = POOL_KM_RXK_NONE;
    if (pool_km_seq_start(&cs->local_seq) != 0)
        return -1;
    cs->remote_seq = 0;
    cs->packets_since_rekey = 0;
    cs->last_rekey_ns = pool_km_mono_ns();
    return 0;
}

/* The next epoch's chain secret: HKDF(salt = this epoch's, ikm = the
 * rekey X25519, "pool v5 rekey", 32) */
int pool_km_rekey_secret(const uint8_t old_secret[POOL_KEY_SIZE],
                         const uint8_t dh[POOL_KEY_SIZE],
                         uint8_t out[POOL_KEY_SIZE])
{
    return pool_km_hkdf_salted(old_secret, POOL_KEY_SIZE, dh, POOL_KEY_SIZE,
                               (const uint8_t *)pool_km_v5_rekey,
                               strlen(pool_km_v5_rekey), out, POOL_KEY_SIZE);
}

/*
 * next_secret is set: expand it into the next epoch's keys. Its receiving
 * key goes beside the current one (rx_alt NEXT) with an empty window of its
 * own; its sending key is used at once (the requester, switch_tx_now) or
 * waits in tx_next until the peer is heard under the new keys (the
 * answerer). Each starts at a fresh random sequence number.
 */
int pool_km_stage_next(POOL_KM_CRYPTO *cs, int switch_tx_now)
{
    struct pool_km_traffic_key tx;
    uint64_t seq = 0;
    int rc;

    rc = pool_km_epoch_keys(cs->next_secret, cs->role, &tx, &cs->rx_alt.k);
    if (rc == 0)
        rc = pool_km_seq_start(&seq);
    if (rc != 0) {
        RtlSecureZeroMemory(&tx, sizeof(tx));
        RtlSecureZeroMemory(&cs->rx_alt, sizeof(cs->rx_alt));
        cs->rx_alt_state = POOL_KM_RXK_NONE;
        return -1;
    }
    /* RT-K05: the new receiving key's window starts empty */
    RtlZeroMemory(&cs->rx_alt.replay, sizeof(cs->rx_alt.replay));
    cs->rx_alt_state = POOL_KM_RXK_NEXT;
    if (switch_tx_now) {
        cs->tx = tx;
        cs->local_seq = seq;
        cs->packets_since_rekey = 0;
        cs->last_rekey_ns = pool_km_mono_ns();
        RtlSecureZeroMemory(&cs->tx_next, sizeof(cs->tx_next));
    } else {
        cs->tx_next = tx;
        cs->tx_next_seq = seq;
    }
    RtlSecureZeroMemory(&tx, sizeof(tx));
    return 0;
}

/*
 * The peer was heard under the next epoch's key: it becomes the current
 * one and the old receiving key stays, as OLD, for POOL_KM_REKEY_GRACE_MS.
 * A waiting tx_next takes over. Returns 1 when the sending key changed.
 */
int pool_km_rx_promote(POOL_KM_CRYPTO *cs)
{
    struct pool_km_rx_key old;
    int tx_changed = 0;

    if (cs->rx_alt_state != POOL_KM_RXK_NEXT)
        return 0;
    old = cs->rx_cur;
    cs->rx_cur = cs->rx_alt;
    cs->rx_alt = old;
    RtlSecureZeroMemory(&old, sizeof(old));
    cs->rx_alt_state = POOL_KM_RXK_OLD;
    cs->rx_alt_until_ns = pool_km_mono_ns() +
                          (uint64_t)POOL_KM_REKEY_GRACE_MS * 1000000ULL;
    memcpy(cs->shared_secret, cs->next_secret, POOL_KEY_SIZE);
    RtlSecureZeroMemory(cs->next_secret, POOL_KEY_SIZE);
    if (cs->tx_next.valid) {
        cs->tx = cs->tx_next;
        cs->local_seq = cs->tx_next_seq;
        cs->packets_since_rekey = 0;
        cs->last_rekey_ns = pool_km_mono_ns();
        RtlSecureZeroMemory(&cs->tx_next, sizeof(cs->tx_next));
        tx_changed = 1;
    }
    return tx_changed;
}

/* An OLD receiving key past its grace is wiped (spec 5.4) */
void pool_km_rx_expire(POOL_KM_CRYPTO *cs, uint64_t now_ns)
{
    if (cs->rx_alt_state == POOL_KM_RXK_OLD && now_ns > cs->rx_alt_until_ns) {
        RtlSecureZeroMemory(&cs->rx_alt, sizeof(cs->rx_alt));
        cs->rx_alt_state = POOL_KM_RXK_NONE;
    }
}

/* ---- ChaCha20-Poly1305 AEAD (tag after the ciphertext) ---- */

int pool_km_aead_encrypt(const uint8_t key[POOL_KEY_SIZE],
                         const uint8_t nonce[POOL_NONCE_SIZE],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plain, size_t plain_len,
                         uint8_t *cipher_and_tag)
{
    return pool_crypto_aead_encrypt(key, nonce, aad, aad_len, plain, plain_len,
                                    cipher_and_tag, cipher_and_tag + plain_len);
}

int pool_km_aead_decrypt(const uint8_t key[POOL_KEY_SIZE],
                         const uint8_t nonce[POOL_NONCE_SIZE],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *cipher_and_tag, size_t cipher_tag_len,
                         uint8_t *plain)
{
    size_t ct_len;

    if (cipher_tag_len < POOL_TAG_SIZE)
        return -1;
    ct_len = cipher_tag_len - POOL_TAG_SIZE;
    return pool_crypto_aead_decrypt(key, nonce, aad, aad_len, cipher_and_tag,
                                    ct_len, cipher_and_tag + ct_len, plain);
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

/* One AEAD operation under one direction's key: nonce = prefix ||
 * be64(seq), associated data = the header */
static int pool_km_packet_op(const struct pool_km_traffic_key *k, uint64_t seq,
                             const struct pool_header *hdr,
                             const uint8_t *in, uint32_t in_len,
                             uint8_t *out, uint32_t *out_len, int encrypt)
{
    uint8_t nonce[POOL_NONCE_SIZE];
    uint64_t seq_be = pool_km_be64(seq);
    int rc;

    if (!k->valid)
        return -1;
    if (encrypt ? in_len > POOL_MAX_PAYLOAD - POOL_TAG_SIZE
                : (in_len < POOL_TAG_SIZE || in_len > POOL_MAX_PAYLOAD))
        return -1;
    memcpy(nonce, k->prefix, 4);
    memcpy(nonce + 4, &seq_be, 8);
    if (encrypt)
        rc = pool_km_aead_encrypt(k->key, nonce, (const uint8_t *)hdr,
                                  POOL_HEADER_SIZE, in, in_len, out);
    else
        rc = pool_km_aead_decrypt(k->key, nonce, (const uint8_t *)hdr,
                                  POOL_HEADER_SIZE, in, in_len, out);
    RtlSecureZeroMemory(nonce, sizeof(nonce));
    if (rc != 0)
        return -1;
    *out_len = encrypt ? in_len + POOL_TAG_SIZE : in_len - POOL_TAG_SIZE;
    return 0;
}

int pool_km_seal_packet(POOL_KM_CRYPTO *cs, const struct pool_header *hdr,
                        const uint8_t *pt, uint32_t pt_len,
                        uint8_t *ct, uint32_t *ct_len, uint64_t seq)
{
    static const uint8_t none[1];

    return pool_km_packet_op(&cs->tx, seq, hdr, pt_len ? pt : none, pt_len,
                             ct, ct_len, 1);
}

/* ---- Anti-replay (N02): one 64-packet window per receiving key ---- */

int pool_km_replay_check(const struct pool_km_replay *w, uint64_t seq)
{
    uint64_t d;

    if (!w->seen || seq > w->top)
        return 0;
    d = w->top - seq;
    if (d >= POOL_KM_REPLAY_WINDOW)
        return -1;          /* behind the window */
    return (w->bitmap & (1ULL << d)) ? -1 : 0;
}

void pool_km_replay_commit(struct pool_km_replay *w, uint64_t seq)
{
    if (!w->seen) {
        w->seen = 1;
        w->top = seq;
        w->bitmap = 1;
    } else if (seq > w->top) {
        uint64_t shift = seq - w->top;

        w->bitmap = (shift >= POOL_KM_REPLAY_WINDOW) ? 0 : (w->bitmap << shift);
        w->bitmap |= 1;
        w->top = seq;
    } else {
        w->bitmap |= 1ULL << (w->top - seq);
    }
}

/*
 * RT-K05: the current receiving key, then (during or just after a rekey)
 * the other one. For each, the window of that key is consulted before the
 * AEAD and written only after the tag has verified, so a forgery never
 * moves a window and a replay never costs an AEAD. *alt says which key
 * opened it. POOL_KM_OPEN_REPLAYED (-EALREADY) when the only keys left
 * had seen the sequence, POOL_KM_OPEN_BADMSG (-EBADMSG) when none opens.
 */
int pool_km_open_packet(POOL_KM_CRYPTO *cs, const struct pool_header *hdr,
                        const uint8_t *ct, uint32_t ct_len,
                        uint8_t *pt, uint32_t *pt_len, int *alt)
{
    struct pool_km_rx_key *keys[2];
    uint64_t seq = pool_km_be64(hdr->seq);
    int i, n = 0, replayed = 0;

    keys[n++] = &cs->rx_cur;
    if (cs->rx_alt_state != POOL_KM_RXK_NONE)
        keys[n++] = &cs->rx_alt;
    for (i = 0; i < n; i++) {
        struct pool_km_rx_key *rk = keys[i];

        if (!rk->k.valid)
            continue;
        if (pool_km_replay_check(&rk->replay, seq) != 0) {
            replayed = 1;
            continue;
        }
        if (pool_km_packet_op(&rk->k, seq, hdr, ct, ct_len, pt, pt_len,
                              0) == 0) {
            pool_km_replay_commit(&rk->replay, seq);
            *alt = (rk == &cs->rx_alt);
            return 0;
        }
    }
    return replayed ? POOL_KM_OPEN_REPLAYED : POOL_KM_OPEN_BADMSG;
}

int pool_km_open_session_packet(POOL_KM_CRYPTO *cs,
                                const uint8_t sid[POOL_SESSION_ID_SIZE],
                                const struct pool_header *hdr,
                                const uint8_t *ct, uint32_t len,
                                uint8_t *pt, uint32_t *pt_len, int *alt)
{
    uint16_t flags = pool_km_be16(hdr->flags);

    if (!(flags & POOL_FLAG_ENCRYPTED) || (flags & POOL_FLAG_RESERVED_MASK))
        return POOL_KM_OPEN_BADMSG;
    /* the sender's role: a packet carrying this end's own is reflected */
    if (!!(flags & POOL_FLAG_RESPONDER) != (cs->role == POOL_ROLE_INITIATOR))
        return POOL_KM_OPEN_BADMSG;
    if (!pool_ct_eq(hdr->session_id, sid, POOL_SESSION_ID_SIZE))
        return POOL_KM_OPEN_BADMSG;
    if (len < POOL_TAG_SIZE)
        return POOL_KM_OPEN_BADMSG;
    return pool_km_open_packet(cs, hdr, ct, len, pt, pt_len, alt);
}

/* The sequence number of the next packet under tx (P01: the caller
 * refuses one past POOL_KM_SEQ_LIMIT). *needs_rekey: the session's
 * threshold is reached (C04). */
uint64_t pool_km_next_seq(POOL_KM_CRYPTO *cs, uint32_t rekey_packets,
                          int *needs_rekey)
{
    cs->local_seq++;
    cs->packets_since_rekey++;
    if (needs_rekey)
        *needs_rekey = cs->packets_since_rekey >= rekey_packets;
    return cs->local_seq;
}

/* ---- Handshake Proof-of-Work Puzzle Solver ---- */

/*
 * Every 65536 tries: give up when unloading, else let other threads run.
 * W-A: the interval must be one that has not expired yet. A zero *relative*
 * interval is already expired on arrival, so KeDelayExecutionThread returns
 * at once and never yields — 16384 times inside a 2^30 budget, the search
 * ran at full speed while this comment claimed otherwise. 10 us is long
 * enough to hand the processor to another thread and short enough that a
 * high-difficulty puzzle still finishes.
 */
static int pool_km_puzzle_keep_going(void)
{
    LARGE_INTEGER pause;

    if (InterlockedCompareExchange(&g_pool.unloading, 0, 0) != 0)
        return 0;
    pause.QuadPart = -100;          /* 10 us, relative (100 ns units) */
    KeDelayExecutionThread(KernelMode, FALSE, &pause);
    return 1;
}

int pool_km_solve_puzzle(const uint8_t seed[32], unsigned int difficulty,
                         uint64_t *nonce)
{
    /* pool_win_sha256_search writes *found only on a match, so a refusal
     * leaves the caller's variable holding whatever it held before. Zero it
     * here so a caller that tests the return and then logs *nonce anyway --
     * or a future one that forgets to test -- cannot read an
     * indeterminate value. The single caller in this tree tests first; this
     * is the contract made true at the boundary rather than relied on. */
    if (nonce)
        *nonce = 0;
    if (difficulty < POOL_HS2_DIFF_MIN || difficulty > POOL_HS2_DIFF_MAX)
        return -1;
    return pool_win_sha256_search(seed, difficulty, 1ULL << 30,
                                  pool_km_puzzle_keep_going, nonce);
}

/* ---- Known-answer self-tests ---- */

static int pool_km_kat_all(void)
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
            pool_km_alert("RFC 4231 HMAC-SHA256 self-test FAILED");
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
            pool_km_alert("ChaCha20-Poly1305 encrypt self-test FAILED");
            return -1;
        }
        if (pool_km_aead_decrypt(key, nonce, NULL, 0, buf, plen + POOL_TAG_SIZE, dec) != 0 ||
            !pool_ct_eq(dec, plain, plen)) {
            pool_km_alert("ChaCha20-Poly1305 decrypt self-test FAILED");
            return -1;
        }
        buf[plen] ^= 0x01;
        if (pool_km_aead_decrypt(key, nonce, NULL, 0, buf, plen + POOL_TAG_SIZE, dec) == 0) {
            pool_km_alert("ChaCha20-Poly1305 tamper rejection FAILED");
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
            pool_km_alert("RFC 8032 Ed25519 self-test FAILED");
            return -1;
        }
        sig[0] ^= 1;
        if (pool_ed25519_verify(pk, NULL, 0, sig) == 0) {
            RtlSecureZeroMemory(sk, sizeof(sk));
            pool_km_alert("Ed25519 bad signature check FAILED");
            return -1;
        }
        RtlSecureZeroMemory(sk, sizeof(sk));
    }

    /* 4. RFC 7748 section 6.1 X25519: keys from the base point, then the
     *    shared secret both ways; fresh key pairs agree; u = 0 refused */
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
        static const uint8_t low_order[32] = { 0 };
        uint8_t a_pub[32], b_pub[32], ss1[32], ss2[32];
        uint8_t p1[32], k1[32], p2[32], k2[32];
        int ok;

        if (pool_crypto_x25519_shared(a_pub, a_priv, base) != 0 ||
            pool_crypto_x25519_shared(b_pub, b_priv, base) != 0 ||
            !pool_ct_eq(a_pub, a_pub_ref, 32) ||
            !pool_ct_eq(b_pub, b_pub_ref, 32)) {
            pool_km_alert("RFC 7748 X25519 keygen self-test FAILED");
            return -1;
        }
        if (pool_crypto_x25519_shared(ss1, a_priv, b_pub) != 0 ||
            pool_crypto_x25519_shared(ss2, b_priv, a_pub) != 0 ||
            !pool_ct_eq(ss1, ss_ref, 32) ||
            !pool_ct_eq(ss2, ss_ref, 32)) {
            pool_km_alert("RFC 7748 X25519 DH self-test FAILED");
            return -1;
        }
        ok = pool_crypto_x25519_keypair(p1, k1) == 0 &&
             pool_crypto_x25519_keypair(p2, k2) == 0 &&
             pool_crypto_x25519_shared(ss1, k1, p2) == 0 &&
             pool_crypto_x25519_shared(ss2, k2, p1) == 0 &&
             pool_ct_eq(ss1, ss2, 32) && !pool_ct_eq(p1, p2, 32);
        RtlSecureZeroMemory(k1, sizeof(k1));
        RtlSecureZeroMemory(k2, sizeof(k2));
        RtlSecureZeroMemory(ss1, sizeof(ss1));
        RtlSecureZeroMemory(ss2, sizeof(ss2));
        if (!ok) {
            pool_km_alert("X25519 key generation self-test FAILED");
            return -1;
        }
        if (pool_crypto_x25519_shared(ss1, a_priv, low_order) == 0) {
            pool_km_alert("X25519 low-order key check FAILED");
            return -1;
        }
    }

    /* 5. FIPS 180-2 SHA-256("abc"); RFC 5869 is pool_km_selftest_hkdf */
    {
        static const uint8_t abc_ref[32] = {
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
            0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
            0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
        };
        struct pool_iov v[1];
        uint8_t out[32];

        v[0].base = "abc";
        v[0].len = 3;
        if (pool_ident_sha256(v, 1, out) != 0 || !pool_ct_eq(out, abc_ref, 32)) {
            pool_km_alert("SHA-256 self-test FAILED");
            return -1;
        }
    }

    return 0;
}

/*
 * RFC 5869 test case 1, through pool_km_hkdf_salted: the HKDF every v5
 * traffic key, nonce prefix and rekey secret comes from (pool_km_dir_key,
 * pool_km_rekey_secret). Mirrors pool_crypto_selftest_hkdf in
 * linux/pool_crypto.c; a failure keeps the engine from starting and, at
 * run time, latches T8.
 */
int pool_km_selftest_hkdf(void)
{
    {
        static const uint8_t ikm[22] = {
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
        };
        static const uint8_t salt[13] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c
        };
        static const uint8_t info[10] = {
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9
        };
        static const uint8_t okm_ref[42] = {
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
            0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
            0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
            0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
            0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
            0x58, 0x65
        };
        uint8_t out[42];
        int ok;

        ok = pool_km_hkdf_salted(salt, sizeof(salt), ikm, sizeof(ikm),
                                 info, sizeof(info), out, sizeof(out)) == 0 &&
             pool_ct_eq(out, okm_ref, sizeof(okm_ref));
        RtlSecureZeroMemory(out, sizeof(out));
        if (!ok) {
            pool_km_alert("HKDF-SHA256 self-test FAILED (RFC 5869 TC1)");
            return -1;
        }
    }
    return 0;
}

/*
 * T2 behavioral check, the Linux spot check (linux/pool_crypto.c) with
 * the same reference digests (spec/BEHAVIORAL_NUMBERS.md): SHA-256 of the
 * RFC 4231 test case 2 HMAC output and of the RFC 8439 section 2.8.2
 * ciphertext and tag. These differ from the vectors above, so an overlay
 * that only fakes the self-test answers is caught here.
 */
static int pool_km_bn_check(void)
{
    static const uint8_t hmac_ref[32] = {
        0x86, 0xea, 0x81, 0x6b, 0xe8, 0x59, 0xea, 0x16,
        0x76, 0x4f, 0x63, 0x71, 0xc1, 0xb0, 0xe0, 0xb5,
        0x57, 0x7e, 0xfb, 0x5e, 0x6e, 0x72, 0xb2, 0x0e,
        0xd5, 0xf6, 0x83, 0xc5, 0x03, 0xf8, 0xe8, 0x0f
    };
    static const uint8_t aead_ref[32] = {
        0x4e, 0x54, 0x42, 0x7e, 0x46, 0x2f, 0x3b, 0xeb,
        0x69, 0x67, 0x7d, 0x39, 0x86, 0x5c, 0x5d, 0xa8,
        0xd5, 0x7f, 0x60, 0x3a, 0x85, 0xf7, 0xbf, 0x71,
        0x36, 0x8d, 0xce, 0x8e, 0xc9, 0xb9, 0x93, 0x3c
    };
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
    static const uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
    };
    static const char plain[] =
        "Ladies and Gentlemen of the class of '99: "
        "If I could offer you only one tip for the future, "
        "sunscreen would be it.";
    static const uint8_t spot_key[32] = {
        0x1c, 0x92, 0x40, 0xa5, 0xeb, 0x55, 0xd3, 0x8a,
        0xf3, 0x33, 0x88, 0x86, 0x04, 0xf6, 0xb5, 0xf0,
        0x47, 0x39, 0x17, 0xc1, 0x40, 0x2b, 0x80, 0x09,
        0x9d, 0xca, 0x5c, 0xbc, 0x20, 0x70, 0x75, 0xc0
    };
    static const uint8_t spot_nonce[12] = {
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08
    };
    static const uint8_t spot_plain[16] = {
        'P', 'O', 'O', 'L', ' ', 's', 'p', 'o',
        't', '-', 'c', 'h', 'e', 'c', 'k', '!'
    };
    uint8_t ct[114 + POOL_TAG_SIZE], d[32], mac[32];
    uint8_t sc[16 + POOL_TAG_SIZE], sp[16];
    struct pool_iov v[1];

    v[0].base = "what do ya want for nothing?";
    v[0].len = 28;
    if (pool_hs2_hmac((const uint8_t *)"Jefe", 4, v, 1, mac) != 0)
        return -1;
    v[0].base = mac;
    v[0].len = sizeof(mac);
    if (pool_ident_sha256(v, 1, d) != 0 || !pool_ct_eq(d, hmac_ref, 32))
        return -1;

    if (sizeof(plain) - 1 != 114 ||
        pool_km_aead_encrypt(key, nonce, aad, sizeof(aad),
                             (const uint8_t *)plain, 114, ct) != 0)
        return -1;
    v[0].base = ct;
    v[0].len = sizeof(ct);
    if (pool_ident_sha256(v, 1, d) != 0 || !pool_ct_eq(d, aead_ref, 32))
        return -1;

    if (pool_km_aead_encrypt(spot_key, spot_nonce, NULL, 0, spot_plain, 16,
                             sc) != 0 ||
        pool_km_aead_decrypt(spot_key, spot_nonce, NULL, 0, sc, sizeof(sc),
                             sp) != 0 ||
        !pool_ct_eq(sp, spot_plain, 16))
        return -1;
    return 0;
}

int pool_km_crypto_selftest(void)
{
    if (pool_km_kat_all() != 0)
        return -1;
    if (pool_km_selftest_hkdf() != 0)
        return -1;
    if (pool_km_bn_check() != 0) {
        pool_km_alert("behavioral-number crypto check FAILED");
        return -1;
    }
    KdPrint(("POOL: crypto self-tests passed\n"));
    return 0;
}

/* T1/T2: the same tests on the running engine (heartbeat thread) */
int pool_km_crypto_runtime_check(void)
{
    if (pool_km_kat_all() != 0)
        return -1;
    if (pool_km_selftest_hkdf() != 0)
        return -1;
    if (pool_km_bn_check() != 0) {
        pool_km_alert("RUNTIME behavioral-number crypto check FAILED");
        return -1;
    }
    return 0;
}
