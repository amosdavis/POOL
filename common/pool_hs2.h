/*
 * pool_hs2.h - POOL protocol version 2 handshake
 *
 * Payload layouts, transcript hashes and key schedule shared by the kernel
 * module and the userspace tests. The shared vectors in
 * tests/vectors/hs2-vectors.json are the byte-for-byte contract.
 *
 *   client                                         server (stateless)
 *   INIT  E_c, C, addr_C, kel_offset, padding  -->
 *         <--  CHALLENGE  S, addr_S, cert, difficulty, epoch, client_ip,
 *                         sealed(seed), KEL chunk
 *                         [v3: + kem_pk]
 *   client: addr_S matches, KEL proves addr_S, cert binds S to the KEL's
 *   current key, seal opens with es = X25519(e_c, S): only then solve
 *   RESPONSE E_c, C, addr_C, ts, epoch, difficulty, nonce, proof_c
 *            [v3: + kem_ct]
 *         [node clients: cert_sn, cert_sig, KEL]   -->
 *         server recomputes seed and th0, checks puzzle, replay, proof,
 *         client identity; only now takes a session slot
 *         <--  ACK  E_s, confirm_s   (header carries the new session id)
 *
 *   es = X25519(e_c, S)   ss = X25519(c, S)   ee = X25519(e_c, E_s)
 *   se = X25519(c, E_s)
 *   v3 adds kem_ss = ML-KEM-768.Decaps(s_k, kem_ct) = ML-KEM.Encaps(kem_pk)
 *
 * A CHALLENGE never exceeds its INIT (no amplification), so the client
 * pads INIT to fetch larger KEL chunks.
 */
#ifndef POOL_HS2_H
#define POOL_HS2_H

#include "pool_ident.h"
/*
 * POOL_VERSION_PQC and the ML-KEM-768 byte counts, which lay out the v3
 * CHALLENGE and RESPONSE below.  Guarded the way common/pool_state.h and
 * common/pool_credit.h guard the same include: pool_proto.h also defines
 * struct pool_header, and a translation unit that has linux/pool.h — which
 * repeats both the version constant and the byte counts — has them already.
 */
#ifndef _POOL_H
#include "pool_proto.h"
#endif

#define POOL_HS2_PROTO_VERSION   2
#define POOL_HS2_DIFF_MIN        16   /* spec 13.8 (P11) */
#define POOL_HS2_DIFF_MAX        24
#define POOL_HS2_EPOCH_SEC       300  /* spec 13.2 (P02): rotate every 300 s */
#define POOL_HS2_EPOCHS_KEPT     3    /* current + 600 s grace = 3 epochs */
#define POOL_HS2_TS_WINDOW_SEC   30   /* spec 13.8 (P10) */

#define POOL_HS2_INIT_FIXED      104
#define POOL_HS2_INIT_MIN        224
#define POOL_HS2_CHAL_FIXED      220
#define POOL_HS2_RESP_BASE       152
#define POOL_HS2_RESP_ID_FIXED   228
#define POOL_HS2_ACK_LEN         64
#define POOL_HS2_SEALED_LEN      48

/* ---- Version 3: the ML-KEM-768 hybrid ----
 *
 * v3 is this handshake with one addition: the responder runs an ML-KEM-768
 * KEM alongside the four X25519 results, so a recorded session survives
 * Shor.  The responder's public key rides in the CHALLENGE immediately
 * after the fixed part and *ahead of* the KEL chunk, so the chunk's own
 * length field still bounds it exactly as it does in v2; the initiator's
 * ciphertext rides in the RESPONSE immediately after `proof` and *ahead of*
 * the node identity block.  Neither moves an existing offset in its own
 * version, which is why both stay zero-cost for a v2 peer.
 *
 * Both additions are fixed sizes, so knowing the version is enough to lay
 * either message out.  That is the whole reason the codecs below take one.
 *
 *   kem_pk  the responder's ML-KEM-768 public key   CHALLENGE  +1184 bytes
 *   kem_ct  the initiator's ML-KEM-768 ciphertext   RESPONSE   +1088 bytes
 *
 * The shared secret is deliberately NOT in the transcript.  The responder
 * computes th0 before it has seen the ciphertext, so kem_ss can only enter
 * the key schedule, at pool_hs2_master().  It is still authenticated
 * rather than merely carried: a wrong kem_ss changes master, so the ACK's
 * confirm will not verify and the initiator never reaches ESTABLISHED.
 */
#define POOL_HS2_CHAL_FIXED_V3      (POOL_HS2_CHAL_FIXED + POOL_MLKEM768_PKBYTES)
#define POOL_HS2_RESP_BASE_V3       (POOL_HS2_RESP_BASE  + POOL_MLKEM768_CTBYTES)
#define POOL_HS2_RESP_ID_FIXED_V3   (POOL_HS2_RESP_ID_FIXED + POOL_MLKEM768_CTBYTES)

/* True when a handshake message of this version carries KEM material. */
#define pool_hs2_is_pq(version) ((version) == POOL_VERSION_PQC)

struct pool_hs2_init {
    uint8_t  e_c[32];
    uint8_t  c[32];
    uint8_t  addr_c[POOL_ADDR_LEN];
    uint32_t kel_offset;
};

struct pool_hs2_chal {
    uint8_t  s[32];
    uint8_t  addr_s[POOL_ADDR_LEN];
    uint64_t cert_sn;
    uint8_t  cert_sig[64];
    uint16_t difficulty;
    uint32_t epoch;
    uint8_t  client_ip[16];
    uint8_t  sealed[POOL_HS2_SEALED_LEN];
    uint32_t kel_total;
    uint32_t kel_offset;
    uint16_t chunk_len;
    const uint8_t *chunk;
    /* v3 only: POOL_MLKEM768_PKBYTES bytes of responder public key.  NULL
     * when the message carries no KEM key, which is also how parse reports
     * a v2 CHALLENGE.  Points into the parsed buffer, as chunk does. */
    const uint8_t *kem_pk;
};

struct pool_hs2_resp {
    uint8_t  e_c[32];
    uint8_t  c[32];
    uint8_t  addr_c[POOL_ADDR_LEN];
    uint64_t ts;
    uint32_t epoch;
    uint16_t difficulty;
    uint64_t nonce;
    uint8_t  proof[32];
    /* v3 only: POOL_MLKEM768_CTBYTES bytes of initiator ciphertext, or NULL
     * for a v2 RESPONSE.  Points into the parsed buffer, as kel does. */
    const uint8_t *kem_ct;
    /* node clients only (addr_c type NODE) */
    uint64_t cert_sn;
    uint8_t  cert_sig[64];
    uint16_t kel_len;
    const uint8_t *kel;
};

/* ---- payload codecs: parse returns 0 or a negative value ----
 *
 * `version` selects the layout: POOL_VERSION_PQC adds the KEM material,
 * POOL_VERSION is the v2 layout.  The parse functions pin the version
 * and reject any other value; the build functions use the same
 * is_pq() selection, so an unknown version builds a v2 layout (which
 * the receiver will then refuse).  Callers have the version already —
 * a received packet carries it in the header's upper nibble, and an
 * outgoing one is written by the version this endpoint pinned.
 */
int    pool_hs2_init_parse(const uint8_t *p, size_t len, struct pool_hs2_init *m);
/* Writes exactly len bytes (len >= POOL_HS2_INIT_MIN), zero padded. */
int    pool_hs2_init_build(uint8_t *p, size_t len, const struct pool_hs2_init *m);
int    pool_hs2_chal_parse(uint8_t version, const uint8_t *p, size_t len,
                           struct pool_hs2_chal *m);
/* Returns the payload length, or 0 if cap is too small. */
size_t pool_hs2_chal_build(uint8_t version, uint8_t *p, size_t cap,
                           const struct pool_hs2_chal *m);
int    pool_hs2_resp_parse(uint8_t version, const uint8_t *p, size_t len,
                           struct pool_hs2_resp *m);
size_t pool_hs2_resp_build(uint8_t version, uint8_t *p, size_t cap,
                           const struct pool_hs2_resp *m);

/* ---- platform hooks (kernel: linux/pool_crypto.c) ---- */
int pool_hs2_hmac(const uint8_t *key, size_t key_len,
                  const struct pool_iov *v, int n, uint8_t out[32]);
/* HKDF-SHA256, 32-byte output: PRK = HMAC(salt, ikm); T1 = HMAC(PRK, info||1) */
int pool_hs2_hkdf(const uint8_t salt[32], const uint8_t *ikm, size_t ikm_len,
                  const char *info, uint8_t out[32]);

/* ---- transcript and key schedule ---- */
int pool_hs2_seed(const uint8_t secret[32], const uint8_t client_ip[16],
                  uint64_t ts, const uint8_t e_c[32], const uint8_t c[32],
                  const uint8_t addr_c[32], uint16_t difficulty,
                  uint32_t epoch, uint8_t seed[32]);
int pool_hs2_th0(const uint8_t e_c[32], const uint8_t c[32],
                 const uint8_t addr_c[32], uint64_t ts,
                 const uint8_t s[32], const uint8_t addr_s[32],
                 uint64_t cert_sn, const uint8_t cert_sig[64],
                 uint16_t difficulty, uint32_t epoch,
                 const uint8_t client_ip[16],
                 /* v3 only: POOL_MLKEM768_PKBYTES bytes of responder KEM key,
                  * or NULL for v2.  Binding it here is what authenticates it:
                  * s[32] is bound the same way and is likewise not in the
                  * certificate, so a swapped public key fails the seal open. */
                 const uint8_t *kem_pk, uint8_t th0[32]);
int pool_hs2_seal_key(const uint8_t th0[32], const uint8_t es[32],
                      uint8_t k_seal[32]);
/* 1 if SHA-256(seed || nonce_be64) has >= difficulty leading zero bits */
int pool_hs2_puzzle_ok(const uint8_t seed[32], uint64_t nonce,
                       unsigned int difficulty);
int pool_hs2_th1(const uint8_t th0[32], const uint8_t seed[32],
                 uint64_t nonce, uint8_t th1[32]);
int pool_hs2_client_proof(const uint8_t th1[32], const uint8_t es[32],
                          const uint8_t ss[32], uint8_t proof[32]);
int pool_hs2_th2(const uint8_t th1[32], const uint8_t proof[32],
                 const uint8_t e_s[32], const uint8_t session_id[16],
                 uint8_t th2[32]);
/*
 * The master secret.  `kem_ss` is NULL for v2 and the 32-byte ML-KEM shared
 * secret for v3; when it is non-NULL the HKDF input grows from 128 to 160
 * bytes, which is the only difference between the two forms.  One label and
 * one function is deliberate — the ikm length is the discriminator, and a
 * second label would be a second name for one concept.
 *
 * pool_pqc_hybrid_combine() used to do this combining instead, as
 * HKDF(x25519_ss || mlkem_ss, "pool-hybrid-v2").  It is gone: it took no
 * th2, so the KEM secret would have entered the key material bound to
 * nothing, and it made a second place the master secret was derived.
 */
int pool_hs2_master(const uint8_t th2[32], const uint8_t es[32],
                    const uint8_t ss[32], const uint8_t ee[32],
                    const uint8_t se[32],
                    const uint8_t *kem_ss, uint8_t master[32]);
int pool_hs2_confirm(const uint8_t th2[32], const uint8_t master[32],
                     uint8_t confirm[32]);

/* Epoch of a Unix time in seconds, and whether a claimed epoch is still
 * accepted at 'now' (current or within the 600 s grace of spec 13.2). */
uint32_t pool_hs2_epoch_of(uint64_t unix_sec);
int      pool_hs2_epoch_ok(uint32_t claimed, uint64_t now_sec);

#endif /* POOL_HS2_H */
