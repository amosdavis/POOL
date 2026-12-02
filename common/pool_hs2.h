/*
 * pool_hs2.h - POOL protocol version 2 handshake
 *
 * Payload layouts, transcript hashes and key schedule shared by the kernel
 * module and the userspace tests. The browser extension implements the same
 * bytes in extension/src (checked against tests/vectors/hs2-vectors.json).
 *
 *   client                                         server (stateless)
 *   INIT  E_c, C, addr_C, kel_offset, padding  -->
 *         <--  CHALLENGE  S, addr_S, cert, difficulty, epoch, client_ip,
 *                         sealed(seed), KEL chunk
 *   client: addr_S matches, KEL proves addr_S, cert binds S to the KEL's
 *   current key, seal opens with es = X25519(e_c, S): only then solve
 *   RESPONSE E_c, C, addr_C, ts, epoch, difficulty, nonce, proof_c
 *         [node clients: cert_sn, cert_sig, KEL]   -->
 *         server recomputes seed and th0, checks puzzle, replay, proof,
 *         client identity; only now takes a session slot
 *         <--  ACK  E_s, confirm_s   (header carries the new session id)
 *
 *   es = X25519(e_c, S)   ss = X25519(c, S)   ee = X25519(e_c, E_s)
 *   se = X25519(c, E_s)
 *
 * A CHALLENGE never exceeds its INIT (no amplification), so the client
 * pads INIT to fetch larger KEL chunks.
 */
#ifndef POOL_HS2_H
#define POOL_HS2_H

#include "pool_ident.h"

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
    /* node clients only (addr_c type NODE) */
    uint64_t cert_sn;
    uint8_t  cert_sig[64];
    uint16_t kel_len;
    const uint8_t *kel;
};

/* ---- payload codecs: parse returns 0 or a negative value ---- */
int    pool_hs2_init_parse(const uint8_t *p, size_t len, struct pool_hs2_init *m);
/* Writes exactly len bytes (len >= POOL_HS2_INIT_MIN), zero padded. */
int    pool_hs2_init_build(uint8_t *p, size_t len, const struct pool_hs2_init *m);
int    pool_hs2_chal_parse(const uint8_t *p, size_t len, struct pool_hs2_chal *m);
/* Returns the payload length, or 0 if cap is too small. */
size_t pool_hs2_chal_build(uint8_t *p, size_t cap, const struct pool_hs2_chal *m);
int    pool_hs2_resp_parse(const uint8_t *p, size_t len, struct pool_hs2_resp *m);
size_t pool_hs2_resp_build(uint8_t *p, size_t cap, const struct pool_hs2_resp *m);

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
                 const uint8_t client_ip[16], uint8_t th0[32]);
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
int pool_hs2_master(const uint8_t th2[32], const uint8_t es[32],
                    const uint8_t ss[32], const uint8_t ee[32],
                    const uint8_t se[32], uint8_t master[32]);
int pool_hs2_confirm(const uint8_t th2[32], const uint8_t master[32],
                     uint8_t confirm[32]);

/* Epoch of a Unix time in seconds, and whether a claimed epoch is still
 * accepted at 'now' (current or within the 600 s grace of spec 13.2). */
uint32_t pool_hs2_epoch_of(uint64_t unix_sec);
int      pool_hs2_epoch_ok(uint32_t claimed, uint64_t now_sec);

#endif /* POOL_HS2_H */
