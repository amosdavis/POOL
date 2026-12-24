/*
 * pool_hs2.c - POOL protocol version 2 handshake (see pool_hs2.h)
 */
#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#endif

#include "pool_hs2.h"

static const char lbl_seed[]    = "pool-v2-seed";
static const char lbl_th0[]     = "pool-v2-th0";
static const char lbl_th1[]     = "pool-v2-th1";
static const char lbl_th2[]     = "pool-v2-th2";
static const char lbl_seal[]    = "pool-v2-seal";
static const char lbl_client[]  = "pool-v2-client";
static const char lbl_master[]  = "pool-v2-master";
static const char lbl_confirm[] = "pool-v2-confirm";

#define IOV(i, p, l) do { v[i].base = (p); v[i].len = (l); } while (0)

/* ---- codecs ---- */

int pool_hs2_init_parse(const uint8_t *p, size_t len, struct pool_hs2_init *m)
{
    if (len < POOL_HS2_INIT_MIN)
        return -1;
    if (!pool_is_zero(p + 100, len - 100))
        return -2;      /* reserved field and padding must be zero */
    memcpy(m->e_c, p, 32);
    memcpy(m->c, p + 32, 32);
    memcpy(m->addr_c, p + 64, 32);
    m->kel_offset = pool_get_be32(p + 96);
    return 0;
}

int pool_hs2_init_build(uint8_t *p, size_t len, const struct pool_hs2_init *m)
{
    if (len < POOL_HS2_INIT_MIN)
        return -1;
    memset(p, 0, len);
    memcpy(p, m->e_c, 32);
    memcpy(p + 32, m->c, 32);
    memcpy(p + 64, m->addr_c, 32);
    pool_put_be32(p + 96, m->kel_offset);
    return 0;
}

int pool_hs2_chal_parse(uint8_t version, const uint8_t *p, size_t len,
                        struct pool_hs2_chal *m)
{
    /* The KEM key sits between the fixed part and the KEL chunk, so the
     * fixed part is simply longer in v3 and every offset inside it —
     * including the two reserved-byte checks below — is unchanged. */
    /* Pin the version: only POOL_VERSION (v2 layout) and
     * POOL_VERSION_PQC (KEM layout) exist. Any other value must be
     * rejected here rather than silently parsed as the v2 layout —
     * is_pq() is false for it, so the old code accepted a malformed
     * or future-version CHALLENGE under the wrong layout. */
    if (version != POOL_VERSION && version != POOL_VERSION_PQC)
        return -1;
    size_t fixed = pool_hs2_is_pq(version) ? POOL_HS2_CHAL_FIXED_V3
                                           : POOL_HS2_CHAL_FIXED;

    if (len < fixed)
        return -1;
    if (p[138] || p[139] || p[218] || p[219])
        return -2;
    memcpy(m->s, p, 32);
    memcpy(m->addr_s, p + 32, 32);
    m->cert_sn = pool_get_be64(p + 64);
    memcpy(m->cert_sig, p + 72, 64);
    m->difficulty = pool_get_be16(p + 136);
    m->epoch = pool_get_be32(p + 140);
    memcpy(m->client_ip, p + 144, 16);
    memcpy(m->sealed, p + 160, POOL_HS2_SEALED_LEN);
    m->kel_total = pool_get_be32(p + 208);
    m->kel_offset = pool_get_be32(p + 212);
    m->chunk_len = pool_get_be16(p + 216);
    if ((size_t)m->chunk_len != len - fixed)
        return -3;
    if ((uint64_t)m->kel_offset + m->chunk_len > m->kel_total)
        return -4;
    m->chunk = p + fixed;
    m->kem_pk = pool_hs2_is_pq(version) ? p + POOL_HS2_CHAL_FIXED : NULL;
    return 0;
}

size_t pool_hs2_chal_build(uint8_t version, uint8_t *p, size_t cap,
                           const struct pool_hs2_chal *m)
{
    int pq = pool_hs2_is_pq(version);
    size_t fixed = pq ? POOL_HS2_CHAL_FIXED_V3 : POOL_HS2_CHAL_FIXED;
    size_t len = fixed + m->chunk_len;

    /* Refuse rather than emit a v3 CHALLENGE with no key: a zero-filled
     * public key would parse and would still be wrong. */
    if (pq && !m->kem_pk)
        return 0;
    if (cap < len)
        return 0;
    memset(p, 0, fixed);
    memcpy(p, m->s, 32);
    memcpy(p + 32, m->addr_s, 32);
    pool_put_be64(p + 64, m->cert_sn);
    memcpy(p + 72, m->cert_sig, 64);
    pool_put_be16(p + 136, m->difficulty);
    pool_put_be32(p + 140, m->epoch);
    memcpy(p + 144, m->client_ip, 16);
    memcpy(p + 160, m->sealed, POOL_HS2_SEALED_LEN);
    pool_put_be32(p + 208, m->kel_total);
    pool_put_be32(p + 212, m->kel_offset);
    pool_put_be16(p + 216, m->chunk_len);
    if (pq)
        memcpy(p + POOL_HS2_CHAL_FIXED, m->kem_pk, POOL_MLKEM768_PKBYTES);
    if (m->chunk_len)
        memcpy(p + fixed, m->chunk, m->chunk_len);
    return len;
}

int pool_hs2_resp_parse(uint8_t version, const uint8_t *p, size_t len,
                        struct pool_hs2_resp *m)
{
    /* Pin the version, as pool_hs2_chal_parse() does: an unknown
     * version is not a v2 RESPONSE. */
    if (version != POOL_VERSION && version != POOL_VERSION_PQC)
        return -1;
    int pq = pool_hs2_is_pq(version);
    /* The ciphertext goes in after `proof` and before the node identity
     * block, so every offset in that block shifts by the same amount. */
    size_t koff = pq ? POOL_MLKEM768_CTBYTES : 0;
    size_t base = POOL_HS2_RESP_BASE + koff;
    size_t idfix = POOL_HS2_RESP_ID_FIXED + koff;

    if (len < base)
        return -1;
    if (p[110] || p[111])
        return -2;
    memcpy(m->e_c, p, 32);
    memcpy(m->c, p + 32, 32);
    memcpy(m->addr_c, p + 64, 32);
    m->ts = pool_get_be64(p + 96);
    m->epoch = pool_get_be32(p + 104);
    m->difficulty = pool_get_be16(p + 108);
    m->nonce = pool_get_be64(p + 112);
    memcpy(m->proof, p + 120, 32);
    m->kem_ct = pq ? p + POOL_HS2_RESP_BASE : NULL;
    m->cert_sn = 0;
    memset(m->cert_sig, 0, 64);
    m->kel_len = 0;
    m->kel = NULL;

    if (m->addr_c[0] != POOL_ADDR_TYPE_NODE)
        return len == base ? 0 : -3;

    if (len < idfix)
        return -4;
    if (p[226 + koff] || p[227 + koff])
        return -2;
    m->cert_sn = pool_get_be64(p + 152 + koff);
    memcpy(m->cert_sig, p + 160 + koff, 64);
    m->kel_len = pool_get_be16(p + 224 + koff);
    if ((size_t)m->kel_len != len - idfix)
        return -5;
    m->kel = p + idfix;
    return 0;
}

size_t pool_hs2_resp_build(uint8_t version, uint8_t *p, size_t cap,
                           const struct pool_hs2_resp *m)
{
    int pq = pool_hs2_is_pq(version);
    int node = m->addr_c[0] == POOL_ADDR_TYPE_NODE;
    size_t koff = pq ? POOL_MLKEM768_CTBYTES : 0;
    size_t base = POOL_HS2_RESP_BASE + koff;
    size_t idfix = POOL_HS2_RESP_ID_FIXED + koff;
    size_t len = node ? idfix + m->kel_len : base;

    if (pq && !m->kem_ct)
        return 0;
    if (cap < len)
        return 0;
    memset(p, 0, node ? idfix : base);
    memcpy(p, m->e_c, 32);
    memcpy(p + 32, m->c, 32);
    memcpy(p + 64, m->addr_c, 32);
    pool_put_be64(p + 96, m->ts);
    pool_put_be32(p + 104, m->epoch);
    pool_put_be16(p + 108, m->difficulty);
    pool_put_be64(p + 112, m->nonce);
    memcpy(p + 120, m->proof, 32);
    if (pq)
        memcpy(p + POOL_HS2_RESP_BASE, m->kem_ct, POOL_MLKEM768_CTBYTES);
    if (node) {
        pool_put_be64(p + 152 + koff, m->cert_sn);
        memcpy(p + 160 + koff, m->cert_sig, 64);
        pool_put_be16(p + 224 + koff, m->kel_len);
        if (m->kel_len)
            memcpy(p + idfix, m->kel, m->kel_len);
    }
    return len;
}

/* ---- transcript and key schedule ---- */

int pool_hs2_seed(const uint8_t secret[32], const uint8_t client_ip[16],
                  uint64_t ts, const uint8_t e_c[32], const uint8_t c[32],
                  const uint8_t addr_c[32], uint16_t difficulty,
                  uint32_t epoch, uint8_t seed[32])
{
    struct pool_iov v[7];
    uint8_t ts_be[8], tail[6];

    pool_put_be64(ts_be, ts);
    pool_put_be16(tail, difficulty);
    pool_put_be32(tail + 2, epoch);
    IOV(0, lbl_seed, sizeof(lbl_seed) - 1);
    IOV(1, client_ip, 16);
    IOV(2, ts_be, 8);
    IOV(3, e_c, 32);
    IOV(4, c, 32);
    IOV(5, addr_c, 32);
    IOV(6, tail, 6);
    return pool_hs2_hmac(secret, 32, v, 7, seed);
}

int pool_hs2_th0(const uint8_t e_c[32], const uint8_t c[32],
                 const uint8_t addr_c[32], uint64_t ts,
                 const uint8_t s[32], const uint8_t addr_s[32],
                 uint64_t cert_sn, const uint8_t cert_sig[64],
                 uint16_t difficulty, uint32_t epoch,
                 const uint8_t client_ip[16],
                 const uint8_t *kem_pk, uint8_t th0[32])
{
    struct pool_iov v[12];
    uint8_t ts_be[8], sn_be[8], tail[6];

    pool_put_be64(ts_be, ts);
    pool_put_be64(sn_be, cert_sn);
    pool_put_be16(tail, difficulty);
    pool_put_be32(tail + 2, epoch);
    IOV(0, lbl_th0, sizeof(lbl_th0) - 1);
    IOV(1, e_c, 32);
    IOV(2, c, 32);
    IOV(3, addr_c, 32);
    IOV(4, ts_be, 8);
    IOV(5, s, 32);
    IOV(6, addr_s, 32);
    IOV(7, sn_be, 8);
    IOV(8, cert_sig, 64);
    IOV(9, tail, 6);
    IOV(10, client_ip, 16);
    /* Last, and only when there is one: the v2 digest is byte-identical to
     * what it was before the KEM existed, which is what keeps every v2
     * vector in tests/vectors/hs2-vectors.json valid. */
    if (kem_pk)
        IOV(11, kem_pk, POOL_MLKEM768_PKBYTES);
    return pool_ident_sha256(v, kem_pk ? 12 : 11, th0);
}

int pool_hs2_seal_key(const uint8_t th0[32], const uint8_t es[32],
                      uint8_t k_seal[32])
{
    return pool_hs2_hkdf(th0, es, 32, lbl_seal, k_seal);
}

int pool_hs2_puzzle_ok(const uint8_t seed[32], uint64_t nonce,
                       unsigned int difficulty)
{
    struct pool_iov v[2];
    uint8_t n_be[8], h[32];
    unsigned int i;

    if (difficulty < POOL_HS2_DIFF_MIN || difficulty > POOL_HS2_DIFF_MAX)
        return 0;
    pool_put_be64(n_be, nonce);
    IOV(0, seed, 32);
    IOV(1, n_be, 8);
    if (pool_ident_sha256(v, 2, h))
        return 0;
    for (i = 0; i < difficulty / 8; i++)
        if (h[i])
            return 0;
    if (difficulty % 8)
        if (h[difficulty / 8] & (uint8_t)(0xFF << (8 - (difficulty % 8))))
            return 0;
    return 1;
}

int pool_hs2_th1(const uint8_t th0[32], const uint8_t seed[32],
                 uint64_t nonce, uint8_t th1[32])
{
    struct pool_iov v[4];
    uint8_t n_be[8];

    pool_put_be64(n_be, nonce);
    IOV(0, lbl_th1, sizeof(lbl_th1) - 1);
    IOV(1, th0, 32);
    IOV(2, seed, 32);
    IOV(3, n_be, 8);
    return pool_ident_sha256(v, 4, th1);
}

int pool_hs2_client_proof(const uint8_t th1[32], const uint8_t es[32],
                          const uint8_t ss[32], uint8_t proof[32])
{
    struct pool_iov v[1];
    uint8_t ikm[64], k1[32];
    int ret;

    memcpy(ikm, es, 32);
    memcpy(ikm + 32, ss, 32);
    ret = pool_hs2_hkdf(th1, ikm, sizeof(ikm), lbl_client, k1);
    if (!ret) {
        IOV(0, th1, 32);
        ret = pool_hs2_hmac(k1, 32, v, 1, proof);
    }
    memset(ikm, 0, sizeof(ikm));
    memset(k1, 0, sizeof(k1));
    return ret;
}

int pool_hs2_th2(const uint8_t th1[32], const uint8_t proof[32],
                 const uint8_t e_s[32], const uint8_t session_id[16],
                 uint8_t th2[32])
{
    struct pool_iov v[5];

    IOV(0, lbl_th2, sizeof(lbl_th2) - 1);
    IOV(1, th1, 32);
    IOV(2, proof, 32);
    IOV(3, e_s, 32);
    IOV(4, session_id, 16);
    return pool_ident_sha256(v, 5, th2);
}

int pool_hs2_master(const uint8_t th2[32], const uint8_t es[32],
                    const uint8_t ss[32], const uint8_t ee[32],
                    const uint8_t se[32],
                    const uint8_t *kem_ss, uint8_t master[32])
{
    uint8_t ikm[160];
    size_t ikm_len = 128;
    int ret;

    memcpy(ikm, es, 32);
    memcpy(ikm + 32, ss, 32);
    memcpy(ikm + 64, ee, 32);
    memcpy(ikm + 96, se, 32);
    /* v3: the KEM secret joins the four X25519 results in the same HKDF.
     * The length is the only difference between the two forms, which is
     * why there is one label and one function rather than two of each. */
    if (kem_ss) {
        memcpy(ikm + 128, kem_ss, 32);
        ikm_len = 160;
    }
    ret = pool_hs2_hkdf(th2, ikm, ikm_len, lbl_master, master);
    memset(ikm, 0, sizeof(ikm));
    return ret;
}

int pool_hs2_confirm(const uint8_t th2[32], const uint8_t master[32],
                     uint8_t confirm[32])
{
    struct pool_iov v[1];
    uint8_t k[32];
    int ret;

    ret = pool_hs2_hkdf(th2, master, 32, lbl_confirm, k);
    if (!ret) {
        IOV(0, th2, 32);
        ret = pool_hs2_hmac(k, 32, v, 1, confirm);
    }
    memset(k, 0, sizeof(k));
    return ret;
}

uint32_t pool_hs2_epoch_of(uint64_t unix_sec)
{
    return (uint32_t)(unix_sec / POOL_HS2_EPOCH_SEC);
}

/*
 * Epoch wrapping is deliberate, and both terms of the guard survive it.
 *
 * pool_hs2_epoch_of() truncates a uint64_t second count to uint32_t, so the
 * epoch counter wraps at 2^32 * POOL_HS2_EPOCH_SEC = 2^32 * 300 s, i.e.
 * about 40,800 years. (The audit that raised this said "129 years"; that is
 * 2^32 SECONDS, not 2^32 EPOCHS, and it is worth stating here because the
 * wrong number is what makes the wrap look near rather than remote.)
 *
 * The wrap does not break the guard, because every quantity here is unsigned
 * and the comparison is made on the TRUNCATED values, which is the same
 * arithmetic a non-wrapping compare would do right up to the wrap:
 *
 *   claimed <= now       a future claim still fails, either side of the wrap
 *   now - claimed < N    wraps consistently, since both sides are uint32_t
 *
 * What wrapping WOULD change is a peer that keeps a claimed epoch across the
 * wrap and is still inside the POOL_HS2_EPOCHS_KEPT window (3 epochs = 15
 * minutes): its claim would look like it came from 40,800 years ago and be
 * refused. Once per 40,800 years, per peer, at the price of one re-key. The
 * alternative -- widening the return type -- would move the epoch out of the
 * wire format, where the peer's stored value is a uint32_t regardless of what
 * this side computes.
 *
 * So this is left as it is rather than widened. The one-line version of the
 * rule: compare in the truncated domain, do not mix domains.
 */
int pool_hs2_epoch_ok(uint32_t claimed, uint64_t now_sec)
{
    uint32_t now = pool_hs2_epoch_of(now_sec);

    return claimed <= now && now - claimed < POOL_HS2_EPOCHS_KEPT;
}
