/*
 * pool_ident.c - POOL v2 node identity (see pool_ident.h)
 */
#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#endif

#include "pool_ident.h"
#include "pool_ed25519.h"

static const char lbl_event[]  = "pool-v2-event";
static const char lbl_kel[]    = "pool-v2-kel";
static const char lbl_next[]   = "pool-v2-next";
static const char lbl_sec[]    = "pool-v2-sec";
static const char lbl_node[]   = "pool-v2-node-id";
static const char lbl_eph[]    = "pool-v2-eph-id";
static const char lbl_hscert[] = "pool-v2-hscert";

/* ---- small helpers ---- */

void pool_put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

void pool_put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

void pool_put_be64(uint8_t *p, uint64_t v)
{
    pool_put_be32(p, (uint32_t)(v >> 32));
    pool_put_be32(p + 4, (uint32_t)v);
}

uint16_t pool_get_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

uint32_t pool_get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

uint64_t pool_get_be64(const uint8_t *p)
{
    return ((uint64_t)pool_get_be32(p) << 32) | pool_get_be32(p + 4);
}

int pool_ct_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    size_t i;

    for (i = 0; i < n; i++)
        d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

int pool_is_zero(const uint8_t *p, size_t n)
{
    uint8_t d = 0;
    size_t i;

    for (i = 0; i < n; i++)
        d |= p[i];
    return d == 0;
}

/* At least `bits` leading zero bits in one 32-byte digest.
 *
 * The guard is `bits > 256`, and 256 is the largest value that stays inside
 * `h`: at bits == 256 the whole-byte loop runs to h[31] and the partial-byte
 * read below is skipped, because bits % 8 is then 0. The partial read is the
 * only one that can overshoot -- it indexes h[bits / 8] and needs
 * bits / 8 == 32 together with a remainder, i.e. bits 257..263 -- and the
 * guard rejects every one of those. So no accepted value reaches h[32].
 *
 * Tighter in practice: the only caller is pool_ident_sec_ok(), which passes
 * 16u * sec for sec <= POOL_ADDR_SEC_MAX, i.e. at most 48 bits. The 256 bound
 * is the digest's own size, not a grinding limit, and is kept that way so this
 * stays a check on a digest rather than on one caller's sec values. */
static int leading_zero_bits_ok(const uint8_t h[32], unsigned int bits)
{
    unsigned int i;

    if (bits > 256)
        return 0;
    for (i = 0; i < bits / 8; i++)
        if (h[i])
            return 0;
    if (bits % 8)
        if (h[bits / 8] & (uint8_t)(0xFF << (8 - (bits % 8))))
            return 0;
    return 1;
}

/* zlib CRC-32 (reflected 0xEDB88320). Only a typo check (spec 13.11). */
uint32_t pool_ident_crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    size_t i;
    int k;

    for (i = 0; i < n; i++) {
        c ^= p[i];
        for (k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static int hash2(const char *lbl, size_t lbl_len, const uint8_t *data,
                 size_t len, uint8_t out[32])
{
    struct pool_iov v[2];

    v[0].base = lbl;
    v[0].len = lbl_len;
    v[1].base = data;
    v[1].len = len;
    return pool_ident_sha256(v, 2, out);
}

/* ---- digests ---- */

int pool_kel_event_digest(const uint8_t body[POOL_KEL_BODY_LEN],
                          uint8_t out[32])
{
    return hash2(lbl_event, sizeof(lbl_event) - 1, body, POOL_KEL_BODY_LEN,
                 out);
}

int pool_ident_next_digest(const uint8_t pk[32], uint8_t out[32])
{
    return hash2(lbl_next, sizeof(lbl_next) - 1, pk, 32, out);
}

int pool_ident_sec_ok(const uint8_t aid[32], uint8_t sec)
{
    uint8_t h[32];

    if (sec > POOL_ADDR_SEC_MAX)
        return 0;
    if (sec == 0)
        return 1;
    if (hash2(lbl_sec, sizeof(lbl_sec) - 1, aid, 32, h))
        return 0;
    return leading_zero_bits_ok(h, 16u * sec);
}

/* ---- addresses ---- */

static void addr_seal(uint8_t a[POOL_ADDR_LEN])
{
    pool_put_be32(a + 28, pool_ident_crc32(a, 28));
}

int pool_addr_node(const uint8_t aid[32], uint8_t sec, uint64_t org,
                   uint64_t segment, uint8_t out[POOL_ADDR_LEN])
{
    uint8_t h[32];

    if (sec > POOL_ADDR_SEC_MAX)
        return -1;
    if (hash2(lbl_node, sizeof(lbl_node) - 1, aid, 32, h))
        return -1;
    memset(out, 0, POOL_ADDR_LEN);
    out[0] = POOL_ADDR_TYPE_NODE;
    out[1] = POOL_ADDR_FORMAT;
    out[2] = sec;
    pool_put_be64(out + 4, org);
    pool_put_be64(out + 12, segment);
    memcpy(out + 20, h, 8);
    addr_seal(out);
    return 0;
}

int pool_addr_ephemeral(const uint8_t client_key[32],
                        uint8_t out[POOL_ADDR_LEN])
{
    uint8_t h[32];

    if (hash2(lbl_eph, sizeof(lbl_eph) - 1, client_key, 32, h))
        return -1;
    memset(out, 0, POOL_ADDR_LEN);
    out[0] = POOL_ADDR_TYPE_EPHEMERAL;
    out[1] = POOL_ADDR_FORMAT;
    memcpy(out + 20, h, 8);
    addr_seal(out);
    return 0;
}

int pool_addr_check(const uint8_t a[POOL_ADDR_LEN])
{
    if (a[1] != POOL_ADDR_FORMAT || a[3] != 0)
        return -1;
    if (pool_get_be32(a + 28) != pool_ident_crc32(a, 28))
        return -1;
    if (a[0] == POOL_ADDR_TYPE_NODE)
        return a[2] <= POOL_ADDR_SEC_MAX ? 0 : -1;
    if (a[0] == POOL_ADDR_TYPE_EPHEMERAL)
        return (a[2] == 0 && pool_is_zero(a + 4, 16)) ? 0 : -1;
    return -1;
}

/* ---- events ---- */

static int kel_sign(uint8_t ev[POOL_KEL_EVENT_LEN], const uint8_t sk[64])
{
    uint8_t msg[sizeof(lbl_kel) - 1 + POOL_KEL_BODY_LEN];

    memcpy(msg, lbl_kel, sizeof(lbl_kel) - 1);
    memcpy(msg + sizeof(lbl_kel) - 1, ev, POOL_KEL_BODY_LEN);
    return pool_ed25519_sign(sk, msg, sizeof(msg), ev + POOL_KEL_BODY_LEN);
}

static int kel_sig_ok(const uint8_t ev[POOL_KEL_EVENT_LEN])
{
    uint8_t msg[sizeof(lbl_kel) - 1 + POOL_KEL_BODY_LEN];

    memcpy(msg, lbl_kel, sizeof(lbl_kel) - 1);
    memcpy(msg + sizeof(lbl_kel) - 1, ev, POOL_KEL_BODY_LEN);
    return pool_ed25519_verify(ev + 44, msg, sizeof(msg),
                               ev + POOL_KEL_BODY_LEN) == 0;
}

int pool_kel_make_icp(uint8_t ev[POOL_KEL_EVENT_LEN],
                      const uint8_t sk[64], const uint8_t next_pk[32],
                      uint8_t sec, uint64_t org, uint64_t segment,
                      const uint8_t modifier[16])
{
    if (sec > POOL_ADDR_SEC_MAX)
        return -1;
    memset(ev, 0, POOL_KEL_EVENT_LEN);
    ev[0] = POOL_KEL_KIND_ICP;
    ev[1] = POOL_KEL_VERSION;
    ev[2] = sec;
    pool_put_be64(ev + 4, 0);
    memcpy(ev + 44, sk + 32, 32);
    if (pool_ident_next_digest(next_pk, ev + 76))
        return -1;
    pool_put_be64(ev + 108, org);
    pool_put_be64(ev + 116, segment);
    memcpy(ev + 124, modifier, 16);
    return kel_sign(ev, sk);
}

int pool_kel_make_rot(uint8_t ev[POOL_KEL_EVENT_LEN],
                      const struct pool_kel_state *st,
                      const uint8_t sk_new[64], const uint8_t next_pk[32])
{
    uint8_t d[32];

    if (pool_ident_next_digest(sk_new + 32, d))
        return -1;
    if (!pool_ct_eq(d, st->next, 32))
        return -1;      /* not the key the log committed to */
    /* MISC-11: the serial written here is st->sn + 1 and it becomes the
     * event at index st->sn + 1, so the largest log the pair can hold is
     * POOL_KEL_MAX_EVENTS events carrying serials 0 .. POOL_KEL_MAX_EVENTS-1.
     * pool_kel_verify() rejects `count > POOL_KEL_MAX_EVENTS` and checks
     * event i against serial i, which is the same limit expressed the other
     * way round: the two must never disagree or a full-length log is
     * accepted that the producer could not have written. Do not relax this
     * to `>` — that emits serial POOL_KEL_MAX_EVENTS as a
     * POOL_KEL_MAX_EVENTS + 1-th event, which the verifier then refuses. */
    if (st->sn + 1 >= POOL_KEL_MAX_EVENTS)
        return -1;
    memset(ev, 0, POOL_KEL_EVENT_LEN);
    ev[0] = POOL_KEL_KIND_ROT;
    ev[1] = POOL_KEL_VERSION;
    pool_put_be64(ev + 4, st->sn + 1);
    memcpy(ev + 12, st->tip, 32);
    memcpy(ev + 44, sk_new + 32, 32);
    if (pool_ident_next_digest(next_pk, ev + 76))
        return -1;
    return kel_sign(ev, sk_new);
}

int pool_kel_verify(const uint8_t *kel, size_t len, struct pool_kel_state *st)
{
    size_t count, i;
    uint8_t d[32];

    if (!kel || len == 0 || len % POOL_KEL_EVENT_LEN)
        return -1;
    count = len / POOL_KEL_EVENT_LEN;
    /* MISC-11: the same bound pool_kel_make_rot() enforces, read from this
     * side. A log of POOL_KEL_MAX_EVENTS events carries serials
     * 0 .. POOL_KEL_MAX_EVENTS-1 and the last one is checked against serial
     * count-1 below, so this is exactly "the largest log the producer can
     * write". POOL_KEL_MAX_LEN is the same limit in bytes. */
    if (count > POOL_KEL_MAX_EVENTS)
        return -1;

    memset(st, 0, sizeof(*st));
    for (i = 0; i < count; i++) {
        const uint8_t *ev = kel + i * POOL_KEL_EVENT_LEN;

        if (ev[1] != POOL_KEL_VERSION || ev[3] != 0 ||
            !pool_is_zero(ev + 140, 8))
            return -2;
        if (pool_get_be64(ev + 4) != (uint64_t)i)
            return -3;

        if (i == 0) {
            if (ev[0] != POOL_KEL_KIND_ICP || ev[2] > POOL_ADDR_SEC_MAX ||
                !pool_is_zero(ev + 12, 32))
                return -4;
        } else {
            if (ev[0] != POOL_KEL_KIND_ROT || ev[2] != 0 ||
                !pool_is_zero(ev + 108, 32))
                return -5;
            if (!pool_ct_eq(ev + 12, st->tip, 32))
                return -6;          /* not chained to the prior event */
            if (pool_ident_next_digest(ev + 44, d))
                return -7;
            if (!pool_ct_eq(d, st->next, 32))
                return -8;          /* key was not pre-committed */
        }

        if (!kel_sig_ok(ev))
            return -9;
        if (pool_kel_event_digest(ev, d))
            return -7;

        if (i == 0) {
            memcpy(st->aid, d, 32);
            st->sec = ev[2];
            st->org = pool_get_be64(ev + 108);
            st->segment = pool_get_be64(ev + 116);
        }
        memcpy(st->tip, d, 32);
        memcpy(st->key, ev + 44, 32);
        memcpy(st->next, ev + 76, 32);
        st->sn = (uint64_t)i;
    }

    if (!pool_ident_sec_ok(st->aid, st->sec))
        return -10;
    if (pool_addr_node(st->aid, st->sec, st->org, st->segment, st->addr))
        return -7;
    return 0;
}

/* ---- handshake-key certificate ---- */

void pool_hscert_msg(uint8_t out[POOL_HSCERT_MSG_LEN], const uint8_t aid[32],
                     uint64_t sn, const uint8_t hs_pub[32])
{
    memcpy(out, lbl_hscert, sizeof(lbl_hscert) - 1);
    memcpy(out + 14, aid, 32);
    pool_put_be64(out + 46, sn);
    memcpy(out + 54, hs_pub, 32);
}

int pool_hscert_sign(const uint8_t sk[64], const uint8_t aid[32], uint64_t sn,
                     const uint8_t hs_pub[32], uint8_t sig[64])
{
    uint8_t msg[POOL_HSCERT_MSG_LEN];

    pool_hscert_msg(msg, aid, sn, hs_pub);
    return pool_ed25519_sign(sk, msg, sizeof(msg), sig);
}

int pool_hscert_verify(const struct pool_kel_state *st, uint64_t sn,
                       const uint8_t hs_pub[32], const uint8_t sig[64])
{
    uint8_t msg[POOL_HSCERT_MSG_LEN];

    if (sn != st->sn)
        return -1;      /* signed by a key the log has rotated away */
    pool_hscert_msg(msg, st->aid, sn, hs_pub);
    return pool_ed25519_verify(st->key, msg, sizeof(msg), sig) == 0 ? 0 : -1;
}
