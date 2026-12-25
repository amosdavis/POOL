/*
 * pool_ident.h - POOL v2 node identity
 *
 * A node's identity is a key event log (KEL) that follows KERI's rules in
 * POOL's own fixed binary format:
 *
 *   - The inception event (sn 0) names the first Ed25519 signing key and
 *     commits to the next one by digest (pre-rotation).
 *   - Each rotation event reveals the key committed by the event before it,
 *     is signed by that key, and commits to the following key.
 *   - The AID is the digest of the inception event and never changes.
 *
 * The node's 32-byte POOL address is derived from the AID, so the address
 * proves who owns it: anyone can check a KEL against an address with no CA,
 * DNS, blockchain or witness servers.
 *
 * The signing key is not the session key. At each module load the node makes
 * a new RAM-only X25519 handshake key and the current signing key certifies
 * it (pool_hscert_*). Peers check that certificate before solving a puzzle.
 *
 * Frame layer: no kernel or libc dependencies beyond memcpy/memset. SHA-256
 * comes from the platform (pool_ident_sha256); Ed25519 is pool_ed25519.c.
 */
#ifndef POOL_IDENT_H
#define POOL_IDENT_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#include <stddef.h>
#endif

/* ---- Address (32 bytes, big-endian fields) ----
 *   [0]      type: POOL_ADDR_TYPE_NODE or POOL_ADDR_TYPE_EPHEMERAL
 *   [1]      format: POOL_ADDR_FORMAT
 *   [2]      sec: grinding cost, 16*sec leading zero bits of H(sec, AID)
 *   [3]      reserved, zero
 *   [4..11]  org id
 *   [12..19] segment id
 *   [20..27] node id: first 8 bytes of H("pool-v2-node-id" || AID)
 *            (ephemeral: H("pool-v2-eph-id" || client key))
 *   [28..31] CRC-32 of bytes 0..27 (typo check only, see spec 13.11)
 */
#define POOL_ADDR_LEN             32
#define POOL_ADDR_FORMAT          0x02
#ifndef POOL_ADDR_TYPE_NODE
#define POOL_ADDR_TYPE_NODE       0x01
#define POOL_ADDR_TYPE_EPHEMERAL  0x02
#endif
#define POOL_ADDR_SEC_MAX         3

/* ---- Key event (212 bytes = 148-byte body + 64-byte signature) ----
 *   [0]       kind: POOL_KEL_KIND_ICP or POOL_KEL_KIND_ROT
 *   [1]       version: POOL_KEL_VERSION
 *   [2]       sec (inception only)
 *   [3]       reserved, zero
 *   [4..11]   sn
 *   [12..43]  prior event digest (inception: zero)
 *   [44..75]  k: Ed25519 signing key in force from this event
 *   [76..107] n: H("pool-v2-next" || next signing key)
 *   [108..115] org id (inception only)
 *   [116..123] segment id (inception only)
 *   [124..139] modifier (inception only; ground for the sec condition)
 *   [140..147] reserved, zero
 *   [148..211] Ed25519 signature by k over "pool-v2-kel" || body
 * Event digest: H("pool-v2-event" || body). AID = digest of the inception.
 */
#define POOL_KEL_BODY_LEN     148
#define POOL_KEL_SIG_LEN      64
#define POOL_KEL_EVENT_LEN    212
#define POOL_KEL_MAX_EVENTS   64
#define POOL_KEL_MAX_LEN      (POOL_KEL_EVENT_LEN * POOL_KEL_MAX_EVENTS)
#define POOL_KEL_KIND_ICP     1
#define POOL_KEL_KIND_ROT     2
#define POOL_KEL_VERSION      1

/* Handshake-key certificate message:
 *   "pool-v2-hscert" || AID || sn (u64) || X25519 handshake public key */
#define POOL_HSCERT_MSG_LEN   86

struct pool_iov {
    const void *base;
    size_t len;
};

/* Platform hook: SHA-256 of the concatenation of n parts. Returns 0.
 * Kernel: linux/pool_crypto.c (crypto API). Userspace: the linking tool. */
int pool_ident_sha256(const struct pool_iov *v, int n, uint8_t out[32]);

/* What a verified KEL proves. */
struct pool_kel_state {
    uint8_t  aid[32];
    uint8_t  addr[POOL_ADDR_LEN];   /* the node address the KEL owns */
    uint8_t  key[32];               /* current signing key */
    uint8_t  next[32];              /* commitment to the next signing key */
    uint8_t  tip[32];               /* digest of the last event */
    uint64_t sn;                    /* sn of the last event */
    uint64_t org;
    uint64_t segment;
    uint8_t  sec;
};

/* Verify a whole KEL (events back to back, inception first).
 * Returns 0 and fills st, or a negative value if anything is wrong. */
int pool_kel_verify(const uint8_t *kel, size_t len, struct pool_kel_state *st);

/* Digest of one event body. */
int pool_kel_event_digest(const uint8_t body[POOL_KEL_BODY_LEN],
                          uint8_t out[32]);

/* H("pool-v2-next" || pk): the pre-rotation commitment to pk. */
int pool_ident_next_digest(const uint8_t pk[32], uint8_t out[32]);

/* 1 if H("pool-v2-sec" || aid) has at least 16*sec leading zero bits. */
int pool_ident_sec_ok(const uint8_t aid[32], uint8_t sec);

/* Build an inception event signed by sk (Ed25519 seed||pk). The caller
 * grinds modifier until pool_ident_sec_ok() holds for the event digest. */
int pool_kel_make_icp(uint8_t ev[POOL_KEL_EVENT_LEN],
                      const uint8_t sk[64], const uint8_t next_pk[32],
                      uint8_t sec, uint64_t org, uint64_t segment,
                      const uint8_t modifier[16]);

/* Build the rotation that follows st: sk_new must be the key st->next
 * commits to; next_pk is the key the new event commits to. */
int pool_kel_make_rot(uint8_t ev[POOL_KEL_EVENT_LEN],
                      const struct pool_kel_state *st,
                      const uint8_t sk_new[64], const uint8_t next_pk[32]);

/* Addresses */
int pool_addr_node(const uint8_t aid[32], uint8_t sec, uint64_t org,
                   uint64_t segment, uint8_t out[POOL_ADDR_LEN]);
int pool_addr_ephemeral(const uint8_t client_key[32],
                        uint8_t out[POOL_ADDR_LEN]);
/* Format, type, reserved and CRC checks. Returns 0 if well formed. */
int pool_addr_check(const uint8_t addr[POOL_ADDR_LEN]);
uint32_t pool_ident_crc32(const uint8_t *p, size_t n);

/* Handshake-key certificate */
void pool_hscert_msg(uint8_t out[POOL_HSCERT_MSG_LEN], const uint8_t aid[32],
                     uint64_t sn, const uint8_t hs_pub[32]);
int pool_hscert_sign(const uint8_t sk[64], const uint8_t aid[32], uint64_t sn,
                     const uint8_t hs_pub[32], uint8_t sig[64]);
/* Checks sig against the KEL's current key; sn must equal st->sn. */
int pool_hscert_verify(const struct pool_kel_state *st, uint64_t sn,
                       const uint8_t hs_pub[32], const uint8_t sig[64]);

/* Big-endian helpers shared with pool_hs2.c */
void pool_put_be16(uint8_t *p, uint16_t v);
void pool_put_be32(uint8_t *p, uint32_t v);
void pool_put_be64(uint8_t *p, uint64_t v);
uint16_t pool_get_be16(const uint8_t *p);
uint32_t pool_get_be32(const uint8_t *p);
uint64_t pool_get_be64(const uint8_t *p);
/* Constant-time equality: 1 if equal. */
int pool_ct_eq(const uint8_t *a, const uint8_t *b, size_t n);
int pool_is_zero(const uint8_t *p, size_t n);

#endif /* POOL_IDENT_H */
