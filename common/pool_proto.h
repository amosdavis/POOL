/*
 * pool_proto.h - POOL Protocol Platform-Independent Definitions
 *
 * This header provides all protocol constants, packet formats, and
 * state machine definitions needed to implement POOL on any platform.
 * Wire version: POOL_VERSION (5). It depends only on <stdint.h> and
 * <stddef.h>; linux/pool.h repeats the same numbers for the kernel module
 * and its tools, and the two must carry identical values.
 *
 * Platform-specific code (crypto, networking, memory) is abstracted
 * through the pool_platform.h interface.
 */

#ifndef POOL_PROTO_H
#define POOL_PROTO_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/stddef.h>
#else
#include <stdint.h>
#include <stddef.h>
#endif

/* ---- Protocol Constants ---- */

/*
 * The one wire version. v5 is the identity handshake of pool_hs2.h with the
 * ML-KEM-768 hybrid always on, receive credit (spec 14), per-direction
 * traffic keys, and a 48-byte header that the AEAD authenticates as
 * associated data. Nothing older is spoken: v3 and v4 shared one traffic key
 * between both directions (a reflected packet authenticated), and v1/v2 had
 * no flow control. A peer that opens with any other version gets CLOSE
 * VERSION_MISMATCH.
 */
#define POOL_VERSION            5
#define POOL_KEY_SIZE           32  /* X25519 / ChaCha20 key */

/* ---- ML-KEM-768 (FIPS 203) sizes ----
 *
 * Owned here rather than in linux/pool_mlkem.h because common/pool_hs2.h
 * needs them to lay out the v3 CHALLENGE and RESPONSE, and common/ sits
 * above linux/ in the architecture model — an include the other way would
 * be drift. linux/pool_mlkem.h includes this header and aliases them, so
 * there is still one number per concept. FIPS 203 section 4.1 fixes all
 * four; nothing here is tunable. */
#define POOL_MLKEM768_PKBYTES    1184 /* (k=3) public key: t_hat || rho */
#define POOL_MLKEM768_SKBYTES    2400 /* secret key: s_hat || t_hat || H(t_hat) || z */
#define POOL_MLKEM768_CTBYTES    1088 /* ciphertext: 3 compressed polyvecs + 1 */
#define POOL_MLKEM768_SSBYTES    32   /* shared secret */
#define POOL_NONCE_SIZE         12  /* ChaCha20-Poly1305 */
#define POOL_TAG_SIZE           16  /* Poly1305 */
#define POOL_HMAC_SIZE          32  /* HMAC-SHA256 (handshake proofs, config hashes) */
#define POOL_SESSION_ID_SIZE    16
#define POOL_ADDR_SIZE          32  /* 256-bit POOL address */
#define POOL_HEADER_SIZE        48
#define POOL_MAX_PAYLOAD        65535
#define POOL_DEFAULT_MTU        1400
#define POOL_MIN_MTU            512
#define POOL_HEARTBEAT_SEC      5
#define POOL_REKEY_PACKETS      ((uint32_t)1 << 28)
#define POOL_REKEY_SEC          3600
#define POOL_MAX_SESSIONS       64
#define POOL_MAX_CHANNELS       256
#define POOL_LISTEN_PORT        9253
#define POOL_PUZZLE_DIFFICULTY  16  /* minimum, spec 13.8 (P11) */
#define POOL_MAX_FRAGS          256
#define POOL_FRAG_TIMEOUT_MS    5000
#define POOL_IP_PROTO           253  /* RFC 3692 experimental protocol number */

/* Transport modes */
#define POOL_TRANSPORT_TCP      0    /* POOL over a TCP connection (the migration path) */
#define POOL_TRANSPORT_RAW      1    /* POOL as IP protocol 253, no TCP underneath */
#define POOL_TRANSPORT_AUTO     2    /* Try IP 253 first, fall back to TCP */

/* ---- Packet Types (4 bits) ---- */

#define POOL_PKT_INIT           0x0
#define POOL_PKT_CHALLENGE      0x1
#define POOL_PKT_RESPONSE       0x2
#define POOL_PKT_DATA           0x3
#define POOL_PKT_ACK            0x4
#define POOL_PKT_HEARTBEAT      0x5
#define POOL_PKT_REKEY          0x6
#define POOL_PKT_CLOSE          0x7
#define POOL_PKT_CONFIG         0x8
#define POOL_PKT_ROLLBACK       0x9
#define POOL_PKT_DISCOVER       0xA
#define POOL_PKT_JOURNAL        0xB
/* 0xC was INTEGRITY, a challenge the peer answered with the session key.
 * Every authenticated packet already proves that, and the answer reused the
 * packet's own AEAD nonce, so v5 has no such packet; 0xC is unassigned. */

/* ---- Flags (16 bits) ---- */

#define POOL_FLAG_ENCRYPTED     (1 << 0)
#define POOL_FLAG_COMPRESSED    (1 << 1)
#define POOL_FLAG_PRIORITY      (1 << 2)
#define POOL_FLAG_FRAGMENT      (1 << 3)
#define POOL_FLAG_LAST_FRAG     (1 << 4)
#define POOL_FLAG_REQUIRE_ACK   (1 << 5)
#define POOL_FLAG_TELEMETRY     (1 << 6)
#define POOL_FLAG_ROLLBACK_RDY  (1 << 7)
#define POOL_FLAG_CONFIG_LOCK   (1 << 8)
#define POOL_FLAG_JOURNAL_SYNC  (1 << 9)
#define POOL_FLAG_PARTIAL       (1 << 10)
#define POOL_FLAG_CONFIG_CONFIRM_REQ (1 << 11)
/* Set on every session packet the responder (the side that accepted the
 * handshake) sends, clear on the initiator's. The header is authenticated,
 * so a packet reflected back at its sender is refused, and on IP 253 the
 * flag tells the two ends of one session apart when both live in one node. */
#define POOL_FLAG_RESPONDER     (1 << 12)
#define POOL_FLAG_RESERVED_MASK 0xE000  /* bits 13-15: zero, refused if set */

/* ---- Session States ---- */

#define POOL_STATE_IDLE         0
#define POOL_STATE_INIT_SENT    1
#define POOL_STATE_CHALLENGED   2
#define POOL_STATE_ESTABLISHED  3
#define POOL_STATE_REKEYING     4
#define POOL_STATE_CLOSING      5

/* ---- Error Codes ---- */

/* CLOSE codes. These are wire values and must equal linux/pool.h's; the
 * two lists used to disagree (0x02 was SESSION_FULL here and DECRYPT_FAIL
 * there), so a CLOSE meant different things to the two engines. */
#define POOL_ERR_NONE            0x00
#define POOL_ERR_AUTH_FAIL       0x01
#define POOL_ERR_DECRYPT_FAIL    0x02
#define POOL_ERR_SEQ_INVALID     0x03
#define POOL_ERR_FRAG_TIMEOUT    0x04
#define POOL_ERR_MTU_EXCEEDED    0x05
#define POOL_ERR_CONFIG_REJECT   0x06
#define POOL_ERR_REKEY_FAIL      0x07
#define POOL_ERR_JOURNAL_FULL    0x08
#define POOL_ERR_OVERLOAD        0x09
#define POOL_ERR_VERSION_MISMATCH 0x0A
#define POOL_ERR_SESSION_FULL    0x0B
#define POOL_ERR_NO_SERVICE      0x0C  /* nothing listens on the service asked for */

/* ---- On-wire Packet Header (48 bytes, packed) ----
 *
 * On an established session the whole header is the AEAD's associated
 * data and the payload is ChaCha20-Poly1305 ciphertext followed by its
 * 16-byte tag, so one tag covers header and payload; v4's separate
 * HMAC-SHA256 field is gone. payload_len counts the tag. Handshake packets
 * (INIT, CHALLENGE, RESPONSE, ACK and a handshake CLOSE) travel before any
 * key exists and are bound by the handshake transcript instead.
 *
 * seq is the AEAD nonce's counter: nonce = prefix || be64(seq), where the
 * 4-byte prefix comes out of the same key derivation as the key, and the
 * key belongs to one direction of one session epoch, so a nonce never
 * repeats under a key. On IP 253 the handshake carries the initiator's
 * random handshake id in seq, since there is no connection to name it. */

#pragma pack(push, 1)

struct pool_header {
    uint8_t  ver_type;          /* upper 4 = version, lower 4 = type */
    uint8_t  reserved0;
    uint16_t flags;
    uint64_t seq;
    uint64_t ack;
    uint8_t  session_id[POOL_SESSION_ID_SIZE];
    uint64_t timestamp;
    uint16_t payload_len;
    uint8_t  channel;
    uint8_t  reserved1;
};

/* ---- IP 253 transport header (24 bytes, first in every session payload)
 *
 * IP gives no delivery guarantee, so on a raw session the first 24 bytes
 * of every packet's plaintext carry selective-repeat ARQ state (inside the
 * AEAD, so a forger cannot ack or nack anything). rseq 0 marks a packet
 * that is never retransmitted (MTU probes, CLOSE, pure acks); every other
 * packet is delivered to the session exactly once and in rseq order. TCP
 * sessions do not carry it. */

#define POOL_RAW_TH_SIZE        24

struct pool_raw_th {
    uint64_t rseq;     /* reliable sequence number, big-endian; 0 = unreliable */
    uint64_t rack;     /* big-endian: every rseq below this has arrived */
    uint64_t rsack;    /* big-endian bitmap: bit i = rseq rack + 1 + i arrived */
};

/* ---- Telemetry (embedded in HEARTBEAT payload) ---- */

struct pool_telemetry {
    uint64_t rtt_ns;
    uint64_t jitter_ns;
    uint32_t loss_rate_ppm;
    uint32_t throughput_bps;
    uint16_t mtu_current;
    uint16_t queue_depth;
    uint64_t uptime_ns;
    uint32_t rekey_count;
    uint32_t config_version;
    uint32_t state_digest;       /* T4: CRC32 of session state for cross-peer verification */
    uint64_t journal_head;       /* T7: truncated journal Merkle chain head commitment */
};

/* ---- Handshake Payloads ----
 * Version 2 payloads are byte layouts in pool_hs2.h (not packed structs). */

/* ---- Fragment Header (8 bytes, prefixed to fragmented DATA) ---- */

struct pool_frag_header {
    uint32_t msg_id;
    uint16_t frag_offset;
    uint16_t total_len;
};

/* ---- Discover Payload ---- */

struct pool_discover_payload {
    uint16_t probe_mtu;
};

/* Compile-time check of the wire sizes above. */
typedef char pool_header_size_check[(sizeof(struct pool_header) == POOL_HEADER_SIZE) ? 1 : -1];
typedef char pool_raw_th_size_check[(sizeof(struct pool_raw_th) == POOL_RAW_TH_SIZE) ? 1 : -1];

#pragma pack(pop)

/* ---- Inline Helpers ---- */

static inline uint8_t pool_pkt_version(const struct pool_header *h)
{
    return (h->ver_type >> 4) & 0x0F;
}

static inline uint8_t pool_pkt_type(const struct pool_header *h)
{
    return h->ver_type & 0x0F;
}

static inline uint8_t pool_make_ver_type(uint8_t version, uint8_t type)
{
    return (uint8_t)((version << 4) | (type & 0x0F));
}

#endif /* POOL_PROTO_H */
