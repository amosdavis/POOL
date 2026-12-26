/*
 * pool.h - POOL Protocol public API header
 *
 * Protected Orchestrated Overlay Link (POOL), wire version 5.
 * Shared between kernel module and userspace tools.
 *
 * A node's address is derived from a KERI-style key event log
 * (common/pool_ident.h); the handshake is the sealed-puzzle exchange in
 * common/pool_hs2.h with the ML-KEM-768 hybrid always on. POOL runs as IP
 * protocol 253 where the network carries it, and over a TCP connection
 * where it does not (the migration path); the packets are the same either
 * way. No earlier version is spoken.
 */
#ifndef _POOL_H
#define _POOL_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <stdint.h>
#ifndef _WIN32
#include <sys/ioctl.h>
#endif
#endif

/* ---- Protocol Constants ---- */

/* The one wire version (common/pool_proto.h says what v5 is and why v3/v4
 * are refused). The two headers must carry the same value. */
#define POOL_VERSION            5
#define POOL_HEADER_SIZE        48
#define POOL_HMAC_SIZE          32  /* HMAC-SHA256: handshake proofs, config hashes */
#define POOL_SESSION_ID_SIZE    16  /* 128-bit */
#define POOL_KEY_SIZE           32  /* X25519 / ChaCha20 */
#define POOL_NONCE_SIZE         12  /* ChaCha20-Poly1305 */
#define POOL_TAG_SIZE           16  /* Poly1305 */
#define POOL_ADDR_SIZE          32  /* 256-bit address */
/* A POOL address's first byte is its type (common/pool_ident.h): what
 * peer_node_addr[0] in pool_session_info and pool_peer_info says */
#ifndef POOL_ADDR_TYPE_NODE
#define POOL_ADDR_TYPE_NODE       0x01  /* a node's key event log */
#define POOL_ADDR_TYPE_EPHEMERAL  0x02  /* a key made for one session */
#endif
#define POOL_MAX_PAYLOAD        65535
#define POOL_LISTEN_BACKLOG     128
#define POOL_DEFAULT_MTU        1400
#define POOL_MIN_MTU            512

/* ML-KEM-768 (FIPS 203 §4.1) byte counts.  Duplicated from
 * common/pool_proto.h for the same reason POOL_VERSION and the rest of the
 * wire constants are: a consumer of this header must not have to reach for
 * the platform-independent one.  Nothing here is tunable. */
#define POOL_MLKEM768_PKBYTES    1184 /* (k=3) public key: t_hat || rho */
#define POOL_MLKEM768_SKBYTES    2400 /* secret key: s_hat || t_hat || H(t_hat) || z */
#define POOL_MLKEM768_CTBYTES    1088 /* ciphertext: 3 compressed polyvecs + 1 */
#define POOL_MLKEM768_SSBYTES    32   /* shared secret */

/* IPv4-mapped IPv6 address helpers: ::ffff:x.x.x.x */
static inline void pool_ipv4_to_mapped(uint32_t ip4, uint8_t addr[16])
{
    __builtin_memset(addr, 0, 10);
    addr[10] = 0xFF;
    addr[11] = 0xFF;
    addr[12] = (ip4 >> 24) & 0xFF;
    addr[13] = (ip4 >> 16) & 0xFF;
    addr[14] = (ip4 >> 8) & 0xFF;
    addr[15] = ip4 & 0xFF;
}

static inline uint32_t pool_mapped_to_ipv4(const uint8_t addr[16])
{
    return ((uint32_t)addr[12] << 24) | ((uint32_t)addr[13] << 16) |
           ((uint32_t)addr[14] << 8) | (uint32_t)addr[15];
}

static inline int pool_addr_is_v4mapped(const uint8_t addr[16])
{
    static const uint8_t prefix[12] = {0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF};
    return __builtin_memcmp(addr, prefix, 12) == 0;
}
#define POOL_HEARTBEAT_SEC      5
#define POOL_REKEY_PACKETS      ((uint32_t)1 << 28)  /* rekey every 256M pkts */
#define POOL_REKEY_SEC          3600  /* or every hour */

/* Sequence-number bounds (spec 13.1, P01).
 *
 * The CSPRNG start of a session's local_seq is drawn across its full 64-bit
 * range, so without a bound a start above 2^62 - 1 would collide with the
 * 2^63 rekey limit after a handful of packets, and a counter past 2^63 would
 * set the top bit of the AEAD nonce's sequence field and reuse a (key, nonce)
 * pair under this key epoch. The start is therefore masked into the low 62
 * bits (POOL_SEQ_INIT_MASK keeps bits 0..61, so the start is < 2^62), and the
 * send path refuses to advance the counter to 2^63 (POOL_SEQ_LIMIT is 2^63 -
 * 1, the highest sequence number a session may send). The heartbeat's rekey
 * (POOL_REKEY_PACKETS / POOL_REKEY_SEC) is what keeps the counter far below
 * that in practice; the send-path bound is the backstop.
 *
 * The Windows engine applies the same bounds (POOL_KM_SEQ_INIT_MASK /
 * POOL_KM_SEQ_LIMIT in windows/driver/pool_km_internal.h); the two names must
 * carry the same values. */
#define POOL_SEQ_INIT_MASK      (((uint64_t)1 << 62) - 1)  /* start < 2^62 */
#define POOL_SEQ_LIMIT          (((uint64_t)1 << 63) - 1)  /* never send >= this */

#define POOL_MAX_SESSIONS       64
#define POOL_MAX_CHANNELS       256
#define POOL_LISTEN_PORT        9253  /* default port (253 = experimental IP proto) */
#define POOL_PUZZLE_DIFFICULTY  16  /* minimum leading zero bits (spec 13.8, P11) */
#define POOL_MAX_FRAGS          256
#define POOL_FRAG_TIMEOUT_MS    5000
/* How often the RX thread re-checks a session's timers while the peer is
 * silent. POOL_FRAG_TIMEOUT_MS bounds the socket's read and so gives the
 * expiry pass a tick; this is how long it sleeps before taking the next one,
 * so an idle session costs 10 wakeups per second rather than a spinning core.
 * A fiftieth of the fragment timeout (100 ms): short next to the shortest
 * deadline it can be missing a wake-up on. */
#define POOL_RX_IDLE_POLL_MS    (POOL_FRAG_TIMEOUT_MS / 50)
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
/* 0xC was INTEGRITY; v5 has no such packet (common/pool_proto.h). */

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
/* Set on every session packet the responder sends (common/pool_proto.h) */
#define POOL_FLAG_RESPONDER     (1 << 12)
/* Bits 13-15 are reserved: sent as zero, and a session packet with any of
 * them set is refused. */
#define POOL_FLAG_RESERVED_MASK 0xE000

/* ---- On-wire packet header (48 bytes) ----
 *
 * The whole header is the AEAD's associated data on a session packet, and
 * payload_len counts the ciphertext and its 16-byte tag. See
 * common/pool_proto.h for the layout's reasoning; the two must agree. */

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
} __attribute__((packed));

/* IP 253 transport header: the first 24 plaintext bytes of every packet of
 * a raw session (common/pool_proto.h). All three fields are big-endian. */
#define POOL_RAW_TH_SIZE        24

struct pool_raw_th {
    uint64_t rseq;
    uint64_t rack;
    uint64_t rsack;
} __attribute__((packed));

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
    uint32_t state_digest;   /* T4: CRC32 of session state for cross-peer verification */
    uint64_t journal_head;   /* T7: truncated journal Merkle chain head commitment */
} __attribute__((packed));

/* ---- Handshake payloads and the 256-bit address ----
 *
 * INIT, CHALLENGE, RESPONSE and ACK payloads are byte layouts defined in
 * common/pool_hs2.h; the 32-byte address layout (type, format, sec, org,
 * segment, node id, CRC-32) is defined in common/pool_ident.h.
 */

/* ---- Journal entry ---- */

/*
 * POOL_JOURNAL_DETAIL_MAX is the storage bound for journal detail bytes:
 * the inline detail[] below is this many bytes, pool_journal_add() clamps
 * detail_len to it before either storing or hashing (so the stored length
 * and the hashed length are the same number by construction), and the
 * chain hash covers exactly those stored bytes. Every caller passes a
 * short literal today (max 19 bytes), so 64 is 3x headroom; the ring is
 * 1024 entries, so this is ~116 bytes per entry, ~119 KiB total. The old
 * 0xFFFF ceiling was a fiction: the flexible array it implied was never
 * allocated, so a detail that long was hashed and then discarded, and
 * nothing could recompute the chain from what was kept.
 */
#define POOL_JOURNAL_DETAIL_MAX 64

struct pool_journal_entry {
    uint64_t timestamp;
    uint32_t config_ver_before;
    uint32_t config_ver_after;
    uint8_t  change_hash[32];
    uint16_t change_type;
    uint16_t detail_length;
    uint8_t  detail[POOL_JOURNAL_DETAIL_MAX];
} __attribute__((packed));

/* Journal change types */
#define POOL_JOURNAL_CONNECT     1
#define POOL_JOURNAL_DISCONNECT  2
#define POOL_JOURNAL_CONFIG      3
#define POOL_JOURNAL_REKEY       4
#define POOL_JOURNAL_ERROR       5
#define POOL_JOURNAL_DATA        6

/* Error codes */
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

/* ---- Ioctl interface ---- */

#define POOL_IOC_MAGIC 'P'

/* Request codes. On Linux these are the usual ioctl numbers. On Windows
 * they only name the request for pool_dev_ioctl() (common/pool_win_compat.h)
 * and get the same layout from macros of their own: winsock2.h already
 * defines _IO, _IOR and _IOW (for ioctlsocket) and no _IOWR. */
#ifdef _WIN32
#define POOL_IOC_ENC(dir, nr, size) \
    (((uint32_t)(dir) << 30) | ((uint32_t)(size) << 16) | \
     ((uint32_t)POOL_IOC_MAGIC << 8) | (uint32_t)(nr))
#define POOL_IOC_NONE(nr)    POOL_IOC_ENC(0U, (nr), 0U)
#define POOL_IOC_R(nr, t)    POOL_IOC_ENC(2U, (nr), sizeof(t))
#define POOL_IOC_W(nr, t)    POOL_IOC_ENC(1U, (nr), sizeof(t))
#define POOL_IOC_RW(nr, t)   POOL_IOC_ENC(3U, (nr), sizeof(t))
#else
#define POOL_IOC_NONE(nr)    _IO(POOL_IOC_MAGIC, nr)
#define POOL_IOC_R(nr, t)    _IOR(POOL_IOC_MAGIC, nr, t)
#define POOL_IOC_W(nr, t)    _IOW(POOL_IOC_MAGIC, nr, t)
#define POOL_IOC_RW(nr, t)   _IOWR(POOL_IOC_MAGIC, nr, t)
#endif

/* pool_connect_req.flags */
/* Accept whichever identity the server proves, and leave the decision to
 * the caller, which reads it back from pool_session_info.peer_node_addr.
 * Without this flag a connect must name the identity it means to reach in
 * expect_addr; an all-zero expect_addr is refused with EDESTADDRREQ. */
#define POOL_CONNECT_ANY_PEER   0x01
/* Transport: TCP only, IP 253 only, or both bits for "IP 253, then TCP if
 * nothing answers". Neither bit: the module's own mode, which is AUTO,
 * the same as both bits (pool_main.c sets it at load; nothing changes it). */
#define POOL_CONNECT_TCP        0x02
#define POOL_CONNECT_RAW        0x04
/* A session closes with the /dev/pool file that made or took it, as a
 * socket's connection closes with the socket. A CAP_NET_ADMIN caller may
 * ask for one that outlives the file instead (poolctl does, so that a
 * session it makes is still there for the next poolctl); only an admin can
 * drive it after that, and it lasts until closed or POOL_IOC_STOP. */
#define POOL_CONNECT_PERSIST    0x08
#define POOL_CONNECT_FLAGS_ALL  0x0F

/* Connect to a remote POOL node */
struct pool_connect_req {
    uint8_t  peer_addr[16]; /* IPv4: stored as ::ffff:x.x.x.x (IPv4-mapped) */
    uint16_t peer_port;     /* the service port (0: POOL_LISTEN_PORT) */
    uint8_t  addr_family;   /* AF_INET or AF_INET6 */
    uint8_t  pool_version;  /* 0 or POOL_VERSION; anything else is refused */
    uint8_t  flags;         /* POOL_CONNECT_* */
    uint8_t  reserved[3];   /* must be zero */
    uint8_t  expect_addr[POOL_ADDR_SIZE]; /* the server's POOL address */
};

/* pool_listen_req.flags: which clients the listener admits. Every client
 * proves an identity; these choose which proven identities get a session.
 * 0 admits clients that prove a node identity (a key event log), refuses
 * ephemeral ones, and ignores the allowlist. */
#define POOL_LISTEN_EPHEMERAL   0x01  /* also admit ephemeral (key-only) clients */
#define POOL_LISTEN_ALLOWLIST   0x02  /* admit only addresses on POOL_IOC_PEERS' list */
#define POOL_LISTEN_PERSIST     0x04  /* CAP_NET_ADMIN: the node's, until STOP/UNLISTEN */
#define POOL_LISTEN_FLAGS_ALL   0x07

/* A listener is a service port. TCP binds it; on IP protocol 253, which has
 * no ports, the handshake names it (INIT carries the port the client asked
 * for, bound into the transcript). One node may listen on up to
 * POOL_MAX_LISTENERS ports, each with its own admission flags. A listener
 * closes with the file that opened it, and what it accepted that nobody
 * took closes with it, as a listening socket's queue does. A
 * CAP_NET_ADMIN caller may make it the node's instead, lasting until
 * POOL_IOC_UNLISTEN or POOL_IOC_STOP: POOL_LISTEN_PERSIST, or the old
 * POOL_IOC_LISTEN, which always meant that for an admin. Below port 1024
 * a caller needs CAP_NET_BIND_SERVICE, as bind() does.
 *
 * poll(), select() and epoll on a /dev/pool descriptor follow its
 * listeners: readable when POOL_IOC_ACCEPT would not wait, POLLERR when
 * the file has no listener of its own left. */
#define POOL_MAX_LISTENERS      8

struct pool_listen_req {
    uint16_t port;          /* the service port */
    uint8_t  flags;         /* POOL_LISTEN_* */
    uint8_t  reserved[5];   /* must be zero */
};

/* Take a session a listener accepted (POOL_IOC_ACCEPT). The caller becomes
 * its owner: only the owner, or a CAP_NET_ADMIN caller, may send, receive,
 * subscribe channels or close it. A caller may take sessions from the
 * listeners it opened; a CAP_NET_ADMIN caller from any. Returns the
 * session's index, or ETIMEDOUT (EAGAIN with O_NONBLOCK) if none came.
 *
 * With POOL_ACCEPT_INTO the session is owned by another /dev/pool
 * descriptor of the caller's, into_fd, rather than the listener's: it then
 * closes with that file, as an accepted socket is closed apart from the
 * listening one. POOL_ACCEPT_PERSIST is POOL_CONNECT_PERSIST's twin. */
#define POOL_ACCEPT_PERSIST     0x01
#define POOL_ACCEPT_INTO        0x02
#define POOL_ACCEPT_FLAGS_ALL   0x03

struct pool_accept_req {
    uint16_t port;          /* in: the listener's port, 0 for any it may take */
    uint16_t timeout_ms;    /* in: 0 = the module's default (5 s) */
    uint32_t session_idx;   /* out */
    uint32_t flags;         /* in: POOL_ACCEPT_* */
    int32_t  into_fd;       /* in: with POOL_ACCEPT_INTO, the owning file */
};

/* The listener's allowlist (POOL_LISTEN_ALLOWLIST) */
#define POOL_PEERS_ADD          1
#define POOL_PEERS_REMOVE       2
#define POOL_PEERS_CLEAR        3
#define POOL_PEERS_MAX          256

struct pool_peers_req {
    uint8_t  op;            /* POOL_PEERS_* */
    uint8_t  reserved[7];   /* must be zero */
    uint8_t  addr[POOL_ADDR_SIZE];
};

/* pool_send_req.flags: with no credit from the peer (spec 14), fail with
 * EAGAIN instead of waiting for it */
#define POOL_SEND_NONBLOCK  0x01

/* Send data on a session */
struct pool_send_req {
    uint32_t session_idx;
    uint8_t  channel;
    uint16_t flags;
    uint16_t reserved;
    uint32_t len;
    uint64_t data_ptr;  /* userspace pointer */
};

/* Receive data from a session */
struct pool_recv_req {
    uint32_t session_idx;
    uint8_t  channel;   /* 0 = any channel */
    uint8_t  flags;
    /* in: idle deadline in milliseconds, 0 = the module's default (5 s).
     * Previously `reserved` and always zeroed by every caller, so naming it
     * costs nothing on the wire or in the ABI. */
    uint16_t timeout_ms;
    uint32_t len;       /* in: buffer size, out: bytes received */
    uint64_t data_ptr;  /* userspace pointer */
};

/* pool_session_info.role */
#define POOL_ROLE_INITIATOR     1   /* this end connected */
#define POOL_ROLE_RESPONDER     2   /* this end accepted */

/* Query session info */
struct pool_session_info {
    uint32_t index;
    uint8_t  peer_addr[16]; /* IPv4: stored as ::ffff:x.x.x.x (IPv4-mapped) */
    uint16_t peer_port;
    uint8_t  addr_family;   /* AF_INET or AF_INET6 */
    uint8_t  state;
    uint8_t  session_id[POOL_SESSION_ID_SIZE];
    uint64_t bytes_sent;
    uint64_t bytes_recv;
    uint64_t packets_sent;
    uint64_t packets_recv;
    uint32_t rekey_count;
    struct pool_telemetry telemetry;
    /* The identity the handshake proved for the peer: its POOL address
     * (peer_node_addr[0] is the address type, POOL_ADDR_TYPE_NODE or
     * POOL_ADDR_TYPE_EPHEMERAL) and, for a node, the sequence number of the
     * key event its log was at. An application decides who it is talking
     * to from these, not from peer_addr. */
    uint8_t  peer_node_addr[POOL_ADDR_SIZE];
    uint64_t peer_kel_sn;   /* a node's current key event; 0 for ephemeral */
    uint8_t  role;          /* POOL_ROLE_* */
    uint8_t  transport;     /* POOL_TRANSPORT_TCP or POOL_TRANSPORT_RAW */
    uint16_t service_port;  /* the service (port) the session was made for */
    uint8_t  owned;         /* 1: the calling /dev/pool file owns it */
    uint8_t  reserved[3];
};

/*
 * Any-port mode (pool_takeover.c): an application's own TCP socket that a
 * POOL client reached says so. On such a socket
 *
 *     struct pool_peer_info pi;
 *     socklen_t n = sizeof(pi);
 *     getsockopt(fd, SOL_POOL, POOL_SO_PEER, &pi, &n);
 *
 * returns 0 with the identity the handshake proved, after waiting, as a
 * first read would (SO_RCVTIMEO; EAGAIN when non-blocking), for the
 * stream to show whether it is POOL. A plain TCP connection fails with
 * ENOPROTOOPT. A socket the module never watched gets the kernel's own
 * answer for a level it does not know, which is also what a kernel without
 * POOL answers: ENOPROTOOPT, or EOPNOTSUPP from IPv4 sockets on recent
 * kernels. Either means "not POOL". ENOTCONN means the POOL handshake
 * failed or the session has ended. A service that must only talk POOL
 * closes a connection that fails this check: plain TCP clients are let in
 * on any-port ports, and this is how a service tells the two apart.
 */
#define SOL_POOL                253   /* the IP protocol number POOL uses */
#define POOL_SO_PEER            1

struct pool_peer_info {
    uint8_t  peer_node_addr[POOL_ADDR_SIZE];  /* as in pool_session_info */
    uint64_t peer_kel_sn;
    uint32_t session_idx;
    uint16_t service_port;
    uint8_t  transport;     /* POOL_TRANSPORT_TCP: any-port is TCP */
    uint8_t  reserved;
};

/* List sessions. info_size is sizeof(struct pool_session_info) as the
 * caller was built with; a mismatch is refused with EINVAL rather than
 * written past the caller's array. */
struct pool_session_list {
    uint32_t count;        /* out: number of active sessions */
    uint32_t max_sessions; /* in: size of info array */
    uint64_t info_ptr;     /* userspace pointer to pool_session_info[] */
    uint32_t info_size;    /* in: sizeof(struct pool_session_info) */
    uint32_t reserved;     /* must be zero */
};

/* Session states */
#define POOL_STATE_IDLE         0
#define POOL_STATE_INIT_SENT    1
#define POOL_STATE_CHALLENGED   2
#define POOL_STATE_ESTABLISHED  3
#define POOL_STATE_REKEYING     4
#define POOL_STATE_CLOSING      5

#define POOL_IOC_LISTEN       POOL_IOC_W(1, uint16_t)
#define POOL_IOC_CONNECT      POOL_IOC_W(2, struct pool_connect_req)
#define POOL_IOC_SEND         POOL_IOC_W(3, struct pool_send_req)
/* The 5 s the module blocks on an idle receive was a literal at this call site.
 * It is now a named default, and POOL_IOC_RECV's request struct carries a
 * per-call deadline in the uint16_t that used to be `reserved` — every caller
 * already zeroes it, so naming the field costs no wire space and no ABI change.
 * 0 means "use the default", which keeps existing callers byte-identical. */
#define POOL_RECV_TIMEOUT_MS 5000

/* Longest idle deadline POOL_IOC_RECV will honour. The request field is
 * uint16_t, so 65535 ms is its natural maximum; the clamp exists so a caller
 * that widens the value to a larger integer is bounded rather than truncated
 * into a shorter wait than it asked for. */
#define POOL_RECV_TIMEOUT_MAX_MS 65535

#define POOL_IOC_RECV         POOL_IOC_RW(4, struct pool_recv_req)
#define POOL_IOC_SESSIONS     POOL_IOC_RW(5, struct pool_session_list)
#define POOL_IOC_CLOSE_SESS   POOL_IOC_W(6, uint32_t)
#define POOL_IOC_STOP         POOL_IOC_NONE(7)
#define POOL_IOC_CHANNEL      POOL_IOC_RW(8, struct pool_channel_req)
#define POOL_IOC_HSKEY        POOL_IOC_R(9, struct pool_hskey_req)
#define POOL_IOC_SET_IDENTITY POOL_IOC_W(10, struct pool_identity_req)
#define POOL_IOC_LISTEN_EX    POOL_IOC_W(11, struct pool_listen_req)
#define POOL_IOC_PEERS        POOL_IOC_W(12, struct pool_peers_req)
#define POOL_IOC_ACCEPT       POOL_IOC_RW(13, struct pool_accept_req)
/* Stop the listener on one port (0: POOL_LISTEN_PORT): the caller's own, or
 * any for a CAP_NET_ADMIN caller. What it accepted that nobody took closes.
 * POOL_IOC_STOP stops every listener on the node. */
#define POOL_IOC_UNLISTEN     POOL_IOC_W(14, uint16_t)

/* Node identity (common/pool_ident.h). poold reads the handshake key the
 * module made at load (HSKEY), signs it with the identity's current key,
 * and hands the module the key event log and that signature
 * (SET_IDENTITY, CAP_NET_ADMIN). The module verifies both before it will
 * listen or connect. The signing key itself never enters the kernel. */
struct pool_hskey_req {
    uint8_t  pubkey[POOL_KEY_SIZE];
};

struct pool_identity_req {
    uint32_t kel_len;       /* bytes: a multiple of 212, at most 64 events */
    uint32_t reserved;
    uint64_t kel_ptr;       /* userspace pointer to the key event log */
    uint8_t  cert_sig[64];  /* Ed25519 over the handshake key (pool_hscert_msg) */
};

/* Channel management operations */
#define POOL_CHAN_SUBSCRIBE    1  /* Subscribe to receive on this channel */
#define POOL_CHAN_UNSUBSCRIBE  2  /* Unsubscribe from a channel */
#define POOL_CHAN_LIST         3  /* List active channels for a session */

/* Channel management request */
struct pool_channel_req {
    uint32_t session_idx;
    uint8_t  channel;
    uint8_t  operation;   /* POOL_CHAN_* */
    uint16_t reserved;
    uint32_t result;      /* out: result/count */
    uint64_t data_ptr;    /* for LIST: pointer to uint8_t[256] bitmap */
};

/* ---- Fragment reassembly header ---- */
struct pool_frag_header {
    uint32_t msg_id;        /* message ID for reassembly */
    uint16_t frag_offset;   /* byte offset within original message */
    uint16_t total_len;     /* total message length (in LAST_FRAG) */
} __attribute__((packed));

#endif /* _POOL_H */
