/*
 * pool_km_internal.h - Internal state and prototypes for pool.sys
 */

#ifndef POOL_KM_INTERNAL_H
#define POOL_KM_INTERNAL_H

#ifdef POOL_KM_USERMODE
/* pool_service.exe: the same engine on Win32 (see pool_km_um.h) */
#include "pool_km_um.h"
#else
#ifndef _KERNEL_MODE
#define _KERNEL_MODE 1
#endif

#include <ntddk.h>
#include <wdmsec.h>
#include <wsk.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#endif

#include "../../common/pool_proto.h"
#include "../../common/pool_ident.h"
#include "../../common/pool_hs2.h"
#include "../../common/pool_ed25519.h"
#include "../../common/pool_state.h"
#include "../../common/pool_credit.h"
/*
 * FIPS 203 ML-KEM-768, for the v3 hybrid handshake.  This is the one
 * linux/ translation unit the Windows engine compiles (windows/Makefile:
 * ENGINE_SRCS); the arithmetic is dependency-free precisely so that both
 * engines run the same numbers.
 */
#include "../../linux/pool_mlkem.h"
#include "pool_ioctl.h"
#include "pool_wfp_verdict.h"

#ifndef BCRYPT_SHA256_ALGORITHM
#define BCRYPT_SHA256_ALGORITHM            L"SHA256"
#endif
#ifndef BCRYPT_CHACHA20_POLY1305_ALGORITHM
#define BCRYPT_CHACHA20_POLY1305_ALGORITHM L"CHACHA20_POLY1305"
#endif
#ifndef BCRYPT_ALG_HANDLE_HMAC_FLAG
#define BCRYPT_ALG_HANDLE_HMAC_FLAG        0x00000008
#endif
#ifndef BCRYPT_USE_SYSTEM_PREFERRED_RNG
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG    0x00000002
#endif

#ifndef POOL_ERR_OVERLOAD
#define POOL_ERR_OVERLOAD         0x09
#endif
#ifndef POOL_ERR_VERSION_MISMATCH
#define POOL_ERR_VERSION_MISMATCH 0x0A
#endif

#define POOL_KM_TAG 'LOOP'

/* Handshake responder limits, as on Linux (linux/pool_internal.h) */
#define POOL_HS_REPLAY_SLOTS   1024  /* accepted RESPONSEs remembered */
#define POOL_HS_REPLAY_SEC     90
#define POOL_HS_MAX_INFLIGHT   64    /* accepted sockets handshaking at once */
#define POOL_HS_CHAL_RATE      256   /* CHALLENGEs per second, sustained */
#define POOL_HS_CHAL_BURST     512
#define POOL_HS_MAX_PACKETS    24
#define POOL_HS_INIT_WAIT_SEC  10
#define POOL_HS_TOTAL_SEC      30
/* The larger of a CHALLENGE and a RESPONSE at the largest version spoken:
 * the v3 RESPONSE, whose identity tail is 1088 bytes further out. See the
 * same constant in linux/pool_internal.h, which is where the arithmetic is
 * written out. */
#define POOL_HS_BUF_SIZE       (POOL_HS2_RESP_ID_FIXED_PQ + POOL_KEL_MAX_LEN)
#define POOL_HS_INIT_LEN       1200
#define POOL_KEL_FLOORS        128
#define POOL_RX_QUEUE_MAX      512
#define POOL_NET_TIMEOUT_MS    10000

/* W-P: how long WskAccept may sit with nothing to accept before the listen
 * thread looks at stop_listen / unloading again. It is a poll interval, not
 * an operation deadline: a connection that arrives wakes the IRP anyway. */
#define POOL_ACCEPT_POLL_MS    1000

/* N04 bounds the queue by count; these bound it by memory as well, per
 * session and across the engine (a peer must not be able to fill
 * non-paged pool by sending data nobody reads). Reassembly buffers count
 * against the engine-wide limit too. */
#define POOL_RX_SESS_MAX_BYTES (4u * 1024u * 1024u)
#define POOL_RX_MEM_MAX_BYTES  (32LL * 1024 * 1024)

/* Spec 14: receive credit. A session's subscribed channels share
 * POOL_RX_SESS_MAX_BYTES and POOL_RX_QUEUE_MAX messages of grants; all
 * sessions share POOL_RX_MEM_MAX_BYTES, in which every session slot keeps
 * channel 0's floor, so no session's grants can keep another from
 * starting. Grants never exceed these, so a peer within its credit never
 * reaches the queue bounds above. A send waits this long for credit. */
#define POOL_KM_CREDIT_WAIT_MS 10000

/* Fragmentation (pool_data.c): data MTU is the default path MTU less the
 * header and the AEAD tag; a fragment carries an 8-byte header. */
#define POOL_KM_FRAG_HDR       8
#define POOL_KM_DATA_MTU       (POOL_DEFAULT_MTU - POOL_HEADER_SIZE - POOL_TAG_SIZE)
#define POOL_KM_FRAG_CHUNK     (POOL_KM_DATA_MTU - POOL_KM_FRAG_HDR)
#define POOL_KM_FRAG_SLOTS     16   /* P04: reassembly slots per peer */
#define POOL_KM_FRAG_TIMEOUT_NS ((uint64_t)POOL_FRAG_TIMEOUT_MS * 1000000ULL)

/* N02: anti-replay window */
#define POOL_KM_REPLAY_WINDOW  64

/* P01: sequence numbers start below 2^62 and never pass 2^63 - 1, so the
 * counter cannot wrap within a key epoch. Every epoch's key starts its own
 * random sequence (v5), with its own replay window at the peer. */
#define POOL_KM_SEQ_INIT_MASK  ((1ULL << 62) - 1)
#define POOL_KM_SEQ_LIMIT      ((1ULL << 63) - 1)

/* v5 rekey (linux/pool_session.c, spec 13.6, P06). Either end asks when
 * its session's limits are reached -- config rekey_packets packets under
 * one key (at most POOL_REKEY_PACKETS) or rekey_sec seconds (at most
 * POOL_REKEY_SEC); a CONFIG may only lower them. REKEY payloads:
 *   REQUEST  be64 epoch || 0x01 || pub_a              (41 bytes)
 *   ANSWER   be64 epoch || 0x02 || pub_b || pub_a     (73 bytes)
 * Simultaneous requests: the initiator's stands. */
#define POOL_KM_REKEY_NONE       0
#define POOL_KM_REKEY_REQUESTED  1   /* our REQUEST is out, no ANSWER yet */
#define POOL_KM_REKEY_ANSWERED   2   /* we answered; we switch when the peer does */
#define POOL_KM_REKEY_SWITCHED   3   /* we requested, got the ANSWER, switched */
#define POOL_KM_REKEY_REQUEST      0x01
#define POOL_KM_REKEY_ANSWER       0x02
#define POOL_KM_REKEY_REQUEST_LEN  (8 + 1 + POOL_KEY_SIZE)
#define POOL_KM_REKEY_ANSWER_LEN   (8 + 1 + 2 * POOL_KEY_SIZE)
/* a request nobody answered is given up after this */
#define POOL_KM_REKEY_GIVEUP_MS    30000

/* recv_packet: authenticated but discarded */
#define POOL_KM_RX_DROP        1
/* recv_packet: a packet of another version (CLOSE VERSION_MISMATCH) */
#define POOL_KM_RX_VERSION     2

/* POOL_IOC_ACCEPT's wait when the caller gives none (linux/pool_internal.h) */
#define POOL_ACCEPT_TIMEOUT_MS 5000

/* Every caller that can open \\.\POOL (SDDL_DEVOBJ_SYS_ALL_ADM_ALL) or the
 * service pipe (SYSTEM and Administrators) is an administrator: the
 * CAP_NET_ADMIN caller of linux/pool_main.c. */
#define POOL_KM_CALLER_ADMIN   1

/* Peers send a HEARTBEAT every POOL_HEARTBEAT_SEC and answer ours with an
 * ACK; a session that hears nothing for this long is treated as dead
 * (dead peers found within ~90 s, as on Linux). */
#define POOL_KM_DEAD_PEER_SEC  90

/* P05: DISCOVER (MTU probe) answers per session: a burst, then 1 a second */
#define POOL_KM_DISCOVER_BURST 8

/* A gap in the peer's sequence numbers counts as loss, at most this much */
#define POOL_KM_LOSS_GAP_MAX   POOL_KM_REPLAY_WINDOW

/* Runtime integrity checks every this many heartbeats (~1 min, as Linux) */
#define POOL_KM_INTEGRITY_BEATS 12

/* Change journal entries kept (POOL_JOURNAL_MAX in linux/pool_journal.c) */
#define POOL_KM_JOURNAL_MAX    1024

#ifndef POOL_JOURNAL_CONNECT
#define POOL_JOURNAL_CONNECT     1
#define POOL_JOURNAL_DISCONNECT  2
#define POOL_JOURNAL_CONFIG      3
#define POOL_JOURNAL_REKEY       4
#define POOL_JOURNAL_ERROR       5
#endif

#ifdef POOL_KM_USERMODE

/* ---- Mutex, allocation and clock helpers (user mode) ---- */

typedef CRITICAL_SECTION POOL_KM_MUTEX;

static __inline void pool_km_mutex_init(POOL_KM_MUTEX *m)
{
    InitializeCriticalSection(m);
}

/* W-D: the counterpart, so a failed pool_km_sessions_init leaves nothing
 * initialised behind. A KMUTEX has no Destroy in the kernel either; this is
 * the closest each environment has. */
static __inline void pool_km_mutex_destroy(POOL_KM_MUTEX *m)
{
    DeleteCriticalSection(m);
}

static __inline void pool_km_mutex_lock(POOL_KM_MUTEX *m)
{
    EnterCriticalSection(m);
}

static __inline void pool_km_mutex_unlock(POOL_KM_MUTEX *m)
{
    LeaveCriticalSection(m);
}

static __inline void *pool_km_alloc(size_t sz)
{
    return HeapAlloc(GetProcessHeap(), 0, sz ? sz : 1);
}

static __inline void *pool_km_zalloc(size_t sz)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz ? sz : 1);
}

static __inline void pool_km_free(void *p)
{
    if (p)
        HeapFree(GetProcessHeap(), 0, p);
}

static __inline uint64_t pool_km_unix_ns(void)
{
    FILETIME ft;
    ULARGE_INTEGER u;
    const uint64_t epoch_diff_100ns = 116444736000000000ULL;
    GetSystemTimePreciseAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    if (u.QuadPart < epoch_diff_100ns)
        return 0;
    return (u.QuadPart - epoch_diff_100ns) * 100ULL;
}

static __inline uint64_t pool_km_mono_ns(void)
{
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c);
    QueryPerformanceFrequency(&f);
    return (uint64_t)(c.QuadPart / f.QuadPart) * 1000000000ULL +
           (uint64_t)(c.QuadPart % f.QuadPart) * 1000000000ULL /
           (uint64_t)f.QuadPart;
}

#else /* kernel */

/* ---- PASSIVE_LEVEL mutex helpers (safe for CNG & WSK calls) ---- */

typedef KMUTEX POOL_KM_MUTEX;

static __inline void pool_km_mutex_init(POOL_KM_MUTEX *m)
{
    KeInitializeMutex(m, 0);
}

static __inline void pool_km_mutex_lock(POOL_KM_MUTEX *m)
{
    (void)KeWaitForSingleObject(m, Executive, KernelMode, FALSE, NULL);
}

static __inline void pool_km_mutex_unlock(POOL_KM_MUTEX *m)
{
    (void)KeReleaseMutex(m, FALSE);
}

/* W-D: a KMUTEX has no Destroy; KeReleaseMutex on a mutex nobody holds is
 * the closest, and only matters under a pool-checking verifier. */
static __inline void pool_km_mutex_destroy(POOL_KM_MUTEX *m)
{
    (void)KeReleaseMutex(m, FALSE);
}

/* ---- Non-paged pool allocation helpers ---- */

static __inline void *pool_km_alloc(size_t sz)
{
    return ExAllocatePoolWithTag(NonPagedPoolNx, sz ? sz : 1, POOL_KM_TAG);
}

static __inline void *pool_km_zalloc(size_t sz)
{
    void *p = pool_km_alloc(sz);
    if (p)
        RtlZeroMemory(p, sz);
    return p;
}

static __inline void pool_km_free(void *p)
{
    if (p)
        ExFreePoolWithTag(p, POOL_KM_TAG);
}

static __inline uint64_t pool_km_unix_ns(void)
{
    LARGE_INTEGER st;
    const uint64_t epoch_diff_100ns = 116444736000000000ULL;
    KeQuerySystemTimePrecise(&st);
    if ((uint64_t)st.QuadPart < epoch_diff_100ns)
        return 0;
    return ((uint64_t)st.QuadPart - epoch_diff_100ns) * 100ULL;
}

static __inline uint64_t pool_km_mono_ns(void)
{
    return (uint64_t)KeQueryUnbiasedInterruptTime() * 100ULL;
}

#endif /* POOL_KM_USERMODE */

/* ---- Endianness & IPv4-mapped helpers ---- */

static __inline uint16_t pool_km_be16(uint16_t v)
{
    return (uint16_t)((v >> 8) | (v << 8));
}

static __inline uint32_t pool_km_be32(uint32_t v)
{
    return ((v >> 24) & 0x000000FFu) |
           ((v >> 8)  & 0x0000FF00u) |
           ((v << 8)  & 0x00FF0000u) |
           ((v << 24) & 0xFF000000u);
}

static __inline uint64_t pool_km_be64(uint64_t v)
{
    return ((uint64_t)pool_km_be32((uint32_t)(v & 0xFFFFFFFFULL)) << 32) |
           (uint64_t)pool_km_be32((uint32_t)(v >> 32));
}

static __inline void pool_km_ipv4_to_mapped(uint32_t ip4_host, uint8_t addr[16])
{
    RtlZeroMemory(addr, 10);
    addr[10] = 0xFF;
    addr[11] = 0xFF;
    addr[12] = (uint8_t)((ip4_host >> 24) & 0xFF);
    addr[13] = (uint8_t)((ip4_host >> 16) & 0xFF);
    addr[14] = (uint8_t)((ip4_host >> 8) & 0xFF);
    addr[15] = (uint8_t)(ip4_host & 0xFF);
}

static __inline uint32_t pool_km_mapped_to_ipv4(const uint8_t addr[16])
{
    return ((uint32_t)addr[12] << 24) |
           ((uint32_t)addr[13] << 16) |
           ((uint32_t)addr[14] << 8)  |
           ((uint32_t)addr[15]);
}

static __inline int pool_km_is_v4mapped(const uint8_t addr[16])
{
    static const uint8_t prefix[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF };
    return memcmp(addr, prefix, 12) == 0;
}

/* ---- WSK wrapper socket, or a stream the caller supplies ---- */

/* A socket can also run over a stream that is not a WSK/Winsock connection
 * of the engine's own: an intercepted TCP flow (pool_km_flow.c). The
 * pool_wsk_* calls then go to these. */
typedef struct _POOL_KM_STREAM_OPS {
    int  (*send_all)(void *ctx, const void *buf, uint32_t len, uint32_t timeout_ms);
    int  (*recv_all)(void *ctx, void *buf, uint32_t len, uint32_t timeout_ms);
    void (*shutdown)(void *ctx);
    void (*abort)(void *ctx);
    void (*release)(void *ctx);
} POOL_KM_STREAM_OPS;

#ifdef POOL_KM_USERMODE
typedef struct _POOL_KM_SOCKET {
    SOCKET s;
    SOCKADDR_STORAGE peer_addr;
    BOOLEAN has_peer;
    BOOLEAN is_listen;
    volatile LONG closed;
    const POOL_KM_STREAM_OPS *stream_ops;
    void *stream_ctx;
} POOL_KM_SOCKET;
#else
/*
 * rundown guards sock: every WSK call is made under rundown protection,
 * which is released as soon as the call returns (its IRP may still be
 * pending). pool_wsk_abort() runs the protection down before
 * WskCloseSocket, so no thread can be inside, or start, a call on a
 * closed socket; WskCloseSocket then cancels whatever is still pending.
 */
typedef struct _POOL_KM_SOCKET {
    PWSK_SOCKET sock;
    EX_RUNDOWN_REF rundown;
    SOCKADDR_STORAGE peer_addr;
    BOOLEAN has_peer;
    BOOLEAN is_listen;
    volatile LONG closed;
    uint16_t bypass_port;
    const POOL_KM_STREAM_OPS *stream_ops;
    void *stream_ctx;
} POOL_KM_SOCKET;
#endif

/* ---- Anti-replay window (N02) ---- */

struct pool_km_replay {
    int      seen;    /* 0 until the first packet under these keys */
    uint64_t top;     /* highest sequence accepted */
    uint64_t bitmap;  /* bit i: sequence (top - i) accepted */
};

/* ---- Per-session crypto state (v5: linux/pool_internal.h) ----
 *
 * One ChaCha20-Poly1305 key per direction and epoch, each with the four
 * bytes that open its nonces: HKDF-SHA256 (32 zero bytes of salt, the epoch
 * secret, "pool v5 i2r" or "pool v5 r2i", 36 bytes), key = okm[0:32],
 * prefix = okm[32:36]. The nonce is prefix || be64(seq). Each receiving key
 * has its own anti-replay window (RT-K05): rx_cur is the key the peer seals
 * with now, rx_alt the next epoch's (NEXT) during a rekey or the last
 * epoch's (OLD) for POOL_KM_REKEY_GRACE_MS after one.
 */
struct pool_km_traffic_key {
    uint8_t  key[POOL_KEY_SIZE];
    uint8_t  prefix[4];      /* nonce[0:3], session- and direction-unique */
    uint8_t  valid;
};

struct pool_km_rx_key {
    struct pool_km_traffic_key k;
    struct pool_km_replay replay;
};

#define POOL_KM_RXK_NONE   0
#define POOL_KM_RXK_NEXT   1   /* the next epoch's key; the peer has not used it */
#define POOL_KM_RXK_OLD    2   /* the last epoch's key, for packets in flight */

#define POOL_KM_REKEY_GRACE_MS 3000

/* pool_km_open_packet: -EALREADY and -EBADMSG on Linux */
#define POOL_KM_OPEN_REPLAYED  (-2)   /* every key that could open it saw it */
#define POOL_KM_OPEN_BADMSG    (-1)   /* no receiving key opens it */

typedef struct _POOL_KM_CRYPTO {
    uint8_t  local_privkey[POOL_KEY_SIZE];   /* handshake ephemeral */
    uint8_t  local_pubkey[POOL_KEY_SIZE];
    uint8_t  remote_pubkey[POOL_KEY_SIZE];
    uint8_t  shared_secret[POOL_KEY_SIZE];   /* chain secret of this epoch */
    uint8_t  next_secret[POOL_KEY_SIZE];     /* the next one, during a rekey */
    uint8_t  role;                           /* POOL_ROLE_INITIATOR / _RESPONDER */
    struct pool_km_traffic_key tx;           /* this end seals with it */
    struct pool_km_traffic_key tx_next;      /* answerer: sealed with once settled */
    uint64_t tx_next_seq;                    /* tx_next's random first sequence */
    struct pool_km_rx_key rx_cur;
    struct pool_km_rx_key rx_alt;
    uint8_t  rx_alt_state;                   /* POOL_KM_RXK_* */
    uint64_t rx_alt_until_ns;                /* an OLD key is wiped after this */
    /* L3-09: no seq_key; the sequence start comes from pool_km_random() */
    uint64_t local_seq;                      /* last sequence sealed under tx */
    uint64_t remote_seq;                     /* last sequence opened */
    uint32_t packets_since_rekey;            /* sealed under tx */
    uint64_t last_rekey_ns;                  /* tx last changed (mono) */
} POOL_KM_CRYPTO;

/* ---- Runtime configuration (linux/pool_config.c) ---- */

struct pool_km_rtconfig {
    uint32_t version;
    uint32_t prev_version;
    uint8_t  config_hash[POOL_HMAC_SIZE];
    uint8_t  prev_hash[POOL_HMAC_SIZE];
    uint64_t timestamp;
    uint64_t rollback_deadline_ns;   /* mono; 0 once confirmed */
    uint32_t rekey_packets;          /* never above POOL_REKEY_PACKETS */
    uint32_t rekey_sec;              /* never above POOL_REKEY_SEC */
    uint16_t heartbeat_sec;
    uint16_t mtu_min;
    uint16_t mtu_max;
};

struct pool_km_session_config {
    struct pool_km_rtconfig cur;             /* in force */
    struct pool_km_rtconfig last_confirmed;  /* what a rollback restores */
    struct pool_km_rtconfig prev;            /* the one cur replaced */
    int tentative;                           /* cur is unconfirmed */
};

/* Who drives a session or a listener (linux/pool_main.c): a \\.\POOL
 * handle's FILE_OBJECT in the driver, a descriptor's anchor in the service.
 * NULL is nobody's: the node's own. */
typedef const void *POOL_KM_OWNER;

/* ---- RX queue entry ---- */

typedef struct _POOL_KM_RX_ITEM {
    LIST_ENTRY link;
    uint8_t    channel;
    uint32_t   len;
    uint8_t   *data;
} POOL_KM_RX_ITEM;

/* ---- Fragment reassembly slot (P04; pool_data.c S03/S04) ---- */

/*
 * Round-5: one covered half-open byte range [off, off + len). A slot keeps
 * a sorted, merged set of these and a message is complete only when they
 * cover EVERY byte of [0, total_len) -- completion is coverage, never the
 * LAST_FRAG flag (linux/pool_data.c's Round-5 H1, same semantics).
 */
struct pool_km_frag_range {
    uint32_t off;
    uint32_t len;
};

/* A slot tracks at most this many disjoint covered ranges (linux:
 * POOL_FRAG_RANGES_MAX). Over TCP the fragments of a message arrive in
 * order, so the set stays small; the cap bounds what a peer can make us
 * hold per in-flight message. */
#define POOL_KM_FRAG_RANGES_MAX 64

struct pool_km_frag {
    uint8_t  *data;       /* NULL: slot free */
    uint32_t  msg_id;
    uint32_t  total_len;
    uint32_t  received;   /* covered bytes, never above total_len */
    uint64_t  start_ns;
    uint8_t   channel;
    struct pool_km_frag_range ranges[POOL_KM_FRAG_RANGES_MAX];
    uint32_t  nranges;    /* disjoint covered ranges, sorted by off */
};

/* ---- Spec 14: one session's receive credit (g_pool.credit_lock) ---- */

struct pool_km_credit {
    struct pool_credit_tx tx[POOL_CREDIT_CHANNELS];   /* what we may send */
    struct pool_credit_rx rx[POOL_CREDIT_CHANNELS];   /* what we granted */
    uint64_t held_msgs;     /* sum of pool_credit_rx_held_*() over rx[] */
    uint64_t held_bytes;
    uint32_t subscribed;    /* channels with rx[].subscribed */
};

/* ---- Per-session state ---- */

typedef struct _POOL_KM_SESSION {
    volatile LONG active;
    uint8_t  state;
    /* The protocol version this session was established at, and the only
     * one it accepts thereafter: POOL pins a version per endpoint and never
     * negotiates one. Always POOL_VERSION (5): one version is spoken. */
    uint8_t  version;
    uint8_t  role;               /* POOL_ROLE_*: this end's */
    uint8_t  transport;          /* POOL_TRANSPORT_TCP: IP 253 is not here */
    uint16_t service_port;       /* the service the handshake was for */
    uint8_t  session_id[POOL_SESSION_ID_SIZE];
    uint8_t  peer_addr[16];
    uint16_t peer_port;
    uint8_t  addr_family;

    POOL_KM_SOCKET *sock;
    POOL_KM_CRYPTO crypto;

    uint8_t  peer_node_addr[POOL_ADDR_SIZE];
    uint64_t peer_kel_sn;

    struct pool_telemetry telemetry;
    uint64_t connect_time_ns;
    uint64_t last_send_ns;
    uint64_t bytes_sent;
    uint64_t bytes_recv;
    uint64_t packets_sent;
    uint64_t packets_recv;
    uint64_t expected_remote_seq;
    uint32_t rekey_count;

    LIST_ENTRY rx_queue;
    uint32_t rx_queue_count;
    KSPIN_LOCK rx_lock;
    KEVENT rx_event;

    PKTHREAD rx_thread;
    volatile LONG stop_rx;

    /* RX memory accounting (under rx_lock) */
    uint32_t rx_queue_bytes;

    /* last authenticated packet from the peer (dead-peer detection) */
    volatile uint64_t last_recv_ns;

    /* P04: reassembly; touched only by the rx thread, and by
     * close_session after that thread has been joined (S02) */
    struct pool_km_frag frags[POOL_KM_FRAG_SLOTS];
    volatile LONG next_msg_id;

    BOOLEAN  flow_owned;         /* owned by an intercepted flow (pool_km_flow.c) */

    /* Ownership (linux/pool_main.c, sessions_lock). owner: the descriptor
     * that made or took it; acceptable: a listener's, not taken yet. */
    POOL_KM_OWNER owner;
    BOOLEAN  owner_persist;      /* outlives its owner's descriptor */
    BOOLEAN  acceptable;
    uint64_t listen_id;          /* the listener that accepted it */

    /* v5 rekey (linux/pool_session.c): REQUEST/ANSWER, all the rx thread's
     * but rekey_wanted, which the heartbeat and the send path set */
    uint8_t  rekey_state;        /* POOL_KM_REKEY_* */
    volatile LONG rekey_wanted;
    uint64_t rekey_epoch;        /* epochs completed */
    uint64_t rekey_started_ns;
    uint8_t  rekey_priv[POOL_KEY_SIZE];
    uint8_t  rekey_pub[POOL_KEY_SIZE];

    /* the session's limits, which a peer's CONFIG may only lower */
    struct pool_km_session_config config;
    uint16_t mtu_current;        /* POOL_DEFAULT_MTU inside the config window */
    uint64_t last_beat_ns;

    /* T2 (RT-S02): a second copy of crypto.local_seq (send_lock) */
    uint64_t shadow_local_seq;

    /* Telemetry: .telemetry holds this end's own measurements */
    uint64_t packets_lost;       /* gaps in the peer's sequence (rx thread) */
    uint64_t tput_ns;            /* start of the throughput interval */
    uint64_t tput_bytes;         /* bytes_sent at that start */
    uint64_t peer_journal_head;  /* T7: from the peer's heartbeats */
    uint64_t peer_journal_logged;

    /* P05: DISCOVER answers (rx thread) */
    uint32_t disc_tokens;
    uint64_t disc_refill_ns;

    /* ROB-05: authenticated packets that could not be used */
    volatile LONG64 proto_errors;

    /* Spec 14: receive credit (g_pool.credit_lock), made when the session
     * is established and freed by close_session, and the senders waiting
     * for credit (woken when the peer grants more and when the session
     * ends) */
    struct pool_km_credit *credit;
    LIST_ENTRY credit_waiters;

    POOL_KM_MUTEX send_lock;
    POOL_KM_MUTEX frag_send_lock; /* serializes fragmented sends */
    POOL_KM_MUTEX crypto_lock;
    POOL_KM_MUTEX state_lock;
    POOL_KM_MUTEX close_lock;    /* serializes pool_km_close_session */
} POOL_KM_SESSION;

/* The limits a session runs with now (linux/pool_internal.h). A slot
 * whose configuration was never set up reads 0 and gets the node's
 * default. One aligned field each, read without the rx thread's help. */
static __inline uint32_t pool_km_cfg_rekey_packets(const POOL_KM_SESSION *s)
{
    uint32_t v = *(const volatile uint32_t *)&s->config.cur.rekey_packets;

    return v ? v : POOL_REKEY_PACKETS;
}

static __inline uint32_t pool_km_cfg_rekey_sec(const POOL_KM_SESSION *s)
{
    uint32_t v = *(const volatile uint32_t *)&s->config.cur.rekey_sec;

    return v ? v : POOL_REKEY_SEC;
}

static __inline uint32_t pool_km_cfg_heartbeat_sec(const POOL_KM_SESSION *s)
{
    uint16_t v = *(const volatile uint16_t *)&s->config.cur.heartbeat_sec;

    return v ? v : POOL_HEARTBEAT_SEC;
}

/* ---- Listeners (linux/pool_net.c) ---- */

struct pool_km_listener {
    uint64_t id;                 /* 0: the slot is free */
    uint16_t port;
    uint8_t  flags;              /* POOL_LISTEN_EPHEMERAL | _ALLOWLIST */
    POOL_KM_OWNER owner;         /* NULL: the node's, until STOP */
    POOL_KM_SOCKET *sock;
    PKTHREAD thread;
    volatile LONG stop;
};

/* ---- Handshake responder tables ---- */

struct pool_km_hs_secret {
    uint32_t epoch;
    int      valid;
    uint8_t  key[32];
};

struct pool_km_hs_replay {
    uint8_t  tag[16];
    uint64_t expires_sec;
};

struct pool_km_kel_floor {
    uint8_t  aid[32];
    uint64_t sn;
    int      used;
};

/* ---- Change journal entry (linux/pool_journal.c) ---- */

struct pool_km_journal_entry {
    uint64_t timestamp;          /* Unix time, ns */
    uint16_t change_type;        /* POOL_JOURNAL_* */
    uint16_t detail_length;
    uint8_t  change_hash[32];    /* chains to the entry before */
};

/* ---- Global driver state ---- */

typedef struct _POOL_KM_GLOBAL {
    PDEVICE_OBJECT device_obj;
    BOOLEAN symlink_created;
    volatile LONG unloading;
    /* W-C: open \\.\POOL handles and device-control dispatches inside the
     * engine right now. Unload waits for both to reach zero; see
     * pool_km_main.c. */
    volatile LONG open_count;
    volatile LONG irp_users;

    /* Listeners (linux/pool_net.c): one per service port, up to
     * POOL_MAX_LISTENERS. listen_lock serializes listen, unlisten and stop;
     * listeners_lock guards the table for lookups. listen_ports mirrors the
     * ports for pool_km_is_listen_port, which runs at DISPATCH_LEVEL. */
    struct pool_km_listener listeners[POOL_MAX_LISTENERS];
    uint64_t listen_seq;
    volatile LONG listen_ports[POOL_MAX_LISTENERS];
    POOL_KM_MUTEX listen_lock;
    KSPIN_LOCK listeners_lock;

    /* POOL_IOC_ACCEPT waits here for a session to become acceptable */
    KEVENT   accept_event;

    /* POOL_IOC_PEERS: the one admission list of the node (admit_lock) */
    POOL_KM_MUTEX admit_lock;
    uint8_t  admit[POOL_PEERS_MAX][POOL_ADDR_SIZE];
    uint32_t admit_count;

    POOL_KM_SESSION sessions[POOL_MAX_SESSIONS];
    POOL_KM_MUTEX sessions_lock;

    uint8_t  node_privkey[POOL_KEY_SIZE];
    uint8_t  node_pubkey[POOL_KEY_SIZE];
    /* The responder's ML-KEM-768 keypair for v3, made at engine start and
     * never persisted (RT-C03). kem_present is clear if that KeyGen failed,
     * and a v3 connect is then refused rather than answered half-way. */
    uint8_t  node_kem_pk[POOL_MLKEM768_PKBYTES];
    uint8_t  node_kem_sk[POOL_MLKEM768_SKBYTES];
    int      kem_present;
    uint8_t  node_addr[POOL_ADDR_SIZE];

    POOL_KM_MUTEX ident_lock;
    int      ident_loaded;
    volatile LONG ident_loaded_flag; /* 1 once identity loaded; safe at DISPATCH_LEVEL */
    uint8_t *ident_kel;
    uint32_t ident_kel_len;
    struct pool_kel_state ident;
    uint8_t  ident_cert[64];

    POOL_KM_MUTEX hs_lock;
    struct pool_km_hs_secret hs_secret[POOL_HS2_EPOCHS_KEPT];
    struct pool_km_hs_replay hs_replay[POOL_HS_REPLAY_SLOTS];
    struct pool_km_kel_floor kel_floor[POOL_KEL_FLOORS];
    int      kel_floor_next;

    POOL_KM_MUTEX hs_socks_lock;
    POOL_KM_SOCKET *hs_socks[POOL_HS_MAX_INFLIGHT];
    uint16_t hs_ports[POOL_HS_MAX_INFLIGHT];   /* the listener port reached */
    PKTHREAD hs_threads[POOL_HS_MAX_INFLIGHT];
    volatile LONG hs_active[POOL_HS_MAX_INFLIGHT];

    /* bytes held in RX queues and reassembly buffers, all sessions */
    volatile LONG64 rx_mem;

    /* W-D: 1 once the session table's locks are initialised, so
     * pool_km_sessions_init_fail knows what it may destroy */
    int      sessions_ready;

    /* heartbeat thread: HEARTBEAT every hb_interval_ns, time-based rekey,
     * and sessions silent for dead_peer_ns are aborted */
    PKTHREAD hb_thread;
    KEVENT   hb_event;
    volatile LONG hb_stop;
    uint64_t hb_interval_ns;
    uint64_t dead_peer_ns;

    /* tests only: rekey after this long instead of the session's
     * rekey_sec (0: the session's configuration decides) */
    uint64_t rekey_client_ns;
    uint64_t rekey_server_ns;

    /* handshake load: sockets handshaking now (puzzle difficulty) and the
     * CHALLENGE token bucket (hs_lock) */
    volatile LONG hs_inflight;
    uint32_t hs_tokens;
    uint64_t hs_refill_ns;

    /* runtime integrity (T1, T2, T8) */
    volatile LONG integrity_compromised;
    const char *integrity_reason;
    uint32_t hb_count;
    PVOID    image_base;         /* pool.sys DriverStart, or the .exe */
    int      text_hash_valid;
    uint8_t  text_hash[32];

    /* change journal (T5, T7) */
    POOL_KM_MUTEX journal_lock;
    struct pool_km_journal_entry *journal;
    uint32_t journal_next;
    uint32_t journal_count;
    uint64_t journal_total;
    uint8_t  journal_head[32];

    /* ROB-05: all sessions, and when it was last logged */
    volatile LONG64 proto_errors;
    volatile LONG64 proto_err_log_ns;

    /* Spec 14: every session's credit, the bytes all of them hold, and how
     * many sessions have credit state */
    KSPIN_LOCK credit_lock;
    uint64_t credit_held_bytes;
    uint32_t credit_sessions;
} POOL_KM_GLOBAL;

extern POOL_KM_GLOBAL g_pool;

/* ---- pool_km_crypto.c ---- */
NTSTATUS pool_km_crypto_init(void);
void     pool_km_crypto_cleanup(void);
int      pool_km_crypto_selftest(void);
/* RFC 5869 test case 1 through pool_km_hkdf_salted, the HKDF the traffic
 * keys come from (linux/pool_crypto.c: pool_crypto_selftest_hkdf) */
int      pool_km_selftest_hkdf(void);
int      pool_km_crypto_runtime_check(void);
int      pool_km_random(uint8_t *buf, size_t len);
int      pool_km_x25519_keypair(uint8_t priv[32], uint8_t pub[32]);
int      pool_km_x25519_shared(const uint8_t priv[32], const uint8_t pub[32],
                               uint8_t out[32]);
/* v3 hybrid: the ML-KEM-768 side.  Each draws its own randomness and owns
 * the workspace; see pool_km_crypto.c for why none of them can fail at the
 * arithmetic. */
int      pool_km_mlkem_keygen(uint8_t pk[POOL_MLKEM768_PKBYTES],
                              uint8_t sk[POOL_MLKEM768_SKBYTES]);
int      pool_km_mlkem_encaps(const uint8_t pk[POOL_MLKEM768_PKBYTES],
                              uint8_t ct[POOL_MLKEM768_CTBYTES],
                              uint8_t ss[POOL_MLKEM768_SSBYTES]);
int      pool_km_mlkem_decaps(const uint8_t sk[POOL_MLKEM768_SKBYTES],
                              const uint8_t ct[POOL_MLKEM768_CTBYTES],
                              uint8_t ss[POOL_MLKEM768_SSBYTES]);
int      pool_km_hkdf_salted(const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len,
                             const uint8_t *info, size_t info_len,
                             uint8_t *okm, size_t okm_len);
int      pool_km_hkdf_zero(const uint8_t *ikm, size_t ikm_len,
                           const uint8_t *info, size_t info_len,
                           uint8_t *okm, size_t okm_len);
/* v5 session keys (linux/pool_crypto.c, same names without _km) */
int      pool_km_epoch_keys(const uint8_t secret[POOL_KEY_SIZE], uint8_t role,
                            struct pool_km_traffic_key *tx,
                            struct pool_km_traffic_key *rx);
int      pool_km_derive_keys(POOL_KM_CRYPTO *cs);
int      pool_km_rekey_secret(const uint8_t old_secret[POOL_KEY_SIZE],
                              const uint8_t dh[POOL_KEY_SIZE],
                              uint8_t out[POOL_KEY_SIZE]);
int      pool_km_stage_next(POOL_KM_CRYPTO *cs, int switch_tx_now);
int      pool_km_rx_promote(POOL_KM_CRYPTO *cs);
void     pool_km_rx_expire(POOL_KM_CRYPTO *cs, uint64_t now_ns);
int      pool_km_replay_check(const struct pool_km_replay *w, uint64_t seq);
void     pool_km_replay_commit(struct pool_km_replay *w, uint64_t seq);
uint64_t pool_km_next_seq(POOL_KM_CRYPTO *cs, uint32_t rekey_packets,
                          int *needs_rekey);
/* hdr is the 48-byte header, the whole of the AEAD's associated data */
int      pool_km_seal_packet(POOL_KM_CRYPTO *cs, const struct pool_header *hdr,
                             const uint8_t *pt, uint32_t pt_len,
                             uint8_t *ct, uint32_t *ct_len, uint64_t seq);
int      pool_km_open_packet(POOL_KM_CRYPTO *cs, const struct pool_header *hdr,
                             const uint8_t *ct, uint32_t ct_len,
                             uint8_t *pt, uint32_t *pt_len, int *alt);
/* The receive checks of linux/pool_net.c's pool_net_open, then the open
 * itself: ENCRYPTED set, reserved bits clear, the sender's role the other
 * end's, this session's id, room for a tag. pt is not ct (len bytes). */
int      pool_km_open_session_packet(POOL_KM_CRYPTO *cs,
                                     const uint8_t sid[POOL_SESSION_ID_SIZE],
                                     const struct pool_header *hdr,
                                     const uint8_t *ct, uint32_t len,
                                     uint8_t *pt, uint32_t *pt_len, int *alt);
int      pool_km_aead_encrypt(const uint8_t key[POOL_KEY_SIZE],
                              const uint8_t nonce[POOL_NONCE_SIZE],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *plain, size_t plain_len,
                              uint8_t *cipher_and_tag);
int      pool_km_aead_decrypt(const uint8_t key[POOL_KEY_SIZE],
                              const uint8_t nonce[POOL_NONCE_SIZE],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *cipher_and_tag, size_t cipher_tag_len,
                              uint8_t *plain);
int      pool_km_seal(const uint8_t key[POOL_KEY_SIZE],
                      const uint8_t *ad, size_t ad_len,
                      const uint8_t *pt, size_t pt_len,
                      uint8_t *out);
int      pool_km_open(const uint8_t key[POOL_KEY_SIZE],
                      const uint8_t *ad, size_t ad_len,
                      const uint8_t *ct, size_t ct_len,
                      uint8_t *out);
int      pool_km_solve_puzzle(const uint8_t seed[32], unsigned int difficulty,
                              uint64_t *nonce);

/* ---- pool_km_wsk.c ---- */
NTSTATUS pool_wsk_init(void);
void     pool_wsk_cleanup(void);
int      pool_wsk_connect(const uint8_t peer_addr[16], uint8_t addr_family,
                          uint16_t port, POOL_KM_SOCKET **out_sock);
int      pool_wsk_connect_timeout(const uint8_t peer_addr[16], uint8_t addr_family,
                                  uint16_t port, uint32_t timeout_ms,
                                  POOL_KM_SOCKET **out_sock);
int      pool_wsk_listen(uint16_t port, POOL_KM_SOCKET **out_sock);
int      pool_wsk_accept(POOL_KM_SOCKET *listen_sock, POOL_KM_SOCKET **out_client,
                         uint8_t ip16[16], uint16_t *port, uint8_t *family);
int      pool_wsk_peer_ip(POOL_KM_SOCKET *sock, uint8_t ip16[16],
                          uint16_t *port, uint8_t *family);
int      pool_wsk_send_all(POOL_KM_SOCKET *sock, const void *buf, uint32_t len,
                           uint32_t timeout_ms);
int      pool_wsk_recv_all(POOL_KM_SOCKET *sock, void *buf, uint32_t len,
                           uint32_t timeout_ms);
int      pool_wsk_recv_some(POOL_KM_SOCKET *sock, void *buf, uint32_t max_len,
                            uint32_t timeout_ms);
void     pool_wsk_abort(POOL_KM_SOCKET *sock);
void     pool_wsk_shutdown(POOL_KM_SOCKET *sock);
void     pool_wsk_close(POOL_KM_SOCKET *sock);
/* frees a socket already passed to pool_wsk_abort, once no thread uses it */
void     pool_wsk_release(POOL_KM_SOCKET *sock);
POOL_KM_SOCKET *pool_km_socket_from_stream(const POOL_KM_STREAM_OPS *ops,
                                           void *ctx,
                                           const uint8_t peer_addr[16],
                                           uint8_t addr_family,
                                           uint16_t port);

/* ---- pool_km_session.c ---- */
int32_t  pool_km_spawn_thread(PKSTART_ROUTINE fn, PVOID ctx,
                              PKTHREAD *out_thr);
int32_t  pool_km_sessions_init(void);
void     pool_km_sessions_cleanup(void);
int32_t  pool_km_get_hskey(uint8_t pub[POOL_KEY_SIZE]);
int32_t  pool_km_set_identity(const uint8_t cert_sig[64],
                              const uint8_t *kel, uint32_t kel_len);
/* The node's listener on port, admitting node identities only: the old
 * POOL_IOC_LISTEN of an administrator (persistent, until STOP) */
int32_t  pool_km_listen(uint16_t port);
int32_t  pool_km_stop_listen(void);
int32_t  pool_km_connect(const struct pool_win_connect_req *req);

/* ---- The ioctl semantics of linux/pool_main.c, for the service pipe and
 * the driver alike. f is the calling descriptor (POOL_KM_OWNER). ---- */
int32_t  pool_km_ioc_listen(POOL_KM_OWNER f,
                            const struct pool_win_listen_req *req,
                            int old_form);
int32_t  pool_km_ioc_unlisten(POOL_KM_OWNER f, uint16_t port);
/* into: the POOL_ACCEPT_INTO descriptor, already resolved (else f) */
int32_t  pool_km_ioc_accept(POOL_KM_OWNER f, POOL_KM_OWNER into,
                            const struct pool_win_accept_req *req);
int32_t  pool_km_ioc_peers(const struct pool_win_peers_req *req);
int32_t  pool_km_ioc_connect(POOL_KM_OWNER f,
                             const struct pool_win_connect_req *req);
/* pool_session_use: may f drive session idx (ENOTCONN, EBUSY, EACCES) */
int32_t  pool_km_session_use(uint32_t idx, POOL_KM_OWNER f);
int32_t  pool_km_ioc_close(POOL_KM_OWNER f, uint32_t idx);
int32_t  pool_km_ioc_channel(POOL_KM_OWNER f, uint32_t idx, uint8_t channel,
                             uint8_t op, uint8_t subs[32]);
/* f closed: its listeners stop, its sessions close (POOL_*_PERSIST ones
 * go on, orphaned), as pool_session_release_file */
void     pool_km_release_owner(POOL_KM_OWNER f);
/* pool_km_connect_ex flags */
#define POOL_KM_CONNECT_EPHEMERAL_OK 0x1u   /* no identity: ephemeral client */
int32_t  pool_km_connect_ex(const struct pool_win_connect_req *req,
                            POOL_KM_SOCKET *external_sock, uint32_t flags);
/* Accepts a POOL handshake on an external stream socket (flow_owned=TRUE). */
int32_t  pool_km_accept_ex(POOL_KM_SOCKET *external_sock);
/* Side-probes peer:port for a valid POOL CHALLENGE within timeout_ms (1/0). */
int      pool_km_probe_peer(const struct pool_win_connect_req *req,
                            uint32_t timeout_ms);
int      pool_km_ident_loaded(void);
int      pool_km_kem_present(void);
int      pool_km_is_listen_port(uint16_t port);
int      pool_km_session_is_flow_owned(uint32_t idx);
int32_t  pool_km_send(uint32_t idx, uint8_t channel, uint8_t flags,
                      const uint8_t *data, uint32_t len);
/* Idle deadline pool_km_recv waits with when the caller passes 0. Was a
 * 500 ms literal at pool_km_session.c:3262. */
#define POOL_KM_RECV_TIMEOUT_MS 500

int32_t  pool_km_recv(uint32_t idx, uint8_t channel, uint8_t *out,
                      uint32_t max_len, uint32_t *out_len,
                      uint32_t timeout_ms);
int32_t  pool_km_channel(uint32_t idx, uint8_t channel, uint8_t op,
                         uint8_t subs[32]);
/* f: whose sessions are reported as owned (NULL: none) */
uint32_t pool_km_list_sessions(struct pool_win_session_info *out,
                               uint32_t max_count, POOL_KM_OWNER f);
int32_t  pool_km_close_session(uint32_t idx);
void     pool_km_alert(const char *msg);
void     pool_km_integrity_fail(const char *reason);
int      pool_km_integrity_ok(void);
void     pool_km_journal_add(uint16_t change_type, const char *detail);

/* ---- pool_km_flow.c: POOL on an intercepted TCP connection ---- */

#define POOL_KM_MAX_FLOWS         64
#define POOL_KM_FLOW_GRACE_MS     250     /* wait for the app's first bytes */
#define POOL_KM_FLOW_RX_DEFER     (256u * 1024u)   /* peer bytes queued, then DEFER */
#define POOL_KM_FLOW_TX_MAX       (8u * 1024u * 1024u)  /* app bytes queued per flow */
#define POOL_KM_FLOW_MEM_MAX      (64ULL * 1024u * 1024u) /* queued, all flows */
#define POOL_KM_FLOW_INFLIGHT_MAX (1024u * 1024u) /* injected, not completed */
#define POOL_KM_FLOW_MSG_MAX      16384u  /* app bytes per POOL message */

/* what the transport does with an indication (pool_km_flow_on_send/_recv) */
#define POOL_KM_FLOW_ABSORB  0  /* take it out of the stream */
#define POOL_KM_FLOW_PERMIT  1  /* let it through as it is (pass-through flow) */
#define POOL_KM_FLOW_DEFER   2  /* inbound only: leave it in the stack for now */
#define POOL_KM_FLOW_DROP    3  /* reset the connection */

/* injection directions */
#define POOL_KM_FLOW_TO_WIRE 0  /* toward the remote peer */
#define POOL_KM_FLOW_TO_APP  1  /* toward the local application */

#define POOL_KM_FLOW_DIR_OUTBOUND 0
#define POOL_KM_FLOW_DIR_INBOUND  1
#define POOL_KM_FLOW_STRICT       0   /* configured Ports: fail closed */
#define POOL_KM_FLOW_PREFER       1   /* any-port: prefer POOL, fallback to plain TCP */
#define POOL_KM_PROBE_TIMEOUT_MS  400

typedef struct _POOL_KM_FLOW POOL_KM_FLOW;

/* copies the first len bytes of an indication (src is the transport's) */
typedef void (*pool_km_flow_copy_fn)(void *dst, const void *src, size_t len);

typedef struct _POOL_KM_FLOW_IO {
    /* Queues len bytes (len 0 with fin: only the FIN) and returns 0, or a
     * negative value. When len > 0 and it returned 0, the transport calls
     * pool_km_flow_injected once the stack has taken the bytes. Called at
     * PASSIVE_LEVEL, one call at a time per flow. */
    int  (*inject)(void *io_ctx, int dir, const uint8_t *data, uint32_t len,
                   int fin);
    /* resumes inbound data left in the stack by POOL_KM_FLOW_DEFER */
    void (*resume_rx)(void *io_ctx);
    /* resets the connection both ways */
    void (*abort)(void *io_ctx);
    /* optional, PASSIVE_LEVEL: side-probes peer for a POOL CHALLENGE (1/0) */
    int  (*probe)(void *io_ctx, const struct pool_win_connect_req *req);
    /* optional, IRQL <= DISPATCH_LEVEL: idempotently starts flow worker */
    void (*start_worker)(void *io_ctx);
} POOL_KM_FLOW_IO;

int32_t       pool_km_flows_init(void);
/* resets every POOL flow and waits for their threads */
void          pool_km_flows_cleanup(void);
/* io_ctx_size bytes of transport state live inside the flow (*io_ctx) */
POOL_KM_FLOW *pool_km_flow_create(const struct pool_win_connect_req *req,
                                  const POOL_KM_FLOW_IO *io,
                                  size_t io_ctx_size, void **io_ctx);
POOL_KM_FLOW *pool_km_flow_create_ex(const struct pool_win_connect_req *req,
                                     const POOL_KM_FLOW_IO *io,
                                     int dir, int policy, int cached_pool,
                                     size_t io_ctx_size, void **io_ctx);
/* PASSIVE_LEVEL: degrades a PREFER flow back to plain TCP if worker cannot start */
void          pool_km_flow_degrade_to_tcp(POOL_KM_FLOW *flow);
/* Peer capability cache (safe at any IRQL <= DISPATCH_LEVEL) */
int           pool_km_peer_cache_lookup(const uint8_t addr[16], uint16_t port);
void          pool_km_peer_cache_set(const uint8_t addr[16], uint16_t port,
                                       uint8_t state);
void          pool_km_peer_cache_invalidate(const uint8_t addr[16], uint16_t port);
void          pool_km_peer_cache_clear(void);
/* PASSIVE_LEVEL: starts the flow's thread */
int32_t       pool_km_flow_start(POOL_KM_FLOW *flow);
/* any IRQL <= DISPATCH_LEVEL: the stack's indications */
int           pool_km_flow_on_send(POOL_KM_FLOW *flow, size_t len, int fin,
                                   int abort, pool_km_flow_copy_fn copy,
                                   const void *src);
int           pool_km_flow_on_recv(POOL_KM_FLOW *flow, size_t len, int fin,
                                   int abort, pool_km_flow_copy_fn copy,
                                   const void *src);
void          pool_km_flow_injected(POOL_KM_FLOW *flow, int dir, uint32_t len,
                                    int ok);
/* the stack deleted the flow: drops the transport's reference */
void          pool_km_flow_on_delete(POOL_KM_FLOW *flow);
/* PASSIVE_LEVEL: resets the connection; _fail also journals and counts it
 * (for a flow the transport could not start) */
void          pool_km_flow_reset(POOL_KM_FLOW *flow, const char *why);
void          pool_km_flow_fail(POOL_KM_FLOW *flow, const char *why);
int           pool_km_flow_is_pool(POOL_KM_FLOW *flow);
void          pool_km_flow_addref(POOL_KM_FLOW *flow);
void          pool_km_flow_release(POOL_KM_FLOW *flow);
/* 1 if these first bytes of a connection are a POOL INIT header */
int           pool_km_flow_looks_like_pool(const uint8_t *p, size_t n);
void          pool_km_flows_stats(uint32_t *active, uint64_t *total,
                                  uint64_t *failed);

#ifndef POOL_KM_USERMODE
/* ---- pool_km_wfp.c: WFP callouts that hand flows to pool_km_flow.c ---- */
NTSTATUS pool_km_wfp_init(PDRIVER_OBJECT drv, PDEVICE_OBJECT dev);
void     pool_km_wfp_cleanup(void);
void     pool_km_wfp_intercept(struct pool_win_intercept *req);
void     pool_km_wfp_bypass_add(uint16_t local_port);
void     pool_km_wfp_bypass_del(uint16_t local_port);
#endif

#ifdef POOL_KM_USERMODE
/* tests: shorten the timers (0 keeps a default) */
void     pool_km_test_set_timers(uint32_t heartbeat_ms, uint32_t dead_peer_ms,
                                 uint32_t rekey_client_ms,
                                 uint32_t rekey_server_ms);
#endif

#endif /* POOL_KM_INTERNAL_H */
