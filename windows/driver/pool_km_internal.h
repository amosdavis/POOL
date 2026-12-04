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
#include "pool_ioctl.h"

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
#define POOL_HS_BUF_SIZE       (POOL_HS2_RESP_ID_FIXED + POOL_KEL_MAX_LEN)
#define POOL_HS_INIT_LEN       1200
#define POOL_KEL_FLOORS        128
#define POOL_RX_QUEUE_MAX      512
#define POOL_NET_TIMEOUT_MS    10000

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
 * counter cannot wrap within a key epoch. The counter carries on across
 * rekeys (only the keys change), which keeps peers' replay windows valid. */
#define POOL_KM_SEQ_INIT_MASK  ((1ULL << 62) - 1)
#define POOL_KM_SEQ_LIMIT      ((1ULL << 63) - 1)

/* Rekey triggers (spec 4.4 and 5.4, RT-S03). No key outlives the spec's
 * 1 hour or POOL_REKEY_PACKETS. The handshake client rotates first, before
 * the points where Linux peers start their own; the server starts one only
 * when its client has not (a browser client never does), still within the
 * hour. Different deadlines keep the two ends from starting at the same
 * moment (P06). */
#define POOL_KM_REKEY_CLIENT_SEC  3300
#define POOL_KM_REKEY_SERVER_SEC  3540
#define POOL_KM_REKEY_CLIENT_PKTS ((uint64_t)POOL_REKEY_PACKETS / 2)
#define POOL_KM_REKEY_SERVER_PKTS ((uint64_t)POOL_REKEY_PACKETS / 2 + POOL_REKEY_PACKETS / 8)
#define POOL_KM_REKEY_PAYLOAD     (POOL_KEY_SIZE + 4) /* new key + be32 epoch */

/* recv_packet: authenticated but discarded (replay, stale, plaintext) */
#define POOL_KM_RX_DROP        1

/* Peers send a HEARTBEAT every POOL_HEARTBEAT_SEC and answer ours with an
 * ACK; a session that hears nothing for this long is treated as dead
 * (dead peers found within ~90 s, as on Linux). */
#define POOL_KM_DEAD_PEER_SEC  90

/* After a rekey the previous keys stay usable until the peer sends under
 * the new ones, but never longer than this (spec 5.4: old keys are wiped) */
#define POOL_KM_REKEY_OLD_SEC  30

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

/* ---- WSK wrapper socket ---- */

#ifdef POOL_KM_USERMODE
typedef struct _POOL_KM_SOCKET {
    SOCKET s;
    SOCKADDR_STORAGE peer_addr;
    BOOLEAN has_peer;
    BOOLEAN is_listen;
    volatile LONG closed;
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
} POOL_KM_SOCKET;
#endif

/* ---- Per-session crypto state ---- */

typedef struct _POOL_KM_CRYPTO {
    uint8_t  local_privkey[POOL_KEY_SIZE];
    uint8_t  local_pubkey[POOL_KEY_SIZE];
    uint8_t  remote_pubkey[POOL_KEY_SIZE];
    uint8_t  shared_secret[POOL_KEY_SIZE];
    uint8_t  session_key[POOL_KEY_SIZE];
    uint8_t  hmac_key[POOL_KEY_SIZE];
    uint8_t  seq_key[POOL_KEY_SIZE];
    uint64_t local_seq;
    uint64_t remote_seq;
    uint32_t packets_since_rekey;
} POOL_KM_CRYPTO;

/* ---- RX queue entry ---- */

typedef struct _POOL_KM_RX_ITEM {
    LIST_ENTRY link;
    uint8_t    channel;
    uint32_t   len;
    uint8_t   *data;
} POOL_KM_RX_ITEM;

/* ---- Fragment reassembly slot (P04; pool_data.c S03/S04) ---- */

struct pool_km_frag {
    uint8_t  *data;       /* NULL: slot free */
    uint32_t  msg_id;
    uint32_t  total_len;
    uint32_t  received;   /* fragments must arrive in order (TCP) */
    uint64_t  start_ns;
    uint8_t   channel;
};

/* ---- Anti-replay window (N02) ---- */

struct pool_km_replay {
    int      seen;    /* 0 until the first packet under these keys */
    uint64_t top;     /* highest sequence accepted */
    uint64_t bitmap;  /* bit i: sequence (top - i) accepted */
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

    /* N02: replay window for the current receive keys (crypto_lock) */
    struct pool_km_replay rx_win;

    /* P04: reassembly; touched only by the rx thread, and by
     * close_session after that thread has been joined (S02) */
    struct pool_km_frag frags[POOL_KM_FRAG_SLOTS];
    volatile LONG next_msg_id;

    /* Rekey (crypto_lock). After a key switch the previous receive keys
     * stay valid until the peer sends under the new ones (rk_old), and a
     * responder also accepts the keys an initiator that switched at once
     * uses until it sees the reply (rk_alt). */
    BOOLEAN  is_client;
    int      rk_pending;
    int      rk_old_valid;
    int      rk_alt_valid;
    POOL_KM_CRYPTO rk_old;
    POOL_KM_CRYPTO rk_alt;
    struct pool_km_replay rk_old_win;
    struct pool_km_replay rk_alt_win;
    uint64_t last_rekey_ns;
    uint64_t pkts_since_rekey;   /* sent + received */
    uint32_t rekey_epoch_tx;
    uint32_t rekey_epoch_rx;
    uint64_t rk_since_ns;        /* when rk_old/rk_alt/rk_pending began */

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

    POOL_KM_SOCKET *listen_sock;
    PKTHREAD listen_thread;
    volatile LONG stop_listen;
    uint16_t listen_port;
    BOOLEAN listening;
    POOL_KM_MUTEX listen_lock;

    POOL_KM_SESSION sessions[POOL_MAX_SESSIONS];
    POOL_KM_MUTEX sessions_lock;

    uint8_t  node_privkey[POOL_KEY_SIZE];
    uint8_t  node_pubkey[POOL_KEY_SIZE];
    uint8_t  node_addr[POOL_ADDR_SIZE];

    POOL_KM_MUTEX ident_lock;
    int      ident_loaded;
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
    PKTHREAD hs_threads[POOL_HS_MAX_INFLIGHT];
    volatile LONG hs_active[POOL_HS_MAX_INFLIGHT];

    /* bytes held in RX queues and reassembly buffers, all sessions */
    volatile LONG64 rx_mem;

    /* heartbeat thread: HEARTBEAT every hb_interval_ns, time-based rekey,
     * and sessions silent for dead_peer_ns are aborted */
    PKTHREAD hb_thread;
    KEVENT   hb_event;
    volatile LONG hb_stop;
    uint64_t hb_interval_ns;
    uint64_t dead_peer_ns;

    /* rekey deadlines (defaults from POOL_KM_REKEY_*; tests shorten them) */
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
int      pool_km_crypto_runtime_check(void);
int      pool_km_random(uint8_t *buf, size_t len);
int      pool_km_x25519_keypair(uint8_t priv[32], uint8_t pub[32]);
int      pool_km_x25519_shared(const uint8_t priv[32], const uint8_t pub[32],
                               uint8_t out[32]);
int      pool_km_hkdf_zero(const uint8_t *ikm, size_t ikm_len,
                           const uint8_t *info, size_t info_len,
                           uint8_t *okm, size_t okm_len);
int      pool_km_derive_keys(POOL_KM_CRYPTO *cs);
int      pool_km_derive_traffic_keys(POOL_KM_CRYPTO *cs);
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
int      pool_km_packet_encrypt(POOL_KM_CRYPTO *cs,
                                const uint8_t *plain, uint32_t plain_len,
                                uint8_t *cipher, uint32_t *cipher_len,
                                uint64_t seq);
int      pool_km_packet_decrypt(POOL_KM_CRYPTO *cs,
                                const uint8_t *cipher, uint32_t cipher_len,
                                uint8_t *plain, uint32_t *plain_len,
                                uint64_t seq);
int      pool_km_packet_hmac(const POOL_KM_CRYPTO *cs,
                             const void *data, size_t data_len,
                             uint8_t out[POOL_HMAC_SIZE]);
int      pool_km_packet_hmac_verify(const POOL_KM_CRYPTO *cs,
                                    const void *data, size_t data_len,
                                    const uint8_t expected[POOL_HMAC_SIZE]);
int      pool_km_solve_puzzle(const uint8_t seed[32], unsigned int difficulty,
                              uint64_t *nonce);

/* ---- pool_km_wsk.c ---- */
NTSTATUS pool_wsk_init(void);
void     pool_wsk_cleanup(void);
int      pool_wsk_connect(const uint8_t peer_addr[16], uint8_t addr_family,
                          uint16_t port, POOL_KM_SOCKET **out_sock);
int      pool_wsk_listen(uint16_t port, POOL_KM_SOCKET **out_sock);
int      pool_wsk_accept(POOL_KM_SOCKET *listen_sock, POOL_KM_SOCKET **out_client,
                         uint8_t ip16[16], uint16_t *port, uint8_t *family);
int      pool_wsk_peer_ip(POOL_KM_SOCKET *sock, uint8_t ip16[16],
                          uint16_t *port, uint8_t *family);
int      pool_wsk_send_all(POOL_KM_SOCKET *sock, const void *buf, uint32_t len,
                           uint32_t timeout_ms);
int      pool_wsk_recv_all(POOL_KM_SOCKET *sock, void *buf, uint32_t len,
                           uint32_t timeout_ms);
void     pool_wsk_abort(POOL_KM_SOCKET *sock);
void     pool_wsk_shutdown(POOL_KM_SOCKET *sock);
void     pool_wsk_close(POOL_KM_SOCKET *sock);
/* frees a socket already passed to pool_wsk_abort, once no thread uses it */
void     pool_wsk_release(POOL_KM_SOCKET *sock);

/* ---- pool_km_session.c ---- */
int32_t  pool_km_sessions_init(void);
void     pool_km_sessions_cleanup(void);
int32_t  pool_km_get_hskey(uint8_t pub[POOL_KEY_SIZE]);
int32_t  pool_km_set_identity(const uint8_t cert_sig[64],
                              const uint8_t *kel, uint32_t kel_len);
int32_t  pool_km_listen(uint16_t port);
int32_t  pool_km_stop_listen(void);
int32_t  pool_km_connect(const struct pool_win_connect_req *req);
int32_t  pool_km_send(uint32_t idx, uint8_t channel, uint8_t flags,
                      const uint8_t *data, uint32_t len);
int32_t  pool_km_recv(uint32_t idx, uint8_t channel, uint8_t *out,
                      uint32_t max_len, uint32_t *out_len);
int32_t  pool_km_channel(uint32_t idx, uint8_t channel, uint8_t op,
                         uint8_t subs[32]);
uint32_t pool_km_list_sessions(struct pool_win_session_info *out,
                               uint32_t max_count);
int32_t  pool_km_close_session(uint32_t idx);
void     pool_km_alert(const char *msg);
void     pool_km_integrity_fail(const char *reason);
int      pool_km_integrity_ok(void);
void     pool_km_journal_add(uint16_t change_type, const char *detail);

#ifdef POOL_KM_USERMODE
/* tests: shorten the timers (0 keeps a default) */
void     pool_km_test_set_timers(uint32_t heartbeat_ms, uint32_t dead_peer_ms,
                                 uint32_t rekey_client_ms,
                                 uint32_t rekey_server_ms);
#endif

#endif /* POOL_KM_INTERNAL_H */
