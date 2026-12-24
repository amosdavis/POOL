/*
 * pool_internal.h - POOL kernel module internal state
 *
 * Not shared with userspace.
 */
#ifndef _POOL_INTERNAL_H
#define _POOL_INTERNAL_H

#include <linux/types.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/kthread.h>
#include <linux/net.h>
#include <linux/workqueue.h>
#include <linux/proc_fs.h>
#include <linux/crypto.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/list.h>      /* pool_internal.h needs list_head before struct pool_* */
#include <linux/atomic.h>
#include <linux/wait.h>
#include <crypto/hash.h>
#include <crypto/skcipher.h>
#include <crypto/aead.h>

#include "pool.h"
#include "pool_mlkem.h"          /* FIPS 203 ML-KEM-768 core (pool_pqc.c wraps it) */
#include "../common/pool_state.h"  /* Entity: session state machine */
#include "../common/pool_ident.h"  /* v2 node identity (key event log) */
#include "../common/pool_hs2.h"    /* v2 handshake layouts and key schedule */
#include "../common/pool_credit.h" /* receive credit bookkeeping (spec 14) */

/*
 * T1: locate the module's .text section across kernel API changes.
 * struct module::core_layout was replaced by mem[MOD_TEXT] in kernel 6.4.
 */
static inline void pool_module_text(struct module *mod,
                                    const void **base, unsigned int *size)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
    *base = mod->mem[MOD_TEXT].base;
    *size = mod->mem[MOD_TEXT].size;
#else
    *base = mod->core_layout.base;
    *size = mod->core_layout.text_size;
#endif
}

/*
 * kernel_bind() / kernel_connect() changed their second parameter from
 * struct sockaddr * to struct sockaddr_unsized * in kernel 6.19.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
#define pool_sockaddr(addr) ((struct sockaddr_unsized *)(addr))
#else
#define pool_sockaddr(addr) ((struct sockaddr *)(addr))
#endif

/* ---- Per-session crypto state ---- */

struct pool_crypto_state {
    uint8_t  local_privkey[POOL_KEY_SIZE];   /* ephemeral X25519 private */
    uint8_t  local_pubkey[POOL_KEY_SIZE];    /* ephemeral X25519 public */
    uint8_t  remote_pubkey[POOL_KEY_SIZE];   /* peer's ephemeral public */
    uint8_t  shared_secret[POOL_KEY_SIZE];   /* ECDH result */
    uint8_t  session_key[POOL_KEY_SIZE];     /* derived data encryption key */
    uint8_t  hmac_key[POOL_KEY_SIZE];        /* derived HMAC key */
    uint64_t local_seq;                      /* our next sequence number */
    uint64_t remote_seq;                     /* highest peer seq we've seen */
    uint32_t packets_since_rekey;
    uint64_t last_rekey_jiffies;
    struct crypto_aead *aead;                /* ChaCha20-Poly1305 */
    struct crypto_shash *hmac;               /* HMAC-SHA256 */
};

struct pool_frag_range {
    uint32_t off;   /* half-open [off, off + len) */
    uint32_t len;
};

/* A slot tracks at most this many disjoint covered ranges. A message of
 * total_len <= 65535 needs at most total_len/1 non-empty ranges, and the
 * sender emits one range per fragment, so this bounds the state a peer can
 * make us hold per in-flight message without being unbounded. */
#define POOL_FRAG_RANGES_MAX  64

/* ---- Fragment reassembly buffer ---- */

struct pool_frag_buf {
    uint32_t msg_id;
    uint32_t total_len;
    /* Bytes covered by fragments that arrived, never above total_len: the
     * coverage set only ever counts bytes that were not already covered,
     * so the old "sum every fragment's length" reading could neither fall
     * short of total_len nor wrap past it. */
    uint32_t received;
    uint8_t  *data;
    unsigned long start_jiffies;
    int      complete;
    uint8_t  channel;      /* counted in full against this channel's credit */
    /* Round-5 H1: which byte ranges actually arrived, sorted and merged.
     * Inline so a slot costs no second allocation; 16 slots x 64 ranges x
     * 8 bytes is 8 KiB inside a struct that is already a static array of
     * POOL_MAX_SESSIONS of them. */
    struct pool_frag_range ranges[POOL_FRAG_RANGES_MAX];
    unsigned int nranges;
};

/* ---- Receive credit (spec 14) ----
 *
 * A session grants at most POOL_RX_SESS_MAX_BYTES and POOL_RX_QUEUE_MAX
 * messages beyond what its application has taken; all sessions share
 * POOL_RX_MEM_MAX_BYTES, in which every session slot keeps channel 0's
 * floor. The Windows engine keeps the same budget.
 */
#define POOL_RX_QUEUE_MAX      512
#define POOL_RX_SESS_MAX_BYTES (4u * 1024u * 1024u)
#define POOL_RX_MEM_MAX_BYTES  (32ULL * 1024 * 1024)
/* a blocking sender waits this long for credit, then gets ETIMEDOUT */
#define POOL_CREDIT_WAIT_MS    10000

struct pool_credit_state {
    struct pool_credit_tx tx[POOL_CREDIT_CHANNELS]; /* what we may send */
    struct pool_credit_rx rx[POOL_CREDIT_CHANNELS]; /* what we granted */
    uint64_t held_msgs;    /* granted, not yet taken by the application */
    uint64_t held_bytes;
    uint32_t subscribed;   /* channels with rx[].subscribed set */
};

/* ---- N02: 64-sequence anti-replay window (spec 13.12) ----
 *
 * A range check alone admits a duplicate anywhere inside the window again
 * and again. Mirrors struct pool_km_replay of the Windows engine so the
 * two stay comparable.
 */
#define POOL_REPLAY_WINDOW  64

struct pool_replay_window {
    int      seen;    /* 0 until the first packet under these keys */
    uint64_t top;     /* highest sequence accepted */
    uint64_t bitmap;  /* bit i: sequence (top - i) accepted */
};

/* ---- Receive queue entry ---- */

struct pool_rx_entry {
    struct list_head list;
    uint8_t  channel;
    uint32_t len;
    uint8_t  *data;
};

/* ---- Per-session state ---- */

struct pool_tko;      /* pool_takeover.c */

struct pool_session {
    int      active;
    uint8_t  state;
    uint8_t  transport;   /* POOL_TRANSPORT_TCP or POOL_TRANSPORT_RAW */
    /*
     * The protocol version this session was established at, and the only
     * version it will accept thereafter. POOL pins a version per endpoint
     * and never negotiates one, so the handshake fixes it and every packet
     * in both directions carries it: the header's upper nibble on send, and
     * the same nibble compared on receive. POOL_VERSION for a v4 session,
     * POOL_VERSION_PQC for a v3 one whose CHALLENGE and RESPONSE carry the
     * ML-KEM-768 material.
     */
    uint8_t  version;
    uint8_t  session_id[POOL_SESSION_ID_SIZE];
    uint8_t  peer_addr[16]; /* IPv4: stored as ::ffff:x.x.x.x */
    uint16_t peer_port;
    uint8_t  addr_family;   /* AF_INET or AF_INET6 */

    struct socket *sock;
    struct pool_tko *takeover; /* an application socket carries it (pool_takeover.c) */
    uint8_t  peer_closed;      /* the peer ended the session with CLOSE */

    /* Loopback relay: the index of the peer session in the same module.
     * When set, DATA received by this session is also queued on the peer's
     * rx_queue, so the sender can recv it back. Set only when both
     * endpoints are in this module (loopback test topology). */
    int      peer_sess_idx;    /* -1 if no peer in this module */

    struct pool_crypto_state crypto;

    /*
     * Round-5 M4: set when this session's own crypto/integrity checks fail
     * (shadow-seq divergence, INTEGRITY challenge failure). Peer-influenced
     * failures land here, not on the module-global
     * pool.integrity_compromised, so one bad session cannot refuse new
     * sessions node-wide; the rx thread notices the flag and ends this one.
     * Cleared by pool_session_free() with the rest of the slot.
     */
    int      crypto_compromised;

    /* Peer identity proven by the v2 handshake */
    uint8_t  peer_node_addr[POOL_ADDR_SIZE]; /* verified POOL address */
    uint64_t peer_kel_sn;                    /* node peers: KEL sn at handshake */

    /* Telemetry */
    struct pool_telemetry telemetry;
    uint64_t connect_time;     /* ktime_get_ns() at session establish */
    uint64_t last_heartbeat;
    uint64_t last_send_ts;     /* for RTT measurement */

    /* Stats */
    uint64_t bytes_sent;
    uint64_t bytes_recv;
    uint64_t packets_sent;
    uint64_t packets_recv;
    uint64_t expected_remote_seq; /* next expected remote seq for loss detection */
    uint64_t packets_lost;        /* estimated lost packets (seq gaps) */
    /* Throughput interval state, as windows/driver/pool_km_session.c keeps
     * it (POOL_KM_SESSION::tput_ns/tput_bytes). The heartbeat thread's
     * sweep advances both, so a session's throughput_bps is the rate over
     * the last interval rather than a cumulative average pinned at the
     * wire field's ceiling for the rest of a long-lived session's life. */
    uint64_t tput_ns;             /* start of the throughput interval */
    uint64_t tput_bytes;          /* bytes_sent at that start */

    /* N02: anti-replay window for the peer's sequence numbers. Guarded by
     * crypto_lock, which the receive path holds across HMAC verification,
     * decryption and this window, and which pool_session_install_keys()
     * takes to reset it whenever new traffic keys are installed. */
    struct pool_replay_window rx_replay;

    /* Fragment reassembly */
    struct pool_frag_buf frags[16]; /* up to 16 concurrent fragmented msgs */
    uint32_t next_msg_id;

    /* Receive queue */
    struct list_head rx_queue;
    spinlock_t rx_lock;
    wait_queue_head_t rx_wait;

    /* Receiver thread */
    struct task_struct *rx_thread;

    /* T2: Shadow sequence counter for integrity verification */
    uint64_t shadow_local_seq;

    /* T7: Peer's last announced journal chain head (truncated to 64 bits).
     * An external verifier can cross-check this against the peer's own
     * /proc/pool/journal — divergence indicates journal tampering. */
    uint64_t peer_journal_head;

    /* T2/T4: Peer crypto challenge state */
    uint8_t  integrity_challenge[16]; /* pending challenge nonce */
    int      integrity_challenge_pending;
    uint64_t last_integrity_challenge; /* ktime_get_ns() of last challenge */

    /*
     * Round-5 M2 (spec 13.4 / P04 shape): fragment slot exhaustion
     * (-ENOSPC from pool_data_handle_fragment) is tolerated once per
     * message, but a peer that churns its reassembly — opens messages,
     * never finishes them, refills the freed slots — would otherwise stall
     * the session forever. After this many refusals the session is treated
     * as misbehaving and closed. One -ENOSPC stays non-fatal.
     */
    uint32_t frag_enospc_count;

    /*
     * Round-5 H2 (spec 13.6 / P06): the REKEY wire payload is now
     * be64(epoch) || 32-byte pubkey. rekey_epoch is the highest epoch
     * accepted on this session; a REKEY with an equal or older epoch is a
     * replay and is ignored, not installed.
     */
    uint64_t rekey_epoch;

    struct mutex send_lock;/* protects send_packet (seq, HMAC, socket write) */
    struct mutex frag_send_lock; /* serializes fragmented sends and next_msg_id */
    struct mutex crypto_lock; /* protects per-session crypto transforms */
    struct mutex lock;

    /* MTU discovery (PMTUD) */
    uint16_t mtu;              /* current effective MTU for this session */
    uint16_t mtu_probe_lo;     /* binary search lower bound */
    uint16_t mtu_probe_hi;     /* binary search upper bound */
    uint8_t  mtu_probing;      /* 1 if probe in flight */
    uint64_t mtu_last_probe;   /* ktime_get_ns() of last probe */
    uint16_t mtu_probe_size;   /* size of current in-flight probe */
    /* Round-5 M3 (spec 13.5 / P05): rate limit on probe RESPONSES and
     * binding of a response to the probe it answers. */
    uint64_t mtu_last_echo;    /* ktime_get_ns() of last echo sent */
    uint16_t mtu_probe_echo;   /* probe_mtu echoed in the last response */

    /* Receive credit (spec 14): NULL until the session is established,
     * guarded by pool.credit_lock. Channel subscriptions are
     * credit->rx[].subscribed. Senders waiting for credit sleep on
     * credit_wait. */
    struct pool_credit_state *credit;
    wait_queue_head_t credit_wait;
    uint8_t  freeing;          /* 1 while close/reclaim owns teardown */
};

/* ---- v2 handshake responder tables ---- */

#define POOL_HS_REPLAY_SLOTS   1024  /* accepted RESPONSEs remembered */
#define POOL_HS_REPLAY_SEC     90    /* RESPONSE ts may be this old: 30 s skew + 60 s */
#define POOL_HS_MAX_INFLIGHT   64    /* accepted sockets handshaking at once */
#define POOL_HS_CHAL_RATE      256   /* CHALLENGEs per second, sustained */
#define POOL_HS_CHAL_BURST     512
#define POOL_HS_MAX_PACKETS    24    /* packets read from one socket before RESPONSE */
#define POOL_HS_INIT_WAIT_SEC  10    /* first INIT must arrive within this (N01) */
#define POOL_HS_TOTAL_SEC      30    /* whole server-side handshake, puzzle included */
/*
 * One buffer serves the CHALLENGE we build and the RESPONSE we parse, so
 * it has to cover whichever is larger at the largest version we speak.
 *
 *   v2 RESPONSE  RESP_ID_FIXED + KEL_MAX_LEN          =  228 + 13568 = 13796
 *   v3 RESPONSE  RESP_ID_FIXED_V3 + KEL_MAX_LEN       = 1316 + 13568 = 14884
 *   v3 CHALLENGE CHAL_FIXED_V3 + chunk, chunk capped by the buffer
 *
 * The v3 CHALLENGE therefore has 14884 - 1404 = 13480 bytes of KEL chunk,
 * 96 bytes less per chunk than v2's. That is the cheap side of the trade:
 * the alternative was sizing this for a full-length v3 chunk, 14972, which
 * is the same order-2 allocation either way but buys a larger chunk only
 * by shrinking nothing. 14884 also stays inside 16384, so this is the same
 * order-2 allocation it was before the KEM existed.
 */
#define POOL_HS_BUF_SIZE       (POOL_HS2_RESP_ID_FIXED_V3 + POOL_KEL_MAX_LEN)
#define POOL_HS_INIT_LEN       1200  /* our first INIT: room for 4 KEL events */
#define POOL_KEL_FLOORS        256   /* AIDs whose highest KEL sn we remember */

struct pool_hs_secret {              /* challenge secret for one epoch (P02) */
    uint32_t epoch;
    int      valid;
    uint8_t  key[32];
};

struct pool_hs_replay {              /* one accepted RESPONSE (tag = th1[0:16]) */
    uint8_t  tag[16];
    uint64_t expires_sec;            /* real time; 0 = free slot */
};

struct pool_kel_floor {              /* anti-rollback: highest verified sn */
    uint8_t  aid[32];
    uint64_t sn;
    int      used;
};

/* ---- Global module state ---- */

struct pool_state {
    /* Char device */
    int major;
    struct class *dev_class;
    struct device *dev_device;

    /* Listener */
    struct socket *listen_sock;       /* TCP listener */
    struct socket *raw_sock;          /* Raw IP proto 253 socket */
    struct task_struct *listen_thread;
    struct task_struct *raw_listen_thread;
    uint16_t listen_port;
    int listening;
    uint8_t transport_mode;           /* POOL_TRANSPORT_* */

    /* Sessions */
    struct pool_session sessions[POOL_MAX_SESSIONS];
    struct mutex sessions_lock;

    /* Receive credit (spec 14) of all sessions: the innermost lock,
     * never held while sending */
    spinlock_t credit_lock;
    uint64_t credit_held_bytes;
    uint32_t credit_sessions;

    /* Procfs */
    struct proc_dir_entry *proc_dir;
    struct proc_dir_entry *proc_status;
    struct proc_dir_entry *proc_sessions;
    struct proc_dir_entry *proc_telemetry;
    struct proc_dir_entry *proc_journal;
    struct proc_dir_entry *proc_integrity;
    struct proc_dir_entry *proc_attestation;
    struct proc_dir_entry *proc_tpm_pcr;

    /* Journal */
    struct pool_journal_entry *journal;
    /* MISC-04: written under journal_lock, read by the procfs adapter from
     * any context. atomic_t keeps the reader's copy well defined without
     * making it take the lock it does not otherwise need. */
    atomic_t journal_count;
    int journal_max;
    struct mutex journal_lock;
    /* MISC-01: set when an entry could not be hashed, so the T7 chain head
     * is no longer a commitment to anything. Read-mostly; a torn write is
     * harmless (0 or 1). */
    int journal_degraded;

    /* Handshake key: X25519, made at every module load, RAM only (RT-C03).
     * The node identity's current signing key certifies it. */
    uint8_t  node_privkey[POOL_KEY_SIZE];
    uint8_t  node_pubkey[POOL_KEY_SIZE];

    /*
     * Responder key for the v3 hybrid: ML-KEM-768, likewise made at every
     * module load and likewise RAM only.  The responder is the side that
     * holds the KEM keypair, because that is the side the initiator has to
     * be told about before it can encapsulate, and the CHALLENGE is where
     * the responder already introduces itself.
     *
     * kem_present is 1 only if the KeyGen at module load succeeded.  A v3
     * handshake against a module without one fails rather than degrading to
     * v2, because a fixed suite does not fall back.
     */
    uint8_t  node_kem_pk[POOL_MLKEM768_PKBYTES];
    uint8_t  node_kem_sk[POOL_MLKEM768_SKBYTES];
    int      kem_present;
    uint8_t  node_addr[POOL_ADDR_SIZE];    /* zero until an identity loads */

    /* Node identity (POOL_IOC_SET_IDENTITY): verified key event log */
    struct mutex ident_lock;
    int ident_loaded;
    uint8_t *ident_kel;
    uint32_t ident_kel_len;
    struct pool_kel_state ident;
    uint8_t ident_cert[64];

    /* v2 handshake responder state (pool_session.c) */
    struct mutex hs_lock;            /* secrets, replay cache, KEL floors */
    struct pool_hs_secret hs_secret[POOL_HS2_EPOCHS_KEPT];
    struct pool_hs_replay hs_replay[POOL_HS_REPLAY_SLOTS];
    struct pool_kel_floor kel_floor[POOL_KEL_FLOORS];
    int kel_floor_next;
    atomic_t hs_inflight;            /* accepted sockets still handshaking */
    struct mutex hs_socks_lock;      /* sockets of in-flight handshakes */
    struct socket *hs_socks[POOL_HS_MAX_INFLIGHT];
    spinlock_t hs_bucket_lock;       /* CHALLENGE token bucket */
    uint32_t hs_tokens;
    unsigned long hs_refill_jiffies;

    /* Heartbeat */
    struct task_struct *heartbeat_thread;
    int sessions_ready;  /* M05: Set after session subsystem initialized */
    int integrity_compromised;     /* T1: Set if runtime integrity check fails */
    uint64_t last_integrity_check; /* T1: ktime_get_ns() of last check */
    uint32_t heartbeat_count;      /* T1: Count heartbeats for periodic checks */
    uint32_t text_crc32;           /* T1: CRC32 of module .text section at init */
    int bn_digest_ok;              /* T2: Set if behavioral number digest check passes */

    /* Workqueue for async operations */
    struct workqueue_struct *wq;
};

extern struct pool_state pool;

/* ---- Interface-Adapter DTOs (Clean Architecture boundary) ----
 *
 * These snapshots are the only shape in which Entity state (sessions,
 * journal, module status) may cross the boundary into the procfs
 * Interface Adapter. The adapter in pool_sysinfo.c fills them under the
 * appropriate lock, then formats them WITHOUT holding any Entity lock or
 * indexing into struct pool / struct pool_session / pool.journal[].
 *
 * This closes part of RT-A01 (procfs falsification): the adapter can no
 * longer mutate or race Entity state during a read, because it only ever
 * holds a value copy.
 */

struct pool_status_dto {
    int      version;
    int      listening;
    uint16_t listen_port;
    int      active_sessions;
    int      max_sessions;
    int      journal_count;
    const uint8_t *node_pubkey8;  /* first 8 bytes of node pubkey */
    int      ident_loaded;        /* v2 identity: value copies */
    uint64_t ident_sn;
    uint8_t  node_addr[POOL_ADDR_SIZE];
    uint8_t  aid[32];
    int      kem_ready;           /* v3: an ML-KEM-768 key is loaded */
};

struct pool_session_dto {
    int      idx;
    int      active;
    uint8_t  state;
    const uint8_t *peer_addr;  /* 16 bytes */
    uint16_t peer_port;
    uint64_t bytes_sent;
    uint64_t bytes_recv;
    uint64_t packets_sent;
    uint32_t packets_since_rekey;
    /* telemetry */
    uint64_t rtt_ns;
    uint64_t jitter_ns;
    uint32_t loss_rate_ppm;
    uint32_t throughput_bps;
    uint32_t mtu_current;
    uint64_t uptime_ns;
};

struct pool_journal_dto {
    int        idx;
    uint64_t   timestamp;
    uint16_t   change_type;
    uint32_t   config_ver_before;
    uint32_t   config_ver_after;
    uint8_t    change_hash[32];
    uint16_t   detail_length;
    uint8_t    detail[POOL_JOURNAL_DETAIL_MAX];
};

/* Snapshot getters — implemented in pool_sysinfo.c. */
int pool_status_snapshot(struct pool_status_dto *out);
int pool_session_snapshot(int idx, struct pool_session_dto *out);
int pool_journal_snapshot(int idx, struct pool_journal_dto *out);

/* ---- Function declarations ---- */

/* pool_crypto.c */
int pool_crypto_init(void);
void pool_crypto_cleanup(void);
int pool_crypto_gen_keypair(uint8_t *privkey, uint8_t *pubkey);
int pool_crypto_ecdh(const uint8_t *privkey, const uint8_t *peer_pubkey,
                     uint8_t *shared_secret);
int pool_crypto_hkdf(const uint8_t *ikm, int ikm_len,
                     const uint8_t *info, int info_len,
                     uint8_t *okm, int okm_len);
int pool_crypto_derive_keys(struct pool_crypto_state *cs);
int pool_crypto_encrypt(struct pool_crypto_state *cs,
                        const uint8_t *plaintext, int plain_len,
                        uint8_t *ciphertext, int *cipher_len,
                        uint64_t seq);
int pool_crypto_decrypt(struct pool_crypto_state *cs,
                        const uint8_t *ciphertext, int cipher_len,
                        uint8_t *plaintext, int *plain_len,
                        uint64_t seq);
int pool_crypto_hmac(struct pool_crypto_state *cs,
                     const void *data, int data_len,
                     uint8_t *out);
int pool_crypto_hmac_verify(struct pool_crypto_state *cs,
                            const void *data, int data_len,
                            const uint8_t *expected);
int pool_crypto_init_session(struct pool_crypto_state *cs);
void pool_crypto_cleanup_session(struct pool_crypto_state *cs);
int pool_crypto_runtime_selftest(void);
int pool_crypto_spot_check(void);
int pool_crypto_bn_digest_check(void);
int pool_crypto_rng(void *buf, size_t len);          /* RT-C06: health-tested RNG */
uint32_t pool_crypto_rng_failures(void);
/* C04: returns the new sequence number and reports whether the rekey
 * threshold has been reached (needs_rekey may be NULL). */
uint64_t pool_crypto_next_seq(struct pool_crypto_state *cs, bool *needs_rekey);
int pool_crypto_hkdf_salted(const uint8_t *salt, int salt_len,
                            const uint8_t *ikm, int ikm_len,
                            const uint8_t *info, int info_len,
                            uint8_t *okm, int okm_len);
/* ChaCha20-Poly1305 under a one-time key with a zero nonce (handshake seal) */
int pool_crypto_seal(const uint8_t key[POOL_KEY_SIZE],
                     const uint8_t *ad, int ad_len,
                     const uint8_t *pt, int pt_len, uint8_t *out);
int pool_crypto_open(const uint8_t key[POOL_KEY_SIZE],
                     const uint8_t *ad, int ad_len,
                     const uint8_t *ct, int ct_len, uint8_t *out);
int pool_crypto_solve_puzzle(const uint8_t seed[32], unsigned int difficulty,
                             uint64_t *nonce);

/* pool_net.c */
int pool_net_init(void);
void pool_net_cleanup(void);
int pool_net_listen(uint16_t port);
void pool_net_stop_listen(void);
int pool_net_tcp_connect(const uint8_t addr[16], uint8_t addr_family,
                         uint16_t port, struct socket **out);
int pool_net_peer_ip(struct socket *sock, uint8_t ip16[16], uint16_t *port,
                     uint8_t *family);
/* Handshake packets: no session, no encryption, zero HMAC field */
/*
 * The version goes on the wire in every plaintext packet, so the caller
 * names the version rather than the header picking one.  Plaintext
 * exchanges before a session exists are always POOL_VERSION (INIT,
 * CHALLENGE, RESPONSE, ACK); POOL_VERSION_PQC is passed once a session is
 * established at v3, whose DATA must say so too or the peer's receive check
 * rejects it.
 */
int pool_net_send_plain(struct socket *sock, uint8_t type, uint8_t version,
                        const uint8_t session_id[POOL_SESSION_ID_SIZE],
                        const void *payload, int payload_len,
                        uint64_t *ts_out);
int pool_net_recv_plain(struct socket *sock, struct pool_header *hdr,
                        uint8_t *buf, int cap, int *payload_len);
void pool_net_set_sock_rcvtimeo(struct socket *sock, int seconds);
int pool_net_send_raw(struct socket *sock, void *buf, int len);
void pool_net_set_nodelay(struct socket *sock);
int pool_net_recv_raw(struct socket *sock, void *buf, int len);
int pool_net_send_packet(struct pool_session *sess, uint8_t type,
                         uint16_t flags, uint8_t channel,
                         const void *payload, int payload_len);
/* Same, with send_lock already held by the caller: for a sender that has
 * to fix the sequence number before the packet is sealed. */
int pool_net_send_packet_locked(struct pool_session *sess, uint8_t type,
                                uint16_t flags, uint8_t channel,
                                const void *payload, int payload_len);
int pool_net_recv_packet(struct pool_session *sess,
                         struct pool_header *hdr,
                         uint8_t *payload, int *payload_len);

/* pool_net_raw.c — Raw IP protocol 253 transport */
int pool_net_raw_init(void);
void pool_net_raw_cleanup(void);
int pool_net_raw_listen(void);
void pool_net_raw_stop_listen(void);
int pool_net_raw_connect(struct pool_session *sess, uint32_t ip);
int pool_net_raw_send(struct pool_session *sess, void *buf, int len);
int pool_net_raw_recv(struct pool_session *sess, void *buf, int len);

/* pool_session.c */
int pool_session_init(void);
void pool_session_cleanup(void);
struct pool_session *pool_session_alloc(void);
/* Which of pool_session_alloc()'s two NULL returns this was: 1 when the module
 * is integrity-compromised (T8, permanent until reload), 0 when the session
 * table is simply full (transient). Lets a caller return -EBUSY for the former
 * and -ENOSPC for the latter instead of one code for both. */
int pool_session_alloc_refused(void);
void pool_session_free(struct pool_session *sess);
/* SESS-04: install fresh traffic keys. Takes crypto_lock, re-randomises
 * the sequence start, resets the anti-replay window (L1-02) and resyncs
 * the T2 shadow counter (RT-S02), then marks the session REKEYING while
 * the peer's half of the exchange is still outstanding. */
int pool_session_install_keys(struct pool_session *sess);
/* SESS-04: the peer sends under new keys — the rekey has settled */
void pool_session_rekey_settled(struct pool_session *sess);
/*
 * version is POOL_VERSION or POOL_VERSION_PQC and is the version this
 * endpoint asks for: it goes in the INIT, and a peer answering with the
 * other one is refused rather than talked down.
 */
int pool_session_connect(const uint8_t peer_addr[16], uint8_t addr_family,
                         uint16_t port, uint8_t version,
                         const uint8_t expect_addr[POOL_ADDR_SIZE]);
int pool_session_accept(struct socket *client_sock);
int pool_session_accept_async(struct socket *client_sock);
void pool_session_hs_abort_all(void);
void pool_ident_init(void);
void pool_ident_cleanup(void);
int pool_ident_set(const uint8_t *kel, uint32_t kel_len,
                   const uint8_t cert_sig[64]);
int pool_ident_loaded(void);
void pool_ident_status(int *loaded, uint64_t *sn,
                       uint8_t addr[POOL_ADDR_SIZE], uint8_t aid[32]);
void pool_session_close(struct pool_session *sess);
/* SESS-01/TKO-11: close every takeover slot, the only way a takeover
 * session is ever freed (pool_session_close leaves the slot alone).
 * Safe to call twice: the second walk finds nothing left. */
void pool_session_close_takeover_all(void);
int pool_session_accept_now(struct socket *client_sock);
void pool_session_close_takeover(struct pool_session *sess, struct pool_tko *t);
int pool_session_rekey(struct pool_session *sess);

/* pool_takeover.c */
int pool_takeover_init(void);
void pool_takeover_exit(void);
bool pool_takeover_set_rcvtimeo(struct socket *sock, int seconds);
struct pool_tko *pool_takeover_of(struct socket *sock);
void pool_takeover_wake(struct pool_session *sess);

/* pool_data.c */
int pool_data_send(struct pool_session *sess, uint8_t channel,
                   const void *data, uint32_t len, uint16_t flags);
int pool_data_recv(struct pool_session *sess, uint8_t channel,
                   void *buf, uint32_t *len, int timeout_ms);
int pool_data_send_fragmented(struct pool_session *sess, uint8_t channel,
                              const void *data, uint32_t len);
int pool_data_handle_fragment(struct pool_session *sess,
                              const uint8_t *payload, uint32_t plen,
                              uint16_t flags, uint8_t channel,
                              uint8_t **out_data, uint32_t *out_len,
                              uint8_t *out_channel);
/* receive credit (spec 14), pool_data.c */
int pool_credit_open(struct pool_session *sess);
void pool_credit_close(struct pool_session *sess);
void pool_credit_wake(struct pool_session *sess);
void pool_credit_heartbeat(struct pool_session *sess);
int pool_credit_take(struct pool_session *sess, uint8_t ch, uint32_t len);
void pool_credit_used(struct pool_session *sess, uint8_t ch, uint32_t len);
int pool_credit_rx_heartbeat(struct pool_session *sess,
                             const uint8_t *payload, uint32_t plen);
int pool_credit_channel(struct pool_session *sess, uint8_t ch, uint8_t op,
                        uint8_t subs[32]);

/* pool_telemetry.c */
int pool_telemetry_init(void);
void pool_telemetry_cleanup(void);
void pool_telemetry_update_rtt(struct pool_session *sess, uint64_t rtt_ns);
void pool_telemetry_record_send(struct pool_session *sess, uint32_t bytes);
void pool_telemetry_record_recv(struct pool_session *sess, uint32_t bytes);

/* pool_mtu.c */
void pool_mtu_init_session(struct pool_session *sess);
void pool_mtu_send_probe(struct pool_session *sess);
void pool_mtu_handle_discover(struct pool_session *sess,
                              const uint8_t *payload, uint32_t plen,
                              uint16_t flags);
void pool_mtu_probe_timeout(struct pool_session *sess);
uint16_t pool_mtu_effective(struct pool_session *sess);

/* pool_sysinfo.c */
int pool_sysinfo_init(void);
void pool_sysinfo_cleanup(void);

/* pool_journal.c */
int pool_journal_init(void);
void pool_journal_cleanup(void);
void pool_journal_add(uint16_t change_type, uint32_t ver_before,
                      uint32_t ver_after, const void *detail, int detail_len);
void pool_journal_head(uint8_t out[32]);   /* T7: Merkle chain head */
/* MISC-01: non-zero once an entry could not be hashed, so the published
 * chain head is a sentinel rather than a commitment (RT-A02). */
int pool_journal_degraded(void);
/* Recompute every stored hash with pool_journal_add()'s helper. 0 when
 * the chain recomputes cleanly, -EPROTO on the first mismatch (bad_idx
 * set to its index, when non-NULL), -EIO when rehashing is impossible. */
int pool_journal_verify(int *bad_idx);

/* pool_config.c */
void pool_config_init(void);
void pool_config_handle_config(struct pool_session *sess,
                               const uint8_t *payload, uint32_t plen);
void pool_config_handle_rollback(struct pool_session *sess,
                                 const uint8_t *payload, uint32_t plen);
void pool_config_check_deadline(struct pool_session *sess);
void pool_config_confirm(struct pool_session *sess);
uint32_t pool_config_version(void);

/* pool_discover.c */
void pool_discover_init(void);
int pool_discover_start(void);
void pool_discover_stop(void);
void pool_discover_handle_exchange(struct pool_session *sess,
                                   const uint8_t *payload, uint32_t plen);
int pool_discover_build_exchange(uint8_t *buf, int max_len);
int pool_discover_peer_count(void);

/* pool_tpm.c — Software measurement chain (T3 TPM/PCR hook) */
int pool_tpm_init(void);
void pool_tpm_cleanup(void);
void pool_tpm_extend(const uint8_t *data, size_t len);
void pool_tpm_get_pcr(uint8_t out[32]);
uint32_t pool_tpm_get_extend_count(void);
int pool_tpm_hw_present(void);   /* T3: 1 if a hardware TPM is forwarding */

/* pool_pqc.c — Post-quantum cryptography (ML-KEM-768 hybrid) */

#define MLKEM_PUBKEY_SIZE   POOL_MLKEM768_PKBYTES
#define MLKEM_SECKEY_SIZE   POOL_MLKEM768_SKBYTES
#define MLKEM_CT_SIZE       POOL_MLKEM768_CTBYTES
#define MLKEM_SS_SIZE       POOL_MLKEM768_SSBYTES

/*
 * The three KEM operations.  Each allocates its own workspace, draws what it
 * needs from pool_crypto_rng(), and erases it before returning, so a caller
 * hands over buffers and nothing else.  KeyGen runs once at module load
 * (pool_main.c), Encaps on the initiator's side of a v3 handshake and
 * Decaps on the responder's (pool_session.c).
 *
 * There is no pool_pqc_hybrid_combine(): the two shared secrets are combined
 * where the master secret is derived, in pool_hs2_master(), so that the KEM
 * result is bound to the handshake transcript by the same th2 that binds the
 * four X25519 results.  A separate HKDF over x25519_ss || mlkem_ss took no
 * transcript and left the KEM secret bound to nothing.
 */
int pool_pqc_keygen(uint8_t *pk, uint8_t *sk);
int pool_pqc_encaps(const uint8_t *pk, uint8_t *ct, uint8_t *ss);
int pool_pqc_decaps(const uint8_t *sk, const uint8_t *ct, uint8_t *ss);
int pool_pqc_enabled(void);
int pool_pqc_get_version(void);
int pool_pqc_check_version(int peer_version);
/* 1 once the module-load KeyGen has produced a responder keypair. */
int pool_pqc_responder_ready(void);

#endif /* _POOL_INTERNAL_H */
