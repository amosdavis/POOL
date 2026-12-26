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
#include <linux/skbuff.h>    /* sk_buff_head: IP 253 receive queues */
#include <linux/uidgid.h>    /* kuid_t: who owns a session or listener */
#include <linux/cred.h>      /* current_uid() */
#include <linux/user_namespace.h>
#include <linux/capability.h>
#include <linux/fs.h>        /* struct file: a session's owner */
#include <crypto/hash.h>
#include <crypto/skcipher.h>
#include <crypto/aead.h>

#include "pool.h"
#include "pool_mlkem.h"          /* FIPS 203 ML-KEM-768 core (pool_pqc.c wraps it) */
#include "../common/pool_state.h"  /* Entity: session state machine */
#include "../common/pool_ident.h"  /* node identity (key event log) */
#include "../common/pool_hs2.h"    /* handshake layouts and key schedule */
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
 * kernel_bind() / kernel_connect() take struct sockaddr_unsized * in newer
 * kernels instead of struct sockaddr *, and the two did not change together
 * (6.18.58's kernel_bind() has the new type, its kernel_connect() the old).
 * linux/Kbuild reads both prototypes from the headers it builds against and
 * says which is which; a build without Kbuild (the kstub syntax gate) falls
 * back to the release that changed both.
 */
#ifdef POOL_NET_PROBED
#ifdef POOL_KERNEL_BIND_UNSIZED
#define pool_bind_sockaddr(addr) ((struct sockaddr_unsized *)(addr))
#else
#define pool_bind_sockaddr(addr) ((struct sockaddr *)(addr))
#endif
#ifdef POOL_KERNEL_CONNECT_UNSIZED
#define pool_connect_sockaddr(addr) ((struct sockaddr_unsized *)(addr))
#else
#define pool_connect_sockaddr(addr) ((struct sockaddr *)(addr))
#endif
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
#define pool_bind_sockaddr(addr) ((struct sockaddr_unsized *)(addr))
#define pool_connect_sockaddr(addr) ((struct sockaddr_unsized *)(addr))
#else
#define pool_bind_sockaddr(addr) ((struct sockaddr *)(addr))
#define pool_connect_sockaddr(addr) ((struct sockaddr *)(addr))
#endif

/* ---- Per-session crypto state ----
 *
 * v5 keys each direction of a session separately (spec 4.2): the
 * initiator seals with the "i2r" key and the responder with "r2i", both
 * expanded from one chain secret, so a packet reflected back at its sender
 * never opens. Each traffic key carries its own 4-byte nonce prefix
 * (spec 13.1, P01/C01): nonce = prefix || be64(seq).
 */

struct pool_traffic_key {
    uint8_t  key[POOL_KEY_SIZE];
    uint8_t  prefix[4];      /* nonce[0:3], session- and direction-unique */
    uint8_t  valid;
};

/* ---- N02: 64-sequence anti-replay window (spec 13.12) ----
 *
 * A range check alone admits a duplicate anywhere inside the window again
 * and again. Mirrors struct pool_km_replay of the Windows engine so the
 * two stay comparable. One per receiving key: every key epoch starts its
 * sequence space afresh (L1-02).
 */
#define POOL_REPLAY_WINDOW  64

struct pool_replay_window {
    int      seen;    /* 0 until the first packet under these keys */
    uint64_t top;     /* highest sequence accepted */
    uint64_t bitmap;  /* bit i: sequence (top - i) accepted */
};

struct pool_rx_key {
    struct pool_traffic_key k;
    struct pool_replay_window replay;
};

/* rx_alt_state: what the second receiving key is */
#define POOL_RXK_NONE   0
#define POOL_RXK_NEXT   1   /* the next epoch's key; the peer has not used it yet */
#define POOL_RXK_OLD    2   /* the last epoch's key, kept for packets still in flight */

/* How long the last epoch's receiving key outlives the switch: packets an
 * IP 253 path reordered behind the first new-key packet still open. TCP
 * delivers in order, so nothing there ever needs it. */
#define POOL_REKEY_GRACE_MS  3000

struct pool_crypto_state {
    uint8_t  local_privkey[POOL_KEY_SIZE];   /* handshake ephemeral X25519 private */
    uint8_t  local_pubkey[POOL_KEY_SIZE];    /* handshake ephemeral X25519 public */
    uint8_t  remote_pubkey[POOL_KEY_SIZE];   /* peer's handshake ephemeral public */
    uint8_t  shared_secret[POOL_KEY_SIZE];   /* chain secret of the current epoch */
    uint8_t  next_secret[POOL_KEY_SIZE];     /* the next epoch's, while a rekey is pending */
    uint8_t  role;                           /* POOL_ROLE_INITIATOR or _RESPONDER */
    struct pool_traffic_key tx;              /* the key this end seals with */
    struct pool_traffic_key tx_next;         /* rekey: sealed with once the peer has the epoch */
    uint64_t tx_next_seq;                    /* tx_next's random first sequence number */
    struct pool_rx_key rx_cur;               /* the key the peer seals with now */
    struct pool_rx_key rx_alt;               /* POOL_RXK_NEXT or _OLD, see above */
    uint8_t  rx_alt_state;
    unsigned long rx_alt_until;              /* jiffies: an OLD key is wiped after this */
    uint64_t local_seq;                      /* last sequence number sealed under tx */
    uint64_t remote_seq;                     /* highest peer seq we've seen */
    uint32_t packets_since_rekey;            /* sealed under tx */
    unsigned long last_rekey_jiffies;      /* jiffies: time_after() wants the type */
    struct crypto_aead *aead;                /* ChaCha20-Poly1305, keyed per call */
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

/* ---- Receive queue entry ---- */

struct pool_rx_entry {
    struct list_head list;
    uint8_t  channel;
    uint32_t len;
    uint8_t  *data;
};

/* ---- IP 253 delivery (pool_arq.c) ----
 *
 * IP loses, duplicates and reorders, so a session on raw IP carries its
 * own selective-repeat ARQ: every packet but MTU probes, CLOSE and pure
 * acks gets a reliable sequence number (struct pool_raw_th), is kept
 * until the peer acknowledges it, and is resent under a fresh packet
 * sequence number when the retransmission timer fires. The receiver
 * delivers each one exactly once and in order. All of it runs on the
 * session's rx thread; senders only queue.
 */
#define POOL_ARQ_WIN          64     /* packets in flight; rsack's width */
#define POOL_ARQ_TXQ_MAX      256    /* queued behind the window before senders wait */
#define POOL_ARQ_RTO_INIT_MS  1000
#define POOL_ARQ_RTO_MIN_MS   200
#define POOL_ARQ_RTO_MAX_MS   8000
#define POOL_ARQ_ACK_DELAY_MS 20     /* a pure ack waits this long for a ride */
#define POOL_ARQ_GIVEUP_MS    60000  /* nothing acknowledged this long: the peer is gone */
#define POOL_RAW_IDLE_MS      90000  /* nothing heard this long: the peer is gone (TCP keepalive's 90 s) */
#define POOL_RAW_RXQ_MAX      512    /* datagrams waiting for the rx thread */

struct pool_arq_pkt {
    struct list_head list;
    uint64_t rseq;           /* assigned when it first enters the window */
    uint64_t sent_ns;        /* last transmission */
    uint32_t tries;
    uint8_t  type;
    uint8_t  channel;
    uint8_t  sacked;         /* the peer has it; never resent */
    uint16_t flags;
    uint32_t len;
    uint8_t  data[];         /* plaintext after the transport header */
};

struct pool_arq_rx {         /* an out-of-order arrival held for delivery */
    struct pool_header hdr;
    uint64_t rseq;
    uint8_t *data;           /* NULL: slot empty */
    int      len;
};

struct pool_arq {
    /* sending side: rx thread only, except txq, txq_len and closed
     * (txq_lock). The lock, list and wait queue are set up once, with the
     * session slot (pool_session_init), and outlive every session in it. */
    spinlock_t txq_lock;
    struct list_head txq;    /* queued, no rseq yet */
    uint32_t txq_len;
    wait_queue_head_t txq_wait;   /* senders waiting for txq room */
    int      closed;         /* no more sends: the session is ending */
    uint32_t dupacks;        /* acks in a row that moved nothing */
    struct pool_arq_pkt *inflight[POOL_ARQ_WIN];   /* by rseq % WIN */
    uint64_t snd_una;        /* lowest unacknowledged rseq */
    uint64_t snd_nxt;        /* next rseq to assign */
    uint32_t cwnd;           /* packets */
    uint32_t cwnd_acc;       /* congestion-avoidance accumulator */
    uint32_t ssthresh;
    uint64_t srtt_ns, rttvar_ns, rto_ns;
    uint64_t last_progress_ns;    /* snd_una last moved (or first send) */
    /* receiving side: rx thread only */
    uint64_t rcv_nxt;        /* next rseq to deliver */
    uint64_t rcv_mask;       /* bit i: rseq rcv_nxt + 1 + i is held in rxbuf */
    struct pool_arq_rx rxbuf[POOL_ARQ_WIN];        /* by rseq % WIN */
    uint32_t ack_owed;       /* deliveries/duplicates not yet acknowledged */
    uint64_t ack_due_ns;
    /* counters, for /proc and the BDD suite */
    uint64_t retransmits;
    uint64_t dropped_auth;   /* datagrams that failed authentication */
};

/* ---- Per-session state ---- */

/* MTU probes go no faster than the peer echoes them (pool_mtu.c answers
 * one probe a second per session), with slack for jitter on the path */
#define POOL_MTU_PROBE_GAP_MS  1100

/* rekey_state: this end's half of a rekey (pool_session.c, spec 13.6) */
#define POOL_REKEY_NONE       0
#define POOL_REKEY_REQUESTED  1   /* our REQUEST is out, no ANSWER yet */
#define POOL_REKEY_ANSWERED   2   /* we answered; we switch when the peer does */
#define POOL_REKEY_SWITCHED   3   /* we requested, got the ANSWER and switched */

struct pool_tko;      /* pool_takeover.c */

/* A session's configuration (pool_config.c, PROTOCOL.md section 8): the
 * values this session runs with, versioned so a proposal can be applied
 * tentatively and rolled back. Each session has its own; a CONFIG changes
 * the session it arrived on and no other. Written under pool_config.c's
 * config_lock; the data path reads the scalars through the getters below. */
struct pool_runtime_config {
    uint32_t version;
    uint32_t prev_version;
    uint8_t  config_hash[POOL_HMAC_SIZE];
    uint8_t  prev_hash[POOL_HMAC_SIZE];
    uint64_t timestamp;
    uint64_t rollback_deadline_ns;
    uint32_t rekey_packets;  /* rekey after this many packets under one key */
    uint32_t rekey_sec;      /* or this many seconds */
    uint16_t heartbeat_sec;  /* this end's beat interval */
    uint16_t mtu_min;        /* the window the MTU search stays in */
    uint16_t mtu_max;
};

struct pool_session_config {
    struct pool_runtime_config cur;             /* in force */
    struct pool_runtime_config last_confirmed;  /* what a rollback restores */
    struct pool_runtime_config prev;            /* the one cur replaced */
    int tentative;                              /* cur is unconfirmed */
};

struct pool_session {
    int      active;
    uint8_t  state;
    uint8_t  transport;   /* POOL_TRANSPORT_TCP or POOL_TRANSPORT_RAW */
    /*
     * The protocol version this session was established at, and the only
     * version it will accept thereafter. POOL pins a version per endpoint
     * and never negotiates one, so the handshake fixes it and every packet
     * in both directions carries it: the header's upper nibble on send, and
     * the same nibble compared on receive. Always POOL_VERSION today: one
     * version is spoken (linux/pool.h).
     */
    uint8_t  version;
    uint8_t  session_id[POOL_SESSION_ID_SIZE];
    uint8_t  peer_addr[16]; /* IPv4: stored as ::ffff:x.x.x.x */
    uint16_t peer_port;
    uint8_t  addr_family;   /* AF_INET or AF_INET6 */

    struct socket *sock;       /* TCP; NULL on IP 253 */
    struct pool_tko *takeover; /* an application socket carries it (pool_takeover.c) */
    uint8_t  role;             /* POOL_ROLE_INITIATOR or POOL_ROLE_RESPONDER */

    /*
     * Who may drive the session through /dev/pool (pool_main.c). owner is
     * the struct file that made it (CONNECT) or took it (ACCEPT): compared,
     * never dereferenced, and cleared when that file is released
     * (pool_session_release_file), so it never names a file that is gone.
     * owner_persist: the owner had CAP_NET_ADMIN, so the session outlives
     * the file, as every session did before sessions had owners, and only
     * an admin may drive it after; any other owner's sessions close with
     * the file, as a socket's connection does. acceptable: the listener
     * listen_id accepted it and nobody has taken it yet. All written under
     * sessions_lock.
     */
    struct file *owner;
    kuid_t   owner_uid;
    uint8_t  owner_persist;
    uint8_t  acceptable;
    uint16_t service_port;     /* the service it was made for (pool_hs2.h) */
    uint64_t listen_id;        /* the listener that accepted it; 0: CONNECT */

    /* IP 253 only: datagrams the raw receiver demultiplexed to this
     * session, waiting for its rx thread, and the ARQ that delivers them */
    struct sk_buff_head raw_rxq;
    wait_queue_head_t raw_wait;    /* rx thread: a datagram or a queued send */
    struct pool_arq arq;
    uint8_t  raw_attached;         /* the receiver files datagrams here (raw_rxq.lock) */
    uint8_t  raw_kick;             /* work for the rx thread besides datagrams */
    uint64_t last_rx_ns;           /* last authenticated packet (idle timeout) */
    /* IP 253 responder: the ACK this session's handshake ended with, sent
     * again when the client repeats its RESPONSE because the first ACK was
     * lost, and the client's handshake id that ACK carries */
    uint8_t  hs_ack[POOL_HS2_ACK_LEN];
    uint64_t hs_id;
    uint8_t  peer_closed;      /* the peer ended the session with CLOSE */

    /* Loopback relay: the index of the peer session in the same module.
     * When set, DATA received by this session is also queued on the peer's
     * rx_queue, so the sender can recv it back. Set only when both
     * endpoints are in this module (loopback test topology). */
    int      peer_sess_idx;    /* -1 if no peer in this module */

    struct pool_crypto_state crypto;

    /*
     * Round-5 M4: set when this session's own crypto/integrity checks fail
     * (shadow-seq divergence, a send past the sequence limit). Peer-influenced
     * failures land here, not on the module-global
     * pool.integrity_compromised, so one bad session cannot refuse new
     * sessions node-wide; the rx thread notices the flag and ends this one.
     * Cleared by pool_session_free() with the rest of the slot.
     */
    int      crypto_compromised;

    /* Peer identity proven by the handshake, reported to userspace in
     * pool_session_info so an application can decide who it talks to */
    uint8_t  peer_node_addr[POOL_ADDR_SIZE]; /* verified POOL address */
    uint64_t peer_kel_sn;                    /* node peers: KEL sn at handshake */

    /* Telemetry */
    struct pool_telemetry telemetry;
    uint64_t connect_time;     /* ktime_get_ns() at session establish */
    uint64_t last_heartbeat;
    uint64_t last_send_ts;     /* for RTT measurement */
    uint64_t last_beat_ns;     /* when this end last sent its heartbeat */

    /* This session's configuration (pool_config.c) */
    struct pool_session_config config;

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
    uint64_t tcp_sample_ns;       /* TCP: when TCP's own figures were last read */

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
     * Round-5 H2 (spec 13.6 / P06): every REKEY names the epoch it moves
     * the session to, rekey_epoch + 1, and a REKEY for any other epoch is
     * stale and ignored, never installed. rekey_epoch is the epoch of the
     * keys in use; it moves when the peer is first heard under the next
     * epoch's keys (pool_session_rekey_settled).
     */
    uint64_t rekey_epoch;
    uint8_t  rekey_state;          /* POOL_REKEY_* above */
    uint8_t  rekey_wanted;         /* the trigger asked; the rx thread starts it */
    uint64_t rekey_started_ns;
    uint8_t  rekey_priv[POOL_KEY_SIZE];   /* our half of the pending rekey */
    uint8_t  rekey_pub[POOL_KEY_SIZE];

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
 * it has to cover whichever is larger.
 *
 *   RESPONSE   RESP_ID_FIXED_PQ + KEL_MAX_LEN      = 1316 + 13568 = 14884
 *   CHALLENGE  CHAL_FIXED_PQ + chunk, chunk capped by the buffer
 *
 * A CHALLENGE therefore has 14884 - 1404 = 13480 bytes of KEL chunk; a
 * KEL longer than that arrives in more than one round. 14884 stays inside
 * 16384, an order-2 allocation.
 */
#define POOL_HS_BUF_SIZE       (POOL_HS2_RESP_ID_FIXED_PQ + POOL_KEL_MAX_LEN)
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
    /* The session that RESPONSE made, so an IP 253 client that repeats it
     * (its ACK was lost) gets the same ACK again instead of a refusal */
    int      sess_idx;               /* -1 until the session exists */
    uint8_t  sid[POOL_SESSION_ID_SIZE];
};

/* The node's allowlist (POOL_IOC_PEERS): the identities a listener with
 * POOL_LISTEN_ALLOWLIST admits */
struct pool_admit {
    uint32_t npeers;
    uint8_t  peers[POOL_PEERS_MAX][POOL_ADDR_SIZE];
};

/*
 * A service port (POOL_IOC_LISTEN, _LISTEN_EX). TCP binds it; on IP 253 the
 * handshake names it. flags are its own admission policy. owner NULL: a
 * CAP_NET_ADMIN caller's, kept until POOL_IOC_STOP; otherwise the file
 * that opened it, compared and never dereferenced, and the listener closes
 * when that file is released. id 0 marks a free slot; a stopped listener's
 * id is never given out again, so a session can name the listener that
 * accepted it without holding it.
 */
struct pool_listener {
    uint64_t id;
    uint16_t port;
    uint8_t  flags;                  /* POOL_LISTEN_* */
    struct file *owner;
    kuid_t   uid;
    struct socket *sock;             /* TCP; NULL in RAW mode */
    struct task_struct *thread;
};

/* What a non-CAP_NET_ADMIN caller may hold: listeners per uid and in all,
 * and sessions per uid (made or taken), so one local user cannot take the
 * table from the rest */
#define POOL_USER_LISTENERS_MAX     2
#define POOL_USERS_LISTENERS_MAX    (POOL_MAX_LISTENERS / 2)
#define POOL_USER_SESSIONS_MAX      (POOL_MAX_SESSIONS / 2)
/* POOL_IOC_ACCEPT with timeout_ms 0 */
#define POOL_ACCEPT_TIMEOUT_MS      5000

/* A client handshake waiting on IP 253 for its CHALLENGE or ACK */
#define POOL_RAW_HS_SLOTS  POOL_HS_MAX_INFLIGHT
#define POOL_RAW_HS_QLEN   8         /* answers held for one handshake */
struct pool_raw_hs {
    int      used;
    uint64_t hs_id;
    uint8_t  peer[16];
    struct sk_buff_head q;           /* answers, oldest first */
    wait_queue_head_t wait;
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

    /* Listeners (pool_net.c): one per service port. listeners_lock guards
     * every field a lookup reads; pool_listen_lock (pool_net.c) serializes
     * starting and stopping them. */
    struct pool_listener listeners[POOL_MAX_LISTENERS];
    spinlock_t listeners_lock;
    uint64_t listen_seq;              /* listener ids: never 0, never reused */
    uint16_t listen_port;             /* the one discovery announces */
    int listening;                    /* how many listeners there are */
    uint8_t transport_mode;           /* POOL_TRANSPORT_*: AUTO, set at load */
    int raw_listening;                /* the IP 253 receiver answers INITs */
    struct mutex admit_lock;
    struct pool_admit admit;          /* the allowlist (POOL_IOC_PEERS) */
    /* POOL_IOC_ACCEPT waits here; accept_seq moves on every session a
     * listener accepts */
    wait_queue_head_t accept_wait;
    atomic_t accept_seq;

    /* IP 253 (pool_net_raw.c): one socket per address family, one
     * receiver thread for both, started on first use */
    struct mutex raw_lock;
    struct socket *raw_sock4;
    struct socket *raw_sock6;
    struct socket *raw_probe4;        /* IPPROTO_RAW, send only: DF probes */
    struct task_struct *raw_thread4;   /* one receiver per socket */
    struct task_struct *raw_thread6;
    int raw_up;
    spinlock_t raw_hs_lock;
    struct pool_raw_hs raw_hs[POOL_RAW_HS_SLOTS];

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
     * Responder key for the hybrid handshake: ML-KEM-768, likewise made at
     * every module load and likewise RAM only.  The responder is the side
     * that holds the KEM keypair, because that is the side the initiator
     * has to be told about before it can encapsulate, and the CHALLENGE is
     * where the responder already introduces itself.
     *
     * kem_present is 1 once the KeyGen at module load succeeded, and a
     * module whose KeyGen fails does not load: every handshake uses the
     * KEM, and a fixed suite does not fall back.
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
    uint16_t hs_ports[POOL_HS_MAX_INFLIGHT];   /* the port each reached */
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
    uint32_t text_crc32_last;      /* the value the last heartbeat check saw */
    uint32_t text_changes;         /* times the .text CRC32 was seen to change (report only) */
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
    int      kem_ready;           /* an ML-KEM-768 key is loaded */
    /* the listeners: port, policy, and whose (uid; admin: the node's) */
    int      nlisteners;
    struct {
        uint16_t port;
        uint8_t  flags;
        uint8_t  admin;
        uint32_t uid;
    } listeners[POOL_MAX_LISTENERS];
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
    uint32_t rekey_count;      /* rekeys completed */
    uint8_t  transport;        /* POOL_TRANSPORT_TCP or POOL_TRANSPORT_RAW */
    /* IP 253 only: packets sent again, and datagrams dropped because they
     * did not authenticate (on TCP the first such packet ends the session) */
    uint64_t retransmits;
    uint64_t dropped_auth;
    uint16_t service_port;
    /* whose: 'u' a user's (owner_uid), 'a' an admin's, 'o' an admin's
     * whose file has closed, 'w' waiting for POOL_IOC_ACCEPT, 't' an
     * application socket's (any-port), '-' nobody's yet */
    char     owner_kind;
    uint32_t owner_uid;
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
/* The first epoch's traffic keys from cs->shared_secret and cs->role,
 * and a random first sequence number (P01) */
int pool_crypto_derive_keys(struct pool_crypto_state *cs);
/* Seal under cs->tx: AD is the packet header, nonce tx.prefix || be64(seq) */
int pool_crypto_encrypt(struct pool_crypto_state *cs,
                        const void *ad, int ad_len,
                        const uint8_t *plaintext, int plain_len,
                        uint8_t *ciphertext, int *cipher_len,
                        uint64_t seq);
/* Open a session packet under whichever receiving key it was sealed with.
 * 0 with *alt = 0 (current key) or 1 (cs->rx_alt); -EALREADY for a
 * sequence number already seen or below the window; -EBADMSG when no key
 * opens it. The replay window of the key that opened it is updated. */
int pool_crypto_open_packet(struct pool_crypto_state *cs,
                            const struct pool_header *hdr,
                            const uint8_t *ct, int ct_len,
                            uint8_t *pt, int *pt_len, int *alt);
/* Rekey: the next chain secret from this epoch's and the new X25519 result */
int pool_crypto_rekey_secret(const uint8_t old_secret[POOL_KEY_SIZE],
                             const uint8_t dh[POOL_KEY_SIZE],
                             uint8_t out[POOL_KEY_SIZE]);
/* Rekey: derive the next epoch's keys from cs->next_secret. The receiving
 * key goes to rx_alt (NEXT); the sending key replaces tx now, or waits in
 * tx_next for pool_crypto_rx_promote(). */
int pool_crypto_stage_next(struct pool_crypto_state *cs, int switch_tx_now);
/* The peer was heard under rx_alt: make it current, keep the old key for
 * POOL_REKEY_GRACE_MS, adopt tx_next if one waits. 1 if tx changed. */
int pool_crypto_rx_promote(struct pool_crypto_state *cs);
/* Wipe an OLD receiving key whose grace has run out */
void pool_crypto_rx_expire(struct pool_crypto_state *cs);
int pool_crypto_init_session(struct pool_crypto_state *cs);
void pool_crypto_cleanup_session(struct pool_crypto_state *cs);
int pool_crypto_runtime_selftest(void);
int pool_crypto_spot_check(void);
int pool_crypto_bn_digest_check(void);
int pool_crypto_rng(void *buf, size_t len);          /* RT-C06: health-tested RNG */
uint32_t pool_crypto_rng_failures(void);
/* C04: returns the new sequence number and reports whether the rekey
 * threshold has been reached (needs_rekey may be NULL). */
uint64_t pool_crypto_next_seq(struct pool_crypto_state *cs,
                              uint32_t rekey_packets, bool *needs_rekey);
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
int pool_net_listen(uint16_t port, uint8_t flags, struct file *owner,
                    kuid_t uid);
void pool_net_stop_listen(void);
/* Stop the listeners owner opened; their ids go in ids[] (at most
 * POOL_MAX_LISTENERS), and the count is returned */
int pool_net_unlisten_file(struct file *owner, uint64_t *ids);
/* POOL_IOC_UNLISTEN: stop the listener on port if owner opened it or the
 * caller is an admin; 0 with its id, -ENOENT or -EACCES */
int pool_net_unlisten_port(uint16_t port, struct file *owner, bool admin,
                           uint64_t *id);
/* The live listener on port: 0 and its id, policy and owner, or -ENOENT */
int pool_net_listener_lookup(uint16_t port, uint64_t *id, uint8_t *flags,
                             struct file **owner);
bool pool_net_listener_live(uint64_t id, struct file **owner);
/* A copy of the listener table for /proc and SESSIONS: how many */
int pool_net_listeners_copy(struct pool_listener *out, int max);
int pool_net_tcp_connect(const uint8_t addr[16], uint8_t addr_family,
                         uint16_t port, struct socket **out);
int pool_net_peer_ip(struct socket *sock, uint8_t ip16[16], uint16_t *port,
                     uint8_t *family);
/* Bytes a packet of this session spends on other than its payload:
 * header, tag and, on IP 253, the transport header */
int pool_net_overhead(const struct pool_session *sess);
/* Handshake packets: no session, no encryption */
/* The version goes on the wire in every plaintext packet, so the caller
 * names it rather than the header picking one: POOL_VERSION */
int pool_net_build_plain(uint8_t *buf, int cap, uint8_t type,
                         uint8_t version, uint64_t seq,
                         const uint8_t session_id[POOL_SESSION_ID_SIZE],
                         const void *payload, int payload_len,
                         uint64_t *ts_out);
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
/* IP 253: seal and send one packet with its transport header (the ARQ) */
int pool_net_send_sealed(struct pool_session *sess, uint8_t type,
                         uint16_t flags, uint8_t channel,
                         const struct pool_raw_th *th,
                         const void *payload, int payload_len);

/* pool_net_raw.c — POOL as IP protocol 253 */
void pool_net_raw_init(void);
int pool_net_raw_start(void);         /* idempotent; 0 once the sockets are up */
void pool_net_raw_cleanup(void);
int pool_net_raw_listen(void);        /* start, and answer INITs */
void pool_net_raw_stop_listen(void);
/* Send one POOL packet (header and body already built) to ip16 */
int pool_net_raw_sendto(const uint8_t ip16[16], const void *buf, int len);
/* An MTU probe: DF set, so a hop that cannot carry it drops it */
int pool_net_raw_sendto_df(const uint8_t ip16[16], const void *buf, int len);
/* Handshake packet on IP 253: hs_id travels in hdr.seq */
int pool_net_raw_send_plain(const uint8_t ip16[16], uint64_t hs_id,
                            uint8_t type, uint8_t version,
                            const uint8_t session_id[POOL_SESSION_ID_SIZE],
                            const void *payload, int payload_len,
                            uint64_t *ts_out);
/* Client handshakes: register a handshake id, wait for its answer */
int pool_net_raw_hs_open(const uint8_t ip16[16], uint64_t *hs_id);
void pool_net_raw_hs_close(int slot);
struct sk_buff *pool_net_raw_hs_wait(int slot, unsigned int timeout_ms);
/* Next datagram for a session's rx thread, waiting up to timeout_ms */
struct sk_buff *pool_net_raw_next(struct pool_session *sess,
                                  unsigned int timeout_ms);
/* A session's datagrams are filed for it between these two */
void pool_net_raw_register(struct pool_session *sess);
void pool_net_raw_unregister(struct pool_session *sess);
/* Wake a raw session's rx thread: a send was queued, a rekey asked for */
void pool_net_raw_kick(struct pool_session *sess);

/* pool_arq.c — reliable, ordered delivery for IP 253 sessions */
int pool_arq_init(struct pool_session *sess);
/* No more sends: senders waiting for room return -ENOTCONN */
void pool_arq_close(struct pool_session *sess);
void pool_arq_free(struct pool_session *sess);
/* Queue a reliable packet; the rx thread sends it. Waits for room. */
int pool_arq_queue(struct pool_session *sess, uint8_t type, uint16_t flags,
                   uint8_t channel, const void *payload, int payload_len);
/* rx thread: an authenticated packet arrived; th/body are its plaintext */
void pool_arq_on_packet(struct pool_session *sess, struct pool_header *hdr,
                        uint8_t *pt, int pt_len);
/* rx thread: send what the window allows, resend what timed out, ack */
int pool_arq_tick(struct pool_session *sess);
/* rx thread: how long it may sleep before pool_arq_tick has work */
unsigned int pool_arq_sleep_ms(struct pool_session *sess);
/* Is a packet of this type delivered reliably on IP 253? */
bool pool_arq_reliable(uint8_t type);
/* Nothing queued or unacknowledged (a hint: read outside the rx thread) */
bool pool_arq_idle(struct pool_session *sess);
/* How long an owner's close waits for what it sent to be acknowledged:
 * by the ARQ on IP 253, by the stream on TCP (pool_session_drain) */
#define POOL_ARQ_LINGER_MS 3000
/* Fill the transport header with this end's acknowledgement state */
void pool_arq_fill_th(struct pool_session *sess, uint64_t rseq,
                      struct pool_raw_th *th);
/* The rx thread's dispatch of one in-order packet (pool_session.c) */
int pool_session_deliver(struct pool_session *sess, struct pool_header *hdr,
                         uint8_t *payload, int plen);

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
/* SESS-04: both halves of a rekey install the next epoch's keys here:
 * X25519 of our rekey key with the peer's, the next chain secret from it
 * and the current one, fresh keys with an empty anti-replay window
 * (L1-02) and a new random sequence start whose T2 shadow is resynced
 * (RT-S02). The session is REKEYING until the peer is heard under them. */
int pool_session_install_keys(struct pool_session *sess,
                              const uint8_t peer_pub[POOL_KEY_SIZE],
                              int switch_tx_now);
/* SESS-04: the peer sends under the new keys — the rekey has settled */
void pool_session_rekey_settled(struct pool_session *sess);
/* A session that can carry traffic: ESTABLISHED, or REKEYING (traffic
 * keeps flowing while the next keys settle) */
bool pool_session_usable(const struct pool_session *sess);
/*
 * Connect to a POOL node. flags are POOL_CONNECT_*: without
 * POOL_CONNECT_ANY_PEER, expect_addr names the server's POOL address and
 * an all-zero one is refused. version is POOL_VERSION; nothing else is
 * spoken. port is the service (0: POOL_LISTEN_PORT). The session belongs
 * to owner (see struct pool_session); persist: owner is CAP_NET_ADMIN.
 */
int pool_session_connect(const uint8_t peer_addr[16], uint8_t addr_family,
                         uint16_t port, uint8_t version, uint8_t flags,
                         const uint8_t expect_addr[POOL_ADDR_SIZE],
                         struct file *owner, kuid_t uid, bool persist);
/* IP 253 server side: an INIT or RESPONSE from ip16 (pool_net_raw.c) */
void pool_session_raw_hs(const uint8_t ip16[16], struct sk_buff *skb);
/* Admission: the allowlist, and the any-port (takeover) policy */
int pool_admit_peers(const struct pool_peers_req *req);
int pool_session_accept(struct socket *client_sock);
int pool_session_accept_async(struct socket *client_sock);
/* Unblock the server handshakes in flight on TCP port (0: every port) */
void pool_session_hs_abort(uint16_t port);
/*
 * Ownership (pool_main.c). pool_session_take: POOL_IOC_ACCEPT, a session a
 * listener of f's accepted on port (0: any the caller may take), waiting up
 * to timeout_ms, made owner's (f, or the POOL_ACCEPT_INTO file), outliving
 * it if persist; the session index, or -ETIMEDOUT/-EAGAIN/-EACCES/-EDQUOT.
 * pool_session_accept_poll: poll's mask for f's listeners (pool.h).
 * pool_session_use: may f drive the session at all? 0 with its id copied
 * to sid, -ENOTCONN, -EBUSY (an application socket owns it) or -EACCES.
 * pool_session_release_file: f is gone; its listeners stop, the sessions
 * it owned close, or are orphaned when they were an admin's.
 */
int pool_session_take(struct file *f, struct file *owner, bool admin,
                      bool persist, kuid_t uid, uint16_t port,
                      unsigned int timeout_ms);
__poll_t pool_session_accept_poll(struct file *f);
int pool_session_use(struct pool_session *sess, struct file *f, bool admin,
                     uint8_t sid[POOL_SESSION_ID_SIZE]);
void pool_session_release_file(struct file *f);
/* POOL_IOC_UNLISTEN: the listener goes, and what it accepted that nobody
 * took closes */
int pool_session_unlisten(uint16_t port, struct file *f, bool admin);
/* Close the session in slot idx if it is still the one sid names */
void pool_session_close_sid(int idx, const uint8_t sid[POOL_SESSION_ID_SIZE]);
/* The same, for its owner (POOL_IOC_CLOSE_SESS, the owner's file closing):
 * what was sent is let arrive first, for POOL_ARQ_LINGER_MS at most */
void pool_session_close_owned(int idx, const uint8_t sid[POOL_SESSION_ID_SIZE]);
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
/* Who a POOL client on an application's port must be (POOL_LISTEN_*):
 * the takeover_admit parameter */
uint8_t pool_takeover_admit_flags(void);

/* pool_data.c */
/* sid: the session the caller checked (pool_session_use); the call
 * fails with -ENOTCONN rather than carry on into another session that
 * reuses the slot. NULL: the caller holds the slot otherwise (takeover). */
int pool_data_send(struct pool_session *sess, const uint8_t *sid,
                   uint8_t channel, const void *data, uint32_t len,
                   uint16_t flags);
int pool_data_recv(struct pool_session *sess, const uint8_t *sid,
                   uint8_t channel, void *buf, uint32_t *len, int timeout_ms);
int pool_data_send_fragmented(struct pool_session *sess, const uint8_t *sid,
                              uint8_t channel, const void *data, uint32_t len);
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
int pool_credit_channel(struct pool_session *sess, const uint8_t *sid,
                        uint8_t ch, uint8_t op, uint8_t subs[32]);

/* pool_telemetry.c */
int pool_telemetry_init(void);
void pool_telemetry_cleanup(void);
void pool_telemetry_update_rtt(struct pool_session *sess, uint64_t rtt_ns);
void pool_telemetry_sample_tcp(struct pool_session *sess);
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
/* Keep the MTU search inside [lo, hi] (a session's configured window) */
void pool_mtu_apply_window(struct pool_session *sess, uint16_t lo, uint16_t hi);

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

/* pool_config.c: each session's own configuration */
void pool_config_session_init(struct pool_session *sess);
void pool_config_handle_config(struct pool_session *sess,
                               const uint8_t *payload, uint32_t plen);
void pool_config_handle_rollback(struct pool_session *sess,
                                 const uint8_t *payload, uint32_t plen);
void pool_config_check_deadline(struct pool_session *sess);
void pool_config_confirm(struct pool_session *sess);

/* The limits a session runs with now. A slot whose configuration was never
 * set up reads 0, and gets the node's default rather than "rekey on every
 * packet" or "beat continuously". */
static inline uint32_t pool_config_rekey_packets(const struct pool_session *s)
{
    uint32_t v = READ_ONCE(s->config.cur.rekey_packets);

    return v ? v : POOL_REKEY_PACKETS;
}

static inline uint32_t pool_config_rekey_sec(const struct pool_session *s)
{
    uint32_t v = READ_ONCE(s->config.cur.rekey_sec);

    return v ? v : POOL_REKEY_SEC;
}

static inline uint32_t pool_config_heartbeat_sec(const struct pool_session *s)
{
    uint16_t v = READ_ONCE(s->config.cur.heartbeat_sec);

    return v ? v : POOL_HEARTBEAT_SEC;
}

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
 * (pool_main.c), Encaps on the initiator's side of every handshake and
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

#endif /* _POOL_INTERNAL_H */
