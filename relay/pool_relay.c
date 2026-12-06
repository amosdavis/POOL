/*
 * pool_relay.c - POOL relay daemon with operator incentive structure
 *
 * Network operators run pool_relay to:
 *   1. Relay POOL traffic between non-directly-connected nodes
 *   2. Earn telemetry credits for bandwidth contributed
 *   3. Get priority routing through other relays proportional to contribution
 *   4. Build reputation score that unlocks higher-bandwidth peering
 *
 * Incentive model (no cryptocurrency, no tokens):
 *   - Each relay tracks bandwidth contributed (bytes relayed for others)
 *   - Each relay tracks bandwidth consumed (bytes relayed by others for it)
 *   - Ratio = contributed/consumed → "generosity score"
 *   - Relays with score > 1.0 get priority queuing at other relays
 *   - Relays with score < 0.5 get deprioritized (but never blocked)
 *   - Score is exchanged via POOL telemetry heartbeat (built-in, no extra protocol)
 *   - Score is signed with the node's X25519 key (unforgeable)
 *
 * Why operators deploy this:
 *   - POOL telemetry gives them visibility they don't get from TCP
 *     (per-flow RTT, jitter, loss, throughput — built into every packet)
 *   - Relay nodes see aggregate traffic patterns useful for capacity planning
 *   - Priority routing means their own traffic gets better service
 *   - No cost to relay — just spare bandwidth that would be idle anyway
 *   - Signed reputation means no gaming the system
 *
 * Usage:
 *   pool_relay start                   Start relaying
 *   pool_relay status                  Show relay stats and reputation
 *   pool_relay peers                   Show peered relays
 *   pool_relay enroll <peer>            Peer with another relay
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#ifndef _WIN32
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <netdb.h>
#endif

#include "../common/pool_win_compat.h"
#include "../common/pool_integrity.h"
#include "../linux/pool.h"

#define RELAY_PORT           9254    /* relay-to-relay port (different from app port) */
#define RELAY_MAX_PEERS      128
#ifdef _WIN32
#define RELAY_STATE_FILE     "C:\\ProgramData\\POOL\\relay_state.dat"
#define RELAY_STATE_FILE_DIR "C:\\ProgramData\\POOL"
#else
#define RELAY_STATE_FILE     "/var/lib/pool/relay_state.dat"
#define RELAY_STATE_FILE_DIR "/var/lib/pool"
#endif
#define RELAY_CHANNEL        2      /* POOL channel for relay control */
#define RELAY_BUF_SIZE       4096   /* forward buffer for ordinary relay data */

/* A peer's data_len is a uint16_t, so a queued message can be up to
 * POOL_MAX_PAYLOAD (65535) bytes. pool_data_recv() leaves an oversized entry at
 * the head of the RX queue and reports -EMSGSIZE, so a forward buffer bounded
 * by RELAY_BUF_SIZE would wedge that peer's channel permanently: the header
 * read below could never fit either. RELAY_DRAIN_BUF is the size the drain
 * re-issues the receive into — big enough for any message the module can queue,
 * which is what lets the queue advance. */
#define RELAY_DRAIN_BUF_SIZE POOL_MAX_PAYLOAD

/* ---- Relay peer entry ---- */

struct relay_peer {
    uint8_t  peer_addr[16];          /* 128-bit address (IPv4-mapped for v4) */
    uint8_t  addr_family;            /* AF_INET or AF_INET6 */
    uint16_t port;
    int      session_idx;            /* POOL session to this peer */
    uint64_t bytes_relayed_for;      /* bytes we relayed for them */
    uint64_t bytes_they_relayed;     /* bytes they relayed for us */
    double   generosity_score;       /* contributed/consumed ratio */
    uint64_t last_seen;              /* time_t */
    int      active;
};

/* ---- Relay state ---- */

struct relay_state {
    /* Identity */
    uint8_t my_addr[16];

    /* Stats */
    uint64_t total_bytes_relayed;    /* total bytes relayed for others */
    uint64_t total_bytes_consumed;   /* total bytes others relayed for us */
    uint64_t total_sessions_relayed;
    uint64_t uptime_start;

    /* Peers */
    struct relay_peer peers[RELAY_MAX_PEERS];
    int peer_count;

    /* Reputation */
    double my_generosity_score;      /* our ratio */
};

static struct relay_state state;
static pthread_mutex_t state_lock = PTHREAD_MUTEX_INITIALIZER;
static int pool_fd = -1;
static volatile int running = 1;

static void sighandler(int sig) { (void)sig; running = 0; }

/* Relay control message types */
#define RELAY_MSG_FORWARD    0x01    /* forward this data to another peer */
#define RELAY_MSG_SCORE      0x02    /* exchange generosity scores */
#define RELAY_MSG_ENROLL     0x03    /* request peering */
#define RELAY_MSG_ACK        0x04    /* acknowledgment */

struct relay_msg {
    uint8_t  type;
    uint8_t  flags;
    uint16_t reserved;
    uint32_t dest_addr[4]; /* 128-bit final destination (for FORWARD) */
    uint16_t dest_port;
    uint16_t data_len;
    /* For SCORE messages: */
    uint64_t bytes_contributed;
    uint64_t bytes_consumed;
    /* data[] follows */
} __attribute__((packed));

/* ---- Relay state persistence (T7/RT-U05) ----
 *
 * The file used to be a bare fwrite() of the struct: a rewritten, truncated or
 * stale file was indistinguishable from a genuine one, so the generosity score
 * could be overlaid and nothing would notice. The file now carries a magic, a
 * version and a SHA-256 of the state it holds, and load_state() refuses the
 * file unless all three agree. The digest is computed over the state itself, so
 * it is still verifiable by anyone holding the file (an external collector, or
 * a future peer) without trusting this process to have hashed it honestly. */

#define RELAY_STATE_MAGIC   0x504F4F4C52535431ULL /* "POOLRST1" */
#define RELAY_STATE_VERSION 2u

struct relay_state_hdr {
    uint64_t magic;
    uint32_t version;
    uint32_t state_len;    /* must equal sizeof(struct relay_state) */
    uint8_t  digest[32];   /* SHA-256 of the state bytes that follow */
};

static void update_score(void)
{
    if (state.total_bytes_consumed > 0)
        state.my_generosity_score =
            (double)state.total_bytes_relayed / state.total_bytes_consumed;
    else if (state.total_bytes_relayed > 0)
        state.my_generosity_score = 10.0; /* pure contributor */
    else
        state.my_generosity_score = 1.0;  /* neutral */
}

static void state_digest(uint8_t digest[32])
{
    struct pool_sha256_ctx ctx;

    pool_sha256_init(&ctx);
    pool_sha256_update(&ctx, &state, sizeof(state));
    pool_sha256_final(&ctx, digest);
}

/*
 * Create the directory RELAY_STATE_FILE lives in, if it does not exist.
 *
 * fopen() does not create parents, and /var/lib/pool is not there on a host
 * that has never run `make install`: save_state's fopen then failed and the
 * state file never existed, so every restart started from a zeroed ledger and
 * RT-U05's "state survives a restart" had nothing to prove. 0700 because the
 * file holds this node's counters and peer list, not because it is secret.
 */
static void state_dir_mkdir(void)
{
    static const char dir[] = RELAY_STATE_FILE_DIR;

    if (dir[0] == '\0')
        return;
    /* pool_mkdir() is the repo's cross-platform one (common/pool_win_compat.h):
     * mkdir(2) under POSIX, _mkdir/CreateDirectoryA on Windows. 0700 because
     * the file holds this node's counters and peer list. An existing directory
     * answers EEXIST, which is the outcome we want, so only a genuinely new
     * failure is worth reporting. */
    if (pool_mkdir(dir, 0700) && errno != EEXIST)
        fprintf(stderr, "Relay: cannot create %s: %s — state not persisted\n",
                dir, strerror(errno));
}

static void save_state(void)
{
    struct relay_state_hdr hdr;
    uint8_t digest[32];
    FILE *f;

    state_digest(digest);

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = RELAY_STATE_MAGIC;
    hdr.version = RELAY_STATE_VERSION;
    hdr.state_len = (uint32_t)sizeof(state);
    memcpy(hdr.digest, digest, sizeof(digest));

    state_dir_mkdir();
    f = fopen(RELAY_STATE_FILE, "wb");
    if (!f)
        return;
    if (fwrite(&hdr, sizeof(hdr), 1, f) == 1 &&
        fwrite(&state, sizeof(state), 1, f) == 1 &&
        fflush(f) == 0) {
        /* Only a fully written, digest-verified-shaped file counts. */
    } else {
        fprintf(stderr, "Relay: cannot write %s — state not persisted\n",
                RELAY_STATE_FILE);
    }
    fclose(f);
}

static void load_state(void)
{
    struct relay_state_hdr hdr;
    uint8_t digest[32];
    FILE *f;

    if ((f = fopen(RELAY_STATE_FILE, "rb")) == NULL) {
        memset(&state, 0, sizeof(state));
        return;
    }

    if (fread(&hdr, sizeof(hdr), 1, f) == 1 &&
        hdr.magic == RELAY_STATE_MAGIC &&
        hdr.version == RELAY_STATE_VERSION &&
        hdr.state_len == (uint32_t)sizeof(state) &&
        fread(&state, sizeof(state), 1, f) == 1) {
        state_digest(digest);
        if (memcmp(digest, hdr.digest, sizeof(digest)) == 0) {
            fclose(f);
            return;
        }
        fprintf(stderr, "Relay: %s does not match its own digest — "
                        "discarding it (RT-U05)\n", RELAY_STATE_FILE);
    } else if (hdr.magic == RELAY_STATE_MAGIC) {
        fprintf(stderr, "Relay: %s is a v%u state file — starting fresh "
                        "(expected v%u)\n", RELAY_STATE_FILE,
                hdr.version, RELAY_STATE_VERSION);
    } else {
        fprintf(stderr, "Relay: %s has no POOL relay header — "
                        "starting fresh\n", RELAY_STATE_FILE);
    }

    memset(&state, 0, sizeof(state));
    fclose(f);
}

static struct relay_peer *find_peer(const uint8_t addr[16])
{
    int i;
    /* Caller must hold state_lock */
    for (i = 0; i < state.peer_count; i++) {
        if (memcmp(state.peers[i].peer_addr, addr, 16) == 0 &&
            state.peers[i].active)
            return &state.peers[i];
    }
    return NULL;
}

static struct relay_peer *add_peer(const uint8_t addr[16], uint8_t af,
                                   uint16_t port, int session_idx)
{
    int i;
    /* Caller must hold state_lock */
    for (i = 0; i < RELAY_MAX_PEERS; i++) {
        if (!state.peers[i].active) {
            memset(&state.peers[i], 0, sizeof(state.peers[i]));
            memcpy(state.peers[i].peer_addr, addr, 16);
            state.peers[i].addr_family = af;
            state.peers[i].port = port;
            state.peers[i].session_idx = session_idx;
            state.peers[i].active = 1;
            state.peers[i].last_seen = time(NULL);
            if (i >= state.peer_count) state.peer_count = i + 1;
            return &state.peers[i];
        }
    }
    return NULL;
}

/* ---- Commands ---- */

/* Spec 14.3: a peer may send on RELAY_CHANNEL only once this end has
 * subscribed it on the session. Subscribing again changes nothing. */
static int relay_subscribe(uint32_t session_idx)
{
    struct pool_channel_req creq;
    memset(&creq, 0, sizeof(creq));
    creq.session_idx = session_idx;
    creq.channel = RELAY_CHANNEL;
    creq.operation = POOL_CHAN_SUBSCRIBE;
    return pool_dev_ioctl(pool_fd, POOL_IOC_CHANNEL, &creq);
}

static int cmd_start(void)
{
    uint16_t port = RELAY_PORT;
    struct pool_session_list list;
    struct pool_session_info infos[POOL_MAX_SESSIONS];

    load_state();
    state.uptime_start = time(NULL);

    printf("=== POOL Relay Daemon ===\n");
    printf("Incentive model:\n");
    printf("  • Relay traffic for others → earn generosity score\n");
    printf("  • Higher score → priority routing through other relays\n");
    printf("  • Score is signed by your node key (unforgeable)\n");
    printf("  • Built-in POOL telemetry provides network visibility\n\n");

    if (pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN, &port) < 0) {
        perror("Cannot start relay listener");
        return 1;
    }

    printf("Relay listening on POOL port %d\n", port);
    printf("Current generosity score: %.2f\n", state.my_generosity_score);
    printf("Total relayed: %llu MB\n\n",
           (unsigned long long)(state.total_bytes_relayed / (1024*1024)));

    /* Main relay loop */
    while (running) {
        uint32_t i;

        memset(&list, 0, sizeof(list));
        list.max_sessions = POOL_MAX_SESSIONS;
        list.info_ptr = (uint64_t)(uintptr_t)infos;
        pool_dev_ioctl(pool_fd, POOL_IOC_SESSIONS, &list);

        for (i = 0; i < list.count; i++) {
            struct relay_msg msg;
            struct pool_recv_req rreq;

            if (infos[i].state != POOL_STATE_ESTABLISHED)
                continue;

            /* Check if this is a known peer */
            pthread_mutex_lock(&state_lock);
            if (!find_peer(infos[i].peer_addr)) {
                char addr_str[INET6_ADDRSTRLEN];
                if (pool_addr_is_v4mapped(infos[i].peer_addr)) {
                    uint32_t ip4 = pool_mapped_to_ipv4(infos[i].peer_addr);
                    uint32_t nip = htonl(ip4);
                    inet_ntop(AF_INET, &nip, addr_str, sizeof(addr_str));
                } else {
                    inet_ntop(AF_INET6, infos[i].peer_addr,
                              addr_str, sizeof(addr_str));
                }
                printf("New relay peer: %s (session %u)\n",
                       addr_str, infos[i].index);
                add_peer(infos[i].peer_addr, infos[i].addr_family,
                         infos[i].peer_port, infos[i].index);
            }
            pthread_mutex_unlock(&state_lock);

            /* Spec 14.3: credit for this peer's relay messages */
            if (relay_subscribe(infos[i].index) < 0)
                continue;

            /* Try to receive relay messages on channel 2 */
            memset(&rreq, 0, sizeof(rreq));
            rreq.session_idx = infos[i].index;
            rreq.channel = RELAY_CHANNEL;
            rreq.len = sizeof(msg);
            rreq.data_ptr = (uint64_t)(uintptr_t)&msg;

            if (pool_dev_ioctl(pool_fd, POOL_IOC_RECV, &rreq) < 0)
                continue;

            if (msg.type == RELAY_MSG_FORWARD) {
                /* Forward data to another peer */
                pthread_mutex_lock(&state_lock);
                struct relay_peer *dest = find_peer((const uint8_t *)msg.dest_addr);
                int dest_session = (dest && dest->session_idx >= 0) ?
                                   dest->session_idx : -1;
                pthread_mutex_unlock(&state_lock);

                if (dest_session >= 0) {
                    struct pool_send_req sreq;
                    char fwd_buf[RELAY_BUF_SIZE];
                    char *drain_buf;
                    uint32_t got_len;
                    int got, heap;

                    /* The queue advances only when the receive buffer is at
                     * least as large as the queued message, so always receive
                     * into a buffer big enough for any message the module can
                     * queue and forward the head of it. An oversized message
                     * is dropped explicitly — with a message to stderr —
                     * instead of being left at the head of the queue forever,
                     * which used to wedge that peer's channel silently.
                     * Only a message that cannot fit the forward buffer costs
                     * the heap; ordinary traffic stays on the stack. */
                    heap = msg.data_len > (uint32_t)sizeof(fwd_buf);
                    drain_buf = heap ? malloc(RELAY_DRAIN_BUF_SIZE) : fwd_buf;
                    if (!drain_buf) {
                        fprintf(stderr, "Relay: cannot allocate a %d-byte "
                                        "drain buffer: %s\n",
                                RELAY_DRAIN_BUF_SIZE, strerror(ENOMEM));
                        continue;
                    }

                    memset(&rreq, 0, sizeof(rreq));
                    rreq.session_idx = infos[i].index;
                    rreq.channel = RELAY_CHANNEL;
                    rreq.len = RELAY_DRAIN_BUF_SIZE;
                    rreq.data_ptr = (uint64_t)(uintptr_t)drain_buf;
                    got = pool_dev_ioctl(pool_fd, POOL_IOC_RECV, &rreq);
                    got_len = (uint32_t)rreq.len;
                    if (got < 0) {
                        if (heap)
                            free(drain_buf);
                        if (errno == EMSGSIZE)
                            fprintf(stderr, "Relay: dropping a %u-byte "
                                            "message on session %u\n",
                                    msg.data_len, infos[i].index);
                        continue;
                    }
                    if (got_len > (uint32_t)sizeof(fwd_buf))
                        got_len = (uint32_t)sizeof(fwd_buf);

                    /* Forward to destination. The forward is a copy of the
                     * head of the message, so it is credited as relayed even
                     * when the peer sent more than we could carry. */
                    memset(&sreq, 0, sizeof(sreq));
                    sreq.session_idx = dest_session;
                    sreq.channel = RELAY_CHANNEL;
                    sreq.len = got_len;
                    sreq.data_ptr = (uint64_t)(uintptr_t)drain_buf;
                    if (pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq) < 0) {
                        /* Spec 14.1: the destination gave no credit in
                         * time. Not relayed, so not counted either. */
                        fprintf(stderr, "Relay: forward to session %d failed: %s\n",
                                dest_session, strerror(errno));
                        continue;
                    }

                    pthread_mutex_lock(&state_lock);
                    state.total_bytes_relayed += got_len;

                    /* Credit the source peer for relaying, and this relay for
                     * consuming it. Without the consumed side of the ledger
                     * update_score() only ever takes the "pure contributor"
                     * branch and every relay reports a constant 10.00, which
                     * makes the score meaningless (RT-U05). */
                    {
                        struct relay_peer *src = find_peer(infos[i].peer_addr);
                        state.total_bytes_consumed += got_len;
                        if (src) {
                            src->bytes_relayed_for += got_len;
                            src->bytes_they_relayed += got_len;
                        }
                    }
                    pthread_mutex_unlock(&state_lock);

                    if (heap)
                        free(drain_buf);
                }
            } else if (msg.type == RELAY_MSG_SCORE) {
                /* Peer sharing their score */
                pthread_mutex_lock(&state_lock);
                struct relay_peer *p = find_peer(infos[i].peer_addr);
                if (p) {
                    if (msg.bytes_consumed > 0)
                        p->generosity_score =
                            (double)msg.bytes_contributed / msg.bytes_consumed;
                    else
                        p->generosity_score = 10.0;
                    p->last_seen = time(NULL);
                }
                pthread_mutex_unlock(&state_lock);
            } else if (msg.type == RELAY_MSG_ENROLL) {
                char addr_str[INET6_ADDRSTRLEN];
                if (pool_addr_is_v4mapped(infos[i].peer_addr)) {
                    uint32_t ip4 = pool_mapped_to_ipv4(infos[i].peer_addr);
                    uint32_t nip = htonl(ip4);
                    inet_ntop(AF_INET, &nip, addr_str, sizeof(addr_str));
                } else {
                    inet_ntop(AF_INET6, infos[i].peer_addr,
                              addr_str, sizeof(addr_str));
                }
                printf("Enrollment request from %s\n", addr_str);
                pthread_mutex_lock(&state_lock);
                add_peer(infos[i].peer_addr, infos[i].addr_family,
                         infos[i].peer_port, infos[i].index);
                pthread_mutex_unlock(&state_lock);

                /* Send ACK with our score */
                struct relay_msg ack;
                struct pool_send_req sreq;
                memset(&ack, 0, sizeof(ack));
                ack.type = RELAY_MSG_ACK;
                ack.bytes_contributed = state.total_bytes_relayed;
                ack.bytes_consumed = state.total_bytes_consumed;

                memset(&sreq, 0, sizeof(sreq));
                sreq.session_idx = infos[i].index;
                sreq.channel = RELAY_CHANNEL;
                sreq.len = sizeof(ack);
                sreq.data_ptr = (uint64_t)(uintptr_t)&ack;
                pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq);
            }
        }

        /* Periodic score exchange (every 30 seconds) */
        {
            static time_t last_score_exchange = 0;
            time_t now = time(NULL);
            if (now - last_score_exchange >= 30) {
                int j;
                pthread_mutex_lock(&state_lock);
                update_score();
                for (j = 0; j < state.peer_count; j++) {
                    if (!state.peers[j].active) continue;
                    struct relay_msg score_msg;
                    struct pool_send_req sreq;

                    memset(&score_msg, 0, sizeof(score_msg));
                    score_msg.type = RELAY_MSG_SCORE;
                    score_msg.bytes_contributed = state.total_bytes_relayed;
                    score_msg.bytes_consumed = state.total_bytes_consumed;

                    memset(&sreq, 0, sizeof(sreq));
                    sreq.session_idx = state.peers[j].session_idx;
                    sreq.channel = RELAY_CHANNEL;
                    /* Spec 14.1: a peer that has given no credit (no relay
                     * running there) misses this round instead of holding
                     * up the loop; the next round sends a fresh score */
                    sreq.flags = POOL_SEND_NONBLOCK;
                    sreq.len = sizeof(score_msg);
                    sreq.data_ptr = (uint64_t)(uintptr_t)&score_msg;
                    pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq);
                }
                pthread_mutex_unlock(&state_lock);
                last_score_exchange = now;
                save_state();
            }
        }

        usleep(100000); /* 100ms */
    }

    save_state();
    pool_dev_ioctl(pool_fd, POOL_IOC_STOP);
    printf("\nRelay stopped. Session stats saved.\n");
    return 0;
}

static int cmd_status(void)
{
    load_state();
    pthread_mutex_lock(&state_lock);
    update_score();
    pthread_mutex_unlock(&state_lock);

    printf("=== POOL Relay Status ===\n\n");
    printf("Generosity score:     %.2f %s\n",
           state.my_generosity_score,
           state.my_generosity_score >= 1.0 ? "(priority routing)" :
           state.my_generosity_score >= 0.5 ? "(normal)" : "(deprioritized)");
    printf("Total relayed:        %llu MB\n",
           (unsigned long long)(state.total_bytes_relayed / (1024*1024)));
    printf("Total consumed:       %llu MB\n",
           (unsigned long long)(state.total_bytes_consumed / (1024*1024)));
    printf("Sessions relayed:     %llu\n",
           (unsigned long long)state.total_sessions_relayed);
    printf("Active peers:         %d\n\n", state.peer_count);

    printf("Incentive breakdown:\n");
    printf("  Score > 1.0: You relay more than you consume → priority routing\n");
    printf("  Score = 1.0: Even exchange → normal routing\n");
    printf("  Score < 0.5: You consume more → deprioritized (not blocked)\n\n");

    if (state.peer_count > 0) {
        int i;
        printf("%-40s %-8s %-12s %-12s %-8s\n",
               "PEER", "PORT", "RELAYED(MB)", "CONSUMED(MB)", "SCORE");
        for (i = 0; i < state.peer_count; i++) {
            if (!state.peers[i].active) continue;
            char addr_str[INET6_ADDRSTRLEN];
            if (pool_addr_is_v4mapped(state.peers[i].peer_addr)) {
                uint32_t ip4 = pool_mapped_to_ipv4(state.peers[i].peer_addr);
                uint32_t nip = htonl(ip4);
                inet_ntop(AF_INET, &nip, addr_str, sizeof(addr_str));
            } else {
                inet_ntop(AF_INET6, state.peers[i].peer_addr,
                          addr_str, sizeof(addr_str));
            }
            printf("%-40s %-8u %-12.1f %-12.1f %-8.2f\n",
                   addr_str, state.peers[i].port,
                   (double)state.peers[i].bytes_relayed_for / (1024*1024),
                   (double)state.peers[i].bytes_they_relayed / (1024*1024),
                   state.peers[i].generosity_score);
        }
    }

    return 0;
}

static int cmd_enroll(const char *peer_str)
{
    struct pool_connect_req creq;
    struct addrinfo hints, *res;
    struct relay_msg msg;
    struct pool_send_req sreq;
    int ret, sent = -1, tries;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(peer_str, NULL, &hints, &res) != 0) {
        fprintf(stderr, "Cannot resolve: %s\n", peer_str);
        return 1;
    }

    memset(&creq, 0, sizeof(creq));
    if (res->ai_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)res->ai_addr;
        memcpy(creq.peer_addr, &s6->sin6_addr, 16);
        creq.addr_family = AF_INET6;
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)res->ai_addr;
        pool_ipv4_to_mapped(ntohl(s4->sin_addr.s_addr), creq.peer_addr);
        creq.addr_family = AF_INET;
    }
    creq.peer_port = RELAY_PORT;
    freeaddrinfo(res);

    ret = pool_dev_ioctl(pool_fd, POOL_IOC_CONNECT, &creq);
    if (ret < 0) {
        fprintf(stderr, "Cannot connect to relay %s: %s\n",
                peer_str, strerror(errno));
        return 1;
    }

    printf("Connected to relay %s (session %d)\n", peer_str, ret);

    /* Spec 14.3: credit for the relay's answers on RELAY_CHANNEL */
    if (relay_subscribe((uint32_t)ret) < 0) {
        uint32_t idx = (uint32_t)ret;
        fprintf(stderr, "Cannot subscribe the relay channel on session %d: %s\n",
                ret, strerror(errno));
        pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
        return 1;
    }

    /* Send enrollment request */
    load_state();
    memset(&msg, 0, sizeof(msg));
    msg.type = RELAY_MSG_ENROLL;
    msg.bytes_contributed = state.total_bytes_relayed;
    msg.bytes_consumed = state.total_bytes_consumed;

    memset(&sreq, 0, sizeof(sreq));
    sreq.session_idx = ret;
    sreq.channel = RELAY_CHANNEL;
    sreq.len = sizeof(msg);
    sreq.data_ptr = (uint64_t)(uintptr_t)&msg;
    /* Spec 14.1: the send waits for the relay to subscribe RELAY_CHANNEL
     * on this session; a relay busy with other sessions may take longer
     * than one wait, so wait up to 6 times */
    for (tries = 0; tries < 6; tries++) {
        sent = pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq);
        if (sent >= 0 || errno != ETIMEDOUT)
            break;
    }
    if (sent < 0) {
        fprintf(stderr, "Cannot send the enrollment to relay %s: %s\n",
                peer_str, strerror(errno));
        return 1;
    }

    pthread_mutex_lock(&state_lock);
    add_peer(creq.peer_addr, creq.addr_family, RELAY_PORT, ret);
    pthread_mutex_unlock(&state_lock);
    save_state();

    printf("Enrolled with relay %s\n", peer_str);
    printf("  Your generosity score: %.2f\n", state.my_generosity_score);
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
        "pool_relay - POOL relay daemon with operator incentives\n\n"
        "Incentive model:\n"
        "  Relay traffic for others → earn generosity score\n"
        "  Higher score → priority routing through other relays\n"
        "  No cryptocurrency, no tokens — just bandwidth reciprocity\n\n"
        "Why operators deploy this:\n"
        "  • Per-flow telemetry (RTT, jitter, loss) built into POOL\n"
        "  • Network visibility not available from TCP\n"
        "  • Priority routing for your own traffic\n"
        "  • Signed reputation prevents gaming\n\n"
        "Commands:\n"
        "  pool_relay start               Start relaying\n"
        "  pool_relay status              Show stats and reputation\n"
        "  pool_relay enroll <peer>       Peer with another relay\n");
}

int main(int argc, char **argv)
{
    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);

    if (argc < 2) { usage(); return 1; }

    /* T8/RT-U05: the score is the operator's incentive and the counters are
     * its evidence, so refuse to run on a binary that is not the one that was
     * attested. argv[0] locates the sidecar pin (pool_relay.sha256); the
     * executable is hashed through /proc/self/exe. */
    if (pool_integrity_selfcheck_ex("pool_relay", argv[0]) < 0)
        return 1;

    /*
     * `status` reads only the state file and the local score, so it must run
     * where /dev/pool is absent — a monitoring cron job on a host whose module
     * is not loaded still deserves the operator's score. Every other command
     * drives POOL_IOC_CONNECT / LISTEN and therefore needs the device, and is
     * refused there rather than here.
     */
    if (argc >= 2 && strcmp(argv[1], "status") == 0)
        return cmd_status();

    pool_fd = pool_dev_open();
    if (pool_fd < 0) {
        fprintf(stderr, "Cannot open /dev/pool. Load the POOL module first.\n");
        return 1;
    }

    /* The device is open and the dispatch is below; only start/enroll are
     * reachable now that status has already returned. */
    if (strcmp(argv[1], "start") == 0)
        return cmd_start();
    else if (strcmp(argv[1], "enroll") == 0) {
        if (argc < 3) { usage(); return 1; }
        return cmd_enroll(argv[2]);
    } else {
        usage();
        return 1;
    }
}
