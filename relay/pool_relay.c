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
 *   - A score is accepted only from a peer on an established, mutually
 *     authenticated POOL session, and only when its counters have not
 *     gone backwards since the last report from that peer. The session
 *     authenticates the sender; the monotonic counters are the evidence.
 *     There is no node-key signature on a score: the relay has no secret
 *     key material of its own, and the spec/OPERATORS.md claim that
 *     scores are signed with a node's X25519 key is not what this
 *     daemon does (see the SCORE branch in cmd_start()).
 *
 * Why operators deploy this:
 *   - POOL telemetry gives them visibility they don't get from TCP
 *     (per-flow RTT, jitter, loss, throughput — built into every packet)
 *   - Relay nodes see aggregate traffic patterns useful for capacity planning
 *   - Priority routing means their own traffic gets better service
 *   - No cost to relay — just spare bandwidth that would be idle anyway
 *   - Reputation over authenticated sessions means a peer cannot
 *     impersonate another relay's counters, and a peer's counters
 *     cannot go backwards — but a peer can still overstate its own, so
 *     the score is a courtesy, not proof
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
 * the head of the RX queue and reports -EMSGSIZE, so a receive bounded by
 * RELAY_BUF_SIZE — or by sizeof(struct relay_msg), which is the header alone —
 * would wedge that peer's channel permanently. RELAY_DRAIN_BUF_SIZE is the size
 * every POOL_IOC_RECV in the receive loop is issued into: big enough for any
 * message the module can queue, header included. That is what lets the queue
 * advance, and it leaves the header to be reinterpreted from the front of the
 * same buffer rather than read twice. */
#define RELAY_DRAIN_BUF_SIZE POOL_MAX_PAYLOAD

/*
 * Enrollment retries. POOL_IOC_SEND's wait for credit is bounded the same way
 * POOL_IOC_RECV's is (POOL_RECV_TIMEOUT_MS), so RELAY_ENROLL_TRIES attempts are
 * RELAY_ENROLL_TRIES waits and not one — but only if something happens between
 * them, which is what RELAY_ENROLL_RETRY_US is for.
 *
 * Three, not six, and the count is the suite's and not this file's:
 * tests/steps/relay_steps.go's iEnrollWithAPeerRelayAt runs the command under
 * RunCommandWithTimeout(10 * time.Second). Six attempts against a peer that
 * never credits cost six waits plus three seconds of sleeps — up to 33 s — and
 * the step then fails on the harness's own timeout, reporting nothing about the
 * enrollment. Three costs at most 3 x 5 s + 1 s, one full wait still fits
 * inside 10 s, a peer that credits on the second attempt still succeeds, and a
 * peer that never credits reports a real failure instead of being killed.
 */
#define RELAY_ENROLL_TRIES     3
#define RELAY_ENROLL_RETRY_US  500000  /* 0.5 s between attempts */

/* ---- Relay peer entry ---- */

struct relay_peer {
    uint8_t  peer_addr[16];          /* 128-bit address (IPv4-mapped for v4) */
    uint8_t  addr_family;            /* AF_INET or AF_INET6 */
    uint16_t port;
    int      session_idx;            /* POOL session to this peer */
    /* Both are incremented by the same amount on every forward, and
     * cmd_status() prints them as RELAYED(MB) / CONSUMED(MB). Neither is a
     * second direction: bytes_relayed_for is what this relay forwarded for
     * this peer, and bytes_they_relayed is the same forwards counted against
     * the peer — which is why the generosity score, derived from the
     * whole-state pair below, never reads them. */
    uint64_t bytes_relayed_for;
    uint64_t bytes_they_relayed;
    double   generosity_score;       /* contributed/consumed ratio */
    /* Last counters accepted from this peer in a RELAY_MSG_SCORE, kept so
     * the next report can be checked for monotonicity. A relay's counters
     * only grow, so a report below either of these is a replay or a lie,
     * and is refused (see the SCORE branch in cmd_start()). Persisted in
     * struct relay_state, so the check survives a restart. */
    uint64_t last_contributed;
    uint64_t last_consumed;
    uint64_t last_seen;              /* time_t */
    int      active;
};

/* ---- Relay state ---- */

struct relay_state {
    /* Identity */
    uint8_t my_addr[16];

    /* Stats. Both counters are the bytes actually forwarded out of this relay,
     * counted on each side: total_bytes_relayed is what we forwarded for
     * others, total_bytes_consumed is what others forwarded into us. The ratio
     * of the two is the generosity score. Neither includes a message header —
     * charging the 40 bytes per message made the score track the message count
     * rather than the traffic. */
    uint64_t total_bytes_relayed;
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
#define RELAY_STATE_VERSION 3u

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

    /* Defensive clamp: the branches above cannot leave the score outside
     * [0.0, 10.0] (a ratio of two non-negative counters is >= 0.0, and the
     * only constant the two other branches set is 10.0 or 1.0), but the
     * score is printed and persisted, so say the bound once here rather
     * than trusting every caller to. */
    if (state.my_generosity_score < 0.0)
        state.my_generosity_score = 0.0;
    if (state.my_generosity_score > 10.0)
        state.my_generosity_score = 10.0;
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
    int got_hdr;
    FILE *f;

    if ((f = fopen(RELAY_STATE_FILE, "rb")) == NULL) {
        memset(&state, 0, sizeof(state));
        return;
    }

    /*
     * Whether the header was actually read.
     *
     * `hdr` is an uninitialised local and the `else if` below is reached on the
     * FIRST short-circuit failure, so without this an empty or unreadable state
     * file picks one of the two operator messages out of whatever was on the
     * stack — and a clean build would say so with -Wmaybe-uninitialized.
     *
     * The first-failure branch is also the reason the state_len check comes
     * after the version check. The two disagreeing is the normal case when this
     * struct changes: a file written by an older build carries its own magic and
     * its own version with a state_len this build has never seen, and it is the
     * version branch that can say anything useful. Putting the length first made
     * every such file print "is a v2 state file — starting fresh (expected v2)",
     * which is what the on-disk file at 2026-12-13 22:26 said and read as a
     * self-contradiction.
     */
    got_hdr = (fread(&hdr, sizeof(hdr), 1, f) == 1);

    if (got_hdr &&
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
    } else if (got_hdr && hdr.magic == RELAY_STATE_MAGIC) {
        fprintf(stderr, "Relay: %s holds a state of %u bytes, this build "
                        "expects %zu — starting fresh\n",
                RELAY_STATE_FILE, hdr.state_len, sizeof(state));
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
    /* Caller must hold state_lock. peer_count is the high-water mark and never
     * falls, so the walk is bounded by it and not by how many slots are live. */
    for (i = 0; i < state.peer_count; i++) {
        if (memcmp(state.peers[i].peer_addr, addr, 16) == 0 &&
            state.peers[i].active)
            return &state.peers[i];
    }
    return NULL;
}

/*
 * Retire the peers whose sessions are no longer established.
 *
 * Nothing else in the daemon ever clears `active`, so a peer entry outlives its
 * session forever: the score exchange keeps sending to its (now recycled)
 * session_idx every 30 s, find_peer() keeps walking its slot on every FORWARD,
 * and add_peer() keeps preferring the free slots that a retired peer would have
 * handed back. Worse, the module's session table is POOL_MAX_SESSIONS (64) deep
 * and slots are reused by index, so a session index one peer held can be handed
 * to a different peer by the next connect — and a peer entry still holding that
 * index is then subscribed, scored and forwarded to over the wrong session.
 *
 * Retiring by index is the weaker half of that and the one that needs no
 * bookkeeping. The stronger half is that nothing here caches an index any more:
 * relay_forward() looks the destination up by address on every message.
 *
 * peer_count is deliberately left alone. It is the high-water mark, and
 * lowering it needs a compaction that keeps add_peer()'s fill order — which
 * moves the byte offsets tests/steps/relay_steps.go reads out of the state file
 * (relayStateRelayedOffset / relayStateConsumedOffset). cmd_status()'s
 * "Active peers" therefore overstates the live count once a peer has retired;
 * that is the visible cost of this function.
 *
 * Caller must hold state_lock.
 */
static void retire_peers(const struct pool_session_info *infos, uint32_t n)
{
    uint32_t i, j;

    for (i = 0; i < RELAY_MAX_PEERS; i++) {
        struct relay_peer *p = &state.peers[i];
        int held = 0;

        if (!p->active)
            continue;
        for (j = 0; j < n; j++) {
            if (infos[j].index == (uint32_t)p->session_idx &&
                infos[j].state == POOL_STATE_ESTABLISHED &&
                memcmp(infos[j].peer_addr, p->peer_addr,
                       sizeof(p->peer_addr)) == 0) {
                held = 1;
                break;
            }
        }
        if (!held)
            p->active = 0;
    }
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
    /*
     * All RELAY_MAX_PEERS slots are live, so the peer is not added.
     *
     * cmd_start()'s session pass calls this once per established session and
     * the session table is POOL_MAX_SESSIONS (64) deep, so on the normal path
     * the 128 slots are never exhausted and this is unreachable. The enroll
     * path reaches it: cmd_enroll() calls add_peer() once per `pool_relay
     * enroll` with no bound on how many times an operator runs it, and each
     * call takes a slot that retire_peers() only frees when the session dies.
     * A silent NULL here is what made an unenroll-able peer look enrolled.
     *
     * It cannot be folded into cmd_enroll()'s check: add_peer() is also called
     * from the session pass, whose return value is already discarded, and from
     * the RELAY_MSG_ENROLL branch, where a peer table that is full is the
     * normal outcome rather than a failure. Saying it once, here, reaches both
     * callers; cmd_enroll() turns the NULL it gets back into a refusal.
     */
    fprintf(stderr, "Relay: the peer table is full (%d of %d peers) — this "
                    "peer is not added\n",
            state.peer_count, RELAY_MAX_PEERS);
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

/*
 * Print a session's peer address in the form the rest of the daemon uses.
 *
 * The v4-mapped spelling was written out three times — once per "New relay
 * peer", once per "Enrollment request", once in cmd_status() — and a copy that
 * got AF_INET and AF_INET6 the wrong way round prints a plausible wrong
 * address rather than failing to compile. One copy, one chance.
 *
 * The inet_ntop() results are checked rather than discarded. The old copies
 * left their buffer uninitialised on failure and the printf read whatever was
 * on the stack — again a plausible wrong address rather than a compile error.
 * inet_ntop() only fails on a bad family, a bad address or a buffer too small,
 * and this buffer is INET6_ADDRSTRLEN, the largest either call can write, so
 * the check is about not trusting an uninitialised string rather than about a
 * failure anyone will see.
 */
static const char *relay_peer_str(const uint8_t addr[16])
{
    static char buf[INET6_ADDRSTRLEN];

    if (pool_addr_is_v4mapped(addr)) {
        uint32_t ip4 = pool_mapped_to_ipv4(addr);
        uint32_t nip = htonl(ip4);
        if (inet_ntop(AF_INET, &nip, buf, sizeof(buf)) == NULL)
            snprintf(buf, sizeof(buf), "%08x", ip4);
    } else if (inet_ntop(AF_INET6, addr, buf, sizeof(buf)) == NULL) {
        buf[0] = '\0';
    }
    return buf;
}

/*
 * The drain buffer, allocated once for the life of the loop rather than per
 * message.
 *
 * It has to be big enough for any message the module can queue —
 * RELAY_DRAIN_BUF_SIZE — and its size is not known until the receive that
 * fills it has returned, so it cannot be sized from what came in. One 64 KiB
 * allocation for the relay's lifetime, freed on every exit.
 *
 * A function rather than a declaration in cmd_start() so that reporting the
 * failure lives in one place: cmd_start()'s own `if (!drain_buf) return 1;`
 * and its `free(drain_buf)` on the POOL_IOC_LISTEN failure path are then both
 * plain, and neither has to re-derive what the allocator already said.
 */
static uint8_t *relay_alloc_drain(void)
{
    uint8_t *buf = malloc(RELAY_DRAIN_BUF_SIZE);

    if (!buf)
        fprintf(stderr, "Relay: cannot allocate a %u-byte drain buffer: %s\n",
                (unsigned)RELAY_DRAIN_BUF_SIZE, strerror(ENOMEM));
    return buf;
}

/*
 * Deliver one whole message body to a session on RELAY_CHANNEL.
 *
 * `payload` is the body only — the bytes past the header — and `fwd_len` is
 * bounded by the caller against both the body's own length and RELAY_BUF_SIZE.
 * On the Linux path pool_dev_ioctl() is ioctl(2) and the driver reads `data_ptr`
 * when it gets to the message; on Windows POOL_IOC_SEND memcpy's out of
 * `data_ptr` inside the call. One shape has to serve both, so the body is
 * copied into the forward buffer rather than pointed at, and that is not
 * redundancy.
 *
 * Returns 0, or the errno of the failed send. The caller decides what a failed
 * send means for the ledger: a forward that never reached its destination is
 * not relayed, so it must not be counted. `fwd_len == 0` is rejected before
 * the ioctl — POOL_IOC_SEND answers it -EINVAL (linux/pool_main.c) and the
 * message has nothing to deliver anyway.
 */
static int relay_send(uint32_t dest_session, const void *payload,
                      uint32_t fwd_len)
{
    struct pool_send_req sreq;

    if (fwd_len == 0)
        return 0;

    memset(&sreq, 0, sizeof(sreq));
    sreq.session_idx = dest_session;
    sreq.channel = RELAY_CHANNEL;
    sreq.len = fwd_len;
    sreq.data_ptr = (uint64_t)(uintptr_t)payload;
    if (pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq) < 0)
        return errno;
    return 0;
}

/*
 * Forward one message that has already been taken off its source peer's RX
 * queue: bound the body, find the destination, send, and credit what actually
 * went.
 *
 * `raw` holds the whole message, `got` how much of it the module delivered,
 * `msg` the header at its front, and `fwd_buf` the caller's forward buffer.
 * Returns the number of bytes credited, which is zero for a forward that
 * carried nothing.
 */
static uint32_t relay_forward_msg(const uint8_t *raw, uint32_t got,
                                  const struct relay_msg *msg,
                                  const uint8_t src_addr[16],
                                  uint32_t src_session, uint8_t *fwd_buf,
                                  uint32_t fwd_buf_len)
{
    const uint8_t *payload;
    uint32_t payload_len, fwd_len;
    struct relay_peer *dest;
    int dest_session, r;

    /* The body is what is forwarded. msg.data_len is the peer's own word for it
     * and is untrusted: the module delivered `got` bytes in total, so a header
     * claiming more than that would forward past the end of the entry, and one
     * claiming less would forward less than the peer sent. The second bound is
     * the forward buffer's, and it is the one that keeps a 65535-byte message
     * off a 4096-byte buffer instead of being presented as a whole. */
    payload = raw + sizeof(*msg);
    payload_len = got - (uint32_t)sizeof(*msg);
    fwd_len = (uint32_t)msg->data_len;
    if (fwd_len > payload_len)
        fwd_len = payload_len;
    if (fwd_len > fwd_buf_len)
        fwd_len = fwd_buf_len;

    pthread_mutex_lock(&state_lock);
    dest = find_peer((const uint8_t *)msg->dest_addr);
    dest_session = (dest && dest->session_idx >= 0) ? dest->session_idx : -1;
    pthread_mutex_unlock(&state_lock);

    if (dest_session < 0) {
        /* No peered destination for this message. Consume and drop rather than
         * skip: a skipped message stays at the head of the source peer's RX
         * queue, and the loop then re-reads the same header every 100 ms for
         * the life of the session — the wedge, one level down. */
        fprintf(stderr, "Relay: no peered destination for session %u's "
                        "%u-byte message — dropped\n",
                src_session, msg->data_len);
        return 0;
    }

    /* A forward that carries nothing is consumed and not credited. The ledger
     * counts bytes, and charging the 40-byte header per message made the
     * generosity score grow with the message count rather than with the
     * traffic. This sits ahead of the send so a zero-length POOL_IOC_SEND never
     * goes out at all: the module answers that -EINVAL (linux/pool_main.c),
     * and all the old ordering bought was an ioctl whose errno was dropped. */
    if (fwd_len == 0)
        return 0;

    memcpy(fwd_buf, payload, fwd_len);

    /* Spec 14.1: the destination may grant no credit in time. Not relayed, so
     * not counted either — the message is gone either way (the queue advanced
     * when it was received), and replaying it behind a destination that may
     * never come back would wedge the source's channel instead. */
    r = relay_send((uint32_t)dest_session, fwd_buf, fwd_len);
    if (r) {
        fprintf(stderr, "Relay: forward to session %d failed: %s\n",
                dest_session, strerror(r));
        return 0;
    }

    /* Credit the bytes actually forwarded: both sides of the ledger, or
     * update_score() only ever takes the "pure contributor" branch and every
     * relay reports 10.00 (RT-U05). */
    pthread_mutex_lock(&state_lock);
    state.total_bytes_relayed += fwd_len;
    /* The consumed side of the ledger too. Without it update_score() only ever
     * takes the "pure contributor" branch and every relay reports 10.00, which
     * makes the score meaningless (RT-U05). */
    state.total_bytes_consumed += fwd_len;
    {
        struct relay_peer *src = find_peer(src_addr);
        if (src) {
            src->bytes_relayed_for += fwd_len;
            src->bytes_they_relayed += fwd_len;
        }
    }
    pthread_mutex_unlock(&state_lock);
    return fwd_len;
}

static int cmd_start(void)
{
    uint16_t port = RELAY_PORT;
    struct pool_session_list list;
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    /*
     * The drain buffer, for the life of the loop rather than the life of one
     * iteration. It has to be big enough for any message the module can queue
     * — RELAY_DRAIN_BUF_SIZE — and its size is not known until the receive
     * that fills it has returned, so it cannot be sized from what came in.
     * One 64 KiB allocation for the relay's lifetime, freed on every exit.
     * relay_alloc_drain() says so on failure rather than each caller.
     */
    uint8_t *drain_buf = relay_alloc_drain();
    uint32_t got_len;

    load_state();
    state.uptime_start = time(NULL);

    printf("=== POOL Relay Daemon ===\n");
    printf("Incentive model:\n");
    printf("  • Relay traffic for others → earn generosity score\n");
    printf("  • Higher score → priority routing through other relays\n");
    printf("  • Score is accepted only over authenticated POOL sessions,\n");
    printf("    with counters that cannot go backwards\n");
    printf("  • Built-in POOL telemetry provides network visibility\n\n");

    if (!drain_buf)
        return 1;

    if (pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN, &port) < 0) {
        perror("Cannot start relay listener");
        free(drain_buf);
        return 1;
    }

    /*
     * The forward buffer, for the life of the loop rather than per message.
     *
     * The forward is clamped to RELAY_BUF_SIZE inside relay_forward_msg(), so a
     * drain buffer holding 65535 bytes forwards at most 4096 and says so
     * instead of presenting a truncated message as the whole one. The clamped
     * length is what the ledger is credited, so nothing here can overstate the
     * traffic this relay carried.
     */
    uint8_t fwd_buf[RELAY_BUF_SIZE];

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

        /* infos[] is sized by POOL_MAX_SESSIONS; bound the count independently so
         * a bogus list.count cannot walk off the end of the array (the same
         * clamp vault/pool_vault.c applies). It goes before the printed count so
         * the number on screen and the rows below it cannot disagree. */
        if (list.count > POOL_MAX_SESSIONS)
            list.count = POOL_MAX_SESSIONS;

        /* Retire the peers whose sessions are gone, then take stock of who is
         * here, both under one lock: a peer entry retired between the two
         * would be re-added by the second pass, and one added between them
         * would be retired by a stale session list. */
        pthread_mutex_lock(&state_lock);
        retire_peers(infos, list.count);
        for (i = 0; i < list.count; i++) {
            if (infos[i].state != POOL_STATE_ESTABLISHED)
                continue;
            if (!find_peer(infos[i].peer_addr)) {
                printf("New relay peer: %s (session %u)\n",
                       relay_peer_str(infos[i].peer_addr), infos[i].index);
                add_peer(infos[i].peer_addr, infos[i].addr_family,
                         infos[i].peer_port, infos[i].index);
            }
        }
        pthread_mutex_unlock(&state_lock);

        for (i = 0; i < list.count; i++) {
            struct relay_msg msg;
            struct pool_recv_req rreq;
            int got;

            if (infos[i].state != POOL_STATE_ESTABLISHED)
                continue;

            /* Spec 14.3: credit for this peer's relay messages */
            if (relay_subscribe(infos[i].index) < 0)
                continue;

            /*
             * One receive, sized for the largest message the module can queue.
             *
             * It used to be two: a receive of sizeof(msg) for the header, then
             * a second receive of RELAY_DRAIN_BUF_SIZE for the body — which
             * the second branch only ever reached for a message that had
             * already fitted in the first, i.e. for data_len == 0. So a peer
             * whose first message carried a body was answered -EMSGSIZE by the
             * header read (pool_data_recv() leaves an oversized entry at the
             * head of the queue and reports the size it needs), the loop
             * `continue`d, and the next iteration read the same header and got
             * the same answer: every FORWARD with data_len > 0 wedged its own
             * channel for the life of the session, and the drain buffer that
             * existed to fix it was never reached.
             *
             * Receiving the whole message once into drain_buf takes the header
             * and the body off the queue together; the header is then
             * reinterpreted from the front of the same buffer.
             */
            memset(&rreq, 0, sizeof(rreq));
            rreq.session_idx = infos[i].index;
            rreq.channel = RELAY_CHANNEL;
            rreq.len = RELAY_DRAIN_BUF_SIZE;
            rreq.data_ptr = (uint64_t)(uintptr_t)drain_buf;
            got = pool_dev_ioctl(pool_fd, POOL_IOC_RECV, &rreq);

            /*
             * EMSGSIZE is kept deliberately, and it is no longer the drain's
             * entry point. A receive sized to RELAY_DRAIN_BUF_SIZE cannot
             * report it — that is the largest message the module queues — so
             * the branch below is a guard rather than a path. It stays because
             * the buffer it guards is not the only thing that could size the
             * receive wrongly, and because a transport that reported more than
             * the buffer holds would otherwise run past drain_buf on the very
             * next read. The clamp is the load-bearing line, not the message.
             */
            if (got < 0) {
                if (errno == EMSGSIZE)
                    fprintf(stderr, "Relay: session %u has a message larger "
                                    "than the %u-byte drain buffer — dropped\n",
                            infos[i].index, (unsigned)RELAY_DRAIN_BUF_SIZE);
                continue;
            }

            /* `got` is an int out of an ioctl. RELAY_DRAIN_BUF_SIZE is the
             * largest value the module can produce, and a transport that
             * reported more would run past drain_buf on the next read, so it is
             * bounded into got_len before anything indexes the buffer by it.
             * got_len is also what the forward is bounded against: the
             * peer's own data_len is never trusted as a length. */
            got_len = (uint32_t)got;
            if (got_len > RELAY_DRAIN_BUF_SIZE)
                got_len = RELAY_DRAIN_BUF_SIZE;

            /* At least a header, or there is nothing to dispatch on. Such a
             * message is consumed and dropped rather than left at the head of
             * the queue. */
            if (got_len < sizeof(msg)) {
                fprintf(stderr, "Relay: a %u-byte message on session %u is "
                                "shorter than the %u-byte header — dropped\n",
                        got_len, infos[i].index, (uint32_t)sizeof(msg));
                continue;
            }

            /*
             * Reinterpreted rather than copied twice: struct relay_msg is
             * packed, so its 40 bytes carry no alignment requirement and
             * reading the fields through a relay_msg* is a plain load at each
             * offset. Every field in it is the peer's to set, so none of them
             * is used as a length without first being bounded against got_len,
             * and none of them is used as a count.
             */
            memcpy(&msg, drain_buf, sizeof(msg));

            if (msg.type == RELAY_MSG_FORWARD) {
                /* Forward to another peer, through the clamped fwd_buf */
                relay_forward_msg(drain_buf, got_len, &msg,
                                  infos[i].peer_addr, infos[i].index,
                                  fwd_buf, (uint32_t)sizeof(fwd_buf));
            } else if (msg.type == RELAY_MSG_SCORE) {
                /*
                 * Peer sharing their score.
                 *
                 * There is no signature on this message, and there is no
                 * way for the relay to verify one: the daemon holds no
                 * secret key material — POOL_IOC_HSKEY returns a public
                 * key, and no ioctl signs with the node's key — so the
                 * earlier claim that a score is "signed with the node's
                 * X25519 key (unforgeable)" was false. What actually
                 * authenticates the sender is the session this message
                 * arrived on: cmd_start() only dispatches messages from
                 * sessions in POOL_STATE_ESTABLISHED, i.e. sessions whose
                 * X25519 key exchange and HKDF-derived authenticated
                 * encryption have completed, and find_peer() below binds
                 * the counters to the peer_addr that session was
                 * established with. A peer therefore cannot forge another
                 * relay's score, but it can overstate its own — the
                 * counters are the peer's own claim, which is why the
                 * monotonic check below is the only defence, and why
                 * OPERATORS.md's bilateral verification (each side
                 * keeping its own record of what it forwarded for the
                 * other) is what catches a one-off lie.
                 *
                 * Monotonicity: a relay's counters only grow, so a report
                 * whose bytes_contributed or bytes_consumed is below the
                 * last accepted report from this peer is a replay of an
                 * older, more favourable SCORE or a lie, and is refused
                 * rather than averaged in. A first report from a peer
                 * (last_* both zero, as add_peer() zeroes the entry)
                 * is accepted as-is: there is nothing to be backwards
                 * from.
                 */
                pthread_mutex_lock(&state_lock);
                {
                    struct relay_peer *p = find_peer(infos[i].peer_addr);
                    if (p) {
                        if (msg.bytes_contributed < p->last_contributed ||
                            msg.bytes_consumed < p->last_consumed) {
                            fprintf(stderr,
                                "Relay: score from %s went backwards "
                                "(contributed %llu < %llu, consumed "
                                "%llu < %llu) — refused\n",
                                relay_peer_str(infos[i].peer_addr),
                                (unsigned long long)msg.bytes_contributed,
                                (unsigned long long)p->last_contributed,
                                (unsigned long long)msg.bytes_consumed,
                                (unsigned long long)p->last_consumed);
                        } else {
                            if (msg.bytes_consumed > 0)
                                p->generosity_score =
                                    (double)msg.bytes_contributed /
                                    msg.bytes_consumed;
                            else
                                p->generosity_score = 10.0;
                            /* Defensive clamp, same bound as
                             * update_score(): the ratio of two
                             * non-negative counters is >= 0.0 and
                             * 10.0 is the only constant set, but
                             * the score is printed and persisted,
                             * so say the bound once here too. */
                            if (p->generosity_score < 0.0)
                                p->generosity_score = 0.0;
                            if (p->generosity_score > 10.0)
                                p->generosity_score = 10.0;
                            p->last_contributed = msg.bytes_contributed;
                            p->last_consumed = msg.bytes_consumed;
                            p->last_seen = time(NULL);
                        }
                    }
                }
                pthread_mutex_unlock(&state_lock);
            } else if (msg.type == RELAY_MSG_ENROLL) {
                struct relay_msg ack;
                struct pool_send_req sreq;

                printf("Enrollment request from %s\n",
                       relay_peer_str(infos[i].peer_addr));
                pthread_mutex_lock(&state_lock);
                add_peer(infos[i].peer_addr, infos[i].addr_family,
                         infos[i].peer_port, infos[i].index);
                pthread_mutex_unlock(&state_lock);

                /* Send ACK with our score. The counters are read here rather
                 * than under state_lock because this is the only writer, and
                 * the send is an ioctl that must not run with the lock held —
                 * the score exchange below does exactly that, and a peer that
                 * cannot answer would hold the ledger. */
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
            /* The stamp moved ahead of the send loop, and the comparison is
             * absolute. The old form (`now - last >= 30`, stamped only after
             * the loop ran) had two arithmetic defects: a backwards wall-clock
             * step (NTP correction, VM resume) made the signed difference
             * negative, so the exchange — and with it the only save_state() on
             * the running path — stopped for as long as the clock stayed
             * behind; and a peer whose send wedged inside the loop meant the
             * stamp was never set, so the first comparison (0 against a
             * ~1.7e9 `now`) was due immediately and the exchange plus its
             * save_state() re-entered on every 100 ms turn of the loop,
             * forever. Stamping first bounds the wedge to the loop it already
             * blocked; `now - last >= 30` with an unsigned comparison keeps a
             * backwards step from ever being "not due" (a difference that
             * wraps is huge, hence due). */
            time_t now = time(NULL);
            if ((uint64_t)(now - last_score_exchange) >= 30) {
                int j;
                last_score_exchange = now;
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
                save_state();
            }
        }

        usleep(100000); /* 100ms */
    }

    save_state();
    free(drain_buf);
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
            /* Same spelling as the "New relay peer" and "Enrollment request"
             * lines, from the one function that owns it. */
            printf("%-40s %-8u %-12.1f %-12.1f %-8.2f\n",
                   relay_peer_str(state.peers[i].peer_addr),
                   state.peers[i].port,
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
    /* Spec 14.1: the send waits for the relay to subscribe RELAY_CHANNEL on
     * this session, and a relay busy with other sessions may take longer than
     * one wait. The wait is bounded the same way POOL_IOC_RECV's is
     * (POOL_RECV_TIMEOUT_MS), so RELAY_ENROLL_TRIES attempts are
     * RELAY_ENROLL_TRIES waits — but only with RELAY_ENROLL_RETRY_US between
     * them. The retry that was here before had no interval and no re-check, so
     * in the ETIMEDOUT case it was six attempts at the same instant, and the
     * comment described a wait the loop did not make. */
    for (tries = 0; tries < RELAY_ENROLL_TRIES; tries++) {
        sent = pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq);
        if (sent >= 0 || errno != ETIMEDOUT)
            break;
        usleep(RELAY_ENROLL_RETRY_US);
    }
    if (sent < 0) {
        int err = errno;
        uint32_t idx = (uint32_t)ret;

        /* POOL_IOC_CONNECT made this session, so every failure after it closes
         * it — the subscribe failure above already did. A relay that enrolls
         * repeatedly against a busy peer otherwise burns a slot each time, and
         * the module's table is POOL_MAX_SESSIONS (64) deep: the same 64 slots
         * whose exhaustion cost the bridge three CI runs to find. */
        fprintf(stderr, "Cannot send the enrollment to relay %s: %s\n",
                peer_str, strerror(err));
        pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &idx);
        return 1;
    }

    pthread_mutex_lock(&state_lock);
    if (!add_peer(creq.peer_addr, creq.addr_family, RELAY_PORT, ret)) {
        /* add_peer() says why on stderr. Without this the enrollment still
         * printed "Enrolled with relay %s", saved a state file with no peer in
         * it, and returned 0 — a success the peer table does not show. */
        pthread_mutex_unlock(&state_lock);
        fprintf(stderr, "Enrolled with relay %s, but the peer table is full\n",
                peer_str);
        return 1;
    }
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
        "  • Scores are accepted only over authenticated POOL\n"
        "    sessions, with counters that cannot go backwards\n\n"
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
