/*
 * pool_relay.c - POOL relay daemon: hop-by-hop forwarding between POOL nodes,
 * with a reciprocity ledger built only from what this relay observed itself.
 *
 * What it does
 *
 *   A client on node C runs "pool_relay send" against relay R: it opens a
 *   POOL session to R's relay port and sends the file as FORWARD messages,
 *   each naming a destination relay daemon by its POOL address and relay
 *   port. R forwards each one to that daemon as a DELIVER message over the
 *   lasting session R holds with it (a peering, see "enroll"), and the
 *   DELIVER names the origin: the POOL address C's session proved to R. The
 *   destination daemon D appends the data to its inbox file for that origin,
 *   taking DELIVERs only over the peering with a relay D enrolled itself;
 *   any other DELIVER is dropped with a log line. Forwarded data is never
 *   sent bare: a FORWARD's payload is carried as
 *   DELIVER data, and D parses only the DELIVER header in front of it, so
 *   bytes that look like a relay message are stored, never acted on.
 *
 *   Every hop is its own POOL session, encrypted and authenticated by the
 *   module. The relay decrypts what it forwards: R can read, alter, drop or
 *   misattribute what it carries, and the origin D records is what R says
 *   C proved to R. End-to-end protection needs the endpoints' own
 *   encryption and signatures on top of the relay.
 *
 * Identities and ports
 *
 *   A session belongs to this daemon only if this daemon's /dev/pool file
 *   owns it (pool_session_info.owned): sessions its own listener accepted
 *   and it took with POOL_IOC_ACCEPT, whose service_port is the relay port,
 *   and sessions it dialed itself to an enrolled peer's relay port. Every
 *   other session on the node is left alone. Peers are keyed by the POOL
 *   address their session proved (peer_node_addr) plus the relay port their
 *   daemon listens on, so two daemons of one node (one identity) are two
 *   peers. The relay port is 9254 unless POOL_RELAY_PORT says otherwise; a
 *   daemon on another port keeps its own state file and inbox.
 *
 * Peering
 *
 *   "pool_relay enroll <host> --peer <address|any>" proves the other relay
 *   (with any: records the address it actually proved), sends ENROLL, waits
 *   for its ACK and records the peer (address, relay port, host) in this
 *   node's state file. The running daemon picks the record up within two
 *   seconds and dials every peer it enrolled that has no live session, with
 *   backoff, sending ENROLL on each new session; the other side records the
 *   enroller as a peer that dials it. The two daemons then hold one lasting
 *   session for FORWARD, DELIVER and SCORE.
 *
 * Ledger and priority
 *
 *   total_bytes_relayed / peer.bytes_relayed_for: payload bytes this relay
 *   forwarded (a DELIVER the destination's session took) on behalf of a
 *   source, credited to the peer whose address the source session proved.
 *   total_bytes_consumed / peer.bytes_they_relayed: payload bytes a peer
 *   relay delivered to this node and the inbox stored. Each side counts
 *   only what it observed; nothing is counted twice.
 *
 *   Each pass of the loop serves its sessions in descending order of the
 *   source's ratio, bytes_they_relayed / bytes_relayed_for, both observed
 *   here (relay_peer_ratio(): 0/0 is 1.0, x/0 is 10.0, clamped to 0..10).
 *   Per pass a session may have 8 messages taken at a ratio of 1.0 or more,
 *   2 from 0.5 to 1.0, and 1 below 0.5 or when its source is no peer: never
 *   0, so nobody is blocked. The counters a peer reports in SCORE are kept
 *   (they may not go backwards) and shown as the peer reports them; they
 *   decide nothing. The generosity score is this relay's own
 *   total_bytes_relayed / total_bytes_consumed, for the operator.
 *
 * Usage
 *
 *   pool_relay start
 *   pool_relay status
 *   pool_relay enroll <host> --peer <address|any> [--port N] [--tcp|--raw]
 *   pool_relay send <relay-host> <dest-address> <file> --peer <address|any>
 *                   [--port N] [--dest-port N] [--tcp|--raw]
 *   pool_relay inbox [<origin-address> [<out-file>]]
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
#include <stdint.h>
#include <stddef.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <netdb.h>
#endif

#include "../common/pool_win_compat.h"
#include "../common/pool_integrity.h"
#include "../linux/pool.h"

#define RELAY_PORT           9254    /* the default relay port (POOL_RELAY_PORT overrides) */
#define RELAY_MAX_PEERS      128
#ifdef _WIN32
#define RELAY_STATE_FILE     "C:\\ProgramData\\POOL\\relay_state.dat"
#define RELAY_STATE_FILE_DIR "C:\\ProgramData\\POOL"
#define RELAY_INBOX_DIR      "C:\\ProgramData\\POOL\\relay_inbox"
#define RELAY_PATH_SEP       '\\'
#else
#define RELAY_STATE_FILE     "/var/lib/pool/relay_state.dat"
#define RELAY_STATE_FILE_DIR "/var/lib/pool"
#define RELAY_INBOX_DIR      "/var/lib/pool/relay_inbox"
#define RELAY_PATH_SEP       '/'
#endif
#define RELAY_CHANNEL        2      /* POOL channel every relay message travels on */
/* The largest payload one FORWARD (and so one DELIVER) may carry. A FORWARD
 * with more is refused whole, never cut down: a truncated chunk would corrupt
 * the destination's inbox. pool_relay send chunks files at exactly this. */
#define RELAY_BUF_SIZE       4096

/* A message is one POOL message, up to POOL_MAX_PAYLOAD (65535) bytes.
 * pool_data_recv() leaves an entry larger than the receive buffer at the head
 * of the queue and reports -EMSGSIZE, so a receive sized by RELAY_BUF_SIZE
 * would wedge the session's channel on the first oversized message. Every
 * POOL_IOC_RECV here is issued into a buffer of RELAY_DRAIN_BUF_SIZE, big
 * enough for anything the module can queue, so each receive takes one whole
 * message off the queue and oversized ones are refused after being read. */
#define RELAY_DRAIN_BUF_SIZE POOL_MAX_PAYLOAD

#define RELAY_MAX_LINKS      POOL_MAX_SESSIONS
#define RELAY_MAX_DIALED     8      /* dialed sessions not yet adopted by the loop */
#define RELAY_INBOX_MAX      (64ULL * 1024 * 1024)  /* per origin */
#define RELAY_PEND_MAX_S     10     /* a DELIVER waits this long for credit */
#define RELAY_HELLO_MAX_S    10     /* a dialed session must be ACKed by then */
#define RELAY_SCORE_EVERY_S  30
#define RELAY_SYNC_EVERY_S   2      /* merge enrollments from the state file */
#define RELAY_DIAL_MIN_S     5      /* first retry; doubles per failure */
#define RELAY_DIAL_MAX_S     300
#define RELAY_BUDGET_HIGH    8      /* ratio >= 1.0 */
#define RELAY_BUDGET_MID     2      /* 0.5 <= ratio < 1.0 */
#define RELAY_BUDGET_LOW     1      /* below 0.5, or no peer: never 0 */

/* ---- The relay's messages ----
 *
 * The relay's own application protocol on RELAY_CHANNEL, between this binary
 * and itself; it is not the POOL wire. One version. Each message is one POOL
 * message: this 72-byte header, then data_len bytes of data for FORWARD and
 * DELIVER. Multi-byte fields are little-endian.
 *
 *   off len field     FORWARD        DELIVER        ENROLL       ACK              SCORE        DONE
 *     0   1 type      0x01           0x05           0x03         0x04             0x02         0x06
 *     1   1 flags     0              0              0            type answered    0            0
 *     2   2 port      dest relay     dest relay     sender's     sender's         sender's     0
 *                     port           port           relay port   relay port       relay port
 *     4   2 data_len  payload bytes  payload bytes  0            0                0            0
 *     6   2 status    0              0              0            RELAY_ST_*       0            0
 *     8  32 addr      destination    origin         0            0                0            0
 *    40  16 instance  0              0              sender's     sender's (to     0            0
 *                                                   instance id  an ENROLL)
 *    56   8 count1    0              0              0            bytes forwarded  sender's     0
 *                                                                (FORWARD/DONE)   total relayed
 *    64   8 count2    0              0              0            messages refused sender's     0
 *                                                                (FORWARD/DONE)   total consumed
 *
 * FORWARD  client -> relay: forward the payload to (addr, port).
 * DELIVER  relay -> the destination relay daemon, over their peering session:
 *          the payload, from origin addr (the address the source proved).
 * ENROLL   sent first on every peering session by the side that dialed it,
 *          and by pool_relay enroll; answered by ACK.
 * ACK      flags names what it answers: ENROLL (status), FORWARD (the first
 *          refused FORWARD of a session, sent once), DONE (final count).
 * SCORE    every 30 s to each peer: the sender's own totals. Information only.
 * DONE     client -> relay after its last FORWARD: answer with what was
 *          forwarded for this session.
 */
#define RELAY_MSG_FORWARD    0x01
#define RELAY_MSG_SCORE      0x02
#define RELAY_MSG_ENROLL     0x03
#define RELAY_MSG_ACK        0x04
#define RELAY_MSG_DELIVER    0x05
#define RELAY_MSG_DONE       0x06

#define RELAY_ST_OK          0
#define RELAY_ST_NO_ROUTE    1   /* no peered relay with a live session for that address and port */
#define RELAY_ST_TOO_LARGE   2   /* payload over RELAY_BUF_SIZE */
#define RELAY_ST_FAILED      3   /* the destination's session did not take it in time */
#define RELAY_ST_SELF        4   /* ENROLL from this relay itself (same instance id) */
#define RELAY_ST_FULL        5   /* the peer table is full */
#define RELAY_ST_BAD         6   /* malformed header */

struct relay_msg {
    uint8_t  type;
    uint8_t  flags;
    uint16_t port;
    uint16_t data_len;
    uint16_t status;
    uint8_t  addr[POOL_ADDR_SIZE];
    uint8_t  instance[16];
    uint64_t count1;
    uint64_t count2;
} __attribute__((packed));

#define RELAY_HDR_SIZE 72
_Static_assert(sizeof(struct relay_msg) == RELAY_HDR_SIZE,
               "struct relay_msg is the 72-byte layout documented above");

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define relay_le16(x) __builtin_bswap16((uint16_t)(x))
#define relay_le64(x) __builtin_bswap64((uint64_t)(x))
#else
#define relay_le16(x) ((uint16_t)(x))
#define relay_le64(x) ((uint64_t)(x))
#endif

/* ---- Persistent state ----
 *
 * Both structs have no implicit padding, and their sizes are asserted, because
 * tests/steps/relay_steps.go mirrors them byte for byte (relayStateBodySize and
 * the counter offsets). Change one, change the other, and bump
 * RELAY_STATE_VERSION: load_state() refuses every other version. */

struct relay_peer {
    uint8_t  peer_addr[POOL_ADDR_SIZE]; /* the POOL address the peer proved */
    uint8_t  host_addr[16];   /* dialed here (IPv4-mapped for v4); for a peer
                               * that dials us, where it last came from */
    uint16_t port;            /* the peer daemon's relay port */
    uint8_t  addr_family;     /* AF_INET or AF_INET6, of host_addr */
    uint8_t  active;          /* slot in use */
    uint8_t  dial;            /* 1: enrolled here, this daemon dials it;
                               * 0: it enrolled with us and dials us */
    uint8_t  connect_flags;   /* POOL_CONNECT_TCP / _RAW given to enroll */
    uint16_t reserved;
    uint64_t bytes_relayed_for;  /* observed: forwarded here for its node */
    uint64_t bytes_they_relayed; /* observed: its relay delivered to us */
    /* Its last SCORE, as the peer reports it. Kept so the next report can be
     * checked for going backwards, and shown; never used for a decision. */
    uint64_t last_contributed;
    uint64_t last_consumed;
    uint64_t enrolled_at;     /* when host/port were last recorded */
    uint64_t last_seen;       /* last message from it */
};

struct relay_state {
    uint8_t  instance_id[16];    /* random, made with the state: tells this
                                  * relay apart from its peers (enrolling
                                  * with itself is refused) */
    uint64_t total_bytes_relayed;    /* forwarded here, for any source */
    uint64_t total_bytes_consumed;   /* delivered to this node by peers */
    uint64_t total_sessions_relayed; /* source sessions with a forward relayed */
    uint64_t uptime_start;
    struct relay_peer peers[RELAY_MAX_PEERS];
    uint32_t peer_count;         /* slots in use */
    uint32_t reserved;
    double   my_generosity_score;    /* total relayed / total consumed */
};

#define RELAY_PEER_SIZE       104
#define RELAY_STATE_BODY_SIZE (16 + 4 * 8 + RELAY_MAX_PEERS * RELAY_PEER_SIZE + 4 + 4 + 8)
_Static_assert(sizeof(struct relay_peer) == RELAY_PEER_SIZE,
               "struct relay_peer is mirrored by tests/steps/relay_steps.go");
_Static_assert(sizeof(struct relay_state) == RELAY_STATE_BODY_SIZE,
               "struct relay_state is mirrored by tests/steps/relay_steps.go");
_Static_assert(offsetof(struct relay_state, total_bytes_relayed) == 16 &&
               offsetof(struct relay_state, total_bytes_consumed) == 24,
               "relay_steps.go reads the two counters at these offsets");

static struct relay_state state;
/* Guards state and peer_rt[] between the loop and the dialer thread. */
static pthread_mutex_t state_lock = PTHREAD_MUTEX_INITIALIZER;
static int pool_fd = -1;
static volatile sig_atomic_t running = 1;
static int state_dirty;          /* loop thread: state changed since the last save */

static void sighandler(int sig) { (void)sig; running = 0; }

/* this node's relay port and the files that go with it (relay_paths_init) */
static uint16_t relay_port = RELAY_PORT;
static char state_path[256];
static char state_tmp_path[272];
static char state_lock_path[272];
static char inbox_dir[256];

#define RELAY_STATE_MAGIC   0x504F4F4C52535431ULL /* "POOLRST1" */
#define RELAY_STATE_VERSION 4u

struct relay_state_hdr {
    uint64_t magic;
    uint32_t version;
    uint32_t state_len;    /* must equal sizeof(struct relay_state) */
    uint8_t  digest[32];   /* SHA-256 of the state bytes that follow */
};

/* This relay's own score: what it forwarded for others over what peer relays
 * delivered to it. For the operator; it gives this relay nothing anywhere,
 * since every relay ranks its sources by what it observed itself. */
static void update_score(void)
{
    if (state.total_bytes_consumed > 0)
        state.my_generosity_score =
            (double)state.total_bytes_relayed / state.total_bytes_consumed;
    else if (state.total_bytes_relayed > 0)
        state.my_generosity_score = 10.0; /* pure contributor */
    else
        state.my_generosity_score = 1.0;  /* neutral */

    if (state.my_generosity_score < 0.0)
        state.my_generosity_score = 0.0;
    if (state.my_generosity_score > 10.0)
        state.my_generosity_score = 10.0;
}

/*
 * A peer's ratio, from this relay's own observations only: what the peer's
 * relay delivered to this node over what this relay forwarded for the peer's
 * node. The edge cases and the clamp are update_score()'s: nothing either way
 * is an even 1.0, delivery with nothing taken is 10.0. last_contributed and
 * last_consumed (the peer's SCORE) are deliberately not read.
 */
static double relay_peer_ratio(const struct relay_peer *p)
{
    double r;

    if (p->bytes_relayed_for > 0)
        r = (double)p->bytes_they_relayed / (double)p->bytes_relayed_for;
    else if (p->bytes_they_relayed > 0)
        r = 10.0;
    else
        r = 1.0;
    if (r < 0.0)
        r = 0.0;
    if (r > 10.0)
        r = 10.0;
    return r;
}

/* Messages a session may have taken per pass; ratio < 0 means no peer. */
static unsigned relay_budget(double ratio)
{
    if (ratio >= 1.0)
        return RELAY_BUDGET_HIGH;
    if (ratio >= 0.5)
        return RELAY_BUDGET_MID;
    return RELAY_BUDGET_LOW;
}

/* ---- Small helpers ---- */

/* A port argument: digits only, 1..65535. */
static int parse_port(const char *s, uint16_t *out)
{
    char *end;
    unsigned long v;

    if (!s || !*s || *s < '0' || *s > '9')
        return -1;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno || *end || v == 0 || v > 65535)
        return -1;
    *out = (uint16_t)v;
    return 0;
}

static void hex_encode(const uint8_t *in, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0f];
    }
    out[2 * n] = '\0';
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Exactly 2n hex digits into n bytes. */
static int hex_decode(const char *s, uint8_t *out, size_t n)
{
    size_t i;

    if (strlen(s) != 2 * n)
        return -1;
    for (i = 0; i < n; i++) {
        int hi = hex_nibble(s[2 * i]), lo = hex_nibble(s[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return 0;
}

/* A POOL address is 32 bytes whose first byte is its type (linux/pool.h). */
static int pool_addr_typed(const uint8_t a[POOL_ADDR_SIZE])
{
    return a[0] == POOL_ADDR_TYPE_NODE || a[0] == POOL_ADDR_TYPE_EPHEMERAL;
}

static int parse_pool_addr(const char *s, uint8_t out[POOL_ADDR_SIZE])
{
    return (hex_decode(s, out, POOL_ADDR_SIZE) == 0 && pool_addr_typed(out))
           ? 0 : -1;
}

/* The caller's buffer: both threads print addresses. */
static const char *addr_hex(const uint8_t a[POOL_ADDR_SIZE], char buf[65])
{
    hex_encode(a, POOL_ADDR_SIZE, buf);
    return buf;
}

static uint64_t relay_now_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
#endif
}

/*
 * A host address in the form the rest of the daemon prints, in the caller's
 * buffer. inet_ntop() is checked: the buffer is INET6_ADDRSTRLEN, the largest
 * either family writes, so it fails only on a bad family, and then the hex
 * is printed instead.
 */
static const char *relay_peer_str(const uint8_t addr[16],
                                  char buf[INET6_ADDRSTRLEN])
{
    if (pool_addr_is_v4mapped(addr)) {
        uint32_t ip4 = pool_mapped_to_ipv4(addr);
        uint32_t nip = htonl(ip4);
        if (inet_ntop(AF_INET, &nip, buf, INET6_ADDRSTRLEN) == NULL)
            snprintf(buf, INET6_ADDRSTRLEN, "%08x", ip4);
    } else if (inet_ntop(AF_INET6, addr, buf, INET6_ADDRSTRLEN) == NULL) {
        buf[0] = '\0';
    }
    return buf;
}

/* ---- Where this relay keeps its files ---- */

/*
 * POOL_RELAY_PORT picks this node's relay daemon: the port "start" listens
 * on, and the state file and inbox every command uses. The default port keeps
 * the historic names (RELAY_STATE_FILE, RELAY_INBOX_DIR); another port gets
 * its own, so two daemons on one node never share a ledger.
 */
static int relay_paths_init(void)
{
    const char *env = getenv("POOL_RELAY_PORT");
    int n1, n2;

    if (env && *env && parse_port(env, &relay_port) < 0) {
        fprintf(stderr, "pool_relay: POOL_RELAY_PORT must be a port 1..65535, "
                        "not \"%s\"\n", env);
        return -1;
    }
    if (relay_port == RELAY_PORT) {
        n1 = snprintf(state_path, sizeof(state_path), "%s", RELAY_STATE_FILE);
        n2 = snprintf(inbox_dir, sizeof(inbox_dir), "%s", RELAY_INBOX_DIR);
    } else {
        n1 = snprintf(state_path, sizeof(state_path), "%s%crelay_state.%u.dat",
                      RELAY_STATE_FILE_DIR, RELAY_PATH_SEP, (unsigned)relay_port);
        n2 = snprintf(inbox_dir, sizeof(inbox_dir), "%s%crelay_inbox.%u",
                      RELAY_STATE_FILE_DIR, RELAY_PATH_SEP, (unsigned)relay_port);
    }
    if (n1 < 0 || n1 >= (int)sizeof(state_path) ||
        n2 < 0 || n2 >= (int)sizeof(inbox_dir))
        return -1;
    n1 = snprintf(state_tmp_path, sizeof(state_tmp_path), "%s.tmp", state_path);
    n2 = snprintf(state_lock_path, sizeof(state_lock_path), "%s.lock", state_path);
    if (n1 < 0 || n1 >= (int)sizeof(state_tmp_path) ||
        n2 < 0 || n2 >= (int)sizeof(state_lock_path))
        return -1;
    return 0;
}

/*
 * The state directory, 0700, created when missing: fopen() makes no parents,
 * and a host that never ran "make install" has no /var/lib/pool. An existing
 * directory answers EEXIST, which is the outcome wanted.
 */
static int state_dir_mkdir(void)
{
    static const char dir[] = RELAY_STATE_FILE_DIR;

    if (pool_mkdir(dir, 0700) && errno != EEXIST) {
        fprintf(stderr, "Relay: cannot create %s: %s\n", dir, strerror(errno));
        return -1;
    }
    return 0;
}

static void state_digest(uint8_t digest[32])
{
    struct pool_sha256_ctx ctx;

    pool_sha256_init(&ctx);
    pool_sha256_update(&ctx, &state, sizeof(state));
    pool_sha256_final(&ctx, digest);
}

/*
 * Every writer of the state file holds this lock across its read-modify-write:
 * the daemon (which merges what enroll recorded before it writes), and
 * pool_relay enroll. Without it a daemon's save could overwrite an enrollment
 * it had not read yet. Readers (status) take no lock: the file is replaced by
 * rename, so they see either the old file or the new one, never half of one.
 * Returns the lock's descriptor, or -1 (said on stderr).
 */
static int state_lock_file(void)
{
    int fd;

    if (state_dir_mkdir() < 0)
        return -1;
    fd = pool_open_private(state_lock_path, O_RDWR | O_CREAT, 0600);
    if (fd < 0) {
        fprintf(stderr, "Relay: cannot open %s: %s\n", state_lock_path,
                strerror(errno));
        return -1;
    }
#ifdef _WIN32
    {
        OVERLAPPED ov;

        memset(&ov, 0, sizeof(ov));
        if (!LockFileEx((HANDLE)_get_osfhandle(fd), LOCKFILE_EXCLUSIVE_LOCK,
                        0, 1, 0, &ov)) {
            fprintf(stderr, "Relay: cannot lock %s (error %lu)\n",
                    state_lock_path, (unsigned long)GetLastError());
            close(fd);
            return -1;
        }
    }
#else
    {
        struct flock fl;

        memset(&fl, 0, sizeof(fl));
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        while (fcntl(fd, F_SETLKW, &fl) < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "Relay: cannot lock %s: %s\n", state_lock_path,
                    strerror(errno));
            close(fd);
            return -1;
        }
    }
#endif
    return fd;
}

/* Closing the descriptor drops the lock (fcntl and LockFileEx alike). */
static void state_unlock_file(int fd)
{
    if (fd >= 0)
        close(fd);
}

static int relay_random(void *buf, size_t n)
{
#ifdef _WIN32
    return getrandom(buf, n, 0) == (ssize_t)n ? 0 : -1;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got;

    if (!f)
        return -1;
    got = fread(buf, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
#endif
}

/* A state without an instance id gets one before it is first written. */
static int relay_instance_ensure(void)
{
    static const uint8_t zero[16];

    if (memcmp(state.instance_id, zero, sizeof(zero)) != 0)
        return 0;
    if (relay_random(state.instance_id, sizeof(state.instance_id)) < 0) {
        fprintf(stderr, "Relay: cannot read random bytes for the relay "
                        "instance id\n");
        return -1;
    }
    return 0;
}

/*
 * Write the state: a header (magic, version, length, SHA-256 of the state)
 * then the state, to a temporary file that is flushed, synced and renamed over
 * the real one. Caller holds the state file lock and state_lock.
 * Returns 0, or -1 with the reason on stderr; the old file stays as it was.
 */
static int save_state(void)
{
    struct relay_state_hdr hdr;
    uint8_t digest[32];
    FILE *f;
    int fd, ok;

    if (relay_instance_ensure() < 0)
        return -1;
    state_digest(digest);

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = RELAY_STATE_MAGIC;
    hdr.version = RELAY_STATE_VERSION;
    hdr.state_len = (uint32_t)sizeof(state);
    memcpy(hdr.digest, digest, sizeof(digest));

    if (state_dir_mkdir() < 0)
        return -1;
    fd = pool_open_private(state_tmp_path,
                           O_WRONLY | O_CREAT | O_TRUNC | POOL_OPEN_BINARY, 0600);
    if (fd < 0) {
        fprintf(stderr, "Relay: cannot write %s: %s — state not persisted\n",
                state_tmp_path, strerror(errno));
        return -1;
    }
#ifdef _WIN32
    _setmode(fd, _O_BINARY);
#endif
    f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        remove(state_tmp_path);
        return -1;
    }
    ok = fwrite(&hdr, sizeof(hdr), 1, f) == 1 &&
         fwrite(&state, sizeof(state), 1, f) == 1 &&
         fflush(f) == 0 && fsync(fileno(f)) == 0;
    if (fclose(f) != 0)
        ok = 0;
    if (!ok || pool_rename_replace(state_tmp_path, state_path) != 0) {
        fprintf(stderr, "Relay: cannot write %s: %s — state not persisted\n",
                state_path, strerror(errno));
        remove(state_tmp_path);
        return -1;
    }
    return 0;
}

#define RELAY_LOAD_OK        1   /* a file that proved itself */
#define RELAY_LOAD_NONE      0   /* no file */
#define RELAY_LOAD_REJECTED -1   /* a file that did not; state is zeroed */

/*
 * Read the state file into state. The file is accepted only when its magic,
 * its version and its length are this build's and the SHA-256 of the state
 * matches the header; anything else leaves state zeroed and says why (unless
 * quiet). got_hdr records whether the header was read at all, so the reason
 * printed for an empty file is not picked from an uninitialised hdr. The
 * version is checked before the length because a file from an older build
 * differs in both, and the version is the one worth naming.
 */
static int load_state(int quiet)
{
    struct relay_state_hdr hdr;
    uint8_t digest[32];
    int got_hdr;
    FILE *f;

    if ((f = fopen(state_path, "rb")) == NULL) {
        memset(&state, 0, sizeof(state));
        return RELAY_LOAD_NONE;
    }

    got_hdr = (fread(&hdr, sizeof(hdr), 1, f) == 1);

    if (got_hdr &&
        hdr.magic == RELAY_STATE_MAGIC &&
        hdr.version == RELAY_STATE_VERSION &&
        hdr.state_len == (uint32_t)sizeof(state) &&
        fread(&state, sizeof(state), 1, f) == 1) {
        state_digest(digest);
        if (memcmp(digest, hdr.digest, sizeof(digest)) == 0) {
            fclose(f);
            return RELAY_LOAD_OK;
        }
        if (!quiet)
            fprintf(stderr, "Relay: %s does not match its own digest — "
                            "discarding it (RT-U05)\n", state_path);
    } else if (got_hdr && hdr.magic == RELAY_STATE_MAGIC) {
        if (!quiet)
            fprintf(stderr, "Relay: %s is a version %u state of %u bytes, this "
                            "build reads version %u of %u bytes — starting "
                            "fresh\n", state_path, hdr.version, hdr.state_len,
                    RELAY_STATE_VERSION, (unsigned)sizeof(state));
    } else if (!quiet) {
        fprintf(stderr, "Relay: %s has no POOL relay header — starting fresh\n",
                state_path);
    }

    memset(&state, 0, sizeof(state));
    fclose(f);
    return RELAY_LOAD_REJECTED;
}

/* ---- The peer table (caller holds state_lock) ---- */

static int peer_find(const uint8_t addr[POOL_ADDR_SIZE], uint16_t port)
{
    int i;

    for (i = 0; i < RELAY_MAX_PEERS; i++)
        if (state.peers[i].active && state.peers[i].port == port &&
            memcmp(state.peers[i].peer_addr, addr, POOL_ADDR_SIZE) == 0)
            return i;
    return -1;
}

/*
 * The peer a source session is credited to: the lowest slot holding the
 * address it proved. A node's identity is one per node, so a client on a node
 * is that node; a node that runs several peered daemons has its clients'
 * traffic counted against the first of them.
 */
static int peer_find_identity(const uint8_t addr[POOL_ADDR_SIZE])
{
    int i;

    for (i = 0; i < RELAY_MAX_PEERS; i++)
        if (state.peers[i].active &&
            memcmp(state.peers[i].peer_addr, addr, POOL_ADDR_SIZE) == 0)
            return i;
    return -1;
}

static void peer_recount(void)
{
    uint32_t n = 0;
    int i;

    for (i = 0; i < RELAY_MAX_PEERS; i++)
        if (state.peers[i].active)
            n++;
    state.peer_count = n;
}

/* A new peer in a free slot, or -1 when all RELAY_MAX_PEERS are in use. */
static int peer_add(const uint8_t addr[POOL_ADDR_SIZE], uint16_t port)
{
    int i;

    for (i = 0; i < RELAY_MAX_PEERS; i++) {
        if (state.peers[i].active)
            continue;
        memset(&state.peers[i], 0, sizeof(state.peers[i]));
        memcpy(state.peers[i].peer_addr, addr, POOL_ADDR_SIZE);
        state.peers[i].port = port;
        state.peers[i].active = 1;
        state.peers[i].enrolled_at = (uint64_t)time(NULL);
        peer_recount();
        return i;
    }
    fprintf(stderr, "Relay: the peer table is full (%d peers) — peer not "
                    "added\n", RELAY_MAX_PEERS);
    return -1;
}

/* ---- Sessions this daemon holds (the loop thread's own) ---- */

/*
 * A link is one POOL session this daemon owns: a client or a peer relay that
 * dialed the relay port (responder), or a peer relay this daemon dialed
 * (initiator). Keyed by session index and session id, so a reused slot is a
 * new link. peer is the peer slot the session is a peering for, once ENROLL
 * (responder) or its ACK (initiator) has said so; a client's link has none.
 */
struct relay_link {
    int      used;
    uint32_t idx;
    uint8_t  sid[POOL_SESSION_ID_SIZE];
    uint8_t  node_addr[POOL_ADDR_SIZE]; /* the address the session proved */
    uint8_t  ip[16];
    uint8_t  family;
    uint8_t  role;              /* POOL_ROLE_* */
    uint16_t svc_port;          /* the session's service port */
    int      peer;              /* peer slot, or -1 */
    int      hello;             /* peering confirmed: routable, may DELIVER */
    int      hello_sent;        /* initiator: our ENROLL went out */
    int      subscribed;        /* RELAY_CHANNEL credit granted */
    int      closing;           /* the session is ending: read what is still
                                 * queued, route and send nothing more */
    uint64_t since;             /* adopted at (time_t) */
    /* One DELIVER this session's FORWARD produced, waiting for the
     * destination's credit; the session is not read meanwhile, so its
     * sender is held back by the module's flow control instead of losing
     * data. Dropped (and the source told) after RELAY_PEND_MAX_S. */
    uint8_t *pend;
    uint32_t pend_len;
    int      pend_active;
    uint32_t pend_dest_idx;
    uint8_t  pend_dest_sid[POOL_SESSION_ID_SIZE];
    uint64_t pend_since;
    /* What this session's FORWARDs came to, for the ACK to its DONE */
    uint64_t fwd_bytes;
    uint32_t refused;
    uint16_t last_refusal;
    int      refusal_told;
    int      counted;           /* in total_sessions_relayed */
    int      seen;              /* reconcile mark */
};

static struct relay_link links[RELAY_MAX_LINKS];

/* Per peer slot, for this run only; under state_lock (the dialer reads it). */
struct relay_peer_rt {
    int      linked;            /* some link is a peering for this slot */
    int      dialing;           /* the dialer has it */
    uint64_t next_dial;         /* time_t */
    unsigned fails;
    int      last_err;
};
static struct relay_peer_rt peer_rt[RELAY_MAX_PEERS];

/* Sessions the dialer made that the loop has not adopted yet (state_lock) */
struct relay_dialed {
    int      used;
    uint32_t idx;
    int      peer;
    uint64_t at;
};
static struct relay_dialed dialed[RELAY_MAX_DIALED];

static struct relay_link *link_find(uint32_t idx,
                                    const uint8_t sid[POOL_SESSION_ID_SIZE])
{
    int i;

    for (i = 0; i < RELAY_MAX_LINKS; i++)
        if (links[i].used && links[i].idx == idx &&
            memcmp(links[i].sid, sid, POOL_SESSION_ID_SIZE) == 0)
            return &links[i];
    return NULL;
}

/* A confirmed peering session for a peer slot, or NULL. */
static struct relay_link *link_for_peer(int slot)
{
    int i;

    for (i = 0; i < RELAY_MAX_LINKS; i++)
        if (links[i].used && links[i].peer == slot && links[i].hello &&
            !links[i].closing)
            return &links[i];
    return NULL;
}

/* The peer slot a link's traffic is credited to and ranked by: its peering,
 * or for a client the peer holding the address it proved. state_lock held. */
static int link_source_slot(const struct relay_link *l)
{
    if (l->peer >= 0)
        return l->peer;
    return peer_find_identity(l->node_addr);
}

/* Recompute peer_rt[slot].linked after a link went away. state_lock held. */
static void peer_rt_relink(int slot)
{
    int i;

    if (slot < 0)
        return;
    peer_rt[slot].linked = 0;
    for (i = 0; i < RELAY_MAX_LINKS; i++)
        if (links[i].used && links[i].peer == slot)
            peer_rt[slot].linked = 1;
}

static uint64_t relay_backoff(unsigned fails)
{
    uint64_t s = RELAY_DIAL_MIN_S;

    while (fails > 1 && s < RELAY_DIAL_MAX_S) {
        s *= 2;
        fails--;
    }
    return s > RELAY_DIAL_MAX_S ? RELAY_DIAL_MAX_S : s;
}

/* ---- Sending ---- */

/* One message to one session, never waiting for credit. Returns 0 or errno. */
static int relay_send_raw(uint32_t idx, const void *buf, uint32_t len)
{
    struct pool_send_req sreq;

    memset(&sreq, 0, sizeof(sreq));
    sreq.session_idx = idx;
    sreq.channel = RELAY_CHANNEL;
    sreq.flags = POOL_SEND_NONBLOCK;
    sreq.len = len;
    sreq.data_ptr = (uint64_t)(uintptr_t)buf;
    if (pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq) < 0)
        return errno ? errno : EIO;
    return 0;
}

static void relay_msg_init(struct relay_msg *m, uint8_t type)
{
    memset(m, 0, sizeof(*m));
    m->type = type;
}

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

static void relay_close_session(uint32_t idx)
{
    uint32_t i = idx;

    pool_dev_ioctl(pool_fd, POOL_IOC_CLOSE_SESS, &i);
}

/* Log the 1st, 2nd, 4th, 8th... occurrence of something that may repeat. */
static int relay_log_due(uint32_t count)
{
    return count != 0 && (count & (count - 1)) == 0;
}

/*
 * A FORWARD this relay will not carry: said on stderr, counted against the
 * session, and the session's client told once (an ACK answering FORWARD),
 * so pool_relay send can stop early. The DONE answer repeats the count.
 */
static void relay_refuse(struct relay_link *l, uint16_t status, const char *why)
{
    char hex[65];

    l->refused++;
    l->last_refusal = status;
    if (relay_log_due(l->refused))
        fprintf(stderr, "Relay: FORWARD from %s (session %u) refused: %s "
                        "(%u refused on this session)\n",
                addr_hex(l->node_addr, hex), l->idx, why, l->refused);
    if (!l->refusal_told) {
        struct relay_msg ack;

        relay_msg_init(&ack, RELAY_MSG_ACK);
        ack.flags = RELAY_MSG_FORWARD;
        ack.port = relay_le16(relay_port);
        ack.status = relay_le16(status);
        ack.count1 = relay_le64(l->fwd_bytes);
        ack.count2 = relay_le64(l->refused);
        if (relay_send_raw(l->idx, &ack, sizeof(ack)) == 0)
            l->refusal_told = 1;
    }
}

/* ---- The ledger: each side only for what was observed ---- */

/* A DELIVER the destination's session took: forwarded on behalf of src. */
static void relay_credit_forward(struct relay_link *src, uint32_t len)
{
    int slot;

    pthread_mutex_lock(&state_lock);
    state.total_bytes_relayed += len;
    slot = link_source_slot(src);
    if (slot >= 0) {
        struct relay_peer *source = &state.peers[slot];
        source->bytes_relayed_for += len;
    }
    if (!src->counted) {
        state.total_sessions_relayed++;
        src->counted = 1;
    }
    pthread_mutex_unlock(&state_lock);
    src->fwd_bytes += len;
    state_dirty = 1;
}

/* A DELIVER from peer relay via that the inbox stored. */
static void relay_credit_delivery(const struct relay_link *via, uint32_t len)
{
    pthread_mutex_lock(&state_lock);
    state.total_bytes_consumed += len;
    {
        struct relay_peer *deliverer = &state.peers[via->peer];
        deliverer->bytes_they_relayed += len;
        deliverer->last_seen = (uint64_t)time(NULL);
    }
    pthread_mutex_unlock(&state_lock);
    state_dirty = 1;
}

/* ---- The inbox ---- */

static int inbox_dir_ready(void)
{
    if (state_dir_mkdir() < 0)
        return -1;
    if (pool_mkdir(inbox_dir, 0700) && errno != EEXIST)
        return -1;
#ifndef _WIN32
    if (chmod(inbox_dir, 0700) != 0)
        return -1;
#endif
    return 0;
}

static int inbox_path(const uint8_t origin[POOL_ADDR_SIZE], char *buf,
                      size_t len)
{
    char hex[65];
    int n;

    hex_encode(origin, POOL_ADDR_SIZE, hex);
    n = snprintf(buf, len, "%s%c%s", inbox_dir, RELAY_PATH_SEP, hex);
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

/*
 * Append one delivery to the origin's inbox file. Returns 0, EFBIG when it
 * would take the file past RELAY_INBOX_MAX (nothing written), or the errno of
 * a failure. A write that stopped part-way is cut back off, so the file never
 * ends in part of a delivery.
 */
static int inbox_append(const uint8_t origin[POOL_ADDR_SIZE],
                        const uint8_t *data, uint32_t len, uint64_t *size)
{
    char path[sizeof(inbox_dir) + 80];
    struct stat st;
    ssize_t w;
    int fd, e;

    if (inbox_dir_ready() < 0 || inbox_path(origin, path, sizeof(path)) < 0)
        return errno ? errno : ENAMETOOLONG;
    fd = pool_open_private(path, O_WRONLY | O_CREAT | O_APPEND | POOL_OPEN_BINARY,
                           0600);
    if (fd < 0)
        return errno;
#ifdef _WIN32
    _setmode(fd, _O_BINARY);
#else
    (void)fchmod(fd, 0600);
#endif
    if (fstat(fd, &st) != 0) {
        e = errno;
        close(fd);
        return e;
    }
    *size = (uint64_t)st.st_size;
    if ((uint64_t)st.st_size + len > RELAY_INBOX_MAX) {
        close(fd);
        return EFBIG;
    }
    w = write(fd, data, len);
    if (w != (ssize_t)len) {
        e = w < 0 ? errno : EIO;
        if (w > 0 && ftruncate(fd, st.st_size) != 0)
            fprintf(stderr, "Relay: %s now ends in a partial delivery: %s\n",
                    path, strerror(errno));
        close(fd);
        return e;
    }
    if (close(fd) != 0)
        return errno;
    *size = (uint64_t)st.st_size + len;
    return 0;
}

/* ---- Keeping the state file and the daemon in step ---- */

/*
 * What pool_relay enroll recorded since the daemon last looked: peers on disk
 * that memory lacks are added, and a newer enrollment of a known peer
 * replaces its host, family, transport and dial fields. Counters stay the
 * daemon's. Peer slots in memory never move (links and peer_rt[] refer to
 * them). Caller holds the state file lock and state_lock. Returns 1 when
 * memory changed.
 */
static int relay_merge_disk(void)
{
    static int told_rejected, told_foreign;
    struct relay_state *mine = malloc(sizeof(*mine));
    char hex[65];
    int r, i, j, changed = 0;

    if (!mine) {
        fprintf(stderr, "Relay: out of memory merging %s\n", state_path);
        return 0;
    }
    memcpy(mine, &state, sizeof(state));
    r = load_state(1);
    if (r == RELAY_LOAD_OK &&
        memcmp(state.instance_id, mine->instance_id, 16) == 0) {
        told_rejected = told_foreign = 0;
        for (i = 0; i < RELAY_MAX_PEERS; i++) {
            const struct relay_peer *d = &state.peers[i];
            struct relay_peer *m;

            if (!d->active)
                continue;
            for (j = 0; j < RELAY_MAX_PEERS; j++)
                if (mine->peers[j].active && mine->peers[j].port == d->port &&
                    memcmp(mine->peers[j].peer_addr, d->peer_addr,
                           POOL_ADDR_SIZE) == 0)
                    break;
            if (j == RELAY_MAX_PEERS) {
                for (j = 0; j < RELAY_MAX_PEERS; j++)
                    if (!mine->peers[j].active)
                        break;
                if (j == RELAY_MAX_PEERS) {
                    fprintf(stderr, "Relay: the peer table is full — the "
                                    "enrollment of %s port %u is not taken\n",
                            addr_hex(d->peer_addr, hex), (unsigned)d->port);
                    continue;
                }
                mine->peers[j] = *d;
                memset(&peer_rt[j], 0, sizeof(peer_rt[j]));
                printf("Enrolled peer recorded: %s port %u (%s)\n",
                       addr_hex(d->peer_addr, hex), (unsigned)d->port,
                       d->dial ? "this daemon dials it" : "it dials this daemon");
                changed = 1;
                continue;
            }
            m = &mine->peers[j];
            if (d->enrolled_at > m->enrolled_at) {
                memcpy(m->host_addr, d->host_addr, sizeof(m->host_addr));
                m->addr_family = d->addr_family;
                m->connect_flags = d->connect_flags;
                if (d->dial && !m->dial)
                    peer_rt[j].next_dial = 0;
                m->dial = d->dial;
                m->enrolled_at = d->enrolled_at;
                changed = 1;
            }
        }
    } else if (r == RELAY_LOAD_OK) {
        if (!told_foreign)
            fprintf(stderr, "Relay: %s belongs to another relay instance (a "
                            "copied state file?) — not merged; this daemon's "
                            "state replaces it\n", state_path);
        told_foreign = 1;
        state_dirty = 1;
    } else if (r == RELAY_LOAD_REJECTED) {
        if (!told_rejected)
            fprintf(stderr, "Relay: %s was not accepted (see load_state) — "
                            "this daemon's state replaces it\n", state_path);
        told_rejected = 1;
        state_dirty = 1;
    } else {
        state_dirty = 1;   /* removed underneath us: write it again */
    }
    memcpy(&state, mine, sizeof(state));
    free(mine);
    if (changed)
        peer_recount();
    return changed;
}

/* Merge what enroll recorded, and write the state when anything changed (or
 * always, with force). */
static void relay_sync(int force)
{
    int lk = state_lock_file();

    if (lk < 0)
        return;
    pthread_mutex_lock(&state_lock);
    if (relay_merge_disk())
        state_dirty = 1;
    if (state_dirty || force) {
        update_score();
        if (save_state() == 0)
            state_dirty = 0;
    }
    pthread_mutex_unlock(&state_lock);
    state_unlock_file(lk);
}

/* ---- The dialer: keeps a session up to every peer enrolled here ---- */

/* A peer to dial now, with its connect request filled in, or -1. Marks it
 * dialing. state_lock held. */
static int relay_dial_pick(uint64_t now, struct pool_connect_req *creq)
{
    int i, free_slot = -1;

    for (i = 0; i < RELAY_MAX_DIALED; i++)
        if (!dialed[i].used)
            free_slot = i;
    if (free_slot < 0)
        return -1;
    for (i = 0; i < RELAY_MAX_PEERS; i++) {
        const struct relay_peer *p = &state.peers[i];

        if (!p->active || !p->dial || peer_rt[i].linked ||
            peer_rt[i].dialing || peer_rt[i].next_dial > now)
            continue;
        memset(creq, 0, sizeof(*creq));
        memcpy(creq->peer_addr, p->host_addr, 16);
        creq->addr_family = p->addr_family;
        creq->peer_port = p->port;
        creq->flags = p->connect_flags & (POOL_CONNECT_TCP | POOL_CONNECT_RAW);
        memcpy(creq->expect_addr, p->peer_addr, POOL_ADDR_SIZE);
        peer_rt[i].dialing = 1;
        return i;
    }
    return -1;
}

/*
 * POOL_IOC_CONNECT waits for the handshake, which can take seconds against a
 * peer that is down. It runs here, beside the loop, so that wait never holds
 * up the sessions being served. The new session is owned by the daemon's
 * file like everything else; the loop adopts it and sends ENROLL.
 */
static void *relay_dialer(void *arg)
{
    (void)arg;
#ifndef _WIN32
    {
        sigset_t s;

        sigemptyset(&s);
        sigaddset(&s, SIGINT);
        sigaddset(&s, SIGTERM);
        pthread_sigmask(SIG_BLOCK, &s, NULL);
    }
#endif
    while (running) {
        struct pool_connect_req creq;
        uint64_t now = (uint64_t)time(NULL);
        int slot, ret, err, i;

        pthread_mutex_lock(&state_lock);
        slot = relay_dial_pick(now, &creq);
        pthread_mutex_unlock(&state_lock);
        if (slot < 0) {
            usleep(200000);
            continue;
        }
        ret = pool_dev_ioctl(pool_fd, POOL_IOC_CONNECT, &creq);
        err = errno;
        now = (uint64_t)time(NULL);
        pthread_mutex_lock(&state_lock);
        if (ret >= 0) {
            for (i = 0; i < RELAY_MAX_DIALED; i++)
                if (!dialed[i].used)
                    break;
            /* relay_dial_pick() saw a free entry and only this thread fills
             * them, so there is one */
            if (i < RELAY_MAX_DIALED) {
                dialed[i].used = 1;
                dialed[i].idx = (uint32_t)ret;
                dialed[i].peer = slot;
                dialed[i].at = now;
            }
        } else {
            char hex[65], ip[INET6_ADDRSTRLEN];
            struct relay_peer_rt *rt = &peer_rt[slot];

            rt->dialing = 0;
            rt->fails++;
            rt->next_dial = now + relay_backoff(rt->fails);
            if (err != rt->last_err || relay_log_due(rt->fails))
                fprintf(stderr, "Relay: cannot reach peer %s at %s port %u: "
                                "%s%s (attempt %u, next in %llu s)\n",
                        addr_hex(state.peers[slot].peer_addr, hex),
                        relay_peer_str(state.peers[slot].host_addr, ip),
                        (unsigned)state.peers[slot].port, strerror(err),
                        err == EACCES ? " — it did not prove the enrolled "
                                        "address" : "",
                        rt->fails,
                        (unsigned long long)relay_backoff(rt->fails));
            rt->last_err = err;
        }
        pthread_mutex_unlock(&state_lock);
    }
    return NULL;
}

/* ---- Taking and tracking sessions (loop thread) ---- */

/* Take every session the relay port's listener accepted, waiting up to
 * wait_ms for the first. The module leaves them unowned until taken, and
 * closes them with the listener if nobody does. */
static void relay_accept_all(uint16_t wait_ms)
{
    static int last_err;

    for (;;) {
        struct pool_accept_req areq;

        memset(&areq, 0, sizeof(areq));
        areq.port = relay_port;
        areq.timeout_ms = wait_ms ? wait_ms : 1;
        if (pool_dev_ioctl(pool_fd, POOL_IOC_ACCEPT, &areq) < 0) {
            int err = errno;

            if (err == ETIMEDOUT || err == EAGAIN || err == EINTR) {
                last_err = 0;
            } else {
                if (err != last_err)
                    fprintf(stderr, "Relay: POOL_IOC_ACCEPT: %s\n",
                            strerror(err));
                last_err = err;
                usleep(wait_ms * 1000u);   /* the wait the call did not make */
            }
            return;
        }
        wait_ms = 1;
    }
}

static struct relay_link *link_new(const struct pool_session_info *si)
{
    int i;

    for (i = 0; i < RELAY_MAX_LINKS; i++) {
        struct relay_link *l = &links[i];

        if (l->used)
            continue;
        free(l->pend);
        memset(l, 0, sizeof(*l));
        l->used = 1;
        l->idx = si->index;
        memcpy(l->sid, si->session_id, POOL_SESSION_ID_SIZE);
        memcpy(l->node_addr, si->peer_node_addr, POOL_ADDR_SIZE);
        memcpy(l->ip, si->peer_addr, 16);
        l->family = si->addr_family;
        l->role = si->role;
        l->svc_port = si->service_port;
        l->peer = -1;
        l->since = (uint64_t)time(NULL);
        l->subscribed = relay_subscribe(si->index) == 0;
        return l;
    }
    return NULL;
}

static void link_drop(struct relay_link *l, const char *why)
{
    char hex[65];

    if (l->pend_active)
        fprintf(stderr, "Relay: a %u-byte delivery from session %u was not "
                        "sent: %s\n", l->pend_len - RELAY_HDR_SIZE, l->idx, why);
    if (l->peer >= 0) {
        printf("Relay peer %s port %u: session %u ended (%s)\n",
               addr_hex(l->node_addr, hex),
               (unsigned)state.peers[l->peer].port, l->idx, why);
        pthread_mutex_lock(&state_lock);
        l->used = 0;
        peer_rt_relink(l->peer);
        if (l->role == POOL_ROLE_INITIATOR && !peer_rt[l->peer].linked)
            peer_rt[l->peer].next_dial = (uint64_t)time(NULL) + RELAY_DIAL_MIN_S;
        pthread_mutex_unlock(&state_lock);
    }
    l->used = 0;
    l->pend_active = 0;
}

/* A dialed session that failed its hello: closed, and dialed again later. */
static void link_fail_dial(struct relay_link *l, const char *why)
{
    int slot = l->peer;

    relay_close_session(l->idx);
    link_drop(l, why);
    if (slot >= 0) {
        pthread_mutex_lock(&state_lock);
        peer_rt[slot].fails++;
        peer_rt[slot].next_dial = (uint64_t)time(NULL) +
                                  relay_backoff(peer_rt[slot].fails);
        pthread_mutex_unlock(&state_lock);
    }
}

static int relay_session_live(const struct pool_session_info *si)
{
    return si->state == POOL_STATE_ESTABLISHED ||
           si->state == POOL_STATE_REKEYING;
}

/*
 * Bring the link table in line with the session table: adopt the live
 * sessions this daemon owns and has not seen (each subscribed on
 * RELAY_CHANNEL), mark links whose session is ending, and drop links whose
 * session is gone. An ending session keeps its link until the module drops
 * it, so what its peer sent before closing is still read. Only owned
 * sessions are the relay's: responders must be for the relay port,
 * initiators must be ones the dialer made for an enrolled peer, proving that
 * peer's address on its relay port.
 */
static void relay_reconcile(const struct pool_session_info *infos, uint32_t n,
                            uint64_t now)
{
    uint32_t i;
    int k;
    char hex[65];

    for (k = 0; k < RELAY_MAX_LINKS; k++)
        links[k].seen = 0;

    for (i = 0; i < n; i++) {
        const struct pool_session_info *si = &infos[i];
        struct relay_link *l;

        if (!si->owned)
            continue;
        l = link_find(si->index, si->session_id);
        if (l) {
            l->seen = 1;
            l->closing = !relay_session_live(si);
            if (!l->closing && !l->subscribed)
                l->subscribed = relay_subscribe(l->idx) == 0;
            continue;
        }
        if (!relay_session_live(si))
            continue;
        if (si->role == POOL_ROLE_RESPONDER) {
            if (si->service_port != relay_port)
                continue;   /* not taken from the relay port's listener */
            l = link_new(si);
            if (l)
                l->seen = 1;
            continue;
        }
        /* an initiator: one of the dialer's, once it has handed it over */
        {
            int d, slot = -1;

            pthread_mutex_lock(&state_lock);
            for (d = 0; d < RELAY_MAX_DIALED; d++)
                if (dialed[d].used && dialed[d].idx == si->index) {
                    slot = dialed[d].peer;
                    dialed[d].used = 0;
                    break;
                }
            if (slot >= 0)
                peer_rt[slot].dialing = 0;
            if (slot >= 0 &&
                (!state.peers[slot].active ||
                 state.peers[slot].port != si->service_port ||
                 memcmp(state.peers[slot].peer_addr, si->peer_node_addr,
                        POOL_ADDR_SIZE) != 0)) {
                fprintf(stderr, "Relay: session %u is not the enrolled peer "
                                "%s port %u — closed\n", si->index,
                        addr_hex(state.peers[slot].peer_addr, hex),
                        (unsigned)state.peers[slot].port);
                peer_rt[slot].next_dial = now + RELAY_DIAL_MIN_S;
                pthread_mutex_unlock(&state_lock);
                relay_close_session(si->index);
                continue;
            }
            pthread_mutex_unlock(&state_lock);
            if (slot < 0)
                continue;   /* not handed over yet, or not the dialer's */
            l = link_new(si);
            if (!l) {
                relay_close_session(si->index);
                continue;
            }
            l->seen = 1;
            l->peer = slot;
            pthread_mutex_lock(&state_lock);
            peer_rt[slot].linked = 1;
            pthread_mutex_unlock(&state_lock);
        }
    }

    for (k = 0; k < RELAY_MAX_LINKS; k++)
        if (links[k].used && !links[k].seen)
            link_drop(&links[k], "the session closed");

    /* a handover whose session never showed up */
    pthread_mutex_lock(&state_lock);
    for (k = 0; k < RELAY_MAX_DIALED; k++)
        if (dialed[k].used && now - dialed[k].at > 5) {
            peer_rt[dialed[k].peer].dialing = 0;
            peer_rt[dialed[k].peer].next_dial = now + RELAY_DIAL_MIN_S;
            dialed[k].used = 0;
        }
    pthread_mutex_unlock(&state_lock);
}

/* Our ENROLL on a session we dialed: the first message on every peering. */
static void relay_send_hello(struct relay_link *l)
{
    struct relay_msg m;

    if (!l->subscribed)
        return;
    relay_msg_init(&m, RELAY_MSG_ENROLL);
    m.port = relay_le16(relay_port);
    memcpy(m.instance, state.instance_id, 16);
    if (relay_send_raw(l->idx, &m, sizeof(m)) == 0)
        l->hello_sent = 1;
}

/* This relay's own totals to one peer. Spec 14.1: a peer with no credit
 * misses this round rather than holding up the loop; the next is current. */
static void relay_send_score(const struct relay_link *l)
{
    struct relay_msg m;
    int r;

    relay_msg_init(&m, RELAY_MSG_SCORE);
    m.port = relay_le16(relay_port);
    pthread_mutex_lock(&state_lock);
    m.count1 = relay_le64(state.total_bytes_relayed);
    m.count2 = relay_le64(state.total_bytes_consumed);
    pthread_mutex_unlock(&state_lock);
    r = relay_send_raw(l->idx, &m, sizeof(m));
    if (r && r != EAGAIN)
        fprintf(stderr, "Relay: SCORE to session %u: %s\n", l->idx,
                strerror(r));
}

/* ---- What each message does ---- */

/*
 * A FORWARD from source src. Builds the DELIVER (header naming the origin,
 * then the payload) in fwd_buf and returns its length, with *dest the
 * destination's peering session; or refuses it and returns 0. The payload is
 * copied as data behind the DELIVER header: nothing in it is ever read as a
 * relay message, here or at the destination.
 */
static uint32_t relay_on_forward(struct relay_link *src,
                                 const struct relay_msg *m,
                                 const uint8_t *payload, uint32_t payload_len,
                                 uint8_t *fwd_buf, uint32_t fwd_buf_len,
                                 struct relay_link **dest)
{
    uint16_t port = relay_le16(m->port);
    uint16_t data_len = relay_le16(m->data_len);
    struct relay_link *d;
    struct relay_msg out;
    char hex[65], why[160];
    int slot;

    *dest = NULL;
    if (data_len > RELAY_BUF_SIZE || RELAY_HDR_SIZE + (uint32_t)data_len > fwd_buf_len) {
        snprintf(why, sizeof(why), "%u bytes is over the %u-byte FORWARD limit",
                 (unsigned)data_len, (unsigned)RELAY_BUF_SIZE);
        relay_refuse(src, RELAY_ST_TOO_LARGE, why);
        return 0;
    }
    if (data_len == 0 || (uint32_t)data_len != payload_len || port == 0 ||
        !pool_addr_typed(m->addr)) {
        snprintf(why, sizeof(why), "malformed (data_len %u, %u bytes after "
                 "the header, port %u)", (unsigned)data_len, payload_len,
                 (unsigned)port);
        relay_refuse(src, RELAY_ST_BAD, why);
        return 0;
    }
    pthread_mutex_lock(&state_lock);
    slot = peer_find(m->addr, port);
    pthread_mutex_unlock(&state_lock);
    d = slot >= 0 ? link_for_peer(slot) : NULL;
    if (!d) {
        snprintf(why, sizeof(why), "no peered relay %s port %u with a live "
                 "session", addr_hex(m->addr, hex), (unsigned)port);
        relay_refuse(src, RELAY_ST_NO_ROUTE, why);
        return 0;
    }
    relay_msg_init(&out, RELAY_MSG_DELIVER);
    out.port = relay_le16(port);
    out.data_len = relay_le16(data_len);
    memcpy(out.addr, src->node_addr, POOL_ADDR_SIZE);
    memcpy(fwd_buf, &out, RELAY_HDR_SIZE);
    memcpy(fwd_buf + RELAY_HDR_SIZE, payload, data_len);
    *dest = d;
    return RELAY_HDR_SIZE + (uint32_t)data_len;
}

/* A DELIVER: data a peer relay forwarded to this node, from origin addr. */
static void relay_on_deliver(const struct relay_link *l,
                             const struct relay_msg *m,
                             const uint8_t *payload, uint32_t payload_len)
{
    static uint32_t dropped, full;
    uint16_t port = relay_le16(m->port);
    uint16_t data_len = relay_le16(m->data_len);
    uint64_t size = 0;
    char hex[65], ohex[65];
    int r;

    if (l->peer < 0 || !l->hello || !state.peers[l->peer].dial) {
        if (relay_log_due(++dropped))
            fprintf(stderr, "Relay: DELIVER on session %u from %s, which is "
                            "not a relay enrolled here (this daemon asked "
                            "for nothing from it) — dropped (%u so far)\n",
                    l->idx, addr_hex(l->node_addr, hex), dropped);
        return;
    }
    if (port != relay_port || data_len == 0 || (uint32_t)data_len != payload_len ||
        !pool_addr_typed(m->addr)) {
        if (relay_log_due(++dropped))
            fprintf(stderr, "Relay: DELIVER from peer %s for relay port %u "
                            "(this is %u), %u of %u bytes — dropped (%u so "
                            "far)\n", addr_hex(l->node_addr, hex),
                    (unsigned)port, (unsigned)relay_port, payload_len,
                    (unsigned)data_len, dropped);
        return;
    }
    r = inbox_append(m->addr, payload, data_len, &size);
    if (r) {
        if (relay_log_due(++full))
            fprintf(stderr, "Relay: inbox for origin %s: %u-byte delivery "
                            "refused: %s (%llu bytes stored, cap %llu; %u "
                            "refused so far)\n", addr_hex(m->addr, ohex),
                    (unsigned)data_len,
                    r == EFBIG ? "the inbox is full" : strerror(r),
                    (unsigned long long)size,
                    (unsigned long long)RELAY_INBOX_MAX, full);
        return;
    }
    relay_credit_delivery(l, data_len);
}

/* An ENROLL on a session that dialed us: record the peer, then answer. */
static void relay_on_enroll(struct relay_link *l, const struct relay_msg *m)
{
    uint16_t port = relay_le16(m->port), status = RELAY_ST_OK;
    struct relay_msg ack;
    char hex[65], ip[INET6_ADDRSTRLEN];
    int slot = -1;

    if (l->role != POOL_ROLE_RESPONDER) {
        fprintf(stderr, "Relay: ENROLL on session %u, which this daemon "
                        "dialed — ignored\n", l->idx);
        return;
    }
    if (memcmp(m->instance, state.instance_id, 16) == 0) {
        fprintf(stderr, "Relay: ENROLL on session %u comes from this relay "
                        "itself — refused\n", l->idx);
        status = RELAY_ST_SELF;
    } else if (port == 0) {
        status = RELAY_ST_BAD;
    } else {
        pthread_mutex_lock(&state_lock);
        slot = peer_find(l->node_addr, port);
        if (slot < 0) {
            slot = peer_add(l->node_addr, port);
            if (slot >= 0) {
                state.peers[slot].dial = 0;
                memset(&peer_rt[slot], 0, sizeof(peer_rt[slot]));
                printf("New relay peer: %s port %u at %s (session %u); it "
                       "dials this daemon\n", addr_hex(l->node_addr, hex),
                       (unsigned)port, relay_peer_str(l->ip, ip), l->idx);
            } else {
                status = RELAY_ST_FULL;
            }
        }
        if (slot >= 0) {
            struct relay_peer *p = &state.peers[slot];
            int old = l->peer;

            if (!p->dial) {
                memcpy(p->host_addr, l->ip, 16);
                p->addr_family = l->family;
            }
            p->last_seen = (uint64_t)time(NULL);
            l->peer = slot;
            l->hello = 1;
            peer_rt[slot].linked = 1;
            if (old >= 0 && old != slot)
                peer_rt_relink(old);
            printf("Relay peer %s port %u is connected (session %u, it "
                   "dialed)\n", addr_hex(l->node_addr, hex), (unsigned)port,
                   l->idx);
        }
        pthread_mutex_unlock(&state_lock);
        state_dirty = 1;
        relay_sync(0);   /* on disk before the enroller hears the ACK */
    }
    relay_msg_init(&ack, RELAY_MSG_ACK);
    ack.flags = RELAY_MSG_ENROLL;
    ack.port = relay_le16(relay_port);
    ack.status = relay_le16(status);
    memcpy(ack.instance, state.instance_id, 16);
    {
        int r = relay_send_raw(l->idx, &ack, sizeof(ack));

        if (r)
            fprintf(stderr, "Relay: cannot answer the ENROLL on session %u: "
                            "%s\n", l->idx, strerror(r));
        else if (status == RELAY_ST_OK)
            relay_send_score(l);
    }
}

/* The answer to the ENROLL we sent on a session we dialed. */
static void relay_on_ack(struct relay_link *l, const struct relay_msg *m)
{
    uint16_t status = relay_le16(m->status);
    char hex[65];

    if (m->flags != RELAY_MSG_ENROLL || l->role != POOL_ROLE_INITIATOR ||
        l->peer < 0) {
        fprintf(stderr, "Relay: unexpected ACK on session %u — ignored\n",
                l->idx);
        return;
    }
    if (status == RELAY_ST_OK &&
        memcmp(m->instance, state.instance_id, 16) == 0)
        status = RELAY_ST_SELF;
    if (status != RELAY_ST_OK) {
        fprintf(stderr, "Relay: peer %s port %u refused the peering "
                        "(status %u%s)\n", addr_hex(l->node_addr, hex),
                (unsigned)state.peers[l->peer].port, (unsigned)status,
                status == RELAY_ST_SELF ? ": it is this relay itself" :
                status == RELAY_ST_FULL ? ": its peer table is full" : "");
        link_fail_dial(l, "the peering was refused");
        return;
    }
    l->hello = 1;
    pthread_mutex_lock(&state_lock);
    peer_rt[l->peer].fails = 0;
    state.peers[l->peer].last_seen = (uint64_t)time(NULL);
    pthread_mutex_unlock(&state_lock);
    printf("Relay peer %s port %u is connected (session %u, dialed by this "
           "daemon)\n", addr_hex(l->node_addr, hex),
           (unsigned)state.peers[l->peer].port, l->idx);
    relay_send_score(l);
}

/*
 * A peer's SCORE: its own totals, as it reports them. Accepted only on a
 * confirmed peering, and only when neither counter went backwards since its
 * last report (a relay's counters only grow, so a smaller one is a replay or
 * a lie). Stored for display; nothing decides on it.
 */
static void relay_on_score(const struct relay_link *l, const struct relay_msg *m)
{
    uint64_t c = relay_le64(m->count1), d = relay_le64(m->count2);
    char hex[65];

    if (l->peer < 0 || !l->hello) {
        fprintf(stderr, "Relay: SCORE on session %u, which is not a peering "
                        "— ignored\n", l->idx);
        return;
    }
    pthread_mutex_lock(&state_lock);
    {
        struct relay_peer *p = &state.peers[l->peer];

        if (c < p->last_contributed || d < p->last_consumed) {
            fprintf(stderr, "Relay: score from %s went backwards (relayed "
                            "%llu < %llu or consumed %llu < %llu) — refused\n",
                    addr_hex(l->node_addr, hex), (unsigned long long)c,
                    (unsigned long long)p->last_contributed,
                    (unsigned long long)d,
                    (unsigned long long)p->last_consumed);
        } else {
            p->last_contributed = c;
            p->last_consumed = d;
            p->last_seen = (uint64_t)time(NULL);
            state_dirty = 1;
        }
    }
    pthread_mutex_unlock(&state_lock);
}

/* The client's DONE: every FORWARD before it has been handled (a session
 * with a delivery waiting is not read), so the count is final. */
static void relay_on_done(struct relay_link *l)
{
    struct relay_msg ack;
    char hex[65];

    relay_msg_init(&ack, RELAY_MSG_ACK);
    ack.flags = RELAY_MSG_DONE;
    ack.port = relay_le16(relay_port);
    ack.status = relay_le16(l->refused ? l->last_refusal : RELAY_ST_OK);
    ack.count1 = relay_le64(l->fwd_bytes);
    ack.count2 = relay_le64(l->refused);
    printf("Session %u from %s: %llu bytes forwarded, %u FORWARDs refused\n",
           l->idx, addr_hex(l->node_addr, hex),
           (unsigned long long)l->fwd_bytes, l->refused);
    {
        int r = relay_send_raw(l->idx, &ack, sizeof(ack));

        if (r)
            fprintf(stderr, "Relay: cannot answer the DONE on session %u: "
                            "%s\n", l->idx, strerror(r));
    }
}

/* A DELIVER that waits for its destination's credit, kept with its source. */
static int relay_park(struct relay_link *src, struct relay_link *dest,
                      const uint8_t *buf, uint32_t len)
{
    if (!src->pend) {
        src->pend = malloc(RELAY_HDR_SIZE + RELAY_BUF_SIZE);
        if (!src->pend)
            return -1;
    }
    memcpy(src->pend, buf, len);
    src->pend_len = len;
    src->pend_dest_idx = dest->idx;
    memcpy(src->pend_dest_sid, dest->sid, POOL_SESSION_ID_SIZE);
    src->pend_since = (uint64_t)time(NULL);
    src->pend_active = 1;
    return 0;
}

/* Try the waiting DELIVER again: 1 sent, 0 still waiting, -1 given up. */
static int relay_flush(struct relay_link *src, uint64_t now)
{
    struct relay_link *dest = link_find(src->pend_dest_idx, src->pend_dest_sid);
    int r;

    if (!dest || !dest->hello) {
        src->pend_active = 0;
        relay_refuse(src, RELAY_ST_FAILED, "the destination's session ended");
        return -1;
    }
    r = relay_send_raw(dest->idx, src->pend, src->pend_len);
    if (r == 0) {
        src->pend_active = 0;
        relay_credit_forward(src, src->pend_len - RELAY_HDR_SIZE);
        return 1;
    }
    if (r == EAGAIN && now - src->pend_since < RELAY_PEND_MAX_S)
        return 0;
    src->pend_active = 0;
    relay_refuse(src, RELAY_ST_FAILED, r == EAGAIN ?
                 "the destination gave no credit in time" : strerror(r));
    return -1;
}

/* Sessions in the order a pass serves them: descending ratio, a client that
 * is no peer (ratio -1) last, ties in table order. */
struct relay_order {
    int    link;
    double ratio;
};

static int relay_order_links(struct relay_order *out)
{
    int i, j, n = 0;

    pthread_mutex_lock(&state_lock);
    for (i = 0; i < RELAY_MAX_LINKS; i++) {
        int slot;

        if (!links[i].used || !links[i].subscribed)
            continue;
        slot = link_source_slot(&links[i]);
        out[n].link = i;
        out[n].ratio = slot >= 0 ? relay_peer_ratio(&state.peers[slot]) : -1.0;
        n++;
    }
    pthread_mutex_unlock(&state_lock);
    for (i = 1; i < n; i++) {
        struct relay_order t = out[i];

        for (j = i; j > 0 && out[j - 1].ratio < t.ratio; j--)
            out[j] = out[j - 1];
        out[j] = t;
    }
    return n;
}

/*
 * The drain buffer, one allocation for the life of the loop: big enough for
 * any message the module can queue (RELAY_DRAIN_BUF_SIZE), and freed on every
 * exit.
 */
static uint8_t *relay_alloc_drain(void)
{
    uint8_t *buf = malloc(RELAY_DRAIN_BUF_SIZE);

    if (!buf)
        fprintf(stderr, "Relay: cannot allocate a %u-byte drain buffer: %s\n",
                (unsigned)RELAY_DRAIN_BUF_SIZE, strerror(ENOMEM));
    return buf;
}

/* ---- start ---- */

static int cmd_start(void)
{
    struct pool_listen_req lreq;
    struct pool_session_list list;
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    struct relay_order order[RELAY_MAX_LINKS];
    /*
     * The drain buffer every receive below is issued into, sized for the
     * largest message the module can queue, and the forward buffer a
     * DELIVER is built in: a header and at most RELAY_BUF_SIZE of payload.
     */
    uint8_t *drain_buf = relay_alloc_drain();
    uint8_t fwd_buf[RELAY_HDR_SIZE + RELAY_BUF_SIZE];
    uint32_t got_len;
    uint64_t last_sync = 0, last_score = 0, last_accept = 0;
    pthread_t dialer;
    uint16_t uport;
    int idle = 1, lk, list_err = 0, err;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!drain_buf)
        return 1;

    /* Load, give the state an instance id, and write it at once, all under
     * the state file lock: an enroll running now then sees this daemon's
     * state and this daemon sees its enrollment. */
    lk = state_lock_file();
    if (lk < 0) {
        free(drain_buf);
        return 1;
    }
    load_state(0);
    pthread_mutex_lock(&state_lock);
    state.uptime_start = (uint64_t)time(NULL);
    peer_recount();
    update_score();
    err = save_state();
    pthread_mutex_unlock(&state_lock);
    state_unlock_file(lk);
    if (err) {
        free(drain_buf);
        return 1;
    }

    printf("=== POOL Relay Daemon ===\n");
    printf("Relay port %u; state %s; inbox %s\n", (unsigned)relay_port,
           state_path, inbox_dir);
    printf("Forwarding is hop by hop: every session is encrypted and\n"
           "authenticated, but this relay decrypts what it forwards.\n");
    printf("Sessions are served by the ratio this relay observed for their\n"
           "source (delivered here / forwarded for it), never by a peer's\n"
           "own report.\n\n");

    /* This daemon's own listener: it closes with the daemon's /dev/pool
     * file, so the relay port is served exactly as long as the daemon runs */
    memset(&lreq, 0, sizeof(lreq));
    lreq.port = relay_port;
    lreq.flags = 0;
    if (pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN_EX, &lreq) < 0) {
        err = errno;
        fprintf(stderr, "Cannot start relay listener on port %u: %s\n",
                (unsigned)relay_port, strerror(err));
        if (err == EADDRINUSE)
            fprintf(stderr, "  Another listener holds port %u (the "
                            "Listeners line of /proc/pool/status). One an "
                            "older pool_relay made persists until 'poolctl "
                            "stop %u'.\n", (unsigned)relay_port,
                    (unsigned)relay_port);
#ifdef ENOKEY
        else if (err == ENOKEY)
            fprintf(stderr, "  No identity loaded: run 'poolctl identity "
                            "load'\n");
#endif
        free(drain_buf);
        return 1;
    }

    err = pthread_create(&dialer, NULL, relay_dialer, NULL);
    if (err) {
        fprintf(stderr, "Relay: cannot start the dialer thread: %s\n",
                strerror(err));
        uport = relay_port;
        pool_dev_ioctl(pool_fd, POOL_IOC_UNLISTEN, &uport);
        free(drain_buf);
        return 1;
    }
    pthread_detach(dialer);

    printf("Relay listening on POOL port %u\n", (unsigned)relay_port);
    printf("Current generosity score: %.2f\n", state.my_generosity_score);
    printf("Total relayed: %llu MB\n\n",
           (unsigned long long)(state.total_bytes_relayed / (1024 * 1024)));

    while (running) {
        uint64_t now = (uint64_t)time(NULL), now_ms = relay_now_ms();
        unsigned work = 0;
        int n, k;

        /* Take what the listener accepted. When idle, the wait for a new
         * session is also the loop's sleep. */
        if (idle || now_ms - last_accept >= 50) {
            relay_accept_all(idle ? 100 : 1);
            last_accept = relay_now_ms();
        }

        memset(&list, 0, sizeof(list));
        list.max_sessions = POOL_MAX_SESSIONS;
        list.info_ptr = (uint64_t)(uintptr_t)infos;
        list.info_size = (uint32_t)sizeof(infos[0]);
        if (pool_dev_ioctl(pool_fd, POOL_IOC_SESSIONS, &list) < 0) {
            if (errno != list_err)
                fprintf(stderr, "Relay: POOL_IOC_SESSIONS: %s\n",
                        strerror(errno));
            list_err = errno;
            usleep(100000);
            continue;
        }
        list_err = 0;
        /* infos[] holds POOL_MAX_SESSIONS: bound the count independently */
        if (list.count > POOL_MAX_SESSIONS)
            list.count = POOL_MAX_SESSIONS;
        relay_reconcile(infos, list.count, now);

        /* Sessions this daemon dialed: ENROLL, and an answer in time */
        for (k = 0; k < RELAY_MAX_LINKS; k++) {
            struct relay_link *l = &links[k];

            if (!l->used || l->role != POOL_ROLE_INITIATOR || l->hello ||
                l->closing)
                continue;
            if (!l->hello_sent)
                relay_send_hello(l);
            if (now - l->since > RELAY_HELLO_MAX_S)
                link_fail_dial(l, "no answer to its ENROLL");
        }

        /*
         * Serve. Sessions are taken in descending order of their source's
         * observed ratio, each for at most its budget of messages this pass;
         * a session whose last FORWARD is still waiting for its destination
         * is not read until that DELIVER has gone or been given up.
         */
        n = relay_order_links(order);
        for (k = 0; k < n && running; k++) {
            struct relay_link *l = &links[order[k].link];
            unsigned budget = relay_budget(order[k].ratio), served;

            if (!l->used)
                continue;
            if (l->pend_active) {
                if (relay_flush(l, now) > 0)
                    work++;
                if (l->pend_active)
                    continue;
            }
            for (served = 0; served < budget && l->used && !l->pend_active;
                 served++) {
                struct pool_recv_req rreq;
                struct pool_send_req sreq;
                struct relay_msg msg;
                struct relay_link *dest;
                uint32_t out_len;

                /* One whole message per receive, never waiting: the module
                 * answers EAGAIN when the session has nothing queued */
                memset(&rreq, 0, sizeof(rreq));
                rreq.session_idx = l->idx;
                rreq.channel = RELAY_CHANNEL;
                rreq.flags = POOL_SEND_NONBLOCK;
                rreq.len = RELAY_DRAIN_BUF_SIZE;
                rreq.data_ptr = (uint64_t)(uintptr_t)drain_buf;
                if (pool_dev_ioctl(pool_fd, POOL_IOC_RECV, &rreq) < 0) {
                    /* A buffer of RELAY_DRAIN_BUF_SIZE holds any message the
                     * module queues, so EMSGSIZE is a guard, said rather
                     * than looped on; anything but EAGAIN is a session that
                     * is ending, which the next reconcile drops. */
                    if (errno == EMSGSIZE)
                        fprintf(stderr, "Relay: session %u has a message "
                                        "larger than the %u-byte drain "
                                        "buffer\n", l->idx,
                                (unsigned)RELAY_DRAIN_BUF_SIZE);
                    break;
                }
                /* the length is what the module wrote back, bounded by the
                 * buffer before anything indexes it */
                got_len = rreq.len;
                if (got_len > RELAY_DRAIN_BUF_SIZE)
                    got_len = RELAY_DRAIN_BUF_SIZE;
                work++;
                if (got_len < RELAY_HDR_SIZE) {
                    fprintf(stderr, "Relay: a %u-byte message on session %u is "
                                    "shorter than the %u-byte header — "
                                    "dropped\n", got_len, l->idx,
                            (unsigned)RELAY_HDR_SIZE);
                    continue;
                }
                /* Every field is the sender's to set: none is used as a
                 * length without being checked against got_len. */
                memcpy(&msg, drain_buf, sizeof(msg));

                switch (msg.type) {
                case RELAY_MSG_FORWARD:
                    out_len = relay_on_forward(l, &msg,
                                               drain_buf + RELAY_HDR_SIZE,
                                               got_len - RELAY_HDR_SIZE,
                                               fwd_buf, (uint32_t)sizeof(fwd_buf),
                                               &dest);
                    if (!out_len)
                        break;
                    /* The DELIVER goes to the destination's peering session
                     * without waiting; a destination with no credit holds it
                     * with its source until it has */
                    memset(&sreq, 0, sizeof(sreq));
                    sreq.session_idx = dest->idx;
                    sreq.channel = RELAY_CHANNEL;
                    sreq.flags = POOL_SEND_NONBLOCK;
                    sreq.len = out_len;
                    sreq.data_ptr = (uint64_t)(uintptr_t)fwd_buf;
                    if (pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq) >= 0) {
                        relay_credit_forward(l, out_len - RELAY_HDR_SIZE);
                    } else if (errno == EAGAIN) {
                        if (relay_park(l, dest, fwd_buf, out_len) < 0)
                            relay_refuse(l, RELAY_ST_FAILED,
                                         "out of memory holding a delivery");
                    } else {
                        relay_refuse(l, RELAY_ST_FAILED, strerror(errno));
                    }
                    break;
                case RELAY_MSG_DELIVER:
                    relay_on_deliver(l, &msg, drain_buf + RELAY_HDR_SIZE,
                                     got_len - RELAY_HDR_SIZE);
                    break;
                case RELAY_MSG_ENROLL:
                    relay_on_enroll(l, &msg);
                    break;
                case RELAY_MSG_ACK:
                    relay_on_ack(l, &msg);
                    break;
                case RELAY_MSG_SCORE:
                    relay_on_score(l, &msg);
                    break;
                case RELAY_MSG_DONE:
                    relay_on_done(l);
                    break;
                default:
                    fprintf(stderr, "Relay: message type 0x%02x on session %u "
                                    "is not a relay message — dropped\n",
                            (unsigned)msg.type, l->idx);
                    break;
                }
            }
        }

        /* What enroll recorded: merged, and the dialer takes it from there */
        if (now - last_sync >= RELAY_SYNC_EVERY_S) {
            relay_sync(0);
            last_sync = now;
        }

        /* Every 30 s: this relay's totals to each peer, and a save. The
         * comparison is unsigned, so a clock stepped backwards makes it due
         * rather than silent. */
        if (now - last_score >= RELAY_SCORE_EVERY_S) {
            last_score = now;
            for (k = 0; k < RELAY_MAX_LINKS; k++)
                if (links[k].used && links[k].hello && !links[k].closing)
                    relay_send_score(&links[k]);
            relay_sync(1);
        }

        idle = (work == 0);
    }

    relay_sync(1);
    free(drain_buf);
    /* its own listener: STOP would stop every service on the node */
    uport = relay_port;
    pool_dev_ioctl(pool_fd, POOL_IOC_UNLISTEN, &uport);
    printf("\nRelay stopped. State saved to %s.\n", state_path);
    return 0;
}

/* ---- status ---- */

static void print_seen(uint64_t then, uint64_t now)
{
    if (!then)
        printf("never");
    else if (now >= then)
        printf("%llu s ago", (unsigned long long)(now - then));
    else
        printf("at %llu (the clock is behind it)", (unsigned long long)then);
}

static int cmd_status(void)
{
    uint64_t now = (uint64_t)time(NULL);
    char hex[65], ip[INET6_ADDRSTRLEN];
    int r, i;

    setvbuf(stdout, NULL, _IOLBF, 0);
    r = load_state(0);
    update_score();

    printf("=== POOL Relay Status ===\n\n");
    printf("Relay port:           %u\n", (unsigned)relay_port);
    printf("State file:           %s%s\n", state_path,
           r == RELAY_LOAD_OK ? "" :
           r == RELAY_LOAD_NONE ? " (none yet: the ledger below is empty)" :
           " (not accepted, see above: the ledger below is empty)");
    printf("Generosity score:     %.2f (this relay's total relayed / total "
           "consumed; for the operator, it decides nothing)\n",
           state.my_generosity_score);
    printf("Total relayed:        %llu MB (%llu bytes forwarded for others)\n",
           (unsigned long long)(state.total_bytes_relayed / (1024 * 1024)),
           (unsigned long long)state.total_bytes_relayed);
    printf("Total consumed:       %llu MB (%llu bytes peer relays delivered "
           "here)\n",
           (unsigned long long)(state.total_bytes_consumed / (1024 * 1024)),
           (unsigned long long)state.total_bytes_consumed);
    printf("Sessions relayed:     %llu\n",
           (unsigned long long)state.total_sessions_relayed);
    printf("Active peers:         %u (in the peer table)\n",
           (unsigned)state.peer_count);
    printf("Inbox:                %s (at most %llu MiB per origin)\n\n",
           inbox_dir, (unsigned long long)(RELAY_INBOX_MAX >> 20));

    printf("Priority, from this relay's own observations only:\n");
    printf("  ratio = bytes a peer's relay delivered here / bytes this relay "
           "forwarded for it\n");
    printf("          (0/0 is 1.00, x/0 is 10.00, clamped to 0..10)\n");
    printf("  Each pass serves sessions in descending ratio order, taking up "
           "to %d messages\n", RELAY_BUDGET_HIGH);
    printf("  from a session at 1.00 or more, %d from 0.50 to 1.00, and %d "
           "below 0.50 or\n", RELAY_BUDGET_MID, RELAY_BUDGET_LOW);
    printf("  from a client that is no peer. Nobody gets 0. A peer's own "
           "report decides nothing.\n");
    printf("Forwarding is hop by hop: each session is encrypted and "
           "authenticated, but a relay\n");
    printf("decrypts what it forwards and could read or alter it.\n\n");

    if (state.peer_count == 0) {
        printf("No peers. Add one with: pool_relay enroll <host> --peer "
               "<address|any>\n");
        return 0;
    }
    printf("Peers:\n");
    for (i = 0; i < RELAY_MAX_PEERS; i++) {
        const struct relay_peer *p = &state.peers[i];
        double ratio;

        if (!p->active)
            continue;
        ratio = relay_peer_ratio(p);
        printf("  %s port %u\n", addr_hex(p->peer_addr, hex), (unsigned)p->port);
        printf("    host %s, %s\n", relay_peer_str(p->host_addr, ip),
               p->dial ? "enrolled here: this daemon dials it and stores its "
                         "deliveries" :
                         "it enrolled with this relay and dials it");
        printf("    observed: forwarded for it %llu bytes, it delivered here "
               "%llu bytes; ratio %.2f, %u message%s a pass\n",
               (unsigned long long)p->bytes_relayed_for,
               (unsigned long long)p->bytes_they_relayed, ratio,
               relay_budget(ratio), relay_budget(ratio) == 1 ? "" : "s");
        printf("    as the peer reports it: relayed %llu bytes, consumed %llu "
               "bytes (information only)\n",
               (unsigned long long)p->last_contributed,
               (unsigned long long)p->last_consumed);
        printf("    last seen ");
        print_seen(p->last_seen, now);
        printf("\n");
    }
    return 0;
}

/* ---- The client side: enroll and send ---- */

struct relay_opts {
    const char *peer;           /* --peer */
    uint16_t    port;           /* --port: the relay daemon to reach */
    uint16_t    dest_port;      /* --dest-port (send) */
    uint8_t     transport;      /* --tcp / --raw */
    const char *pos[3];
    int         npos;
};

static int relay_parse_opts(int argc, char **argv, int with_dest_port,
                            struct relay_opts *o)
{
    int i;

    memset(o, 0, sizeof(*o));
    o->port = RELAY_PORT;
    o->dest_port = RELAY_PORT;
    for (i = 2; i < argc; i++) {
        const char *a = argv[i];

        if (strcmp(a, "--peer") == 0 && i + 1 < argc) {
            o->peer = argv[++i];
        } else if (strcmp(a, "--port") == 0 && i + 1 < argc) {
            if (parse_port(argv[++i], &o->port) < 0)
                goto bad_port;
        } else if (with_dest_port && strcmp(a, "--dest-port") == 0 &&
                   i + 1 < argc) {
            if (parse_port(argv[++i], &o->dest_port) < 0)
                goto bad_port;
        } else if (strcmp(a, "--tcp") == 0 || strcmp(a, "--raw") == 0) {
            uint8_t t = a[2] == 't' ? POOL_CONNECT_TCP : POOL_CONNECT_RAW;

            if (o->transport && o->transport != t) {
                fprintf(stderr, "pool_relay: --tcp and --raw exclude each "
                                "other\n");
                return -1;
            }
            o->transport = t;
        } else if (a[0] == '-' && a[1] == '-') {
            fprintf(stderr, "pool_relay: unknown option or missing value: "
                            "%s\n", a);
            return -1;
        } else if (o->npos < 3) {
            o->pos[o->npos++] = a;
        } else {
            fprintf(stderr, "pool_relay: unexpected argument: %s\n", a);
            return -1;
        }
    }
    return 0;
bad_port:
    fprintf(stderr, "pool_relay: %s wants a port 1..65535, not \"%s\"\n",
            argv[i - 1], argv[i]);
    return -1;
}

/* --peer is how the command knows who it reached: the module refuses a
 * connect that names nobody (EDESTADDRREQ), and so does this. */
static int relay_need_peer(const struct relay_opts *o, const char *cmd)
{
    uint8_t a[POOL_ADDR_SIZE];

    if (!o->peer) {
        fprintf(stderr, "pool_relay %s: --peer <address|any> is required: the "
                        "relay must prove a POOL address, or \"any\" records "
                        "whichever it proves\n", cmd);
        return -1;
    }
    if (strcmp(o->peer, "any") != 0 && parse_pool_addr(o->peer, a) < 0) {
        fprintf(stderr, "pool_relay %s: --peer wants a POOL address (64 hex "
                        "digits, type 01 or 02) or \"any\", not \"%s\"\n",
                cmd, o->peer);
        return -1;
    }
    return 0;
}

static int relay_resolve(const char *host, uint8_t addr[16], uint8_t *family)
{
    struct addrinfo hints, *res = NULL;
    int rc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0 || !res) {
        fprintf(stderr, "Cannot resolve %s: %s\n", host,
                rc ? gai_strerror(rc) : "no address");
        return -1;
    }
    memset(addr, 0, 16);
    if (res->ai_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)res->ai_addr;
        memcpy(addr, &s6->sin6_addr, 16);
        *family = AF_INET6;
    } else if (res->ai_family == AF_INET) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)res->ai_addr;
        pool_ipv4_to_mapped(ntohl(s4->sin_addr.s_addr), addr);
        *family = AF_INET;
    } else {
        freeaddrinfo(res);
        fprintf(stderr, "Cannot resolve %s: no IPv4 or IPv6 address\n", host);
        return -1;
    }
    freeaddrinfo(res);
    return 0;
}

/*
 * A session from this command to the relay daemon at host, o->port, which
 * must prove o->peer ("any": whatever it proves, read back afterwards). The
 * session is subscribed on RELAY_CHANNEL so the relay can answer. Returns the
 * session index, with what the relay proved in proven; -1, said on stderr.
 */
static int relay_client_open(const char *host, const struct relay_opts *o,
                             uint8_t proven[POOL_ADDR_SIZE],
                             struct pool_connect_req *creq)
{
    struct pool_session_info infos[POOL_MAX_SESSIONS];
    struct pool_session_list list;
    uint32_t i;
    int ret;

    memset(creq, 0, sizeof(*creq));
    if (strcmp(o->peer, "any") == 0)
        creq->flags |= POOL_CONNECT_ANY_PEER;
    else if (parse_pool_addr(o->peer, creq->expect_addr) < 0)
        return -1;          /* relay_need_peer() said why */
    if (relay_resolve(host, creq->peer_addr, &creq->addr_family) < 0)
        return -1;
    creq->peer_port = o->port;
    creq->flags |= o->transport;

    ret = pool_dev_ioctl(pool_fd, POOL_IOC_CONNECT, creq);
    if (ret < 0) {
        int err = errno;

        if (err == EACCES)
            fprintf(stderr, "The relay at %s port %u did not prove %s: "
                            "refused (EACCES)\n", host, (unsigned)o->port,
                    o->peer);
        else if (err == EINVAL && !(creq->flags & POOL_CONNECT_ANY_PEER))
            fprintf(stderr, "The module refused the connect as invalid "
                            "(EINVAL); the usual cause is a --peer that is "
                            "not a well-formed POOL address (its last 4 "
                            "bytes are a CRC-32 of the rest): %s\n", o->peer);
        else
            fprintf(stderr, "Cannot connect to the relay at %s port %u: %s\n",
                    host, (unsigned)o->port, strerror(err));
        return -1;
    }

    memset(&list, 0, sizeof(list));
    list.max_sessions = POOL_MAX_SESSIONS;
    list.info_ptr = (uint64_t)(uintptr_t)infos;
    list.info_size = (uint32_t)sizeof(infos[0]);
    if (pool_dev_ioctl(pool_fd, POOL_IOC_SESSIONS, &list) < 0) {
        fprintf(stderr, "Cannot list sessions: %s\n", strerror(errno));
        relay_close_session((uint32_t)ret);
        return -1;
    }
    if (list.count > POOL_MAX_SESSIONS)
        list.count = POOL_MAX_SESSIONS;
    for (i = 0; i < list.count; i++)
        if (infos[i].index == (uint32_t)ret && infos[i].owned &&
            infos[i].role == POOL_ROLE_INITIATOR)
            break;
    if (i == list.count || !relay_session_live(&infos[i]) ||
        !pool_addr_typed(infos[i].peer_node_addr)) {
        fprintf(stderr, "Session %d to %s is not established\n", ret, host);
        relay_close_session((uint32_t)ret);
        return -1;
    }
    memcpy(proven, infos[i].peer_node_addr, POOL_ADDR_SIZE);
    if (relay_subscribe((uint32_t)ret) < 0) {
        fprintf(stderr, "Cannot subscribe the relay channel on session %d: "
                        "%s\n", ret, strerror(errno));
        relay_close_session((uint32_t)ret);
        return -1;
    }
    return ret;
}

/* One message, waiting for credit as POOL_IOC_SEND does (up to its own
 * limit), RELAY_ENROLL_TRIES times. Returns 0 or the errno. */
#define RELAY_ENROLL_TRIES    3
#define RELAY_ENROLL_RETRY_US 500000

static int relay_client_send(uint32_t idx, const void *buf, uint32_t len)
{
    struct pool_send_req sreq;
    int tries;

    memset(&sreq, 0, sizeof(sreq));
    sreq.session_idx = idx;
    sreq.channel = RELAY_CHANNEL;
    sreq.len = len;
    sreq.data_ptr = (uint64_t)(uintptr_t)buf;
    for (tries = 0; tries < RELAY_ENROLL_TRIES; tries++) {
        if (pool_dev_ioctl(pool_fd, POOL_IOC_SEND, &sreq) >= 0)
            return 0;
        if (errno != ETIMEDOUT)
            return errno;
        usleep(RELAY_ENROLL_RETRY_US);
    }
    return ETIMEDOUT;
}

/*
 * The next ACK on the session, answering 'what'; an ACK answering a FORWARD
 * (a refusal) is reported in *refusal and waiting goes on. Waits up to
 * wait_ms (0: only what is already queued). Returns 1 with *ack filled, 0 on
 * timeout, -1 when the session failed.
 */
static int relay_client_ack(uint32_t idx, uint8_t what, unsigned wait_ms,
                            struct relay_msg *ack, struct relay_msg *refusal,
                            int *refused)
{
    uint8_t buf[RELAY_HDR_SIZE + RELAY_BUF_SIZE];
    uint64_t end = relay_now_ms() + wait_ms;

    for (;;) {
        struct pool_recv_req rreq;
        uint64_t now = relay_now_ms();
        unsigned left = end > now ? (unsigned)(end - now) : 0;

        memset(&rreq, 0, sizeof(rreq));
        rreq.session_idx = idx;
        rreq.channel = RELAY_CHANNEL;
        if (left == 0) {
            rreq.flags = POOL_SEND_NONBLOCK;
        } else {
            rreq.timeout_ms = (uint16_t)(left > 1000 ? 1000 : left);
        }
        rreq.len = sizeof(buf);
        rreq.data_ptr = (uint64_t)(uintptr_t)buf;
        if (pool_dev_ioctl(pool_fd, POOL_IOC_RECV, &rreq) < 0) {
            if (errno != EAGAIN && errno != ETIMEDOUT && errno != EINTR) {
                fprintf(stderr, "Session %u: %s\n", idx, strerror(errno));
                return -1;
            }
            if (left == 0)
                return 0;
            continue;
        }
        if (rreq.len < RELAY_HDR_SIZE)
            continue;
        memcpy(ack, buf, sizeof(*ack));
        if (ack->type != RELAY_MSG_ACK)
            continue;   /* a SCORE or anything else is not this command's */
        if (ack->flags == RELAY_MSG_FORWARD && what != RELAY_MSG_FORWARD) {
            *refusal = *ack;
            *refused = 1;
            continue;
        }
        if (ack->flags == what)
            return 1;
    }
}

static const char *relay_status_str(uint16_t st)
{
    switch (st) {
    case RELAY_ST_OK:        return "ok";
    case RELAY_ST_NO_ROUTE:  return "no peered relay with a live session for "
                                    "that address and port";
    case RELAY_ST_TOO_LARGE: return "a FORWARD over the size limit";
    case RELAY_ST_FAILED:    return "the destination did not take a delivery "
                                    "in time";
    case RELAY_ST_SELF:      return "that relay is this relay itself";
    case RELAY_ST_FULL:      return "its peer table is full";
    case RELAY_ST_BAD:       return "a malformed message";
    default:                 return "unknown status";
    }
}

/* This node's relay instance id, made (and saved) if its state has none. */
static int relay_local_instance(uint8_t out[16])
{
    static const uint8_t zero[16];
    int lk = state_lock_file(), rc = 0;

    if (lk < 0)
        return -1;
    load_state(0);
    if (memcmp(state.instance_id, zero, sizeof(zero)) == 0) {
        if (relay_instance_ensure() < 0 || save_state() < 0)
            rc = -1;
    }
    memcpy(out, state.instance_id, 16);
    state_unlock_file(lk);
    return rc;
}

static int cmd_enroll(const struct relay_opts *o)
{
    const char *host = o->pos[0];
    struct pool_connect_req creq;
    struct relay_msg m, ack, refusal;
    uint8_t proven[POOL_ADDR_SIZE], instance[16];
    char hex[65];
    int idx, r, refused = 0, lk, slot;

    if (relay_local_instance(instance) < 0)
        return 1;
    idx = relay_client_open(host, o, proven, &creq);
    if (idx < 0)
        return 1;
    if (proven[0] != POOL_ADDR_TYPE_NODE) {
        fprintf(stderr, "The relay at %s proved %s, which is not a node "
                        "identity: a peer must prove the same address every "
                        "time\n", host, addr_hex(proven, hex));
        relay_close_session((uint32_t)idx);
        return 1;
    }
    printf("Connected to the relay at %s port %u, which proved %s (session "
           "%d)\n", host, (unsigned)o->port, addr_hex(proven, hex), idx);

    relay_msg_init(&m, RELAY_MSG_ENROLL);
    m.port = relay_le16(relay_port);
    memcpy(m.instance, instance, 16);
    r = relay_client_send((uint32_t)idx, &m, sizeof(m));
    if (r) {
        fprintf(stderr, "Cannot send the enrollment: %s\n", strerror(r));
        relay_close_session((uint32_t)idx);
        return 1;
    }
    r = relay_client_ack((uint32_t)idx, RELAY_MSG_ENROLL, 10000, &ack,
                         &refusal, &refused);
    relay_close_session((uint32_t)idx);
    if (r <= 0) {
        fprintf(stderr, "The relay at %s did not answer the enrollment%s\n",
                host, r == 0 ? " within 10 s (is pool_relay start running "
                               "there?)" : "");
        return 1;
    }
    if (relay_le16(ack.status) != RELAY_ST_OK ||
        memcmp(ack.instance, instance, 16) == 0) {
        fprintf(stderr, "The relay at %s refused the enrollment: %s\n", host,
                memcmp(ack.instance, instance, 16) == 0 ?
                relay_status_str(RELAY_ST_SELF) :
                relay_status_str(relay_le16(ack.status)));
        return 1;
    }
    if (relay_le16(ack.port) != o->port) {
        fprintf(stderr, "The relay at %s port %u says it is port %u — not "
                        "recorded\n", host, (unsigned)o->port,
                (unsigned)relay_le16(ack.port));
        return 1;
    }

    /* Recorded under the state file lock; the running daemon merges it
     * within RELAY_SYNC_EVERY_S and dials the peer from then on */
    lk = state_lock_file();
    if (lk < 0)
        return 1;
    load_state(0);
    slot = peer_find(proven, o->port);
    if (slot < 0)
        slot = peer_add(proven, o->port);
    if (slot < 0) {
        state_unlock_file(lk);
        return 1;
    }
    memcpy(state.peers[slot].host_addr, creq.peer_addr, 16);
    state.peers[slot].addr_family = creq.addr_family;
    state.peers[slot].connect_flags = o->transport;
    state.peers[slot].dial = 1;
    state.peers[slot].enrolled_at = (uint64_t)time(NULL);
    state.peers[slot].last_seen = (uint64_t)time(NULL);
    peer_recount();
    update_score();
    r = save_state();
    state_unlock_file(lk);
    if (r)
        return 1;

    printf("Enrolled with relay %s port %u at %s\n", addr_hex(proven, hex),
           (unsigned)o->port, host);
    printf("  Recorded in %s; the relay daemon on port %u dials it and stores "
           "what it delivers\n", state_path, (unsigned)relay_port);
    return 0;
}

static int cmd_send(const struct relay_opts *o)
{
    const char *host = o->pos[0], *path = o->pos[2];
    struct pool_connect_req creq;
    struct relay_msg ack, refusal;
    uint8_t dest[POOL_ADDR_SIZE], proven[POOL_ADDR_SIZE];
    uint8_t buf[RELAY_HDR_SIZE + RELAY_BUF_SIZE];
    uint64_t sent = 0, msgs = 0, fwd;
    char hex[65], dhex[65];
    int idx, r, refused = 0, failed = 0, fd;

    if (parse_pool_addr(o->pos[1], dest) < 0) {
        fprintf(stderr, "pool_relay send: the destination must be a POOL "
                        "address (64 hex digits, type 01 or 02), not \"%s\"\n",
                o->pos[1]);
        return 2;
    }
    fd = open(path, O_RDONLY | POOL_OPEN_BINARY);
    if (fd < 0) {
        fprintf(stderr, "Cannot open %s: %s\n", path, strerror(errno));
        return 1;
    }
    idx = relay_client_open(host, o, proven, &creq);
    if (idx < 0) {
        close(fd);
        return 1;
    }
    printf("Connected to the relay at %s port %u, which proved %s (session "
           "%d)\n", host, (unsigned)o->port, addr_hex(proven, hex), idx);

    for (;;) {
        struct relay_msg m;
        ssize_t n = read(fd, buf + RELAY_HDR_SIZE, RELAY_BUF_SIZE);

        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            fprintf(stderr, "Cannot read %s: %s\n", path, strerror(errno));
            failed = 1;
            break;
        }
        if (n == 0)
            break;
        relay_msg_init(&m, RELAY_MSG_FORWARD);
        m.port = relay_le16(o->dest_port);
        m.data_len = relay_le16((uint16_t)n);
        memcpy(m.addr, dest, POOL_ADDR_SIZE);
        memcpy(buf, &m, RELAY_HDR_SIZE);
        r = relay_client_send((uint32_t)idx, buf, RELAY_HDR_SIZE + (uint32_t)n);
        if (r) {
            fprintf(stderr, "Cannot send to the relay after %llu bytes: %s\n",
                    (unsigned long long)sent, strerror(r));
            failed = 1;
            break;
        }
        sent += (uint64_t)n;
        msgs++;
        /* a refusal comes at most once, early: stop rather than send on */
        if ((msgs & 15) == 0 &&
            relay_client_ack((uint32_t)idx, RELAY_MSG_FORWARD, 0, &refusal,
                             &refusal, &refused) == 1) {
            refused = 1;
            break;
        }
    }
    close(fd);
    if (refused) {
        fprintf(stderr, "The relay refused a FORWARD: %s\n",
                relay_status_str(relay_le16(refusal.status)));
        failed = 1;
    }
    if (failed) {
        relay_close_session((uint32_t)idx);
        printf("Sent %llu bytes in %llu messages before stopping\n",
               (unsigned long long)sent, (unsigned long long)msgs);
        return 1;
    }
    if (msgs == 0) {
        relay_close_session((uint32_t)idx);
        fprintf(stderr, "%s is empty: nothing to send\n", path);
        return 1;
    }

    {
        struct relay_msg done;

        relay_msg_init(&done, RELAY_MSG_DONE);
        r = relay_client_send((uint32_t)idx, &done, sizeof(done));
    }
    if (r == 0)
        r = relay_client_ack((uint32_t)idx, RELAY_MSG_DONE, 30000, &ack,
                             &refusal, &refused) == 1 ? 0 : ETIMEDOUT;
    relay_close_session((uint32_t)idx);
    printf("Sent %llu bytes in %llu FORWARD messages for %s port %u\n",
           (unsigned long long)sent, (unsigned long long)msgs,
           addr_hex(dest, dhex), (unsigned)o->dest_port);
    if (r) {
        fprintf(stderr, "The relay did not confirm what it forwarded (%s)\n",
                strerror(r));
        return 1;
    }
    fwd = relay_le64(ack.count1);
    printf("The relay forwarded %llu bytes and refused %llu messages%s%s\n",
           (unsigned long long)fwd, (unsigned long long)relay_le64(ack.count2),
           relay_le16(ack.status) == RELAY_ST_OK ? "" : ": ",
           relay_le16(ack.status) == RELAY_ST_OK ? "" :
           relay_status_str(relay_le16(ack.status)));
    if (fwd != sent || relay_le64(ack.count2) != 0)
        return 1;
    printf("Whether the destination stored it shows in its log and its "
           "pool_relay inbox.\n");
    return 0;
}

/* ---- inbox ---- */

static int cmd_inbox(int argc, char **argv)
{
    uint8_t origin[POOL_ADDR_SIZE];
    char path[sizeof(inbox_dir) + 80], buf[8192];
    uint64_t copied = 0;
    int in, out, rc = 0;

    if (argc <= 2) {
        struct dirent *e;
        unsigned n = 0;
        DIR *d = opendir(inbox_dir);

        if (!d) {
            if (errno == ENOENT) {
                printf("No deliveries yet (%s does not exist)\n", inbox_dir);
                return 0;
            }
            fprintf(stderr, "Cannot read %s: %s\n", inbox_dir, strerror(errno));
            return 1;
        }
        printf("Inbox %s (relay port %u), at most %llu MiB per origin:\n",
               inbox_dir, (unsigned)relay_port,
               (unsigned long long)(RELAY_INBOX_MAX >> 20));
        while ((e = readdir(d)) != NULL) {
            struct stat st;

            if (parse_pool_addr(e->d_name, origin) < 0 ||
                inbox_path(origin, path, sizeof(path)) < 0 ||
                stat(path, &st) != 0)
                continue;
            printf("  %s  %llu bytes%s\n", e->d_name,
                   (unsigned long long)st.st_size,
                   (uint64_t)st.st_size >= RELAY_INBOX_MAX ?
                   " (full: further deliveries are refused)" : "");
            n++;
        }
        closedir(d);
        if (!n)
            printf("  (empty)\n");
        printf("Each file is what peer relays delivered from that origin, in "
               "arrival order; the origin\nis the address the delivering "
               "relay says its sender proved to it.\n");
        return 0;
    }

    if (parse_pool_addr(argv[2], origin) < 0 ||
        inbox_path(origin, path, sizeof(path)) < 0) {
        fprintf(stderr, "pool_relay inbox: the origin must be a POOL address "
                        "(64 hex digits, type 01 or 02), not \"%s\"\n", argv[2]);
        return 2;
    }
    in = open(path, O_RDONLY | POOL_OPEN_BINARY);
    if (in < 0) {
        fprintf(stderr, "Nothing from %s: %s\n", argv[2], strerror(errno));
        return 1;
    }
    if (argc >= 4) {
        /* a new file only: an existing one is never overwritten */
        out = pool_open_private(argv[3], O_WRONLY | O_CREAT | O_EXCL |
                                POOL_OPEN_BINARY, 0600);
        if (out < 0) {
            fprintf(stderr, "Cannot create %s: %s\n", argv[3], strerror(errno));
            close(in);
            return 1;
        }
    } else {
        out = 1;
#ifdef _WIN32
        _setmode(out, _O_BINARY);
#endif
    }
    for (;;) {
        ssize_t n = read(in, buf, sizeof(buf)), off = 0;

        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            fprintf(stderr, "Cannot read %s: %s\n", path, strerror(errno));
            rc = 1;
            break;
        }
        if (n == 0)
            break;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));

            if (w < 0 && errno == EINTR)
                continue;
            if (w <= 0) {
                fprintf(stderr, "Cannot write %s: %s\n",
                        argc >= 4 ? argv[3] : "standard output",
                        strerror(errno));
                rc = 1;
                break;
            }
            off += w;
            copied += (uint64_t)w;
        }
        if (rc)
            break;
    }
    close(in);
    if (argc >= 4 && close(out) != 0 && !rc) {
        fprintf(stderr, "Cannot write %s: %s\n", argv[3], strerror(errno));
        rc = 1;
    }
    if (argc >= 4)
        fprintf(stderr, "%s %llu bytes from %s to %s\n",
                rc ? "Copied only" : "Copied", (unsigned long long)copied,
                path, argv[3]);
    return rc;
}

static void usage(void)
{
    fprintf(stderr,
        "pool_relay - POOL relay daemon: hop-by-hop forwarding with a\n"
        "reciprocity ledger kept from what this relay observes itself\n\n"
        "Commands:\n"
        "  pool_relay start\n"
        "      Serve this node's relay port: forward clients' FORWARDs to\n"
        "      peered relays as DELIVERs, store DELIVERs from relays enrolled\n"
        "      here in the inbox, keep a session up to each of them\n"
        "  pool_relay status\n"
        "      The ledger and peers, from the state file\n"
        "  pool_relay enroll <host> --peer <address|any> [--port N] [--tcp|--raw]\n"
        "      Peer with the relay daemon at host, relay port N (9254), once\n"
        "      it proves <address> (any: record the address it proves); the\n"
        "      daemon on this node then dials it and stores its deliveries\n"
        "  pool_relay send <relay-host> <dest-address> <file> --peer <address|any>\n"
        "                  [--port N] [--dest-port N] [--tcp|--raw]\n"
        "      Send file through the relay at relay-host (port N, 9254) to\n"
        "      the relay daemon with POOL address dest-address on its relay\n"
        "      port (--dest-port, 9254), %d bytes a message; exit 0 only if\n"
        "      the relay forwarded every byte\n"
        "  pool_relay inbox [<origin-address> [<out-file>]]\n"
        "      List what peer relays delivered here, or copy one origin's\n"
        "      data to standard output or to a new file\n\n"
        "This node's relay port is 9254, or POOL_RELAY_PORT; a daemon on another\n"
        "port has its own state file (relay_state.<port>.dat) and inbox.\n"
        "Addresses are POOL addresses, 64 hex digits; peers are told apart by\n"
        "the address their session proved and their relay port.\n\n"
        "Priority: each pass serves sessions by the ratio this relay observed\n"
        "for their source (bytes its relay delivered here / bytes forwarded for\n"
        "it): %d messages a pass at 1.0 or more, %d from 0.5, %d below 0.5 or\n"
        "for a client that is no peer. A peer's SCORE report decides nothing.\n\n"
        "Forwarding is hop by hop: each POOL session is encrypted and\n"
        "authenticated, but a relay decrypts what it forwards and could read,\n"
        "alter or misattribute it. Encrypt and sign end to end yourself.\n"
        "Inbox files are capped at %llu MiB per origin; further deliveries are\n"
        "refused and logged.\n",
        RELAY_BUF_SIZE, RELAY_BUDGET_HIGH, RELAY_BUDGET_MID, RELAY_BUDGET_LOW,
        (unsigned long long)(RELAY_INBOX_MAX >> 20));
}

int main(int argc, char **argv)
{
    struct relay_opts o;
    int rc;

    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);   /* inbox into a closed pipe: an error, not death */
#endif

    if (argc < 2) { usage(); return 2; }

    /* T8/RT-U05: the score is the operator's incentive and the counters are
     * its evidence, so refuse to run on a binary that is not the one that was
     * attested. argv[0] locates the sidecar pin (pool_relay.sha256); the
     * executable is hashed through /proc/self/exe. */
    if (pool_integrity_selfcheck_ex("pool_relay", argv[0]) < 0)
        return 1;
    if (relay_paths_init() < 0)
        return 2;

    /*
     * status and inbox read only this node's files, so they run where
     * /dev/pool is absent — a monitoring job on a host whose module is not
     * loaded still gets the ledger. Every other command drives the module
     * and is refused below without it.
     */
    if (strcmp(argv[1], "status") == 0)
        return cmd_status();
    if (strcmp(argv[1], "inbox") == 0)
        return cmd_inbox(argc, argv);

    if (strcmp(argv[1], "enroll") == 0 || strcmp(argv[1], "send") == 0) {
        int is_send = argv[1][0] == 's';

        if (relay_parse_opts(argc, argv, is_send, &o) < 0 ||
            o.npos != (is_send ? 3 : 1)) {
            usage();
            return 2;
        }
        if (relay_need_peer(&o, argv[1]) < 0)
            return 2;
    } else if (strcmp(argv[1], "start") != 0 || argc != 2) {
        usage();
        return 2;
    }

    pool_fd = pool_dev_open();
    if (pool_fd < 0) {
        fprintf(stderr, "Cannot open /dev/pool. Load the POOL module first.\n");
        return 1;
    }

    if (strcmp(argv[1], "start") == 0)
        rc = cmd_start();
    else if (strcmp(argv[1], "enroll") == 0)
        rc = cmd_enroll(&o);
    else
        rc = cmd_send(&o);
    pool_dev_close(pool_fd);
    return rc;
}
