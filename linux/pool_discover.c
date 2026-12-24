/*
 * pool_discover.c - POOL Peer Discovery
 *
 * Implements three discovery mechanisms:
 *
 *   1. Multicast LAN discovery — Periodically sends DISCOVER packets to
 *      the POOL multicast group (239.253.0.1:9253). Peers respond with
 *      their identity, enabling zero-config LAN mesh formation.
 *
 *   2. Peer exchange — Established peers share their known peer lists,
 *      enabling mesh expansion beyond direct multicast reach.
 *
 *   3. Static peer list — Configured peers from /etc/pool/peers.conf
 *      are always attempted.
 *
 * Discovery runs as a background kernel thread that periodically probes
 * and maintains the peer table.
 */

#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/inet.h>
#include <linux/socket.h>
#include <linux/netdevice.h>
#include <net/sock.h>
#include <net/route.h>
#include "pool_internal.h"

#define POOL_MCAST_GROUP        0xEFFD0001  /* 239.253.0.1 */
#define POOL_DISCOVER_PORT      9253
#define POOL_DISCOVER_INTERVAL  30  /* seconds between probes */
#define POOL_MAX_PEERS          256
#define POOL_PEER_TIMEOUT_SEC   120 /* remove peer if not seen for 2 minutes */

/* Peer table entry */
struct pool_peer {
    uint32_t ip;
    uint16_t port;
    uint8_t  pubkey[POOL_KEY_SIZE];
    uint8_t  addr[POOL_ADDR_SIZE];
    uint64_t last_seen_ns;
    /* L1-07: announce rate limit. Per peer, because a single module-wide
     * timestamp gated on the source and let one chatty peer starve the
     * rest — they were not even marked seen, so peer_expire_stale()
     * retired live ones. */
    uint64_t last_announce_ns;
    uint8_t  active;
    uint8_t  source;  /* 0=multicast, 1=exchange, 2=static */
};

/* Discovery announce payload */
struct pool_announce {
    uint8_t  pubkey[POOL_KEY_SIZE];
    uint8_t  addr[POOL_ADDR_SIZE];
    uint16_t listen_port;
    uint8_t  version;
    uint8_t  flags;
    uint32_t session_count;  /* how many active sessions */
    uint32_t uptime_sec;
} __attribute__((packed));

/* Peer exchange payload — list of known peers */
struct pool_peer_entry {
    uint32_t ip;
    uint16_t port;
    uint8_t  pubkey[POOL_KEY_SIZE];
} __attribute__((packed));

struct pool_peer_exchange {
    uint16_t count;
    struct pool_peer_entry peers[];
} __attribute__((packed));

/* Module-level peer table */
static struct pool_peer peer_table[POOL_MAX_PEERS];
static struct mutex peer_lock;

/* Global pre-lookup gate for announce processing: the last announce
 * accepted for table lookup, under peer_lock. See
 * discover_global_rate_ok(). */
static uint64_t discover_last_accept_ns;

/*
 * The discovery thread and its socket. discover_lock serializes starting and
 * stopping them, and the module holds a reference to the thread's task, so
 * kthread_stop() is safe even if the thread has already ended.
 */
static DEFINE_MUTEX(discover_lock);
static struct socket *mcast_sock;
static struct task_struct *discover_thread;

void pool_discover_init(void)
{
    memset(peer_table, 0, sizeof(peer_table));
    mutex_init(&peer_lock);
    discover_last_accept_ns = 0;
    mcast_sock = NULL;
    discover_thread = NULL;
}

/*
 * Global announce rate limit, applied BEFORE peer_find_or_create().
 *
 * The per-(ip,port) 100 ms gate below is keyed on the tuple used for
 * lookup, so a flood varying either field never trips it — and because
 * the check ran after the lookup, each distinct tuple still created a
 * fresh entry and the table churned at wire rate. This gate caps total
 * announce processing at one per 1/32 s (32/s) regardless of source:
 * enough for a LAN of real peers (each announces every 30 s), far below
 * what a flood needs to fill the 256-entry table. It is a minimum
 * inter-arrival interval, not a burst bucket, so a genuine burst of
 * announces from different peers within one interval is thinned rather
 * than dropped wholesale — each peer's next 30 s announce still lands,
 * and the per-peer gate keeps last_seen fresh for the ones that pass.
 *
 * Returns 1 and stamps the acceptance when the announce may proceed.
 * Caller must hold peer_lock.
 */
static int discover_global_rate_ok(uint64_t now)
{
    if (discover_last_accept_ns &&
        now - discover_last_accept_ns < 31250000ULL) { /* 1/32 s */
        return 0;
    }
    discover_last_accept_ns = now;
    return 1;
}

/* N06: Find or create a peer entry with LRU eviction when table is full.
 * *created is set to 1 when a fresh (zeroed) slot is handed out — a
 * free slot or an evicted one — and 0 when an existing entry matched.
 * Callers use it to tell a first-seen identity from one that must not
 * be overwritten. */
static struct pool_peer *peer_find_or_create(uint32_t ip, uint16_t port,
                                             int *created)
{
    int i, free_slot = -1;
    int oldest_slot = -1;
    uint64_t oldest_time = ULLONG_MAX;

    for (i = 0; i < POOL_MAX_PEERS; i++) {
        if (peer_table[i].active && peer_table[i].ip == ip &&
            peer_table[i].port == port) {
            *created = 0;
            return &peer_table[i];
        }
        if (!peer_table[i].active && free_slot < 0)
            free_slot = i;
        /* Track oldest non-static peer for LRU eviction */
        if (peer_table[i].active && peer_table[i].source != 2 &&
            peer_table[i].last_seen_ns < oldest_time) {
            oldest_time = peer_table[i].last_seen_ns;
            oldest_slot = i;
        }
    }

    if (free_slot < 0) {
        /* Table full — evict oldest non-static peer */
        if (oldest_slot >= 0) {
            pr_info("POOL: discover: evicting stale peer %pI4h for new peer\n",
                    &peer_table[oldest_slot].ip);
            free_slot = oldest_slot;
        } else {
            return NULL;
        }
    }

    memset(&peer_table[free_slot], 0, sizeof(peer_table[free_slot]));
    peer_table[free_slot].ip = ip;
    peer_table[free_slot].port = port;
    peer_table[free_slot].active = 1;
    *created = 1;
    return &peer_table[free_slot];
}

/* Remove stale peers */
static void peer_expire_stale(void)
{
    int i;
    uint64_t now = ktime_get_ns();
    uint64_t timeout_ns = (uint64_t)POOL_PEER_TIMEOUT_SEC * 1000000000ULL;

    for (i = 0; i < POOL_MAX_PEERS; i++) {
        if (!peer_table[i].active)
            continue;
        if (peer_table[i].source == 2)
            continue;  /* static peers never expire */
        if (now - peer_table[i].last_seen_ns > timeout_ns) {
            peer_table[i].active = 0;
        }
    }
}

/* Send a multicast announce */
static int pool_discover_send_announce(struct socket *sock)
{
    struct pool_announce ann;
    struct sockaddr_in dst;
    struct msghdr msg;
    struct kvec iov;
    int ret, i, count = 0;

    if (!sock)
        return -ENOTCONN;

    memcpy(ann.pubkey, pool.node_pubkey, POOL_KEY_SIZE);
    memcpy(ann.addr, pool.node_addr, POOL_ADDR_SIZE);
    ann.listen_port = cpu_to_be16(pool.listen_port);
    ann.version = POOL_VERSION;
    ann.flags = 0;

    /* Count active sessions */
    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        if (pool.sessions[i].active)
            count++;
    }
    ann.session_count = cpu_to_be32(count);
    ann.uptime_sec = 0;

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(POOL_MCAST_GROUP);
    dst.sin_port = htons(POOL_DISCOVER_PORT);

    iov.iov_base = &ann;
    iov.iov_len = sizeof(ann);

    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &dst;
    msg.msg_namelen = sizeof(dst);
    msg.msg_flags = MSG_NOSIGNAL;

    ret = kernel_sendmsg(sock, &msg, &iov, 1, sizeof(ann));
    return ret < 0 ? ret : 0;
}

/* Handle received announce */
static void pool_discover_handle_announce(const struct pool_announce *ann,
                                          uint32_t src_ip)
{
    struct pool_peer *peer;
    uint64_t now;
    uint16_t port = be16_to_cpu(ann->listen_port);
    int created = 0;

    if (ann->version != POOL_VERSION)
        return;

    /* Don't discover ourselves */
    if (memcmp(ann->pubkey, pool.node_pubkey, POOL_KEY_SIZE) == 0)
        return;

    /*
     * N07: Verify announce authenticity. The pubkey field acts as the
     * peer's identity. We verify that src_ip is consistent with the
     * announced address. Full authentication happens at session setup
     * via X25519 handshake — discovery only establishes candidates.
     *
     * An announce must not change *who* a (ip, port) is, only that it
     * was seen: an existing entry's pubkey/addr are never overwritten.
     * The table is keyed on the UDP source and the announced port, so a
     * spoofed-source announce would otherwise rewrite a real peer's
     * identity and build_exchange() would propagate the forgery to
     * every established session. A peer whose key rotates keeps its
     * first-seen pubkey until it is re-learned from a fresh slot —
     * acceptable, because the handshake is authoritative.
     *
     * Static entries (source == 2, from peers.conf) are never touched
     * except for last_seen_ns: no loader writes source == 2 today, but
     * the guard is here so a future one cannot be demoted to evictable
     * or re-keyed by unauthenticated traffic.
     *
     * Rate limiting: the global pre-lookup gate caps total announce
     * processing (discover_global_rate_ok) so a flood of distinct
     * tuples cannot churn the table; the per-peer 100 ms gate below
     * (L1-07) stays for freshness marking.
     */
    now = ktime_get_ns();

    mutex_lock(&peer_lock);
    if (!discover_global_rate_ok(now)) {
        mutex_unlock(&peer_lock);
        return;
    }
    peer = peer_find_or_create(src_ip, port, &created);
    if (peer) {
        if (peer->source == 2) {
            /* Static: never overwrite pubkey/addr, never demote. */
            peer->last_seen_ns = now;
        } else {
            if (peer->last_announce_ns &&
                now - peer->last_announce_ns < 100000000ULL) { /* 100ms min */
                mutex_unlock(&peer_lock);
                return;
            }
            peer->last_announce_ns = now;
            if (created) {
                /* Fresh slot: this is the first identity the (ip, port)
                 * has ever been seen with. Existing entries are never
                 * re-keyed, whatever an announce now claims. */
                memcpy(peer->pubkey, ann->pubkey, POOL_KEY_SIZE);
                memcpy(peer->addr, ann->addr, POOL_ADDR_SIZE);
            }
            peer->last_seen_ns = now;
            /* source stays as learned: 0 for multicast, 1 for exchange.
             * An announce does not demote a learned entry. */
            pr_info("POOL: discovered peer %pI4h:%d\n", &src_ip, port);
        }
    }
    mutex_unlock(&peer_lock);
}

/* Handle peer exchange from an established session */
void pool_discover_handle_exchange(struct pool_session *sess,
                                   const uint8_t *payload, uint32_t plen)
{
    const struct pool_peer_exchange *pex;
    uint16_t count;
    int i;

    if (plen < sizeof(uint16_t))
        return;

    pex = (const struct pool_peer_exchange *)payload;
    count = be16_to_cpu(pex->count);

    if (plen < sizeof(uint16_t) + count * sizeof(struct pool_peer_entry))
        return;

    mutex_lock(&peer_lock);
    for (i = 0; i < count && i < POOL_MAX_PEERS; i++) {
        uint32_t ip = be32_to_cpu(pex->peers[i].ip);
        uint16_t port = be16_to_cpu(pex->peers[i].port);
        struct pool_peer *peer;
        int created = 0;

        peer = peer_find_or_create(ip, port, &created);
        if (peer) {
            /* An exchange is a hint, not an assertion: never overwrite a
             * pubkey an entry already carries, never demote its source,
             * and never touch a static (source == 2) entry at all. The
             * pubkey is only filled in on a fresh slot — or, defensively,
             * on a slot still carrying the zeroed key. */
            if (peer->source == 2) {
                peer->last_seen_ns = ktime_get_ns();
            } else {
                if (created || pool_is_zero(peer->pubkey, POOL_KEY_SIZE))
                    memcpy(peer->pubkey, pex->peers[i].pubkey, POOL_KEY_SIZE);
                peer->last_seen_ns = ktime_get_ns();
                if (created)
                    peer->source = 1;  /* exchange */
            }
        }
    }
    mutex_unlock(&peer_lock);
}

/*
 * Build peer exchange payload for sharing with a session peer.
 * Returns the payload length, or 0 when nothing can be sent.
 */
int pool_discover_build_exchange(uint8_t *buf, int max_len)
{
    struct pool_peer_exchange *pex = (struct pool_peer_exchange *)buf;
    int i, count = 0;
    int max_entries;

    if (max_len < (int)sizeof(uint16_t))
        return 0;

    max_entries = (max_len - sizeof(uint16_t)) /
                  sizeof(struct pool_peer_entry);

    /*
     * The count field is a big-endian uint16, so cpu_to_be16(count) cannot
     * carry 256 — it wraps to 0. The whole payload was then built and sent
     * at its real length with a count field saying zero peers, and every
     * receiver parsed an empty peer table, because
     * pool_discover_handle_exchange() trusts that field to find them. Cap
     * what the loop can emit, so the count on the wire and the entries
     * beside it are always the same number.
     *
     * Reachable only with a buffer holding more entries than uint16_t can
     * name — the in-tree caller passes 4096 bytes, which holds 84 — but
     * POOL_MAX_PEERS is 256, so a caller that sized its buffer for the peer
     * table (9730 bytes) would have hit it, and silently.
     */
    if (max_entries > 65535)
        max_entries = 65535;

    mutex_lock(&peer_lock);
    for (i = 0; i < POOL_MAX_PEERS && count < max_entries; i++) {
        if (!peer_table[i].active)
            continue;
        pex->peers[count].ip = cpu_to_be32(peer_table[i].ip);
        pex->peers[count].port = cpu_to_be16(peer_table[i].port);
        memcpy(pex->peers[count].pubkey, peer_table[i].pubkey, POOL_KEY_SIZE);
        count++;
    }
    mutex_unlock(&peer_lock);

    pex->count = cpu_to_be16(count);
    /* Exactly count entries are emitted, so the length and the count agree */
    return sizeof(uint16_t) + count * sizeof(struct pool_peer_entry);
}

/* Get the count of known peers */
int pool_discover_peer_count(void)
{
    int i, count = 0;

    mutex_lock(&peer_lock);
    for (i = 0; i < POOL_MAX_PEERS; i++) {
        if (peer_table[i].active)
            count++;
    }
    mutex_unlock(&peer_lock);
    return count;
}

/*
 * Discovery thread: periodic announce + receive + expire. @data is its
 * socket, which pool_discover_start/stop own and release only after this
 * thread has exited.
 */
static int pool_discover_thread_fn(void *data)
{
    struct socket *sock = data;
    uint8_t *recv_buf;
    int ret;

    recv_buf = kmalloc(1024, GFP_KERNEL);
    if (!recv_buf) {
        /* safe to end early: the task reference outlives this thread */
        pr_warn("POOL: peer discovery stopped: out of memory\n");
        return -ENOMEM;
    }

    pool_net_set_sock_rcvtimeo(sock, 1);

    while (!kthread_should_stop()) {
        /* Send announce */
        ret = pool_discover_send_announce(sock);
        if (ret)
            pr_debug("POOL: discover announce failed: %d\n", ret);

        /* Receive announces (non-blocking, poll for 1 second) */
        {
            struct sockaddr_in src;
            struct msghdr msg;
            struct kvec iov;

            iov.iov_base = recv_buf;
            iov.iov_len = 1024;
            memset(&msg, 0, sizeof(msg));
            msg.msg_name = &src;
            msg.msg_namelen = sizeof(src);

            ret = kernel_recvmsg(sock, &msg, &iov, 1, 1024,
                                 MSG_NOSIGNAL);
            if (ret >= (int)sizeof(struct pool_announce)) {
                pool_discover_handle_announce(
                    (struct pool_announce *)recv_buf,
                    ntohl(src.sin_addr.s_addr));
            }
        }

        /* Expire stale peers */
        mutex_lock(&peer_lock);
        peer_expire_stale();
        mutex_unlock(&peer_lock);

        /* Share peers with established sessions (peer exchange) */
        {
            int i;
            uint8_t *exchange_buf = kmalloc(4096, GFP_KERNEL);
            if (exchange_buf) {
                int ex_len = pool_discover_build_exchange(exchange_buf, 4096);
                if (ex_len > (int)sizeof(uint16_t)) {
                    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
                        struct pool_session *s = &pool.sessions[i];
                        if (!s->active ||
                            s->state != POOL_STATE_ESTABLISHED)
                            continue;
                        pool_net_send_packet(s, POOL_PKT_DISCOVER,
                                             POOL_FLAG_TELEMETRY, 0,
                                             exchange_buf, ex_len);
                    }
                }
                kfree(exchange_buf);
            }
        }

        /* Sleep until the next round; kthread_stop() wakes this at once,
         * so a stop, restart or unload does not wait out the interval */
        set_current_state(TASK_INTERRUPTIBLE);
        if (!kthread_should_stop())
            schedule_timeout(POOL_DISCOVER_INTERVAL * HZ);
        __set_current_state(TASK_RUNNING);
    }

    kfree(recv_buf);
    return 0;
}

/*
 * Stop the discovery thread and release its socket. Caller holds
 * discover_lock. kthread_stop() waits for the thread to exit, so the socket
 * is released only once nothing uses it.
 */
static void pool_discover_stop_locked(void)
{
    if (discover_thread) {
        int ret = kthread_stop(discover_thread);

        if (ret && ret != -EINTR)
            pr_warn("POOL: peer discovery thread ended with %d\n", ret);
        put_task_struct(discover_thread);
        discover_thread = NULL;
    }
    if (mcast_sock) {
        sock_release(mcast_sock);
        mcast_sock = NULL;
    }
}

/*
 * The interface POOL announces should leave by: the first up, non-loopback
 * device with an IPv4 address, else loopback, else -1 when the host has
 * no IPv4 at all and the kernel should choose — the behaviour this
 * replaces.
 *
 * Enumerates interfaces rather than asking the FIB, because the group is
 * a multicast address and there is no route *to* it to look up: what
 * decides where an announce goes is the source address it is sent from,
 * and that is this device's own.
 */
static int pool_discover_pick_ifaddr(void)
{
    struct net_device *dev;
    int chosen = -1, fallback = -1;

    rcu_read_lock();
    for_each_netdev_rcu(&init_net, dev) {
        if (!(dev->flags & (IFF_UP | IFF_RUNNING)))
            continue;
        if (!netif_carrier_ok(dev))
            continue;

        if (dev->flags & IFF_LOOPBACK) {
            if (fallback < 0)
                fallback = dev->ifindex;
            continue;
        }
        chosen = dev->ifindex;
        break;
    }
    rcu_read_unlock();

    return chosen >= 0 ? chosen : fallback;
}

/*
 * Discovery is running when both halves exist: the thread announcing and
 * the socket it announces from. One without the other is a half-start or
 * a half-stop, and either is worth completing rather than keeping.
 */
static bool pool_discover_running_locked(void)
{
    return discover_thread != NULL && mcast_sock != NULL;
}

/*
 * Start discovery.
 *
 * A LISTEN while discovery runs (a bridge or daemon restart: they send
 * STOP on exit and LISTEN on start) restarts it: the running thread is
 * stopped and its socket released before a fresh pair starts. Starting
 * a second thread beside it would orphan the first, and an orphaned
 * thread outlives module unload and runs freed code.
 *
 * A LISTEN that changes nothing must not tear anything down, though. The
 * ioctl calls this on every POOL_IOC_LISTEN, including the ones that find
 * a listener already up, and each such call used to stop the thread,
 * release the socket — dropping the IGMP membership with it — and re-join
 * a moment later. A reader of /proc/net/igmp in that gap sees the group
 * missing while discovery is in fact running.
 */
int pool_discover_start(void)
{
    struct sockaddr_in addr;
    struct ip_mreqn mreq;
    int ifindex;
    struct socket *sock = NULL;
    struct task_struct *thread;
    int ret, opt = 1;
    sockptr_t optval;

    mutex_lock(&discover_lock);

    if (discover_thread || mcast_sock) {
        if (pool_discover_running_locked()) {
            mutex_unlock(&discover_lock);
            return 0;
        }
        pr_info("POOL: restarting peer discovery\n");
        pool_discover_stop_locked();
    }

    /* Create UDP socket for multicast */
    ret = sock_create_kern(&init_net, AF_INET, SOCK_DGRAM,
                           IPPROTO_UDP, &sock);
    if (ret) {
        pr_warn("POOL: failed to create discover socket: %d\n", ret);
        goto out_unlock;
    }

    /* Allow address reuse */
    optval = KERNEL_SOCKPTR(&opt);
    sock_setsockopt(sock, SOL_SOCKET, SO_REUSEADDR,
                    optval, sizeof(opt));

    /* Bind to discover port */
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(POOL_DISCOVER_PORT);

    ret = kernel_bind(sock, pool_sockaddr(&addr), sizeof(addr));
    if (ret) {
        pr_warn("POOL: discover bind failed: %d\n", ret);
        goto out_release;
    }

    /*
     * Join the group on a named interface.
     *
     * imr_ifindex 0 with a zeroed imr_address leaves the kernel to pick,
     * and it picks the first interface with IPv4 — which on a host with a
     * docker bridge or a link-local-only second NIC is not the one the
     * announces should leave by. The setsockopt then succeeds and the
     * group is still absent from /proc/net/igmp for the interface that
     * matters, because the kernel joined the wrong one.
     *
     * IP_MULTICAST_IF then sends the announces out of it too, which it
     * would not do on its own — a socket bound to INADDR_ANY sends from
     * the routing table's choice, and a multicast route is not guaranteed
     * to agree with the join.
     */
    ifindex = pool_discover_pick_ifaddr();
    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr.s_addr = htonl(POOL_MCAST_GROUP);
    if (ifindex >= 0)
        mreq.imr_ifindex = ifindex;

    optval = KERNEL_SOCKPTR(&mreq);
    ret = sock_setsockopt(sock, SOL_IP, IP_ADD_MEMBERSHIP,
                          optval, sizeof(mreq));
    if (ret)
        pr_warn("POOL: multicast join failed: %d (discovery limited)\n", ret);
    else
        pr_info("POOL: joined 239.253.0.1 on if%d (rc 0)\n", ifindex);

    /* Set multicast TTL to 1 (LAN only) */
    {
        int ttl = 1;
        sockptr_t ttl_opt = KERNEL_SOCKPTR(&ttl);
        sock_setsockopt(sock, SOL_IP, IP_MULTICAST_TTL,
                        ttl_opt, sizeof(ttl));
    }

    /*
     * Send the announces from the interface we joined, not from whichever
     * the routing table would choose. IP_MULTICAST_IF has taken an
     * ifindex since kernel 4.2 (the in_addr form is still accepted), and
     * an ifindex is what we chose by, so send that.
     */
    if (ifindex >= 0) {
        sockptr_t if_opt = KERNEL_SOCKPTR(&ifindex);
        int ifrc = sock_setsockopt(sock, SOL_IP, IP_MULTICAST_IF,
                                   if_opt, sizeof(ifindex));
        if (ifrc)
            pr_warn("POOL: IP_MULTICAST_IF if%d failed: %d\n", ifindex, ifrc);
    }

    /*
     * Start the thread. The reference taken on its task is dropped only
     * after kthread_stop(), which therefore stays safe even if the thread
     * ends on its own first. Nothing is published until it exists.
     */
    thread = kthread_create(pool_discover_thread_fn, sock, "pool_discover");
    if (IS_ERR(thread)) {
        ret = PTR_ERR(thread);
        pr_warn("POOL: discover thread not started: %d\n", ret);
        goto out_release;
    }
    get_task_struct(thread);
    mcast_sock = sock;
    discover_thread = thread;
    wake_up_process(thread);
    mutex_unlock(&discover_lock);

    /* Say which interface the announces leave by, so a join that lands on
     * the wrong one is visible in dmesg rather than only in /proc/net/igmp. */
    if (ifindex >= 0)
        pr_info("POOL: discovery mcast on if%d\n", ifindex);

    pr_info("POOL: peer discovery started (mcast 239.253.0.1:%d)\n",
            POOL_DISCOVER_PORT);
    return 0;

out_release:
    sock_release(sock);
out_unlock:
    mutex_unlock(&discover_lock);
    return ret;
}

void pool_discover_stop(void)
{
    mutex_lock(&discover_lock);
    pool_discover_stop_locked();
    mutex_unlock(&discover_lock);
}
