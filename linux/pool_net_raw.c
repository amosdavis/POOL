/*
 * pool_net_raw.c - POOL as IP protocol 253
 *
 * POOL's own transport: every POOL packet is one IP datagram of protocol
 * 253, with no TCP or UDP beneath it. 253 is one of the two numbers RFC
 * 3692 sets aside for experiments; a node uses it until POOL has a number
 * of its own, and TCP (pool_net.c) where 253 does not get through.
 *
 * One raw socket per address family serves the whole module, each with
 * its own receiver thread. A receiver files every datagram by what it is:
 *
 *   sealed (POOL_FLAG_ENCRYPTED)  to the session its session_id names,
 *                                 held by the end its POOL_FLAG_RESPONDER
 *                                 bit is addressed to, if it comes from
 *                                 that session's peer (N03); the session's
 *                                 rx thread opens it (pool_net.c)
 *   CHALLENGE, ACK, CLOSE         to the client handshake waiting on that
 *                                 handshake id (hdr.seq), from that server
 *   INIT, RESPONSE                to the responder (pool_session_raw_hs),
 *                                 while the node listens on IP 253
 *
 * Nothing here trusts a datagram: the address and the ids only choose
 * where it goes. A session accepts what authenticates under its keys, a
 * handshake what its proofs verify (pool_session.c); everything else is
 * dropped there, and nothing a stranger sends ends a session.
 *
 * IP loses, duplicates and reorders datagrams. Sessions recover from that
 * in pool_arq.c, handshakes by resending (pool_session.c).
 *
 * The sockets are opened on first use, a raw listen or connect, so a
 * TCP-only node never has them.
 */

#include <linux/net.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/inet.h>
#include <linux/socket.h>
#include <linux/kthread.h>
#include <linux/slab.h>
#include <linux/ip.h>
#include <linux/skbuff.h>
#include <linux/delay.h>
#include <net/sock.h>
#include <net/ip.h>
#include <linux/ipv6.h>     /* IPV6_DONTFRAG */

#include "pool_internal.h"

/* The largest IPv4 datagram, header included: the receive buffer */
#define POOL_RAW_MAX_DGRAM  65535
/* Socket buffers: room for a full ARQ window of every session at once */
#define POOL_RAW_SOCKBUF    (4 * 1024 * 1024)

/* ---- sockets ---- */

static void pool_raw_sockbuf(struct socket *sock)
{
    int val = POOL_RAW_SOCKBUF;
    sockptr_t opt = KERNEL_SOCKPTR(&val);

    /* The FORCE forms pass net.core.[rw]mem_max; the plain ones are the
     * fallback when they are not allowed */
    if (sock_setsockopt(sock, SOL_SOCKET, SO_RCVBUFFORCE, opt, sizeof(val)))
        sock_setsockopt(sock, SOL_SOCKET, SO_RCVBUF, opt, sizeof(val));
    if (sock_setsockopt(sock, SOL_SOCKET, SO_SNDBUFFORCE, opt, sizeof(val)))
        sock_setsockopt(sock, SOL_SOCKET, SO_SNDBUF, opt, sizeof(val));
}

static int pool_raw_sock_open(int family, struct socket **out)
{
    struct socket *sock;
    int ret;

    ret = sock_create_kern(&init_net, family, SOCK_RAW, POOL_IP_PROTO, &sock);
    if (ret)
        return ret;
    pool_raw_sockbuf(sock);
    /*
     * Path MTU discovery as the route says (IP_PMTUDISC_WANT, also the
     * IPv6 default): datagrams that fit the known path MTU go out with DF
     * set, and a larger one, which only the handshake sends (an INIT is
     * 2.4 KB, a CHALLENGE can be 14 KB), is fragmented by the IP layer.
     * Session packets stay under the session MTU (pool_mtu.c).
     */
    if (family == AF_INET)
        ip_sock_set_mtu_discover(sock->sk, IP_PMTUDISC_WANT);
    /* The receiver wakes every second to see whether it should stop: a
     * raw socket has no peer to shut down, so its read cannot be cut
     * short the way a TCP socket's is. */
    pool_net_set_sock_rcvtimeo(sock, 1);
    *out = sock;
    return 0;
}

int pool_net_raw_sendto(const uint8_t ip16[16], const void *buf, int len)
{
    struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
    struct kvec iov = { .iov_base = (void *)buf, .iov_len = len };
    struct sockaddr_in6 sin6;
    struct sockaddr_in sin;
    struct socket *sock;
    int ret;

    if (pool_addr_is_v4mapped(ip16)) {
        sock = READ_ONCE(pool.raw_sock4);
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(pool_mapped_to_ipv4(ip16));
        msg.msg_name = &sin;
        msg.msg_namelen = sizeof(sin);
    } else {
        sock = READ_ONCE(pool.raw_sock6);
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        memcpy(&sin6.sin6_addr, ip16, 16);
        msg.msg_name = &sin6;
        msg.msg_namelen = sizeof(sin6);
    }
    if (!sock)
        return -ENOTCONN;
    ret = kernel_sendmsg(sock, &msg, &iov, 1, len);
    return ret < 0 ? ret : 0;
}

/*
 * An MTU probe, sent so that it measures the path: with DF on IPv4 and
 * IPV6_DONTFRAG on IPv6, so a hop that cannot carry it drops it (and says
 * so in ICMP) instead of the sender's IP layer cutting it into fragments
 * that arrive and report the size as working. Everything else goes
 * through pool_net_raw_sendto, where a datagram larger than the path MTU
 * is fragmented, as the handshake's large messages need.
 *
 * IPv4 has no per-datagram DF switch, so the probe goes out through a
 * send-only IPPROTO_RAW socket with a header written here: DF set, the
 * protocol 253, and the id, checksum and source left for the IP layer to
 * fill. IPPROTO_RAW receives nothing, so it takes no copy of the traffic
 * the protocol-253 socket reads. IPv6 takes the flag per datagram.
 *
 * -EMSGSIZE: larger than this host already knows the path, or the
 * interface, can carry.
 */
int pool_net_raw_sendto_df(const uint8_t ip16[16], const void *buf, int len)
{
    struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
    struct socket *sock;
    int ret;

    if (len <= 0 || len > POOL_RAW_MAX_DGRAM - (int)sizeof(struct iphdr))
        return -EMSGSIZE;

    if (pool_addr_is_v4mapped(ip16)) {
        struct sockaddr_in sin;
        struct iphdr iph;
        struct kvec iov[2];

        sock = READ_ONCE(pool.raw_probe4);
        if (!sock)
            return -ENOTCONN;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(pool_mapped_to_ipv4(ip16));
        memset(&iph, 0, sizeof(iph));
        iph.version = 4;
        iph.ihl = sizeof(iph) / 4;
        iph.tot_len = htons(sizeof(iph) + len);
        iph.frag_off = htons(IP_DF);
        iph.ttl = 64;
        iph.protocol = POOL_IP_PROTO;
        iph.daddr = sin.sin_addr.s_addr;
        iov[0].iov_base = &iph;
        iov[0].iov_len = sizeof(iph);
        iov[1].iov_base = (void *)buf;
        iov[1].iov_len = len;
        msg.msg_name = &sin;
        msg.msg_namelen = sizeof(sin);
        ret = kernel_sendmsg(sock, &msg, iov, 2, sizeof(iph) + len);
    } else {
        struct sockaddr_in6 sin6;
        struct kvec iov = { .iov_base = (void *)buf, .iov_len = len };
        uint8_t ctl[CMSG_SPACE(sizeof(int))] __aligned(sizeof(long));
        struct cmsghdr *cm = (struct cmsghdr *)ctl;
        int one = 1;

        sock = READ_ONCE(pool.raw_sock6);
        if (!sock)
            return -ENOTCONN;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        memcpy(&sin6.sin6_addr, ip16, 16);
        memset(ctl, 0, sizeof(ctl));
        cm->cmsg_level = SOL_IPV6;
        cm->cmsg_type = IPV6_DONTFRAG;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &one, sizeof(one));
        msg.msg_name = &sin6;
        msg.msg_namelen = sizeof(sin6);
        msg.msg_control = ctl;
        msg.msg_controllen = sizeof(ctl);
        ret = kernel_sendmsg(sock, &msg, &iov, 1, len);
    }
    return ret < 0 ? ret : 0;
}

int pool_net_raw_send_plain(const uint8_t ip16[16], uint64_t hs_id,
                            uint8_t type, uint8_t version,
                            const uint8_t session_id[POOL_SESSION_ID_SIZE],
                            const void *payload, int payload_len,
                            uint64_t *ts_out)
{
    uint8_t *buf;
    int len, ret;

    if (payload_len < 0 || payload_len > POOL_MAX_PAYLOAD)
        return -EINVAL;
    buf = kmalloc(POOL_HEADER_SIZE + payload_len, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;
    len = pool_net_build_plain(buf, POOL_HEADER_SIZE + payload_len, type,
                               version, hs_id, session_id, payload,
                               payload_len, ts_out);
    ret = len < 0 ? len : pool_net_raw_sendto(ip16, buf, len);
    kfree(buf);
    return ret;
}

/* ---- sessions ---- */

void pool_net_raw_register(struct pool_session *sess)
{
    unsigned long fl;

    spin_lock_irqsave(&sess->raw_rxq.lock, fl);
    sess->raw_attached = 1;
    spin_unlock_irqrestore(&sess->raw_rxq.lock, fl);
}

void pool_net_raw_unregister(struct pool_session *sess)
{
    unsigned long fl;

    spin_lock_irqsave(&sess->raw_rxq.lock, fl);
    sess->raw_attached = 0;
    spin_unlock_irqrestore(&sess->raw_rxq.lock, fl);
    skb_queue_purge(&sess->raw_rxq);
}

void pool_net_raw_kick(struct pool_session *sess)
{
    WRITE_ONCE(sess->raw_kick, 1);
    wake_up_interruptible(&sess->raw_wait);
}

struct sk_buff *pool_net_raw_next(struct pool_session *sess,
                                  unsigned int timeout_ms)
{
    struct sk_buff *skb = skb_dequeue(&sess->raw_rxq);

    if (skb)
        return skb;
    if (timeout_ms)
        wait_event_interruptible_timeout(sess->raw_wait,
            !skb_queue_empty_lockless(&sess->raw_rxq) ||
            READ_ONCE(sess->raw_kick) || kthread_should_stop(),
            msecs_to_jiffies(timeout_ms));
    WRITE_ONCE(sess->raw_kick, 0);
    return skb_dequeue(&sess->raw_rxq);
}

/*
 * A sealed datagram: to the session it names. Whose it is comes from the
 * header alone, and opening it is the session's rx thread's job; the
 * filing here costs a table scan and a copy.
 */
static void pool_raw_to_session(const uint8_t ip16[16],
                                const struct pool_header *hdr,
                                const uint8_t *pkt, int len)
{
    uint8_t want_role = (be16_to_cpu(hdr->flags) & POOL_FLAG_RESPONDER) ?
                        POOL_ROLE_INITIATOR : POOL_ROLE_RESPONDER;
    struct sk_buff *skb;
    int i;

    skb = alloc_skb(len, GFP_KERNEL);
    if (!skb)
        return;
    skb_put_data(skb, pkt, len);

    /* N05: Existing session lookup — use sessions_lock for safety */
    mutex_lock(&pool.sessions_lock);
    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        struct pool_session *s = &pool.sessions[i];
        unsigned long fl;
        int queue_depth;

        if (!s->active || s->transport != POOL_TRANSPORT_RAW ||
            s->role != want_role ||
            memcmp(s->session_id, hdr->session_id, POOL_SESSION_ID_SIZE))
            continue;
        /* N03: Validate source IP matches session peer */
        if (memcmp(s->peer_addr, ip16, 16) != 0) {
            pr_warn_ratelimited("POOL: raw: source IP mismatch for session %d\n", i);
            break;
        }
        spin_lock_irqsave(&s->raw_rxq.lock, fl);
        if (!s->raw_attached) {
            spin_unlock_irqrestore(&s->raw_rxq.lock, fl);
            break;
        }
        /* N04: Limit RX queue depth to prevent memory exhaustion. This is
         * the shared per-session cap, not a raw-only one (POOL_RX_QUEUE_MAX,
         * the budget the TCP path and the Windows engine spend too): a
         * session whose rx thread has fallen this far behind drops what
         * arrives, and the ARQ sends it again. */
        queue_depth = skb_queue_len(&s->raw_rxq);
        if (queue_depth >= POOL_RX_QUEUE_MAX) {
            spin_unlock_irqrestore(&s->raw_rxq.lock, fl);
            pr_warn_ratelimited("POOL: raw: RX queue full for session %d\n", i);
            break;
        }
        __skb_queue_tail(&s->raw_rxq, skb);
        skb = NULL;
        spin_unlock_irqrestore(&s->raw_rxq.lock, fl);
        wake_up_interruptible(&s->raw_wait);
        break;
    }
    mutex_unlock(&pool.sessions_lock);
    kfree_skb(skb);
}

/* ---- client handshakes ---- */

int pool_net_raw_hs_open(const uint8_t ip16[16], uint64_t *hs_id)
{
    uint64_t id = 0;
    int i, ret;

    while (!id) {
        ret = pool_crypto_rng(&id, sizeof(id));
        if (ret)
            return ret;
    }
    spin_lock_bh(&pool.raw_hs_lock);
    for (i = 0; i < POOL_RAW_HS_SLOTS; i++) {
        struct pool_raw_hs *h = &pool.raw_hs[i];

        if (h->used)
            continue;
        h->used = 1;
        h->hs_id = id;
        memcpy(h->peer, ip16, 16);
        spin_unlock_bh(&pool.raw_hs_lock);
        *hs_id = id;
        return i;
    }
    spin_unlock_bh(&pool.raw_hs_lock);
    return -EBUSY;
}

void pool_net_raw_hs_close(int slot)
{
    struct pool_raw_hs *h;

    if (slot < 0 || slot >= POOL_RAW_HS_SLOTS)
        return;
    h = &pool.raw_hs[slot];
    spin_lock_bh(&pool.raw_hs_lock);
    h->used = 0;
    h->hs_id = 0;
    __skb_queue_purge(&h->q);
    spin_unlock_bh(&pool.raw_hs_lock);
}

struct sk_buff *pool_net_raw_hs_wait(int slot, unsigned int timeout_ms)
{
    struct pool_raw_hs *h = &pool.raw_hs[slot];
    struct sk_buff *skb;

    /* Killable, not interruptible: an ordinary signal must not turn the
     * caller's wait into a spin */
    wait_event_killable_timeout(h->wait, !skb_queue_empty_lockless(&h->q),
                                msecs_to_jiffies(timeout_ms));
    spin_lock_bh(&pool.raw_hs_lock);
    skb = __skb_dequeue(&h->q);
    spin_unlock_bh(&pool.raw_hs_lock);
    return skb;
}

/* An answer to a client handshake: to the slot waiting on its id */
static void pool_raw_to_client(const uint8_t ip16[16],
                               const struct pool_header *hdr,
                               const uint8_t *pkt, int len)
{
    uint64_t id = be64_to_cpu(hdr->seq);
    struct sk_buff *skb;
    int i;

    if (!id)
        return;
    skb = alloc_skb(len, GFP_KERNEL);
    if (!skb)
        return;
    skb_put_data(skb, pkt, len);
    spin_lock_bh(&pool.raw_hs_lock);
    for (i = 0; i < POOL_RAW_HS_SLOTS; i++) {
        struct pool_raw_hs *h = &pool.raw_hs[i];

        if (!h->used || h->hs_id != id || memcmp(h->peer, ip16, 16))
            continue;
        if (skb_queue_len(&h->q) < POOL_RAW_HS_QLEN) {
            __skb_queue_tail(&h->q, skb);
            skb = NULL;
            wake_up(&h->wait);
        }
        break;
    }
    spin_unlock_bh(&pool.raw_hs_lock);
    kfree_skb(skb);
}

/* ---- receivers ---- */

static void pool_raw_file(const uint8_t ip16[16], const uint8_t *pkt, int len)
{
    const struct pool_header *hdr = (const struct pool_header *)pkt;
    struct sk_buff *skb;

    /* One POOL packet per datagram, exactly */
    if (len < POOL_HEADER_SIZE ||
        be16_to_cpu(hdr->payload_len) != len - POOL_HEADER_SIZE)
        return;

    if (be16_to_cpu(hdr->flags) & POOL_FLAG_ENCRYPTED) {
        pool_raw_to_session(ip16, hdr, pkt, len);
        return;
    }
    switch (hdr->ver_type & 0x0F) {
    case POOL_PKT_CHALLENGE:
    case POOL_PKT_ACK:
    case POOL_PKT_CLOSE:
        pool_raw_to_client(ip16, hdr, pkt, len);
        break;
    case POOL_PKT_INIT:
    case POOL_PKT_RESPONSE:
        if (!READ_ONCE(pool.raw_listening))
            break;
        skb = alloc_skb(len, GFP_KERNEL);
        if (!skb)
            break;
        skb_put_data(skb, pkt, len);
        pool_session_raw_hs(ip16, skb);
        break;
    default:
        break;
    }
}

static int pool_raw_rx_fn(void *data)
{
    struct socket *sock = data;
    bool v4 = sock->sk->sk_family == AF_INET;
    uint8_t *buf;

    buf = kmalloc(POOL_RAW_MAX_DGRAM, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;

    while (!kthread_should_stop()) {
        struct sockaddr_storage src;
        struct msghdr msg = { .msg_name = &src,
                              .msg_namelen = sizeof(src) };
        struct kvec iov = { .iov_base = buf, .iov_len = POOL_RAW_MAX_DGRAM };
        uint8_t ip16[16];
        int n, off = 0;

        n = kernel_recvmsg(sock, &msg, &iov, 1, POOL_RAW_MAX_DGRAM, 0);
        if (n < 0) {
            if (n == -EAGAIN || n == -EINTR)
                continue;
            if (kthread_should_stop())
                break;
            msleep(10);
            continue;
        }
        if (v4) {
            /* An IPv4 raw socket reads the IP header too; the kernel has
             * already put any fragments back together */
            const struct iphdr *iph = (const struct iphdr *)buf;

            if (n < (int)sizeof(*iph))
                continue;
            off = iph->ihl * 4;
            if (off < (int)sizeof(*iph) || off > n)
                continue;
            pool_ipv4_to_mapped(ntohl(iph->saddr), ip16);
        } else {
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&src;

            if (s6->sin6_family != AF_INET6)
                continue;
            memcpy(ip16, &s6->sin6_addr, 16);
        }
        pool_raw_file(ip16, buf + off, n - off);
    }
    kfree(buf);
    return 0;
}

/* ---- start / stop ---- */

void pool_net_raw_init(void)
{
    int i;

    mutex_init(&pool.raw_lock);
    spin_lock_init(&pool.raw_hs_lock);
    for (i = 0; i < POOL_RAW_HS_SLOTS; i++) {
        skb_queue_head_init(&pool.raw_hs[i].q);
        init_waitqueue_head(&pool.raw_hs[i].wait);
    }
}

static struct task_struct *pool_raw_thread(struct socket *sock,
                                           const char *name)
{
    struct task_struct *t;

    /* Same task reference as pool_net.c's listener thread: kthread_run()
     * does not hold one, and kthread_stop() must not be the first thing
     * to touch the task after the thread has exited on its own. */
    t = kthread_run(pool_raw_rx_fn, sock, "%s", name);
    if (IS_ERR(t))
        return t;
    get_task_struct(t);
    return t;
}

static void pool_raw_stop_locked(void)
{
    if (pool.raw_thread4) {
        kthread_stop(pool.raw_thread4);
        put_task_struct(pool.raw_thread4);
        pool.raw_thread4 = NULL;
    }
    if (pool.raw_thread6) {
        kthread_stop(pool.raw_thread6);
        put_task_struct(pool.raw_thread6);
        pool.raw_thread6 = NULL;
    }
    if (pool.raw_sock4) {
        sock_release(pool.raw_sock4);
        WRITE_ONCE(pool.raw_sock4, NULL);
    }
    if (pool.raw_sock6) {
        sock_release(pool.raw_sock6);
        WRITE_ONCE(pool.raw_sock6, NULL);
    }
    if (pool.raw_probe4) {
        sock_release(pool.raw_probe4);
        WRITE_ONCE(pool.raw_probe4, NULL);
    }
    pool.raw_up = 0;
}

int pool_net_raw_start(void)
{
    struct task_struct *t;
    int ret = 0;

    mutex_lock(&pool.raw_lock);
    if (pool.raw_up)
        goto out;

    ret = pool_raw_sock_open(AF_INET, &pool.raw_sock4);
    if (ret) {
        pr_warn("POOL: IP protocol %d socket unavailable (%d)\n",
                POOL_IP_PROTO, ret);
        pool.raw_sock4 = NULL;
        goto out;
    }
    t = pool_raw_thread(pool.raw_sock4, "pool_raw4");
    if (IS_ERR(t)) {
        ret = PTR_ERR(t);
        pool_raw_stop_locked();
        goto out;
    }
    pool.raw_thread4 = t;

    /* Send-only, for MTU probes with DF (pool_net_raw_sendto_df). Without
     * it a probe has no way out with DF, and the search never leaves its
     * floor, which is safe */
    if (sock_create_kern(&init_net, AF_INET, SOCK_RAW, IPPROTO_RAW,
                         &pool.raw_probe4)) {
        pr_warn("POOL: no IPv4 socket for MTU probes; IPv4 sessions keep the minimum MTU\n");
        pool.raw_probe4 = NULL;
    }

    /* IPv6 is a bonus, not a requirement: a host without it still speaks
     * IP 253 over IPv4 */
    if (pool_raw_sock_open(AF_INET6, &pool.raw_sock6) == 0) {
        t = pool_raw_thread(pool.raw_sock6, "pool_raw6");
        if (IS_ERR(t)) {
            sock_release(pool.raw_sock6);
            pool.raw_sock6 = NULL;
        } else {
            pool.raw_thread6 = t;
        }
    } else {
        pool.raw_sock6 = NULL;
    }

    pool.raw_up = 1;
    pr_info("POOL: IP protocol %d up (IPv4%s)\n", POOL_IP_PROTO,
            pool.raw_sock6 ? ", IPv6" : "");
out:
    mutex_unlock(&pool.raw_lock);
    return ret;
}

int pool_net_raw_listen(void)
{
    int ret = pool_net_raw_start();

    if (!ret && !READ_ONCE(pool.raw_listening)) {
        WRITE_ONCE(pool.raw_listening, 1);
        pr_info("POOL: answering handshakes on IP protocol %d\n",
                POOL_IP_PROTO);
    }
    return ret;
}

/* The sockets stay: sessions this node opened still use them */
void pool_net_raw_stop_listen(void)
{
    WRITE_ONCE(pool.raw_listening, 0);
}

/* Module unload, after every session is gone */
void pool_net_raw_cleanup(void)
{
    int i;

    pool_net_raw_stop_listen();
    mutex_lock(&pool.raw_lock);
    pool_raw_stop_locked();
    mutex_unlock(&pool.raw_lock);
    for (i = 0; i < POOL_RAW_HS_SLOTS; i++)
        pool_net_raw_hs_close(i);
}
