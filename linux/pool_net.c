/*
 * pool_net.c - POOL Protocol network transport layer
 *
 * Two transports carry the same packets. POOL is IP protocol 253: its
 * own datagrams, no TCP underneath (pool_net_raw.c, pool_arq.c). TCP is
 * the migration path, for networks that do not pass protocol 253 and
 * until POOL has a protocol number of its own: the same packets, framed
 * by payload_len on a TCP stream. The transport mode (TCP, RAW, or AUTO,
 * which listens on both and connects over IP 253 first) is a module
 * parameter; a connect can also name one.
 *
 * This file has the listener, the TCP stream I/O and the packet layer
 * both transports share: every session packet is sealed with
 * ChaCha20-Poly1305 under the sender's direction key, the header as
 * associated data (spec 4.3).
 */

#include <linux/net.h>
#include <linux/in.h>
#include <linux/inet.h>
#include <linux/socket.h>
#include <linux/kthread.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/mutex.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <linux/ipv6.h>
#include <net/ipv6.h>
#include <linux/sockptr.h>

#include "pool_internal.h"

#define POOL_HANDSHAKE_TIMEOUT_SEC   10
#define POOL_RESPONSE_TIMEOUT_SEC    30

/* How long a send may block when the peer stops reading. Same bound as the
 * outgoing connect's SO_SNDTIMEO in pool_net_tcp_connect, and the same
 * reasoning: pool_net_send_packet() writes the socket, so a peer that stops
 * reading parks the caller inside kernel_sendmsg (see the SESS-05 note at
 * pool_session.c:2130). Without it the BDD suite's largest message -- the
 * 65535-byte send in kernel_module.feature, 51 fragments under
 * sess->frag_send_lock -- could hang the ioctl forever, and no timeout value
 * would ever have been enough to contain that. */
#define POOL_SEND_TIMEOUT_SEC        10

/* The ceiling one packet's payload can be: hdr.payload_len is be16, so a
 * longer payload would wrap and go out short. */
#define POOL_NET_MAX_PAYLOAD         0xFFFF

/* Forward declarations */
static void pool_net_set_keepalive(struct socket *sock);
static void pool_net_set_sndtimeo(struct socket *sock, int seconds);

/* ---- Raw socket helpers ---- */

/* more: another part of the same POOL packet follows at once (MSG_MORE),
 * so TCP sends the parts as one segment rather than a short one each */
static int pool_net_send_part(struct socket *sock, void *buf, int len,
                              bool more)
{
    struct kvec iov = { .iov_base = buf, .iov_len = len };
    struct msghdr msg = { .msg_flags = MSG_NOSIGNAL | (more ? MSG_MORE : 0) };
    int sent = 0, ret;

    while (sent < len) {
        iov.iov_base = (char *)buf + sent;
        iov.iov_len = len - sent;
        ret = kernel_sendmsg(sock, &msg, &iov, 1, iov.iov_len);
        if (ret <= 0)
            return ret ? ret : -EIO;
        sent += ret;
    }
    return sent;
}

int pool_net_send_raw(struct socket *sock, void *buf, int len)
{
    return pool_net_send_part(sock, buf, len, false);
}

int pool_net_recv_raw(struct socket *sock, void *buf, int len)
{
    struct kvec iov = { .iov_base = buf, .iov_len = len };
    struct msghdr msg = { .msg_flags = MSG_WAITALL | MSG_NOSIGNAL };
    int rcvd = 0, ret;

    while (rcvd < len) {
        iov.iov_base = (char *)buf + rcvd;
        iov.iov_len = len - rcvd;
        ret = kernel_recvmsg(sock, &msg, &iov, 1, iov.iov_len,
                             msg.msg_flags);
        if (ret <= 0)
            return ret ? ret : -EIO;
        rcvd += ret;
    }
    return rcvd;
}

/* ---- POOL packet send/recv ---- */

int pool_net_overhead(const struct pool_session *sess)
{
    return POOL_HEADER_SIZE + POOL_TAG_SIZE +
           (sess->transport == POOL_TRANSPORT_RAW ? POOL_RAW_TH_SIZE : 0);
}

/*
 * Seal one session packet and put it on the wire.
 *
 * Every session packet is sealed, an empty one too: the header is the
 * AEAD's associated data and the plaintext is th (the IP 253 transport
 * header, when there is one) followed by the payload, so one tag
 * authenticates all of it. payload_len counts ciphertext and tag. The
 * sender's role is in the header (POOL_FLAG_RESPONDER) and the key is the
 * sender's direction's, so a packet turned around and sent back to the
 * end that sealed it opens under neither of that end's receiving keys.
 *
 * Caller holds send_lock. The sequence number, the P01 limit, the T2
 * shadow check and the seal all happen under crypto_lock, so a key switch
 * (a rekey, pool_session.c) lands between two packets, never inside one;
 * the write happens after crypto_lock is released.
 */
static int pool_net_seal_send(struct pool_session *sess, uint8_t type,
                              uint16_t flags, uint8_t channel,
                              const struct pool_raw_th *th,
                              const void *payload, int payload_len)
{
    struct pool_header hdr;
    int th_len = th ? POOL_RAW_TH_SIZE : 0;
    int pt_len, ct_len = 0, pkt_len;
    uint8_t *pt = NULL, *pkt;
    bool rekey_due = false;
    uint64_t seq;
    int ret;

    /* L1-03: payload_len travels in a 16-bit wire field and the tag is
     * added to it before cpu_to_be16, so refuse what cannot be expressed
     * before the sequence counter is advanced for a packet that cannot go
     * out. POOL_SEND_NONBLOCK is an ioctl-level flag and never reaches
     * here. */
    if (payload_len < 0 || (payload_len && !payload))
        return -EINVAL;
    pt_len = th_len + payload_len;
    if (pt_len > POOL_MAX_PAYLOAD - POOL_TAG_SIZE)
        return -EMSGSIZE;
    if (flags & POOL_FLAG_RESERVED_MASK)
        return -EINVAL;
    if (!sess->sock && sess->transport != POOL_TRANSPORT_RAW)
        return -ENOTCONN;

    pkt_len = POOL_HEADER_SIZE + pt_len + POOL_TAG_SIZE;
    pkt = kmalloc(pkt_len, GFP_KERNEL);
    if (!pkt)
        return -ENOMEM;
    if (th_len) {
        pt = kmalloc(pt_len, GFP_KERNEL);
        if (!pt) {
            kfree(pkt);
            return -ENOMEM;
        }
        memcpy(pt, th, th_len);
        if (payload_len)
            memcpy(pt + th_len, payload, payload_len);
    }

    flags |= POOL_FLAG_ENCRYPTED;
    if (sess->role == POOL_ROLE_RESPONDER)
        flags |= POOL_FLAG_RESPONDER;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver_type = (sess->version << 4) | (type & 0x0F);
    hdr.flags = cpu_to_be16(flags);
    memcpy(hdr.session_id, sess->session_id, POOL_SESSION_ID_SIZE);
    hdr.timestamp = cpu_to_be64(ktime_get_ns());
    hdr.channel = channel;
    hdr.payload_len = cpu_to_be16(pt_len + POOL_TAG_SIZE);

    mutex_lock(&sess->crypto_lock);
    /* C04: the threshold is reported here and acted on by the rekey
     * trigger, which only asks the rx thread to start one */
    seq = pool_crypto_next_seq(&sess->crypto, pool_config_rekey_packets(sess),
                               &rekey_due);
    /*
     * P01 (spec 13.1): the counter must never reach 2^63. pool_crypto_next_seq
     * has already incremented local_seq by the time it returns, so at this
     * point local_seq is the sequence number this packet WOULD carry. Refuse
     * rather than send a sequence at or past POOL_SEQ_LIMIT: advancing the
     * counter past 2^63 would set the top bit of the AEAD nonce's sequence
     * field and reuse a (key, nonce) pair under this key epoch. The rekey
     * (at most POOL_REKEY_PACKETS / POOL_REKEY_SEC) keeps the counter far below
     * the limit in practice, so this is the fail-closed backstop rather than
     * the normal path; windows/driver/pool_km_session.c refuses the send at
     * the same bound (local_seq >= POOL_KM_SEQ_LIMIT). The shadow counter is
     * NOT touched, so RT-S02 stays exact.
     */
    if (sess->crypto.local_seq > POOL_SEQ_LIMIT) {
        mutex_unlock(&sess->crypto_lock);
        pr_crit("POOL: session %d sequence reached 2^63 — refusing to send\n",
                (int)(sess - pool.sessions));
        sess->crypto_compromised = 1;
        ret = -EOVERFLOW;
        goto out;
    }
    hdr.seq = cpu_to_be64(seq);
    hdr.ack = cpu_to_be64(sess->crypto.remote_seq);

    /* T2: Shadow sequence counter integrity check (RT-S02) */
    sess->shadow_local_seq++;
    if (sess->shadow_local_seq != sess->crypto.local_seq) {
        /*
         * Round 5 (M4): the divergence is flagged on the session, not on
         * the module. The counter is driven only by this function, so a
         * mismatch means this session's send path is broken — it says
         * nothing about the peer and nothing about the rest of the node,
         * and latching pool.integrity_compromised here let one bad session
         * refuse every new session node-wide for the life of the module.
         * The global flag stays for the local self-test and RNG-health
         * paths (pool_telemetry.c, pool_crypto.c). The rx thread notices
         * the flag and ends the session.
         */
        pr_crit("POOL: sequence counter divergence detected — session integrity compromised "
                "(shadow=%llu, primary=%llu)\n",
                sess->shadow_local_seq, sess->crypto.local_seq);
        sess->crypto_compromised = 1;
    }

    ret = pool_crypto_encrypt(&sess->crypto, &hdr, sizeof(hdr),
                              th_len ? pt : payload, pt_len,
                              pkt + POOL_HEADER_SIZE, &ct_len, seq);
    mutex_unlock(&sess->crypto_lock);
    if (ret)
        goto out;
    /* L1-03: the bound again at the length that would truncate */
    if (ct_len != pt_len + POOL_TAG_SIZE || ct_len > POOL_NET_MAX_PAYLOAD) {
        ret = -EMSGSIZE;
        goto out;
    }
    if (rekey_due) {
        /* C04: asked for on every packet past the threshold until the
         * rekey starts (pool_session_rekey only asks once a rekey is
         * under way it returns), and said once, at the crossing */
        if (sess->crypto.packets_since_rekey == pool_config_rekey_packets(sess))
            pr_info_ratelimited("POOL: rekey threshold reached (%u packets)\n",
                                sess->crypto.packets_since_rekey);
        pool_session_rekey(sess);
    }
    memcpy(pkt, &hdr, sizeof(hdr));

    sess->last_send_ts = ktime_get_ns();
    if (sess->transport == POOL_TRANSPORT_RAW) {
        /* An MTU probe has to measure the path, so it goes with DF */
        if (type == POOL_PKT_DISCOVER && (flags & POOL_FLAG_REQUIRE_ACK))
            ret = pool_net_raw_sendto_df(sess->peer_addr, pkt, pkt_len);
        else
            ret = pool_net_raw_sendto(sess->peer_addr, pkt, pkt_len);
        /* A datagram the send queue had no room for is a lost datagram:
         * the ARQ resends what needs resending */
        if (ret == -EAGAIN || ret == -ENOBUFS)
            ret = 0;
    } else {
        /* One write: header, ciphertext and tag leave as one segment
         * (Nagle is off: pool_net_set_nodelay) */
        ret = pool_net_send_part(sess->sock, pkt, pkt_len, false);
        if (ret > 0)
            ret = 0;
    }
    if (ret)
        goto out;

    sess->packets_sent++;
    sess->bytes_sent += pkt_len;
out:
    if (pt) {
        memzero_explicit(pt, pt_len);
        kfree(pt);
    }
    kfree(pkt);
    return ret;
}

/* IP 253: what the ARQ (pool_arq.c) transmits, from the rx thread */
int pool_net_send_sealed(struct pool_session *sess, uint8_t type,
                         uint16_t flags, uint8_t channel,
                         const struct pool_raw_th *th,
                         const void *payload, int payload_len)
{
    int ret;

    mutex_lock(&sess->send_lock);
    ret = pool_net_seal_send(sess, type, flags, channel, th, payload,
                             payload_len);
    mutex_unlock(&sess->send_lock);
    return ret;
}

/*
 * Send a POOL packet on an established session. On TCP it is sealed and
 * written now. On IP 253 a packet the ARQ delivers reliably is queued for
 * the session's rx thread, which sends it as the window allows and again
 * until it is acknowledged; the rest go out now, with the acknowledgement
 * state the rx thread last left.
 *
 * Caller holds send_lock.
 */
int pool_net_send_packet_locked(struct pool_session *sess, uint8_t type,
                                uint16_t flags, uint8_t channel,
                                const void *payload, int payload_len)
{
    struct pool_raw_th th;

    if (sess->transport != POOL_TRANSPORT_RAW)
        return pool_net_seal_send(sess, type, flags, channel, NULL, payload,
                                  payload_len);
    pool_arq_fill_th(sess, 0, &th);
    return pool_net_seal_send(sess, type, flags, channel, &th, payload,
                              payload_len);
}

int pool_net_send_packet(struct pool_session *sess, uint8_t type,
                         uint16_t flags, uint8_t channel,
                         const void *payload, int payload_len)
{
    int ret;

    if (sess->transport == POOL_TRANSPORT_RAW && pool_arq_reliable(type))
        return pool_arq_queue(sess, type, flags, channel, payload,
                              payload_len);

    mutex_lock(&sess->send_lock);
    ret = pool_net_send_packet_locked(sess, type, flags, channel,
                                      payload, payload_len);
    mutex_unlock(&sess->send_lock);
    return ret;
}

/*
 * Open one sealed session packet in place: hdr is its header, buf its
 * ciphertext and tag, *len their length, which becomes the plaintext's.
 *
 * N02 (spec 13.12): the anti-replay window is consulted per receiving key
 * inside pool_crypto_open_packet(), before any AEAD work, and records a
 * sequence number only once its packet has authenticated: a duplicate or
 * a packet below the window returns -EALREADY, one that does not open
 * -EBADMSG. Neither has touched the session.
 */
static int pool_net_open(struct pool_session *sess, struct pool_header *hdr,
                         uint8_t *buf, int *len)
{
    uint16_t flags = be16_to_cpu(hdr->flags);
    uint64_t remote_seq = be64_to_cpu(hdr->seq);
    int pt_len = 0, alt = 0, ret;
    uint8_t alt_state;

    /* Every session packet is sealed, and says by whom: a packet without
     * the flag, with reserved bits set, or claiming this end's own role,
     * is not one the peer sealed. */
    if (!(flags & POOL_FLAG_ENCRYPTED) || (flags & POOL_FLAG_RESERVED_MASK))
        return -EBADMSG;
    if (!!(flags & POOL_FLAG_RESPONDER) != (sess->role == POOL_ROLE_INITIATOR))
        return -EBADMSG;
    if (memcmp(hdr->session_id, sess->session_id, POOL_SESSION_ID_SIZE))
        return -EBADMSG;
    if (*len < POOL_TAG_SIZE)
        return -EBADMSG;

    mutex_lock(&sess->crypto_lock);
    ret = pool_crypto_open_packet(&sess->crypto, hdr, buf, *len, buf,
                                  &pt_len, &alt);
    alt_state = sess->crypto.rx_alt_state;
    if (!ret && !alt) {
        uint64_t gap;

        /* MISC-03: one forward jump must not inflate the loss rate
         * without bound — a gap counts as the window it exceeds at most,
         * exactly as the Windows engine bounds it. The first packet under
         * a key has nothing before it to have lost. */
        if (sess->expected_remote_seq &&
            remote_seq > sess->expected_remote_seq) {
            gap = remote_seq - sess->expected_remote_seq;
            sess->packets_lost += gap > POOL_REPLAY_WINDOW
                                ? POOL_REPLAY_WINDOW : gap;
        }
        if (remote_seq >= sess->expected_remote_seq)
            sess->expected_remote_seq = remote_seq + 1;
    }
    if (!ret)
        sess->crypto.remote_seq = remote_seq;
    mutex_unlock(&sess->crypto_lock);
    if (ret)
        return ret;

    /* SESS-04: the first packet under the next epoch's key settles the
     * rekey (pool_session_rekey_settled), and its sequence space is new */
    if (alt && alt_state == POOL_RXK_NEXT) {
        sess->expected_remote_seq = remote_seq + 1;
        pool_session_rekey_settled(sess);
    }
    *len = pt_len;
    return 0;
}

/* IP 253: the next datagram the receiver filed for this session */
static int pool_net_recv_dgram(struct pool_session *sess,
                               struct pool_header *hdr,
                               uint8_t *payload, int *plen)
{
    struct sk_buff *skb;
    int n;

    skb = pool_net_raw_next(sess, pool_arq_sleep_ms(sess));
    if (!skb)
        return -EAGAIN;
    n = (int)skb->len - POOL_HEADER_SIZE;
    if (n < 0 || n > POOL_MAX_PAYLOAD) {
        kfree_skb(skb);
        return -EBADMSG;
    }
    memcpy(hdr, skb->data, POOL_HEADER_SIZE);
    if (be16_to_cpu(hdr->payload_len) != n) {
        kfree_skb(skb);
        return -EBADMSG;
    }
    memcpy(payload, skb->data + POOL_HEADER_SIZE, n);
    kfree_skb(skb);
    *plen = n;
    return 0;
}

/*
 * Receive one authenticated session packet: its header, and its
 * plaintext in payload (*payload_len bytes). On IP 253 the plaintext
 * still starts with the transport header, which pool_arq.c takes.
 *
 * What fails here costs the two transports differently. On TCP a packet
 * that does not authenticate means the stream itself is not the peer's
 * any more, and nothing after it can be trusted to be framed right: the
 * session ends. A datagram on IP 253 is just a datagram anyone can send:
 * one that does not authenticate, or repeats one that did, is counted and
 * dropped, and the session goes on. -EAGAIN then means "nothing usable
 * arrived", as a read timeout does.
 */
int pool_net_recv_packet(struct pool_session *sess,
                         struct pool_header *hdr,
                         uint8_t *payload, int *payload_len)
{
    bool raw = sess->transport == POOL_TRANSPORT_RAW;
    int ret, plen;

    if (raw) {
        ret = pool_net_recv_dgram(sess, hdr, payload, &plen);
        if (ret == -EAGAIN)
            return ret;
        if (!ret && ((hdr->ver_type >> 4) & 0x0F) != sess->version)
            ret = -EBADMSG;
        if (!ret)
            ret = pool_net_open(sess, hdr, payload, &plen);
        if (ret) {
            sess->arq.dropped_auth++;
            pr_debug_ratelimited("POOL: session %d: datagram dropped (%d)\n",
                                 (int)(sess - pool.sessions), ret);
            return -EAGAIN;
        }
        goto done;
    }

    if (!sess->sock)
        return -ENOTCONN;

    /* Read header */
    ret = pool_net_recv_raw(sess->sock, hdr, sizeof(*hdr));
    if (ret < 0)
        return ret;

    /* L1-05 / P13: every end refuses a packet of any other version. The
     * handshake refuses it with CLOSE VERSION_MISMATCH; on an established
     * session there is nothing left to negotiate, so refuse it here the
     * way the raw transport already does. The version compared against is
     * this session's own, which is the version its handshake fixed. */
    if (((hdr->ver_type >> 4) & 0x0F) != sess->version)
        return -EPROTOTYPE;

    plen = be16_to_cpu(hdr->payload_len);
    /* POOL_MAX_PAYLOAD (65535) is the field's whole range: be16 can never
     * carry more, and the rx thread's buffer holds POOL_MAX_PAYLOAD +
     * POOL_TAG_SIZE. */
    if (plen > POOL_MAX_PAYLOAD)
        return -EMSGSIZE;
    if (plen > 0) {
        ret = pool_net_recv_raw(sess->sock, payload, plen);
        if (ret < 0)
            return ret;
    }

    ret = pool_net_open(sess, hdr, payload, &plen);
    if (ret) {
        /* The packet type is the low nibble of ver_type */
        pr_warn("POOL: packet does not authenticate (type=%d, %d)\n",
                hdr->ver_type & 0x0F, ret);
        return -EBADMSG;
    }

done:
    /* Update RTT from the peer's echo of our latest sequence number */
    if (be64_to_cpu(hdr->ack) == sess->crypto.local_seq && sess->last_send_ts) {
        uint64_t now = ktime_get_ns();
        uint64_t rtt = now - sess->last_send_ts;
        pool_telemetry_update_rtt(sess, rtt);
    }

    sess->packets_recv++;
    sess->bytes_recv += sizeof(*hdr) + plen;
    *payload_len = plen;

    pool_telemetry_record_recv(sess, plen);

    return 0;
}

/* ---- Listener ---- */

static int pool_listen_thread_fn(void *data)
{
    /* This listener's socket: released only after this thread has exited
     * (pool_net_stop_one_locked) */
    struct socket *lsock = data;
    struct socket *new_sock;
    int ret;

    while (!kthread_should_stop()) {
        ret = kernel_accept(lsock, &new_sock, 0);
        if (ret < 0) {
            if (ret == -EAGAIN)
                continue;
            if (kthread_should_stop())
                break;
            msleep(100);
            continue;
        }

        pr_debug("POOL: accepted incoming connection\n");
        pool_net_set_nodelay(new_sock);
        /*
         * Bound the accepted socket's send the same way pool_net_tcp_connect
         * bounds the outgoing one. This is the socket the module writes to
         * when it is the peer -- on the BDD loopback topology both halves of
         * a connection are in this module, so the sender and the accepted
         * socket are the two ends of one session. A peer that stops reading
         * then parks the sender inside kernel_sendmsg forever, and the
         * 65535-byte fragmented send holds sess->frag_send_lock across all
         * 51 of its fragments while it does. Three CI runs raised that
         * scenario's budget (5, then 20, then 25 minutes) and each one still
         * died in it: the wait was unbounded, so no budget could contain it.
         */
        pool_net_set_sndtimeo(new_sock, POOL_SEND_TIMEOUT_SEC);
        /*
         * Keepalive on the accepted socket too, not only on the listener
         * and on outgoing ones. SO_KEEPALIVE is inherited from the listen
         * socket at accept(), but tcp_sock_set_keepidle/intvl/cnt are not,
         * so an accepted connection kept probing on the kernel's 7200
         * second default and a peer that died without a CLOSE stayed
         * ESTABLISHED for two hours. The listener's own keepalive covers
         * the listen socket, which has no peer to keep.
         */
        pool_net_set_keepalive(new_sock);
        /* The handshake runs on the workqueue (pool_session_accept) */
        ret = pool_session_accept_async(new_sock);
        if (ret < 0) {
            pr_warn_ratelimited("POOL: failed to accept session: %d\n", ret);
            sock_release(new_sock);
        }
    }
    return 0;
}

/*
 * Serializes starting and stopping listeners. Two LISTENs at once (a
 * bridge and poold starting together) could otherwise both take one slot
 * or both bind one port: the socket and thread of the one overwritten
 * would leak, and that thread would outlive module unload. Lookups take
 * only pool.listeners_lock, which is never held across anything that
 * sleeps.
 */
static DEFINE_MUTEX(pool_listen_lock);

static void pool_net_stop_one_locked(struct pool_listener *l);

/* Which listener discovery announces: POOL_LISTEN_PORT's, else the first
 * admin listener's. A listener a user opened is that user's service, not
 * the node's, and is never announced. */
static int pool_listener_rank(const struct pool_listener *l)
{
    if (!l->id || l->owner)
        return 0;
    return l->port == POOL_LISTEN_PORT ? 2 : 1;
}

/* listeners_lock held */
static void pool_net_listen_port_update(void)
{
    const struct pool_listener *best = NULL;
    int i, n = 0;

    for (i = 0; i < POOL_MAX_LISTENERS; i++) {
        const struct pool_listener *l = &pool.listeners[i];

        if (!l->id)
            continue;
        n++;
        if (pool_listener_rank(l) > (best ? pool_listener_rank(best) : 0))
            best = l;
    }
    pool.listening = n;
    pool.listen_port = best ? best->port : 0;
}

/* A dual-stack TCP listener on port, ready to accept */
static int pool_net_listen_tcp(uint16_t port, struct socket **out)
{
    struct sockaddr_in6 addr6;
    struct socket *sock;
    int ret, opt = 1, v6only = 0;
    sockptr_t optval = KERNEL_SOCKPTR(&opt);
    sockptr_t v6optval = KERNEL_SOCKPTR(&v6only);

    /* Create AF_INET6 dual-stack listener (accepts both IPv4 and IPv6) */
    ret = sock_create_kern(&init_net, AF_INET6, SOCK_STREAM, IPPROTO_TCP,
                           &sock);
    if (ret) {
        pr_err("POOL: failed to create listen socket: %d\n", ret);
        return ret;
    }

    ret = sock_setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, optval,
                          sizeof(opt));
    if (ret)
        pr_warn("POOL: SO_REUSEADDR failed: %d\n", ret);

    /* IPV6_V6ONLY=0: accept both IPv4 and IPv6 connections */
    sock_setsockopt(sock, SOL_IPV6, IPV6_V6ONLY, v6optval, sizeof(v6only));

    pool_net_set_keepalive(sock);

    /* Bound kernel_accept() with SO_RCVTIMEO, the same 1 s wake the session
     * rx threads and the discover thread use. Accept honours the socket's
     * receive timeout: sock_accept() -> inet_accept() -> inet_csk_accept()
     * waits with sock_rcvtimeo(sock, MSG_DONTWAIT), so an idle listener
     * answers -EAGAIN every second instead of parking in kernel_accept
     * forever. Without it, kthread_stop() in pool_net_stop_one_locked()
     * waits until the next connection arrives. The -EAGAIN branch in
     * pool_listen_thread_fn() continues (rather than breaking), so the loop
     * re-tests kthread_should_stop() and exits within <=1 s; the shutdown
     * before kthread_stop() there is the belt to this brace. */
    pool_net_set_sock_rcvtimeo(sock, 1);

    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = in6addr_any;
    addr6.sin6_port = htons(port);

    ret = kernel_bind(sock, pool_bind_sockaddr(&addr6), sizeof(addr6));
    if (ret) {
        pr_err("POOL: bind to port %d failed: %d\n", port, ret);
        sock_release(sock);
        return ret;
    }

    ret = kernel_listen(sock, POOL_LISTEN_BACKLOG);
    if (ret) {
        pr_err("POOL: listen failed: %d\n", ret);
        sock_release(sock);
        return ret;
    }
    *out = sock;
    return 0;
}

/*
 * Listen on a service port (POOL_IOC_LISTEN, _LISTEN_EX): a TCP listener
 * unless the module is RAW-only, and the IP 253 receiver answering INITs
 * unless it is TCP-only. Listening again on a port the same owner holds
 * only changes its policy; a port someone else holds is EADDRINUSE. owner
 * NULL is a CAP_NET_ADMIN caller (the listener lasts until STOP); any
 * other owner is held to POOL_USER_LISTENERS_MAX and, with every other
 * user, to POOL_USERS_LISTENERS_MAX, so admins always have room.
 */
int pool_net_listen(uint16_t port, uint8_t flags, struct file *owner,
                    kuid_t uid)
{
    struct pool_listener *l = NULL;
    struct socket *sock = NULL;
    struct task_struct *thread;
    uint8_t mode = READ_ONCE(pool.transport_mode);
    int i, ret, mine = 0, users = 0;

    if (flags & ~POOL_LISTEN_FLAGS_ALL)
        return -EINVAL;

    mutex_lock(&pool_listen_lock);

    for (i = 0; i < POOL_MAX_LISTENERS; i++) {
        struct pool_listener *x = &pool.listeners[i];

        if (!x->id) {
            if (!l)
                l = x;
            continue;
        }
        if (x->owner) {
            users++;
            if (uid_eq(x->uid, uid))
                mine++;
        }
        if (x->port != port)
            continue;
        if (x->owner != owner) {
            ret = -EADDRINUSE;
            goto out_unlock;
        }
        spin_lock(&pool.listeners_lock);
        x->flags = flags;
        spin_unlock(&pool.listeners_lock);
        pr_info("POOL: already listening on port %d (admitting 0x%02x)\n",
                port, flags);
        ret = 0;
        goto out_unlock;
    }
    if (!l) {
        ret = -ENOSPC;
        goto out_unlock;
    }
    if (owner && (mine >= POOL_USER_LISTENERS_MAX ||
                  users >= POOL_USERS_LISTENERS_MAX)) {
        ret = -EDQUOT;
        goto out_unlock;
    }

    if (mode != POOL_TRANSPORT_RAW) {
        ret = pool_net_listen_tcp(port, &sock);
        if (ret)
            goto out_unlock;
    }

    /* In the table before anything can arrive for it: a handshake looks
     * its service up there (pool_hs_service) */
    spin_lock(&pool.listeners_lock);
    l->id = ++pool.listen_seq;
    l->port = port;
    l->flags = flags;
    l->owner = owner;
    l->uid = uid;
    l->sock = sock;
    l->thread = NULL;
    pool_net_listen_port_update();
    spin_unlock(&pool.listeners_lock);

    if (sock) {
        /*
         * Take a reference on the new thread's task, as pool_discover.c
         * does. kthread_run() does not: the task is freed as soon as its
         * last reference goes, which can be before kthread_stop() reaches
         * it, and kthread_stop() then dereferences freed memory. The
         * reference is dropped only after kthread_stop() returns, in
         * pool_net_stop_one_locked(), so the pointer stays valid.
         */
        thread = kthread_run(pool_listen_thread_fn, sock, "pool_listen_%u",
                             port);
        if (IS_ERR(thread)) {
            ret = PTR_ERR(thread);
            goto out_undo;
        }
        get_task_struct(thread);
        l->thread = thread;
        pr_info("POOL: listening on TCP port %d\n", port);
    }

    if (mode != POOL_TRANSPORT_TCP) {
        ret = pool_net_raw_listen();
        if (ret && mode == POOL_TRANSPORT_RAW) {
            pr_err("POOL: IP 253 listener failed: %d\n", ret);
            goto out_undo;
        }
        if (ret)
            pr_warn("POOL: IP 253 listener failed (%d); TCP only\n", ret);
        else
            pr_info("POOL: service %d listening on IP protocol %d\n",
                    port, POOL_IP_PROTO);
    }
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "listen", 6);
    ret = 0;
    goto out_unlock;

out_undo:
    pool_net_stop_one_locked(l);
out_unlock:
    mutex_unlock(&pool_listen_lock);
    return ret;
}

/*
 * Stop one listener. pool_listen_lock held. Its id goes first, under
 * listeners_lock, so nothing is filed under it from here on
 * (pool_hs_install looks), then its socket and thread.
 *
 * The socket is shut down BEFORE kthread_stop(): a thread parked in
 * kernel_accept() is not woken by kthread_stop() (the stop flag is only
 * tested between accepts), and waiting for kthread_stop() to return before
 * the shutdown is what hung rmmod / poolctl stop / re-LISTEN. The
 * SO_RCVTIMEO on the listener bounds that wait to <=1 s on its own; the
 * shutdown makes it immediate. The socket is released only after the
 * thread has exited, so the thread never touches a released socket.
 */
static void pool_net_stop_one_locked(struct pool_listener *l)
{
    struct socket *sock;
    struct task_struct *thread;
    uint16_t port;

    spin_lock(&pool.listeners_lock);
    sock = l->sock;
    thread = l->thread;
    port = l->port;
    memset(l, 0, sizeof(*l));
    pool_net_listen_port_update();
    spin_unlock(&pool.listeners_lock);

    if (sock)
        kernel_sock_shutdown(sock, SHUT_RDWR);
    if (thread) {
        kthread_stop(thread);
        /* Drops the reference taken just after kthread_run(). After
         * kthread_stop() the thread has exited, so this is the last put. */
        put_task_struct(thread);
    }
    if (sock) {
        /* No new handshakes on it now; unblock its ones still on the
         * workqueue */
        pool_session_hs_abort(port);
        sock_release(sock);
    }
    /* IP 253 answers INITs while any service listens */
    if (!pool.listening)
        pool_net_raw_stop_listen();
    pr_info("POOL: stopped listening on port %d\n", port);
}

/* POOL_IOC_STOP and unload: every listener */
void pool_net_stop_listen(void)
{
    int i;

    mutex_lock(&pool_listen_lock);
    for (i = 0; i < POOL_MAX_LISTENERS; i++)
        if (pool.listeners[i].id)
            pool_net_stop_one_locked(&pool.listeners[i]);
    pool_net_raw_stop_listen();
    pool_session_hs_abort(0);
    mutex_unlock(&pool_listen_lock);
    /* descriptors polling their listeners see them go (POLLERR) */
    wake_up_interruptible_all(&pool.accept_wait);
}

int pool_net_unlisten_file(struct file *owner, uint64_t *ids)
{
    int i, n = 0;

    if (!owner)
        return 0;
    mutex_lock(&pool_listen_lock);
    for (i = 0; i < POOL_MAX_LISTENERS; i++) {
        struct pool_listener *l = &pool.listeners[i];

        if (!l->id || l->owner != owner)
            continue;
        ids[n++] = l->id;
        pool_net_stop_one_locked(l);
    }
    mutex_unlock(&pool_listen_lock);
    return n;
}

int pool_net_unlisten_port(uint16_t port, struct file *owner, bool admin,
                           uint64_t *id)
{
    int i, ret = -ENOENT;

    mutex_lock(&pool_listen_lock);
    for (i = 0; i < POOL_MAX_LISTENERS; i++) {
        struct pool_listener *l = &pool.listeners[i];

        if (!l->id || l->port != port)
            continue;
        if (!admin && l->owner != owner) {
            ret = -EACCES;
            break;
        }
        *id = l->id;
        pool_net_stop_one_locked(l);
        ret = 0;
        break;
    }
    mutex_unlock(&pool_listen_lock);
    return ret;
}

int pool_net_listener_lookup(uint16_t port, uint64_t *id, uint8_t *flags,
                             struct file **owner)
{
    int i, ret = -ENOENT;

    spin_lock(&pool.listeners_lock);
    for (i = 0; i < POOL_MAX_LISTENERS; i++) {
        const struct pool_listener *l = &pool.listeners[i];

        if (!l->id || l->port != port)
            continue;
        if (id)
            *id = l->id;
        if (flags)
            *flags = l->flags;
        if (owner)
            *owner = l->owner;
        ret = 0;
        break;
    }
    spin_unlock(&pool.listeners_lock);
    return ret;
}

bool pool_net_listener_live(uint64_t id, struct file **owner)
{
    bool live = false;
    int i;

    if (!id)
        return false;
    spin_lock(&pool.listeners_lock);
    for (i = 0; i < POOL_MAX_LISTENERS; i++) {
        if (pool.listeners[i].id != id)
            continue;
        if (owner)
            *owner = pool.listeners[i].owner;
        live = true;
        break;
    }
    spin_unlock(&pool.listeners_lock);
    return live;
}

int pool_net_listeners_copy(struct pool_listener *out, int max)
{
    int i, n = 0;

    spin_lock(&pool.listeners_lock);
    for (i = 0; i < POOL_MAX_LISTENERS && n < max; i++)
        if (pool.listeners[i].id)
            out[n++] = pool.listeners[i];
    spin_unlock(&pool.listeners_lock);
    return n;
}

/* Open a TCP connection to a peer: the migration transport (see
 * pool_session_connect for when it is used) */
int pool_net_tcp_connect(const uint8_t addr[16], uint8_t addr_family,
                         uint16_t port, struct socket **out)
{
    struct sockaddr_storage saddr;
    struct socket *sock;
    int ret, family;
    int slen;

    *out = NULL;

    /* Determine socket family */
    family = (addr_family == AF_INET6 && !pool_addr_is_v4mapped(addr))
             ? AF_INET6 : AF_INET;

    ret = sock_create_kern(&init_net, family, SOCK_STREAM,
                           IPPROTO_TCP, &sock);
    if (ret) {
        pr_err("POOL: failed to create socket: %d\n", ret);
        return ret;
    }

    pool_net_set_keepalive(sock);
    pool_net_set_nodelay(sock);

    memset(&saddr, 0, sizeof(saddr));
    if (family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&saddr;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, addr, 16);
        sin6->sin6_port = htons(port);
        slen = sizeof(struct sockaddr_in6);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)&saddr;
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = htonl(pool_mapped_to_ipv4(addr));
        sin->sin_port = htons(port);
        slen = sizeof(struct sockaddr_in);
    }

    /* N01: Set connect timeout to prevent indefinite blocking */
    {
        struct __kernel_sock_timeval tv;
        sockptr_t optval;
        tv.tv_sec = 10;
        tv.tv_usec = 0;
        optval = KERNEL_SOCKPTR(&tv);
        sock_setsockopt(sock, SOL_SOCKET,
                        SO_SNDTIMEO_NEW, optval, sizeof(tv));
    }

    ret = kernel_connect(sock, pool_connect_sockaddr(&saddr), slen, 0);
    if (ret) {
        pr_err("POOL: connect to %pI6c:%d failed: %d\n", addr, port, ret);
        sock_release(sock);
        return ret;
    }

    *out = sock;
    return 0;
}

/* The peer's IP as 16 bytes (IPv4 as ::ffff:a.b.c.d), port and family */
int pool_net_peer_ip(struct socket *sock, uint8_t ip16[16], uint16_t *port,
                     uint8_t *family)
{
    struct sockaddr_storage ss;
    int ret;

    memset(&ss, 0, sizeof(ss));
    /* Returns the address length (or 0 on older kernels) on success */
    ret = kernel_getpeername(sock, (struct sockaddr *)&ss);
    if (ret < 0)
        return ret;

    if (ss.ss_family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;

        memcpy(ip16, &sin6->sin6_addr, 16);
        if (port)
            *port = ntohs(sin6->sin6_port);
        if (family)
            *family = pool_addr_is_v4mapped(ip16) ? AF_INET : AF_INET6;
    } else if (ss.ss_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;

        pool_ipv4_to_mapped(ntohl(sin->sin_addr.s_addr), ip16);
        if (port)
            *port = ntohs(sin->sin_port);
        if (family)
            *family = AF_INET;
    } else {
        return -EAFNOSUPPORT;
    }
    return 0;
}

/*
 * Handshake packets: sent before a session exists, so not sealed, and the
 * flags are zero. seq is zero on TCP; on IP 253 it is the handshake id the
 * client chose, which the answers echo. The header timestamp is the
 * sender's wall clock in nanoseconds: the server checks an INIT's against
 * its own (spec 13.8, P10). ts_out returns the value sent. Returns the
 * packet's length.
 *
 * payload_len travels as be16 (pool_proto.h), so 65535 is the ceiling
 * whether or not POOL_MAX_PAYLOAD is ever widened: refuse above it rather
 * than wrap.
 */
int pool_net_build_plain(uint8_t *buf, int cap, uint8_t type,
                         uint8_t version, uint64_t seq,
                         const uint8_t session_id[POOL_SESSION_ID_SIZE],
                         const void *payload, int payload_len,
                         uint64_t *ts_out)
{
    struct pool_header *hdr = (struct pool_header *)buf;
    uint64_t ts;

    if (payload_len < 0 || payload_len > POOL_NET_MAX_PAYLOAD ||
        (payload_len && !payload) ||
        cap < (int)sizeof(*hdr) + payload_len)
        return -EINVAL;
    memset(hdr, 0, sizeof(*hdr));
    hdr->ver_type = (version << 4) | (type & 0x0F);
    hdr->seq = cpu_to_be64(seq);
    if (session_id)
        memcpy(hdr->session_id, session_id, POOL_SESSION_ID_SIZE);
    ts = ktime_get_real_ns();
    hdr->timestamp = cpu_to_be64(ts);
    hdr->payload_len = cpu_to_be16(payload_len);
    if (payload_len > 0)
        memcpy(buf + sizeof(*hdr), payload, payload_len);
    if (ts_out)
        *ts_out = ts;
    return (int)sizeof(*hdr) + payload_len;
}

int pool_net_send_plain(struct socket *sock, uint8_t type, uint8_t version,
                        const uint8_t session_id[POOL_SESSION_ID_SIZE],
                        const void *payload, int payload_len,
                        uint64_t *ts_out)
{
    uint8_t *buf;
    int len, ret;

    if (!sock || payload_len < 0 || payload_len > POOL_NET_MAX_PAYLOAD)
        return -EINVAL;

    /* Header and payload in one write: one segment, no Nagle delay */
    buf = kmalloc(POOL_HEADER_SIZE + payload_len, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;
    len = pool_net_build_plain(buf, POOL_HEADER_SIZE + payload_len, type,
                               version, 0, session_id, payload,
                               payload_len, ts_out);
    ret = len < 0 ? len : pool_net_send_raw(sock, buf, len);
    kfree(buf);
    return ret < 0 ? ret : 0;
}

/* Receive one handshake packet; payloads longer than cap are refused */
int pool_net_recv_plain(struct socket *sock, struct pool_header *hdr,
                        uint8_t *buf, int cap, int *payload_len)
{
    int ret, plen;

    ret = pool_net_recv_raw(sock, hdr, sizeof(*hdr));
    if (ret < 0)
        return ret;
    plen = be16_to_cpu(hdr->payload_len);
    if (plen > cap)
        return -EMSGSIZE;
    if (plen > 0) {
        ret = pool_net_recv_raw(sock, buf, plen);
        if (ret < 0)
            return ret;
    }
    *payload_len = plen;
    return 0;
}

int pool_net_init(void)
{
    return 0;
}

/* Set receive timeout on a socket */
static void pool_net_set_rcvtimeo(struct socket *sock, int seconds)
{
    struct __kernel_sock_timeval tv;
    sockptr_t optval;

    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    optval = KERNEL_SOCKPTR(&tv);
    sock_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO_NEW,
                    optval, sizeof(tv));
}

void pool_net_set_sock_rcvtimeo(struct socket *sock, int seconds)
{
    /* an application socket's SO_RCVTIMEO stays the application's */
    if (pool_takeover_set_rcvtimeo(sock, seconds))
        return;
    pool_net_set_rcvtimeo(sock, seconds);
}

/* Set send timeout on a socket */
static void pool_net_set_sndtimeo(struct socket *sock, int seconds)
{
    struct __kernel_sock_timeval tv;
    sockptr_t optval;

    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    optval = KERNEL_SOCKPTR(&tv);
    sock_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO_NEW,
                    optval, sizeof(tv));
}

/*
 * Nagle off (TCP_NODELAY) on every TCP connection that carries POOL: the
 * listener's, outgoing ones and any-port ones (pool_takeover.c). A POOL
 * packet leaves as one segment (pool_net_send_part), so holding a small
 * one back until the previous segment is acknowledged only adds the
 * peer's delayed-ACK time (up to ~40 ms) to each small message.
 */
void pool_net_set_nodelay(struct socket *sock)
{
    if (sock && sock->sk)
        tcp_sock_set_nodelay(sock->sk);
}

/* Enable TCP keepalive: detect dead peers within ~90 seconds */
static void pool_net_set_keepalive(struct socket *sock)
{
    int opt = 1;
    sockptr_t optval = KERNEL_SOCKPTR(&opt);
    int idle = 60, intvl = 10, cnt = 3;

    sock_setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, optval, sizeof(opt));
    tcp_sock_set_keepidle(sock->sk, idle);
    tcp_sock_set_keepintvl(sock->sk, intvl);
    tcp_sock_set_keepcnt(sock->sk, cnt);
}

void pool_net_cleanup(void)
{
    pool_net_stop_listen();
}
