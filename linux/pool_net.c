/*
 * pool_net.c - POOL Protocol network transport layer
 *
 * Dual transport: TCP overlay (default) and raw IP protocol 253.
 * Transport mode is configurable: TCP, RAW, or AUTO. The version 2
 * handshake runs over TCP only, so sessions are TCP sessions; the raw
 * listener drops handshake packets (pool_net_raw.c).
 * Handles listener, raw send/recv, and POOL packet framing.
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

/*
 * Send a POOL packet on an established session.
 * Encrypts payload if session is established.
 * Computes and embeds HMAC over header+payload.
 *
 * Caller holds send_lock. Needed by a sender that has to fix the sequence
 * number before the packet is sealed — the INTEGRITY challenge response
 * encrypts its own inner layer under the seq this function will stamp —
 * because releasing the lock in between lets the heartbeat thread take
 * the seq first.
 */
int pool_net_send_packet_locked(struct pool_session *sess, uint8_t type,
                                uint16_t flags, uint8_t channel,
                                const void *payload, int payload_len)
{
    struct pool_header hdr;
    uint8_t *enc_payload = NULL;
    int enc_len = 0;
    uint64_t seq;
    int ret;
    void *hmac_buf;
    int hmac_buf_len;
    bool rekey_due;

    if (!sess->sock)
        return -ENOTCONN;

    /* L1-03: payload_len travels in a 16-bit wire field and the
     * encrypted path adds POOL_TAG_SIZE to it before cpu_to_be16, so
     * 65535 would truncate to 65551 -> 15 and the peer would then read
     * a short body under a long header. Refuse what cannot be expressed
     * before the sequence counter is advanced for a packet that cannot
     * go out. POOL_SEND_NONBLOCK is an ioctl-level flag and never
     * reaches here. */
    if (payload_len > POOL_MAX_PAYLOAD - POOL_TAG_SIZE)
        return -EMSGSIZE;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver_type = (sess->version << 4) | (type & 0x0F);
    hdr.flags = cpu_to_be16(flags);
    memcpy(hdr.session_id, sess->session_id, POOL_SESSION_ID_SIZE);
    hdr.timestamp = cpu_to_be64(ktime_get_ns());
    hdr.channel = channel;

    /* C04: the threshold is reported here and acted on by the sender that
     * owns the rekey trigger (pool_telemetry.c's heartbeat). */
    seq = pool_crypto_next_seq(&sess->crypto, &rekey_due);
    /*
     * P01 (spec 13.1): the counter must never reach 2^63. pool_crypto_next_seq
     * has already incremented local_seq by the time it returns, so at this
     * point local_seq is the sequence number this packet WOULD carry. Refuse
     * rather than send a sequence at or past POOL_SEQ_LIMIT: advancing the
     * counter past 2^63 would set the top bit of the AEAD nonce's sequence
     * field and reuse a (key, nonce) pair under this key epoch. The heartbeat
     * rekey (POOL_REKEY_PACKETS / POOL_REKEY_SEC) keeps the counter far below
     * the limit in practice, so this is the fail-closed backstop rather than
     * the normal path; windows/driver/pool_km_session.c refuses the send at
     * the same bound (local_seq >= POOL_KM_SEQ_LIMIT). The shadow counter is
     * NOT touched, so RT-S02 stays exact.
     */
    if (sess->crypto.local_seq > POOL_SEQ_LIMIT) {
        pr_crit("POOL: session %d sequence reached 2^63 — refusing to send\n",
                (int)(sess - pool.sessions));
        sess->crypto_compromised = 1;
        return -EOVERFLOW;
    }
    if (rekey_due)
        pr_info_ratelimited("POOL: rekey threshold reached (%u packets)\n",
                            sess->crypto.packets_since_rekey);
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

    /* Encrypt payload if session is established */
    if (payload && payload_len > 0 &&
        sess->state == POOL_STATE_ESTABLISHED) {
        enc_payload = kmalloc(payload_len + POOL_TAG_SIZE, GFP_KERNEL);
        if (!enc_payload) {
            ret = -ENOMEM;
            goto out_unlock;
        }
        mutex_lock(&sess->crypto_lock);
        ret = pool_crypto_encrypt(&sess->crypto,
                                  payload, payload_len,
                                  enc_payload, &enc_len, seq);
        mutex_unlock(&sess->crypto_lock);
        if (ret) {
            kfree(enc_payload);
            goto out_unlock;
        }
        /*
         * payload_len travels as be16, and the tag the AEAD appends pushes
         * the ciphertext past it whenever the payload is already near the
         * ceiling. Refuse rather than wrap: a wrapped length still sends,
         * still verifies as far as the header goes, and desynchronises the
         * stream on the far side, which reads the rest of the packet as the
         * next one.
         *
         * L1-03: enc_len = payload_len + POOL_TAG_SIZE. The entry guard at
         * the top of this function bounds payload_len, but keep the bound
         * here too, at the cpu_to_be16 that would silently truncate it
         * (65559 -> 23).
         */
        if (enc_len > POOL_NET_MAX_PAYLOAD) {
            kfree(enc_payload);
            ret = -EMSGSIZE;
            goto out_unlock;
        }
        hdr.payload_len = cpu_to_be16(enc_len);
        flags |= POOL_FLAG_ENCRYPTED;
        hdr.flags = cpu_to_be16(flags);
    } else if (payload && payload_len > 0) {
        /* Pre-establishment: send plaintext */
        if (payload_len > 0xFFFF) {
            ret = -EMSGSIZE;
            goto out_unlock;
        }
        hdr.payload_len = cpu_to_be16(payload_len);
        enc_len = payload_len;
    } else {
        hdr.payload_len = 0;
        enc_len = 0;
    }

    /* Compute HMAC over header (with zeroed HMAC field) + payload */
    memset(hdr.hmac, 0, POOL_HMAC_SIZE);
    hmac_buf_len = sizeof(hdr) + enc_len;
    hmac_buf = kmalloc(hmac_buf_len, GFP_KERNEL);
    if (!hmac_buf) {
        kfree(enc_payload);
        ret = -ENOMEM;
        goto out_unlock;
    }
    memcpy(hmac_buf, &hdr, sizeof(hdr));
    if (enc_len > 0) {
        if (enc_payload)
            memcpy((char *)hmac_buf + sizeof(hdr), enc_payload, enc_len);
        else
            memcpy((char *)hmac_buf + sizeof(hdr), payload, enc_len);
    }

    if (sess->state == POOL_STATE_ESTABLISHED) {
        mutex_lock(&sess->crypto_lock);
        pool_crypto_hmac(&sess->crypto, hmac_buf, hmac_buf_len, hdr.hmac);
        mutex_unlock(&sess->crypto_lock);
    }
    kfree(hmac_buf);

    /* Send header; when a payload follows, with MSG_MORE so header and
     * payload leave as one segment (Nagle is off: pool_net_set_nodelay) */
    sess->last_send_ts = ktime_get_ns();
    ret = pool_net_send_part(sess->sock, &hdr, sizeof(hdr), enc_len > 0);
    if (ret < 0) {
        kfree(enc_payload);
        goto out_unlock;
    }

    /* Send payload */
    if (enc_len > 0) {
        if (enc_payload)
            ret = pool_net_send_raw(sess->sock, enc_payload, enc_len);
        else
            ret = pool_net_send_raw(sess->sock, (void *)payload, enc_len);
        kfree(enc_payload);
        if (ret < 0)
            goto out_unlock;
    } else {
        kfree(enc_payload);
    }

    sess->packets_sent++;
    sess->bytes_sent += sizeof(hdr) + enc_len;
    ret = 0;

out_unlock:
    return ret;
}

int pool_net_send_packet(struct pool_session *sess, uint8_t type,
                         uint16_t flags, uint8_t channel,
                         const void *payload, int payload_len)
{
    int ret;

    mutex_lock(&sess->send_lock);
    ret = pool_net_send_packet_locked(sess, type, flags, channel,
                                      payload, payload_len);
    mutex_unlock(&sess->send_lock);
    return ret;
}

/* ---- N02: 64-packet anti-replay window (spec 13.12) ---- */

/*
 * 0 if seq is acceptable (unseen and inside the window), -1 if it is a
 * duplicate or has fallen out of the window. Mirrors
 * pool_km_replay_check() of the Windows engine so the two engines stay
 * comparable (windows/driver/pool_km_session.c).
 */
static int pool_replay_check(const struct pool_replay_window *w, uint64_t seq)
{
    uint64_t d;

    if (!w->seen || seq > w->top)
        return 0;
    d = w->top - seq;
    if (d >= POOL_REPLAY_WINDOW)
        return -1;
    return (w->bitmap & (1ULL << d)) ? -1 : 0;
}

/* records seq; only after the packet has been authenticated */
static void pool_replay_commit(struct pool_replay_window *w, uint64_t seq)
{
    if (!w->seen) {
        w->seen = 1;
        w->top = seq;
        w->bitmap = 1;
    } else if (seq > w->top) {
        uint64_t shift = seq - w->top;
        w->bitmap = (shift >= POOL_REPLAY_WINDOW) ? 0 : (w->bitmap << shift);
        w->bitmap |= 1;
        w->top = seq;
    } else {
        w->bitmap |= 1ULL << (w->top - seq);
    }
}

/*
 * Receive a POOL packet from a session.
 * Verifies HMAC, decrypts if needed.
 */
int pool_net_recv_packet(struct pool_session *sess,
                         struct pool_header *hdr,
                         uint8_t *payload, int *payload_len)
{
    int ret, plen;
    uint8_t saved_hmac[POOL_HMAC_SIZE];
    void *hmac_buf;
    int hmac_buf_len;
    bool replay_seen = false;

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
    /*
     * POOL_MAX_PAYLOAD (65535) is also the field's whole range — be16 can
     * never carry more — so the old bound of POOL_MAX_PAYLOAD +
     * POOL_TAG_SIZE was dead code and its +POOL_TAG_SIZE was never needed:
     * the rx thread's buffer holds exactly POOL_MAX_PAYLOAD + POOL_TAG_SIZE,
     * which covers every value this field can take. Decryption strips the
     * tag inside this function and hands back a shorter plain_len, so no
     * caller ever sees the tag. The slack only let a non-encrypted packet
     * queue a message one tag longer than POOL_MAX_PAYLOAD, past the ceiling
     * pool_data_send() puts on every message it sends.
     */
    if (plen > POOL_MAX_PAYLOAD)
        return -EMSGSIZE;

    /* Read payload */
    if (plen > 0) {
        ret = pool_net_recv_raw(sess->sock, payload, plen);
        if (ret < 0)
            return ret;
    }

    /* Verify HMAC on every packet of an established session. The v2
     * handshake (INIT/CHALLENGE/RESPONSE/ACK) finishes before a session
     * exists (pool_net_send_plain/recv_plain), so no packet type here is
     * exempt. */
    if (sess->state == POOL_STATE_ESTABLISHED) {
        memcpy(saved_hmac, hdr->hmac, POOL_HMAC_SIZE);
        memset(hdr->hmac, 0, POOL_HMAC_SIZE);
        hmac_buf_len = sizeof(*hdr) + plen;
        hmac_buf = kmalloc(hmac_buf_len, GFP_KERNEL);
        if (!hmac_buf)
            return -ENOMEM;
        memcpy(hmac_buf, hdr, sizeof(*hdr));
        if (plen > 0)
            memcpy((char *)hmac_buf + sizeof(*hdr), payload, plen);
        mutex_lock(&sess->crypto_lock);
        ret = pool_crypto_hmac_verify(&sess->crypto, hmac_buf,
                                       hmac_buf_len, saved_hmac);
        mutex_unlock(&sess->crypto_lock);
        kfree(hmac_buf);
        if (ret) {
            /* The packet type is the low nibble of ver_type (linux/pool.h:
             * "upper 4 = version, lower 4 = type"), the same extraction
             * pool_session.c and pool_net_raw.c make. This function has no
             * pkt_type local of its own. */
            pr_warn("POOL: HMAC verification failed (type=%d)\n",
                    hdr->ver_type & 0x0F);
            return -EBADMSG;
        }
        memcpy(hdr->hmac, saved_hmac, POOL_HMAC_SIZE);
    }

    /* Decrypt if encrypted */
    if (plen > 0 && (be16_to_cpu(hdr->flags) & POOL_FLAG_ENCRYPTED)) {
        uint8_t *plain;
        int plain_len;
        uint64_t seq = be64_to_cpu(hdr->seq);

        plain = kmalloc(plen, GFP_KERNEL);
        if (!plain)
            return -ENOMEM;

        mutex_lock(&sess->crypto_lock);
        ret = pool_crypto_decrypt(&sess->crypto, payload, plen,
                                  plain, &plain_len, seq);
        mutex_unlock(&sess->crypto_lock);
        if (ret) {
            kfree(plain);
            pr_warn("POOL: decryption failed\n");
            return -EBADMSG;
        }
        memcpy(payload, plain, plain_len);
        plen = plain_len;
        kfree(plain);
    }

    /* Update remote sequence and detect loss via gaps */
    {
        uint64_t remote_seq = be64_to_cpu(hdr->seq);

        mutex_lock(&sess->crypto_lock);

        /* N02: a sequence already inside the window is a duplicate; one
         * below it is too old. Both are discarded silently (spec 13.12)
         * before any credit is charged or entry queued. */
        replay_seen = pool_replay_check(&sess->rx_replay, remote_seq) != 0;

        if (!replay_seen) {
            uint64_t gap;

            /* MISC-03: one forward jump must not inflate the loss rate
             * without bound — a gap counts as the window it exceeds at
             * most, exactly as the Windows engine bounds it. */
            if (remote_seq > sess->expected_remote_seq) {
                gap = remote_seq - sess->expected_remote_seq;
                sess->packets_lost += gap > POOL_REPLAY_WINDOW
                                    ? POOL_REPLAY_WINDOW : gap;
            }
            if (remote_seq >= sess->expected_remote_seq)
                sess->expected_remote_seq = remote_seq + 1;
            sess->crypto.remote_seq = remote_seq;

            /* T2: the shadow counter is only resynced when new keys are
             * installed (pool_session_install_keys); here it tracks the
             * live counter so RT-S02 still has something to compare. */
            pool_replay_commit(&sess->rx_replay, remote_seq);
        }

        mutex_unlock(&sess->crypto_lock);

        if (replay_seen) {
            /*
             * Discard, and say so with an error rather than returning 0:
             * the rx thread (pool_session.c) pre-sets *payload_len to
             * POOL_MAX_PAYLOAD + POOL_TAG_SIZE and only overwrites it on
             * the success path below, so returning 0 here would dispatch
             * this duplicate with a stale plen of 65551 — charging credit
             * and kmalloc/memcpy'ing far past the decrypted length. The
             * duplicate is not committed to the window above; -EBADMSG
             * ends the session, as every other authenticated-packet
             * refusal in this function does.
             */
            return -EBADMSG;
        }
    }

    /* Update RTT from timestamp */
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
    struct socket *new_sock;
    int ret;

    while (!kthread_should_stop()) {
        ret = kernel_accept(pool.listen_sock, &new_sock, 0);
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
 * Serializes starting and stopping the listener. Two LISTENs at once (a
 * bridge and poold starting together) could otherwise both pass the
 * "already listening" check and both start a listener: the socket and
 * thread of the one overwritten would leak, and that thread would outlive
 * module unload.
 */
static DEFINE_MUTEX(pool_listen_lock);

static void pool_net_stop_listen_locked(void);

int pool_net_listen(uint16_t port)
{
    struct sockaddr_in6 addr6;
    int ret, opt = 1, v6only = 0;
    sockptr_t optval = KERNEL_SOCKPTR(&opt);
    sockptr_t v6optval = KERNEL_SOCKPTR(&v6only);

    mutex_lock(&pool_listen_lock);

    /* LISTEN is idempotent on the port it already owns, and re-binds
     * anywhere else. It used to answer 0 for every request once a listener
     * existed, so a node that had once listened on 9253 would silently
     * refuse to move: the second LISTEN reported success while connections
     * kept arriving at the old port. poolctl stop is the only other way
     * pool.listening clears, and a caller that wanted a different port had
     * to know to ask for it. */
    if (pool.listening) {
        if (pool.listen_port == port) {
            pr_info("POOL: already listening on port %d\n", port);
            ret = 0;
            goto out_unlock;
        }
        pr_info("POOL: re-listening on port %d (was %d)\n",
                port, pool.listen_port);
        pool_net_stop_listen_locked();
    }

    /* Create AF_INET6 dual-stack listener (accepts both IPv4 and IPv6) */
    ret = sock_create_kern(&init_net, AF_INET6, SOCK_STREAM,
                           IPPROTO_TCP, &pool.listen_sock);
    if (ret) {
        pr_err("POOL: failed to create listen socket: %d\n", ret);
        goto out_unlock;
    }

    ret = sock_setsockopt(pool.listen_sock, SOL_SOCKET, SO_REUSEADDR,
                          optval, sizeof(opt));
    if (ret)
        pr_warn("POOL: SO_REUSEADDR failed: %d\n", ret);

    /* IPV6_V6ONLY=0: accept both IPv4 and IPv6 connections */
    sock_setsockopt(pool.listen_sock, SOL_IPV6, IPV6_V6ONLY,
                    v6optval, sizeof(v6only));

    pool_net_set_keepalive(pool.listen_sock);

    /* Bound kernel_accept() with SO_RCVTIMEO, the same 1 s wake the session
     * rx threads and the discover thread use. Accept honours the socket's
     * receive timeout: sock_accept() -> inet_accept() -> inet_csk_accept()
     * waits with sock_rcvtimeo(sock, MSG_DONTWAIT), so an idle listener
     * answers -EAGAIN every second instead of parking in kernel_accept
     * forever. Without it, kthread_stop() in pool_net_stop_listen_locked()
     * waits until the next connection arrives. The -EAGAIN branch in
     * pool_listen_thread_fn() continues (rather than breaking), so the loop
     * re-tests kthread_should_stop() and exits within <=1 s; the shutdown
     * before kthread_stop() there is the belt to this brace. */
    pool_net_set_sock_rcvtimeo(pool.listen_sock, 1);

    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = in6addr_any;
    addr6.sin6_port = htons(port);

    ret = kernel_bind(pool.listen_sock, pool_sockaddr(&addr6),
                      sizeof(addr6));
    if (ret) {
        pr_err("POOL: bind to port %d failed: %d\n", port, ret);
        sock_release(pool.listen_sock);
        pool.listen_sock = NULL;
        goto out_unlock;
    }

    ret = kernel_listen(pool.listen_sock, POOL_LISTEN_BACKLOG);
    if (ret) {
        pr_err("POOL: listen failed: %d\n", ret);
        sock_release(pool.listen_sock);
        pool.listen_sock = NULL;
        goto out_unlock;
    }

    pool.listen_port = port;
    pool.listening = 1;

    /*
     * Take a reference on the new thread's task, as pool_discover.c:596
     * does. kthread_run() does not: the task is freed as soon as its last
     * reference goes, which can be before kthread_stop() reaches it, and
     * kthread_stop() then dereferences freed memory. The reference is dropped
     * only after kthread_stop() returns, in pool_net_stop_listen_locked(),
     * so the pointer stays valid throughout.
     */
    pool.listen_thread = kthread_run(pool_listen_thread_fn, NULL,
                                     "pool_listen");
    if (IS_ERR(pool.listen_thread)) {
        ret = PTR_ERR(pool.listen_thread);
        pool.listen_thread = NULL;
        pool.listening = 0;
        sock_release(pool.listen_sock);
        pool.listen_sock = NULL;
        goto out_unlock;
    }
    get_task_struct(pool.listen_thread);

    pr_info("POOL: listening on port %d\n", port);
    pool_journal_add(POOL_JOURNAL_CONNECT, 0, 0, "listen", 6);

    /* Start raw IP proto 253 listener if transport mode allows */
    if (pool.transport_mode == POOL_TRANSPORT_RAW ||
        pool.transport_mode == POOL_TRANSPORT_AUTO) {
        int raw_ret = pool_net_raw_listen();
        if (raw_ret && pool.transport_mode == POOL_TRANSPORT_RAW) {
            pr_err("POOL: raw transport required but failed: %d\n", raw_ret);
            pool_net_stop_listen_locked();
            ret = raw_ret;
            goto out_unlock;
        }
        /* AUTO mode: raw failure is non-fatal, TCP still works */
    }

    ret = 0;
out_unlock:
    mutex_unlock(&pool_listen_lock);
    return ret;
}

/* Stop the listener. Caller holds pool_listen_lock. */
static void pool_net_stop_listen_locked(void)
{
    pool_net_raw_stop_listen();

    /* Shut the listener down BEFORE kthread_stop(): a thread parked in
     * kernel_accept() is not woken by kthread_stop() (the stop flag is
     * only tested between accepts), and waiting for kthread_stop() to
     * return before the shutdown is what hung rmmod / poolctl stop /
     * re-LISTEN. The SO_RCVTIMEO on the listener bounds that wait to
     * <=1 s on its own; the shutdown makes it immediate. Safe here:
     * pool.listen_sock is module-global, used only by
     * pool_listen_thread_fn(), and this function holds pool_listen_lock
     * with no other listener thread running. The socket is released only
     * after the thread has exited, so the thread never touches a
     * released socket. */
    if (pool.listen_sock) {
        kernel_sock_shutdown(pool.listen_sock, SHUT_RDWR);
        pool.listening = 0;
    }

    if (pool.listen_thread) {
        kthread_stop(pool.listen_thread);
        /* Drops the reference taken just after kthread_run() above. After
         * kthread_stop() the thread has exited, so this is the last put. */
        put_task_struct(pool.listen_thread);
        pool.listen_thread = NULL;
    }
    /* No new handshakes now; unblock the ones still on the workqueue */
    pool_session_hs_abort_all();
    if (pool.listen_sock) {
        sock_release(pool.listen_sock);
        pool.listen_sock = NULL;
    }
}

void pool_net_stop_listen(void)
{
    mutex_lock(&pool_listen_lock);
    pool_net_stop_listen_locked();
    mutex_unlock(&pool_listen_lock);
}

/*
 * Open a TCP connection to a peer. The v2 handshake runs over TCP only:
 * the raw IP 253 transport does not carry it (see pool_session_connect).
 */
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

    ret = kernel_connect(sock, pool_sockaddr(&saddr), slen, 0);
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
 * Handshake packets (v2/v3): sent before a session exists, so no
 * encryption, a zero HMAC field and zero seq/ack. The header timestamp is
 * the sender's wall clock in nanoseconds: the server checks an INIT's
 * against its own (spec 13.8, P10). ts_out returns the value sent.
 *
 * The version is a parameter rather than a module constant because the same
 * function carries both the handshake, which is always POOL_VERSION on the
 * wire, and the session's own DATA/CLOSE once one exists at v3.
 */
int pool_net_send_plain(struct socket *sock, uint8_t type, uint8_t version,
                        const uint8_t session_id[POOL_SESSION_ID_SIZE],
                        const void *payload, int payload_len,
                        uint64_t *ts_out)
{
    struct pool_header *hdr;
    uint8_t *buf;
    uint64_t ts;
    int ret;

    /*
     * payload_len travels as be16 (pool_proto.h), so 65535 is the ceiling
     * whether or not POOL_MAX_PAYLOAD is ever widened: refuse above it
     * rather than wrap.
     */
    if (!sock || payload_len < 0 || payload_len > POOL_NET_MAX_PAYLOAD)
        return -EINVAL;

    /* Header and payload in one write: one segment, no Nagle delay */
    buf = kzalloc(sizeof(*hdr) + payload_len, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;
    hdr = (struct pool_header *)buf;
    hdr->ver_type = (version << 4) | (type & 0x0F);
    if (session_id)
        memcpy(hdr->session_id, session_id, POOL_SESSION_ID_SIZE);
    ts = ktime_get_real_ns();
    hdr->timestamp = cpu_to_be64(ts);
    hdr->payload_len = cpu_to_be16(payload_len);
    if (payload_len > 0)
        memcpy(buf + sizeof(*hdr), payload, payload_len);

    ret = pool_net_send_raw(sock, buf, sizeof(*hdr) + payload_len);
    kfree(buf);
    if (ret < 0)
        return ret;
    if (ts_out)
        *ts_out = ts;
    return 0;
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
