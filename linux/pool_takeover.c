// SPDX-License-Identifier: GPL-2.0
/*
 * pool_takeover.c - POOL on any TCP port a userspace listener owns
 *
 * A connection accepted by a userspace listener is watched until its
 * application first reads or writes it. If the stream then starts with a
 * POOL INIT header of the kind the module's own listener answers
 * (ver_type 0x50: version 5, type INIT; an INIT's payload length; the
 * timestamp within +-30 s, P10), the module runs the handshake on that
 * connection with the same code, puzzle (P11), limits and keys as on its
 * own port (pool_session_accept_now), and the application reads and writes
 * plaintext: channel 0 of the session, as pool_bridge and the shim use.
 *
 * Anything else stays plain TCP and is left alone from then on: other
 * first bytes, a header that does not check out, an application that
 * writes first (SSH, SMTP), a non-blocking first read before a whole
 * header is there, no node identity, integrity in doubt (T8), or the
 * "takeover" parameter off. Kernel listeners, the module's own among
 * them, are never watched.
 *
 * How, in the manner of kTLS: when a listener clones a child (tracepoint
 * inet_sock_set_state, LISTEN -> SYN_RECV), the child gets a copy of
 * tcp_prot/tcpv6_prot whose recvmsg, sendmsg, close, ioctl, getsockopt,
 * splice_eof and sock_is_readable are this file's, held as a TCP ULP
 * named "pool" so that nothing else (kTLS, sockmap) stacks on it and the
 * kernel releases it when the socket is destroyed. A plain-TCP decision
 * puts the stock proto back. Once POOL is decided the application's
 * socket operations read splices through recvmsg too, and the module
 * reads and writes the connection through a struct socket of its own
 * (the ksock) whose operations call the stock TCP functions.
 *
 * Unloading: every watched or POOL socket holds a module reference, so
 * rmmod waits until they are plain TCP or closed. Calls that loaded this
 * file's pointers just before a socket was handed back are counted and
 * waited for at exit, and so is a handshake this file queued (TKO-02).
 */

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/version.h>
#include <linux/slab.h>
#include <linux/net.h>
#include <linux/kthread.h>
#include <linux/sched/signal.h>
#include <linux/refcount.h>
#include <linux/wait.h>
#include <linux/wait_bit.h>
#include <linux/uio.h>
#include <linux/workqueue.h>
#include <linux/sockios.h>
#include <linux/sockptr.h>
#include <asm/ioctls.h>
#include <linux/tracepoint.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <net/inet_connection_sock.h>
#if IS_ENABLED(CONFIG_IPV6)
#include <net/transp_v6.h>
#endif

#include "pool_internal.h"

static bool pool_tko_on = true;
module_param_named(takeover, pool_tko_on, bool, 0644);
MODULE_PARM_DESC(takeover,
                 "Answer POOL on any TCP port a userspace listener owns (default 1)");

/* An application's port has no POOL_IOC_LISTEN_EX of its own, so the
 * policy its POOL clients meet is the node's, here: the POOL_LISTEN_*
 * bits, 0 (node identities only) unless the operator says otherwise */
static unsigned int pool_tko_admit;
module_param_named(takeover_admit, pool_tko_admit, uint, 0644);
MODULE_PARM_DESC(takeover_admit,
                 "Who a POOL client on an application's port may be: 0 a node identity (default), 1 a node or an ephemeral client, 2 only an allowlisted node, 3 only an allowlisted identity");

uint8_t pool_takeover_admit_flags(void)
{
    return (uint8_t)(READ_ONCE(pool_tko_admit) & POOL_LISTEN_FLAGS_ALL);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0) && defined(CONFIG_TASKS_RCU)

#define POOL_TKO_MAGIC     0x504f4f4c544b4f31ULL  /* "POOLTKO1" */

/* struct proto's recvmsg lost its addr_len argument in some 7.0 kernels
 * (Ubuntu 26.04's, not upstream 7.0); Kbuild reads which from sock.h */
#ifdef POOL_PROTO_RECVMSG_ADDR_LEN
#define POOL_TKO_RECV_ARGS      , int *addr_len
#define POOL_TKO_RECV_PASS(a)   , (a)
#else
#define POOL_TKO_RECV_ARGS
#define POOL_TKO_RECV_PASS(a)
#endif
/* A blocking first read with part of an INIT header waits this long for
 * the rest. POOL clients write the 48-byte header in one write (one
 * segment), so this only bounds what a stream starting with '@' waits. */
#define POOL_TKO_SNIFF_MS  250

enum {
    POOL_TKO_WATCH = 0,  /* nothing read or written yet */
    POOL_TKO_TCP,        /* plain TCP: the stock proto is back */
    POOL_TKO_HS,         /* a POOL INIT came: the handshake runs */
    POOL_TKO_POOL,       /* session established */
    POOL_TKO_DONE,       /* the handshake failed: EOF */
};

struct pool_tko {
    u64 magic;
    refcount_t ref;
    struct sock *sk;
    int state;                    /* POOL_TKO_* */
    int closing;                  /* the application is closing the socket */
    int close_sent;               /* CLOSE packet sent (shutdown/teardown) */
    unsigned long first_jiffies;  /* part of a header was first seen */
    struct mutex lock;            /* the decision; readers */
    struct mutex wlock;           /* writers; also held while t->sess is cleared */
    spinlock_t slock;             /* closing, sess, ksock */
    /* Once POOL_TKO_POOL. Set by pool_tko_work_fn under slock, cleared by
     * pool_tko_teardown under wlock+slock (TKO-01): a writer holds wlock
     * for as long as it dereferences this, so it never sees it go NULL. */
    struct pool_session *sess;
    struct socket *ksock;         /* the module's handle on the connection */
    long k_rcvtimeo;              /* the module's receive timeout (jiffies) */
    /* The message being read, detached. pool_tko_put owns it: it is
     * freed there and only there (TKO-05), because the last reference is
     * always the one that can see no reader is left. Readers hold t->lock. */
    struct pool_rx_entry *part;
    u32 part_off;
    struct work_struct work;
    /* Whether pool_tko_enter() at the queue site handed this work a module
     * reference to drop. A queued work and the work item's execution are two
     * pool_tko_calls increments with one decrement between them unless the
     * second one reuses the first's result -- which is what this records. */
    bool work_held;
    struct rcu_head rcu;
};

/* [0] IPv4, [1] IPv6 (and IPv4-mapped on an IPv6 listener) */
static struct proto pool_tko_prot[2];
static const struct proto *pool_tko_tcp[2];
static const struct proto_ops *pool_tko_base[2];
static struct proto_ops pool_tko_kops[2];   /* the module's ksock */
static struct proto_ops pool_tko_aops[2];   /* the application's, once POOL */

static struct tracepoint *pool_tko_tp;
static int pool_tko_live;
static int pool_tko_draining;
static atomic_t pool_tko_calls = ATOMIC_INIT(0);

static void pool_tko_work_fn(struct work_struct *w);
static const struct tcp_ulp_ops pool_tko_ulp;

static int pool_tko_idx(const struct sock *sk)
{
    return pool_tko_tcp[1] && sk->sk_prot_creator == pool_tko_tcp[1];
}

/* ---- references ---- */

static void pool_tko_put(struct pool_tko *t)
{
    if (!refcount_dec_and_test(&t->ref))
        return;
    if (t->part) {
        kfree(t->part->data);
        kfree(t->part);
        t->part = NULL;
    }
    WRITE_ONCE(t->magic, 0);
    kfree_rcu(t, rcu);
}

/* Calls into this file's proto functions are counted, so that unloading
 * waits for those that loaded the pointers before a socket was handed
 * back. The queued handshake work counts as one too (TKO-02): it is a
 * call into this file that happens after the caller has returned, and
 * pool_takeover_exit has no other way to wait for it. */
/* The module refcount cannot fail on the way in: whoever calls this holds
 * a reference already, except pool_tko_work_fn, which holds the ULP's.
 * Callers with no use for the result cast it to void; a false return
 * only means the module was going away under them. */
static bool pool_tko_enter(void)
{
    atomic_inc(&pool_tko_calls);
    return try_module_get(THIS_MODULE);
}

static void pool_tko_leave(bool held)
{
    if (held)
        module_put(THIS_MODULE);
    if (atomic_dec_and_test(&pool_tko_calls) && READ_ONCE(pool_tko_draining))
        wake_up_var(&pool_tko_calls);
}

/* rcu_read_lock held; no reference taken */
static struct pool_tko *pool_tko_peek_rcu(struct sock *sk)
{
    struct inet_connection_sock *icsk = inet_csk(sk);
    struct pool_tko *t;

    if (READ_ONCE(icsk->icsk_ulp_ops) != &pool_tko_ulp)
        return NULL;
    t = rcu_dereference(icsk->icsk_ulp_data);
    if (!t || READ_ONCE(t->magic) != POOL_TKO_MAGIC || t->sk != sk)
        return NULL;
    return t;
}

static struct pool_tko *pool_tko_get(struct sock *sk)
{
    struct pool_tko *t;

    rcu_read_lock();
    t = pool_tko_peek_rcu(sk);
    if (t && !refcount_inc_not_zero(&t->ref))
        t = NULL;
    rcu_read_unlock();
    return t;
}

/* Wake everything waiting on the application's socket: poll, epoll and
 * this file's waits look again at what they wait for. */
static void pool_tko_wake(struct sock *sk)
{
    struct socket_wq *wq;

    rcu_read_lock();
    wq = rcu_dereference(sk->sk_wq);
    if (skwq_has_sleeper(wq))
        wake_up_interruptible_all(&wq->wait);
    rcu_read_unlock();
    sk_wake_async(sk, SOCK_WAKE_WAITD, POLL_IN);
}

/* ---- back to the stock functions ---- */

/* lock_sock held. The caller drops the ULP's references
 * (pool_tko_drop_ulp) after release_sock. */
static void pool_tko_to_tcp_locked(struct sock *sk, struct pool_tko *t)
{
    struct inet_connection_sock *icsk = inet_csk(sk);
    int i = pool_tko_idx(sk);

    WRITE_ONCE(t->state, POOL_TKO_TCP);
    if (sk->sk_socket && READ_ONCE(sk->sk_socket->ops) == &pool_tko_aops[i])
        WRITE_ONCE(sk->sk_socket->ops, pool_tko_base[i]);
    if (READ_ONCE(sk->sk_prot) == &pool_tko_prot[i])
        WRITE_ONCE(sk->sk_prot, sk->sk_prot_creator);
    rcu_assign_pointer(icsk->icsk_ulp_data, NULL);
    WRITE_ONCE(icsk->icsk_ulp_ops, NULL);
}

static void pool_tko_drop_ulp(struct pool_tko *t)
{
    pool_tko_put(t);
    module_put(THIS_MODULE);
}

/* ---- what the stream starts with ---- */

/* Copy up to want bytes the application has not read, without taking
 * them. lock_sock held. */
static int pool_tko_peek_locked(struct sock *sk, u8 *buf, int want)
{
    struct tcp_sock *tp = tcp_sk(sk);
    struct sk_buff *skb;
    u32 seq = tp->copied_seq;
    int got = 0;

    skb_queue_walk(&sk->sk_receive_queue, skb) {
        u32 off = seq - TCP_SKB_CB(skb)->seq;

        if (TCP_SKB_CB(skb)->tcp_flags & TCPHDR_SYN)
            off--;
        if (off < skb->len) {
            int n = min_t(int, skb->len - off, want - got);

            if (skb_copy_bits(skb, off, buf + got, n))
                break;
            got += n;
            seq += n;
            if (got == want)
                break;
        }
        if (TCP_SKB_CB(skb)->tcp_flags & TCPHDR_FIN)
            break;
    }
    return got;
}

enum { POOL_TKO_V_WAIT, POOL_TKO_V_TCP, POOL_TKO_V_POOL };

/* What the module's listener starts a handshake for (pool_hs_serve,
 * pool_hs_on_init): a version 4 INIT whose payload fits, whose timestamp
 * is within the spec 13.8 window (P10). */
static int pool_tko_verdict(const u8 *h, int n)
{
    __be64 bts;
    __be16 bpl;
    u64 ts, now, d;
    u16 plen;

    if (n < 1)
        return POOL_TKO_V_WAIT;
    if (h[0] != ((POOL_VERSION << 4) | POOL_PKT_INIT))
        return POOL_TKO_V_TCP;
    if (n < POOL_HEADER_SIZE)
        return POOL_TKO_V_WAIT;

    memcpy(&bts, h + offsetof(struct pool_header, timestamp), sizeof(bts));
    memcpy(&bpl, h + offsetof(struct pool_header, payload_len), sizeof(bpl));
    ts = be64_to_cpu(bts);
    plen = be16_to_cpu(bpl);
    now = ktime_get_real_ns();
    d = ts > now ? ts - now : now - ts;
    if (d > (u64)POOL_HS2_TS_WINDOW_SEC * NSEC_PER_SEC)
        return POOL_TKO_V_TCP;
    if (plen < POOL_HS2_INIT_MIN || plen > POOL_HS_BUF_SIZE)
        return POOL_TKO_V_TCP;
    return POOL_TKO_V_POOL;
}

static bool pool_tko_stream_ended(struct sock *sk)
{
    return READ_ONCE(sk->sk_err) ||
           (READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN) ||
           sock_flag(sk, SOCK_DONE) ||
           !((1 << READ_ONCE(sk->sk_state)) & TCPF_ESTABLISHED);
}

/* Wait for more than have unread bytes, the stream's end or a decision
 * made elsewhere, at most until the sniff deadline when part of a header
 * is there. */
static int pool_tko_wait_bytes(struct sock *sk, struct pool_tko *t,
                               int have, long *timeo)
{
    long w = *timeo, left;

    if (have > 0) {
        long s = (long)(t->first_jiffies +
                        msecs_to_jiffies(POOL_TKO_SNIFF_MS) - jiffies);

        w = min_t(long, w, max_t(long, s, 1));
    }
    left = wait_event_interruptible_timeout(*sk_sleep(sk),
               tcp_inq(sk) > have || pool_tko_stream_ended(sk) ||
               READ_ONCE(t->state) != POOL_TKO_WATCH ||
               !READ_ONCE(pool_tko_on),
               w);
    if (left < 0)
        return sock_intr_errno(*timeo);
    if (*timeo != MAX_SCHEDULE_TIMEOUT)
        *timeo = max_t(long, *timeo - (w - left), 0);
    return 0;
}

/*
 * Decide, at the application's first read (write = false) or write,
 * whether the stream is POOL. Returns POOL_TKO_TCP, _HS, _POOL or _DONE,
 * or -EAGAIN / a signal error while it cannot tell yet.
 */
static int pool_tko_settle(struct sock *sk, struct pool_tko *t, bool write,
                           long *timeo)
{
    int i = pool_tko_idx(sk);
    u8 h[POOL_HEADER_SIZE];
    struct socket *so;
    struct tcp_sock *tp = tcp_sk(sk);
    bool ok;
    int st, n, v, err;

    /* TKO-12: t->lock is held across lock_sock/release_sock below, so a
     * stalled application can hold the decision mutex for up to
     * POOL_TKO_SNIFF_MS. That is the point, not a defect: the decision
     * has to be atomic against another thread's close() and against the
     * queued work's own state change, and the sniff bound is what makes
     * the hold finite. Dropping the mutex around lock_sock would let a
     * second thread decide twice. */
    for (;;) {
        if (mutex_lock_interruptible(&t->lock))
            return sock_intr_errno(*timeo);
        st = READ_ONCE(t->state);
        if (st != POOL_TKO_WATCH) {
            mutex_unlock(&t->lock);
            return st;
        }
        ok = READ_ONCE(pool_tko_on) && pool_ident_loaded() &&
             !READ_ONCE(pool.integrity_compromised);

        n = 0;
        lock_sock(sk);
        so = sk->sk_socket;
        if (!ok || !so || !so->file || !pool_tko_base[i] ||
            READ_ONCE(so->ops) != pool_tko_base[i] || tp->urg_data) {
            v = POOL_TKO_V_TCP;
        } else if (tp->bytes_received !=
                   (u64)(u32)(tp->rcv_nxt - tp->copied_seq)) {
            /* the application took bytes some other way (splice) */
            v = POOL_TKO_V_TCP;
        } else {
            n = pool_tko_peek_locked(sk, h, sizeof(h));
            v = pool_tko_verdict(h, n);
            if (v == POOL_TKO_V_WAIT) {
                if (write || pool_tko_stream_ended(sk)) {
                    v = POOL_TKO_V_TCP;
                } else if (n > 0) {
                    if (!t->first_jiffies)
                        t->first_jiffies = jiffies | 1;
                    if (!*timeo ||
                        time_after_eq(jiffies, t->first_jiffies +
                                      msecs_to_jiffies(POOL_TKO_SNIFF_MS)))
                        v = POOL_TKO_V_TCP;
                }
            }
        }
        if (v == POOL_TKO_V_TCP) {
            pool_tko_to_tcp_locked(sk, t);
        } else if (v == POOL_TKO_V_POOL) {
            WRITE_ONCE(t->state, POOL_TKO_HS);
            /* the module's reader is woken by every segment */
            WRITE_ONCE(sk->sk_rcvlowat, 1);
            /* splice reads go through recvmsg: plaintext */
            WRITE_ONCE(so->ops, &pool_tko_aops[i]);
        }
        release_sock(sk);

        if (v == POOL_TKO_V_TCP) {
            mutex_unlock(&t->lock);
            pool_tko_drop_ulp(t);
            return POOL_TKO_TCP;
        }
        if (v == POOL_TKO_V_POOL) {
            /* The work's own reference and the module's own (TKO-02): the
             * queued work is this file's work, and pool_takeover_exit waits
             * on pool_tko_calls rather than on any work item.
             *
             * The module reference taken here is the one pool_tko_work_fn
             * drops at its end -- that is what work_held records. The two
             * used to be independent enters and one leave, so every queued
             * handshake stranded pool_tko_calls at +1 for the life of the
             * module and pool_takeover_exit's wait_var_event never returned:
             * "rmmod: ERROR: Module pool is in use" with a refcount that
             * would not fall, on a module whose only outstanding work had
             * finished. */
            refcount_inc(&t->ref);           /* the work's */
            t->work_held = pool_tko_enter();
            queue_work(pool.wq, &t->work);
            mutex_unlock(&t->lock);
            return POOL_TKO_HS;
        }
        mutex_unlock(&t->lock);
        if (!*timeo)
            return -EAGAIN;
        err = pool_tko_wait_bytes(sk, t, n, timeo);
        if (err)
            return err;
    }
}

/* Plain TCP from now on, whatever the stream holds (TCP_ZEROCOPY_RECEIVE) */
static void pool_tko_force_tcp(struct sock *sk, struct pool_tko *t)
{
    bool dropped = false;

    mutex_lock(&t->lock);
    lock_sock(sk);
    if (READ_ONCE(t->state) == POOL_TKO_WATCH) {
        pool_tko_to_tcp_locked(sk, t);
        dropped = true;
    }
    release_sock(sk);
    mutex_unlock(&t->lock);
    if (dropped)
        pool_tko_drop_ulp(t);
}

/* FIN to the peer, EOF to every reader */
static void pool_tko_shut(struct sock *sk)
{
    lock_sock(sk);
    WRITE_ONCE(sk->sk_shutdown, sk->sk_shutdown | SHUTDOWN_MASK);
    if (sk->sk_prot_creator->shutdown)
        sk->sk_prot_creator->shutdown(sk, SHUTDOWN_MASK);
    release_sock(sk);
    sk->sk_state_change(sk);
}

/* ---- the module's handle on the connection ---- */

static bool pool_tko_k_ready(struct sock *sk)
{
    return tcp_inq(sk) > 0 || READ_ONCE(sk->sk_err) ||
           (READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN) ||
           sock_flag(sk, SOCK_DONE) ||
           ((current->flags & PF_KTHREAD) && kthread_should_stop());
}

/* Reads under the module's own timeout (pool_net_set_sock_rcvtimeo),
 * never the application's SO_RCVTIMEO; MSG_WAITALL as TCP has it. */
static int pool_tko_k_recvmsg(struct socket *ks, struct msghdr *m,
                              size_t len, int flags)
{
    struct sock *sk = ks->sk;
    struct pool_tko *t;
    long timeo;
    int alen __maybe_unused = 0, ret = 0, copied = 0;

    if (!sk)
        return -ENOTCONN;
    t = pool_tko_get(sk);
    timeo = (flags & MSG_DONTWAIT) ? 0 :
            (t ? READ_ONCE(t->k_rcvtimeo) : MAX_SCHEDULE_TIMEOUT);
    while ((size_t)copied < len) {
        long w, left;

        ret = sk->sk_prot_creator->recvmsg(sk, m, len - copied,
                                           (flags | MSG_DONTWAIT) & ~MSG_WAITALL
                                           POOL_TKO_RECV_PASS(&alen));
        if (ret > 0) {
            copied += ret;
            if (!(flags & MSG_WAITALL) || (flags & MSG_PEEK))
                break;
            continue;
        }
        if (ret != -EAGAIN || !timeo)
            break;          /* 0: the stream ended; or an error */
        if ((current->flags & PF_KTHREAD) && kthread_should_stop()) {
            ret = -EINTR;
            break;
        }
        /* an application's SO_RCVLOWAT can hold data_ready back: look
         * again at least twice a second */
        w = min_t(long, timeo, HZ / 2);
        left = wait_event_interruptible_timeout(*sk_sleep(sk),
                                                pool_tko_k_ready(sk), w);
        if (left < 0) {
            ret = (int)left;
            break;
        }
        if (timeo != MAX_SCHEDULE_TIMEOUT)
            timeo = max_t(long, timeo - (w - left), 0);
    }
    if (t)
        pool_tko_put(t);
    return copied ? copied : ret;
}

static int pool_tko_k_sendmsg(struct socket *ks, struct msghdr *m, size_t len)
{
    struct sock *sk = ks->sk;

    if (!sk)
        return -ENOTCONN;
    return sk->sk_prot_creator->sendmsg(sk, m, len);
}

static int pool_tko_k_release(struct socket *ks)
{
    struct sock *sk = ks->sk;
    struct pool_tko *t;

    /* The ksock's module reference, taken in pool_tko_ksock (TKO-03). A
     * sock_create_lite'd socket never has a struct file, so f_op->owner
     * does not pin the module and nothing else would. */
    module_put(THIS_MODULE);
    if (!sk)
        return 0;
    ks->sk = NULL;
    t = pool_tko_get(sk);
    if (!WARN_ON_ONCE(!t)) {
        spin_lock(&t->slock);
        if (t->ksock == ks)
            t->ksock = NULL;
        spin_unlock(&t->slock);
        pool_tko_put(t);    /* the ksock's */
        pool_tko_put(t);    /* this function's */
    }
    sock_put(sk);
    return 0;
}

/* The ksock's send timeout, mirroring pool_net.c's POOL_SEND_TIMEOUT_SEC
 * (file-static there, so this file keeps its own copy). pool_net_set_sndtimeo
 * is static to pool_net.c for the same reason. Without it a peer that stops
 * reading parks the ksock's kernel_sendmsg forever, and the heartbeat
 * sweep (pool_telemetry.c) waits on send_lock behind it. */
static void pool_tko_set_sndtimeo(struct socket *sock, int seconds)
{
    struct __kernel_sock_timeval tv;
    sockptr_t optval;

    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    optval = KERNEL_SOCKPTR(&tv);
    sock_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO_NEW, optval, sizeof(tv));
}

static int pool_tko_ksock(struct pool_tko *t, struct socket **out)
{
    struct sock *sk = t->sk;
    int i = pool_tko_idx(sk);
    struct socket *ks;
    int err;

    if (!pool_tko_base[i])
        return -EPROTONOSUPPORT;
    err = sock_create_lite(sk->sk_family, SOCK_STREAM, IPPROTO_TCP, &ks);
    if (err)
        return err;
    ks->ops = &pool_tko_kops[i];
    ks->state = SS_CONNECTED;
    /* The ksock's own reference, dropped in pool_tko_k_release (TKO-03).
     * pool_tko_kops has no owner: there is no struct file to pin it with. */
    if (!try_module_get(THIS_MODULE)) {
        sock_release(ks);
        return -ENODEV;
    }
    sock_hold(sk);
    ks->sk = sk;
    refcount_inc(&t->ref);   /* the ksock's, dropped in pool_tko_k_release */
    WRITE_ONCE(t->k_rcvtimeo, MAX_SCHEDULE_TIMEOUT);
    spin_lock(&t->slock);
    t->ksock = ks;
    spin_unlock(&t->slock);
    *out = ks;
    return 0;
}

/* The handshake, on pool.wq and counted against POOL_HS_MAX_INFLIGHT
 * with the listener's */
static void pool_tko_work_fn(struct work_struct *w)
{
    struct pool_tko *t = container_of(w, struct pool_tko, work);
    struct sock *sk = t->sk;
    struct socket *ks = NULL;
    bool held;
    int idx, closing;

    /* The module's own reference for this queued call, taken where the
     * work was queued (TKO-02), and dropped at the end. pool.wq is
     * WQ_UNBOUND with no max_active, so nothing else bounds how long this
     * runs after pool_takeover_exit returned: the count in
     * pool_tko_calls is what makes rmmod wait for it.
     *
     * Reuse the reference the queue site took rather than taking a second
     * one. Two enters and one leave left pool_tko_calls one high forever,
     * so pool_takeover_exit's wait_var_event waited on a count nothing
     * would ever bring to zero. */
    held = t->work_held ? true : pool_tko_enter();

    idx = pool_tko_ksock(t, &ks);
    if (!idx) {
        pool_net_set_nodelay(ks);            /* as on 9253: Nagle off */
        /* Bound the ksock's sends (POOL_SEND_TIMEOUT_SEC in pool_net.c):
         * a peer that stops reading must not park the module's sends
         * forever. */
        pool_tko_set_sndtimeo(ks, 10);
        idx = pool_session_accept_now(ks);   /* owns ks */
    }

    if (idx >= 0 && WARN_ON_ONCE(pool.sessions[idx].takeover != t)) {
        pool_session_close(&pool.sessions[idx]);
        idx = -EPROTO;
    }
    spin_lock(&t->slock);
    closing = t->closing;
    if (idx >= 0 && !closing) {
        t->sess = &pool.sessions[idx];
        WRITE_ONCE(t->state, POOL_TKO_POOL);
    } else {
        WRITE_ONCE(t->state, POOL_TKO_DONE);
    }
    spin_unlock(&t->slock);

    if (idx >= 0 && closing)
        pool_session_close_takeover(&pool.sessions[idx], t);
    else if (idx >= 0)
        pr_info("POOL: session %d on TCP port %u (any-port)\n", idx,
                ntohs(inet_sk(sk)->inet_sport));
    else if (!closing)
        pool_tko_shut(sk);
    pool_tko_wake(sk);
    pool_tko_put(t);
    pool_tko_leave(held);
}

/* ---- plaintext for the application ---- */

static bool pool_tko_ended(struct pool_tko *t)
{
    struct pool_session *s;
    int st = READ_ONCE(t->state);

    if (st == POOL_TKO_DONE)
        return true;
    if (st != POOL_TKO_POOL)
        return false;
    s = READ_ONCE(t->sess);
    return !s || !pool_session_usable(s);
}

/* The peer ended the session with CLOSE: the stream ends cleanly, even
 * if the TCP connection under it is reset afterwards */
static bool pool_tko_clean_end(struct pool_tko *t)
{
    struct pool_session *s = READ_ONCE(t->sess);

    return READ_ONCE(t->state) == POOL_TKO_POOL && s &&
           READ_ONCE(s->peer_closed);
}

static bool pool_tko_has_data(struct pool_tko *t)
{
    struct pool_session *s;
    bool r;

    if (READ_ONCE(t->part))
        return true;
    s = READ_ONCE(t->sess);
    if (!s)
        return false;
    spin_lock(&s->rx_lock);
    r = !list_empty(&s->rx_queue);
    spin_unlock(&s->rx_lock);
    return r;
}

static bool pool_tko_readable(struct sock *sk, struct pool_tko *t)
{
    return pool_tko_has_data(t) || pool_tko_ended(t) ||
           READ_ONCE(sk->sk_err);
}

/* The next stream message (channel 0) into t->part. t->lock held, and so
 * is pool_tko_teardown's read of t->sess, so t->sess cannot go away here
 * (TKO-01); its NULL check covers the not-yet-POOLED cases. */
static bool pool_tko_head(struct pool_tko *t)
{
    struct pool_session *s = t->sess;
    struct pool_rx_entry *e;

    if (t->part)
        return true;
    if (!s)
        return false;
    for (;;) {
        e = NULL;
        spin_lock(&s->rx_lock);
        if (!list_empty(&s->rx_queue)) {
            e = list_first_entry(&s->rx_queue, struct pool_rx_entry, list);
            list_del(&e->list);
        }
        spin_unlock(&s->rx_lock);
        if (!e)
            return false;
        if (e->channel == 0 && e->len) {
            t->part_off = 0;
            WRITE_ONCE(t->part, e);
            return true;
        }
        /* only channel 0 carries the stream: give the room back */
        pool_credit_used(s, e->channel, e->len);
        kfree(e->data);
        kfree(e);
    }
}

/* t->part was read to its end: its credit comes back (spec 14.3). Called
 * with t->part set and t->lock held, so t->sess is as live as in
 * pool_tko_head (TKO-01). t->part's data and credit are dropped here;
 * only the pointer stays for pool_tko_put (TKO-05). */
static void pool_tko_consumed(struct pool_tko *t)
{
    struct pool_rx_entry *e = t->part;

    WRITE_ONCE(t->part, NULL);
    t->part_off = 0;
    pool_credit_used(t->sess, e->channel, e->len);
    kfree(e->data);
    kfree(e);
}

static int pool_tko_inq(struct pool_tko *t)
{
    struct pool_session *s;
    struct pool_rx_entry *e;
    u64 n = 0;

    mutex_lock(&t->lock);
    if (t->part)
        n = t->part->len - t->part_off;
    s = t->sess;
    if (s) {
        spin_lock(&s->rx_lock);
        list_for_each_entry(e, &s->rx_queue, list)
            if (e->channel == 0)
                n += e->len;
        spin_unlock(&s->rx_lock);
    }
    mutex_unlock(&t->lock);
    return (int)min_t(u64, n, INT_MAX);
}

/* While the handshake runs: 0 once it ended either way */
static int pool_tko_wait_hs(struct sock *sk, struct pool_tko *t, long *timeo)
{
    while (READ_ONCE(t->state) == POOL_TKO_HS) {
        long left;

        if (!*timeo)
            return -EAGAIN;
        left = wait_event_interruptible_timeout(*sk_sleep(sk),
                   READ_ONCE(t->state) != POOL_TKO_HS, *timeo);
        if (left < 0)
            return sock_intr_errno(*timeo);
        if (left == 0)
            return -EAGAIN;
        if (*timeo != MAX_SCHEDULE_TIMEOUT)
            *timeo = left;
    }
    return 0;
}

static int pool_tko_read(struct sock *sk, struct pool_tko *t,
                         struct msghdr *msg, size_t len, int flags)
{
    long timeo = sock_rcvtimeo(sk, flags & MSG_DONTWAIT);
    size_t copied = 0, target;
    int err = 0;

    if (flags & MSG_OOB)
        return -EINVAL;
    if (len > INT_MAX)
        len = INT_MAX;
    err = pool_tko_wait_hs(sk, t, &timeo);
    if (err)
        return err;
    target = (flags & MSG_WAITALL) ? len : min_t(size_t, len, 1);

    if (mutex_lock_interruptible(&t->lock))
        return sock_intr_errno(timeo);
    while (copied < len) {
        long left;

        if (pool_tko_head(t)) {
            struct pool_rx_entry *e = t->part;
            size_t n = min_t(size_t, len - copied, e->len - t->part_off);

            if (!(flags & MSG_TRUNC) &&
                copy_to_iter(e->data + t->part_off, n, &msg->msg_iter) != n) {
                err = -EFAULT;
                break;
            }
            copied += n;
            if (flags & MSG_PEEK)
                break;
            t->part_off += n;
            if (t->part_off == e->len)
                pool_tko_consumed(t);
            continue;
        }
        if (copied >= target)
            break;
        if (pool_tko_ended(t) || READ_ONCE(sk->sk_err)) {
            if (!copied && READ_ONCE(sk->sk_err) && !pool_tko_clean_end(t))
                err = sock_error(sk);
            break;
        }
        if (!timeo) {
            err = -EAGAIN;
            break;
        }
        if (signal_pending(current)) {
            err = sock_intr_errno(timeo);
            break;
        }
        mutex_unlock(&t->lock);
        left = wait_event_interruptible_timeout(*sk_sleep(sk),
                                                pool_tko_readable(sk, t), timeo);
        mutex_lock(&t->lock);
        if (left < 0) {
            err = sock_intr_errno(timeo);
            break;
        }
        if (left == 0) {
            err = -EAGAIN;
            break;
        }
        if (timeo != MAX_SCHEDULE_TIMEOUT)
            timeo = left;
    }
    mutex_unlock(&t->lock);
    return copied ? (int)copied : err;
}

/* Stream bytes per DATA packet: what pool_data_send sends unfragmented */
static size_t pool_tko_chunk(struct pool_session *s)
{
    u16 mtu = pool_mtu_effective(s);

    if (mtu < POOL_HEADER_SIZE + POOL_TAG_SIZE + 1)
        return 1;
    return mtu - POOL_HEADER_SIZE - POOL_TAG_SIZE;
}

static int pool_tko_write(struct sock *sk, struct pool_tko *t,
                          struct msghdr *msg, size_t len)
{
    int flags = msg->msg_flags;
    bool nb = flags & MSG_DONTWAIT;
    long timeo = sock_sndtimeo(sk, nb);
    size_t sent = 0, max;
    struct pool_session *s;
    u8 *buf = NULL;
    int err;

    if (flags & MSG_OOB)
        return -EOPNOTSUPP;
    if (len > INT_MAX)
        len = INT_MAX;
    err = pool_tko_wait_hs(sk, t, &timeo);
    if (err)
        goto out;
    if (READ_ONCE(t->state) != POOL_TKO_POOL || pool_tko_ended(t)) {
        err = -EPIPE;
        goto out;
    }
    if (mutex_lock_interruptible(&t->wlock)) {
        err = sock_intr_errno(timeo);
        goto out;
    }
    /* TKO-01: the state check above ran before wlock was taken, and a
     * second thread's close() clears t->sess from inside its own wlock
     * critical section. Re-load it here, under the lock that excludes
     * that writer, and use the local for the rest of the write. */
    s = READ_ONCE(t->sess);
    if (!s) {
        mutex_unlock(&t->wlock);
        err = -EPIPE;
        goto out;
    }
    max = pool_tko_chunk(s);
    buf = kmalloc(max, GFP_KERNEL);
    if (!buf)
        err = -ENOBUFS;
    while (buf && sent < len) {
        size_t n = min_t(size_t, len - sent, max);

        if (READ_ONCE(sk->sk_shutdown) & SEND_SHUTDOWN) {
            err = -EPIPE;
            break;
        }
        /* a non-blocking caller never blocks in the TCP send */
        if (nb && sk_stream_wspace(sk) <
                  (int)(n + POOL_HEADER_SIZE + POOL_TAG_SIZE)) {
            if (sk->sk_socket)
                set_bit(SOCK_NOSPACE, &sk->sk_socket->flags);
            err = -EAGAIN;
            break;
        }
        if (copy_from_iter(buf, n, &msg->msg_iter) != n) {
            err = -EFAULT;
            break;
        }
        err = pool_data_send(s, NULL, 0, buf, (uint32_t)n,
                             nb ? POOL_SEND_NONBLOCK : 0);
        if (err) {
            iov_iter_revert(&msg->msg_iter, n);
            /* no credit for a while: a blocking writer waits on, as on
             * TCP, until a signal or its SO_SNDTIMEO */
            if (err == -ETIMEDOUT && !nb && !pool_tko_ended(t)) {
                if (signal_pending(current)) {
                    err = sock_intr_errno(timeo);
                    break;
                }
                if (timeo != MAX_SCHEDULE_TIMEOUT) {
                    err = -EAGAIN;
                    break;
                }
                continue;
            }
            break;
        }
        sent += n;
    }
    mutex_unlock(&t->wlock);
    kfree(buf);
out:
    if (sent)
        return (int)sent;
    if (err == -ENOTCONN || err == -ECONNRESET)
        err = -EPIPE;
    return sk_stream_error(sk, flags, err);
}

/* ---- this file's proto functions ---- */

static int pool_tko_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
                            int flags POOL_TKO_RECV_ARGS)
{
    bool held = pool_tko_enter();
    struct pool_tko *t = (flags & MSG_ERRQUEUE) ? NULL : pool_tko_get(sk);
    int ret;

    if (t) {
        long timeo = sock_rcvtimeo(sk, flags & MSG_DONTWAIT);
        int st = pool_tko_settle(sk, t, false, &timeo);

        if (st < 0) {
            ret = st;
            goto out;
        }
        if (st != POOL_TKO_TCP) {
#ifdef POOL_PROTO_RECVMSG_ADDR_LEN
            *addr_len = 0;
#endif
            ret = pool_tko_read(sk, t, msg, len, flags);
            goto out;
        }
    }
    ret = sk->sk_prot_creator->recvmsg(sk, msg, len, flags
                                       POOL_TKO_RECV_PASS(addr_len));
out:
    if (t)
        pool_tko_put(t);
    pool_tko_leave(held);
    return ret;
}

static int pool_tko_sendmsg(struct sock *sk, struct msghdr *msg, size_t len)
{
    bool held = pool_tko_enter();
    struct pool_tko *t = pool_tko_get(sk);
    int ret;

    if (t) {
        long timeo = 0;     /* a write decides at once */
        int st = pool_tko_settle(sk, t, true, &timeo);

        if (st < 0) {
            ret = st;
            goto out;
        }
        if (st != POOL_TKO_TCP) {
            ret = pool_tko_write(sk, t, msg, len);
            goto out;
        }
    }
    ret = sk->sk_prot_creator->sendmsg(sk, msg, len);
out:
    if (t)
        pool_tko_put(t);
    pool_tko_leave(held);
    return ret;
}

static int pool_tko_ioctl(struct sock *sk, int cmd, int *karg)
{
    bool held = pool_tko_enter();
    struct pool_tko *t = pool_tko_get(sk);
    int ret;

    if (t && cmd == SIOCINQ && READ_ONCE(t->state) >= POOL_TKO_HS) {
        *karg = pool_tko_inq(t);
        ret = 0;
    } else {
        ret = sk->sk_prot_creator->ioctl(sk, cmd, karg);
    }
    if (t)
        pool_tko_put(t);
    pool_tko_leave(held);
    return ret;
}

/* getsockopt(SOL_POOL, POOL_SO_PEER): is this connection POOL, and who
 * proved what (linux/pool.h). Waits as a first read would for the stream
 * to say whether it is POOL, then for the handshake. */
static int pool_tko_peer(struct sock *sk, struct pool_tko *t, int optname,
                         char __user *optval, int __user *optlen)
{
    struct pool_peer_info pi;
    struct pool_session *s;
    bool nb;
    long timeo;
    int len, st, ret;

    if (optname != POOL_SO_PEER)
        return -ENOPROTOOPT;
    if (get_user(len, optlen))
        return -EFAULT;
    if (len < (int)sizeof(pi))
        return -EINVAL;
    nb = sk->sk_socket && sk->sk_socket->file &&
         (sk->sk_socket->file->f_flags & O_NONBLOCK);
    timeo = sock_rcvtimeo(sk, nb);
    st = pool_tko_settle(sk, t, false, &timeo);
    if (st < 0)
        return st;
    if (st == POOL_TKO_TCP)
        return -ENOPROTOOPT;
    ret = pool_tko_wait_hs(sk, t, &timeo);
    if (ret)
        return ret;

    memset(&pi, 0, sizeof(pi));
    /* t->sess is cleared under wlock (TKO-01) */
    if (mutex_lock_interruptible(&t->wlock))
        return sock_intr_errno(timeo);
    s = READ_ONCE(t->sess);
    if (READ_ONCE(t->state) == POOL_TKO_POOL && s && pool_session_usable(s)) {
        memcpy(pi.peer_node_addr, s->peer_node_addr, POOL_ADDR_SIZE);
        pi.peer_kel_sn = s->peer_kel_sn;
        pi.session_idx = (uint32_t)(s - pool.sessions);
        pi.service_port = s->service_port;
        pi.transport = POOL_TRANSPORT_TCP;
    } else {
        ret = -ENOTCONN;
    }
    mutex_unlock(&t->wlock);
    if (ret)
        return ret;
    len = sizeof(pi);
    if (put_user(len, optlen) || copy_to_user(optval, &pi, sizeof(pi)))
        return -EFAULT;
    return 0;
}

static int pool_tko_getsockopt(struct sock *sk, int level, int optname,
                               char __user *optval, int __user *optlen)
{
    bool held = pool_tko_enter();
    struct pool_tko *t = NULL;
    int ret;

    if (level == SOL_POOL) {
        t = pool_tko_get(sk);
        ret = t ? pool_tko_peer(sk, t, optname, optval, optlen)
                : -ENOPROTOOPT;
        if (t)
            pool_tko_put(t);
        pool_tko_leave(held);
        return ret;
    }
    if (level == SOL_TCP && optname == TCP_ZEROCOPY_RECEIVE)
        t = pool_tko_get(sk);
    if (t && READ_ONCE(t->state) >= POOL_TKO_HS) {
        ret = -EOPNOTSUPP;      /* it would map ciphertext */
    } else {
        if (t)
            pool_tko_force_tcp(sk, t);
        ret = sk->sk_prot_creator->getsockopt(sk, level, optname, optval,
                                              optlen);
    }
    if (t)
        pool_tko_put(t);
    pool_tko_leave(held);
    return ret;
}

static void pool_tko_splice_eof(struct socket *sock)
{
    bool held = pool_tko_enter();
    struct sock *sk = sock->sk;
    struct pool_tko *t = pool_tko_get(sk);

    /* POOL sends every write at once: nothing is held back */
    if ((!t || READ_ONCE(t->state) == POOL_TKO_WATCH) &&
        sk->sk_prot_creator->splice_eof)
        sk->sk_prot_creator->splice_eof(sock);
    if (t)
        pool_tko_put(t);
    pool_tko_leave(held);
}

/* tcp_poll asks this when no TCP bytes wait: plaintext, EOF or a failed
 * handshake make the socket readable */
static bool pool_tko_sock_is_readable(struct sock *sk)
{
    struct pool_tko *t;
    bool r = false;

    rcu_read_lock();
    t = pool_tko_peek_rcu(sk);
    if (t && READ_ONCE(t->state) >= POOL_TKO_HS)
        r = pool_tko_readable(sk, t);
    rcu_read_unlock();
    return r;
}

/* The application closes its socket: the session (or the handshake)
 * ends first, then the stock functions close the connection. */
static void pool_tko_teardown(struct sock *sk, struct pool_tko *t)
{
    struct pool_session *s;
    bool dropped = false;
    int st;

    mutex_lock(&t->lock);
    spin_lock(&t->slock);
    t->closing = 1;
    st = READ_ONCE(t->state);
    s = t->sess;
    spin_unlock(&t->slock);

    if (st == POOL_TKO_HS) {
        pool_tko_shut(sk);          /* the handshake's reads end */
        flush_work(&t->work);       /* and it closes what it made */
    } else if (st == POOL_TKO_POOL && s) {
        pool_session_close_takeover(s, t);
    }
    /* TKO-01: t->sess goes NULL under wlock, the lock pool_tko_write
     * holds for as long as it dereferences it; slock is nested only so
     * the slock-only readers stay race-free. This is reached from
     * proto->close under pool_tko_enter, which pool_takeover_exit waits
     * for, so no caller can be inside pool_tko_write across the clear. */
    mutex_lock(&t->wlock);
    spin_lock(&t->slock);
    WRITE_ONCE(t->sess, NULL);
    spin_unlock(&t->slock);
    mutex_unlock(&t->wlock);
    mutex_unlock(&t->lock);

    lock_sock(sk);
    if (st >= POOL_TKO_HS) {
        struct sk_buff *skb;

        /* Discard unread peer ciphertext (such as echoed DISCOVER/HEARTBEAT
         * frames) so tcp_close() flushes CLOSE + FIN instead of RST. */
        while ((skb = __skb_dequeue(&sk->sk_receive_queue)) != NULL)
            kfree_skb(skb);
        WRITE_ONCE(tcp_sk(sk)->copied_seq, tcp_sk(sk)->rcv_nxt);
    }
    if (inet_csk(sk)->icsk_ulp_ops == &pool_tko_ulp &&
        rcu_access_pointer(inet_csk(sk)->icsk_ulp_data) == t) {
        pool_tko_to_tcp_locked(sk, t);
        dropped = true;
    }
    release_sock(sk);
    if (dropped)
        pool_tko_drop_ulp(t);
}

/* proto_ops.shutdown runs without lock_sock(sk), so sending CLOSE before
 * half-closing the underlying TCP socket cannot deadlock against write/lock. */
static int pool_tko_a_shutdown(struct socket *sock, int how)
{
    bool held = pool_tko_enter();
    struct sock *sk = sock->sk;
    struct pool_tko *t;
    int i, ret = 0;

    if (!sk) {
        pool_tko_leave(held);
        return -ENOTCONN;
    }
    t = pool_tko_get(sk);
    i = pool_tko_idx(sk);

    if (t && (how == SHUT_WR || how == SHUT_RDWR)) {
        if (READ_ONCE(t->state) == POOL_TKO_HS) {
            long timeo = sock_sndtimeo(sk, false);
            (void)pool_tko_wait_hs(sk, t, &timeo);
        }
        mutex_lock(&t->wlock);
        if (READ_ONCE(t->state) == POOL_TKO_POOL && !t->close_sent) {
            struct pool_session *s = READ_ONCE(t->sess);
            if (s && pool_session_usable(s)) {
                (void)pool_net_send_packet(s, POOL_PKT_CLOSE, 0, 0, NULL, 0);
                t->close_sent = 1;
            }
        }
        mutex_unlock(&t->wlock);
    }

    if (pool_tko_base[i] && pool_tko_base[i]->shutdown)
        ret = pool_tko_base[i]->shutdown(sock, how);
    if (t)
        pool_tko_put(t);
    pool_tko_leave(held);
    return ret;
}

static void pool_tko_close(struct sock *sk, long timeout)
{
    bool held = pool_tko_enter();
    struct pool_tko *t = pool_tko_get(sk);

    if (t) {
        pool_tko_teardown(sk, t);
        pool_tko_put(t);
    }
    sk->sk_prot_creator->close(sk, timeout);
    pool_tko_leave(held);
}

/* ---- the ULP ---- */

static int pool_tko_ulp_init(struct sock *sk)
{
    return -EOPNOTSUPP;     /* set by the module only, never by setsockopt */
}

/* Destroy: the socket never reached the application, or did and closed */
static void pool_tko_ulp_release(struct sock *sk)
{
    struct inet_connection_sock *icsk = inet_csk(sk);
    struct pool_tko *t = rcu_dereference_protected(icsk->icsk_ulp_data, 1);

    if (READ_ONCE(sk->sk_prot) == &pool_tko_prot[pool_tko_idx(sk)])
        WRITE_ONCE(sk->sk_prot, sk->sk_prot_creator);
    rcu_assign_pointer(icsk->icsk_ulp_data, NULL);
    if (t) {
        WARN_ON_ONCE(t->sess || t->ksock);
        /* Drop t -- the ULP's reference, taken by pool_tko_probe
         * (TKO-09) -- and ONLY that. Not the module reference.
         *
         * tcp_cleanup_ulp() runs this, and then puts the ULP's module
         * reference itself, unconditionally:
         *
         *      if (icsk->icsk_ulp_ops->release)
         *              icsk->icsk_ulp_ops->release(sk);
         *      module_put(icsk->icsk_ulp_ops->owner);      // net/ipv4/tcp_ulp.c
         *
         * pool_tko_ulp.owner is THIS_MODULE, so pool_tko_probe's
         * try_module_get is answered by that line, not by anything here.
         * Putting it again here dropped it twice for every socket that
         * reached this function.
         *
         * The put of t is still owed: the kernel's module_put touches
         * module->refcnt only, so nothing else releases the
         * refcount_set(&t->ref, 1) from pool_tko_probe and t would leak.
         *
         * Reachability: every route back to plain TCP goes through
         * pool_tko_to_tcp_locked, which NULLs icsk_ulp_data AND
         * icsk_ulp_ops together, and its caller then calls
         * pool_tko_drop_ulp. tcp_cleanup_ulp early-returns on a NULL
         * icsk_ulp_ops, so those sockets never arrive here -- which is
         * why pool_tko_drop_ulp's own module_put is balanced and this
         * one cannot be. What does arrive is a probed child that was
         * never accept()ed: backlog overflow, or an RST while in
         * SYN_RECV. No struct file, so no inet_release, so
         * proto->close never runs, and destroy goes straight to
         * tcp_v4_destroy_sock -> tcp_cleanup_ulp with icsk_ulp_ops
         * still set and t->state still POOL_TKO_WATCH.
         *
         * Dropping the module reference here as well put it twice for
         * one get. module_put is atomic_dec_if_positive, which will not
         * decrement a counter already at its floor, so the second put
         * could not drive it lower -- it warned instead, and clamped.
         * The first socket took the counter to the floor, and every
         * socket after that warned: 16 WARNINGs from
         * kernel/module/main.c's "Failed to put refcount", and lsmod's
         * -1 held steady across the whole rmmod retry loop rather than
         * draining, because -1 is a floor here and not a slope.
         *
         * The state write below is bookkeeping for whoever reads t
         * afterwards, not a signal for the drop: writing it ABOVE the
         * test once made that test read back the value it had just
         * stored, so the condition was false on every call and the pair
         * was dead -- every such socket stranded its t->ref. That is
         * what the steady 7 on lsmod was: seven t leaks, not seven
         * module references. */
        pool_tko_put(t);
        WRITE_ONCE(t->state, POOL_TKO_TCP);
    }
}

/* Right after the probe wrapped a fresh child (keep it). A watched
 * socket that became a listener passes nothing on: its children start
 * as plain TCP. */
static void pool_tko_ulp_clone(const struct request_sock *req,
                               struct sock *newsk, const gfp_t priority)
{
    struct inet_connection_sock *icsk = inet_csk(newsk);
    struct pool_tko *t = rcu_dereference_protected(icsk->icsk_ulp_data, 1);

    /* This child is the wrapped one: the probe already gave it the ULP. */
    if (t && t->sk == newsk)
        return;
    if (READ_ONCE(newsk->sk_prot) == &pool_tko_prot[pool_tko_idx(newsk)])
        WRITE_ONCE(newsk->sk_prot, newsk->sk_prot_creator);
    rcu_assign_pointer(icsk->icsk_ulp_data, NULL);
    icsk->icsk_ulp_ops = NULL;
    if (t) {
        /* A watched listener's children start as plain TCP, so the
         * listener's own ULP reference and module reference end here
         * rather than following the clone (TKO-09). The self-clone case
         * above returns first: that child is the wrapped socket. */
        pool_tko_put(t);
        module_put(THIS_MODULE);
    }
}

static const struct tcp_ulp_ops pool_tko_ulp = {
    .name    = "pool",
    .owner   = THIS_MODULE,
    .init    = pool_tko_ulp_init,
    .release = pool_tko_ulp_release,
    .clone   = pool_tko_ulp_clone,
};

/* ---- watching new connections ---- */

static void pool_tko_probe(void *data, const struct sock *csk,
                           const int oldstate, const int newstate)
{
    struct sock *sk = (struct sock *)csk;
    struct inet_connection_sock *icsk;
    struct pool_tko *t;
    int i;

    if (oldstate != TCP_LISTEN || newstate != TCP_SYN_RECV)
        return;
    if (!READ_ONCE(pool_tko_live) || !READ_ONCE(pool_tko_on) ||
        !READ_ONCE(pool.ident_loaded))
        return;
    if (sk->sk_type != SOCK_STREAM || sk->sk_protocol != IPPROTO_TCP ||
        sk->sk_kern_sock)
        return;
    if (sk->sk_prot_creator == pool_tko_tcp[0])
        i = 0;
    else if (pool_tko_tcp[1] && sk->sk_prot_creator == pool_tko_tcp[1])
        i = 1;
    else
        return;
    if (!pool_tko_base[i])
        return;
    icsk = inet_csk(sk);
    if (icsk->icsk_ulp_ops || READ_ONCE(sk->sk_prot) != sk->sk_prot_creator)
        return;

    t = kzalloc(sizeof(*t), GFP_ATOMIC);
    if (!t)
        return;
    if (!try_module_get(THIS_MODULE)) {     /* the ULP's */
        kfree(t);
        return;
    }
    t->magic = POOL_TKO_MAGIC;
    refcount_set(&t->ref, 1);               /* the ULP's */
    t->sk = sk;
    t->state = POOL_TKO_WATCH;
    t->k_rcvtimeo = MAX_SCHEDULE_TIMEOUT;
    mutex_init(&t->lock);
    mutex_init(&t->wlock);
    spin_lock_init(&t->slock);
    INIT_WORK(&t->work, pool_tko_work_fn);

    rcu_assign_pointer(icsk->icsk_ulp_data, t);
    icsk->icsk_ulp_ops = &pool_tko_ulp;
    WRITE_ONCE(sk->sk_prot, &pool_tko_prot[i]);
}

static void pool_tko_find_tp(struct tracepoint *tp, void *priv)
{
    if (!strcmp(tp->name, "inet_sock_set_state"))
        pool_tko_tp = tp;
}

/* ---- hooks for the session code ---- */

bool pool_takeover_set_rcvtimeo(struct socket *sock, int seconds)
{
    struct pool_tko *t;

    if (sock->ops != &pool_tko_kops[0] && sock->ops != &pool_tko_kops[1])
        return false;
    t = sock->sk ? pool_tko_get(sock->sk) : NULL;
    if (t) {
        WRITE_ONCE(t->k_rcvtimeo, seconds > 0 ? (long)seconds * HZ :
                                                MAX_SCHEDULE_TIMEOUT);
        pool_tko_put(t);
    }
    return true;
}

struct pool_tko *pool_takeover_of(struct socket *sock)
{
    struct pool_tko *t;

    if (sock->ops != &pool_tko_kops[0] && sock->ops != &pool_tko_kops[1])
        return NULL;
    if (!sock->sk)
        return NULL;
    rcu_read_lock();
    t = pool_tko_peek_rcu(sock->sk);
    rcu_read_unlock();
    return t;               /* the ksock holds it */
}

void pool_takeover_wake(struct pool_session *sess)
{
    struct pool_tko *t = READ_ONCE(sess->takeover);

    if (t)
        pool_tko_wake(t->sk);
}

/* The socket operations of a family's TCP sockets (inet_stream_ops,
 * inet6_stream_ops), read from a socket: older kernels do not export
 * inet6_stream_ops. NULL (that family is never watched) if the family
 * is off. */
static const struct proto_ops *pool_tko_stream_ops(int family)
{
    const struct proto_ops *ops;
    struct socket *s;

    if (sock_create_kern(&init_net, family, SOCK_STREAM, IPPROTO_TCP, &s))
        return NULL;
    ops = s->ops;
    sock_release(s);
    return ops;
}

int pool_takeover_init(void)
{
    int i, ret;

    pool_tko_tcp[0] = &tcp_prot;
    pool_tko_base[0] = pool_tko_stream_ops(AF_INET);
#if IS_ENABLED(CONFIG_IPV6)
    pool_tko_tcp[1] = &tcpv6_prot;
    pool_tko_base[1] = pool_tko_stream_ops(AF_INET6);
#endif
    for (i = 0; i < 2; i++) {
        struct proto *p = &pool_tko_prot[i];

        if (!pool_tko_tcp[i] || !pool_tko_base[i])
            continue;
        *p = *pool_tko_tcp[i];
        p->close = pool_tko_close;
        p->recvmsg = pool_tko_recvmsg;
        p->sendmsg = pool_tko_sendmsg;
        p->ioctl = pool_tko_ioctl;
        p->getsockopt = pool_tko_getsockopt;
        p->splice_eof = pool_tko_splice_eof;
        p->sock_is_readable = pool_tko_sock_is_readable;

        pool_tko_kops[i] = *pool_tko_base[i];
        /* No owner: a sock_create_lite'd socket has no struct file, so
         * pool_tko_ksock pins the module itself (TKO-03). */
        pool_tko_kops[i].owner = NULL;
        pool_tko_kops[i].release = pool_tko_k_release;
        pool_tko_kops[i].recvmsg = pool_tko_k_recvmsg;
        pool_tko_kops[i].sendmsg = pool_tko_k_sendmsg;
        pool_tko_kops[i].splice_read = NULL;
        pool_tko_kops[i].read_sock = NULL;
        pool_tko_kops[i].read_skb = NULL;

        pool_tko_aops[i] = *pool_tko_base[i];
        pool_tko_aops[i].shutdown = pool_tko_a_shutdown;
        pool_tko_aops[i].splice_read = NULL;    /* copy_splice_read */
        pool_tko_aops[i].read_sock = NULL;
        pool_tko_aops[i].read_skb = NULL;
    }

    for_each_kernel_tracepoint(pool_tko_find_tp, NULL);
    if (!pool_tko_tp) {
        pr_warn("POOL: no inet_sock_set_state tracepoint: POOL on its own port only\n");
        return 0;
    }
    ret = tracepoint_probe_register(pool_tko_tp, (void *)pool_tko_probe, NULL);
    if (ret) {
        pr_warn("POOL: cannot watch new TCP connections (%d): POOL on its own port only\n",
                ret);
        pool_tko_tp = NULL;
        return 0;
    }
    WRITE_ONCE(pool_tko_live, 1);
    pr_info("POOL: POOL on any TCP port when an identity is loaded (takeover=%d)\n",
            READ_ONCE(pool_tko_on));
    return 0;
}

void pool_takeover_exit(void)
{
    if (!pool_tko_tp)
        return;
    WRITE_ONCE(pool_tko_live, 0);
    tracepoint_probe_unregister(pool_tko_tp, (void *)pool_tko_probe, NULL);
    tracepoint_synchronize_unregister();
    /* The module's count is zero: no socket holds the proto or the ULP
     * any more. Calls that loaded the pointers before that leave first. */
    WRITE_ONCE(pool_tko_draining, 1);
    smp_mb();
    synchronize_rcu_tasks();
    wait_var_event(&pool_tko_calls, !atomic_read(&pool_tko_calls));
    synchronize_rcu_tasks();
    synchronize_rcu();
    rcu_barrier();
    pool_tko_tp = NULL;
}

#else /* older than 6.6, or no RCU Tasks */

bool pool_takeover_set_rcvtimeo(struct socket *sock, int seconds)
{
    return false;
}

struct pool_tko *pool_takeover_of(struct socket *sock)
{
    return NULL;
}

void pool_takeover_wake(struct pool_session *sess)
{
}

int pool_takeover_init(void)
{
    pr_info("POOL: POOL on any port needs kernel 6.6 or later with RCU Tasks\n");
    return 0;
}

void pool_takeover_exit(void)
{
}

#endif
