/*
 * pool_main.c - POOL Protocol kernel module core
 *
 * Protected Orchestrated Overlay Link (POOL), protocol version 2
 * Character device, ioctl dispatch, module init/exit.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <linux/crc32.h>
#include <linux/capability.h>

#include "pool_internal.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("UCK Project");
MODULE_DESCRIPTION("POOL: Protected Orchestrated Overlay Link Protocol");
MODULE_VERSION("1.0");

#define POOL_DEV_NAME "pool"

struct pool_state pool;

/* ---- Character device operations ---- */

static int pool_open(struct inode *inode, struct file *filp)
{
    return 0;
}

static int pool_release(struct inode *inode, struct file *filp)
{
    return 0;
}

static long pool_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    /* IOC-01: everything that changes node or session state, and
     * SET_IDENTITY. HSKEY and SESSIONS are reads and stay open.
     * CLOSE_SESS retires any session by index, so it is admin-gated
     * like SEND/RECV/CHANNEL rather than left to the device mode: the
     * device is 0640 root:pool, so an unprivileged process reaches none
     * of it without a group membership an operator granted deliberately,
     * and a group member should not be able to close every session. */
    bool admin = cmd != POOL_IOC_HSKEY && cmd != POOL_IOC_SESSIONS;
    int ret = 0;

    /* M03: Prevent ioctl during module unload */
    if (!try_module_get(THIS_MODULE))
        return -ENODEV;

    if (admin && !capable(CAP_NET_ADMIN)) {
        module_put(THIS_MODULE);
        return -EPERM;
    }

    switch (cmd) {
    case POOL_IOC_LISTEN: {
        uint16_t port;
        if (copy_from_user(&port, (void __user *)arg, sizeof(port))) {
            ret = -EFAULT; goto out_put;
        }
        /* v2: a node listens only with a verified identity loaded */
        if (!pool_ident_loaded()) {
            ret = -ENOKEY; goto out_put;
        }
        ret = pool_net_listen(port);
        if (ret == 0)
            pool_discover_start();
        break;
    }
    case POOL_IOC_CONNECT: {
        struct pool_connect_req req;
        uint8_t want;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req))) {
            ret = -EFAULT; goto out_put;
        }
        /* D: Validate protocol version. One fixed suite per version, no
         * negotiation: 0 means the default (4). Version 2 is no longer
         * spoken (no flow control, spec 14); version 3 is v2's handshake
         * plus ML-KEM-768 and is built.
         *
         * A requested version is either the module's default or the PQC
         * one, and asking for PQC also requires the module to have a
         * responder keypair -- KeyGen runs at load, and a module that
         * failed it cannot answer v3 at all. */
        if (req.pool_version == 0) {
            want = POOL_VERSION;
        } else if (req.pool_version == POOL_VERSION ||
                   req.pool_version == POOL_VERSION_PQC) {
            want = req.pool_version;
        } else {
            pr_warn("POOL: connect: unsupported version %u\n",
                    req.pool_version);
            ret = -EINVAL; goto out_put;
        }
        if (want == POOL_VERSION_PQC && !pool_pqc_responder_ready()) {
            pr_warn("POOL: connect: version %u needs ML-KEM-768, which this module has no responder key for\n",
                    POOL_VERSION_PQC);
            ret = -EPROTONOSUPPORT; goto out_put;
        }
        if (!pool_ident_loaded()) {
            ret = -ENOKEY; goto out_put;
        }
        ret = pool_session_connect(req.peer_addr, req.addr_family,
                                   req.peer_port, want, req.expect_addr);
        break;
    }
    case POOL_IOC_SEND: {
        struct pool_send_req req;
        void *kdata;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req))) {
            ret = -EFAULT; goto out_put;
        }
        /* One POOL message at most: reject, never send part of it. This is
         * EMSGSIZE, not EINVAL, so an oversized message is reported the same
         * way here as in pool_data_send and in the Windows ioctl path. */
        if (req.len > POOL_MAX_PAYLOAD) {
            ret = -EMSGSIZE; goto out_put;
        }
        if (req.len == 0) {
            ret = -EINVAL; goto out_put;
        }
        if (req.session_idx >= POOL_MAX_SESSIONS) {
            ret = -EINVAL; goto out_put;
        }
        if (pool.sessions[req.session_idx].takeover) {
            ret = -EBUSY; goto out_put;   /* an application socket owns it */
        }
        kdata = kvmalloc(req.len, GFP_KERNEL);
        if (!kdata) {
            ret = -ENOMEM; goto out_put;
        }
        if (copy_from_user(kdata, (void __user *)req.data_ptr, req.len)) {
            kvfree(kdata);
            ret = -EFAULT; goto out_put;
        }
        ret = pool_data_send(&pool.sessions[req.session_idx],
                             req.channel, kdata, req.len, req.flags);
        kvfree(kdata);
        break;
    }
#define POOL_RECV_TIMEOUT_MS 5000

    case POOL_IOC_RECV: {
        struct pool_recv_req req;
        void *kdata;
        uint32_t got;
        unsigned int timeout_ms;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req))) {
            ret = -EFAULT; goto out_put;
        }
        if (req.len > POOL_MAX_PAYLOAD || req.len == 0) {
            ret = -EINVAL; goto out_put;
        }
        if (req.session_idx >= POOL_MAX_SESSIONS) {
            ret = -EINVAL; goto out_put;
        }
        if (pool.sessions[req.session_idx].takeover) {
            ret = -EBUSY; goto out_put;   /* an application socket owns it */
        }
        /* timeout_ms == 0 means "use the default", which keeps every existing
         * caller's behaviour identical — they all memset the struct. The clamp
         * matters because the field is uint16_t: a caller computing a deadline
         * into a wider integer must be bounded rather than silently wrapped.
         * O_NONBLOCK on /dev/pool or POOL_SEND_NONBLOCK in req.flags returns
         * immediately with -EAGAIN if nothing is queued. */
        if ((filp->f_flags & O_NONBLOCK) || (req.flags & POOL_SEND_NONBLOCK)) {
            timeout_ms = 0;
        } else {
            timeout_ms = req.timeout_ms ? req.timeout_ms : POOL_RECV_TIMEOUT_MS;
            if (timeout_ms > POOL_RECV_TIMEOUT_MAX_MS)
                timeout_ms = POOL_RECV_TIMEOUT_MAX_MS;
        }
        /* A message larger than the caller's buffer must still be received,
         * with the required size reported back: pool_data_recv overwrites
         * *len with the queued entry's length whenever the buffer is too
         * small. A buffer sized only to req.len would make that write run
         * off the end. */
        kdata = kvmalloc(POOL_MAX_PAYLOAD, GFP_KERNEL);
        if (!kdata) {
            ret = -ENOMEM; goto out_put;
        }
        got = req.len;
        ret = pool_data_recv(&pool.sessions[req.session_idx],
                             req.channel, kdata, &got, timeout_ms);
        if (ret == 0) {
            if (copy_to_user((void __user *)req.data_ptr, kdata, got)) {
                kvfree(kdata);
                ret = -EFAULT; goto out_put;
            }
            req.len = got;
            if (copy_to_user((void __user *)arg, &req, sizeof(req))) {
                kvfree(kdata);
                ret = -EFAULT; goto out_put;
            }
        } else if (ret == -EMSGSIZE) {
            /* The buffer was too small: the entry stayed queued and *len
             * now holds the size the message needs. pool_data_recv wrote
             * that into kdata, which is sized for the whole payload
             * rather than the caller's buffer, so it is valid — report it
             * back so the application can retry with a bigger buffer. */
            req.len = got;
            copy_to_user((void __user *)arg, &req, sizeof(req));
        }
        kvfree(kdata);
        break;
    }
    case POOL_IOC_SESSIONS: {
        struct pool_session_list list;
        struct pool_session_info *infos;
        uint32_t i, count = 0;
        if (copy_from_user(&list, (void __user *)arg, sizeof(list))) {
            ret = -EFAULT; goto out_put;
        }
        if (list.max_sessions > POOL_MAX_SESSIONS)
            list.max_sessions = POOL_MAX_SESSIONS;
        infos = kzalloc(sizeof(*infos) * list.max_sessions, GFP_KERNEL);
        if (!infos) {
            ret = -ENOMEM; goto out_put;
        }
        mutex_lock(&pool.sessions_lock);
        for (i = 0; i < POOL_MAX_SESSIONS && count < list.max_sessions; i++) {
            struct pool_session *s = &pool.sessions[i];
            /* an application socket owns a takeover session (any-port,
             * pool_takeover.c): /dev/pool cannot drive it, so programs
             * that adopt listed sessions never see it; /proc/pool/sessions
             * still lists it */
            if (!s->active || s->takeover)
                continue;
            infos[count].index = i;
            memcpy(infos[count].peer_addr, s->peer_addr, 16);
            infos[count].peer_port = s->peer_port;
            infos[count].addr_family = s->addr_family;
            infos[count].state = s->state;
            memcpy(infos[count].session_id, s->session_id, POOL_SESSION_ID_SIZE);
            infos[count].bytes_sent = s->bytes_sent;
            infos[count].bytes_recv = s->bytes_recv;
            infos[count].packets_sent = s->packets_sent;
            infos[count].packets_recv = s->packets_recv;
            infos[count].rekey_count = s->crypto.packets_since_rekey;
            memcpy(&infos[count].telemetry, &s->telemetry,
                   sizeof(struct pool_telemetry));
            count++;
        }
        mutex_unlock(&pool.sessions_lock);
        list.count = count;
        if (copy_to_user((void __user *)list.info_ptr, infos,
                         sizeof(*infos) * count)) {
            kfree(infos);
            ret = -EFAULT; goto out_put;
        }
        if (copy_to_user((void __user *)arg, &list, sizeof(list))) {
            kfree(infos);
            ret = -EFAULT; goto out_put;
        }
        kfree(infos);
        break;
    }
    case POOL_IOC_CLOSE_SESS: {
        uint32_t idx;
        if (copy_from_user(&idx, (void __user *)arg, sizeof(idx))) {
            ret = -EFAULT; goto out_put;
        }
        if (idx >= POOL_MAX_SESSIONS) {
            ret = -EINVAL; goto out_put;
        }
        /* TKO-10: as SEND and RECV, not the silent success SESSIONS
         * skips — an application socket owns a takeover session */
        if (pool.sessions[idx].takeover) {
            ret = -EBUSY; goto out_put;
        }
        pool_session_close(&pool.sessions[idx]);
        break;
    }
    case POOL_IOC_STOP:
        pool_net_stop_listen();
        /* Discovery announces the listener, so it stops with it; the
         * next LISTEN starts it afresh */
        pool_discover_stop();
        break;
    case POOL_IOC_HSKEY: {
        /* The RAM-only handshake key made at load, for poold to certify */
        struct pool_hskey_req hreq;
        memcpy(hreq.pubkey, pool.node_pubkey, POOL_KEY_SIZE);
        if (copy_to_user((void __user *)arg, &hreq, sizeof(hreq))) {
            ret = -EFAULT; goto out_put;
        }
        break;
    }
    case POOL_IOC_SET_IDENTITY: {
        struct pool_identity_req ireq;
        uint8_t *kel;
        if (copy_from_user(&ireq, (void __user *)arg, sizeof(ireq))) {
            ret = -EFAULT; goto out_put;
        }
        if (ireq.kel_len == 0 || ireq.kel_len > POOL_KEL_MAX_LEN ||
            ireq.kel_len % POOL_KEL_EVENT_LEN || ireq.reserved) {
            ret = -EINVAL; goto out_put;
        }
        kel = kmalloc(ireq.kel_len, GFP_KERNEL);
        if (!kel) {
            ret = -ENOMEM; goto out_put;
        }
        if (copy_from_user(kel, (void __user *)(uintptr_t)ireq.kel_ptr,
                           ireq.kel_len)) {
            kfree(kel);
            ret = -EFAULT; goto out_put;
        }
        ret = pool_ident_set(kel, ireq.kel_len, ireq.cert_sig);
        kfree(kel);
        break;
    }
    case POOL_IOC_CHANNEL: {
        struct pool_channel_req creq;
        struct pool_session *s;
        uint8_t subs[32];
        int cr;
        if (copy_from_user(&creq, (void __user *)arg, sizeof(creq))) {
            ret = -EFAULT; goto out_put;
        }
        if (creq.session_idx >= POOL_MAX_SESSIONS) {
            ret = -EINVAL; goto out_put;
        }
        /* M02: Validate channel is within bounds */
        if (creq.channel >= POOL_MAX_CHANNELS) {
            ret = -EINVAL; goto out_put;
        }
        s = &pool.sessions[creq.session_idx];
        if (s->takeover) {
            ret = -EBUSY; goto out_put;   /* an application socket owns it */
        }
        if (!s->active) {
            ret = -ENOENT; goto out_put;
        }
        /* Spec 14.3: subscribing grants the peer credit on the channel
         * (ENOSPC when the receive budget has no room); channel 0 stays
         * subscribed (EINVAL); ENOTCONN before ESTABLISHED */
        switch (creq.operation) {
        case POOL_CHAN_SUBSCRIBE:
        case POOL_CHAN_UNSUBSCRIBE:
            ret = pool_credit_channel(s, creq.channel, creq.operation, NULL);
            break;
        case POOL_CHAN_LIST:
            cr = pool_credit_channel(s, 0, POOL_CHAN_LIST, subs);
            if (cr < 0) {
                ret = cr; goto out_put;
            }
            if (copy_to_user((void __user *)creq.data_ptr,
                             subs, sizeof(subs))) {
                ret = -EFAULT; goto out_put;
            }
            creq.result = POOL_MAX_CHANNELS;
            if (copy_to_user((void __user *)arg, &creq, sizeof(creq))) {
                ret = -EFAULT; goto out_put;
            }
            break;
        default:
            ret = -EINVAL; goto out_put;
        }
        break;
    }
    default:
        ret = -ENOTTY;
    }

out_put:
    module_put(THIS_MODULE);
    return ret;
}

/* IOC-01: the mode the driver wants, rather than the 0600 devtmpfs would
 * give it. 0640 root:pool leaves it readable by any local process and
 * writable by root and the pool group, which is what a `poolctl sessions`
 * needs; returning NULL keeps the group so a distribution's udev rule can
 * still override both.
 *
 * Assigned to class->devnode (pool_init), NOT to cdev.devnode -- there is no
 * struct cdev here, the driver registers through register_chrdev() and lets
 * devtmpfs create the node from the class. The `dev` parameter is unused: the
 * class is POOL's alone, so the mode is a property of the driver, not of the
 * device. */
static char *pool_devnode(const struct device *dev, umode_t *mode)
{
    if (mode)
        *mode = 0640;
    return NULL;
}

/* IOC-02: a 32-bit consumer. Every POOL_IOC_ number encodes sizeof(t),
 * which differs here, so the native numbers simply do not match and a
 * compat call would get ENOTTY: each request is renumbered from the
 * direction and index the caller sent, and copied through a compat-sized
 * body. Only the five that hold a raw user pointer need translating;
 * LISTEN, CONNECT, CLOSE_SESS, STOP and HSKEY are renumbered alone. */
#ifdef CONFIG_COMPAT
/* The numbers differ only in the size field, so rebuild them from the
 * direction and index the caller sent, with this build's sizeof.
 *
 * _IOC/_IOC_DIR/_IOC_TYPE/_IOC_NR, not POOL_IOC_ENC: the latter is defined
 * only under _WIN32 (pool.h), so a CONFIG_COMPAT build of the module -- which
 * is every x86-64 and arm64 kernel -- would not have compiled. The bit layout
 * is the same either way (NR 0/8, TYPE 8/8, SIZE 16/14, DIR 30/2), which is
 * what makes recovering the number from the parts safe; verified for all ten
 * requests, plus that _WIN32's POOL_IOC_ENC agrees with the Linux encoding.
 *
 * ...0 keeps the native size field, for the requests that carry no argument.
 * pool_ioctl() switches on the whole number, so a renumbered STOP must come
 * back with size 0 or it matches no case and answers -ENOTTY. */
#define POOL_IOC_COMPAT_NUM(c, t) \
    _IOC(_IOC_DIR(c), _IOC_TYPE(c), _IOC_NR(c), sizeof(t))
#define POOL_IOC_COMPAT_NUM0(c) \
    _IOC(_IOC_DIR(c), _IOC_TYPE(c), _IOC_NR(c), 0)

/* The five requests that carry a raw user pointer. Their layouts are the
 * native ones with a 32-bit pointer, so the body is a straight copy and
 * only the pointer field needs translating.
 *
 * The native bodies are WIDER, not the same size: a 64-bit pointer drags the
 * struct's alignment to 8, so dropping to 32 bits drops both the pointer (4
 * bytes) and the padding that followed it. Measured: send/recv/channel 24 ->
 * 16, session_list 16 -> 12, identity 80 -> 76. That is why the return path
 * copies back through the COMPAT body, field by field -- the original
 * `copy_to_user(uarg, &req, sizeof(req))` wrote 8 bytes past the end of a
 * 32-bit caller's buffer. */
struct pool_compat_send_req {
    uint32_t session_idx;
    uint8_t  channel;
    uint8_t  flags;
    uint16_t reserved;
    uint32_t len;
    uint32_t data_ptr;
};

struct pool_compat_recv_req {
    uint32_t session_idx;
    uint8_t  channel;
    uint8_t  flags;
    uint16_t reserved;
    uint32_t len;
    uint32_t data_ptr;
};

struct pool_compat_session_list {
    uint32_t count;
    uint32_t max_sessions;
    uint32_t info_ptr;
};

struct pool_compat_channel_req {
    uint32_t session_idx;
    uint8_t  channel;
    uint8_t  operation;
    uint16_t reserved;
    uint32_t result;
    uint32_t data_ptr;
};

struct pool_compat_identity_req {
    uint32_t kel_len;
    uint32_t reserved;
    uint32_t kel_ptr;
    uint8_t  cert_sig[64];
};

static long pool_compat_ioctl(struct file *filp, unsigned int cmd,
                              unsigned long arg)
{
    void __user *uarg = (void __user *)arg;

    /* Re-dispatch on the native request: pool_ioctl takes its argument as
     * a pointer to a struct of the size the native number encodes, so the
     * compat body is copied onto the stack and handed over by address.
     *
     * Dispatch is on _IOC_NR only. A compat call arrives with the NATIVE
     * number (the 32-bit caller used the same header as a 64-bit one), and
     * every one of the ten requests keeps its index across the renumbering --
     * only the size field moves -- so the index is the one part that is safe
     * to switch on. */
    switch (_IOC_NR(cmd)) {
    case 1:  /* LISTEN: a uint16_t, nothing to translate. sizeof matches the
              * native one, so the number is unchanged. */
        return pool_ioctl(filp, POOL_IOC_COMPAT_NUM(cmd, uint16_t), arg);
    case 2:  /* CONNECT: no pointer field, and every field is <=32 bits, so
              * the native and compat layouts are identical -- the number
              * comes back unchanged and pool_ioctl() reads the caller's
              * struct directly. */
        return pool_ioctl(filp,
                          POOL_IOC_COMPAT_NUM(cmd, struct pool_connect_req),
                          arg);
    case 3: {
        struct pool_compat_send_req sreq;
        struct pool_send_req req;
        long r;
        if (copy_from_user(&sreq, uarg, sizeof(sreq)))
            return -EFAULT;
        req.session_idx = sreq.session_idx;
        req.channel = sreq.channel;
        req.flags = sreq.flags;
        req.len = sreq.len;
        req.data_ptr = sreq.data_ptr;
        r = pool_ioctl(filp, POOL_IOC_COMPAT_NUM(cmd, struct pool_send_req),
                       (unsigned long)&req);
        /* SEND's len is in-only, so the native handler never writes it back;
         * the copy is unconditional anyway because the compat body is the one
         * the caller allocated -- copying the native struct overruns it by
         * 8 bytes (24 vs 16), which is the defect this replaces. */
        sreq.len = req.len;
        if (copy_to_user(uarg, &sreq, sizeof(sreq)))
            return -EFAULT;
        return r;
    }
    case 4: {
        struct pool_compat_recv_req rreq;
        struct pool_recv_req req;
        long r;
        if (copy_from_user(&rreq, uarg, sizeof(rreq)))
            return -EFAULT;
        req.session_idx = rreq.session_idx;
        req.channel = rreq.channel;
        req.flags = rreq.flags;
        /* The compat body's `reserved` field IS the native timeout_ms (the
         * field was renamed in place, same offset, same width). Dropping it
         * left req.timeout_ms uninitialized, so the native handler waited an
         * arbitrary stack-garbage deadline instead of the caller's, or the
         * 5 s default a zeroed compat struct asks for. */
        req.timeout_ms = rreq.reserved;
        req.len = rreq.len;
        req.data_ptr = rreq.data_ptr;
        r = pool_ioctl(filp, POOL_IOC_COMPAT_NUM(cmd, struct pool_recv_req),
                       (unsigned long)&req);
        /* len is in: buffer size, out: bytes received. The native handler
         * writes it back only on success, so gate the copy on r the same way
         * -- but copy through the compat body, which is 8 bytes narrower. */
        if (r == 0) {
            rreq.len = req.len;
            if (copy_to_user(uarg, &rreq, sizeof(rreq)))
                return -EFAULT;
        }
        return r;
    }
    case 5: {
        struct pool_compat_session_list lreq;
        struct pool_session_list list;
        long r;
        if (copy_from_user(&lreq, uarg, sizeof(lreq)))
            return -EFAULT;
        list.max_sessions = lreq.max_sessions;
        list.info_ptr = lreq.info_ptr;
        r = pool_ioctl(filp,
                       POOL_IOC_COMPAT_NUM(cmd, struct pool_session_list),
                       (unsigned long)&list);
        /* count is out-only, so it is only meaningful on success; the copy
         * goes through the compat body, which is 4 bytes narrower. */
        if (r == 0) {
            lreq.count = list.count;
            if (copy_to_user(uarg, &lreq, sizeof(lreq)))
                return -EFAULT;
        }
        return r;
    }
    case 6:  /* CLOSE_SESS: a uint32_t. sizeof matches, number unchanged. */
        return pool_ioctl(filp, POOL_IOC_COMPAT_NUM(cmd, uint32_t), arg);
    case 7:  /* STOP: _IO(), so its size field is 0. POOL_IOC_COMPAT_NUM would
              * put sizeof(t) there and pool_ioctl()'s switch would miss it,
              * answering -ENOTTY to a 32-bit `poolctl stop`. */
        return pool_ioctl(filp, POOL_IOC_COMPAT_NUM0(cmd), arg);
    case 8: {
        struct pool_compat_channel_req creq;
        struct pool_channel_req req;
        long r;
        if (copy_from_user(&creq, uarg, sizeof(creq)))
            return -EFAULT;
        req.session_idx = creq.session_idx;
        req.channel = creq.channel;
        req.operation = creq.operation;
        req.result = creq.result;
        req.data_ptr = creq.data_ptr;
        r = pool_ioctl(filp,
                       POOL_IOC_COMPAT_NUM(cmd, struct pool_channel_req),
                       (unsigned long)&req);
        /* result is out-only (POOL_CHAN_LIST), so gate on success; the copy
         * goes through the compat body, 8 bytes narrower. */
        if (r == 0) {
            creq.result = req.result;
            if (copy_to_user(uarg, &creq, sizeof(creq)))
                return -EFAULT;
        }
        return r;
    }
    case 9:  /* HSKEY: pool_hskey_req holds no pointer and is R-only, so the
              * number is handed over as-is. */
        return pool_ioctl(filp,
                          POOL_IOC_COMPAT_NUM(cmd, struct pool_hskey_req),
                          arg);
    case 10: {
        struct pool_compat_identity_req ireq;
        struct pool_identity_req req;
        long r;
        if (copy_from_user(&ireq, uarg, sizeof(ireq)))
            return -EFAULT;
        req.kel_len = ireq.kel_len;
        req.kel_ptr = ireq.kel_ptr;
        /* Same shape as RECV's timeout_ms: the field is named `reserved`
         * here but the native handler tests ireq.reserved for non-zero and
         * refuses the request, so leaving it uninitialized made the check
         * run on stack garbage — a properly zeroed 32-bit identity request
         * was refused at random. */
        req.reserved = ireq.reserved;
        memcpy(req.cert_sig, ireq.cert_sig, sizeof(req.cert_sig));
        r = pool_ioctl(filp,
                       POOL_IOC_COMPAT_NUM(cmd, struct pool_identity_req),
                       (unsigned long)&req);
        /* SET_IDENTITY is W-only: the handler reads the struct and never
         * writes it. The copy back is kept so the round trip stays honest if
         * the request ever grows an out field -- and it must go through the
         * compat body, which is 4 bytes narrower than the native one. */
        memcpy(ireq.cert_sig, req.cert_sig, sizeof(ireq.cert_sig));
        if (copy_to_user(uarg, &ireq, sizeof(ireq)))
            return -EFAULT;
        return r;
    }
    default:
        return -ENOTTY;
    }
}

#endif /* CONFIG_COMPAT */

static const struct file_operations pool_fops = {
    .owner = THIS_MODULE,
    .open = pool_open,
    .release = pool_release,
    .unlocked_ioctl = pool_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = pool_compat_ioctl,
#endif
};

/* ---- Module init/exit ---- */

static int __init pool_init(void)
{
    int ret;

    pr_info("POOL: Protected Orchestrated Overlay Link v%d initializing\n",
            POOL_VERSION);

    memset(&pool, 0, sizeof(pool));
    mutex_init(&pool.sessions_lock);
    pool_ident_init();   /* v2 identity + handshake tables (no identity yet) */
    pool.transport_mode = POOL_TRANSPORT_AUTO;  /* try raw, fall back to TCP */

    /* Register char device */
    pool.major = register_chrdev(0, POOL_DEV_NAME, &pool_fops);
    if (pool.major < 0) {
        pr_err("POOL: failed to register chrdev: %d\n", pool.major);
        return pool.major;
    }

    /* class_create() lost the owner parameter in kernel 6.4 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
    pool.dev_class = class_create(POOL_DEV_NAME);
#else
    pool.dev_class = class_create(THIS_MODULE, POOL_DEV_NAME);
#endif
    if (IS_ERR(pool.dev_class)) {
        ret = PTR_ERR(pool.dev_class);
        goto err_class;
    }
    /* IOC-01: must be set BEFORE device_create() -- devtmpfs calls devnode()
     * while it creates the node, so anything assigned afterwards lands too
     * late to affect the mode of /dev/pool. */
    pool.dev_class->devnode = pool_devnode;   /* IOC-01: 0640 root:pool */

    pool.dev_device = device_create(pool.dev_class, NULL,
                                    MKDEV(pool.major, 0),
                                    NULL, POOL_DEV_NAME);
    if (IS_ERR(pool.dev_device)) {
        ret = PTR_ERR(pool.dev_device);
        goto err_device;
    }

    /* Init subsystems */
    ret = pool_crypto_init();
    if (ret)
        goto err_crypto;

    /* T1: Compute CRC32 of module .text section for tamper detection (RT-C01) */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 5, 0)
    {
        struct module *mod = THIS_MODULE;
        const void *text_base = NULL;
        unsigned int text_size = 0;

        pool_module_text(mod, &text_base, &text_size);
        if (text_base && text_size > 0) {
            pool.text_crc32 = crc32(0, text_base, text_size);
            pr_info("POOL: .text CRC32 = 0x%08x (size=%u)\n",
                    pool.text_crc32, text_size);
        }
    }
#endif

    /* Generate the handshake keypair (RT-C03: RAM only, new at every
     * load). The node identity's signing key certifies it when poold
     * loads the identity (POOL_IOC_SET_IDENTITY). */
    ret = pool_crypto_gen_keypair(pool.node_privkey, pool.node_pubkey);
    if (ret) {
        pr_err("POOL: failed to generate node keypair\n");
        goto err_keypair;
    }

    /*
     * The responder's ML-KEM-768 keypair, for the v3 handshake. A failure
     * here is not fatal to the module: v4 sessions do not use it, and a
     * v3 connect is refused with -EPROTONOSUPPORT rather than answered
     * with half a KEM.  kem_present is the record of which happened.
     */
    ret = pool_pqc_keygen(pool.node_kem_pk, pool.node_kem_sk);
    if (ret) {
        pool.kem_present = 0;
        pr_warn("POOL: ML-KEM-768 keygen failed (%d); v3 handshakes unavailable\n",
                ret);
    } else {
        pool.kem_present = 1;
        pr_info("POOL: ML-KEM-768 responder key generated; v3 available\n");
    }

    pool.wq = alloc_workqueue("pool_wq", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
    if (!pool.wq) {
        ret = -ENOMEM;
        goto err_keypair;
    }

    ret = pool_session_init();
    if (ret)
        goto err_session;

    ret = pool_journal_init();
    if (ret)
        goto err_journal;

    ret = pool_tpm_init();
    if (ret)
        goto err_tpm;

    ret = pool_telemetry_init();
    if (ret)
        goto err_telemetry;

    ret = pool_sysinfo_init();
    if (ret)
        goto err_sysinfo;

    pool_config_init();
    pool_discover_init();
    pool_takeover_init();   /* POOL on any TCP port (pool_takeover.c) */

    pr_info("POOL: initialized, /dev/pool created (major=%d)\n", pool.major);
    return 0;

err_sysinfo:
    pool_telemetry_cleanup();
err_telemetry:
    pool_tpm_cleanup();
err_tpm:
    pool_journal_cleanup();
err_journal:
    pool_session_cleanup();
err_session:
    destroy_workqueue(pool.wq);
err_keypair:
    pool_crypto_cleanup();
err_crypto:
    device_destroy(pool.dev_class, MKDEV(pool.major, 0));
err_device:
    class_destroy(pool.dev_class);
err_class:
    unregister_chrdev(pool.major, POOL_DEV_NAME);
    return ret;
}

static void __exit pool_exit(void)
{
    int i;

    pr_info("POOL: shutting down\n");

    /* No application socket holds the module now (it would have kept
     * it loaded); stop watching new ones before anything else goes */
    pool_takeover_exit();
    pool_discover_stop();
    pool_net_stop_listen();
    pool_net_raw_cleanup();

    /*
     * M01: Close sessions BEFORE flushing workqueue. Flushing first
     * means pending work items reference live sessions, but those
     * sessions are about to be freed. Close sessions first so no
     * new work is generated, then flush remaining work safely.
     */
    /* SESS-01/TKO-11: takeover slots first, while the ULP has quiesced
     * and t is still live. pool_session_close leaves them active, so
     * without this walk their slot, credit state and rx thread outlive
     * the module. */
    pool_session_close_takeover_all();
    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        if (pool.sessions[i].active)
            pool_session_close(&pool.sessions[i]);
    }

    if (pool.wq)
        flush_workqueue(pool.wq);

    pool_sysinfo_cleanup();
    pool_telemetry_cleanup();
    pool_tpm_cleanup();
    pool_journal_cleanup();
    pool_session_cleanup();

    if (pool.wq)
        destroy_workqueue(pool.wq);

    pool_ident_cleanup();
    memzero_explicit(pool.node_privkey, sizeof(pool.node_privkey));
    /* RT-C03 for the KEM: the secret key is RAM only and dies with the
     * module. The public key is left alone -- it is not secret, and a
     * stale one in freed memory proves nothing. */
    memzero_explicit(pool.node_kem_sk, sizeof(pool.node_kem_sk));
    pool.kem_present = 0;
    pool_crypto_cleanup();

    device_destroy(pool.dev_class, MKDEV(pool.major, 0));
    class_destroy(pool.dev_class);
    unregister_chrdev(pool.major, POOL_DEV_NAME);

    pr_info("POOL: unloaded\n");
}

module_init(pool_init);
module_exit(pool_exit);
