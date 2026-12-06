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
    int ret = 0;

    /* M03: Prevent ioctl during module unload */
    if (!try_module_get(THIS_MODULE))
        return -ENODEV;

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
        if (copy_from_user(&req, (void __user *)arg, sizeof(req))) {
            ret = -EFAULT; goto out_put;
        }
        /* D: Validate protocol version. One fixed suite per version, no
         * negotiation: 0 means the default (4). Versions 1 and 2 are no
         * longer spoken (2 has no flow control, spec 14); 3 (PQC hybrid)
         * is reserved and not built. */
        if (req.pool_version > POOL_VERSION) {
            pr_warn("POOL: connect: unsupported version %u\n",
                    req.pool_version);
            ret = -EINVAL; goto out_put;
        }
        if (req.pool_version != 0 && req.pool_version != POOL_VERSION) {
            pr_warn("POOL: connect: version %u is not available (this module speaks %d)\n",
                    req.pool_version, POOL_VERSION);
            ret = -EPROTONOSUPPORT; goto out_put;
        }
        if (!pool_ident_loaded()) {
            ret = -ENOKEY; goto out_put;
        }
        ret = pool_session_connect(req.peer_addr, req.addr_family,
                                   req.peer_port, req.expect_addr);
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
    case POOL_IOC_RECV: {
        struct pool_recv_req req;
        void *kdata;
        uint32_t got;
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
                             req.channel, kdata, &got, 5000);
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
        if (!capable(CAP_NET_ADMIN)) {
            ret = -EPERM; goto out_put;
        }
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

static const struct file_operations pool_fops = {
    .owner = THIS_MODULE,
    .open = pool_open,
    .release = pool_release,
    .unlocked_ioctl = pool_ioctl,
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
    pool_crypto_cleanup();

    device_destroy(pool.dev_class, MKDEV(pool.major, 0));
    class_destroy(pool.dev_class);
    unregister_chrdev(pool.major, POOL_DEV_NAME);

    pr_info("POOL: unloaded\n");
}

module_init(pool_init);
module_exit(pool_exit);
