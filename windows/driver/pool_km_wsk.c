/*
 * pool_km_wsk.c - Winsock Kernel (WSK) TCP transport for pool.sys
 */

#include "pool_km_internal.h"

static WSK_REGISTRATION g_wsk_reg;
static WSK_PROVIDER_NPI g_wsk_npi;
static BOOLEAN g_wsk_registered = FALSE;
static BOOLEAN g_wsk_captured = FALSE;

static const WSK_CLIENT_DISPATCH g_wsk_dispatch = {
    MAKE_WSK_VERSION(1, 0),
    0,
    NULL
};

static NTSTATUS pool_wsk_irp_complete(PDEVICE_OBJECT dev, PIRP irp, PVOID ctx)
{
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(irp);
    KeSetEvent((PKEVENT)ctx, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static void pool_wsk_prepare_irp(PIRP irp, PKEVENT ev)
{
    KeInitializeEvent(ev, NotificationEvent, FALSE);
    IoSetCompletionRoutine(irp, pool_wsk_irp_complete, ev, TRUE, TRUE, TRUE);
}

static NTSTATUS pool_wsk_wait_irp(PIRP irp, PKEVENT ev, NTSTATUS call_st,
                                  uint32_t timeout_ms, ULONG_PTR *out_info)
{
    NTSTATUS final_st;

    if (call_st == STATUS_PENDING) {
        LARGE_INTEGER li;
        PLARGE_INTEGER pli = NULL;
        NTSTATUS wait_st;

        if (timeout_ms > 0) {
            li.QuadPart = -(LONGLONG)timeout_ms * 10000LL;
            pli = &li;
        }
        wait_st = KeWaitForSingleObject(ev, Executive, KernelMode, FALSE, pli);
        if (wait_st == STATUS_TIMEOUT) {
            /* W-P: IoCancelIrp only asks. A provider that never completes a
             * cancelled IRP would otherwise park the caller here for ever at
             * PASSIVE_LEVEL, and all eleven call sites inherit that — the
             * listen thread among them. The cancellation gets the same
             * deadline the IRP itself had; a provider still silent after it
             * is one we have to give up on. The deadline is relative, so it
             * must be recomputed: pli still points at the first, already
             * expired, li, and reusing it would give the cancel no window
             * at all. If the IRP lands inside that window its real status
             * and information win over the timeout. */
            LARGE_INTEGER cancel_li;
            NTSTATUS cancel_st;

            IoCancelIrp(irp);
            cancel_li.QuadPart = -(LONGLONG)timeout_ms * 10000LL;
            cancel_st = KeWaitForSingleObject(ev, Executive, KernelMode,
                                              FALSE, &cancel_li);
            if (cancel_st != STATUS_TIMEOUT) {
                final_st = irp->IoStatus.Status;
                if (out_info)
                    *out_info = irp->IoStatus.Information;
                return final_st;
            }
            if (out_info)
                *out_info = 0;
            return STATUS_IO_TIMEOUT;
        }
    }

    final_st = irp->IoStatus.Status;
    if (out_info)
        *out_info = irp->IoStatus.Information;
    return final_st;
}

static int pool_wsk_status_to_err(NTSTATUS st)
{
    if (st == STATUS_IO_TIMEOUT)
        return POOL_WIN_ERR_TIMEDOUT;
    if (st == STATUS_INVALID_PARAMETER || st == STATUS_BUFFER_TOO_SMALL)
        return POOL_WIN_ERR_INVAL;
    if (st == STATUS_CONNECTION_RESET ||
        st == STATUS_CONNECTION_DISCONNECTED ||
        st == STATUS_CONNECTION_ABORTED ||
        st == STATUS_CONNECTION_REFUSED ||
        st == STATUS_CANCELLED ||
        st == STATUS_REMOTE_DISCONNECT ||
        st == STATUS_LOCAL_DISCONNECT)
        return POOL_WIN_ERR_CONNRESET;
    return POOL_WIN_ERR_IO;
}

NTSTATUS pool_wsk_init(void)
{
    WSK_CLIENT_NPI client_npi;
    NTSTATUS st;

    client_npi.ClientContext = NULL;
    client_npi.Dispatch = &g_wsk_dispatch;

    st = WskRegister(&client_npi, &g_wsk_reg);
    if (!NT_SUCCESS(st)) {
        KdPrint(("POOL: WskRegister failed: 0x%08X\n", st));
        return st;
    }
    g_wsk_registered = TRUE;

    st = WskCaptureProviderNPI(&g_wsk_reg, 5000, &g_wsk_npi);
    if (!NT_SUCCESS(st)) {
        KdPrint(("POOL: WskCaptureProviderNPI failed: 0x%08X\n", st));
        WskDeregister(&g_wsk_reg);
        g_wsk_registered = FALSE;
        return st;
    }
    g_wsk_captured = TRUE;
    return STATUS_SUCCESS;
}

void pool_wsk_cleanup(void)
{
    if (g_wsk_captured) {
        WskReleaseProviderNPI(&g_wsk_reg);
        g_wsk_captured = FALSE;
    }
    if (g_wsk_registered) {
        WskDeregister(&g_wsk_reg);
        g_wsk_registered = FALSE;
    }
}

static NTSTATUS pool_wsk_set_sockopt(PWSK_SOCKET ws, ULONG level, ULONG optname,
                                     ULONG val)
{
    const WSK_PROVIDER_BASIC_DISPATCH *basic =
        (const WSK_PROVIDER_BASIC_DISPATCH *)ws->Dispatch;
    PIRP irp;
    KEVENT ev;
    ULONG *opt_buf;
    NTSTATUS st;

    opt_buf = (ULONG *)pool_km_alloc(sizeof(ULONG));
    if (!opt_buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    *opt_buf = val;

    irp = IoAllocateIrp(1, FALSE);
    if (!irp) {
        pool_km_free(opt_buf);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    pool_wsk_prepare_irp(irp, &ev);
    st = basic->WskControlSocket(ws, WskSetOption, optname, level,
                                 sizeof(ULONG), opt_buf,
                                 0, NULL, NULL, irp);
    st = pool_wsk_wait_irp(irp, &ev, st, 2000, NULL);
    IoFreeIrp(irp);
    pool_km_free(opt_buf);
    return st;
}

/*
 * Nagle off, as the user-mode engine does (pool_km_umsock.c) and the Linux
 * module does: each POOL packet is a single send (pool_wsk_send_all), so
 * holding a small one back until the previous segment is acknowledged only
 * adds the peer's delayed-ACK time (up to ~200 ms on Windows) to every
 * small message. Best effort: a transport that refuses it leaves Nagle on,
 * as before.
 */
static void pool_wsk_set_nodelay(PWSK_SOCKET ws)
{
    NTSTATUS st = pool_wsk_set_sockopt(ws, IPPROTO_TCP, TCP_NODELAY, 1);

    if (!NT_SUCCESS(st))
        KdPrint(("POOL: TCP_NODELAY not set: 0x%08X\n", st));
}

static void pool_wsk_sockaddr_to_ip16(const SOCKADDR_STORAGE *ss,
                                      uint8_t ip16[16], uint16_t *port,
                                      uint8_t *family)
{
    if (ss->ss_family == AF_INET6) {
        const SOCKADDR_IN6 *s6 = (const SOCKADDR_IN6 *)ss;
        memcpy(ip16, &s6->sin6_addr, 16);
        if (port)
            *port = pool_km_be16(s6->sin6_port);
        if (family)
            *family = pool_km_is_v4mapped(ip16) ? (uint8_t)AF_INET : (uint8_t)AF_INET6;
    } else if (ss->ss_family == AF_INET) {
        const SOCKADDR_IN *s4 = (const SOCKADDR_IN *)ss;
        uint32_t ip4_host = pool_km_be32(s4->sin_addr.S_un.S_addr);
        pool_km_ipv4_to_mapped(ip4_host, ip16);
        if (port)
            *port = pool_km_be16(s4->sin_port);
        if (family)
            *family = (uint8_t)AF_INET;
    } else {
        RtlZeroMemory(ip16, 16);
        if (port)
            *port = 0;
        if (family)
            *family = 0;
    }
}

static NTSTATUS pool_wsk_close_raw(PWSK_SOCKET ws)
{
    const WSK_PROVIDER_BASIC_DISPATCH *basic =
        (const WSK_PROVIDER_BASIC_DISPATCH *)ws->Dispatch;
    PIRP irp;
    KEVENT ev;
    NTSTATUS st;

    irp = IoAllocateIrp(1, FALSE);
    if (!irp)
        return STATUS_INSUFFICIENT_RESOURCES;
    pool_wsk_prepare_irp(irp, &ev);
    st = basic->WskCloseSocket(ws, irp);
    st = pool_wsk_wait_irp(irp, &ev, st, 5000, NULL);
    IoFreeIrp(irp);
    return st;
}

/*
 * Aborts the connection and closes the WSK socket. Every other WSK call on
 * sock is made under sock->rundown, held only while the call itself runs
 * (its IRP may stay pending). Once the rundown completes no thread is
 * inside a call and none can start one, so WskCloseSocket is safe; it
 * cancels the IRPs still pending, which wakes their waiters. The
 * POOL_KM_SOCKET itself stays allocated until pool_wsk_release().
 */
static void pool_wsk_teardown(POOL_KM_SOCKET *sock, ULONG disconnect_flags)
{
    PWSK_SOCKET ws;

    if (!sock)
        return;
    if (sock->stream_ops) {
        if (InterlockedCompareExchange(&sock->closed, 1, 0) != 0)
            return;
        if (disconnect_flags == 0 && sock->stream_ops->shutdown)
            sock->stream_ops->shutdown(sock->stream_ctx);
        else if (sock->stream_ops->abort)
            sock->stream_ops->abort(sock->stream_ctx);
        return;
    }
    if (!sock->sock)
        return;
    if (InterlockedCompareExchange(&sock->closed, 1, 0) != 0)
        return;

    if (!sock->is_listen) {
        const WSK_PROVIDER_CONNECTION_DISPATCH *conn =
            (const WSK_PROVIDER_CONNECTION_DISPATCH *)sock->sock->Dispatch;
        PIRP irp = IoAllocateIrp(1, FALSE);
        if (irp) {
            KEVENT ev;
            NTSTATUS st;
            pool_wsk_prepare_irp(irp, &ev);
            st = conn->WskDisconnect(sock->sock, NULL, disconnect_flags, irp);
            (void)pool_wsk_wait_irp(irp, &ev, st, 1500, NULL);
            IoFreeIrp(irp);
        }
    }

    ExWaitForRundownProtectionRelease(&sock->rundown);
    ws = sock->sock;
    sock->sock = NULL;
    (void)pool_wsk_close_raw(ws);
    if (sock->bypass_port != 0) {
        pool_km_wfp_bypass_del(sock->bypass_port);
        sock->bypass_port = 0;
    }
}

void pool_wsk_abort(POOL_KM_SOCKET *sock)
{
    pool_wsk_teardown(sock, WSK_FLAG_ABORTIVE);
}

void pool_wsk_shutdown(POOL_KM_SOCKET *sock)
{
    pool_wsk_teardown(sock, 0);
}

void pool_wsk_release(POOL_KM_SOCKET *sock)
{
    if (!sock)
        return;
    pool_wsk_abort(sock);
    if (sock->stream_ops && sock->stream_ops->release)
        sock->stream_ops->release(sock->stream_ctx);
    pool_km_free(sock);
}

POOL_KM_SOCKET *pool_km_socket_from_stream(const POOL_KM_STREAM_OPS *ops,
                                           void *ctx,
                                           const uint8_t peer_addr[16],
                                           uint8_t addr_family,
                                           uint16_t port)
{
    POOL_KM_SOCKET *kms;

    if (!ops)
        return NULL;
    kms = (POOL_KM_SOCKET *)pool_km_zalloc(sizeof(*kms));
    if (!kms)
        return NULL;
    ExInitializeRundownProtection(&kms->rundown);
    kms->stream_ops = ops;
    kms->stream_ctx = ctx;
    if (peer_addr) {
        if ((addr_family == AF_INET6 || addr_family == 10) &&
            !pool_km_is_v4mapped(peer_addr)) {
            SOCKADDR_IN6 *r6 = (SOCKADDR_IN6 *)&kms->peer_addr;
            r6->sin6_family = AF_INET6;
            memcpy(&r6->sin6_addr, peer_addr, 16);
            r6->sin6_port = pool_km_be16(port);
        } else {
            SOCKADDR_IN *r4 = (SOCKADDR_IN *)&kms->peer_addr;
            r4->sin_family = AF_INET;
            r4->sin_addr.S_un.S_addr = pool_km_be32(pool_km_mapped_to_ipv4(peer_addr));
            r4->sin_port = pool_km_be16(port);
        }
        kms->has_peer = TRUE;
    }
    return kms;
}

void pool_wsk_close(POOL_KM_SOCKET *sock)
{
    pool_wsk_release(sock);
}

int pool_wsk_connect_timeout(const uint8_t peer_addr[16], uint8_t addr_family,
                             uint16_t port, uint32_t timeout_ms,
                             POOL_KM_SOCKET **out_sock)
{
    POOL_KM_SOCKET *kms = NULL;
    SOCKADDR_STORAGE *local_ss = NULL;
    SOCKADDR_STORAGE *remote_ss = NULL;
    PWSK_SOCKET ws = NULL;
    const WSK_PROVIDER_CONNECTION_DISPATCH *conn = NULL;
    ADDRESS_FAMILY af;
    PIRP irp = NULL;
    KEVENT ev;
    ULONG_PTR info = 0;
    uint32_t wait_ms = timeout_ms ? timeout_ms : POOL_NET_TIMEOUT_MS;
    uint16_t local_port = 0;
    NTSTATUS st;

    *out_sock = NULL;
    if (!g_wsk_captured)
        return POOL_WIN_ERR_IO;

    af = ((addr_family == AF_INET6 || addr_family == 10) &&
          !pool_km_is_v4mapped(peer_addr))
         ? AF_INET6 : AF_INET;

    local_ss = (SOCKADDR_STORAGE *)pool_km_zalloc(sizeof(*local_ss));
    remote_ss = (SOCKADDR_STORAGE *)pool_km_zalloc(sizeof(*remote_ss));
    kms = (POOL_KM_SOCKET *)pool_km_zalloc(sizeof(*kms));
    if (!local_ss || !remote_ss || !kms) {
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(kms);
        return POOL_WIN_ERR_GENERIC;
    }

    if (af == AF_INET6) {
        SOCKADDR_IN6 *l6 = (SOCKADDR_IN6 *)local_ss;
        SOCKADDR_IN6 *r6 = (SOCKADDR_IN6 *)remote_ss;
        l6->sin6_family = AF_INET6;
        r6->sin6_family = AF_INET6;
        memcpy(&r6->sin6_addr, peer_addr, 16);
        r6->sin6_port = pool_km_be16(port);
    } else {
        SOCKADDR_IN *l4 = (SOCKADDR_IN *)local_ss;
        SOCKADDR_IN *r4 = (SOCKADDR_IN *)remote_ss;
        l4->sin_family = AF_INET;
        r4->sin_family = AF_INET;
        r4->sin_addr.S_un.S_addr = pool_km_be32(pool_km_mapped_to_ipv4(peer_addr));
        r4->sin_port = pool_km_be16(port);
    }

    irp = IoAllocateIrp(1, FALSE);
    if (!irp) {
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(kms);
        return POOL_WIN_ERR_GENERIC;
    }
    pool_wsk_prepare_irp(irp, &ev);
    st = g_wsk_npi.Dispatch->WskSocket(
        g_wsk_npi.Client,
        af,
        SOCK_STREAM,
        IPPROTO_TCP,
        WSK_FLAG_CONNECTION_SOCKET,
        NULL,
        NULL,
        NULL,
        NULL,
        NULL,
        irp);
    st = pool_wsk_wait_irp(irp, &ev, st, wait_ms, &info);
    IoFreeIrp(irp);
    if (!NT_SUCCESS(st) || !info) {
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(kms);
        return pool_wsk_status_to_err(st);
    }

    ws = (PWSK_SOCKET)info;
    conn = (const WSK_PROVIDER_CONNECTION_DISPATCH *)ws->Dispatch;

    (void)pool_wsk_set_sockopt(ws, SOL_SOCKET, SO_KEEPALIVE, 1);
    pool_wsk_set_nodelay(ws);

    irp = IoAllocateIrp(1, FALSE);
    if (!irp) {
        pool_wsk_close_raw(ws);
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(kms);
        return POOL_WIN_ERR_GENERIC;
    }
    pool_wsk_prepare_irp(irp, &ev);
    st = conn->WskBind(ws, (PSOCKADDR)local_ss, 0, irp);
    st = pool_wsk_wait_irp(irp, &ev, st, wait_ms, NULL);
    IoFreeIrp(irp);
    if (!NT_SUCCESS(st)) {
        pool_wsk_close_raw(ws);
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(kms);
        return pool_wsk_status_to_err(st);
    }

    /* Obtain the ephemeral local port before WskConnect so WFP can bypass
     * pool.sys's own outbound WSK sockets and probes without recursion. */
    irp = IoAllocateIrp(1, FALSE);
    if (irp) {
        RtlZeroMemory(local_ss, sizeof(*local_ss));
        pool_wsk_prepare_irp(irp, &ev);
        st = conn->WskGetLocalAddress(ws, (PSOCKADDR)local_ss, irp);
        st = pool_wsk_wait_irp(irp, &ev, st, 1000, NULL);
        IoFreeIrp(irp);
        if (NT_SUCCESS(st)) {
            if (local_ss->ss_family == AF_INET6)
                local_port = pool_km_be16(((const SOCKADDR_IN6 *)local_ss)->sin6_port);
            else if (local_ss->ss_family == AF_INET)
                local_port = pool_km_be16(((const SOCKADDR_IN *)local_ss)->sin_port);
        }
    }
    if (local_port != 0)
        pool_km_wfp_bypass_add(local_port);

    irp = IoAllocateIrp(1, FALSE);
    if (!irp) {
        if (local_port != 0)
            pool_km_wfp_bypass_del(local_port);
        pool_wsk_close_raw(ws);
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(kms);
        return POOL_WIN_ERR_GENERIC;
    }
    pool_wsk_prepare_irp(irp, &ev);
    st = conn->WskConnect(ws, (PSOCKADDR)remote_ss, 0, irp);
    st = pool_wsk_wait_irp(irp, &ev, st, wait_ms, NULL);
    IoFreeIrp(irp);
    if (!NT_SUCCESS(st)) {
        if (local_port != 0)
            pool_km_wfp_bypass_del(local_port);
        pool_wsk_close_raw(ws);
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(kms);
        return pool_wsk_status_to_err(st);
    }

    ExInitializeRundownProtection(&kms->rundown);
    kms->sock = ws;
    memcpy(&kms->peer_addr, remote_ss, sizeof(*remote_ss));
    kms->has_peer = TRUE;
    kms->is_listen = FALSE;
    kms->closed = 0;
    kms->bypass_port = local_port;

    pool_km_free(local_ss);
    pool_km_free(remote_ss);
    *out_sock = kms;
    return 0;
}

int pool_wsk_connect(const uint8_t peer_addr[16], uint8_t addr_family,
                     uint16_t port, POOL_KM_SOCKET **out_sock)
{
    return pool_wsk_connect_timeout(peer_addr, addr_family, port,
                                    POOL_NET_TIMEOUT_MS, out_sock);
}

static int pool_wsk_create_listener(ADDRESS_FAMILY af, uint16_t port,
                                    POOL_KM_SOCKET **out_sock)
{
    POOL_KM_SOCKET *kms = NULL;
    SOCKADDR_STORAGE *local_ss = NULL;
    PWSK_SOCKET ws = NULL;
    const WSK_PROVIDER_LISTEN_DISPATCH *ldisp = NULL;
    PIRP irp = NULL;
    KEVENT ev;
    ULONG_PTR info = 0;
    NTSTATUS st;

    local_ss = (SOCKADDR_STORAGE *)pool_km_zalloc(sizeof(*local_ss));
    kms = (POOL_KM_SOCKET *)pool_km_zalloc(sizeof(*kms));
    if (!local_ss || !kms) {
        pool_km_free(local_ss);
        pool_km_free(kms);
        return POOL_WIN_ERR_GENERIC;
    }

    irp = IoAllocateIrp(1, FALSE);
    if (!irp) {
        pool_km_free(local_ss);
        pool_km_free(kms);
        return POOL_WIN_ERR_GENERIC;
    }
    pool_wsk_prepare_irp(irp, &ev);
    st = g_wsk_npi.Dispatch->WskSocket(
        g_wsk_npi.Client,
        af,
        SOCK_STREAM,
        IPPROTO_TCP,
        WSK_FLAG_LISTEN_SOCKET,
        NULL,
        NULL,
        NULL,
        NULL,
        NULL,
        irp);
    st = pool_wsk_wait_irp(irp, &ev, st, 5000, &info);
    IoFreeIrp(irp);
    if (!NT_SUCCESS(st) || !info) {
        pool_km_free(local_ss);
        pool_km_free(kms);
        return pool_wsk_status_to_err(st);
    }

    ws = (PWSK_SOCKET)info;
    ldisp = (const WSK_PROVIDER_LISTEN_DISPATCH *)ws->Dispatch;

    /* no other socket may bind the port while we listen */
    (void)pool_wsk_set_sockopt(ws, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1);
    if (af == AF_INET6) {
        st = pool_wsk_set_sockopt(ws, IPPROTO_IPV6, IPV6_V6ONLY, 0);
        if (!NT_SUCCESS(st)) {
            pool_wsk_close_raw(ws);
            pool_km_free(local_ss);
            pool_km_free(kms);
            return pool_wsk_status_to_err(st);
        }
        ((SOCKADDR_IN6 *)local_ss)->sin6_family = AF_INET6;
        ((SOCKADDR_IN6 *)local_ss)->sin6_port = pool_km_be16(port);
    } else {
        ((SOCKADDR_IN *)local_ss)->sin_family = AF_INET;
        ((SOCKADDR_IN *)local_ss)->sin_port = pool_km_be16(port);
    }

    irp = IoAllocateIrp(1, FALSE);
    if (!irp) {
        pool_wsk_close_raw(ws);
        pool_km_free(local_ss);
        pool_km_free(kms);
        return POOL_WIN_ERR_GENERIC;
    }
    pool_wsk_prepare_irp(irp, &ev);
    st = ldisp->WskBind(ws, (PSOCKADDR)local_ss, 0, irp);
    st = pool_wsk_wait_irp(irp, &ev, st, 5000, NULL);
    IoFreeIrp(irp);
    if (!NT_SUCCESS(st)) {
        pool_wsk_close_raw(ws);
        pool_km_free(local_ss);
        pool_km_free(kms);
        return pool_wsk_status_to_err(st);
    }

    ExInitializeRundownProtection(&kms->rundown);
    kms->sock = ws;
    kms->is_listen = TRUE;
    kms->closed = 0;

    pool_km_free(local_ss);
    *out_sock = kms;
    return 0;
}

int pool_wsk_listen(uint16_t port, POOL_KM_SOCKET **out_sock)
{
    int rc;
    *out_sock = NULL;
    if (!g_wsk_captured)
        return POOL_WIN_ERR_IO;

    rc = pool_wsk_create_listener(AF_INET6, port, out_sock);
    if (rc != 0)
        rc = pool_wsk_create_listener(AF_INET, port, out_sock);
    return rc;
}

int pool_wsk_accept(POOL_KM_SOCKET *listen_sock, POOL_KM_SOCKET **out_client,
                    uint8_t ip16[16], uint16_t *port, uint8_t *family)
{
    const WSK_PROVIDER_LISTEN_DISPATCH *ldisp;
    POOL_KM_SOCKET *client = NULL;
    SOCKADDR_STORAGE *local_ss = NULL;
    SOCKADDR_STORAGE *remote_ss = NULL;
    PIRP irp = NULL;
    KEVENT ev;
    ULONG_PTR info = 0;
    NTSTATUS st;

    *out_client = NULL;
    if (!listen_sock ||
        InterlockedCompareExchange(&listen_sock->closed, 0, 0) != 0)
        return POOL_WIN_ERR_CONNRESET;

    local_ss = (SOCKADDR_STORAGE *)pool_km_zalloc(sizeof(*local_ss));
    remote_ss = (SOCKADDR_STORAGE *)pool_km_zalloc(sizeof(*remote_ss));
    client = (POOL_KM_SOCKET *)pool_km_zalloc(sizeof(*client));
    if (!local_ss || !remote_ss || !client) {
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(client);
        return POOL_WIN_ERR_GENERIC;
    }

    irp = IoAllocateIrp(1, FALSE);
    if (!irp) {
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(client);
        return POOL_WIN_ERR_GENERIC;
    }

    if (!ExAcquireRundownProtection(&listen_sock->rundown)) {
        IoFreeIrp(irp);
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(client);
        return POOL_WIN_ERR_CONNRESET;
    }
    ldisp = (const WSK_PROVIDER_LISTEN_DISPATCH *)listen_sock->sock->Dispatch;
    pool_wsk_prepare_irp(irp, &ev);
    st = ldisp->WskAccept(listen_sock->sock, 0, NULL, NULL,
                          (PSOCKADDR)local_ss, (PSOCKADDR)remote_ss, irp);
    ExReleaseRundownProtection(&listen_sock->rundown);
    /*
     * W-P: a deadline, not "wait for ever". timeout_ms 0 left this wait
     * unbounded as well, so the listen thread sat in WskAccept with no way
     * to notice stop_listen or unloading and pool_km_stop_listen's unbounded
     * join of it (pool_km_session.c) never returned. Each expiry costs one
     * pass of the accept loop, which re-checks both flags.
     */
    st = pool_wsk_wait_irp(irp, &ev, st, POOL_ACCEPT_POLL_MS, &info);
    IoFreeIrp(irp);

    if (!NT_SUCCESS(st) || !info) {
        pool_km_free(local_ss);
        pool_km_free(remote_ss);
        pool_km_free(client);
        return pool_wsk_status_to_err(st);
    }

    ExInitializeRundownProtection(&client->rundown);
    client->sock = (PWSK_SOCKET)info;
    memcpy(&client->peer_addr, remote_ss, sizeof(*remote_ss));
    client->has_peer = TRUE;
    client->is_listen = FALSE;
    client->closed = 0;

    (void)pool_wsk_set_sockopt(client->sock, SOL_SOCKET, SO_KEEPALIVE, 1);
    pool_wsk_set_nodelay(client->sock);

    if (ip16)
        pool_wsk_sockaddr_to_ip16(remote_ss, ip16, port, family);

    pool_km_free(local_ss);
    pool_km_free(remote_ss);
    *out_client = client;
    return 0;
}

int pool_wsk_peer_ip(POOL_KM_SOCKET *sock, uint8_t ip16[16],
                     uint16_t *port, uint8_t *family)
{
    if (!sock || !sock->has_peer)
        return POOL_WIN_ERR_INVAL;
    pool_wsk_sockaddr_to_ip16(&sock->peer_addr, ip16, port, family);
    return 0;
}

int pool_wsk_send_all(POOL_KM_SOCKET *sock, const void *buf, uint32_t len,
                      uint32_t timeout_ms)
{
    const WSK_PROVIDER_CONNECTION_DISPATCH *conn;
    uint8_t *np_buf;
    uint32_t sent = 0;

    if (!sock || InterlockedCompareExchange(&sock->closed, 0, 0) != 0)
        return POOL_WIN_ERR_NOTCONN;
    if (sock->stream_ops)
        return sock->stream_ops->send_all
               ? sock->stream_ops->send_all(sock->stream_ctx, buf, len, timeout_ms)
               : POOL_WIN_ERR_NOTCONN;
    if (len == 0)
        return 0;

    np_buf = (uint8_t *)pool_km_alloc(len);
    if (!np_buf)
        return POOL_WIN_ERR_GENERIC;
    memcpy(np_buf, buf, len);

    while (sent < len) {
        WSK_BUF wbuf;
        PMDL mdl;
        PIRP irp;
        KEVENT ev;
        ULONG_PTR xfer = 0;
        NTSTATUS st;
        uint32_t chunk = len - sent;

        mdl = IoAllocateMdl(np_buf + sent, chunk, FALSE, FALSE, NULL);
        if (!mdl) {
            pool_km_free(np_buf);
            return POOL_WIN_ERR_GENERIC;
        }
        MmBuildMdlForNonPagedPool(mdl);

        irp = IoAllocateIrp(1, FALSE);
        if (!irp) {
            IoFreeMdl(mdl);
            pool_km_free(np_buf);
            return POOL_WIN_ERR_GENERIC;
        }

        wbuf.Mdl = mdl;
        wbuf.Offset = 0;
        wbuf.Length = chunk;

        if (!ExAcquireRundownProtection(&sock->rundown)) {
            IoFreeIrp(irp);
            IoFreeMdl(mdl);
            pool_km_free(np_buf);
            return POOL_WIN_ERR_NOTCONN;
        }
        conn = (const WSK_PROVIDER_CONNECTION_DISPATCH *)sock->sock->Dispatch;
        pool_wsk_prepare_irp(irp, &ev);
        st = conn->WskSend(sock->sock, &wbuf, 0, irp);
        ExReleaseRundownProtection(&sock->rundown);
        st = pool_wsk_wait_irp(irp, &ev, st, timeout_ms, &xfer);
        IoFreeIrp(irp);
        IoFreeMdl(mdl);

        if (!NT_SUCCESS(st) || xfer == 0) {
            pool_km_free(np_buf);
            return pool_wsk_status_to_err(st);
        }
        sent += (uint32_t)xfer;
    }

    pool_km_free(np_buf);
    return (int)sent;
}

int pool_wsk_recv_all(POOL_KM_SOCKET *sock, void *buf, uint32_t len,
                      uint32_t timeout_ms)
{
    const WSK_PROVIDER_CONNECTION_DISPATCH *conn;
    uint8_t *np_buf;
    uint32_t rcvd = 0;

    if (!sock || InterlockedCompareExchange(&sock->closed, 0, 0) != 0)
        return POOL_WIN_ERR_NOTCONN;
    if (sock->stream_ops)
        return sock->stream_ops->recv_all
               ? sock->stream_ops->recv_all(sock->stream_ctx, buf, len, timeout_ms)
               : POOL_WIN_ERR_NOTCONN;
    if (len == 0)
        return 0;

    np_buf = (uint8_t *)pool_km_alloc(len);
    if (!np_buf)
        return POOL_WIN_ERR_GENERIC;

    while (rcvd < len) {
        WSK_BUF wbuf;
        PMDL mdl;
        PIRP irp;
        KEVENT ev;
        ULONG_PTR xfer = 0;
        NTSTATUS st;
        uint32_t chunk = len - rcvd;

        mdl = IoAllocateMdl(np_buf + rcvd, chunk, FALSE, FALSE, NULL);
        if (!mdl) {
            pool_km_free(np_buf);
            return POOL_WIN_ERR_GENERIC;
        }
        MmBuildMdlForNonPagedPool(mdl);

        irp = IoAllocateIrp(1, FALSE);
        if (!irp) {
            IoFreeMdl(mdl);
            pool_km_free(np_buf);
            return POOL_WIN_ERR_GENERIC;
        }

        wbuf.Mdl = mdl;
        wbuf.Offset = 0;
        wbuf.Length = chunk;

        if (!ExAcquireRundownProtection(&sock->rundown)) {
            IoFreeIrp(irp);
            IoFreeMdl(mdl);
            pool_km_free(np_buf);
            return POOL_WIN_ERR_NOTCONN;
        }
        conn = (const WSK_PROVIDER_CONNECTION_DISPATCH *)sock->sock->Dispatch;
        pool_wsk_prepare_irp(irp, &ev);
        st = conn->WskReceive(sock->sock, &wbuf, 0, irp);
        ExReleaseRundownProtection(&sock->rundown);
        st = pool_wsk_wait_irp(irp, &ev, st, timeout_ms, &xfer);
        IoFreeIrp(irp);
        IoFreeMdl(mdl);

        if (!NT_SUCCESS(st)) {
            pool_km_free(np_buf);
            return pool_wsk_status_to_err(st);
        }
        if (xfer == 0) {
            pool_km_free(np_buf);
            return POOL_WIN_ERR_CONNRESET;
        }
        rcvd += (uint32_t)xfer;
    }

    memcpy(buf, np_buf, len);
    pool_km_free(np_buf);
    return (int)rcvd;
}

int pool_wsk_recv_some(POOL_KM_SOCKET *sock, void *buf, uint32_t max_len,
                       uint32_t timeout_ms)
{
    const WSK_PROVIDER_CONNECTION_DISPATCH *conn;
    uint8_t *np_buf;
    WSK_BUF wbuf;
    PMDL mdl;
    PIRP irp;
    KEVENT ev;
    ULONG_PTR xfer = 0;
    uint32_t copy_len;
    NTSTATUS st;

    if (!sock || InterlockedCompareExchange(&sock->closed, 0, 0) != 0)
        return POOL_WIN_ERR_NOTCONN;
    if (sock->stream_ops)
        return POOL_WIN_ERR_INVAL;
    if (max_len == 0)
        return 0;
    if (!buf)
        return POOL_WIN_ERR_INVAL;

    np_buf = (uint8_t *)pool_km_alloc(max_len);
    if (!np_buf)
        return POOL_WIN_ERR_GENERIC;

    mdl = IoAllocateMdl(np_buf, max_len, FALSE, FALSE, NULL);
    if (!mdl) {
        pool_km_free(np_buf);
        return POOL_WIN_ERR_GENERIC;
    }
    MmBuildMdlForNonPagedPool(mdl);

    irp = IoAllocateIrp(1, FALSE);
    if (!irp) {
        IoFreeMdl(mdl);
        pool_km_free(np_buf);
        return POOL_WIN_ERR_GENERIC;
    }

    wbuf.Mdl = mdl;
    wbuf.Offset = 0;
    wbuf.Length = max_len;

    if (!ExAcquireRundownProtection(&sock->rundown)) {
        IoFreeIrp(irp);
        IoFreeMdl(mdl);
        pool_km_free(np_buf);
        return POOL_WIN_ERR_NOTCONN;
    }
    conn = (const WSK_PROVIDER_CONNECTION_DISPATCH *)sock->sock->Dispatch;
    pool_wsk_prepare_irp(irp, &ev);
    st = conn->WskReceive(sock->sock, &wbuf, 0, irp);
    ExReleaseRundownProtection(&sock->rundown);
    st = pool_wsk_wait_irp(irp, &ev, st, timeout_ms, &xfer);
    IoFreeIrp(irp);
    IoFreeMdl(mdl);

    if (!NT_SUCCESS(st)) {
        pool_km_free(np_buf);
        return pool_wsk_status_to_err(st);
    }
    if (xfer == 0) {
        pool_km_free(np_buf);
        return POOL_WIN_ERR_CONNRESET;
    }
    copy_len = (xfer > (ULONG_PTR)max_len) ? max_len : (uint32_t)xfer;
    memcpy(buf, np_buf, copy_len);
    pool_km_free(np_buf);
    return (int)copy_len;
}
