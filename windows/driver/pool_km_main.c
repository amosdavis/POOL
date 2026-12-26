/*
 * pool_km_main.c - WDM entry point & IOCTL dispatch for pool.sys
 */

#include "pool_km_internal.h"

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD PoolDriverUnload;
_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH PoolCreateClose;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH PoolDeviceControl;

/*
 * W-C: the unloading flag alone never made an IRP safe. A client keeps
 * \\.\POOL open while it issues ioctls, so a handle outlives the IRPs on it,
 * and an IRP that passed the check at the top of PoolDeviceControl can still
 * be inside the engine when the driver unloads. Two counts cover that:
 *
 *   open_count  \\.\POOL handles open now. Create takes one, Close gives it
 *               back, Unload waits for the last to go: the client, not the
 *               IRP, decides when it is done with the engine.
 *   irp_users   device-control dispatches inside the engine now. Unload
 *               waits for these too.
 *
 * Both are only read at PASSIVE_LEVEL — every dispatch on this device runs
 * there — which is what makes the two waits in PoolDriverUnload safe.
 */

/* PASSIVE_LEVEL: give up the processor briefly while quiescing */
static void pool_km_quiesce_ms(LONG ms)
{
    LARGE_INTEGER to;

    to.QuadPart = -(LONGLONG)ms * 10000LL;
    (void)KeDelayExecutionThread(KernelMode, FALSE, &to);
}

static void pool_irp_enter(void)
{
    InterlockedIncrement(&g_pool.irp_users);
}

static void pool_irp_leave(void)
{
    InterlockedDecrement(&g_pool.irp_users);
}

static NTSTATUS PoolCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);

    UNREFERENCED_PARAMETER(DeviceObject);

    if (irpSp->MajorFunction == IRP_MJ_CREATE) {
        InterlockedIncrement(&g_pool.open_count);
        if (InterlockedCompareExchange(&g_pool.unloading, 0, 0) != 0) {
            /* the device is going away: hand back what was just taken */
            InterlockedDecrement(&g_pool.open_count);
            Irp->IoStatus.Status = STATUS_DELETE_PENDING;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_DELETE_PENDING;
        }
    } else if (irpSp->MajorFunction == IRP_MJ_CLOSE) {
        InterlockedDecrement(&g_pool.open_count);
        pool_km_release_owner(irpSp->FileObject);
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS PoolDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR info = 0;

    UNREFERENCED_PARAMETER(DeviceObject);

    /* W-C: the unloading flag alone never made this IRP safe — the engine
     * it calls into is torn down by PoolDriverUnload, so the dispatch is
     * counted while it runs and unload waits for the count. The count is
     * taken before the check (as PoolCreateClose hands its open_count back
     * inline): a dispatch that finds the flag set still passes through
     * complete: with the count held, so pool_irp_leave() never drives
     * irp_users negative and hangs the unload wait. */
    pool_irp_enter();
    if (InterlockedCompareExchange(&g_pool.unloading, 0, 0) != 0) {
        status = STATUS_DELETE_PENDING;
        goto complete;
    }

    switch (code) {
    case IOCTL_POOL_LISTEN: {
        struct pool_win_listen_req req;
        int32_t res;
        if (inLen < sizeof(uint16_t) || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlZeroMemory(&req, sizeof(req));
        memcpy(&req.port, buf, sizeof(req.port));
        res = pool_km_ioc_listen(irpSp->FileObject, &req, 1);
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_CONNECT: {
        struct pool_win_connect_req req;
        int32_t res;
        if (inLen < sizeof(req) || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&req, buf, sizeof(req));
        res = pool_km_ioc_connect(irpSp->FileObject, &req);
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_LISTEN_EX: {
        struct pool_win_listen_req req;
        int32_t res;
        if (inLen < sizeof(req) || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&req, buf, sizeof(req));
        res = pool_km_ioc_listen(irpSp->FileObject, &req, 0);
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_UNLISTEN: {
        uint16_t port;
        int32_t res;
        if (inLen < sizeof(uint16_t) || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&port, buf, sizeof(port));
        res = pool_km_ioc_unlisten(irpSp->FileObject, port);
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_ACCEPT: {
        struct pool_win_accept_req req;
        int32_t res;
        POOL_KM_OWNER into;
        if (inLen < sizeof(req) || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&req, buf, sizeof(req));
        /* POOL_ACCEPT_INTO names a /dev/pool descriptor by its device
         * handle; the engine keeps the handle, as it keeps the caller's */
        into = (req.flags & POOL_ACCEPT_INTO) ? (POOL_KM_OWNER)(void *)(uintptr_t)req.into
                                              : NULL;
        res = pool_km_ioc_accept(irpSp->FileObject, into, &req);
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_PEERS: {
        struct pool_win_peers_req req;
        int32_t res;
        if (inLen < sizeof(req) || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&req, buf, sizeof(req));
        res = pool_km_ioc_peers(&req);
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_SEND: {
        struct pool_win_data_hdr hdr;
        int32_t res;
        if (inLen < sizeof(hdr) || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&hdr, buf, sizeof(hdr));
        if (hdr.length > POOL_MAX_PAYLOAD) {
            /* too big for one POOL message: EMSGSIZE, never cut short */
            res = POOL_WIN_ERR_MSGSIZE;
            memcpy(buf, &res, sizeof(res));
            info = sizeof(res);
            break;
        }
        if (hdr.length > inLen - (ULONG)sizeof(hdr)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        res = pool_km_session_use(hdr.session_idx, irpSp->FileObject);
        if (res != 0) {
            memcpy(buf, &res, sizeof(res));
            info = sizeof(res);
            break;
        }
        res = pool_km_send(hdr.session_idx, hdr.channel, hdr.flags,
                           (const uint8_t *)buf + sizeof(hdr), hdr.length);
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_RECV: {
        struct pool_win_data_hdr hdr;
        struct pool_km_recv_out out;
        uint32_t max_out, got = 0;
        int32_t res;
        if (inLen < sizeof(hdr) || outLen < sizeof(out) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&hdr, buf, sizeof(hdr));
        res = pool_km_session_use(hdr.session_idx, irpSp->FileObject);
        if (res != 0) {
            out.result = res;
            out.len = 0;
            info = sizeof(out);
            memcpy(buf, &out, sizeof(out));
            break;
        }
        max_out = outLen - (uint32_t)sizeof(out);
        if (hdr.length < max_out)
            max_out = hdr.length;
        res = pool_km_recv(hdr.session_idx, hdr.channel,
                           (uint8_t *)buf + sizeof(out), max_out, &got,
                           hdr.timeout_ms);
        out.result = res;
        if (res >= 0) {
            out.len = got;
            info = sizeof(out) + got;
        } else {
            /* EMSGSIZE: the size the message needs; it stays queued */
            out.len = (res == POOL_WIN_ERR_MSGSIZE) ? got : 0;
            info = sizeof(out);
        }
        memcpy(buf, &out, sizeof(out));
        break;
    }

    case IOCTL_POOL_CHANNEL: {
        struct pool_win_channel_req creq;
        struct pool_km_channel_out cout;
        if (inLen < sizeof(creq) || outLen < sizeof(cout) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&creq, buf, sizeof(creq));
        RtlZeroMemory(&cout, sizeof(cout));
        cout.result = pool_km_ioc_channel(irpSp->FileObject,
                                          creq.session_idx, creq.channel,
                                          creq.operation, cout.subs);
        memcpy(buf, &cout, sizeof(cout));
        info = sizeof(cout);
        break;
    }

    case IOCTL_POOL_SESSIONS: {
        uint32_t max_cnt, n;
        if (outLen == 0) {
            info = 0;
            break;
        }
        if (outLen < sizeof(struct pool_win_session_info) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        max_cnt = outLen / (uint32_t)sizeof(struct pool_win_session_info);
        n = pool_km_list_sessions((struct pool_win_session_info *)buf, max_cnt,
                                  irpSp->FileObject);
        info = (ULONG_PTR)n * sizeof(struct pool_win_session_info);
        break;
    }

    case IOCTL_POOL_CLOSE_SESS: {
        uint32_t idx;
        int32_t res;
        if (inLen < sizeof(uint32_t) || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&idx, buf, sizeof(idx));
        res = pool_km_ioc_close(irpSp->FileObject, idx);
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_STOP: {
        int32_t res;
        if (outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        res = pool_km_stop_listen();
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_HSKEY: {
        if (outLen < POOL_KEY_SIZE || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (pool_km_get_hskey((uint8_t *)buf) != 0) {
            status = STATUS_UNSUCCESSFUL;
            break;
        }
        info = POOL_KEY_SIZE;
        break;
    }

    case IOCTL_POOL_SET_IDENTITY: {
        int32_t res;
        if (inLen < 64 || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        res = pool_km_set_identity((const uint8_t *)buf,
                                   (const uint8_t *)buf + 64,
                                   inLen - 64);
        memcpy(buf, &res, sizeof(res));
        info = sizeof(res);
        break;
    }

    case IOCTL_POOL_INTERCEPT: {
        struct pool_win_intercept *ir = (struct pool_win_intercept *)buf;
        if (inLen < sizeof(*ir) || outLen < sizeof(*ir) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        pool_km_wfp_intercept(ir);
        info = sizeof(*ir);
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

complete:
    /* counted until the last instruction that touches the engine; the IRP
     * itself is completed after the count falls, so the unload path cannot
     * finish and free the pools this completion still uses */
    pool_irp_leave();
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/*
 * W-C: the order is the fix. Flag first, so no dispatch starts engine work;
 * wait out the handles and the dispatches already inside it; delete the
 * symlink and the device; and only then clean up WFP and the sessions. The
 * old order freed the pools the device still served: an IRP that had passed
 * the unloading check could be inside pool_km_send → pool_wsk_send_all,
 * dereferencing sock->sock->Dispatch after pool_wsk_teardown had NULLed it,
 * and that path is reachable from user mode with no privileges — the SDDL is
 * SDDL_DEVOBJ_SYS_ALL_ADM_ALL and every client is local.
 *
 * The waits cannot deadlock: both counts only fall once unloading is set,
 * and a Create that arrives after the flag hands its count straight back. A
 * client that never closes its handle does stall the unload; that is the
 * client's to fix.
 */
static VOID PoolDriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symName = RTL_CONSTANT_STRING(POOL_SYMLINK_NAME_NT);
    UNREFERENCED_PARAMETER(DriverObject);

    InterlockedExchange(&g_pool.unloading, 1);

    while (InterlockedCompareExchange(&g_pool.open_count, 0, 0) != 0)
        pool_km_quiesce_ms(1);
    while (InterlockedCompareExchange(&g_pool.irp_users, 0, 0) != 0)
        pool_km_quiesce_ms(1);

    if (g_pool.symlink_created) {
        IoDeleteSymbolicLink(&symName);
        g_pool.symlink_created = FALSE;
    }

    /* intercepted connections first: they use sessions and the device */
    pool_km_wfp_cleanup();
    pool_km_sessions_cleanup();

    pool_wsk_cleanup();
    pool_km_crypto_cleanup();

    if (g_pool.device_obj) {
        IoDeleteDevice(g_pool.device_obj);
        g_pool.device_obj = NULL;
    }
    KdPrint(("POOL: pool.sys unloaded\n"));
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    static const GUID poolDevClassGuid = POOL_KM_DEVICE_CLASS_GUID_INIT;
    UNICODE_STRING devName = RTL_CONSTANT_STRING(POOL_DEVICE_NAME_NT);
    UNICODE_STRING symName = RTL_CONSTANT_STRING(POOL_SYMLINK_NAME_NT);
    NTSTATUS st;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&g_pool, sizeof(g_pool));
    g_pool.image_base = DriverObject->DriverStart;   /* T1 code hash */

    DriverObject->DriverUnload = PoolDriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = PoolCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = PoolCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = PoolDeviceControl;

    st = pool_km_crypto_init();
    if (!NT_SUCCESS(st))
        return st;

    if (pool_km_crypto_selftest() != 0) {
        pool_km_crypto_cleanup();
        return STATUS_UNSUCCESSFUL;
    }

    st = pool_wsk_init();
    if (!NT_SUCCESS(st)) {
        pool_km_crypto_cleanup();
        return st;
    }

    if (pool_km_sessions_init() != 0) {
        KdPrint(("POOL: pool_km_sessions_init failed\n"));
        pool_km_sessions_cleanup();   /* journal, locks, keys: all of it */
        pool_wsk_cleanup();
        pool_km_crypto_cleanup();
        return STATUS_UNSUCCESSFUL;
    }

    st = IoCreateDeviceSecure(DriverObject,
                              0,
                              &devName,
                              FILE_DEVICE_NETWORK,
                              FILE_DEVICE_SECURE_OPEN,
                              FALSE,
                              &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,
                              &poolDevClassGuid,
                              &g_pool.device_obj);
    if (!NT_SUCCESS(st)) {
        KdPrint(("POOL: IoCreateDeviceSecure failed: 0x%08X\n", st));
        pool_km_sessions_cleanup();
        pool_wsk_cleanup();
        pool_km_crypto_cleanup();
        return st;
    }

    g_pool.device_obj->Flags |= DO_BUFFERED_IO;

    st = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(st)) {
        KdPrint(("POOL: IoCreateSymbolicLink failed: 0x%08X\n", st));
        IoDeleteDevice(g_pool.device_obj);
        g_pool.device_obj = NULL;
        pool_km_sessions_cleanup();
        pool_wsk_cleanup();
        pool_km_crypto_cleanup();
        return st;
    }
    g_pool.symlink_created = TRUE;
    g_pool.device_obj->Flags &= ~DO_DEVICE_INITIALIZING;

    /* POOL on outbound TCP connections to POOL ports (WFP). The driver
     * still loads without it; IOCTL_POOL_INTERCEPT and the journal say why. */
    (void)pool_km_flows_init();
    st = pool_km_wfp_init(DriverObject, g_pool.device_obj);
    if (!NT_SUCCESS(st))
        KdPrint(("POOL: interception unavailable: 0x%08X\n", st));

    KdPrint(("POOL: pool.sys loaded (\\Device\\POOL ready)\n"));
    return STATUS_SUCCESS;
}
