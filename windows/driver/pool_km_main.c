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

static NTSTATUS PoolCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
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

    if (InterlockedCompareExchange(&g_pool.unloading, 0, 0) != 0) {
        status = STATUS_DELETE_PENDING;
        goto complete;
    }

    switch (code) {
    case IOCTL_POOL_LISTEN: {
        uint16_t port;
        int32_t res;
        if (inLen < sizeof(uint16_t) || outLen < sizeof(int32_t) || !buf) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        memcpy(&port, buf, sizeof(port));
        res = pool_km_listen(port);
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
        res = pool_km_connect(&req);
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
        max_out = outLen - (uint32_t)sizeof(out);
        if (hdr.length < max_out)
            max_out = hdr.length;
        res = pool_km_recv(hdr.session_idx, hdr.channel,
                           (uint8_t *)buf + sizeof(out), max_out, &got);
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
        cout.result = pool_km_channel(creq.session_idx, creq.channel,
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
        n = pool_km_list_sessions((struct pool_win_session_info *)buf, max_cnt);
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
        res = pool_km_close_session(idx);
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
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID PoolDriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symName = RTL_CONSTANT_STRING(POOL_SYMLINK_NAME_NT);
    UNREFERENCED_PARAMETER(DriverObject);

    /* intercepted connections first: they use sessions and the device */
    pool_km_wfp_cleanup();
    pool_km_sessions_cleanup();

    if (g_pool.symlink_created) {
        IoDeleteSymbolicLink(&symName);
        g_pool.symlink_created = FALSE;
    }
    if (g_pool.device_obj) {
        IoDeleteDevice(g_pool.device_obj);
        g_pool.device_obj = NULL;
    }

    pool_wsk_cleanup();
    pool_km_crypto_cleanup();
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
