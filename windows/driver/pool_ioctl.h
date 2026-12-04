/*
 * pool_ioctl.h - Shared IOCTL contract between pool.sys and Windows tools.
 */

#ifndef POOL_IOCTL_H
#define POOL_IOCTL_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <winioctl.h>
#endif

#include "../pool_win_ipc.h"

#define POOL_DEVICE_NAME_NT     L"\\Device\\POOL"
#define POOL_SYMLINK_NAME_NT    L"\\DosDevices\\POOL"
#define POOL_WIN_DEVICE_PATH_A  "\\\\.\\POOL"
#define POOL_WIN_DEVICE_PATH_W  L"\\\\.\\POOL"

#define POOL_KM_SERVICE_NAME    L"POOLDriver"
#define POOL_KM_DISPLAY_NAME    L"POOL Protected Overlay Transport Kernel Driver"

/* {E4C9E4F2-7A8D-4C2B-9E12-4F5A8D1C2010} */
#define POOL_KM_DEVICE_CLASS_GUID_INIT \
    { 0xE4C9E4F2, 0x7A8D, 0x4C2B, { 0x9E, 0x12, 0x4F, 0x5A, 0x8D, 0x1C, 0x20, 0x10 } }

#define IOCTL_POOL_LISTEN \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_CONNECT \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_SEND \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_RECV \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_SESSIONS \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_CLOSE_SESS \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_STOP \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_HSKEY \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_SET_IDENTITY \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x80A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_CHANNEL \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x80B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_POOL_INTERCEPT \
    CTL_CODE(FILE_DEVICE_NETWORK, 0x80C, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 1)

/* IOCTL_POOL_CHANNEL: in pool_win_channel_req, out this */
struct pool_km_channel_out {
    int32_t  result;
    uint8_t  subs[32];      /* POOL_WIN_CHAN_LIST: one bit per channel */
};

struct pool_km_recv_out {
    int32_t  result;
    uint32_t len;
    /* Followed immediately by 'len' bytes of payload data */
};

#pragma pack(pop)

#endif /* POOL_IOCTL_H */
