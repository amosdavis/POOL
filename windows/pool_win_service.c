/*
 * pool_win_service.c - POOL Windows service: the user-mode fallback
 *
 * POOL tools on Windows talk to the pool.sys kernel driver through
 * \\.\POOL. When that driver is not loaded (it needs test signing or a
 * Microsoft-signed build), common/pool_win_compat.h falls back to this
 * service over the named pipe \\.\pipe\pool_control.
 *
 * The service runs the driver's own POOL v5 engine: pool_km_session.c and
 * pool_km_crypto.c built with POOL_KM_USERMODE, over Winsock
 * (pool_km_umsock.c) and CNG. Its sessions are the driver's sessions: the
 * identity handshake of pool_hs2 with ML-KEM-768 always on, per-direction
 * ChaCha20-Poly1305 keys with the whole 48-byte header as AEAD associated
 * data (no packet HMAC), the per-key replay windows, fragmentation,
 * heartbeats and rekeying. Nothing passes through in plaintext.
 *
 * Each pipe command maps onto one of the driver's IOCTLs (pool_km_main.c)
 * and returns the same result. W03: only SYSTEM and Administrators can
 * open the pipe, and remote clients are refused. W04: every command's
 * length is checked against what was read.
 *
 * Install:   pool_service.exe --install
 * Uninstall: pool_service.exe --uninstall
 * Console:   pool_service.exe --console
 */

#ifdef _WIN32

#include "driver/pool_km_internal.h"

#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>

#include "../common/pool_platform.h"   /* pool_log_* */
#include "../common/pool_integrity.h"  /* RT-U01 self-check */

#ifdef POOL_SVC_TEST_PIPE
/* Test builds only (make test-service), never shipped: the test runner is
 * not elevated, so its private pipe (POOL_PIPE_NAME in pool_win_ipc.h)
 * also admits the pipe's owner. */
#define POOL_SVC_PIPE_SDDL "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"
#else
#define POOL_SVC_PIPE_SDDL "D:(A;;GA;;;SY)(A;;GA;;;BA)"
#endif

#define POOL_SVC_PIPE_INSTANCES  64
#define POOL_SVC_IO_TIMEOUT_MS   10000   /* a client must send or read within */
#define POOL_SVC_DRAIN_MS        45000   /* > the handshake's own deadlines */

static SERVICE_STATUS_HANDLE g_status_handle;
static SERVICE_STATUS g_status;
static HANDLE g_stop_event;
static volatile LONG g_inflight;       /* pipe commands being served */

/* Descriptor anchors (pool_km_release_owner's owners on this side): one
 * POOL_CMD_OPEN connection per descriptor. The connection's pipe handle is
 * the owner token; closing it releases what the descriptor owned, as a
 * Linux /dev/pool file's release does. */
#ifndef POOL_WIN_MAX_FDS
#define POOL_WIN_MAX_FDS 64
#endif
static CRITICAL_SECTION g_anchor_cs;
static HANDLE g_anchors[POOL_WIN_MAX_FDS];
static volatile LONG g_anchor_seq;

static BOOL anchor_init(void)
{
    memset(g_anchors, 0, sizeof(g_anchors));
    g_anchor_seq = 0;
    return InitializeCriticalSectionAndSpinCount(&g_anchor_cs, 0);
}

static void anchor_destroy(void)
{
    DeleteCriticalSection(&g_anchor_cs);
}

static HANDLE anchor_alloc(HANDLE pipe)
{
    int i;
    EnterCriticalSection(&g_anchor_cs);
    for (i = 0; i < POOL_WIN_MAX_FDS; i++) {
        if (!g_anchors[i]) {
            g_anchors[i] = pipe;
            LeaveCriticalSection(&g_anchor_cs);
            return pipe;
        }
    }
    LeaveCriticalSection(&g_anchor_cs);
    return NULL;
}

static void anchor_free(HANDLE pipe)
{
    int i;
    EnterCriticalSection(&g_anchor_cs);
    for (i = 0; i < POOL_WIN_MAX_FDS; i++)
        if (g_anchors[i] == pipe) {
            g_anchors[i] = NULL;
            break;
        }
    LeaveCriticalSection(&g_anchor_cs);
}

static POOL_KM_OWNER owner_of_token(uint64_t token)
{
    int i;
    EnterCriticalSection(&g_anchor_cs);
    for (i = 0; i < POOL_WIN_MAX_FDS; i++)
        if (g_anchors[i] && (uint64_t)(uintptr_t)g_anchors[i] == token) {
            LeaveCriticalSection(&g_anchor_cs);
            return (const void *)(uintptr_t)token;
        }
    LeaveCriticalSection(&g_anchor_cs);
    return NULL;
}

/* ---- Pipe I/O ---- */

/* One overlapped read or write that gives up after timeout_ms, or at once
 * when the service stops if stop_aborts. */
static BOOL pipe_io(HANDLE pipe, void *buf, DWORD len, DWORD *done,
                    BOOL write, DWORD timeout_ms, BOOL stop_aborts)
{
    OVERLAPPED ov;
    BOOL ok;

    *done = 0;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent)
        return FALSE;

    ok = write ? WriteFile(pipe, buf, len, NULL, &ov)
               : ReadFile(pipe, buf, len, NULL, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        HANDLE hs[2];
        DWORD w;
        hs[0] = ov.hEvent;
        hs[1] = g_stop_event;
        w = WaitForMultipleObjects(stop_aborts ? 2 : 1, hs, FALSE, timeout_ms);
        if (w != WAIT_OBJECT_0)
            CancelIoEx(pipe, &ov);
        ok = GetOverlappedResult(pipe, &ov, done, TRUE);
        if (w != WAIT_OBJECT_0)
            ok = FALSE;
    } else if (ok) {
        ok = GetOverlappedResult(pipe, &ov, done, FALSE);
    }
    CloseHandle(ov.hEvent);
    return ok;
}

/* ---- Commands (one per driver IOCTL) ---- */

static void handle_pipe_command(const struct pool_pipe_cmd *cmd,
                                DWORD bytes_read,
                                struct pool_pipe_resp *resp)
{
    resp->result = POOL_WIN_ERR_GENERIC;
    resp->len = 0;

    /* W04: validate cmd.len against what actually arrived (bytes_read) */
    if (bytes_read < offsetof(struct pool_pipe_cmd, data)) {
        pool_log_warn("pipe command shorter than header (%lu bytes)",
                      (unsigned long)bytes_read);
        return;
    }
    if (cmd->len > bytes_read - offsetof(struct pool_pipe_cmd, data) ||
        cmd->len > sizeof(cmd->data)) {
        pool_log_warn("pipe command len %u exceeds what was read", cmd->len);
        resp->result = POOL_WIN_ERR_INVAL;
        return;
    }

    /* Every command except OPEN names its descriptor by its anchor token
     * (pool_pipe_cmd.owner); a token no anchor holds is EBADF. OPEN itself
     * is handled by the worker, which owns the connection. */
    if (cmd->cmd != POOL_CMD_OPEN && !owner_of_token(cmd->owner)) {
        pool_log_warn("pipe command %u from an unknown descriptor", cmd->cmd);
        resp->result = POOL_WIN_ERR_BADF;
        return;
    }

    switch (cmd->cmd) {
    case POOL_CMD_LISTEN: {
        struct pool_win_listen_req req;
        if (cmd->len < sizeof(req)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        memcpy(&req, cmd->data, sizeof(req));
        resp->result = pool_km_ioc_listen(
            (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner, &req, 1);
        if (resp->result >= 0)
            pool_log_info("listening on port %u", req.port);
        break;
    }

    case POOL_CMD_CONNECT: {
        struct pool_win_connect_req req;
        if (cmd->len < sizeof(req)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        memcpy(&req, cmd->data, sizeof(req));
        resp->result = pool_km_ioc_connect(
            (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner, &req);
        if (resp->result >= 0)
            pool_log_info("session %d established", resp->result);
        break;
    }

    case POOL_CMD_LISTEN_EX: {
        struct pool_win_listen_req req;
        if (cmd->len < sizeof(req)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        memcpy(&req, cmd->data, sizeof(req));
        resp->result = pool_km_ioc_listen(
            (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner, &req, 0);
        if (resp->result >= 0)
            pool_log_info("listening on port %u (flags %u)", req.port,
                          req.flags);
        break;
    }

    case POOL_CMD_UNLISTEN: {
        uint16_t port;
        if (cmd->len < sizeof(port)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        memcpy(&port, cmd->data, sizeof(port));
        resp->result = pool_km_ioc_unlisten(
            (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner, port);
        break;
    }

    case POOL_CMD_ACCEPT: {
        struct pool_win_accept_req req;
        POOL_KM_OWNER into;
        if (cmd->len < sizeof(req)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        memcpy(&req, cmd->data, sizeof(req));
        /* POOL_ACCEPT_INTO names another descriptor by its anchor token;
         * an unregistered token is EBADF, as an unknown fd on Linux */
        if ((req.flags & POOL_ACCEPT_INTO) && req.into &&
            !owner_of_token(req.into)) {
            resp->result = POOL_WIN_ERR_BADF;
            break;
        }
        into = (req.flags & POOL_ACCEPT_INTO) && req.into
                   ? (POOL_KM_OWNER)(void *)(uintptr_t)req.into
                   : NULL;
        resp->result = pool_km_ioc_accept(
            (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner, into, &req);
        break;
    }

    case POOL_CMD_PEERS: {
        struct pool_win_peers_req req;
        if (cmd->len < sizeof(req)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        memcpy(&req, cmd->data, sizeof(req));
        resp->result = pool_km_ioc_peers(&req);
        break;
    }

    case POOL_CMD_SEND: {
        struct pool_win_data_hdr hdr;
        if (cmd->len < sizeof(hdr)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        memcpy(&hdr, cmd->data, sizeof(hdr));
        if (hdr.length > POOL_MAX_PAYLOAD) {
            resp->result = POOL_WIN_ERR_MSGSIZE;    /* never cut short */
            break;
        }
        if (hdr.length != cmd->len - sizeof(hdr)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        resp->result = pool_km_session_use(hdr.session_idx,
                                           (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner);
        if (resp->result != 0)
            break;
        resp->result = pool_km_send(hdr.session_idx, hdr.channel, hdr.flags,
                                    cmd->data + sizeof(hdr), hdr.length);
        break;
    }

    case POOL_CMD_RECV: {
        struct pool_win_data_hdr hdr;
        uint32_t want, got = 0;
        if (cmd->len < sizeof(hdr)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        memcpy(&hdr, cmd->data, sizeof(hdr));
        resp->result = pool_km_session_use(hdr.session_idx,
                                           (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner);
        if (resp->result != 0)
            break;
        want = hdr.length;
        if (want > POOL_MAX_PAYLOAD)
            want = POOL_MAX_PAYLOAD;
        resp->result = pool_km_recv(hdr.session_idx, hdr.channel, resp->data,
                                    want, &got, hdr.timeout_ms);
        if (resp->result >= 0) {
            resp->len = got;
        } else if (resp->result == POOL_WIN_ERR_MSGSIZE) {
            /* the message stays queued; the reply carries the size it
             * needs as a uint32 */
            memcpy(resp->data, &got, sizeof(got));
            resp->len = sizeof(got);
        }
        break;
    }

    case POOL_CMD_CHANNEL: {
        struct pool_win_channel_req creq;
        if (cmd->len != sizeof(creq)) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        memcpy(&creq, cmd->data, sizeof(creq));
        resp->result = pool_km_ioc_channel(
            (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner, creq.session_idx,
            creq.channel, creq.operation, resp->data);
        /* LIST: the 32-byte map of subscribed channels */
        if (creq.operation == POOL_WIN_CHAN_LIST && resp->result >= 0)
            resp->len = 32;
        break;
    }

    case POOL_CMD_SESSIONS: {
        uint32_t n = pool_km_list_sessions(
            (struct pool_win_session_info *)resp->data,
            (uint32_t)(sizeof(resp->data) / sizeof(struct pool_win_session_info)),
            (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner);
        resp->result = (int32_t)n;
        resp->len = n * (uint32_t)sizeof(struct pool_win_session_info);
        break;
    }

    case POOL_CMD_CLOSE: {
        uint32_t idx;
        if (cmd->len == sizeof(idx)) {
            memcpy(&idx, cmd->data, sizeof(idx));
            resp->result = pool_km_ioc_close(
                (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner, idx);
        } else if (cmd->len == POOL_SESSION_ID_SIZE) {
            /* by session id: find its slot */
            struct pool_win_session_info *list =
                (struct pool_win_session_info *)calloc(POOL_MAX_SESSIONS,
                                                       sizeof(*list));
            uint32_t n, i;
            resp->result = POOL_WIN_ERR_NOTCONN;
            if (!list) {
                resp->result = POOL_WIN_ERR_GENERIC;
                break;
            }
            n = pool_km_list_sessions(list, POOL_MAX_SESSIONS,
                                      (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner);
            for (i = 0; i < n; i++) {
                if (memcmp(list[i].session_id, cmd->data,
                           POOL_SESSION_ID_SIZE) == 0) {
                    resp->result = pool_km_ioc_close(
                        (POOL_KM_OWNER)(void *)(uintptr_t)cmd->owner,
                        list[i].index);
                    break;
                }
            }
            free(list);
        } else {
            resp->result = POOL_WIN_ERR_INVAL;
        }
        break;
    }

    case POOL_CMD_STOP:
        /* as the driver and Linux do: stop listening, sessions stay */
        resp->result = pool_km_stop_listen();
        break;

    case POOL_CMD_HSKEY:
        resp->result = pool_km_get_hskey(resp->data);
        if (resp->result == 0)
            resp->len = POOL_KEY_SIZE;
        break;

    case POOL_CMD_SET_IDENTITY:
        if (cmd->len < 64) {
            resp->result = POOL_WIN_ERR_INVAL;
            break;
        }
        resp->result = pool_km_set_identity(cmd->data, cmd->data + 64,
                                            cmd->len - 64);
        if (resp->result == 0)
            pool_log_info("node identity loaded (%u KEL bytes)", cmd->len - 64);
        break;

    default:
        pool_log_warn("unknown pipe command: %u", cmd->cmd);
        resp->result = POOL_WIN_ERR_INVAL;
        break;
    }
}

static DWORD WINAPI pipe_client_worker(LPVOID param)
{
    HANDLE pipe = (HANDLE)param;
    struct pool_pipe_cmd *cmd = (struct pool_pipe_cmd *)calloc(1, sizeof(*cmd));
    struct pool_pipe_resp *resp = (struct pool_pipe_resp *)calloc(1, sizeof(*resp));
    DWORD bytes_read = 0, done = 0;
    int anchor = 0;

    if (!cmd || !resp) {
        if (cmd)
            free(cmd);
        if (resp)
            free(resp);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        InterlockedDecrement(&g_inflight);
        return 1;
    }

    /* First command: the anchor. POOL_CMD_OPEN issues the descriptor's
     * owner token (the pipe handle itself) and the connection stays up
     * for the descriptor's life; closing it releases what the descriptor
     * owned. A worker that gets anything else is a client that never
     * opened -- served once, as before, and cut off. */
    if (pipe_io(pipe, cmd, (DWORD)sizeof(*cmd), &bytes_read, FALSE,
                POOL_SVC_IO_TIMEOUT_MS, TRUE)) {
        uint8_t probe;
        if (bytes_read >= offsetof(struct pool_pipe_cmd, data) &&
            cmd->cmd == POOL_CMD_OPEN) {
            uint64_t token;
            if (anchor_alloc(pipe)) {
                anchor = 1;
                token = (uint64_t)(uintptr_t)pipe;
                memset(resp, 0, sizeof(*resp));
                resp->result = 0;
                resp->len = sizeof(token);
                memcpy(resp->data, &token, sizeof(token));
            } else {
                resp->result = POOL_WIN_ERR_GENERIC;
            }
            (void)pipe_io(pipe, resp,
                          (DWORD)(offsetof(struct pool_pipe_resp, data) +
                                  resp->len),
                          &done, TRUE, POOL_SVC_IO_TIMEOUT_MS, FALSE);
            /* Drain the anchor: this read ends when the client closes
             * its end, or at the timeout, whichever comes first */
            (void)pipe_io(pipe, &probe, 1, &done, FALSE,
                          POOL_SVC_IO_TIMEOUT_MS, FALSE);
        } else {
            handle_pipe_command(cmd, bytes_read, resp);
            if (pipe_io(pipe, resp,
                        (DWORD)(offsetof(struct pool_pipe_resp, data) + resp->len),
                        &done, TRUE, POOL_SVC_IO_TIMEOUT_MS, FALSE)) {
                /* let the client read the reply before the pipe is cut: this
                 * read ends when the client closes its end */
                (void)pipe_io(pipe, &probe, 1, &done, FALSE,
                              POOL_SVC_IO_TIMEOUT_MS, FALSE);
            }
        }
    }

    /* commands and replies carry message plaintext and identity data */
    SecureZeroMemory(cmd, sizeof(*cmd));
    free(cmd);
    SecureZeroMemory(resp, sizeof(*resp));
    free(resp);
    if (anchor) {
        /* The descriptor closed: release what it owned before the
         * connection goes, as pool_session_release_file does */
        anchor_free(pipe);
        pool_km_release_owner((POOL_KM_OWNER)(void *)(uintptr_t)pipe);
    }
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    InterlockedDecrement(&g_inflight);
    return 0;
}

static DWORD WINAPI pipe_listener_thread(LPVOID param)
{
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR psd = NULL;
    HANDLE ev;

    (void)param;

    /* W03: SYSTEM and Administrators only. Without this descriptor the
     * pipe is not created at all (never with a default DACL). */
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
            POOL_SVC_PIPE_SDDL, SDDL_REVISION_1, &psd, NULL)) {
        pool_log_error("pipe security descriptor failed: %lu", GetLastError());
        SetEvent(g_stop_event);
        return 1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = psd;
    sa.bInheritHandle = FALSE;

    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) {
        LocalFree(psd);
        SetEvent(g_stop_event);
        return 1;
    }

    while (WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
        OVERLAPPED ov;
        HANDLE hs[2];
        HANDLE wthread;
        DWORD w, dummy;
        BOOL connected;
        HANDLE pipe = CreateNamedPipeW(
            POOL_PIPE_NAME,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT |
                PIPE_REJECT_REMOTE_CLIENTS,
            POOL_SVC_PIPE_INSTANCES,
            (DWORD)sizeof(struct pool_pipe_resp),
            (DWORD)sizeof(struct pool_pipe_cmd),
            5000, &sa);

        if (pipe == INVALID_HANDLE_VALUE) {
            pool_log_error("CreateNamedPipe failed: %lu", GetLastError());
            if (WaitForSingleObject(g_stop_event, 1000) == WAIT_OBJECT_0)
                break;
            continue;
        }

        memset(&ov, 0, sizeof(ov));
        ResetEvent(ev);
        ov.hEvent = ev;
        connected = ConnectNamedPipe(pipe, &ov);
        if (!connected) {
            DWORD e = GetLastError();
            if (e == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            } else if (e == ERROR_IO_PENDING) {
                hs[0] = ev;
                hs[1] = g_stop_event;
                w = WaitForMultipleObjects(2, hs, FALSE, INFINITE);
                if (w != WAIT_OBJECT_0) {
                    CancelIoEx(pipe, &ov);
                    (void)GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                    CloseHandle(pipe);
                    break;
                }
                connected = GetOverlappedResult(pipe, &ov, &dummy, FALSE);
            }
        }
        if (!connected) {
            CloseHandle(pipe);
            continue;
        }

        InterlockedIncrement(&g_inflight);
        wthread = CreateThread(NULL, 0, pipe_client_worker, pipe, 0, NULL);
        if (wthread) {
            CloseHandle(wthread);
        } else {
            InterlockedDecrement(&g_inflight);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
        }
    }

    CloseHandle(ev);
    LocalFree(psd);
    return 0;
}

/* ---- Engine lifetime ---- */

#ifndef POOL_SVC_TEST_PIPE
#define POOL_SVC_IDENTITY_PATH "C:\\ProgramData\\POOL\\identity"
#define POOL_SVC_PARAMS_KEY    "SYSTEM\\CurrentControlSet\\Services\\POOLProtocol\\Parameters"
#define POOL_SVC_IDENT_MAGIC   "POOLID02"
#define POOL_SVC_IDENT_HDR     48u

static int service_autoload_identity_enabled(void)
{
    HKEY key = NULL;
    DWORD type = 0, val = 0, sz = sizeof(val);
    LONG rc;

    rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, POOL_SVC_PARAMS_KEY,
                       0, KEY_QUERY_VALUE, &key);
    if (rc != ERROR_SUCCESS)
        return 0;
    rc = RegQueryValueExA(key, "AutoLoadIdentity", NULL, &type,
                          (LPBYTE)&val, &sz);
    RegCloseKey(key);
    return (rc == ERROR_SUCCESS && type == REG_DWORD &&
            sz == sizeof(val) && val != 0);
}

static void service_push_identity_to_driver(const uint8_t sk[64],
                                            const struct pool_kel_state *st,
                                            const uint8_t *kel,
                                            uint32_t kel_len)
{
    HANDLE drv;
    uint8_t hs_pub[POOL_KEY_SIZE];
    uint8_t cert[64];
    uint8_t *payload;
    DWORD ret_bytes = 0;
    int32_t res = 0;
    BOOL ok;

    drv = CreateFileA(POOL_WIN_DEVICE_PATH_A, GENERIC_READ | GENERIC_WRITE,
                      0, NULL, OPEN_EXISTING, 0, NULL);
    if (drv == INVALID_HANDLE_VALUE)
        return;

    if (!DeviceIoControl(drv, IOCTL_POOL_HSKEY, NULL, 0,
                         hs_pub, sizeof(hs_pub), &ret_bytes, NULL) ||
        ret_bytes < sizeof(hs_pub)) {
        pool_log_warn("auto-load: failed to read handshake key from \\\\.\\POOL");
        CloseHandle(drv);
        return;
    }

    if (pool_hscert_sign(sk, st->aid, st->sn, hs_pub, cert) != 0) {
        pool_log_warn("auto-load: failed to sign driver handshake cert");
        SecureZeroMemory(hs_pub, sizeof(hs_pub));
        CloseHandle(drv);
        return;
    }

    payload = (uint8_t *)malloc(64u + (size_t)kel_len);
    if (payload) {
        memcpy(payload, cert, 64u);
        memcpy(payload + 64u, kel, kel_len);
        ok = DeviceIoControl(drv, IOCTL_POOL_SET_IDENTITY,
                             payload, (DWORD)(64u + (size_t)kel_len),
                             &res, sizeof(res), &ret_bytes, NULL);
        SecureZeroMemory(payload, 64u + (size_t)kel_len);
        free(payload);
        if (ok && ret_bytes >= sizeof(res) && res == 0)
            pool_log_info("auto-loaded node identity into \\\\.\\POOL (%u KEL bytes)",
                          kel_len);
        else
            pool_log_warn("auto-load: \\\\.\\POOL rejected identity (ok=%d res=%d)",
                          (int)ok, (int)res);
    }

    SecureZeroMemory(hs_pub, sizeof(hs_pub));
    SecureZeroMemory(cert, sizeof(cert));
    CloseHandle(drv);
}

static void service_try_autoload_identity(void)
{
    HANDLE f;
    size_t cap = POOL_SVC_IDENT_HDR + (size_t)POOL_KEL_MAX_LEN + 1u;
    uint8_t *buf;
    size_t len = 0;
    uint32_t kel_len;
    const uint8_t *kel;
    uint8_t pk[32], sk[64], hs_pub[POOL_KEY_SIZE], cert[64];
    struct pool_kel_state st;

    if (!service_autoload_identity_enabled())
        return;

    f = CreateFileA(POOL_SVC_IDENTITY_PATH, GENERIC_READ, FILE_SHARE_READ,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        pool_log_info("no identity file at %s; waiting for manual load",
                      POOL_SVC_IDENTITY_PATH);
        return;
    }

    buf = (uint8_t *)malloc(cap);
    if (!buf) {
        CloseHandle(f);
        return;
    }

    while (len < cap) {
        DWORD chunk = 0;
        if (!ReadFile(f, buf + len, (DWORD)(cap - len), &chunk, NULL)) {
            pool_log_warn("auto-load: error reading %s (%lu)",
                          POOL_SVC_IDENTITY_PATH, GetLastError());
            goto out;
        }
        if (chunk == 0)
            break;
        len += (size_t)chunk;
    }

    if (len < POOL_SVC_IDENT_HDR ||
        memcmp(buf, POOL_SVC_IDENT_MAGIC, 8) != 0) {
        pool_log_warn("auto-load: %s is not a valid POOL identity file",
                      POOL_SVC_IDENTITY_PATH);
        goto out;
    }

    kel_len = pool_get_be32(buf + 8);
    if (kel_len == 0 || kel_len > POOL_KEL_MAX_LEN ||
        len != POOL_SVC_IDENT_HDR + (size_t)kel_len) {
        pool_log_warn("auto-load: %s has invalid key event log length (%u)",
                      POOL_SVC_IDENTITY_PATH, kel_len);
        goto out;
    }

    kel = buf + POOL_SVC_IDENT_HDR;
    memset(&st, 0, sizeof(st));
    if (pool_kel_verify(kel, kel_len, &st) != 0) {
        pool_log_warn("auto-load: %s key event log failed verification",
                      POOL_SVC_IDENTITY_PATH);
        goto out;
    }

    pool_ed25519_keypair(buf + 16, pk, sk);
    if (memcmp(pk, st.key, 32) != 0) {
        pool_log_warn("auto-load: %s stored key mismatches key event log",
                      POOL_SVC_IDENTITY_PATH);
        goto out;
    }

    if (pool_km_get_hskey(hs_pub) != 0 ||
        pool_hscert_sign(sk, st.aid, st.sn, hs_pub, cert) != 0 ||
        pool_km_set_identity(cert, kel, kel_len) != 0) {
        pool_log_warn("auto-load: failed to install identity into POOLProtocol");
        goto out;
    }

    pool_log_info("auto-loaded node identity (%u KEL bytes)", kel_len);
    service_push_identity_to_driver(sk, &st, kel, kel_len);

out:
    SecureZeroMemory(pk, sizeof(pk));
    SecureZeroMemory(sk, sizeof(sk));
    SecureZeroMemory(hs_pub, sizeof(hs_pub));
    SecureZeroMemory(cert, sizeof(cert));
    SecureZeroMemory(&st, sizeof(st));
    SecureZeroMemory(buf, cap);
    free(buf);
    CloseHandle(f);
}
#else
static void service_try_autoload_identity(void) {}
#endif

static int engine_start(void)
{
    if (!anchor_init()) {
        pool_log_error("anchor table initialization failed");
        return -1;
    }
    if (!NT_SUCCESS(pool_km_crypto_init())) {
        anchor_destroy();
        pool_log_error("CNG providers unavailable");
        return -1;
    }
    if (pool_km_crypto_selftest() != 0) {
        pool_log_error("crypto self-test failed");
        pool_km_crypto_cleanup();
        anchor_destroy();
        return -1;
    }
    if (!NT_SUCCESS(pool_wsk_init())) {
        pool_log_error("Winsock initialization failed");
        pool_km_crypto_cleanup();
        anchor_destroy();
        return -1;
    }
    if (pool_km_sessions_init() != 0) {
        pool_log_error("session engine initialization failed");
        pool_km_sessions_cleanup();
        pool_wsk_cleanup();
        pool_km_crypto_cleanup();
        anchor_destroy();
        return -1;
    }
    service_try_autoload_identity();
    return 0;
}

static void report_status(DWORD state, DWORD wait_hint)
{
    static DWORD checkpoint = 1;
    if (!g_status_handle)
        return;
    g_status.dwCurrentState = state;
    g_status.dwWaitHint = wait_hint;
    g_status.dwCheckPoint = (state == SERVICE_RUNNING ||
                             state == SERVICE_STOPPED) ? 0 : checkpoint++;
    SetServiceStatus(g_status_handle, &g_status);
}

/* Serves the pipe until the stop event; then lets running commands finish
 * before the engine is torn down under them. */
static int run_engine(void)
{
    HANDLE pipe_thread;
    DWORD waited = 0;

    if (engine_start() != 0)
        return 1;

    pipe_thread = CreateThread(NULL, 0, pipe_listener_thread, NULL, 0, NULL);
    if (!pipe_thread) {
        pool_log_error("pipe listener thread failed: %lu", GetLastError());
        pool_km_sessions_cleanup();
        pool_wsk_cleanup();
        pool_km_crypto_cleanup();
        return 1;
    }

    report_status(SERVICE_RUNNING, 0);
    pool_log_info("POOL service started (pipe %ls)", POOL_PIPE_NAME);

    WaitForSingleObject(g_stop_event, INFINITE);

    report_status(SERVICE_STOP_PENDING, POOL_SVC_DRAIN_MS);
    WaitForSingleObject(pipe_thread, INFINITE);
    CloseHandle(pipe_thread);

    while (InterlockedCompareExchange(&g_inflight, 0, 0) != 0 &&
           waited < POOL_SVC_DRAIN_MS) {
        Sleep(100);
        waited += 100;
        if (waited % 2000 == 0)
            report_status(SERVICE_STOP_PENDING, POOL_SVC_DRAIN_MS - waited);
    }
    if (InterlockedCompareExchange(&g_inflight, 0, 0) == 0) {
        pool_km_sessions_cleanup();     /* CLOSE to peers, keys wiped */
        pool_wsk_cleanup();
        pool_km_crypto_cleanup();
    } else {
        /* a command is still inside the engine: tearing it down now could
         * free what that command uses; process exit releases it all */
        pool_log_warn("%ld pipe commands still running at stop",
                      (long)InterlockedCompareExchange(&g_inflight, 0, 0));
    }
    anchor_destroy();
    pool_log_info("POOL service stopped");
    return 0;
}

/* ---- Service and console entry points ---- */

static VOID WINAPI service_ctrl_handler(DWORD ctrl)
{
    switch (ctrl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        report_status(SERVICE_STOP_PENDING, POOL_SVC_DRAIN_MS);
        SetEvent(g_stop_event);
        break;
    case SERVICE_CONTROL_INTERROGATE:
        SetServiceStatus(g_status_handle, &g_status);
        break;
    }
}

static VOID WINAPI service_main(DWORD argc, LPWSTR *argv)
{
    int rc;

    (void)argc;
    (void)argv;

    g_status_handle = RegisterServiceCtrlHandlerW(POOL_SERVICE_NAME,
                                                   service_ctrl_handler);
    if (!g_status_handle)
        return;

    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    report_status(SERVICE_START_PENDING, 10000);

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    rc = g_stop_event ? run_engine() : 1;
    if (rc != 0) {
        g_status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        g_status.dwServiceSpecificExitCode = (DWORD)rc;
    }
    report_status(SERVICE_STOPPED, 0);
}

/* A reinstall used to die here. CreateServiceW fails when the service already
 * exists (1073) or is still being removed (1072, ERROR_SERVICE_MARKED_FOR_
 * DELETE) because DeleteService only marks the service -- the SCM frees it once
 * the last handle closes. install.ps1 deletes the service immediately before
 * calling us, so a reinstall raced the SCM and reported failure on every
 * second install of the same host. Both codes mean "the service is ours, it is
 * just not creatable yet", so adopt the existing registration and re-point its
 * image path at the binary we were just given -- which is what the caller
 * actually wants from --install. */
static int service_install(void)
{
    SC_HANDLE scm, svc;
    WCHAR path[MAX_PATH];
    DWORD err;
    int attempt;

    if (!GetModuleFileNameW(NULL, path, MAX_PATH))
        return 1;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        fprintf(stderr, "OpenSCManager failed: %lu\n", GetLastError());
        return 1;
    }

    for (attempt = 0; attempt < 20; attempt++) {
        svc = CreateServiceW(scm, POOL_SERVICE_NAME, POOL_DISPLAY_NAME,
                             SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                             SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                             path, NULL, NULL, NULL, NULL, NULL);
        if (svc)
            break;
        err = GetLastError();
        if (err != ERROR_SERVICE_EXISTS && err != ERROR_SERVICE_MARKED_FOR_DELETE) {
            fprintf(stderr, "CreateService failed: %lu\n", err);
            CloseServiceHandle(scm);
            return 1;
        }
        if (err == ERROR_SERVICE_MARKED_FOR_DELETE) {
            /* Still being freed -- give the SCM a moment and retry. */
            Sleep(250);
            continue;
        }

        /* Already registered: repoint it rather than failing. */
        svc = OpenServiceW(scm, POOL_SERVICE_NAME,
                           SERVICE_CONFIG_DESCRIPTION | SERVICE_CHANGE_CONFIG |
                           SERVICE_START | SERVICE_QUERY_STATUS);
        if (!svc) {
            fprintf(stderr, "CreateService failed: %lu, and the existing "
                            "service could not be opened\n", err);
            CloseServiceHandle(scm);
            return 1;
        }
        if (!ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS,
                                  SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                  path, NULL, NULL, NULL, NULL, NULL, NULL)) {
            fprintf(stderr, "ChangeServiceConfig failed: %lu\n", GetLastError());
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return 1;
        }
        break;
    }

    if (!svc) {
        fprintf(stderr, "CreateService failed: service still marked for "
                        "deletion after retries\n");
        CloseServiceHandle(scm);
        return 1;
    }

    printf("POOL service installed successfully.\n");
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}

static int service_uninstall(void)
{
    SC_HANDLE scm, svc;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm)
        return 1;

    svc = OpenServiceW(scm, POOL_SERVICE_NAME, DELETE);
    if (!svc) {
        CloseServiceHandle(scm);
        return 1;
    }

    DeleteService(svc);
    printf("POOL service uninstalled.\n");
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}

static BOOL WINAPI console_ctrl_handler(DWORD type)
{
    switch (type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
        SetEvent(g_stop_event);
        return TRUE;
    default:
        return FALSE;
    }
}

/* Console mode (for testing) */
static int run_console(void)
{
    printf("POOL service running in console mode. Press Ctrl+C to stop.\n");
    fflush(stdout);

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event)
        return 1;
    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    return run_engine();
}

int wmain(int argc, wchar_t *argv[])
{
    SERVICE_TABLE_ENTRYW dispatch[2];

    /* RT-U01: hash this binary; one that differs from a pinned
     * POOL_EXPECTED_SHA256 does not run */
    if (pool_integrity_selfcheck("pool_service") < 0)
        return 1;

    if (argc > 1) {
        if (wcscmp(argv[1], L"--install") == 0)
            return service_install();
        if (wcscmp(argv[1], L"--uninstall") == 0)
            return service_uninstall();
        if (wcscmp(argv[1], L"--console") == 0)
            return run_console();
        fprintf(stderr, "Usage: %ls [--install|--uninstall|--console]\n",
                argv[0]);
        return 1;
    }

    dispatch[0].lpServiceName = (LPWSTR)POOL_SERVICE_NAME;
    dispatch[0].lpServiceProc = service_main;
    dispatch[1].lpServiceName = NULL;
    dispatch[1].lpServiceProc = NULL;

    if (!StartServiceCtrlDispatcherW(dispatch)) {
        /* not started by the service manager: run in the console */
        if (GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT)
            return run_console();
        return 1;
    }
    return 0;
}

#endif /* _WIN32 */
