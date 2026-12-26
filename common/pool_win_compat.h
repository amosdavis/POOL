/*
 * pool_win_compat.h - Cross-platform device IPC & POSIX shims for POOL CLI tools.
 */

#ifndef POOL_WIN_COMPAT_H
#define POOL_WIN_COMPAT_H

#ifndef _WIN32

#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#define POOL_OPEN_BINARY 0

static inline int pool_dev_available(void)
{
    return access("/dev/pool", F_OK) == 0;
}

static inline int pool_dev_open(void)
{
    return open("/dev/pool", O_RDWR);
}

static inline int pool_dev_close(int fd)
{
    return (fd >= 0) ? close(fd) : 0;
}

#define pool_dev_ioctl ioctl

static inline ssize_t tcp_read(int fd, void *buf, size_t len)
{
    return read(fd, buf, len);
}

static inline ssize_t tcp_write(int fd, const void *buf, size_t len)
{
    return write(fd, buf, len);
}

static inline int tcp_close(int fd)
{
    return close(fd);
}

static inline int pool_mkdir(const char *path, mode_t mode)
{
    return mkdir(path, mode);
}

static inline int pool_rename_replace(const char *src, const char *dst)
{
    return rename(src, dst);
}

/* Secret files (node identity, offline keys) */
static inline int pool_open_private(const char *path, int flags, int mode)
{
    return open(path, flags, (mode_t)mode);
}

#else /* _WIN32 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <bcrypt.h>
#include <io.h>
#include <direct.h>
#include <fcntl.h>
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "../windows/pool_win_ipc.h"
#include "../windows/driver/pool_ioctl.h"
#include "../linux/pool.h"

#ifndef ENOKEY
#define ENOKEY ENOENT
#endif
#ifndef O_ACCMODE
#define O_ACCMODE (O_RDONLY | O_WRONLY | O_RDWR)
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef SHUT_RDWR
#define SHUT_RDWR SD_BOTH
#endif
#ifndef POOL_OPEN_BINARY
#ifdef O_BINARY
#define POOL_OPEN_BINARY O_BINARY
#else
#define POOL_OPEN_BINARY _O_BINARY
#endif
#endif

#ifndef ETIMEDOUT
#define ETIMEDOUT 138
#endif
#ifndef ECONNRESET
#define ECONNRESET 108
#endif
#ifndef ENOTCONN
#define ENOTCONN 126
#endif
#ifndef EDQUOT
#define EDQUOT 122  /* quota exceeded: MinGW's errno.h does not define it */
#endif

/*
 * Largest POOL_IOC_SET_IDENTITY kel_len either transport will carry.
 *
 * Both SET_IDENTITY paths send the same thing -- a 64-byte cert_sig followed
 * by the key event log -- over different transports with different room for
 * it: the driver path takes a heap buffer of `64 + kel_len`, the pipe path
 * fits the same pair into struct pool_pipe_cmd.data, which is
 * POOL_PIPE_MAX_DATA wide. Two different bounds were written at the two
 * sites and they disagreed: POOL_MAX_PAYLOAD - 64 is 65471, while
 * POOL_PIPE_MAX_DATA - 64 is 65532. Each path therefore accepted 61 bytes of
 * KEL the other rejected, and which limit a caller got depended on whether
 * pool.sys answered the open or the service did.
 *
 * The bound is the SMALLER of the two transport capacities minus the 64-byte
 * header -- 65471 -- so it is what both paths can carry, and neither can
 * accept a kel_len the other refuses. A transport getting wider must not
 * silently widen this too; if that is ever meant, this constant is the single
 * place to say so.
 */
#define POOL_WIN_KEL_MAX_LEN \
    ((uint32_t)((POOL_MAX_PAYLOAD < POOL_PIPE_MAX_DATA) ? POOL_MAX_PAYLOAD \
                                                        : POOL_PIPE_MAX_DATA) - 64u)

__attribute__((constructor))
static void pool_win_auto_wsa_init(void)
{
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
}

static inline int poll(struct pollfd *fds, unsigned long nfds, int timeout)
{
    return WSAPoll(fds, nfds, timeout);
}

#ifndef __MINGW32__
/* MinGW's unistd.h has sleep() and usleep(); MSVC has neither */
static inline unsigned int sleep(unsigned int seconds)
{
    Sleep(seconds * 1000U);
    return 0;
}

static inline int usleep(unsigned long usec)
{
    DWORD ms = (DWORD)((usec + 999UL) / 1000UL);
    if (ms == 0 && usec > 0)
        ms = 1;
    Sleep(ms);
    return 0;
}
#endif

static inline int fsync(int fd)
{
    return _commit(fd);
}

/* Windows ignores POSIX modes: a file made 0600 or a directory made 0700
 * would get whatever its parent passes down (under C:\ProgramData that
 * includes read access for every local user). Private files and
 * directories get a protected DACL instead, set when they are created:
 * the creating user, SYSTEM and Administrators, nothing inherited. */
static inline int pool_win_private_sd(int is_dir, PSECURITY_DESCRIPTOR *psd)
{
    HANDLE tok = NULL;
    DWORD need = 0;
    TOKEN_USER *tu = NULL;
    char *sid = NULL;
    char sddl[256];
    const char *inh = is_dir ? "OICI" : "";
    int ok = 0;

    *psd = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return -1;
    (void)GetTokenInformation(tok, TokenUser, NULL, 0, &need);
    if (need)
        tu = (TOKEN_USER *)malloc(need);
    if (tu && GetTokenInformation(tok, TokenUser, tu, need, &need) &&
        ConvertSidToStringSidA(tu->User.Sid, &sid)) {
        int n = snprintf(sddl, sizeof(sddl),
                         "D:P(A;%s;FA;;;SY)(A;%s;FA;;;BA)(A;%s;FA;;;%s)",
                         inh, inh, inh, sid);
        if (n > 0 && n < (int)sizeof(sddl) &&
            ConvertStringSecurityDescriptorToSecurityDescriptorA(
                sddl, SDDL_REVISION_1, psd, NULL))
            ok = 1;
        LocalFree(sid);
    }
    free(tu);
    CloseHandle(tok);
    return ok ? 0 : -1;
}

static inline int pool_win_errno_from(DWORD e)
{
    switch (e) {
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
        return EEXIST;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
        return ENOENT;
    /* Everything that is not one of the above used to come back as EACCES,
     * which named the wrong cause for the two failures a caller can act on.
     *
     * A file in use is the common one: Remove-Item on a directory a running
     * service still holds, or a Copy-Item over pool_service.exe before the
     * orphaned process is stopped -- exactly the case install.ps1's stale-process
     * block above exists for. EACCES tells the operator to go and change
     * permissions they cannot see; EBUSY says the file is held and will free
     * up when the holder exits. ERROR_LOCK_VIOLATION is the same thing from
     * the byte-range side, and ERROR_OPEN_FAILED / ERROR_DIRECTORY round out
     * the set a path lookup can produce.
     *
     * ERROR_NO_MORE_FILES is here because _findnext reports it and it must
     * not be read as a permission problem. */
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        return EBUSY;
    case ERROR_NO_MORE_FILES:
        return ENOENT;
    case ERROR_OPEN_FAILED:
    case ERROR_DIRECTORY:
        return ENOTDIR;
    default:
        return EACCES;
    }
}

static inline int pool_mkdir(const char *path, int mode)
{
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR psd;
    BOOL ok;
    DWORD e;

    if (mode & 077)
        return _mkdir(path);
    if (pool_win_private_sd(1, &psd) != 0) {
        errno = EACCES;
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = psd;
    ok = CreateDirectoryA(path, &sa);
    e = GetLastError();
    LocalFree(psd);
    if (!ok) {
        errno = pool_win_errno_from(e);
        return -1;
    }
    return 0;
}

/*
 * Secret files (node identity, offline keys): created with the private DACL in
 * place, so no handle can be opened under a wider one first.
 *
 * The guard below used to read `!(flags & O_CREAT) || (mode & 077)`, i.e.
 * "hand off to plain open() unless this is a create with no group or other
 * bits". It inverted both halves of what it meant to test.
 *
 * The DACL only applies when CreateFileA creates the file -- CREATE_NEW and
 * CREATE_ALWAYS. On OPEN_ALWAYS it opens what is already there and the
 * security descriptor is ignored, which is the one case a caller most needs
 * checked: poolctl.c:540 opens an *existing* identity with
 * pool_open_private(target, flags, 0600) and expects the private DACL to hold,
 * and it did not. A node identity that had been written by a wider create, or
 * copied in from a backup, kept its wider ACL forever -- the file the whole
 * identity story is built on was readable by every local user.
 *
 * The mode test then read every real call as "public". pool_mkdir's and
 * pool_relay's callers pass 0700, which is 0x1C0, and (0x1C0 & 077) is 0x40 --
 * the group bit -- so the private-DACL branch was never taken by them either.
 * The test wanted "no group and no other bits", which is `(mode & 0077) == 0`,
 * not `(mode & 077)` being truthy. And `mode` is not merely mis-tested here:
 * the CreateFileA path ignores it entirely, because Windows has no umask to
 * honour and the DACL is the only permission mechanism available.
 *
 * So: apply the DACL whenever the file is being created (the only case where
 * CreateFileA can honour it), and put it on the existing file with
 * SetFileSecurityA otherwise. Both callers pass a mode the DACL already
 * encodes, so nothing is lost by dropping the mode test.
 */
static inline int pool_open_private(const char *path, int flags, int mode)
{
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR psd;
    HANDLE h;
    DWORD disp, access, e;
    int fd;
    int creating;

    UNREFERENCED_PARAMETER(mode);
    creating = (flags & O_CREAT) ? 1 : 0;
    if (!creating && (flags & O_ACCMODE) == O_RDONLY) {
        /* Nothing to put on an existing file with a read-only handle, and
         * nothing was being created for the DACL to apply to. */
        return open(path, flags, mode);
    }
    if (pool_win_private_sd(0, &psd) != 0) {
        errno = EACCES;
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = psd;
    sa.bInheritHandle = FALSE;
    if (flags & O_EXCL)
        disp = CREATE_NEW;
    else if (flags & O_TRUNC)
        disp = CREATE_ALWAYS;
    else
        disp = OPEN_ALWAYS;
    access = GENERIC_WRITE;
    if ((flags & O_ACCMODE) == O_RDWR)
        access |= GENERIC_READ;
    h = CreateFileA(path, access, 0, &sa, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    e = GetLastError();
    if (h != INVALID_HANDLE_VALUE && !creating) {
        /* OPEN_ALWAYS: the descriptor above was ignored, so put it on the
         * existing file now. A failure here is not fatal -- the handle is good
         * and the contents readable -- but it must not be silent either,
         * because a secret file that quietly kept a wider ACL is the exact
         * bug this function exists to prevent. Reported on stderr, which is
         * where every other diagnostic in these tools goes. */
        if (!SetFileSecurityA(path,
                              OWNER_SECURITY_INFORMATION |
                              GROUP_SECURITY_INFORMATION |
                              DACL_SECURITY_INFORMATION |
                              PROTECTED_DACL_SECURITY_INFORMATION,
                              psd)) {
            fprintf(stderr,
                    "pool: could not apply the private DACL to %s (error %lu)"
                    " -- it keeps the ACL it had\n", path, GetLastError());
        }
    }
    LocalFree(psd);
    if (h == INVALID_HANDLE_VALUE) {
        errno = pool_win_errno_from(e);
        return -1;
    }
    fd = _open_osfhandle((intptr_t)h, (flags & O_APPEND) ? _O_APPEND : 0);
    if (fd < 0) {
        CloseHandle(h);
        errno = EMFILE;
        return -1;
    }
    return fd;
}

static inline int pool_rename_replace(const char *src, const char *dst)
{
    DWORD e;

    if (!MoveFileExA(src, dst, MOVEFILE_REPLACE_EXISTING)) {
        /* This one hard-coded EACCES, so the two moves a caller distinguishes
         * -- the source does not exist, and the destination is held open --
         * arrived at the log as the same permission complaint. MoveFileExA
         * fails with ERROR_FILE_NOT_FOUND when src is gone and
         * ERROR_SHARING_VIOLATION when dst is in use, and both were reported
         * as EACCES. Reuse the mapping every other call site uses rather than
         * growing a second opinion here. */
        e = GetLastError();
        errno = (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
                    ? ENOENT
                    : pool_win_errno_from(e);
        return -1;
    }
    return 0;
}

static inline ssize_t getrandom(void *buf, size_t buflen, unsigned int flags)
{
    NTSTATUS status;
    (void)flags;
    /* BCryptGenRandom's length is ULONG: a buflen past it would be truncated
     * to a smaller (or zero) count while the return below still claims buflen
     * bytes were filled, so callers would advance past unfilled memory and
     * report success. Refuse what the shim cannot carry rather than truncate
     * it -- the same rule pool_net_send/recv follow. */
    if (buflen > 0xFFFFFFFFu) {
        errno = EINVAL;
        return -1;
    }
    status = BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)buflen,
                             BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(status)) {
        errno = EIO;
        return -1;
    }
    return (ssize_t)buflen;
}

static inline ssize_t tcp_read(int fd, void *buf, size_t len)
{
    int r = recv((SOCKET)(uintptr_t)fd, (char *)buf, (int)len, 0);
    if (r == SOCKET_ERROR) {
        int werr = WSAGetLastError();
        errno = (werr == WSAETIMEDOUT) ? ETIMEDOUT : ECONNRESET;
        return -1;
    }
    return (ssize_t)r;
}

static inline ssize_t tcp_write(int fd, const void *buf, size_t len)
{
    int w = send((SOCKET)(uintptr_t)fd, (const char *)buf, (int)len, 0);
    if (w == SOCKET_ERROR) {
        errno = ECONNRESET;
        return -1;
    }
    return (ssize_t)w;
}

static inline int tcp_close(int fd)
{
    return (fd >= 0) ? closesocket((SOCKET)(uintptr_t)fd) : 0;
}

static int pool_win_set_errno(int32_t code)
{
    switch (code) {
    case POOL_WIN_ERR_TIMEDOUT:
        errno = ETIMEDOUT;
        break;
    case POOL_WIN_ERR_CONNRESET:
        errno = ECONNRESET;
        break;
    case POOL_WIN_ERR_NOTCONN:
        errno = ENOTCONN;
        break;
    case POOL_WIN_ERR_ENOKEY:
        errno = ENOKEY;
        break;
    case POOL_WIN_ERR_INVAL:
        errno = EINVAL;
        break;
    case POOL_WIN_ERR_MSGSIZE:
        errno = EMSGSIZE;
        break;
    case POOL_WIN_ERR_NOSPC:
        errno = ENOSPC;
        break;
    case POOL_WIN_ERR_AGAIN:
        errno = EAGAIN;
        break;
    case POOL_WIN_ERR_BUSY:
        errno = EBUSY;
        break;
    case POOL_WIN_ERR_DESTADDRREQ:
        errno = EDESTADDRREQ;
        break;
    case POOL_WIN_ERR_ACCES:
        errno = EACCES;
        break;
    case POOL_WIN_ERR_PROTONOSUPPORT:
        errno = EPROTONOSUPPORT;
        break;
    case POOL_WIN_ERR_CONNREFUSED:
        errno = ECONNREFUSED;
        break;
    case POOL_WIN_ERR_PERM:
        errno = EPERM;
        break;
    case POOL_WIN_ERR_NOENT:
        errno = ENOENT;
        break;
    case POOL_WIN_ERR_ADDRINUSE:
        errno = EADDRINUSE;
        break;
    case POOL_WIN_ERR_BADF:
        errno = EBADF;
        break;
    case POOL_WIN_ERR_OPNOTSUPP:
        errno = EOPNOTSUPP;
        break;
    case POOL_WIN_ERR_IO:
    case POOL_WIN_ERR_GENERIC:
        errno = EIO;
        break;
    default:
        errno = EIO;
        break;
    }
    return -1;
}

static HANDLE pool_win_open_pipe_handle(void)
{
    HANDLE h;
    DWORD last_err = ERROR_FILE_NOT_FOUND;
    int attempt;
    for (attempt = 0; attempt < 5; attempt++) {
        h = CreateFileA(POOL_PIPE_NAME_A, GENERIC_READ | GENERIC_WRITE,
                        0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_MESSAGE;
            SetNamedPipeHandleState(h, &mode, NULL, NULL);
            return h;
        }
        last_err = GetLastError();
        if (last_err != ERROR_PIPE_BUSY)
            break;
        WaitNamedPipeA(POOL_PIPE_NAME_A, 1000);
    }
    errno = (last_err == ERROR_ACCESS_DENIED) ? EACCES : ENOENT;
    return INVALID_HANDLE_VALUE;
}

static int pool_win_pipe_transact(const struct pool_pipe_cmd *cmd,
                                  struct pool_pipe_resp *resp)
{
    HANDLE h = pool_win_open_pipe_handle();
    DWORD total_out, written = 0, read_bytes = 0;
    BOOL ok;

    /* cmd->len is the caller's, and total_out below is derived from it with no
     * bound: a caller that sets it past cmd->data gets WriteFile running off
     * the end of the struct rather than a message the server would have taken.
     * This is the same check the server makes -- see handle_pipe_command() in
     * windows/pool_win_service.c, which refuses `cmd->len > sizeof(cmd->data)`
     * with POOL_WIN_ERR_INVAL -- made on the sending side, and before the
     * WriteFile, so an over-long command never reaches the pipe at all. */
    if (cmd->len > sizeof(cmd->data)) {
        errno = EINVAL;
        return -1;
    }

    if (h == INVALID_HANDLE_VALUE)
        return -1;

    total_out = (DWORD)(offsetof(struct pool_pipe_cmd, data) + cmd->len);
    ok = WriteFile(h, cmd, total_out, &written, NULL);
    if (!ok || written != total_out) {
        CloseHandle(h);
        errno = EIO;
        return -1;
    }

    ok = ReadFile(h, resp, (DWORD)sizeof(*resp), &read_bytes, NULL);
    CloseHandle(h);
    if (!ok || read_bytes < offsetof(struct pool_pipe_resp, data)) {
        errno = EIO;
        return -1;
    }
    if (resp->len > read_bytes - offsetof(struct pool_pipe_resp, data))
        resp->len = (uint32_t)(read_bytes - offsetof(struct pool_pipe_resp, data));
    return 0;
}

static void pool_win_sessions_copy(struct pool_session_list *slist,
                                   const struct pool_win_session_info *in,
                                   uint32_t avail)
{
    /* W-O: a zero max_sessions means "give me what is there", as it does
     * for the buffer allocated above (cap_cnt), not "nothing". Without
     * this the ioctl fills the buffer and the caller is told count = 0;
     * Linux clamps to the available count and never under-reports. */
    uint32_t want = slist->max_sessions ? slist->max_sessions : avail;
    uint32_t n = (avail > want) ? want : avail;
    struct pool_session_info *out =
        (struct pool_session_info *)(uintptr_t)slist->info_ptr;
    uint32_t i;

    for (i = 0; i < n; i++) {
        memset(&out[i], 0, sizeof(out[i]));
        out[i].index = in[i].index;
        memcpy(out[i].peer_addr, in[i].peer_addr, 16);
        out[i].peer_port = in[i].peer_port;
        out[i].addr_family = in[i].addr_family;
        out[i].state = in[i].state;
        memcpy(out[i].session_id, in[i].session_id, POOL_SESSION_ID_SIZE);
        out[i].bytes_sent = in[i].bytes_sent;
        out[i].bytes_recv = in[i].bytes_recv;
        out[i].packets_sent = in[i].packets_sent;
        out[i].packets_recv = in[i].packets_recv;
        out[i].rekey_count = in[i].rekey_count;
        out[i].telemetry.rtt_ns = in[i].rtt_ns;
        out[i].telemetry.jitter_ns = in[i].jitter_ns;
        out[i].telemetry.loss_rate_ppm = in[i].loss_rate_ppm;
        out[i].telemetry.throughput_bps = in[i].throughput_bps;
        out[i].telemetry.mtu_current = in[i].mtu_current;
        out[i].telemetry.queue_depth = in[i].queue_depth;
        out[i].telemetry.uptime_ns = in[i].uptime_ns;
        out[i].telemetry.rekey_count = in[i].tel_rekey_count;
        out[i].telemetry.config_version = in[i].config_version;
        out[i].telemetry.state_digest = in[i].state_digest;
        out[i].telemetry.journal_head = in[i].journal_head;
        /* The identity the handshake proved for the peer, and whose
         * session it is (the fields Linux's pool_session_info carries
         * after telemetry; the wire form is pool_win_session_info) */
        memcpy(out[i].peer_node_addr, in[i].peer_node_addr, POOL_ADDR_SIZE);
        out[i].peer_kel_sn = in[i].peer_kel_sn;
        out[i].role = in[i].role;
        out[i].transport = in[i].transport;
        out[i].service_port = in[i].service_port;
        out[i].owned = in[i].owned;
    }
    slist->count = n;
}

#define POOL_WIN_MAX_FDS 64
#define POOL_WIN_FD_BASE 0x4000

struct pool_win_fd_slot {
    HANDLE h;
    int is_kernel;
    int used;
    /* Service-pipe descriptors: the anchor token POOL_CMD_OPEN issued,
     * which is the owner the engine holds for this descriptor. 0 for
     * kernel handles, where the handle itself is the owner. */
    uint64_t token;
};

static INIT_ONCE g_pool_fd_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_pool_fd_cs;
static struct pool_win_fd_slot g_pool_fds[POOL_WIN_MAX_FDS];

static BOOL CALLBACK pool_win_fd_init_cb(PINIT_ONCE once, PVOID param,
                                          PVOID *ctx)
{
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_pool_fd_cs);
    memset(g_pool_fds, 0, sizeof(g_pool_fds));
    return TRUE;
}

static int pool_win_fd_alloc(HANDLE h, int is_kernel)
{
    int i;
    InitOnceExecuteOnce(&g_pool_fd_once, pool_win_fd_init_cb, NULL, NULL);
    EnterCriticalSection(&g_pool_fd_cs);
    for (i = 0; i < POOL_WIN_MAX_FDS; i++) {
        if (!g_pool_fds[i].used) {
            g_pool_fds[i].used = 1;
            g_pool_fds[i].is_kernel = is_kernel;
            g_pool_fds[i].h = h;
            LeaveCriticalSection(&g_pool_fd_cs);
            return POOL_WIN_FD_BASE + i;
        }
    }
    LeaveCriticalSection(&g_pool_fd_cs);
    return -1;
}

static int pool_win_fd_lookup(int fd, HANDLE *out_h, int *out_is_kernel)
{
    int idx = fd - POOL_WIN_FD_BASE;
    if (idx < 0 || idx >= POOL_WIN_MAX_FDS)
        return -1;
    InitOnceExecuteOnce(&g_pool_fd_once, pool_win_fd_init_cb, NULL, NULL);
    EnterCriticalSection(&g_pool_fd_cs);
    if (!g_pool_fds[idx].used) {
        LeaveCriticalSection(&g_pool_fd_cs);
        return -1;
    }
    *out_h = g_pool_fds[idx].h;
    *out_is_kernel = g_pool_fds[idx].is_kernel;
    LeaveCriticalSection(&g_pool_fd_cs);
    return 0;
}

/* The owner the engine holds for fd: the device handle in the driver,
 * the anchor token in the service. -1 when fd is not a POOL descriptor. */
static inline int pool_win_fd_owner(int fd, uint64_t *out_owner)
{
    int idx = fd - POOL_WIN_FD_BASE;
    if (idx < 0 || idx >= POOL_WIN_MAX_FDS)
        return -1;
    InitOnceExecuteOnce(&g_pool_fd_once, pool_win_fd_init_cb, NULL, NULL);
    EnterCriticalSection(&g_pool_fd_cs);
    if (!g_pool_fds[idx].used) {
        LeaveCriticalSection(&g_pool_fd_cs);
        return -1;
    }
    *out_owner = g_pool_fds[idx].is_kernel
                     ? (uint64_t)(uintptr_t)g_pool_fds[idx].h
                     : g_pool_fds[idx].token;
    LeaveCriticalSection(&g_pool_fd_cs);
    return 0;
}

/*
 * POOL_IOC_ACCEPT's into_fd, on Windows: the descriptor the session is
 * owned by (POOL_ACCEPT_INTO), or the caller itself. Resolved through the
 * fd table to the owner the engine holds -- the device handle in the
 * driver, the anchor token in the service (see pool_win_fd_lookup's
 * counterpart in pool_win_service.c). An into_fd that is not a POOL
 * descriptor is EBADF; one that is, but not of the same kind as the
 * caller's, is EINVAL, as fget() + the f_op check on Linux.
 */
static inline int pool_win_accept_into(int fd, int into_fd,
                                       uint64_t *out_owner)
{
    uint64_t into_token = 0;
    int idx = into_fd - POOL_WIN_FD_BASE;

    if (pool_win_fd_owner(fd, out_owner) < 0)
        return EBADF;
    if (into_fd == fd)
        return 0;
    if (idx < 0 || idx >= POOL_WIN_MAX_FDS)
        return EBADF;
    InitOnceExecuteOnce(&g_pool_fd_once, pool_win_fd_init_cb, NULL, NULL);
    EnterCriticalSection(&g_pool_fd_cs);
    if (!g_pool_fds[idx].used ||
        g_pool_fds[idx].is_kernel != g_pool_fds[fd - POOL_WIN_FD_BASE].is_kernel) {
        LeaveCriticalSection(&g_pool_fd_cs);
        return (g_pool_fds[idx].used) ? EINVAL : EBADF;
    }
    into_token = g_pool_fds[idx].is_kernel
                     ? (uint64_t)(uintptr_t)g_pool_fds[idx].h
                     : g_pool_fds[idx].token;
    LeaveCriticalSection(&g_pool_fd_cs);
    *out_owner = into_token;
    return 0;
}

static inline int pool_dev_available(void)
{
    HANDLE h = CreateFileA(POOL_WIN_DEVICE_PATH_A, GENERIC_READ | GENERIC_WRITE,
                           0, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return 1;
    }
    h = pool_win_open_pipe_handle();
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    CloseHandle(h);
    return 1;
}

static inline int pool_dev_open(void)
{
    HANDLE h = CreateFileA(POOL_WIN_DEVICE_PATH_A, GENERIC_READ | GENERIC_WRITE,
                           0, NULL, OPEN_EXISTING, 0, NULL);
    int fd;
    struct pool_pipe_cmd cmd;
    struct pool_pipe_resp resp;
    DWORD written = 0, read_bytes = 0;
    uint64_t token = 0;

    if (h != INVALID_HANDLE_VALUE) {
        fd = pool_win_fd_alloc(h, 1);
        if (fd < 0) {
            CloseHandle(h);
            errno = EMFILE;
        }
        return fd;
    }

    h = pool_win_open_pipe_handle();
    if (h != INVALID_HANDLE_VALUE) {
        /* The anchor: the service issues this descriptor's owner token
         * and holds the connection; every command names it in
         * pool_pipe_cmd.owner, and closing it releases what it owns. */
        memset(&cmd, 0, sizeof(cmd));
        cmd.cmd = POOL_CMD_OPEN;
        cmd.len = 0;
        if (WriteFile(h, &cmd, (DWORD)offsetof(struct pool_pipe_cmd, data),
                      &written, NULL) &&
            written == (DWORD)offsetof(struct pool_pipe_cmd, data) &&
            ReadFile(h, &resp, (DWORD)sizeof(resp), &read_bytes, NULL) &&
            read_bytes >= offsetof(struct pool_pipe_resp, data) &&
            resp.len >= sizeof(token) &&
            resp.result >= 0) {
            memcpy(&token, resp.data, sizeof(token));
        }
        CloseHandle(h);
    }
    if (h == INVALID_HANDLE_VALUE)
        return -1;

    fd = pool_win_fd_alloc(INVALID_HANDLE_VALUE, 0);
    if (fd < 0)
        errno = EMFILE;
    else if (token)
        g_pool_fds[fd - POOL_WIN_FD_BASE].token = token;
    return fd;
}

static inline int pool_dev_close(int fd)
{
    int idx = fd - POOL_WIN_FD_BASE;
    HANDLE h = INVALID_HANDLE_VALUE;
    int is_kernel = 0;

    if (idx < 0 || idx >= POOL_WIN_MAX_FDS)
        return 0;
    InitOnceExecuteOnce(&g_pool_fd_once, pool_win_fd_init_cb, NULL, NULL);
    EnterCriticalSection(&g_pool_fd_cs);
    if (g_pool_fds[idx].used) {
        h = g_pool_fds[idx].h;
        is_kernel = g_pool_fds[idx].is_kernel;
        g_pool_fds[idx].used = 0;
        g_pool_fds[idx].h = INVALID_HANDLE_VALUE;
        g_pool_fds[idx].is_kernel = 0;
        g_pool_fds[idx].token = 0;
    }
    LeaveCriticalSection(&g_pool_fd_cs);
    if (is_kernel && h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    return 0;
}

static inline int pool_win_get_intercept(int fd, struct pool_win_intercept *out)
{
    HANDLE dev_h = INVALID_HANDLE_VALUE;
    int is_kernel = 0;
    DWORD ret_bytes = 0;

    if (!out) {
        errno = EINVAL;
        return -1;
    }
    if (pool_win_fd_lookup(fd, &dev_h, &is_kernel) < 0) {
        errno = EBADF;
        return -1;
    }
    if (!is_kernel)
        return 1;
    memset(out, 0, sizeof(*out));
    out->op = POOL_INTERCEPT_GET;
    if (!DeviceIoControl(dev_h, IOCTL_POOL_INTERCEPT, out, sizeof(*out),
                         out, sizeof(*out), &ret_bytes, NULL) ||
        ret_bytes < sizeof(*out)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int pool_win_km_ioctl(HANDLE h, int fd, unsigned long req, va_list ap)
{
    DWORD ret_bytes = 0;
    int32_t res = 0;

    if (req == (unsigned long)POOL_IOC_LISTEN) {
        uint16_t *pport = va_arg(ap, uint16_t *);
        if (!DeviceIoControl(h, IOCTL_POOL_LISTEN, pport, sizeof(uint16_t),
                             &res, sizeof(res), &ret_bytes, NULL) ||
            ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        return (res < 0) ? pool_win_set_errno(res) : res;
    }

    if (req == (unsigned long)POOL_IOC_CONNECT) {
        struct pool_connect_req *creq = va_arg(ap, struct pool_connect_req *);
        struct pool_win_connect_req wreq;
        memset(&wreq, 0, sizeof(wreq));
        memcpy(wreq.peer_addr, creq->peer_addr, sizeof(wreq.peer_addr));
        wreq.peer_port = creq->peer_port;
        wreq.addr_family = creq->addr_family;
        wreq.pool_version = creq->pool_version;
        wreq.flags = creq->flags;
        memcpy(wreq.expect_addr, creq->expect_addr, sizeof(wreq.expect_addr));
        if (!DeviceIoControl(h, IOCTL_POOL_CONNECT, &wreq, sizeof(wreq),
                             &res, sizeof(res), &ret_bytes, NULL) ||
            ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        return (res < 0) ? pool_win_set_errno(res) : res;
    }

    if (req == (unsigned long)POOL_IOC_SEND) {
        struct pool_send_req *sreq = va_arg(ap, struct pool_send_req *);
        struct pool_win_data_hdr hdr;
        uint32_t send_len = sreq->len;
        size_t in_sz;
        uint8_t *in_buf;
        BOOL ok;
        /* one POOL message at most: reject, never send part of it */
        if (send_len > POOL_MAX_PAYLOAD) {
            errno = EMSGSIZE;
            return -1;
        }
        if (send_len == 0) {
            errno = EINVAL;
            return -1;
        }
        in_sz = sizeof(hdr) + send_len;
        in_buf = (uint8_t *)malloc(in_sz);
        if (!in_buf) {
            errno = ENOMEM;
            return -1;
        }
        memset(&hdr, 0, sizeof(hdr));
        hdr.session_idx = sreq->session_idx;
        hdr.channel = sreq->channel;
        hdr.flags = sreq->flags;
        hdr.length = send_len;
        memcpy(in_buf, &hdr, sizeof(hdr));
        if (send_len > 0)
            memcpy(in_buf + sizeof(hdr),
                   (const void *)(uintptr_t)sreq->data_ptr, send_len);
        ok = DeviceIoControl(h, IOCTL_POOL_SEND, in_buf, (DWORD)in_sz,
                             &res, sizeof(res), &ret_bytes, NULL);
        free(in_buf);
        if (!ok || ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        return (res < 0) ? pool_win_set_errno(res) : res;
    }

    if (req == (unsigned long)POOL_IOC_RECV) {
        struct pool_recv_req *rreq = va_arg(ap, struct pool_recv_req *);
        struct pool_win_data_hdr hdr;
        uint32_t want = (rreq->len > POOL_MAX_PAYLOAD)
                        ? POOL_MAX_PAYLOAD : rreq->len;
        size_t out_sz = sizeof(struct pool_km_recv_out) + want;
        uint8_t *out_buf = (uint8_t *)calloc(1, out_sz);
        BOOL ok;
        if (!out_buf) {
            errno = ENOMEM;
            return -1;
        }
        memset(&hdr, 0, sizeof(hdr));
        hdr.session_idx = rreq->session_idx;
        hdr.channel = rreq->channel;
        hdr.flags = rreq->flags;
        hdr.timeout_ms = rreq->timeout_ms;
        hdr.length = want;
        ok = DeviceIoControl(h, IOCTL_POOL_RECV, &hdr, sizeof(hdr),
                             out_buf, (DWORD)out_sz, &ret_bytes, NULL);
        if (!ok || ret_bytes < sizeof(struct pool_km_recv_out)) {
            free(out_buf);
            errno = EIO;
            return -1;
        } else {
    struct pool_km_recv_out *kout = (struct pool_km_recv_out *)out_buf;
            if (kout->result < 0) {
                int32_t err_code = kout->result;
                /* EMSGSIZE: the message stays queued; report its size */
                if (err_code == POOL_WIN_ERR_MSGSIZE)
                    rreq->len = kout->len;
                free(out_buf);
                return pool_win_set_errno(err_code);
            } else {
                uint32_t avail_bytes =
                    ret_bytes - (uint32_t)sizeof(struct pool_km_recv_out);
                uint32_t copy_len = (kout->len > avail_bytes) ? avail_bytes : kout->len;
                int32_t km_res = kout->result;
                if (copy_len > want)
                    copy_len = want;
                /*
                 * The driver and the service both implement "never cut
                 * short": a message bigger than `want` stays queued and
                 * comes back as POOL_WIN_ERR_MSGSIZE with its size (the
                 * kout->result < 0 branch above). A success reply that
                 * carries more than the caller's buffer is a contract
                 * violation -- the old code clamped to `want` and returned
                 * success, silently truncating the message and overwriting
                 * rreq->len with the truncated length, destroying the
                 * "size needed" value the EMSGSIZE contract exists to
                 * deliver. Refuse instead: nothing is copied, and rreq->len
                 * carries the size the message needs, as in the EMSGSIZE
                 * branch above. It is read before out_buf (which kout
                 * points into) is freed.
                 */
                if (kout->len > want) {
                    rreq->len = kout->len;
                    free(out_buf);
                    return pool_win_set_errno(POOL_WIN_ERR_MSGSIZE);
                }
                if (copy_len > 0)
                    memcpy((void *)(uintptr_t)rreq->data_ptr,
                           out_buf + sizeof(struct pool_km_recv_out), copy_len);
                rreq->len = copy_len;
                free(out_buf);
                return km_res;
            }
        }
    }

    if (req == (unsigned long)POOL_IOC_CHANNEL) {
        struct pool_channel_req *creq = va_arg(ap, struct pool_channel_req *);
        struct pool_win_channel_req wreq;
        struct pool_km_channel_out cout;
        if (creq->operation == POOL_CHAN_LIST && !creq->data_ptr) {
            errno = EFAULT;
            return -1;
        }
        memset(&wreq, 0, sizeof(wreq));
        wreq.session_idx = creq->session_idx;
        wreq.channel = creq->channel;
        wreq.operation = creq->operation;
        if (!DeviceIoControl(h, IOCTL_POOL_CHANNEL, &wreq, sizeof(wreq),
                             &cout, sizeof(cout), &ret_bytes, NULL) ||
            ret_bytes < sizeof(cout)) {
            errno = EIO;
            return -1;
        }
        if (cout.result < 0)
            return pool_win_set_errno(cout.result);
        if (creq->operation == POOL_CHAN_LIST) {
            /* as on Linux: the map, and result = channels it covers */
            memcpy((void *)(uintptr_t)creq->data_ptr, cout.subs,
                   sizeof(cout.subs));
            creq->result = POOL_MAX_CHANNELS;
        }
        return 0;
    }

    if (req == (unsigned long)POOL_IOC_SESSIONS) {
        struct pool_session_list *slist = va_arg(ap, struct pool_session_list *);
        /* A caller built against another layout gets EINVAL, not an
         * array written at the wrong stride (linux/pool_main.c) */
        if (slist->info_size != sizeof(struct pool_session_info) ||
            slist->reserved)
            return pool_win_set_errno(POOL_WIN_ERR_INVAL);
        uint32_t cap_cnt = slist->max_sessions ? slist->max_sessions : POOL_MAX_SESSIONS;
        size_t out_sz;
        struct pool_win_session_info *infos;
        BOOL ok;
        /* The session table is POOL_MAX_SESSIONS deep (the same bound
         * windows/pool_win_service.c allocates on the other side of the pipe),
         * and max_sessions is caller-supplied uint32_t, so clamp before it is
         * used twice over: calloc() would happily build a cap_cnt-wide array,
         * then (DWORD)out_sz truncates cap_cnt for DeviceIoControl -- so the
         * driver would be handed a smaller count than the buffer it fills, and
         * pool_win_sessions_copy() still indexes in[] with the untruncated
         * avail it computes back from ret_bytes. Same wording as the count
         * clamp vault/pool_vault.c cmd_status() applies: bound the count
         * independently so a bogus value cannot walk off the end. */
        if (cap_cnt > POOL_MAX_SESSIONS)
            cap_cnt = POOL_MAX_SESSIONS;
        out_sz = (size_t)cap_cnt * sizeof(struct pool_win_session_info);
        infos = (struct pool_win_session_info *)calloc(cap_cnt, sizeof(*infos));
        if (!infos) {
            errno = ENOMEM;
            return -1;
        }
        ok = DeviceIoControl(h, IOCTL_POOL_SESSIONS, NULL, 0,
                             infos, (DWORD)out_sz, &ret_bytes, NULL);
        if (!ok) {
            free(infos);
            errno = EIO;
            return -1;
        }
        pool_win_sessions_copy(slist, infos,
                               ret_bytes / (uint32_t)sizeof(*infos));
        free(infos);
        return 0;
    }

    if (req == (unsigned long)POOL_IOC_CLOSE_SESS) {
        uint32_t *pidx = va_arg(ap, uint32_t *);
        if (!DeviceIoControl(h, IOCTL_POOL_CLOSE_SESS, pidx, sizeof(uint32_t),
                             &res, sizeof(res), &ret_bytes, NULL) ||
            ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        return (res < 0) ? pool_win_set_errno(res) : res;
    }

    if (req == (unsigned long)POOL_IOC_STOP) {
        if (!DeviceIoControl(h, IOCTL_POOL_STOP, NULL, 0,
                             &res, sizeof(res), &ret_bytes, NULL) ||
            ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        return (res < 0) ? pool_win_set_errno(res) : res;
    }

    if (req == (unsigned long)POOL_IOC_HSKEY) {
        struct pool_hskey_req *hk = va_arg(ap, struct pool_hskey_req *);
        if (!DeviceIoControl(h, IOCTL_POOL_HSKEY, NULL, 0,
                             hk->pubkey, POOL_KEY_SIZE, &ret_bytes, NULL) ||
            ret_bytes < POOL_KEY_SIZE) {
            errno = EIO;
            return -1;
        }
        return 0;
    }

    if (req == (unsigned long)POOL_IOC_SET_IDENTITY) {
        struct pool_identity_req *ireq = va_arg(ap, struct pool_identity_req *);
        size_t in_sz;
        uint8_t *in_buf;
        BOOL ok;
        /* POOL_WIN_KEL_MAX_LEN, not POOL_MAX_PAYLOAD - 64: the pipe transport
         * must accept every kel_len this one does, and it is the tighter of
         * the two. */
        if (ireq->kel_len > POOL_WIN_KEL_MAX_LEN) {
            errno = EINVAL;
            return -1;
        }
        in_sz = 64 + (size_t)ireq->kel_len;
        in_buf = (uint8_t *)malloc(in_sz);
        if (!in_buf) {
            errno = ENOMEM;
            return -1;
        }
        memcpy(in_buf, ireq->cert_sig, 64);
        if (ireq->kel_len > 0)
            memcpy(in_buf + 64,
                   (const void *)(uintptr_t)ireq->kel_ptr, ireq->kel_len);
        ok = DeviceIoControl(h, IOCTL_POOL_SET_IDENTITY, in_buf, (DWORD)in_sz,
                             &res, sizeof(res), &ret_bytes, NULL);
        free(in_buf);
        if (!ok || ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        return (res < 0) ? pool_win_set_errno(res) : res;
    }

    if (req == (unsigned long)POOL_IOC_LISTEN_EX) {
        struct pool_listen_req *lreq = va_arg(ap, struct pool_listen_req *);
        /* struct pool_win_listen_req is byte-identical to
         * struct pool_listen_req (port, flags, 5 reserved) */
        if (!DeviceIoControl(h, IOCTL_POOL_LISTEN_EX, lreq, sizeof(*lreq),
                             &res, sizeof(res), &ret_bytes, NULL) ||
            ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        return (res < 0) ? pool_win_set_errno(res) : res;
    }

    if (req == (unsigned long)POOL_IOC_UNLISTEN) {
        uint16_t *pport = va_arg(ap, uint16_t *);
        if (!DeviceIoControl(h, IOCTL_POOL_UNLISTEN, pport, sizeof(uint16_t),
                             &res, sizeof(res), &ret_bytes, NULL) ||
            ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        return (res < 0) ? pool_win_set_errno(res) : res;
    }

    if (req == (unsigned long)POOL_IOC_ACCEPT) {
        struct pool_accept_req *areq = va_arg(ap, struct pool_accept_req *);
        struct pool_win_accept_req wreq;
        uint64_t into_owner = 0;
        int bad;
        if (areq->flags & ~POOL_ACCEPT_FLAGS_ALL) {
            errno = EINVAL;
            return -1;
        }
        bad = pool_win_accept_into(fd, (areq->flags & POOL_ACCEPT_INTO)
                                            ? areq->into_fd : fd,
                                   &into_owner);
        if (bad) {
            errno = bad;
            return -1;
        }
        memset(&wreq, 0, sizeof(wreq));
        wreq.port = areq->port;
        wreq.timeout_ms = areq->timeout_ms;
        wreq.flags = areq->flags;
        wreq.into = into_owner;
        if (!DeviceIoControl(h, IOCTL_POOL_ACCEPT, &wreq, sizeof(wreq),
                             &res, sizeof(res), &ret_bytes, NULL) ||
            ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        if (res < 0)
            return pool_win_set_errno(res);
        areq->session_idx = (uint32_t)res;
        return 0;
    }

    if (req == (unsigned long)POOL_IOC_PEERS) {
        struct pool_peers_req *preq = va_arg(ap, struct pool_peers_req *);
        if (!DeviceIoControl(h, IOCTL_POOL_PEERS, preq, sizeof(*preq),
                             &res, sizeof(res), &ret_bytes, NULL) ||
            ret_bytes < sizeof(res)) {
            errno = EIO;
            return -1;
        }
        return (res < 0) ? pool_win_set_errno(res) : res;
    }

    errno = EINVAL;
    return -1;
}

static inline int pool_dev_ioctl(int fd, unsigned long req, ...)
{
    HANDLE dev_h = INVALID_HANDLE_VALUE;
    int is_kernel = 0;
    struct pool_pipe_cmd *cmd;
    struct pool_pipe_resp *resp;
    va_list ap;
    int rc = 0;

    if (pool_win_fd_lookup(fd, &dev_h, &is_kernel) < 0) {
        errno = EBADF;
        return -1;
    }

    if (is_kernel) {
        va_start(ap, req);
        rc = pool_win_km_ioctl(dev_h, fd, req, ap);
        va_end(ap);
        return rc;
    }

    cmd = (struct pool_pipe_cmd *)calloc(1, sizeof(*cmd));
    resp = (struct pool_pipe_resp *)calloc(1, sizeof(*resp));
    if (!cmd || !resp) {
        free(cmd);
        free(resp);
        errno = ENOMEM;
        return -1;
    }
    /* The service names this descriptor by its anchor token */
    if (pool_win_fd_owner(fd, &cmd->owner) == 0)
        cmd->owner = cmd->owner;

    va_start(ap, req);

    if (req == (unsigned long)POOL_IOC_LISTEN) {
        uint16_t *pport = va_arg(ap, uint16_t *);
        cmd->cmd = POOL_CMD_LISTEN;
        cmd->len = sizeof(uint16_t);
        memcpy(cmd->data, pport, sizeof(uint16_t));
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            rc = resp->result;
        }
    } else if (req == (unsigned long)POOL_IOC_CONNECT) {
        struct pool_connect_req *creq = va_arg(ap, struct pool_connect_req *);
        struct pool_win_connect_req wreq;
        memset(&wreq, 0, sizeof(wreq));
        memcpy(wreq.peer_addr, creq->peer_addr, sizeof(wreq.peer_addr));
        wreq.peer_port = creq->peer_port;
        wreq.addr_family = creq->addr_family;
        wreq.pool_version = creq->pool_version;
        memcpy(wreq.expect_addr, creq->expect_addr, sizeof(wreq.expect_addr));
        cmd->cmd = POOL_CMD_CONNECT;
        cmd->len = sizeof(wreq);
        memcpy(cmd->data, &wreq, sizeof(wreq));
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            rc = resp->result;
        }
    } else if (req == (unsigned long)POOL_IOC_SEND) {
        struct pool_send_req *sreq = va_arg(ap, struct pool_send_req *);
        struct pool_win_data_hdr hdr;
        uint32_t send_len = sreq->len;
        /* one POOL message at most: reject, never send part of it
         * (POOL_PIPE_MAX_DATA holds the header plus POOL_MAX_PAYLOAD) */
        if (send_len > POOL_MAX_PAYLOAD) {
            errno = EMSGSIZE;
            rc = -1;
            goto out;
        }
        if (send_len == 0) {
            errno = EINVAL;
            rc = -1;
            goto out;
        }
        memset(&hdr, 0, sizeof(hdr));
        hdr.session_idx = sreq->session_idx;
        hdr.channel = sreq->channel;
        hdr.flags = sreq->flags;
        hdr.length = send_len;
        cmd->cmd = POOL_CMD_SEND;
        cmd->len = (uint32_t)sizeof(hdr) + send_len;
        memcpy(cmd->data, &hdr, sizeof(hdr));
        if (send_len > 0)
            memcpy(cmd->data + sizeof(hdr),
                   (const void *)(uintptr_t)sreq->data_ptr, send_len);
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            rc = resp->result;
        }
    } else if (req == (unsigned long)POOL_IOC_RECV) {
        struct pool_recv_req *rreq = va_arg(ap, struct pool_recv_req *);
        struct pool_win_data_hdr hdr;
        uint32_t want = rreq->len;
        if (want > POOL_MAX_PAYLOAD)
            want = POOL_MAX_PAYLOAD;
        memset(&hdr, 0, sizeof(hdr));
        hdr.session_idx = rreq->session_idx;
        hdr.channel = rreq->channel;
        hdr.flags = rreq->flags;
        hdr.timeout_ms = rreq->timeout_ms;
        hdr.length = want;
        cmd->cmd = POOL_CMD_RECV;
        cmd->len = sizeof(hdr);
        memcpy(cmd->data, &hdr, sizeof(hdr));
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            /* EMSGSIZE: the message stays queued; the reply carries the
             * size it needs */
            if (resp->result == POOL_WIN_ERR_MSGSIZE &&
                resp->len >= sizeof(uint32_t))
                memcpy(&rreq->len, resp->data, sizeof(uint32_t));
            rc = pool_win_set_errno(resp->result);
        } else {
            uint32_t copy_len = (resp->len > want) ? want : resp->len;
            if (copy_len > 0)
                memcpy((void *)(uintptr_t)rreq->data_ptr, resp->data, copy_len);
            rreq->len = copy_len;
            rc = resp->result;
        }
    } else if (req == (unsigned long)POOL_IOC_CHANNEL) {
        struct pool_channel_req *creq = va_arg(ap, struct pool_channel_req *);
        struct pool_win_channel_req wreq;
        if (creq->operation == POOL_CHAN_LIST && !creq->data_ptr) {
            errno = EFAULT;
            rc = -1;
            goto out;
        }
        memset(&wreq, 0, sizeof(wreq));
        wreq.session_idx = creq->session_idx;
        wreq.channel = creq->channel;
        wreq.operation = creq->operation;
        cmd->cmd = POOL_CMD_CHANNEL;
        cmd->len = sizeof(wreq);
        memcpy(cmd->data, &wreq, sizeof(wreq));
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            if (creq->operation == POOL_CHAN_LIST) {
                /* as on Linux: the map, and result = channels it covers */
                memset((void *)(uintptr_t)creq->data_ptr, 0, 32);
                memcpy((void *)(uintptr_t)creq->data_ptr, resp->data,
                       resp->len < 32 ? resp->len : 32);
                creq->result = POOL_MAX_CHANNELS;
            }
            rc = 0;
        }
    } else if (req == (unsigned long)POOL_IOC_SESSIONS) {
        struct pool_session_list *slist = va_arg(ap, struct pool_session_list *);
        /* A caller built against another layout gets EINVAL, not an
         * array written at the wrong stride (linux/pool_main.c) */
        if (slist->info_size != sizeof(struct pool_session_info) ||
            slist->reserved) {
            errno = EINVAL;
            rc = -1;
            goto out;
        }
        cmd->cmd = POOL_CMD_SESSIONS;
        cmd->len = 0;
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            pool_win_sessions_copy(
                slist,
                (const struct pool_win_session_info *)resp->data,
                resp->len / (uint32_t)sizeof(struct pool_win_session_info));
            rc = 0;
        }
    } else if (req == (unsigned long)POOL_IOC_LISTEN_EX) {
        struct pool_listen_req *lreq = va_arg(ap, struct pool_listen_req *);
        cmd->cmd = POOL_CMD_LISTEN_EX;
        cmd->len = sizeof(*lreq);
        memcpy(cmd->data, lreq, sizeof(*lreq));
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            rc = resp->result;
        }
    } else if (req == (unsigned long)POOL_IOC_UNLISTEN) {
        uint16_t *pport = va_arg(ap, uint16_t *);
        cmd->cmd = POOL_CMD_UNLISTEN;
        cmd->len = sizeof(uint16_t);
        memcpy(cmd->data, pport, sizeof(uint16_t));
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            rc = resp->result;
        }
    } else if (req == (unsigned long)POOL_IOC_ACCEPT) {
        struct pool_accept_req *areq = va_arg(ap, struct pool_accept_req *);
        struct pool_win_accept_req wreq;
        uint64_t into_owner = 0;
        int bad;
        if (areq->flags & ~POOL_ACCEPT_FLAGS_ALL) {
            errno = EINVAL;
            rc = -1;
            goto out;
        }
        /* The pipe path has no device handle: into_fd resolves to the
         * anchor token (the same owner the service holds for it) */
        bad = pool_win_accept_into(fd, (areq->flags & POOL_ACCEPT_INTO)
                                            ? areq->into_fd : fd,
                                   &into_owner);
        if (bad) {
            errno = bad;
            rc = -1;
            goto out;
        }
        memset(&wreq, 0, sizeof(wreq));
        wreq.port = areq->port;
        wreq.timeout_ms = areq->timeout_ms;
        wreq.flags = areq->flags;
        wreq.into = into_owner;
        cmd->cmd = POOL_CMD_ACCEPT;
        cmd->len = sizeof(wreq);
        memcpy(cmd->data, &wreq, sizeof(wreq));
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            areq->session_idx = (uint32_t)resp->result;
            rc = 0;
        }
    } else if (req == (unsigned long)POOL_IOC_PEERS) {
        struct pool_peers_req *preq = va_arg(ap, struct pool_peers_req *);
        cmd->cmd = POOL_CMD_PEERS;
        cmd->len = sizeof(*preq);
        memcpy(cmd->data, preq, sizeof(*preq));
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            rc = resp->result;
        }
    } else if (req == (unsigned long)POOL_IOC_CLOSE_SESS) {
        uint32_t *pidx = va_arg(ap, uint32_t *);
        cmd->cmd = POOL_CMD_CLOSE;
        cmd->len = sizeof(uint32_t);
        memcpy(cmd->data, pidx, sizeof(uint32_t));
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            rc = resp->result;
        }
    } else if (req == (unsigned long)POOL_IOC_STOP) {
        cmd->cmd = POOL_CMD_STOP;
        cmd->len = 0;
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else {
            rc = resp->result;
        }
    } else if (req == (unsigned long)POOL_IOC_HSKEY) {
        struct pool_hskey_req *hk = va_arg(ap, struct pool_hskey_req *);
        cmd->cmd = POOL_CMD_HSKEY;
        cmd->len = 0;
        if (pool_win_pipe_transact(cmd, resp) < 0) {
            rc = -1;
        } else if (resp->result < 0) {
            rc = pool_win_set_errno(resp->result);
        } else if (resp->len < POOL_KEY_SIZE) {
            errno = EIO;
            rc = -1;
        } else {
            memcpy(hk->pubkey, resp->data, POOL_KEY_SIZE);
            rc = 0;
        }
    } else if (req == (unsigned long)POOL_IOC_SET_IDENTITY) {
        struct pool_identity_req *ireq = va_arg(ap, struct pool_identity_req *);
        /* POOL_WIN_KEL_MAX_LEN, not POOL_PIPE_MAX_DATA - 64: this was 61 bytes
         * looser than the driver path's bound, so a kel_len in between made
         * the pipe succeed and the driver refuse. One constant, both paths. */
        if (ireq->kel_len > POOL_WIN_KEL_MAX_LEN) {
            errno = EINVAL;
            rc = -1;
        } else {
            cmd->cmd = POOL_CMD_SET_IDENTITY;
            cmd->len = 64 + ireq->kel_len;
            memcpy(cmd->data, ireq->cert_sig, 64);
            if (ireq->kel_len > 0)
                memcpy(cmd->data + 64,
                       (const void *)(uintptr_t)ireq->kel_ptr, ireq->kel_len);
            if (pool_win_pipe_transact(cmd, resp) < 0) {
                rc = -1;
            } else if (resp->result < 0) {
                rc = pool_win_set_errno(resp->result);
            } else {
                rc = resp->result;
            }
        }
    } else {
        errno = EINVAL;
        rc = -1;
    }

out:
    va_end(ap);
    free(cmd);
    free(resp);
    return rc;
}

#endif /* _WIN32 */

#endif /* POOL_WIN_COMPAT_H */
