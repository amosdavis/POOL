/*
 * pool_km_umsock.c - Winsock implementation of the pool_wsk_* API
 *
 * User-mode counterpart of pool_km_wsk.c for the engine inside
 * pool_service.exe (-DPOOL_KM_USERMODE).
 *
 * Sockets are non-blocking; every wait is a select() of at most 500 ms
 * that re-checks the socket's closed flag, so pool_wsk_abort() is seen
 * within half a second by any thread blocked on the socket. The handle is
 * closed only by pool_wsk_close()/pool_wsk_release(), which callers reach
 * after the threads using the socket have finished, so a closed handle
 * value can never be reused under a running recv/send.
 */

#include "pool_km_internal.h"

#define POOL_UMSOCK_SLICE_MS 500

static int g_wsa_started;

NTSTATUS pool_wsk_init(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return STATUS_UNSUCCESSFUL;
    g_wsa_started = 1;
    return STATUS_SUCCESS;
}

void pool_wsk_cleanup(void)
{
    if (g_wsa_started) {
        WSACleanup();
        g_wsa_started = 0;
    }
}

static int pool_umsock_err(int werr)
{
    switch (werr) {
    case WSAETIMEDOUT:
        return POOL_WIN_ERR_TIMEDOUT;
    case WSAECONNRESET:
    case WSAECONNABORTED:
    case WSAENETRESET:
    case WSAESHUTDOWN:
    case WSAECONNREFUSED:
        return POOL_WIN_ERR_CONNRESET;
    case WSAENOTCONN:
    case WSAENOTSOCK:
        return POOL_WIN_ERR_NOTCONN;
    default:
        return POOL_WIN_ERR_IO;
    }
}

static void pool_umsock_tune(SOCKET s)
{
    u_long nb = 1;
    BOOL on = TRUE;
    (void)ioctlsocket(s, FIONBIO, &nb);
    (void)setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char *)&on, sizeof(on));
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof(on));
}

static void pool_umsock_to_ip16(const SOCKADDR_STORAGE *ss, uint8_t ip16[16],
                                uint16_t *port, uint8_t *family)
{
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)ss;
        memcpy(ip16, &a6->sin6_addr, 16);
        if (port)
            *port = ntohs(a6->sin6_port);
        if (family)
            *family = pool_km_is_v4mapped(ip16) ? AF_INET : AF_INET6;
    } else {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)ss;
        pool_km_ipv4_to_mapped(ntohl(a4->sin_addr.s_addr), ip16);
        if (port)
            *port = ntohs(a4->sin_port);
        if (family)
            *family = AF_INET;
    }
}

/* Waits until s is readable (want_write = 0) or writable, the deadline
 * passes (deadline_ms 0 = none) or the socket is aborted. */
static int pool_umsock_wait(POOL_KM_SOCKET *sock, int want_write,
                            ULONGLONG deadline_ms)
{
    for (;;) {
        fd_set fds, efds;
        struct timeval tv;
        DWORD slice = POOL_UMSOCK_SLICE_MS;
        int n;

        if (InterlockedCompareExchange(&sock->closed, 0, 0) != 0)
            return POOL_WIN_ERR_NOTCONN;
        if (deadline_ms) {
            ULONGLONG now = GetTickCount64();
            if (now >= deadline_ms)
                return POOL_WIN_ERR_TIMEDOUT;
            if (deadline_ms - now < slice)
                slice = (DWORD)(deadline_ms - now);
        }

        FD_ZERO(&fds);
        FD_ZERO(&efds);
        FD_SET(sock->s, &fds);
        FD_SET(sock->s, &efds);
        tv.tv_sec = (long)(slice / 1000);
        tv.tv_usec = (long)((slice % 1000) * 1000);
        n = select(0, want_write ? NULL : &fds, want_write ? &fds : NULL,
                   &efds, &tv);
        if (n == SOCKET_ERROR)
            return pool_umsock_err(WSAGetLastError());
        if (n > 0)
            return 0;
    }
}

static POOL_KM_SOCKET *pool_umsock_new(SOCKET s)
{
    POOL_KM_SOCKET *k = (POOL_KM_SOCKET *)pool_km_zalloc(sizeof(*k));
    if (!k)
        return NULL;
    k->s = s;
    return k;
}

int pool_wsk_connect_timeout(const uint8_t peer_addr[16], uint8_t addr_family,
                             uint16_t port, uint32_t timeout_ms,
                             POOL_KM_SOCKET **out_sock)
{
    SOCKADDR_STORAGE ss;
    int sslen, af, rc, soerr = 0, soerr_len = sizeof(soerr);
    uint32_t wait_ms = timeout_ms ? timeout_ms : POOL_NET_TIMEOUT_MS;
    POOL_KM_SOCKET *k;
    SOCKET s;

    *out_sock = NULL;
    af = ((addr_family == AF_INET6 || addr_family == 10) &&
          !pool_km_is_v4mapped(peer_addr)) ? AF_INET6 : AF_INET;

    memset(&ss, 0, sizeof(ss));
    if (af == AF_INET6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
        a6->sin6_family = AF_INET6;
        memcpy(&a6->sin6_addr, peer_addr, 16);
        a6->sin6_port = htons(port);
        sslen = sizeof(*a6);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;
        a4->sin_family = AF_INET;
        a4->sin_addr.s_addr = htonl(pool_km_mapped_to_ipv4(peer_addr));
        a4->sin_port = htons(port);
        sslen = sizeof(*a4);
    }

    s = socket(af, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return pool_umsock_err(WSAGetLastError());
    pool_umsock_tune(s);

    k = pool_umsock_new(s);
    if (!k) {
        closesocket(s);
        return POOL_WIN_ERR_GENERIC;
    }

    /* N01: a connect gives up after wait_ms */
    if (connect(s, (struct sockaddr *)&ss, sslen) == SOCKET_ERROR) {
        int werr = WSAGetLastError();
        if (werr != WSAEWOULDBLOCK && werr != WSAEINPROGRESS) {
            pool_wsk_close(k);
            return pool_umsock_err(werr);
        }
        rc = pool_umsock_wait(k, 1, GetTickCount64() + wait_ms);
        if (rc != 0) {
            pool_wsk_close(k);
            return rc;
        }
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr,
                       &soerr_len) != 0 || soerr != 0) {
            pool_wsk_close(k);
            return pool_umsock_err(soerr ? soerr : WSAGetLastError());
        }
    }

    memcpy(&k->peer_addr, &ss, sizeof(ss));
    k->has_peer = TRUE;
    *out_sock = k;
    return 0;
}

int pool_wsk_connect(const uint8_t peer_addr[16], uint8_t addr_family,
                     uint16_t port, POOL_KM_SOCKET **out_sock)
{
    return pool_wsk_connect_timeout(peer_addr, addr_family, port,
                                    POOL_NET_TIMEOUT_MS, out_sock);
}

static SOCKET pool_umsock_listener(int af, uint16_t port)
{
    SOCKADDR_STORAGE ss;
    int sslen;
    BOOL on = TRUE;
    SOCKET s = socket(af, SOCK_STREAM, IPPROTO_TCP);

    if (s == INVALID_SOCKET)
        return INVALID_SOCKET;
    /* no other process may bind the same port while we listen */
    (void)setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&on,
                     sizeof(on));

    memset(&ss, 0, sizeof(ss));
    if (af == AF_INET6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
        DWORD v6only = 0;
        (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only,
                         sizeof(v6only));
        a6->sin6_family = AF_INET6;
        a6->sin6_addr = in6addr_any;
        a6->sin6_port = htons(port);
        sslen = sizeof(*a6);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;
        a4->sin_family = AF_INET;
        a4->sin_addr.s_addr = htonl(INADDR_ANY);
        a4->sin_port = htons(port);
        sslen = sizeof(*a4);
    }

    if (bind(s, (struct sockaddr *)&ss, sslen) == SOCKET_ERROR ||
        listen(s, SOMAXCONN) == SOCKET_ERROR) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    pool_umsock_tune(s);
    return s;
}

int pool_wsk_listen(uint16_t port, POOL_KM_SOCKET **out_sock)
{
    POOL_KM_SOCKET *k;
    SOCKET s;

    *out_sock = NULL;
    s = pool_umsock_listener(AF_INET6, port);   /* dual stack */
    if (s == INVALID_SOCKET)
        s = pool_umsock_listener(AF_INET, port);
    if (s == INVALID_SOCKET)
        return POOL_WIN_ERR_IO;

    k = pool_umsock_new(s);
    if (!k) {
        closesocket(s);
        return POOL_WIN_ERR_GENERIC;
    }
    k->is_listen = TRUE;
    *out_sock = k;
    return 0;
}

int pool_wsk_accept(POOL_KM_SOCKET *listen_sock, POOL_KM_SOCKET **out_client,
                    uint8_t ip16[16], uint16_t *port, uint8_t *family)
{
    *out_client = NULL;
    if (!listen_sock)
        return POOL_WIN_ERR_INVAL;

    for (;;) {
        SOCKADDR_STORAGE ss;
        int sslen = sizeof(ss);
        POOL_KM_SOCKET *k;
        SOCKET c;
        int rc = pool_umsock_wait(listen_sock, 0, 0);

        if (rc != 0)
            return rc;
        c = accept(listen_sock->s, (struct sockaddr *)&ss, &sslen);
        if (c == INVALID_SOCKET) {
            int werr = WSAGetLastError();
            if (werr == WSAEWOULDBLOCK || werr == WSAECONNRESET)
                continue;
            return pool_umsock_err(werr);
        }
        pool_umsock_tune(c);
        k = pool_umsock_new(c);
        if (!k) {
            closesocket(c);
            continue;
        }
        memcpy(&k->peer_addr, &ss, sizeof(ss));
        k->has_peer = TRUE;
        if (ip16)
            pool_umsock_to_ip16(&ss, ip16, port, family);
        *out_client = k;
        return 0;
    }
}

int pool_wsk_peer_ip(POOL_KM_SOCKET *sock, uint8_t ip16[16],
                     uint16_t *port, uint8_t *family)
{
    if (!sock || !sock->has_peer)
        return POOL_WIN_ERR_INVAL;
    pool_umsock_to_ip16(&sock->peer_addr, ip16, port, family);
    return 0;
}

int pool_wsk_send_all(POOL_KM_SOCKET *sock, const void *buf, uint32_t len,
                      uint32_t timeout_ms)
{
    const char *p = (const char *)buf;
    uint32_t sent = 0;
    ULONGLONG deadline = timeout_ms ? GetTickCount64() + timeout_ms : 0;

    if (!sock || InterlockedCompareExchange(&sock->closed, 0, 0) != 0)
        return POOL_WIN_ERR_NOTCONN;
    if (sock->stream_ops)
        return sock->stream_ops->send_all
               ? sock->stream_ops->send_all(sock->stream_ctx, buf, len, timeout_ms)
               : POOL_WIN_ERR_NOTCONN;

    while (sent < len) {
        int n = send(sock->s, p + sent, (int)(len - sent), 0);
        if (n == SOCKET_ERROR) {
            int werr = WSAGetLastError();
            int rc;
            if (werr != WSAEWOULDBLOCK)
                return pool_umsock_err(werr);
            rc = pool_umsock_wait(sock, 1, deadline);
            if (rc != 0)
                return rc;
            continue;
        }
        sent += (uint32_t)n;
    }
    return (int)sent;
}

int pool_wsk_recv_all(POOL_KM_SOCKET *sock, void *buf, uint32_t len,
                      uint32_t timeout_ms)
{
    char *p = (char *)buf;
    uint32_t got = 0;
    ULONGLONG deadline = timeout_ms ? GetTickCount64() + timeout_ms : 0;

    if (!sock || InterlockedCompareExchange(&sock->closed, 0, 0) != 0)
        return POOL_WIN_ERR_NOTCONN;
    if (sock->stream_ops)
        return sock->stream_ops->recv_all
               ? sock->stream_ops->recv_all(sock->stream_ctx, buf, len, timeout_ms)
               : POOL_WIN_ERR_NOTCONN;
    if (len == 0)
        return 0;

    while (got < len) {
        int n, rc = pool_umsock_wait(sock, 0, deadline);
        if (rc != 0)
            return rc;
        n = recv(sock->s, p + got, (int)(len - got), 0);
        if (n == 0)
            return POOL_WIN_ERR_CONNRESET;
        if (n == SOCKET_ERROR) {
            int werr = WSAGetLastError();
            if (werr == WSAEWOULDBLOCK)
                continue;
            return pool_umsock_err(werr);
        }
        got += (uint32_t)n;
    }
    return (int)got;
}

int pool_wsk_recv_some(POOL_KM_SOCKET *sock, void *buf, uint32_t max_len,
                       uint32_t timeout_ms)
{
    ULONGLONG deadline = timeout_ms ? GetTickCount64() + timeout_ms : 0;

    if (!sock || InterlockedCompareExchange(&sock->closed, 0, 0) != 0)
        return POOL_WIN_ERR_NOTCONN;
    if (sock->stream_ops)
        return POOL_WIN_ERR_INVAL;
    if (max_len == 0)
        return 0;
    if (!buf)
        return POOL_WIN_ERR_INVAL;

    for (;;) {
        int n, rc = pool_umsock_wait(sock, 0, deadline);
        if (rc != 0)
            return rc;
        n = recv(sock->s, (char *)buf, (int)max_len, 0);
        if (n == 0)
            return POOL_WIN_ERR_CONNRESET;
        if (n == SOCKET_ERROR) {
            int werr = WSAGetLastError();
            if (werr == WSAEWOULDBLOCK)
                continue;
            return pool_umsock_err(werr);
        }
        return n;
    }
}

void pool_wsk_abort(POOL_KM_SOCKET *sock)
{
    if (!sock)
        return;
    if (InterlockedCompareExchange(&sock->closed, 1, 0) != 0)
        return;
    if (sock->stream_ops) {
        if (sock->stream_ops->abort)
            sock->stream_ops->abort(sock->stream_ctx);
        return;
    }
    if (!sock->is_listen)
        (void)shutdown(sock->s, SD_BOTH);
}

void pool_wsk_shutdown(POOL_KM_SOCKET *sock)
{
    if (!sock)
        return;
    if (InterlockedCompareExchange(&sock->closed, 1, 0) != 0)
        return;
    if (sock->stream_ops) {
        if (sock->stream_ops->shutdown)
            sock->stream_ops->shutdown(sock->stream_ctx);
        return;
    }
    if (!sock->is_listen)
        (void)shutdown(sock->s, SD_SEND);
}

void pool_wsk_release(POOL_KM_SOCKET *sock)
{
    if (!sock)
        return;
    if (sock->stream_ops) {
        if (sock->stream_ops->release)
            sock->stream_ops->release(sock->stream_ctx);
        pool_km_free(sock);
        return;
    }
    if (sock->s != INVALID_SOCKET) {
        closesocket(sock->s);
        sock->s = INVALID_SOCKET;
    }
    pool_km_free(sock);
}

POOL_KM_SOCKET *pool_km_socket_from_stream(const POOL_KM_STREAM_OPS *ops,
                                           void *ctx,
                                           const uint8_t peer_addr[16],
                                           uint8_t addr_family,
                                           uint16_t port)
{
    POOL_KM_SOCKET *k;

    if (!ops)
        return NULL;
    k = (POOL_KM_SOCKET *)pool_km_zalloc(sizeof(*k));
    if (!k)
        return NULL;
    k->s = INVALID_SOCKET;
    k->stream_ops = ops;
    k->stream_ctx = ctx;
    if (peer_addr) {
        if ((addr_family == AF_INET6 || addr_family == 10) &&
            !pool_km_is_v4mapped(peer_addr)) {
            struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&k->peer_addr;
            a6->sin6_family = AF_INET6;
            memcpy(&a6->sin6_addr, peer_addr, 16);
            a6->sin6_port = htons(port);
        } else {
            struct sockaddr_in *a4 = (struct sockaddr_in *)&k->peer_addr;
            a4->sin_family = AF_INET;
            a4->sin_addr.s_addr = htonl(pool_km_mapped_to_ipv4(peer_addr));
            a4->sin_port = htons(port);
        }
        k->has_peer = TRUE;
    }
    return k;
}

void pool_wsk_close(POOL_KM_SOCKET *sock)
{
    if (!sock)
        return;
    pool_wsk_abort(sock);
    pool_wsk_release(sock);
}
