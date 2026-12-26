/*
 * test_flow_anyport.c - End-to-end tests of pool_km_flow.c + pool_km_session.c
 * under -DPOOL_KM_USERMODE over real loopback TCP sockets.
 *
 * Exercises:
 *   1. Outbound strict port -> POOL server succeeds; flow-owned session hidden
 *      from pool_km_list_sessions and marked flow_owned.
 *   2. Outbound strict port -> plain-TCP server fails closed (zero plaintext leaked).
 *   3. Outbound any-port (PREFER) -> POOL server probed, cached YES, upgraded;
 *      second connection skips probe via peer cache.
 *   4. Outbound any-port (PREFER) -> plain HTTP server fast-probed, cached NO,
 *      pre-buffered app bytes drained FIFO -> plain TCP succeeds.
 *   5. Outbound any-port (PREFER) -> server-speaks-first banner deferred during
 *      probe and resumed intact on plain-TCP fallback.
 *   6. Outbound native POOL client (PREFER) -> immediate FLOW_PASS, no probe.
 *   7. Inbound any-port (PREFER) -> POOL client connects, pool_km_accept_ex
 *      runs handshake, bidirectional plain bytes delivered.
 *   8. Inbound any-port (PREFER) -> HTTP GET -> immediate FLOW_PASS, zero worker.
 *   9. Inbound any-port (PREFER) -> server-speaks-first -> immediate FLOW_PASS.
 *  10. Inbound any-port (PREFER) -> split '@' waits 250 ms, drains '@' to app
 *      intact, switches to FLOW_PASS.
 */

#include "driver/pool_km_internal.h"
#include "pool_win_crypto.h"

#include <stdlib.h>

static int g_checks;
static int g_failures;

#define CHECK(cond, what) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failures++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, what); \
    } \
} while (0)

/* W1: the fatal sibling of CHECK. Same tally, same report, then main's single
 * cleanup block runs - for the checks whose failure leaves the next statement
 * dereferencing the very thing that failed (a pipe_create() that returned NULL,
 * a listener that failed to bind). CHECK stays non-fatal everywhere else, so a
 * payload or state mismatch still reports every remaining assertion instead of
 * only the first.
 *
 * It is safe because EVERY pipe_create()/bind_loopback_listener() call site in
 * this file is the first statement of its { } block, and because everything the
 * cleanup path reads is initialised at file scope or before the tests start -
 * see the notes on `fail:` at the end of main. */
#define CHECKF(cond, what) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failures++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, what); \
        goto fail; \
    } \
} while (0)

static void make_loopback_v4(uint8_t addr[16])
{
    pool_km_ipv4_to_mapped(0x7F000001u, addr);
}

static void make_req(struct pool_win_connect_req *req, uint16_t port)
{
    memset(req, 0, sizeof(*req));
    make_loopback_v4(req->peer_addr);
    req->peer_port = port;
    req->addr_family = AF_INET;
    req->pool_version = POOL_VERSION;
}

static SOCKET bind_loopback_listener(uint16_t *out_port)
{
    struct sockaddr_in sa;
    int len = sizeof(sa);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

    if (s == INVALID_SOCKET)
        return INVALID_SOCKET;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) == SOCKET_ERROR ||
        listen(s, 16) == SOCKET_ERROR ||
        getsockname(s, (struct sockaddr *)&sa, &len) == SOCKET_ERROR) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    *out_port = ntohs(sa.sin_port);
    return s;
}

static SOCKET connect_loopback(uint16_t port)
{
    struct sockaddr_in sa;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    BOOL on = TRUE;

    if (s == INVALID_SOCKET)
        return INVALID_SOCKET;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof(on));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == SOCKET_ERROR) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static int send_all_sock(SOCKET s, const void *buf, size_t len)
{
    const char *p = (const char *)buf;
    size_t off = 0;

    while (off < len) {
        int n = send(s, p + off, (int)(len - off), 0);
        if (n <= 0)
            return -1;
        off += (size_t)n;
    }
    return 0;
}

/* ---- Flow test harness (mimics WFP callouts over a Winsock socket) ---- */

struct test_pipe {
    POOL_KM_FLOW *flow;
    SOCKET wire_s;
    CRITICAL_SECTION app_cs;
    CONDITION_VARIABLE app_cv;
    uint8_t app_rx[65536];
    size_t app_rx_len;
    int app_rx_fin;
    int app_aborted;
    HANDLE wire_thread;
    HANDLE resume_ev;
    volatile LONG deferred;
    volatile LONG aborted;
    volatile LONG closing;
    volatile LONG probe_calls;
    volatile LONG start_calls;
    volatile LONG worker_started;
};

static void test_copy_buf(void *dst, const void *src, size_t len)
{
    memcpy(dst, src, len);
}

static int test_io_inject(void *io_ctx, int dir, const uint8_t *data,
                          uint32_t len, int fin)
{
    struct test_pipe *p = (struct test_pipe *)io_ctx;

    if (InterlockedCompareExchange(&p->aborted, 0, 0) != 0)
        return -1;

    if (dir == POOL_KM_FLOW_TO_WIRE) {
        if (len > 0 && send_all_sock(p->wire_s, data, len) != 0)
            return -1;
        if (fin)
            (void)shutdown(p->wire_s, SD_SEND);
    } else {
        EnterCriticalSection(&p->app_cs);
        if (len > 0) {
            size_t avail = sizeof(p->app_rx) - p->app_rx_len;
            size_t cp = len < avail ? len : avail;
            memcpy(p->app_rx + p->app_rx_len, data, cp);
            p->app_rx_len += cp;
        }
        if (fin)
            p->app_rx_fin = 1;
        WakeAllConditionVariable(&p->app_cv);
        LeaveCriticalSection(&p->app_cs);
    }

    if (len > 0)
        pool_km_flow_injected(p->flow, dir, len, 1);
    return 0;
}

static void test_io_resume_rx(void *io_ctx)
{
    struct test_pipe *p = (struct test_pipe *)io_ctx;

    InterlockedExchange(&p->deferred, 0);
    SetEvent(p->resume_ev);
}

static void test_io_abort(void *io_ctx)
{
    struct test_pipe *p = (struct test_pipe *)io_ctx;

    InterlockedExchange(&p->aborted, 1);
    (void)shutdown(p->wire_s, SD_BOTH);
    EnterCriticalSection(&p->app_cs);
    p->app_aborted = 1;
    WakeAllConditionVariable(&p->app_cv);
    LeaveCriticalSection(&p->app_cs);
    SetEvent(p->resume_ev);
}

static int test_io_probe(void *io_ctx, const struct pool_win_connect_req *req)
{
    struct test_pipe *p = (struct test_pipe *)io_ctx;

    InterlockedIncrement(&p->probe_calls);
    return pool_km_probe_peer(req, POOL_KM_PROBE_TIMEOUT_MS);
}

static void test_io_start_worker(void *io_ctx)
{
    struct test_pipe *p = (struct test_pipe *)io_ctx;

    InterlockedIncrement(&p->start_calls);
    if (InterlockedCompareExchange(&p->worker_started, 1, 0) == 0) {
        if (pool_km_flow_start(p->flow) != 0)
            pool_km_flow_degrade_to_tcp(p->flow);
    }
}

static const POOL_KM_FLOW_IO g_test_io = {
    test_io_inject,
    test_io_resume_rx,
    test_io_abort,
    test_io_probe,
    test_io_start_worker
};

static DWORD WINAPI pipe_wire_rx_fn(LPVOID param)
{
    struct test_pipe *p = (struct test_pipe *)param;
    uint8_t buf[16384];
    int pending_len = 0;
    int pending_fin = 0;

    while (InterlockedCompareExchange(&p->closing, 0, 0) == 0 &&
           InterlockedCompareExchange(&p->aborted, 0, 0) == 0) {
        if (pending_len > 0 || pending_fin) {
            int res;
            if (InterlockedCompareExchange(&p->deferred, 0, 0) != 0) {
                WaitForSingleObject(p->resume_ev, 50);
                continue;
            }
            res = pool_km_flow_on_recv(p->flow, (size_t)pending_len, pending_fin,
                                       0, test_copy_buf, buf);
            if (res == POOL_KM_FLOW_DEFER) {
                InterlockedExchange(&p->deferred, 1);
                WaitForSingleObject(p->resume_ev, 50);
                continue;
            }
            if (res == POOL_KM_FLOW_PERMIT) {
                EnterCriticalSection(&p->app_cs);
                if (pending_len > 0) {
                    size_t avail = sizeof(p->app_rx) - p->app_rx_len;
                    size_t cp = (size_t)pending_len < avail ? (size_t)pending_len : avail;
                    memcpy(p->app_rx + p->app_rx_len, buf, cp);
                    p->app_rx_len += cp;
                }
                if (pending_fin)
                    p->app_rx_fin = 1;
                WakeAllConditionVariable(&p->app_cv);
                LeaveCriticalSection(&p->app_cs);
            } else if (res == POOL_KM_FLOW_DROP) {
                test_io_abort(p);
                break;
            }
            if (pending_fin)
                break;
            pending_len = 0;
            continue;
        }

        {
            fd_set rfds;
            struct timeval tv;
            int sr, n;

            FD_ZERO(&rfds);
            FD_SET(p->wire_s, &rfds);
            tv.tv_sec = 0;
            tv.tv_usec = 50000;
            sr = select(0, &rfds, NULL, NULL, &tv);
            if (sr <= 0)
                continue;

            n = recv(p->wire_s, (char *)buf, (int)sizeof(buf), 0);
            if (n > 0) {
                pending_len = n;
                pending_fin = 0;
            } else if (n == 0) {
                pending_len = 0;
                pending_fin = 1;
            } else {
                test_io_abort(p);
                break;
            }
        }
    }
    return 0;
}

static struct test_pipe *pipe_create(const struct pool_win_connect_req *req,
                                     SOCKET wire_s, int dir, int policy,
                                     int cached_pool, int start_immediately)
{
    struct test_pipe *p = NULL;
    POOL_KM_FLOW *f;

    f = pool_km_flow_create_ex(req, &g_test_io, dir, policy, cached_pool,
                               sizeof(*p), (void **)&p);
    if (!f || !p) {
        if (f)
            pool_km_flow_release(f);
        return NULL;
    }
    p->flow = f;
    p->wire_s = wire_s;
    InitializeCriticalSection(&p->app_cs);
    InitializeConditionVariable(&p->app_cv);
    p->resume_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    p->wire_thread = CreateThread(NULL, 0, pipe_wire_rx_fn, p, 0, NULL);

    if (start_immediately) {
        InterlockedExchange(&p->worker_started, 1);
        if (pool_km_flow_start(f) != 0)
            pool_km_flow_fail(f, "start failed");
    }
    return p;
}

static void pipe_destroy(struct test_pipe *p)
{
    POOL_KM_FLOW *f;

    if (!p)
        return;
    f = p->flow;
    InterlockedExchange(&p->closing, 1);
    SetEvent(p->resume_ev);
    if (p->wire_s != INVALID_SOCKET) {
        closesocket(p->wire_s);
        p->wire_s = INVALID_SOCKET;
    }
    if (p->wire_thread) {
        WaitForSingleObject(p->wire_thread, 5000);
        CloseHandle(p->wire_thread);
        p->wire_thread = NULL;
    }
    if (p->resume_ev) {
        CloseHandle(p->resume_ev);
        p->resume_ev = NULL;
    }
    DeleteCriticalSection(&p->app_cs);
    pool_km_flow_on_delete(f);
}

static int pipe_app_send(struct test_pipe *p, const void *data, size_t len, int fin)
{
    int res = pool_km_flow_on_send(p->flow, len, fin, 0, test_copy_buf, data);
    if (res == POOL_KM_FLOW_PERMIT) {
        if (len > 0 && send_all_sock(p->wire_s, data, len) != 0)
            return -1;
        if (fin)
            (void)shutdown(p->wire_s, SD_SEND);
    }
    return res;
}

static int pipe_wait_app_rx(struct test_pipe *p, size_t min_len,
                            int want_abort, DWORD timeout_ms)
{
    ULONGLONG dl = GetTickCount64() + timeout_ms;
    int ok = 0;

    EnterCriticalSection(&p->app_cs);
    for (;;) {
        if (want_abort && p->app_aborted) {
            ok = 1;
            break;
        }
        if (!want_abort && p->app_rx_len >= min_len) {
            ok = 1;
            break;
        }
        if (want_abort && p->app_rx_fin) {
            ok = 1;
            break;
        }
        {
            ULONGLONG now = GetTickCount64();
            if (now >= dl)
                break;
            SleepConditionVariableCS(&p->app_cv, &p->app_cs,
                                     (DWORD)(dl - now));
        }
    }
    LeaveCriticalSection(&p->app_cs);
    return ok;
}

/* ---- Background test servers ---- */

struct forwarder_cfg {
    SOCKET ls;
    uint16_t target_port;
    volatile LONG stop;
    volatile LONG conns;
};

struct fwd_pair {
    SOCKET a;
    SOCKET b;
};

/* W2: fwd_pump does NOT own its struct fwd_pair, so it must not free it.
 * fwd_conn owns base, p1 and p2 and frees all three after joining both pumps,
 * so the struct that was handed to a pump is live for the whole pump life.
 *
 * Termination, with no timeout in sight:
 *   - recv(fp->a) blocks until fp->a carries data, EOF or an error.
 *   - fp->a is written only by fwd_conn, which keeps it open until both joins
 *     return, and is closed by fwd_conn right after them. A close of a socket
 *     with a receive pending completes the recv: EOF (0) or WSAECONNRESET
 *     (-1), never a re-block.
 *   - send_all_sock(fp->b) only returns while making progress (Winsock sends
 *     are synchronous), so the loop advances or exits; it never stalls here.
 * Hence every pump exits on its own, and the unconditional join below cannot
 * deadlock. */
static DWORD WINAPI fwd_pump(LPVOID param)
{
    struct fwd_pair *fp = (struct fwd_pair *)param;
    uint8_t buf[8192];
    int n;

    while ((n = recv(fp->a, (char *)buf, sizeof(buf), 0)) > 0) {
        if (send_all_sock(fp->b, buf, (size_t)n) != 0)
            break;
    }
    (void)shutdown(fp->b, SD_SEND);
    return 0;
}

/* One accepted connection: two half-pipes, two pump threads, one owner. The
 * pair structs and all three sockets belong here - nothing is freed until both
 * pumps have been joined. */
static DWORD WINAPI fwd_conn(LPVOID param)
{
    struct fwd_pair *base = (struct fwd_pair *)param;
    struct fwd_pair *p1 = (struct fwd_pair *)malloc(sizeof(*p1));
    struct fwd_pair *p2 = (struct fwd_pair *)malloc(sizeof(*p2));
    HANDLE t1 = NULL, t2 = NULL;

    if (!p1 || !p2) {
        free(p1);
        free(p2);
        closesocket(base->a);
        closesocket(base->b);
        free(base);
        return 0;
    }
    p1->a = base->a; p1->b = base->b;
    p2->a = base->b; p2->b = base->a;
    t1 = CreateThread(NULL, 0, fwd_pump, p1, 0, NULL);
    t2 = CreateThread(NULL, 0, fwd_pump, p2, 0, NULL);
    if (t1) { WaitForSingleObject(t1, INFINITE); CloseHandle(t1); }
    if (t2) { WaitForSingleObject(t2, INFINITE); CloseHandle(t2); }
    closesocket(base->a);
    closesocket(base->b);
    free(p1);
    free(p2);
    free(base);
    return 0;
}

static DWORD WINAPI forwarder_thread_fn(LPVOID param)
{
    struct forwarder_cfg *cfg = (struct forwarder_cfg *)param;

    while (InterlockedCompareExchange(&cfg->stop, 0, 0) == 0) {
        fd_set rfds;
        struct timeval tv;
        SOCKET cs, ts;
        struct fwd_pair *base;
        HANDLE th;

        FD_ZERO(&rfds);
        FD_SET(cfg->ls, &rfds);
        tv.tv_sec = 0;
        tv.tv_usec = 50000;
        if (select(0, &rfds, NULL, NULL, &tv) <= 0)
            continue;
        cs = accept(cfg->ls, NULL, NULL);
        if (cs == INVALID_SOCKET)
            continue;
        InterlockedIncrement(&cfg->conns);
        ts = connect_loopback(cfg->target_port);
        if (ts == INVALID_SOCKET) {
            closesocket(cs);
            continue;
        }
        base = (struct fwd_pair *)malloc(sizeof(*base));
        if (!base) {
            closesocket(cs);
            closesocket(ts);
            continue;
        }
        base->a = cs;
        base->b = ts;
        th = CreateThread(NULL, 0, fwd_conn, base, 0, NULL);
        if (th)
            CloseHandle(th);
    }
    return 0;
}

/* ---- Helpers ---- */

static int setup_node_identity(void)
{
    uint8_t seed[32], pk[32], sk[64], next_seed[32], next_pk[32], next_sk[64];
    uint8_t mod[16];
    uint8_t icp[POOL_KEL_EVENT_LEN];
    uint8_t hs_pub[32], cert[64];
    struct pool_kel_state st;

    memset(seed, 0x11, sizeof(seed));
    memset(next_seed, 0x22, sizeof(next_seed));
    memset(mod, 0, sizeof(mod));
    pool_ed25519_keypair(seed, pk, sk);
    pool_ed25519_keypair(next_seed, next_pk, next_sk);

    if (pool_kel_make_icp(icp, sk, next_pk, 0, 1, 1, mod) != 0)
        return -1;
    if (pool_kel_verify(icp, sizeof(icp), &st) != 0)
        return -1;
    if (pool_km_get_hskey(hs_pub) != 0)
        return -1;
    if (pool_hscert_sign(sk, st.aid, st.sn, hs_pub, cert) != 0)
        return -1;
    return pool_km_set_identity(cert, icp, sizeof(icp));
}

static uint32_t wait_for_one_visible_session(DWORD timeout_ms)
{
    struct pool_win_session_info infos[POOL_MAX_SESSIONS];
    ULONGLONG dl = GetTickCount64() + timeout_ms;

    while (GetTickCount64() < dl) {
        uint32_t n = pool_km_list_sessions(infos, POOL_MAX_SESSIONS, NULL);
        uint32_t i;
        for (i = 0; i < n; i++) {
            if (infos[i].state == POOL_STATE_ESTABLISHED)
                return infos[i].index;
        }
        Sleep(10);
    }
    return 0xFFFFFFFFu;
}

static void close_all_sessions_direct(void)
{
    uint32_t i;

    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        if (InterlockedCompareExchange(&g_pool.sessions[i].active, 0, 0) != 0)
            (void)pool_km_close_session(i);
    }
}

struct client_connect_ctx {
    struct pool_win_connect_req req;
    int32_t sess_idx;
};

static DWORD WINAPI client_connect_thread_fn(LPVOID param)
{
    struct client_connect_ctx *ctx = (struct client_connect_ctx *)param;
    ctx->sess_idx = pool_km_connect_ex(&ctx->req, NULL, POOL_KM_CONNECT_EPHEMERAL_OK);
    return 0;
}

/* ---- KEVENT manual/auto-reset (4d8118c) ----
 *
 * The regression is the pair `SynchronizationEvent` / `NotificationEvent`
 * itself. pool_km_um.h maps them to ntdef.h's meanings,
 *
 *     #define NotificationEvent    0   (auto-reset)
 *     #define SynchronizationEvent 1   (manual-reset)
 *
 * and 4d8118c had them the other way round. The one that bites is f->inj_gate
 * (pool_km_flow.c:1648, SynchronizationEvent + TRUE), the gate flow_gate_-
 * enter/flow_gate_leave hand the injector through one io call at a time.
 *
 * NOTE WHAT THIS BLOCK CAN AND CANNOT CATCH, because the obvious test is the
 * wrong one. pool_um_wait clears a NON-manual event on the wake that
 * satisfied it -- `if (ok && !ev->manual) ev->signaled = 0;` -- and the first
 * cut of this block tried to reproduce the header's deadlock by driving the
 * gate. That cannot fire: every gate use is a MATCHED pair (all three sites,
 * pool_km_flow.c:268/271, 310/329, 335/329/338), and a matched enter/leave is
 * a strict mutex under either mapping. The re-inverted build passed 91/91 for
 * exactly that reason. So the discriminating checks below are the mapping
 * itself and the latching behaviour its clear-on-wake produces, asserted on a
 * raw KEVENT; `struct _POOL_KM_FLOW` is private to pool_km_flow.c, so f->
 * inj_gate was never reachable from here in any case.
 *
 * Every wait is BOUNDED. flow_gate_enter waits INFINITE (NULL), and a
 * re-inverted mapping would park this block there instead of failing it -- a
 * hang is a worse test than a reported failure. */

#define TFA_GATE_PAIRS   2u     /* gate_enter/leave pairs per worker below */
#define TFA_WAIT_MS      2000   /* bounded wait for every check in this block */

/* One injector: wait for the gate, count the pair, hand it on. Its own counter
 * and its own index, so the two workers never write the same field; volatile
 * + Interlocked like every other cross-thread counter in this file. */
struct tfa_gate_run {
    KEVENT *ev;
    volatile LONG passes;
};

static void tfa_gate_worker(void *ctx)
{
    struct tfa_gate_run *r = (struct tfa_gate_run *)ctx;
    unsigned i;

    for (i = 0; i < TFA_GATE_PAIRS; i++) {
        (void)KeWaitForSingleObject(r->ev, Executive, KernelMode, FALSE, NULL);
        InterlockedIncrement(&r->passes);
        KeSetEvent(r->ev, IO_NO_INCREMENT, FALSE);
    }
}

static void test_kevent_reset_kind(void)
{
    KEVENT sync, notif;
    LARGE_INTEGER wait_ms;

    /* 1. The mapping itself. These two ARE the regression, stated literally:
     * an inversion fails both and names the constant that was expected. */
    KeInitializeEvent(&sync, SynchronizationEvent, FALSE);
    KeInitializeEvent(&notif, NotificationEvent, FALSE);
    CHECK(sync.manual == 1,
          "KeInitializeEvent(SynchronizationEvent) is MANUAL-reset (ntdef.h)");
    CHECK(notif.manual == 0,
          "KeInitializeEvent(NotificationEvent) is AUTO-reset (ntdef.h)");

    /* 2. What that mapping makes of a latched event. pool_um_wait's clear-on-
     * wake means a manual-reset event stays latched until someone clears it,
     * and an auto-reset one is consumed by the first wait that finds it --
     * which is the whole difference between the two kinds, and what inj_gate's
     * "meant to stay latched" rests on. Bounded, so an inversion reports here
     * rather than hanging on the INFINITE wait flow_gate_enter uses. */
    wait_ms.QuadPart = -(LONGLONG)(TFA_WAIT_MS * 10000);   /* 100 ns units */
    KeInitializeEvent(&sync, SynchronizationEvent, TRUE);
    KeInitializeEvent(&notif, NotificationEvent, TRUE);
    CHECK(KeWaitForSingleObject(&sync, Executive, KernelMode, FALSE,
                                &wait_ms) == STATUS_SUCCESS &&
          KeWaitForSingleObject(&sync, Executive, KernelMode, FALSE,
                                &wait_ms) == STATUS_SUCCESS,
          "a latched MANUAL-reset event stays latched across two waits "
          "(SynchronizationEvent)");
    CHECK(KeWaitForSingleObject(&notif, Executive, KernelMode, FALSE,
                                &wait_ms) == STATUS_SUCCESS &&
          KeWaitForSingleObject(&notif, Executive, KernelMode, FALSE,
                                &wait_ms) == POOL_UM_STATUS_TIMEOUT,
          "a latched AUTO-reset event is consumed by the first wait "
          "(NotificationEvent)");

    /* 3. The one thing the two kinds agree on: KeClearEvent clears either,
     * unconditionally. Non-discriminating, but the block would be lopsided
     * without it -- a shim that cleared only one kind would still pass 1 and 2. */
    KeClearEvent(&sync);
    CHECK(sync.signaled == 0, "KeClearEvent clears a manual-reset event");
    KeClearEvent(&notif);
    CHECK(notif.signaled == 0, "KeClearEvent clears an auto-reset event");

    /* 4. What inj_gate is FOR: the gate really passes threads one at a time and
     * loses no wakeups, so both workers complete every pair. Non-discriminating
     * under the shim (a matched enter/leave serialises under either mapping --
     * see the note above), and kept because it is the property the gate exists
     * for, and it fails if pool_um_wait ever stops re-checking under its lock. */
    {
        struct tfa_gate_run r0, r1;
        PKTHREAD t0 = NULL, t1 = NULL;
        int ok = 1;

        KeInitializeEvent(&sync, SynchronizationEvent, TRUE);
        r0.ev = r1.ev = &sync;
        r0.passes = r1.passes = 0;

        if (pool_km_spawn_thread(tfa_gate_worker, &r0, &t0) != 0)
            ok = 0;
        else if (pool_km_spawn_thread(tfa_gate_worker, &r1, &t1) != 0)
            ok = 0;
        else {
            ULONGLONG dl = GetTickCount64() + 20000;   /* 20 s ceiling */
            while (GetTickCount64() < dl &&
                   ((unsigned)(r0.passes + r1.passes) < (2u * TFA_GATE_PAIRS)))
                Sleep(5);
            ok = ((unsigned)r0.passes == TFA_GATE_PAIRS &&
                  (unsigned)r1.passes == TFA_GATE_PAIRS);
        }

        CHECK(ok,
              "a SynchronizationEvent gate passes both injector threads all the "
              "way through (inj_gate: no lost wakeup)");

        if (t0) {
            (void)KeWaitForSingleObject(t0, Executive, KernelMode, FALSE, NULL);
            ObDereferenceObject(t0);
        }
        if (t1) {
            (void)KeWaitForSingleObject(t1, Executive, KernelMode, FALSE, NULL);
            ObDereferenceObject(t1);
        }
    }
}

/* ---- Plain TCP test server ---- */

struct plain_srv_cfg {
    SOCKET ls;
    int server_first;
    volatile LONG stop;
    volatile LONG saw_secret;
    volatile LONG http_ok;
};

/* W3: the three background servers' cfgs, their listener sockets and their
 * thread handles live HERE rather than in main's frame. main hands each thread
 * the address of one of these and then joins it with a FINITE timeout, so a
 * thread can still be running once main has returned; static storage never dies
 * and the listener sockets are closed only after the joins, so a stranded thread
 * neither reads a dead frame nor races main for a field. */
static struct forwarder_cfg g_fwd;
static struct plain_srv_cfg g_http_srv, g_smtp_srv;
static SOCKET g_fwd_ls = INVALID_SOCKET, g_http_ls = INVALID_SOCKET,
              g_smtp_ls = INVALID_SOCKET;
static HANDLE g_fwd_thr = NULL, g_http_thr = NULL, g_smtp_thr = NULL;

/* W3: main joins each of these threads with a FINITE timeout, so a thread may
 * still be running when main returns - and it may then touch cfg. That is safe
 * only because of where cfg lives (see the static-storage block above) and
 * because of one rule: after a thread's CreateThread, main writes no field of
 * its cfg, so the thread is the last writer of every field it owns and cfg->stop
 * (set once, before the joins) is the only field two threads ever share. A timed
 * join is then merely late, not wrong. */
static DWORD WINAPI plain_srv_fn(LPVOID param)
{
    struct plain_srv_cfg *cfg = (struct plain_srv_cfg *)param;

    while (InterlockedCompareExchange(&cfg->stop, 0, 0) == 0) {
        fd_set rfds;
        struct timeval tv;
        SOCKET cs;
        char buf[4096];
        int total = 0;

        FD_ZERO(&rfds);
        FD_SET(cfg->ls, &rfds);
        tv.tv_sec = 0;
        tv.tv_usec = 50000;
        if (select(0, &rfds, NULL, NULL, &tv) <= 0)
            continue;
        cs = accept(cfg->ls, NULL, NULL);
        if (cs == INVALID_SOCKET)
            continue;

        /* W3: on BOTH paths. The receive timeout used to be set only in the
         * client-speaks-first branch, so a server-speaks-first peer that
         * connected and sent nothing parked this thread in recv() with nothing
         * to wake it - which is what let it outlive main's join and then read
         * cfg out of main's dead stack frame. 1500 ms bounds one idle
         * connection, so shutdown_servers()' 2000 ms join now has time to
         * catch the thread's return from recv() and its re-read of cfg->stop. */
        {
            DWORD rto = 1500;
            (void)setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
        }

        if (cfg->server_first) {
            (void)send_all_sock(cs, "220 SMTP Ready\r\n", 16);
            for (;;) {
                int n = recv(cs, buf + total, (int)sizeof(buf) - 1 - total, 0);
                if (n <= 0)
                    break;
                total += n;
                buf[total] = '\0';
                if ((unsigned char)buf[0] == 0x40) {
                    (void)send_all_sock(cs, "500 Syntax Error\r\n", 18);
                    break;
                }
                if (strstr(buf, "QUIT\r\n")) {
                    (void)send_all_sock(cs, "221 Bye\r\n", 9);
                    break;
                }
            }
        } else {
            for (;;) {
                int n = recv(cs, buf + total, (int)sizeof(buf) - 1 - total, 0);
                if (n <= 0)
                    break;
                total += n;
                buf[total] = '\0';
                if ((unsigned char)buf[0] == 0x40) {
                    (void)send_all_sock(cs, "HTTP/1.1 400 Bad Request\r\n\r\n", 28);
                    break;
                }
                if (strstr(buf, "SECRET"))
                    InterlockedExchange(&cfg->saw_secret, 1);
                if (strstr(buf, "GET /hello HTTP/1.1\r\n\r\n")) {
                    InterlockedIncrement(&cfg->http_ok);
                    (void)send_all_sock(cs, "HTTP/1.1 200 OK\r\n\r\nPlainWorks", 29);
                    break;
                }
            }
        }
        closesocket(cs);
    }
    return 0;
}

/* W3: stop and join the three background servers. Idempotent - main's fall-through
 * and the `fail:` path both call it, and a CHECKF can only fire once.
 *
 * The join is a TIMEOUT, so it can lose the race: each server spends up to 50 ms
 * in select() before it re-reads cfg->stop, so 2000 ms is generous but not
 * proven. That is why nothing a server touches lives in main's frame - the cfgs
 * are static (see W3 above) and the listener sockets are closed here, AFTER the
 * joins, so a server that overruns its join never sees a closed listener and
 * never races main for a field. */
static void shutdown_servers(void)
{
    InterlockedExchange(&g_fwd.stop, 1);
    InterlockedExchange(&g_http_srv.stop, 1);
    InterlockedExchange(&g_smtp_srv.stop, 1);
    if (g_fwd_thr) { WaitForSingleObject(g_fwd_thr, 2000); CloseHandle(g_fwd_thr); g_fwd_thr = NULL; }
    if (g_http_thr) { WaitForSingleObject(g_http_thr, 2000); CloseHandle(g_http_thr); g_http_thr = NULL; }
    if (g_smtp_thr) { WaitForSingleObject(g_smtp_thr, 2000); CloseHandle(g_smtp_thr); g_smtp_thr = NULL; }
    if (g_fwd_ls != INVALID_SOCKET) { closesocket(g_fwd_ls); g_fwd_ls = INVALID_SOCKET; }
    if (g_http_ls != INVALID_SOCKET) { closesocket(g_http_ls); g_http_ls = INVALID_SOCKET; }
    if (g_smtp_ls != INVALID_SOCKET) { closesocket(g_smtp_ls); g_smtp_ls = INVALID_SOCKET; }
}

/* ---- Main test suite ---- */

int main(void)
{
    /* W1: main's cleanup path reads no local at all that a test block owns -
     * the servers' cfgs, listener sockets and thread handles are the statics
     * above (for W3's reason), and the one local it could read, `tmp`, is
     * initialised here. `infos` is uninitialised, but neither shutdown_servers()
     * nor the cleanup calls read it. */
    uint16_t listen_port = 0, any_port = 0, http_port = 0, smtp_port = 0, in_port = 0;
    SOCKET tmp = INVALID_SOCKET;
    struct pool_win_session_info infos[POOL_MAX_SESSIONS];

    CHECK(NT_SUCCESS(pool_km_crypto_init()), "crypto init");
    CHECK(pool_km_crypto_selftest() == 0, "crypto selftest");
    CHECK(NT_SUCCESS(pool_wsk_init()), "wsk/winsock init");
    CHECK(pool_km_sessions_init() == 0, "sessions init");
    CHECK(pool_km_flows_init() == 0, "flows init");
    CHECK(setup_node_identity() == 0, "node identity loaded");
    CHECK(pool_km_ident_loaded() == 1, "ident_loaded flag set");

    /* Pick an ephemeral port for pool_km_listen */
    tmp = bind_loopback_listener(&listen_port);
    CHECK(tmp != INVALID_SOCKET && listen_port != 0, "pick listen port");
    closesocket(tmp);
    CHECK(pool_km_listen(listen_port) == 0, "pool_km_listen started");
    CHECK(pool_km_is_listen_port(listen_port) == 1, "listen_port_active matches");
    CHECK(pool_km_is_listen_port((uint16_t)(listen_port + 1)) == 0, "other port is not listen_port");

    /* Start TCP forwarder simulating a POOL-capable server on any_port */
    g_fwd_ls = bind_loopback_listener(&any_port);
    CHECKF(g_fwd_ls != INVALID_SOCKET, "bind forwarder");
    g_fwd.ls = g_fwd_ls;
    g_fwd.target_port = listen_port;
    g_fwd_thr = CreateThread(NULL, 0, forwarder_thread_fn, &g_fwd, 0, NULL);

    /* Start plain HTTP server */
    g_http_ls = bind_loopback_listener(&http_port);
    CHECKF(g_http_ls != INVALID_SOCKET, "bind http server");
    g_http_srv.ls = g_http_ls;
    g_http_thr = CreateThread(NULL, 0, plain_srv_fn, &g_http_srv, 0, NULL);

    /* Start plain server-speaks-first SMTP server */
    g_smtp_ls = bind_loopback_listener(&smtp_port);
    CHECKF(g_smtp_ls != INVALID_SOCKET, "bind smtp server");
    g_smtp_srv.ls = g_smtp_ls;
    g_smtp_srv.server_first = 1;
    g_smtp_thr = CreateThread(NULL, 0, plain_srv_fn, &g_smtp_srv, 0, NULL);

    /* 1. Outbound STRICT to POOL server */
    {
        struct pool_win_connect_req req;
        SOCKET s = connect_loopback(listen_port);
        struct test_pipe *p;
        uint32_t srv_idx, got = 0;
        uint8_t buf[128];

        make_req(&req, listen_port);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_STRICT, 0, 1);
        CHECKF(p != NULL, "T1 pipe created");
        CHECK(pipe_app_send(p, "GET /strict HTTP/1.0\r\n\r\n", 24, 0) == POOL_KM_FLOW_ABSORB,
              "T1 strict send absorbed");

        srv_idx = wait_for_one_visible_session(5000);
        CHECK(srv_idx != 0xFFFFFFFFu, "T1 listener session visible");
        CHECK(pool_km_list_sessions(infos, POOL_MAX_SESSIONS, NULL) == 1,
              "T1 flow-owned client session omitted from list_sessions");
        CHECK(pool_km_session_is_flow_owned(srv_idx) == 0,
              "T1 listener session is not flow_owned");

        CHECK(pool_km_recv(srv_idx, 0, buf, sizeof(buf), &got, 5000) == 24 &&
              memcmp(buf, "GET /strict HTTP/1.0\r\n\r\n", 24) == 0,
              "T1 listener decrypted exact plaintext");
        CHECK(pool_km_send(srv_idx, 0, 0, (const uint8_t *)"StrictOK", 8) == 8,
              "T1 listener sent reply");
        CHECK(pipe_wait_app_rx(p, 8, 0, 5000) &&
              memcmp(p->app_rx, "StrictOK", 8) == 0,
              "T1 app received exact reply");

        pipe_destroy(p);
        (void)pool_km_close_session(srv_idx);
        close_all_sessions_direct();
    }

    /* 2. Outbound STRICT to plain-TCP server -> fails closed */
    {
        struct pool_win_connect_req req;
        SOCKET s = connect_loopback(http_port);
        struct test_pipe *p;
        uint64_t f0 = 0, f1 = 0;

        pool_km_flows_stats(NULL, NULL, &f0);
        make_req(&req, http_port);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_STRICT, 0, 1);
        CHECKF(p != NULL, "T2 pipe created");
        (void)pipe_app_send(p, "SECRET_MUST_NOT_LEAK", 20, 0);
        CHECK(pipe_wait_app_rx(p, 0, 1, 5000), "T2 strict non-POOL aborted");
        CHECK(InterlockedCompareExchange(&g_http_srv.saw_secret, 0, 0) == 0,
              "T2 plain server never saw SECRET plaintext");
        {
            ULONGLONG dl = GetTickCount64() + 2000;
            uint32_t active = 1;
            while (GetTickCount64() < dl) {
                pool_km_flows_stats(&active, NULL, &f1);
                if (active == 0)
                    break;
                Sleep(10);
            }
        }
        pool_km_flows_stats(NULL, NULL, &f1);
        CHECK(f1 > f0, "T2 failed flow counted");
        pipe_destroy(p);
        close_all_sessions_direct();
    }

    /* 3. Outbound PREFER to POOL server -> probe, cache YES, upgrade, then cache hit */
    {
        struct pool_win_connect_req req;
        SOCKET s1, s2;
        struct test_pipe *p1, *p2;
        uint32_t srv_idx, got = 0;
        uint8_t buf[128];

        pool_km_peer_cache_clear();
        make_req(&req, any_port);

        s1 = connect_loopback(any_port);
        p1 = pipe_create(&req, s1, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_PREFER, 0, 1);
        CHECKF(p1 != NULL, "T3a pipe created");
        (void)pipe_app_send(p1, "Hello AnyPort", 13, 0);

        srv_idx = wait_for_one_visible_session(5000);
        CHECK(srv_idx != 0xFFFFFFFFu, "T3a upgraded to POOL session");
        CHECK(InterlockedCompareExchange(&p1->probe_calls, 0, 0) == 1,
              "T3a unknown peer triggered 1 probe");
        CHECK(pool_km_peer_cache_lookup(req.peer_addr, any_port) == POOL_WFP_PEER_YES,
              "T3a peer cached YES");
        CHECK(pool_km_recv(srv_idx, 0, buf, sizeof(buf), &got, 5000) == 13 &&
              memcmp(buf, "Hello AnyPort", 13) == 0,
              "T3a decrypted payload intact");
        CHECK(pool_km_send(srv_idx, 0, 0, (const uint8_t *)"Reply AnyPort", 13) == 13,
              "T3a listener sent reply");
        CHECK(pipe_wait_app_rx(p1, 13, 0, 5000) &&
              memcmp(p1->app_rx, "Reply AnyPort", 13) == 0,
              "T3a app received reply");
        pipe_destroy(p1);
        (void)pool_km_close_session(srv_idx);
        close_all_sessions_direct();

        /* Second connection uses cached_pool=1 -> skips probe */
        s2 = connect_loopback(any_port);
        p2 = pipe_create(&req, s2, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_PREFER, 1, 1);
        CHECKF(p2 != NULL, "T3b pipe created");
        (void)pipe_app_send(p2, "Second AnyPort", 14, 0);
        srv_idx = wait_for_one_visible_session(5000);
        CHECK(srv_idx != 0xFFFFFFFFu, "T3b upgraded via cache");
        CHECK(InterlockedCompareExchange(&p2->probe_calls, 0, 0) == 0,
              "T3b cached YES skipped probe");
        CHECK(pool_km_recv(srv_idx, 0, buf, sizeof(buf), &got, 5000) == 14 &&
              memcmp(buf, "Second AnyPort", 14) == 0,
              "T3b payload intact");
        pipe_destroy(p2);
        (void)pool_km_close_session(srv_idx);
        close_all_sessions_direct();
    }

    /* 4. Outbound PREFER to plain HTTP -> probe fails fast, caches NO, FIFO drain */
    {
        struct pool_win_connect_req req;
        SOCKET s;
        struct test_pipe *p;
        int rc2;

        pool_km_peer_cache_clear();
        make_req(&req, http_port);
        s = connect_loopback(http_port);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_PREFER, 0, 1);
        CHECKF(p != NULL, "T4 pipe created");
        /* Send first part before probe decides */
        (void)pipe_app_send(p, "GET /hello ", 11, 0);
        Sleep(250);
        /* Send second part after/during drain -> must arrive in exact FIFO order */
        rc2 = pipe_app_send(p, "HTTP/1.1\r\n\r\n", 12, 0);
        CHECK(rc2 == POOL_KM_FLOW_PERMIT || rc2 == POOL_KM_FLOW_ABSORB,
              "T4 second send accepted");
        CHECK(pipe_wait_app_rx(p, 29, 0, 5000) &&
              memcmp(p->app_rx, "HTTP/1.1 200 OK\r\n\r\nPlainWorks", 29) == 0,
              "T4 plain HTTP response received intact");
        CHECK(InterlockedCompareExchange(&g_http_srv.http_ok, 0, 0) == 1,
              "T4 HTTP server saw exact ordered request");
        CHECK(pool_km_peer_cache_lookup(req.peer_addr, http_port) == POOL_WFP_PEER_NO,
              "T4 HTTP peer cached NO");
        pipe_destroy(p);
    }

    /* 5. Outbound PREFER server-speaks-first -> DEFER during probe, RESUME on TCP */
    {
        struct pool_win_connect_req req;
        SOCKET s;
        struct test_pipe *p;

        pool_km_peer_cache_clear();
        make_req(&req, smtp_port);
        s = connect_loopback(smtp_port);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_PREFER, 0, 1);
        CHECKF(p != NULL, "T5 pipe created");
        CHECK(pipe_wait_app_rx(p, 16, 0, 5000) &&
              memcmp(p->app_rx, "220 SMTP Ready\r\n", 16) == 0,
              "T5 deferred server banner delivered intact after probe failed");
        (void)pipe_app_send(p, "QUIT\r\n", 6, 0);
        CHECK(pipe_wait_app_rx(p, 25, 0, 5000) &&
              memcmp(p->app_rx + 16, "221 Bye\r\n", 9) == 0,
              "T5 plain SMTP reply received after banner");
        pipe_destroy(p);
    }

    /* 6. Outbound PREFER with native POOL client -> immediate FLOW_PASS, no probe */
    {
        struct pool_win_connect_req req;
        SOCKET s = connect_loopback(listen_port);
        struct test_pipe *p;
        uint8_t fake_init[POOL_HEADER_SIZE];
        int res;

        memset(fake_init, 0, sizeof(fake_init));
        fake_init[0] = pool_make_ver_type(POOL_VERSION, POOL_PKT_INIT);
        fake_init[45] = 0x10;
        make_req(&req, listen_port);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_PREFER, 0, 0);
        CHECKF(p != NULL, "T6 pipe created");
        res = pipe_app_send(p, fake_init, sizeof(fake_init), 0);
        CHECK(res == POOL_KM_FLOW_PERMIT, "T6 native POOL client gets FLOW_PASS");
        CHECK(InterlockedCompareExchange(&p->probe_calls, 0, 0) == 0,
              "T6 native POOL client never probed");
        pipe_destroy(p);
    }

    /* 7. Inbound ANY-PORT -> real POOL client connects -> pool_km_accept_ex */
    {
        struct pool_win_connect_req req;
        struct client_connect_ctx cc;
        SOCKET acc_s;
        SOCKET in_ls = INVALID_SOCKET;
        HANDLE cthr;
        struct test_pipe *p;
        uint32_t cli_idx;
        uint8_t buf[128];
        uint32_t got = 0;

        in_ls = bind_loopback_listener(&in_port);
        CHECKF(in_ls != INVALID_SOCKET, "T7 bind inbound listener");
        make_req(&cc.req, in_port);
        cc.sess_idx = -1;
        cthr = CreateThread(NULL, 0, client_connect_thread_fn, &cc, 0, NULL);
        acc_s = accept(in_ls, NULL, NULL);
        CHECK(acc_s != INVALID_SOCKET, "T7 accepted client");

        make_req(&req, 50000);
        p = pipe_create(&req, acc_s, POOL_KM_FLOW_DIR_INBOUND, POOL_KM_FLOW_PREFER, 0, 0);
        CHECKF(p != NULL, "T7 pipe created");
        WaitForSingleObject(cthr, 5000);
        CloseHandle(cthr);
        cli_idx = (uint32_t)cc.sess_idx;
        CHECK(cc.sess_idx >= 0, "T7 client connected over inbound flow");

        /* Only client session should be visible; inbound flow session hidden */
        CHECK(pool_km_list_sessions(infos, POOL_MAX_SESSIONS, NULL) == 1 &&
              infos[0].index == cli_idx,
              "T7 inbound flow_owned session omitted from list_sessions");

        CHECK(pool_km_send(cli_idx, 0, 0, (const uint8_t *)"Inbound Secret", 14) == 14,
              "T7 client sent data");
        CHECK(pipe_wait_app_rx(p, 14, 0, 5000) &&
              memcmp(p->app_rx, "Inbound Secret", 14) == 0,
              "T7 server app received decrypted inbound data");

        CHECK(pipe_app_send(p, "Inbound Reply", 13, 0) == POOL_KM_FLOW_ABSORB,
              "T7 server app sent reply via flow");
        CHECK(pool_km_recv(cli_idx, 0, buf, sizeof(buf), &got, 5000) == 13 &&
              memcmp(buf, "Inbound Reply", 13) == 0,
              "T7 client received encrypted reply");

        pipe_destroy(p);
        (void)pool_km_close_session(cli_idx);
        close_all_sessions_direct();
        closesocket(in_ls);
        in_ls = INVALID_SOCKET;
    }

    /* 8. Inbound ANY-PORT -> plain HTTP GET -> immediate FLOW_PASS, zero worker */
    {
        struct pool_win_connect_req req;
        SOCKET s = connect_loopback(http_port);
        struct test_pipe *p;
        int res;

        make_req(&req, 50001);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_INBOUND, POOL_KM_FLOW_PREFER, 0, 0);
        CHECKF(p != NULL, "T8 pipe created");
        res = pool_km_flow_on_recv(p->flow, 16, 0, 0, test_copy_buf,
                                   "GET / HTTP/1.1\r\n");
        CHECK(res == POOL_KM_FLOW_PERMIT, "T8 plain HTTP GET gets immediate FLOW_PASS");
        CHECK(InterlockedCompareExchange(&p->start_calls, 0, 0) == 0,
              "T8 start_worker never called for plain HTTP");
        pipe_destroy(p);
    }

    /* 9. Inbound ANY-PORT -> server speaks first -> immediate FLOW_PASS, zero worker */
    {
        struct pool_win_connect_req req;
        SOCKET s = connect_loopback(http_port);
        struct test_pipe *p;
        int res;

        make_req(&req, 50002);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_INBOUND, POOL_KM_FLOW_PREFER, 0, 0);
        CHECKF(p != NULL, "T9 pipe created");
        res = pipe_app_send(p, "SSH-2.0-Server\r\n", 16, 0);
        CHECK(res == POOL_KM_FLOW_PERMIT, "T9 server-speaks-first gets immediate FLOW_PASS");
        CHECK(InterlockedCompareExchange(&p->start_calls, 0, 0) == 0,
              "T9 start_worker never called");
        pipe_destroy(p);
    }

    /* 10. Inbound ANY-PORT -> split '@' waits 250ms, delivers '@', switches FLOW_PASS */
    {
        struct pool_win_connect_req req;
        SOCKET s = connect_loopback(http_port);
        struct test_pipe *p;
        uint8_t at = (uint8_t)((POOL_VERSION << 4) | POOL_PKT_INIT);
        int res;

        make_req(&req, 50003);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_INBOUND, POOL_KM_FLOW_PREFER, 0, 0);
        CHECKF(p != NULL, "T10 pipe created");
        res = pool_km_flow_on_recv(p->flow, 1, 0, 0, test_copy_buf, &at);
        CHECK(res == POOL_KM_FLOW_ABSORB, "T10 partial 0x40 absorbed");
        CHECK(InterlockedCompareExchange(&p->start_calls, 0, 0) == 1,
              "T10 sniff watcher started");
        CHECK(pipe_wait_app_rx(p, 1, 0, 2000) && p->app_rx[0] == at,
              "T10 partial '@' delivered to app after 250ms timeout");
        Sleep(50);
        res = pool_km_flow_on_recv(p->flow, 4, 0, 0, test_copy_buf, "rest");
        CHECK(res == POOL_KM_FLOW_PERMIT,
              "T10 subsequent bytes permitted directly");
        pipe_destroy(p);
    }

    /* 13. KEVENT manual/auto-reset (4d8118c's regression). Last: it needs no
     * listener, no session and no port, and every check in it drives a raw
     * KEVENT rather than flow state. */
    test_kevent_reset_kind();

    /* 11. Outbound ANY-PORT (cached_pool=1) -> delayed app write (>10ms) upgrades cleanly */
    {
        struct pool_win_connect_req req;
        SOCKET s;
        struct test_pipe *p;
        uint32_t srv_idx, got = 0;
        uint8_t buf[64];

        make_req(&req, any_port);
        s = connect_loopback(any_port);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_PREFER, 1, 1);
        CHECKF(p != NULL, "T11 pipe created");
        Sleep(150);
        CHECK(wait_for_one_visible_session(50) == 0xFFFFFFFFu,
              "T11 waits for first app write before opening POOL session");
        CHECK(pipe_app_send(p, "Delayed HTTP", 12, 0) == POOL_KM_FLOW_ABSORB,
              "T11 delayed HTTP request absorbed into POOL");
        srv_idx = wait_for_one_visible_session(5000);
        CHECK(srv_idx != 0xFFFFFFFFu, "T11 upgraded to POOL after delayed write");
        if (srv_idx != 0xFFFFFFFFu) {
            CHECK(pool_km_recv(srv_idx, 0, buf, sizeof(buf), &got, 5000) == 12 &&
                  memcmp(buf, "Delayed HTTP", 12) == 0,
                  "T11 listener received Delayed HTTP");
            CHECK(pool_km_send(srv_idx, 0, 0, (const uint8_t *)"DelayedOK", 9) == 9,
                  "T11 listener replied DelayedOK");
            CHECK(pipe_wait_app_rx(p, 9, 0, 5000) &&
                  memcmp(p->app_rx, "DelayedOK", 9) == 0,
                  "T11 client received DelayedOK");
            (void)pool_km_close_session(srv_idx);
        }
        pipe_destroy(p);
    }

    /* 12. Graceful CLOSE absorbs late wire RST; mid-session RST still aborts */
    {
        struct pool_win_connect_req req;
        SOCKET s;
        struct test_pipe *p;
        uint32_t srv_idx, got = 0;
        uint8_t buf[64];
        uint8_t *big = (uint8_t *)malloc(16384);
        int rst_res;

        CHECK(big != NULL, "T12a alloc 16 KB");
        if (big) {
            memset(big, 'Z', 16384);
            make_req(&req, any_port);
            s = connect_loopback(any_port);
            p = pipe_create(&req, s, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_PREFER, 1, 1);
            CHECKF(p != NULL, "T12a pipe created");
            CHECK(pipe_app_send(p, "GET /big HTTP/1.0\r\n\r\n", 21, 0) == POOL_KM_FLOW_ABSORB,
                  "T12a request absorbed");
            srv_idx = wait_for_one_visible_session(5000);
            CHECK(srv_idx != 0xFFFFFFFFu, "T12a upgraded to POOL session");
            if (srv_idx != 0xFFFFFFFFu) {
                CHECK(pool_km_recv(srv_idx, 0, buf, sizeof(buf), &got, 5000) == 21,
                      "T12a listener received request");
                CHECK(pool_km_send(srv_idx, 0, 0, big, 16384) == 16384,
                      "T12a listener sent 16 KB response");
                (void)pool_km_close_session(srv_idx);
                CHECK(pipe_wait_app_rx(p, 16384, 0, 5000),
                      "T12a app received all 16384 bytes");
                CHECK(pipe_wait_app_rx(p, 16384, 1, 5000),
                      "T12a app received clean FIN");
                CHECK(p->app_aborted == 0 && p->app_rx_len == 16384 && p->app_rx_fin == 1,
                      "T12a completed cleanly before late RST");
                rst_res = pool_km_flow_on_recv(p->flow, 0, 0, 1, test_copy_buf, NULL);
                CHECK(rst_res == POOL_KM_FLOW_ABSORB,
                      "T12a late peer RST after graceful CLOSE absorbed");
                CHECK(p->app_aborted == 0 && p->app_rx_len == 16384 && p->app_rx_fin == 1,
                      "T12a app buffer and FIN preserved after late RST");
            }
            pipe_destroy(p);
            close_all_sessions_direct();
            free(big);
        }

        /* T12b: mid-session peer RST before CLOSE still propagates */
        make_req(&req, any_port);
        s = connect_loopback(any_port);
        p = pipe_create(&req, s, POOL_KM_FLOW_DIR_OUTBOUND, POOL_KM_FLOW_PREFER, 1, 1);
        CHECKF(p != NULL, "T12b pipe created");
        CHECK(pipe_app_send(p, "PING", 4, 0) == POOL_KM_FLOW_ABSORB,
              "T12b request absorbed");
        srv_idx = wait_for_one_visible_session(5000);
        CHECK(srv_idx != 0xFFFFFFFFu, "T12b upgraded to POOL session");
        if (srv_idx != 0xFFFFFFFFu) {
            CHECK(pool_km_recv(srv_idx, 0, buf, sizeof(buf), &got, 5000) == 4 &&
                  memcmp(buf, "PING", 4) == 0,
                  "T12b listener received PING");
            rst_res = pool_km_flow_on_recv(p->flow, 0, 0, 1, test_copy_buf, NULL);
            CHECK(rst_res == POOL_KM_FLOW_PERMIT,
                  "T12b mid-session peer RST before CLOSE propagated");
            (void)pool_km_close_session(srv_idx);
        }
        pipe_destroy(p);
        close_all_sessions_direct();
    }

    shutdown_servers();
    pool_km_flows_cleanup();
    pool_km_sessions_cleanup();
    pool_wsk_cleanup();
    pool_km_crypto_cleanup();

    printf("test_flow_anyport: %d check(s), %d failure(s)\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;

fail:
    /* Reached from a CHECKF that lost. shutdown_servers() reads only the three
     * static cfgs and the three static listener sockets, each statically
     * initialised (INVALID_SOCKET / NULL) or written before the check that
     * failed, so every one is valid here. Nothing local to a test block is read:
     * each CHECKF sits as the first statement of its { } block, so no CHECKF can
     * run while a block local is still uninitialised, and the pipes and sessions
     * the completed tests left behind are reclaimed by the cleanup calls below.
     *
     * What this path does NOT reclaim is what the failing block itself held: a
     * pipe_create() that returned NULL leaks nothing, but the T12a path leaks
     * `big`'s 16 KB plus its socket, and a pipe whose pipe_destroy() never ran
     * leaks its rx thread's 5 s join and the flow's memory. Those are the price
     * of aborting rather than continuing; hoisting them would mean touching the
     * payload assertions, which are not part of this finding. */
    shutdown_servers();
    pool_km_flows_cleanup();
    pool_km_sessions_cleanup();
    pool_wsk_cleanup();
    pool_km_crypto_cleanup();
    printf("test_flow_anyport: %d check(s), %d failure(s)\n", g_checks, g_failures);
    return 1;
}