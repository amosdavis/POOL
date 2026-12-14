/*
 * pool_km_flow.c - POOL on an intercepted TCP connection
 *
 * The draft's phase 2 (socket interposition, section 13.2) done in the
 * kernel: pool_km_wfp.c hands this file each outbound TCP connection to a
 * POOL port, and the connection itself then carries POOL. The handshake and
 * the encrypted packets go to the peer over it; the application's own bytes
 * never reach the wire. What the application sends is taken out of the
 * stream, sent as POOL DATA on channel 0 once the handshake is done, and
 * what the peer sends on channel 0 is decrypted and handed to the
 * application in the stream's place:
 *
 *   app --send--> [absorbed] app_tx --pool_km_send--> engine --inject--> peer
 *   app <--inject-- pool_km_recv <-- engine <--recv_all-- wire_rx [absorbed] <-- peer
 *
 * Fail closed: when the handshake or anything after it fails, the
 * connection is reset. Nothing the application sent goes out in the clear,
 * and the reason goes to the journal.
 *
 * A connection whose first bytes are already a POOL INIT (an application
 * that speaks POOL itself, including this driver's own connections) is
 * left alone. For an application that waits for the server to speak first,
 * the handshake starts after POOL_KM_FLOW_GRACE_MS.
 *
 * The client is this node when an identity is loaded, and otherwise an
 * ephemeral client (spec 5, type-2 address).
 *
 * Limits: the stack cannot hold back an application's sends (WFP defers
 * inbound data only), so up to POOL_KM_FLOW_TX_MAX bytes the POOL session
 * has not sent yet are queued here and a connection that goes past it is
 * reset. Inbound data beyond POOL_KM_FLOW_RX_DEFER waits in the stack
 * (TCP stops acknowledging it, so the peer slows down). POOL has no half
 * close: the application's FIN ends the session once its data is sent.
 *
 * Transport-neutral: the WFP layer (kernel) or a test harness (user mode)
 * supplies POOL_KM_FLOW_IO and calls the pool_km_flow_on_* feeds.
 */

#include "pool_km_internal.h"

#define FLOW_UNDECIDED 0
#define FLOW_PASS      1    /* the connection runs as plain TCP (or native POOL) */
#define FLOW_POOL      2    /* this file carries the connection over POOL */
#define FLOW_DRAINING  3    /* draining buffered bytes before switching to FLOW_PASS */

#define FLOW_PROBE_GRACE_MS 10  /* brief wait for eager client write before side-probe */

struct pool_km_flow_chunk {
    struct pool_km_flow_chunk *next;
    uint32_t len;           /* bytes in data */
    uint32_t off;           /* bytes already taken */
    uint8_t  data[1];
};

struct pool_km_flow_q {
    struct pool_km_flow_chunk *head, *tail;
    uint32_t bytes;         /* not yet taken */
};

struct _POOL_KM_FLOW {
    KSPIN_LOCK lock;        /* the fields up to inflight */
    volatile LONG refcount;
    struct pool_win_connect_req req;
    POOL_KM_FLOW_IO io;
    void *io_ctx;

    int      mode;          /* FLOW_* */
    int      dir;           /* POOL_KM_FLOW_DIR_* */
    int      policy;        /* POOL_KM_FLOW_STRICT / _PREFER */
    BOOLEAN  cached_pool;   /* outbound peer cache hit POOL_WFP_PEER_YES */
    BOOLEAN  app_seen_tx;   /* first outbound app write already inspected */
    struct pool_km_flow_q app_tx;   /* application bytes for the session */
    struct pool_km_flow_q wire_rx;  /* peer bytes for the engine */
    uint8_t  sniff[POOL_HEADER_SIZE]; /* partial inbound header awaiting bytes */
    uint32_t sniff_len;
    uint64_t sniff_start_ns;
    BOOLEAN  app_fin;       /* the application sent its FIN */
    BOOLEAN  wire_fin;      /* the peer sent its FIN */
    BOOLEAN  rx_deferred;   /* the stack holds inbound data for us */
    BOOLEAN  wire_done;     /* the engine shut the connection down... */
    BOOLEAN  wire_graceful; /* ...with a FIN, not a reset */
    BOOLEAN  peer_done;     /* the session will deliver nothing more */
    BOOLEAN  finished;      /* the session is over */
    BOOLEAN  external;      /* the first reason came from the app, the peer
                             * or the stack, not from POOL: not a failure */
    uint32_t inflight[2];   /* injected, not yet taken by the stack */
    const char *why;        /* first reason for a reset */

    volatile LONG aborted;
    volatile LONG deleted;  /* the stack deleted the flow */
    volatile LONG reset_sent;
    KEVENT   tx_ev;         /* app_tx, app_fin, decision, peer_done */
    KEVENT   rx_ev;         /* wire_rx, wire_fin */
    KEVENT   inj_ev;        /* an injection completed */
    KEVENT   wire_ev;       /* wire_done */
    KEVENT   inj_gate;      /* one io call at a time (PASSIVE_LEVEL);
                             * an event: flows are made at DISPATCH_LEVEL */
    int32_t  sess_idx;
    int      slot;
};

struct pool_km_flow_slot {
    POOL_KM_FLOW *flow;
    PKTHREAD thread;
    BOOLEAN  done;          /* thread finished; join it before reuse */
    BOOLEAN  starting;      /* thread being made: the slot is taken */
};

static KSPIN_LOCK g_flows_lock;
static struct pool_km_flow_slot g_flows[POOL_KM_MAX_FLOWS];
static volatile LONG   g_flows_stopping;
static volatile LONG   g_flows_active;
static volatile LONG64 g_flows_total;
static volatile LONG64 g_flows_failed;
static volatile LONG64 g_flow_mem;      /* queued bytes, all flows */
static KSPIN_LOCK g_peer_cache_lock;
static struct pool_wfp_peer_cache g_peer_cache;

#define FLOW_ALIGN(n) (((n) + 15u) & ~(size_t)15u)

/* ---- byte queues (caller holds the flow lock) ---- */

static struct pool_km_flow_chunk *flow_chunk_alloc(size_t len, int capped)
{
    struct pool_km_flow_chunk *c;

    if (len == 0 || len > 0xFFFFFFFFu - sizeof(*c))
        return NULL;
    if (InterlockedAdd64(&g_flow_mem, (LONG64)len) > (LONG64)POOL_KM_FLOW_MEM_MAX &&
        capped) {
        InterlockedAdd64(&g_flow_mem, -(LONG64)len);
        return NULL;
    }
    c = (struct pool_km_flow_chunk *)pool_km_alloc(
        FIELD_OFFSET(struct pool_km_flow_chunk, data) + len);
    if (!c) {
        InterlockedAdd64(&g_flow_mem, -(LONG64)len);
        return NULL;
    }
    c->next = NULL;
    c->len = (uint32_t)len;
    c->off = 0;
    return c;
}

static void flow_chunk_free(struct pool_km_flow_chunk *c)
{
    while (c) {
        struct pool_km_flow_chunk *n = c->next;
        InterlockedAdd64(&g_flow_mem, -(LONG64)c->len);
        RtlSecureZeroMemory(c->data, c->len);   /* application plaintext */
        pool_km_free(c);
        c = n;
    }
}

static void q_push(struct pool_km_flow_q *q, struct pool_km_flow_chunk *c)
{
    c->next = NULL;
    if (q->tail)
        q->tail->next = c;
    else
        q->head = c;
    q->tail = c;
    q->bytes += c->len;
}

/* takes up to max bytes; emptied chunks go to *done for freeing */
static uint32_t q_pop(struct pool_km_flow_q *q, uint8_t *dst, uint32_t max,
                      struct pool_km_flow_chunk **done)
{
    uint32_t got = 0;

    while (got < max && q->head) {
        struct pool_km_flow_chunk *c = q->head;
        uint32_t n = c->len - c->off;

        if (n > max - got)
            n = max - got;
        memcpy(dst + got, c->data + c->off, n);
        c->off += n;
        got += n;
        q->bytes -= n;
        if (c->off == c->len) {
            q->head = c->next;
            if (!q->head)
                q->tail = NULL;
            c->next = *done;
            *done = c;
        }
    }
    return got;
}

static struct pool_km_flow_chunk *q_take_all(struct pool_km_flow_q *q)
{
    struct pool_km_flow_chunk *c = q->head;

    q->head = q->tail = NULL;
    q->bytes = 0;
    return c;
}

/* ---- lifetime ---- */

void pool_km_flow_addref(POOL_KM_FLOW *f)
{
    if (f)
        InterlockedIncrement(&f->refcount);
}

void pool_km_flow_release(POOL_KM_FLOW *f)
{
    if (!f || InterlockedDecrement(&f->refcount) != 0)
        return;
    flow_chunk_free(q_take_all(&f->app_tx));
    flow_chunk_free(q_take_all(&f->wire_rx));
    RtlSecureZeroMemory(f, sizeof(*f));
    pool_km_free(f);
}

static void flow_wake(POOL_KM_FLOW *f)
{
    KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
    KeSetEvent(&f->rx_ev, IO_NO_INCREMENT, FALSE);
    KeSetEvent(&f->inj_ev, IO_NO_INCREMENT, FALSE);
    KeSetEvent(&f->wire_ev, IO_NO_INCREMENT, FALSE);
}

static void flow_gate_enter(POOL_KM_FLOW *f)
{
    (void)KeWaitForSingleObject(&f->inj_gate, Executive, KernelMode, FALSE, NULL);
}

static void flow_gate_leave(POOL_KM_FLOW *f)
{
    KeSetEvent(&f->inj_gate, IO_NO_INCREMENT, FALSE);
}

static int flow_aborted(POOL_KM_FLOW *f)
{
    return InterlockedCompareExchange(&f->aborted, 0, 0) != 0;
}

/* any IRQL: marks the flow failed; the flow's thread resets it */
static void flow_mark_failed(POOL_KM_FLOW *f, const char *why)
{
    KIRQL irql;

    KeAcquireSpinLock(&f->lock, &irql);
    if (!f->why)
        f->why = why;
    if (!f->wire_done) {
        f->wire_done = TRUE;
        f->wire_graceful = FALSE;
    }
    KeReleaseSpinLock(&f->lock, irql);
    InterlockedExchange(&f->aborted, 1);
    flow_wake(f);
}

/* PASSIVE_LEVEL: marks the flow failed and resets the connection */
static void flow_reset(POOL_KM_FLOW *f, const char *why)
{
    flow_mark_failed(f, why);
    if (InterlockedExchange(&f->reset_sent, 1) != 0)
        return;
    flow_gate_enter(f);
    if (InterlockedCompareExchange(&f->deleted, 0, 0) == 0 && f->io.abort)
        f->io.abort(f->io_ctx);
    flow_gate_leave(f);
}

static void flow_journal(POOL_KM_FLOW *f, const char *what);

void pool_km_flow_reset(POOL_KM_FLOW *f, const char *why)
{
    if (f)
        flow_reset(f, why);
}

/* any IRQL: the app, the peer or the stack ended the connection */
static void flow_mark_gone(POOL_KM_FLOW *f, const char *why)
{
    KIRQL irql;

    KeAcquireSpinLock(&f->lock, &irql);
    if (!f->why)
        f->external = TRUE;
    KeReleaseSpinLock(&f->lock, irql);
    flow_mark_failed(f, why);
}

void pool_km_flow_fail(POOL_KM_FLOW *f, const char *why)
{
    if (!f)
        return;
    flow_reset(f, why);
    InterlockedIncrement64(&g_flows_failed);
    flow_journal(f, why);
}

/* PASSIVE_LEVEL: hands bytes (or a FIN) to the transport */
static int flow_inject(POOL_KM_FLOW *f, int dir, const uint8_t *data,
                       uint32_t len, int fin)
{
    KIRQL irql;
    int rc = POOL_WIN_ERR_NOTCONN;

    flow_gate_enter(f);
    if (InterlockedCompareExchange(&f->deleted, 0, 0) == 0 && !flow_aborted(f)) {
        if (len) {
            pool_km_flow_addref(f);         /* until pool_km_flow_injected */
            KeAcquireSpinLock(&f->lock, &irql);
            f->inflight[dir] += len;
            KeReleaseSpinLock(&f->lock, irql);
        }
        rc = f->io.inject(f->io_ctx, dir, data, len, fin);
        if (rc != 0) {
            if (len) {
                KeAcquireSpinLock(&f->lock, &irql);
                f->inflight[dir] -= len;
                KeReleaseSpinLock(&f->lock, irql);
                pool_km_flow_release(f);
            }
            rc = POOL_WIN_ERR_CONNRESET;
        }
    }
    flow_gate_leave(f);
    return rc;
}

static void flow_resume_rx(POOL_KM_FLOW *f)
{
    flow_gate_enter(f);
    if (InterlockedCompareExchange(&f->deleted, 0, 0) == 0 && f->io.resume_rx)
        f->io.resume_rx(f->io_ctx);
    flow_gate_leave(f);
}

void pool_km_flow_injected(POOL_KM_FLOW *f, int dir, uint32_t len, int ok)
{
    KIRQL irql;

    if (!f)
        return;
    KeAcquireSpinLock(&f->lock, &irql);
    f->inflight[dir] = f->inflight[dir] > len ? f->inflight[dir] - len : 0;
    KeReleaseSpinLock(&f->lock, irql);
    if (!ok)
        flow_mark_failed(f, "the stack refused injected data");
    KeSetEvent(&f->inj_ev, IO_NO_INCREMENT, FALSE);
    pool_km_flow_release(f);
}

static void flow_wait(KEVENT *ev, uint64_t deadline_ns)
{
    LARGE_INTEGER t;
    uint64_t now = pool_km_mono_ns(), rem = 1000000000ULL;

    if (deadline_ns && deadline_ns > now && deadline_ns - now < rem)
        rem = deadline_ns - now;
    t.QuadPart = -(LONGLONG)(rem / 100ULL ? rem / 100ULL : 1);
    (void)KeWaitForSingleObject(ev, Executive, KernelMode, FALSE, &t);
}

/* waits until the transport has room for len more bytes toward dir */
static int flow_wait_room(POOL_KM_FLOW *f, int dir, uint32_t len,
                          uint64_t deadline_ns)
{
    for (;;) {
        KIRQL irql;
        BOOLEAN room;

        KeAcquireSpinLock(&f->lock, &irql);
        room = (BOOLEAN)(f->inflight[dir] == 0 ||
                         f->inflight[dir] + len <= POOL_KM_FLOW_INFLIGHT_MAX);
        if (!room)
            KeClearEvent(&f->inj_ev);
        KeReleaseSpinLock(&f->lock, irql);
        if (flow_aborted(f) || InterlockedCompareExchange(&f->deleted, 0, 0))
            return POOL_WIN_ERR_NOTCONN;
        if (room)
            return 0;
        if (deadline_ns && pool_km_mono_ns() >= deadline_ns)
            return POOL_WIN_ERR_TIMEDOUT;
        flow_wait(&f->inj_ev, deadline_ns);
    }
}

/* ---- the engine's socket over this flow (POOL_KM_STREAM_OPS) ---- */

static int fs_send_all(void *ctx, const void *buf, uint32_t len,
                       uint32_t timeout_ms)
{
    POOL_KM_FLOW *f = (POOL_KM_FLOW *)ctx;
    uint64_t deadline = timeout_ms
                        ? pool_km_mono_ns() + (uint64_t)timeout_ms * 1000000ULL : 0;
    KIRQL irql;
    BOOLEAN done;
    int rc;

    if (len == 0)
        return 0;
    KeAcquireSpinLock(&f->lock, &irql);
    done = f->wire_done;
    KeReleaseSpinLock(&f->lock, irql);
    if (done)
        return POOL_WIN_ERR_NOTCONN;
    rc = flow_wait_room(f, POOL_KM_FLOW_TO_WIRE, len, deadline);
    if (rc != 0)
        return rc;
    rc = flow_inject(f, POOL_KM_FLOW_TO_WIRE, (const uint8_t *)buf, len, 0);
    return rc == 0 ? (int)len : rc;
}

static int fs_recv_all(void *ctx, void *buf, uint32_t len, uint32_t timeout_ms)
{
    POOL_KM_FLOW *f = (POOL_KM_FLOW *)ctx;
    uint8_t *dst = (uint8_t *)buf;
    uint64_t deadline = timeout_ms
                        ? pool_km_mono_ns() + (uint64_t)timeout_ms * 1000000ULL : 0;
    uint32_t got = 0;

    if (len == 0)
        return 0;
    for (;;) {
        struct pool_km_flow_chunk *done = NULL;
        KIRQL irql;
        BOOLEAN resume = FALSE, eof;

        KeAcquireSpinLock(&f->lock, &irql);
        got += q_pop(&f->wire_rx, dst + got, len - got, &done);
        if (f->rx_deferred && f->wire_rx.bytes <= POOL_KM_FLOW_RX_DEFER / 4) {
            f->rx_deferred = FALSE;
            resume = TRUE;
        }
        eof = (BOOLEAN)(f->wire_fin && f->wire_rx.bytes == 0);
        if (got < len && !eof && !flow_aborted(f))
            KeClearEvent(&f->rx_ev);
        KeReleaseSpinLock(&f->lock, irql);
        flow_chunk_free(done);

        if (resume)
            flow_resume_rx(f);
        if (got == len)
            return (int)got;
        if (flow_aborted(f) || eof)
            return POOL_WIN_ERR_CONNRESET;
        if (f->wire_done)
            return POOL_WIN_ERR_NOTCONN;    /* the engine closed its side */
        if (deadline && pool_km_mono_ns() >= deadline)
            return POOL_WIN_ERR_TIMEDOUT;
        flow_wait(&f->rx_ev, deadline);
    }
}

/* the engine's graceful close: a FIN to the peer after what it sent */
static void fs_shutdown(void *ctx)
{
    POOL_KM_FLOW *f = (POOL_KM_FLOW *)ctx;
    KIRQL irql;
    BOOLEAN first;

    KeAcquireSpinLock(&f->lock, &irql);
    first = (BOOLEAN)!f->wire_done;
    if (first) {
        f->wire_done = TRUE;
        f->wire_graceful = TRUE;
    }
    KeReleaseSpinLock(&f->lock, irql);
    if (first)
        (void)flow_inject(f, POOL_KM_FLOW_TO_WIRE, NULL, 0, 1);
    flow_wake(f);
}

/* the engine's abortive close (an error): reset the whole connection */
static void fs_abort(void *ctx)
{
    POOL_KM_FLOW *f = (POOL_KM_FLOW *)ctx;
    KIRQL irql;
    BOOLEAN graceful;

    KeAcquireSpinLock(&f->lock, &irql);
    graceful = (BOOLEAN)(f->wire_done && f->wire_graceful);
    KeReleaseSpinLock(&f->lock, irql);
    if (graceful) {
        flow_wake(f);
        return;
    }
    /* connect_ex closes the socket itself when the handshake fails */
    flow_reset(f, f->sess_idx < 0 ? "POOL handshake failed" : "POOL session reset");
}

static void fs_release(void *ctx)
{
    pool_km_flow_release((POOL_KM_FLOW *)ctx);
}

static const POOL_KM_STREAM_OPS g_flow_sock_ops = {
    fs_send_all,
    fs_recv_all,
    fs_shutdown,
    fs_abort,
    fs_release
};

/* ---- the stack's indications (IRQL <= DISPATCH_LEVEL) ---- */

int pool_km_flow_looks_like_pool(const uint8_t *p, size_t n)
{
    size_t i;

    /* byte 0: version (nonzero) and type INIT; byte 1: reserved, zero */
    if (!p || n < 2 || (p[0] & 0x0F) != POOL_PKT_INIT || (p[0] >> 4) == 0 ||
        p[1] != 0)
        return 0;
    if (n >= 48) {
        /* no session yet, a payload, channel 0, reserved byte zero */
        for (i = 20; i < 36; i++)
            if (p[i] != 0)
                return 0;
        if ((p[44] == 0 && p[45] == 0) || p[46] != 0 || p[47] != 0)
            return 0;
    }
    return 1;
}

int pool_km_flow_on_send(POOL_KM_FLOW *f, size_t len, int fin, int abort,
                         pool_km_flow_copy_fn copy, const void *src)
{
    struct pool_km_flow_chunk *c = NULL;
    KIRQL irql;
    int mode;
    BOOLEAN need_worker = FALSE;

    if (!f)
        return POOL_KM_FLOW_DROP;
    KeAcquireSpinLock(&f->lock, &irql);
    mode = f->mode;
    if (mode == FLOW_UNDECIDED && f->dir == POOL_KM_FLOW_DIR_INBOUND) {
        /* Server spoke before a full POOL INIT arrived: fall back to plain TCP. */
        if (f->sniff_len == 0) {
            f->mode = mode = FLOW_PASS;
        } else {
            struct pool_km_flow_chunk *sc = flow_chunk_alloc(f->sniff_len, 0);
            if (!sc) {
                KeReleaseSpinLock(&f->lock, irql);
                flow_mark_failed(f, "no memory to flush sniff buffer");
                return POOL_KM_FLOW_DROP;
            }
            memcpy(sc->data, f->sniff, f->sniff_len);
            q_push(&f->wire_rx, sc);
            f->sniff_len = 0;
            f->mode = mode = FLOW_DRAINING;
            need_worker = TRUE;
        }
    } else if (mode == FLOW_UNDECIDED && abort) {
        f->mode = mode = FLOW_PASS;          /* reset before any byte */
    } else if (mode == FLOW_UNDECIDED && len == 0 && fin) {
        f->mode = mode = FLOW_PASS;          /* closed before any byte */
    }
    KeReleaseSpinLock(&f->lock, irql);

    if (mode == FLOW_PASS) {
        KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
        return POOL_KM_FLOW_PERMIT;
    }
    if (abort) {
        flow_mark_gone(f, "reset by the application");
        return POOL_KM_FLOW_PERMIT;          /* let the reset through */
    }
    if (flow_aborted(f))
        return POOL_KM_FLOW_DROP;

    if (mode == FLOW_UNDECIDED && f->dir == POOL_KM_FLOW_DIR_OUTBOUND && len > 0) {
        BOOLEAN already_seen;

        KeAcquireSpinLock(&f->lock, &irql);
        already_seen = f->app_seen_tx;
        KeReleaseSpinLock(&f->lock, irql);

        if (!already_seen) {
            uint8_t head[POOL_HEADER_SIZE];
            size_t hn = len < sizeof(head) ? len : sizeof(head);
            int is_pool;

            copy(head, src, hn);
            is_pool = pool_km_flow_looks_like_pool(head, hn);
            KeAcquireSpinLock(&f->lock, &irql);
            f->app_seen_tx = TRUE;
            if (f->mode == FLOW_UNDECIDED) {
                if (is_pool)
                    f->mode = FLOW_PASS;
                else if (f->policy == POOL_KM_FLOW_STRICT)
                    f->mode = FLOW_POOL;
            }
            mode = f->mode;
            KeReleaseSpinLock(&f->lock, irql);
            KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
            if (mode == FLOW_PASS)
                return POOL_KM_FLOW_PERMIT;
        }
    }

    if (len > 0) {
        if (len > POOL_KM_FLOW_TX_MAX) {
            flow_mark_failed(f, "application send too large to queue");
            return POOL_KM_FLOW_DROP;
        }
        c = flow_chunk_alloc(len, 1);
        if (!c) {
            flow_mark_failed(f, "no memory to queue application data");
            return POOL_KM_FLOW_DROP;
        }
        copy(c->data, src, len);
    }

    KeAcquireSpinLock(&f->lock, &irql);
    if (f->mode == FLOW_PASS) {
        KeReleaseSpinLock(&f->lock, irql);
        flow_chunk_free(c);
        if (need_worker && f->io.start_worker)
            f->io.start_worker(f->io_ctx);
        return POOL_KM_FLOW_PERMIT;
    }
    if (f->finished) {
        KeReleaseSpinLock(&f->lock, irql);
        flow_chunk_free(c);
        /* the session is over: data now could never be delivered */
        return len ? POOL_KM_FLOW_DROP : POOL_KM_FLOW_PERMIT;
    }
    if (c) {
        if (f->app_tx.bytes + c->len > POOL_KM_FLOW_TX_MAX) {
            KeReleaseSpinLock(&f->lock, irql);
            flow_chunk_free(c);
            flow_mark_failed(f, "application sent more than the POOL session could take");
            return POOL_KM_FLOW_DROP;
        }
        q_push(&f->app_tx, c);
    }
    if (fin)
        f->app_fin = TRUE;
    KeReleaseSpinLock(&f->lock, irql);
    KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
    if (need_worker && f->io.start_worker)
        f->io.start_worker(f->io_ctx);
    return POOL_KM_FLOW_ABSORB;
}

int pool_km_flow_on_recv(POOL_KM_FLOW *f, size_t len, int fin, int abort,
                         pool_km_flow_copy_fn copy, const void *src)
{
    struct pool_km_flow_chunk *c = NULL;
    KIRQL irql;
    int mode;
    uint32_t queued;
    BOOLEAN need_worker = FALSE;

    if (!f)
        return POOL_KM_FLOW_DROP;
    KeAcquireSpinLock(&f->lock, &irql);
    mode = f->mode;
    if (mode == FLOW_UNDECIDED && (abort || (fin && len == 0))) {
        if (f->dir == POOL_KM_FLOW_DIR_INBOUND && f->sniff_len > 0) {
            struct pool_km_flow_chunk *sc = flow_chunk_alloc(f->sniff_len, 0);
            if (!sc) {
                KeReleaseSpinLock(&f->lock, irql);
                flow_mark_failed(f, "no memory to flush sniff buffer");
                return POOL_KM_FLOW_DROP;
            }
            memcpy(sc->data, f->sniff, f->sniff_len);
            q_push(&f->wire_rx, sc);
            f->sniff_len = 0;
            if (fin)
                f->wire_fin = TRUE;
            f->mode = mode = FLOW_DRAINING;
            need_worker = TRUE;
        } else {
            f->mode = mode = FLOW_PASS;      /* ended before any decision */
        }
    }
    KeReleaseSpinLock(&f->lock, irql);

    if (mode == FLOW_PASS) {
        KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
        return POOL_KM_FLOW_PERMIT;
    }
    if (abort) {
        BOOLEAN clean_end;

        KeAcquireSpinLock(&f->lock, &irql);
        clean_end = (BOOLEAN)((f->wire_done && f->wire_graceful) ||
                              (f->finished && !flow_aborted(f)));
        KeReleaseSpinLock(&f->lock, irql);
        if (clean_end)
            return POOL_KM_FLOW_ABSORB;
        flow_mark_gone(f, "reset by the peer");
        return POOL_KM_FLOW_PERMIT;          /* the application sees it */
    }
    if (flow_aborted(f))
        return POOL_KM_FLOW_DROP;

    if (mode == FLOW_UNDECIDED && f->dir == POOL_KM_FLOW_DIR_INBOUND) {
        uint8_t seg_head[POOL_HEADER_SIZE];
        size_t hn = len < sizeof(seg_head) ? len : sizeof(seg_head);
        uint8_t comb[POOL_HEADER_SIZE];
        size_t comb_len, take;
        int verdict;

        if (hn > 0)
            copy(seg_head, src, hn);

        KeAcquireSpinLock(&f->lock, &irql);
        if (f->mode == FLOW_PASS) {
            KeReleaseSpinLock(&f->lock, irql);
            KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
            return POOL_KM_FLOW_PERMIT;
        }
        if (f->mode == FLOW_UNDECIDED) {
            comb_len = f->sniff_len;
            if (comb_len > sizeof(comb))
                comb_len = sizeof(comb);
            if (comb_len > 0)
                memcpy(comb, f->sniff, comb_len);
            take = sizeof(comb) - comb_len;
            if (take > hn)
                take = hn;
            if (take > 0) {
                memcpy(comb + comb_len, seg_head, take);
                comb_len += take;
            }

            if (pool_km_ident_loaded() && pool_km_integrity_ok())
                verdict = pool_wfp_inbound_verdict(comb, comb_len,
                                                   pool_km_unix_ns(),
                                                   pool_km_kem_present());
            else
                verdict = POOL_WFP_V_TCP;

            /* A FIN before 80 bytes can never complete a POOL INIT. */
            if (verdict == POOL_WFP_V_WAIT && fin)
                verdict = POOL_WFP_V_TCP;

            if (verdict == POOL_WFP_V_TCP) {
                if (f->sniff_len == 0) {
                    f->mode = FLOW_PASS;
                    KeReleaseSpinLock(&f->lock, irql);
                    KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
                    return POOL_KM_FLOW_PERMIT;
                } else {
                    struct pool_km_flow_chunk *sc = flow_chunk_alloc(f->sniff_len, 0);
                    if (!sc) {
                        KeReleaseSpinLock(&f->lock, irql);
                        flow_mark_failed(f, "no memory to flush sniff buffer");
                        return POOL_KM_FLOW_DROP;
                    }
                    memcpy(sc->data, f->sniff, f->sniff_len);
                    q_push(&f->wire_rx, sc);
                    f->sniff_len = 0;
                    f->mode = FLOW_DRAINING;
                    need_worker = TRUE;
                }
            } else if (verdict == POOL_WFP_V_WAIT) {
                /* Sniff this segment, but only as far as the header.
                 *
                 * `f->sniff` is POOL_HEADER_SIZE bytes (80) and every flush
                 * below copies exactly f->sniff_len of it, so the bound has to
                 * be a bound on the TOTAL, not on the increment. Written as
                 * `sniff_len + len < POOL_HEADER_SIZE` -- as it was -- it
                 * compares the total against 80 too, but the wrong way: the
                 * segment is admitted while the total stays BELOW 80, so a
                 * segment that completes the header is not copied at all.
                 *
                 * Reachable case, and the whole point of the buffer. The first
                 * indication is 40 bytes: comb_len is 40, the verdict is WAIT
                 * (pool_wfp_inbound_verdict returns WAIT for anything under
                 * POOL_HEADER_SIZE), and 40 + 40 is not < 80, so the second
                 * half is thrown away and sniff_len stays 40. The next
                 * indication is then 40 bytes against a 40-byte buffer --
                 * comb_len is 40, take is 40, the verdict is POOL -- and the
                 * 40 bytes just flushed are 40 bytes of zeros. A POOL INIT
                 * split at 40 bytes is therefore never recognised and the
                 * connection runs as plain TCP, which is the one outcome
                 * this callout exists to avoid.
                 *
                 * `< POOL_HEADER_SIZE` rather than `<=`: `<=` would copy the
                 * whole of a segment that arrives when the header is already
                 * complete, writing up to 80 bytes past f->sniff. The
                 * complete-header case needs no copy either -- the next
                 * indication rebuilds comb from sniff plus its own segment,
                 * so bytes past the header are not the verdict's concern.
                 *
                 * The bound is on sniff_len + len, so a segment of 200 bytes
                 * against a 70-byte buffer copies 10 and drops the rest, which
                 * is what "the first 80 bytes decide" means. */
                if (len > 0 && f->sniff_len < POOL_HEADER_SIZE) {
                    uint32_t room = (uint32_t)POOL_HEADER_SIZE - f->sniff_len;
                    uint32_t copy_n = (uint32_t)len < room ? (uint32_t)len
                                                           : room;

                    memcpy(f->sniff + f->sniff_len, seg_head, copy_n);
                    f->sniff_len += copy_n;
                }
                if (f->sniff_start_ns == 0)
                    f->sniff_start_ns = pool_km_mono_ns();
                KeReleaseSpinLock(&f->lock, irql);
                if (f->io.start_worker)
                    f->io.start_worker(f->io_ctx);
                return POOL_KM_FLOW_ABSORB;
            } else {
                /* POOL_WFP_V_POOL */
                if (f->sniff_len > 0) {
                    struct pool_km_flow_chunk *sc = flow_chunk_alloc(f->sniff_len, 0);
                    if (!sc) {
                        KeReleaseSpinLock(&f->lock, irql);
                        flow_mark_failed(f, "no memory to flush sniff buffer");
                        return POOL_KM_FLOW_DROP;
                    }
                    memcpy(sc->data, f->sniff, f->sniff_len);
                    q_push(&f->wire_rx, sc);
                    f->sniff_len = 0;
                }
                f->mode = FLOW_POOL;
                need_worker = TRUE;
            }
        }
        KeReleaseSpinLock(&f->lock, irql);
        KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
    }

    KeAcquireSpinLock(&f->lock, &irql);
    if (f->mode == FLOW_PASS) {
        KeReleaseSpinLock(&f->lock, irql);
        if (need_worker && f->io.start_worker)
            f->io.start_worker(f->io_ctx);
        return POOL_KM_FLOW_PERMIT;
    }
    if (f->mode == FLOW_UNDECIDED) {
        /* outbound server spoke first: hold it until the flow is decided */
        f->rx_deferred = TRUE;
        KeReleaseSpinLock(&f->lock, irql);
        KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
        return POOL_KM_FLOW_DEFER;
    }
    if (f->finished) {
        KeReleaseSpinLock(&f->lock, irql);
        if (need_worker && f->io.start_worker)
            f->io.start_worker(f->io_ctx);
        return POOL_KM_FLOW_ABSORB;          /* after the session: nothing to deliver */
    }
    queued = f->wire_rx.bytes;
    if (len > 0 && queued > 0 &&
        (queued + len > POOL_KM_FLOW_RX_DEFER ||
         InterlockedCompareExchange64(&g_flow_mem, 0, 0) + (LONG64)len >
             (LONG64)POOL_KM_FLOW_MEM_MAX)) {
        f->rx_deferred = TRUE;
        KeReleaseSpinLock(&f->lock, irql);
        if (need_worker && f->io.start_worker)
            f->io.start_worker(f->io_ctx);
        return POOL_KM_FLOW_DEFER;
    }
    KeReleaseSpinLock(&f->lock, irql);

    if (len > 0) {
        /* an empty queue always takes an indication, so the engine never
         * waits on data the stack holds for us */
        c = flow_chunk_alloc(len, 0);
        if (!c) {
            if (queued > 0) {
                KeAcquireSpinLock(&f->lock, &irql);
                f->rx_deferred = TRUE;
                KeReleaseSpinLock(&f->lock, irql);
                if (need_worker && f->io.start_worker)
                    f->io.start_worker(f->io_ctx);
                return POOL_KM_FLOW_DEFER;
            }
            flow_mark_failed(f, "no memory to queue peer data");
            return POOL_KM_FLOW_DROP;
        }
        copy(c->data, src, len);
    }

    KeAcquireSpinLock(&f->lock, &irql);
    if (f->mode == FLOW_PASS) {
        KeReleaseSpinLock(&f->lock, irql);
        flow_chunk_free(c);
        if (need_worker && f->io.start_worker)
            f->io.start_worker(f->io_ctx);
        return POOL_KM_FLOW_PERMIT;
    }
    if (c)
        q_push(&f->wire_rx, c);
    if (fin)
        f->wire_fin = TRUE;
    KeReleaseSpinLock(&f->lock, irql);
    KeSetEvent(&f->rx_ev, IO_NO_INCREMENT, FALSE);
    KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
    if (need_worker && f->io.start_worker)
        f->io.start_worker(f->io_ctx);
    return POOL_KM_FLOW_ABSORB;
}

void pool_km_flow_on_delete(POOL_KM_FLOW *f)
{
    if (!f)
        return;
    InterlockedExchange(&f->deleted, 1);
    {
        KIRQL irql;
        int mode;

        KeAcquireSpinLock(&f->lock, &irql);
        mode = f->mode;
        KeReleaseSpinLock(&f->lock, irql);
        if (mode != FLOW_PASS)
            flow_mark_gone(f, "connection closed by the stack");
    }
    flow_wake(f);
    pool_km_flow_release(f);
}

int pool_km_flow_is_pool(POOL_KM_FLOW *f)
{
    KIRQL irql;
    int mode, policy;

    if (!f)
        return 0;
    KeAcquireSpinLock(&f->lock, &irql);
    mode = f->mode;
    policy = f->policy;
    KeReleaseSpinLock(&f->lock, irql);
    if (mode == FLOW_POOL)
        return 1;
    if (policy == POOL_KM_FLOW_STRICT && mode != FLOW_PASS)
        return 1;
    return 0;
}

/* ---- the flow's threads (PASSIVE_LEVEL) ---- */

/* session -> application */
static VOID flow_rx_thread_fn(PVOID ctx)
{
    POOL_KM_FLOW *f = (POOL_KM_FLOW *)ctx;
    uint8_t *buf = (uint8_t *)pool_km_alloc(POOL_MAX_PAYLOAD);
    KIRQL irql;

    if (!buf)
        flow_reset(f, "no memory for the receive buffer");

    while (buf && !flow_aborted(f)) {
        uint32_t got = 0;
        int32_t rc = pool_km_recv((uint32_t)f->sess_idx, 0, buf,
                                  POOL_MAX_PAYLOAD, &got, 0);

        if (rc >= 0) {
            if (got == 0)
                continue;
            if (flow_wait_room(f, POOL_KM_FLOW_TO_APP, got, 0) != 0)
                break;
            if (flow_inject(f, POOL_KM_FLOW_TO_APP, buf, got, 0) != 0) {
                flow_reset(f, "could not hand data to the application");
                break;
            }
            continue;
        }
        if (rc == POOL_WIN_ERR_TIMEDOUT)
            continue;

        /* The session ended. The engine shuts the connection down (FIN)
         * when it ended cleanly and resets it otherwise; tell the
         * application the same way, after the data it already has. */
        {
            uint64_t deadline = pool_km_mono_ns() + 10ULL * 1000000000ULL;
            BOOLEAN done = FALSE, graceful = FALSE;

            for (;;) {
                KeAcquireSpinLock(&f->lock, &irql);
                done = f->wire_done;
                graceful = (BOOLEAN)(f->wire_done && f->wire_graceful);
                if (!done)
                    KeClearEvent(&f->wire_ev);
                KeReleaseSpinLock(&f->lock, irql);
                if (done || flow_aborted(f) || pool_km_mono_ns() >= deadline)
                    break;
                flow_wait(&f->wire_ev, deadline);
            }
            if (graceful && !flow_aborted(f))
                (void)flow_inject(f, POOL_KM_FLOW_TO_APP, NULL, 0, 1);
            else
                flow_reset(f, "POOL session ended without CLOSE");
        }
        break;
    }

    KeAcquireSpinLock(&f->lock, &irql);
    f->peer_done = TRUE;
    KeReleaseSpinLock(&f->lock, irql);
    KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
    if (buf)
        RtlSecureZeroMemory(buf, POOL_MAX_PAYLOAD);
    pool_km_free(buf);
    pool_km_flow_release(f);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* waits for the application's first bytes (or the grace time) */
static int flow_decide(POOL_KM_FLOW *f)
{
    uint64_t deadline = pool_km_mono_ns() +
                        (uint64_t)POOL_KM_FLOW_GRACE_MS * 1000000ULL;
    KIRQL irql;
    int mode;

    for (;;) {
        KeAcquireSpinLock(&f->lock, &irql);
        if (f->mode == FLOW_UNDECIDED && pool_km_mono_ns() >= deadline)
            f->mode = FLOW_POOL;
        mode = f->mode;
        if (mode == FLOW_UNDECIDED)
            KeClearEvent(&f->tx_ev);
        KeReleaseSpinLock(&f->lock, irql);
        if (mode != FLOW_UNDECIDED || flow_aborted(f))
            return mode;
        flow_wait(&f->tx_ev, deadline);
    }
}

/* PASSIVE_LEVEL: drains buffered queues in strict FIFO order and switches to FLOW_PASS */
static void flow_drain_to_pass(POOL_KM_FLOW *f)
{
    uint8_t *tx_buf = NULL;
    uint8_t *rx_buf = NULL;

    for (;;) {
        struct pool_km_flow_chunk *done = NULL;
        KIRQL irql;
        uint32_t tx_n = 0, rx_n = 0;
        BOOLEAN send_fin = FALSE, recv_fin = FALSE;
        BOOLEAN inflight_wait = FALSE, resume = FALSE;
        BOOLEAN more_queued = FALSE;

        KeAcquireSpinLock(&f->lock, &irql);
        if (f->mode == FLOW_PASS) {
            KeReleaseSpinLock(&f->lock, irql);
            break;
        }
        if (f->mode != FLOW_DRAINING)
            f->mode = FLOW_DRAINING;

        if (f->sniff_len > 0) {
            struct pool_km_flow_chunk *sc = flow_chunk_alloc(f->sniff_len, 0);
            if (!sc) {
                KeReleaseSpinLock(&f->lock, irql);
                flow_reset(f, "no memory to drain sniff buffer");
                break;
            }
            memcpy(sc->data, f->sniff, f->sniff_len);
            q_push(&f->wire_rx, sc);
            f->sniff_len = 0;
        }

        if (f->app_tx.bytes > 0 &&
            f->inflight[POOL_KM_FLOW_TO_WIRE] < POOL_KM_FLOW_INFLIGHT_MAX) {
            uint32_t want = f->app_tx.bytes;
            if (want > POOL_KM_FLOW_MSG_MAX)
                want = POOL_KM_FLOW_MSG_MAX;
            if (!tx_buf) {
                KeReleaseSpinLock(&f->lock, irql);
                tx_buf = (uint8_t *)pool_km_alloc(POOL_KM_FLOW_MSG_MAX);
                if (!tx_buf) {
                    flow_reset(f, "no memory to drain send queue");
                    break;
                }
                continue;
            }
            tx_n = q_pop(&f->app_tx, tx_buf, want, &done);
        }
        if (f->app_tx.bytes == 0 && f->app_fin) {
            send_fin = TRUE;
            f->app_fin = FALSE;
        }

        if (f->wire_rx.bytes > 0 &&
            f->inflight[POOL_KM_FLOW_TO_APP] < POOL_KM_FLOW_INFLIGHT_MAX) {
            uint32_t want = f->wire_rx.bytes;
            if (want > POOL_KM_FLOW_MSG_MAX)
                want = POOL_KM_FLOW_MSG_MAX;
            if (!rx_buf) {
                KeReleaseSpinLock(&f->lock, irql);
                flow_chunk_free(done);
                rx_buf = (uint8_t *)pool_km_alloc(POOL_KM_FLOW_MSG_MAX);
                if (!rx_buf) {
                    flow_reset(f, "no memory to drain receive queue");
                    break;
                }
                continue;
            }
            rx_n = q_pop(&f->wire_rx, rx_buf, want, &done);
        }
        if (f->wire_rx.bytes == 0 && f->wire_fin) {
            recv_fin = TRUE;
            f->wire_fin = FALSE;
        }

        if (tx_n == 0 && !send_fin && rx_n == 0 && !recv_fin &&
            f->app_tx.bytes == 0 && f->wire_rx.bytes == 0) {
            if (f->inflight[POOL_KM_FLOW_TO_WIRE] > 0 ||
                f->inflight[POOL_KM_FLOW_TO_APP] > 0) {
                inflight_wait = TRUE;
                KeClearEvent(&f->inj_ev);
            } else {
                f->mode = FLOW_PASS;
                resume = f->rx_deferred;
                f->rx_deferred = FALSE;
                KeReleaseSpinLock(&f->lock, irql);
                flow_chunk_free(done);
                if (resume)
                    flow_resume_rx(f);
                KeSetEvent(&f->tx_ev, IO_NO_INCREMENT, FALSE);
                break;
            }
        } else if (tx_n == 0 && !send_fin && rx_n == 0 && !recv_fin) {
            more_queued = TRUE;
            KeClearEvent(&f->inj_ev);
        }
        KeReleaseSpinLock(&f->lock, irql);
        flow_chunk_free(done);

        if (flow_aborted(f) || InterlockedCompareExchange(&f->deleted, 0, 0) != 0)
            break;

        if (tx_n > 0 || send_fin) {
            if (flow_inject(f, POOL_KM_FLOW_TO_WIRE, tx_buf, tx_n,
                            send_fin ? 1 : 0) != 0) {
                flow_reset(f, "could not inject plain send bytes");
                break;
            }
        }
        if (rx_n > 0 || recv_fin) {
            if (flow_inject(f, POOL_KM_FLOW_TO_APP, rx_buf, rx_n,
                            recv_fin ? 1 : 0) != 0) {
                flow_reset(f, "could not inject plain receive bytes");
                break;
            }
        }
        if (inflight_wait || more_queued)
            flow_wait(&f->inj_ev, 0);
    }

    if (tx_buf) {
        RtlSecureZeroMemory(tx_buf, POOL_KM_FLOW_MSG_MAX);
        pool_km_free(tx_buf);
    }
    if (rx_buf) {
        RtlSecureZeroMemory(rx_buf, POOL_KM_FLOW_MSG_MAX);
        pool_km_free(rx_buf);
    }
}

/* PASSIVE_LEVEL: waits briefly for an eager native POOL client before probing/upgrading */
static int flow_wait_eager_tx(POOL_KM_FLOW *f, uint32_t wait_ms)
{
    uint64_t deadline = pool_km_mono_ns() + (uint64_t)wait_ms * 1000000ULL;
    KIRQL irql;
    int mode;

    for (;;) {
        BOOLEAN seen;

        KeAcquireSpinLock(&f->lock, &irql);
        mode = f->mode;
        seen = f->app_seen_tx;
        if (mode == FLOW_UNDECIDED && !seen)
            KeClearEvent(&f->tx_ev);
        KeReleaseSpinLock(&f->lock, irql);

        if (mode != FLOW_UNDECIDED || seen || flow_aborted(f) ||
            pool_km_mono_ns() >= deadline)
            return mode;
        flow_wait(&f->tx_ev, deadline);
    }
}

/* PASSIVE_LEVEL: waits for first app write/close, abort/delete, or server-first RX */
static int flow_wait_first_tx_or_rx(POOL_KM_FLOW *f,
                                    BOOLEAN *out_seen_tx,
                                    BOOLEAN *out_rx_def,
                                    BOOLEAN *out_app_fin)
{
    KIRQL irql;
    int mode;

    for (;;) {
        BOOLEAN seen, rx_def, app_fin;

        KeAcquireSpinLock(&f->lock, &irql);
        mode = f->mode;
        seen = f->app_seen_tx;
        rx_def = f->rx_deferred;
        app_fin = f->app_fin;
        if (mode == FLOW_UNDECIDED && !seen && !rx_def && !app_fin)
            KeClearEvent(&f->tx_ev);
        KeReleaseSpinLock(&f->lock, irql);

        if (mode != FLOW_UNDECIDED || seen || rx_def || app_fin ||
            flow_aborted(f) ||
            InterlockedCompareExchange(&f->deleted, 0, 0) != 0) {
            *out_seen_tx = seen;
            *out_rx_def = rx_def;
            *out_app_fin = app_fin;
            return mode;
        }
        flow_wait(&f->tx_ev, 0);
    }
}

static void flow_resume_deferred_rx(POOL_KM_FLOW *f)
{
    KIRQL irql;
    BOOLEAN resume;

    KeAcquireSpinLock(&f->lock, &irql);
    resume = f->rx_deferred;
    f->rx_deferred = FALSE;
    KeReleaseSpinLock(&f->lock, irql);
    if (resume && !flow_aborted(f))
        flow_resume_rx(f);
}

/* PASSIVE_LEVEL: waits for inbound sniff verdict or POOL_KM_FLOW_GRACE_MS timeout */
static int flow_decide_inbound(POOL_KM_FLOW *f)
{
    KIRQL irql;
    int mode;

    for (;;) {
        uint64_t start, deadline, now;

        KeAcquireSpinLock(&f->lock, &irql);
        mode = f->mode;
        if (mode == FLOW_UNDECIDED) {
            now = pool_km_mono_ns();
            start = f->sniff_start_ns ? f->sniff_start_ns : now;
            deadline = start + (uint64_t)POOL_KM_FLOW_GRACE_MS * 1000000ULL;
            if (now >= deadline) {
                if (f->sniff_len > 0) {
                    struct pool_km_flow_chunk *sc = flow_chunk_alloc(f->sniff_len, 0);
                    if (!sc) {
                        KeReleaseSpinLock(&f->lock, irql);
                        flow_reset(f, "no memory to drain sniff buffer");
                        return FLOW_UNDECIDED;
                    }
                    memcpy(sc->data, f->sniff, f->sniff_len);
                    q_push(&f->wire_rx, sc);
                    f->sniff_len = 0;
                }
                f->mode = mode = FLOW_DRAINING;
            } else {
                KeClearEvent(&f->tx_ev);
            }
        }
        KeReleaseSpinLock(&f->lock, irql);

        if (mode != FLOW_UNDECIDED || flow_aborted(f))
            return mode;
        flow_wait(&f->tx_ev, deadline);
    }
}

void pool_km_flow_degrade_to_tcp(POOL_KM_FLOW *f)
{
    if (!f)
        return;
    flow_drain_to_pass(f);
}

int pool_km_peer_cache_lookup(const uint8_t addr[16], uint16_t port)
{
    KIRQL irql;
    int st;

    KeAcquireSpinLock(&g_peer_cache_lock, &irql);
    st = pool_wfp_peer_cache_lookup(&g_peer_cache, addr, port, pool_km_mono_ns());
    KeReleaseSpinLock(&g_peer_cache_lock, irql);
    return st;
}

void pool_km_peer_cache_set(const uint8_t addr[16], uint16_t port, uint8_t state)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_peer_cache_lock, &irql);
    pool_wfp_peer_cache_set(&g_peer_cache, addr, port, state, pool_km_mono_ns());
    KeReleaseSpinLock(&g_peer_cache_lock, irql);
}

void pool_km_peer_cache_invalidate(const uint8_t addr[16], uint16_t port)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_peer_cache_lock, &irql);
    pool_wfp_peer_cache_invalidate(&g_peer_cache, addr, port);
    KeReleaseSpinLock(&g_peer_cache_lock, irql);
}

void pool_km_peer_cache_clear(void)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_peer_cache_lock, &irql);
    pool_wfp_peer_cache_init(&g_peer_cache);
    KeReleaseSpinLock(&g_peer_cache_lock, irql);
}

static void flow_journal(POOL_KM_FLOW *f, const char *what)
{
    char line[96];
    size_t i = 0, j;
    static const char pfx[] = "intercept: ";

    for (j = 0; pfx[j] && i < sizeof(line) - 1; j++)
        line[i++] = pfx[j];
    for (j = 0; what && what[j] && i < sizeof(line) - 1; j++)
        line[i++] = what[j];
    line[i] = 0;
    (void)f;
    KdPrint(("POOL: %s\n", line));
    pool_km_journal_add(POOL_JOURNAL_ERROR, line);
}

/* application -> session; owns the session */
static VOID flow_worker_fn(PVOID ctx)
{
    POOL_KM_FLOW *f = (POOL_KM_FLOW *)ctx;
    POOL_KM_SOCKET *sock;
    PKTHREAD rx_thr = NULL;
    uint8_t *msg = NULL;
    int32_t sess = -1, rc;
    KIRQL irql;
    BOOLEAN resume, counted = FALSE;
    int mode;

    if (f->dir == POOL_KM_FLOW_DIR_INBOUND) {
        mode = flow_decide_inbound(f);
        if (mode == FLOW_DRAINING && !flow_aborted(f)) {
            flow_drain_to_pass(f);
            goto out;
        }
        if (mode != FLOW_POOL || flow_aborted(f))
            goto out;
    } else if (f->policy == POOL_KM_FLOW_PREFER) {
        BOOLEAN seen_tx = FALSE, rx_def = FALSE, app_fin = FALSE;

        mode = flow_wait_eager_tx(f, FLOW_PROBE_GRACE_MS);
        if (mode == FLOW_PASS || flow_aborted(f)) {
            flow_resume_deferred_rx(f);
            goto out;
        }
        if (!f->cached_pool && mode == FLOW_UNDECIDED) {
            int probe_ok = f->io.probe ? f->io.probe(f->io_ctx, &f->req) : 0;

            KeAcquireSpinLock(&f->lock, &irql);
            mode = f->mode;
            KeReleaseSpinLock(&f->lock, irql);
            if (mode == FLOW_PASS || flow_aborted(f)) {
                flow_resume_deferred_rx(f);
                goto out;
            }
            if (probe_ok > 0) {
                pool_km_peer_cache_set(f->req.peer_addr, f->req.peer_port,
                                       POOL_WFP_PEER_YES);
            } else {
                pool_km_peer_cache_set(f->req.peer_addr, f->req.peer_port,
                                       POOL_WFP_PEER_NO);
                flow_drain_to_pass(f);
                goto out;
            }
        }
        mode = flow_wait_first_tx_or_rx(f, &seen_tx, &rx_def, &app_fin);
        if (flow_aborted(f) ||
            InterlockedCompareExchange(&f->deleted, 0, 0) != 0)
            goto out;
        if (mode == FLOW_PASS) {
            flow_resume_deferred_rx(f);
            goto out;
        }
        if (rx_def && !seen_tx) {
            flow_drain_to_pass(f);
            goto out;
        }
        if (app_fin && !seen_tx && mode == FLOW_UNDECIDED)
            goto out;

        KeAcquireSpinLock(&f->lock, &irql);
        if (f->mode == FLOW_UNDECIDED)
            f->mode = FLOW_POOL;
        mode = f->mode;
        KeReleaseSpinLock(&f->lock, irql);
        if (mode != FLOW_POOL || flow_aborted(f))
            goto out;
    } else {
        mode = flow_decide(f);
    }

    /* data the server sent first waits in the stack; let it come now
     * (as it is for a pass-through flow, to the engine otherwise) */
    KeAcquireSpinLock(&f->lock, &irql);
    resume = f->rx_deferred;
    f->rx_deferred = FALSE;
    KeReleaseSpinLock(&f->lock, irql);
    if (resume && !flow_aborted(f))
        flow_resume_rx(f);

    if (mode == FLOW_PASS || flow_aborted(f))
        goto out;

    counted = TRUE;
    InterlockedIncrement64(&g_flows_total);

    pool_km_flow_addref(f);                 /* the socket's reference */
    sock = pool_km_socket_from_stream(&g_flow_sock_ops, f, f->req.peer_addr,
                                      f->req.addr_family, f->req.peer_port);
    if (!sock) {
        pool_km_flow_release(f);
        flow_reset(f, "no memory for the POOL socket");
        goto out;
    }
    if (f->dir == POOL_KM_FLOW_DIR_INBOUND)
        sess = pool_km_accept_ex(sock);
    else
        sess = pool_km_connect_ex(&f->req, sock, POOL_KM_CONNECT_EPHEMERAL_OK);
    if (sess < 0) {
        const char *why;
        if (f->dir == POOL_KM_FLOW_DIR_OUTBOUND && f->policy == POOL_KM_FLOW_PREFER &&
            f->cached_pool)
            pool_km_peer_cache_invalidate(f->req.peer_addr, f->req.peer_port);
        why = sess == POOL_WIN_ERR_NOSPC ? "no free POOL session"
            : sess == POOL_WIN_ERR_TIMEDOUT ? "POOL handshake timed out"
            : sess == POOL_WIN_ERR_IO ? "POOL handshake refused (integrity)"
            : sess == POOL_WIN_ERR_ENOKEY ? "no node identity loaded"
            : "POOL handshake failed";
        KeAcquireSpinLock(&f->lock, &irql);
        f->why = why;                       /* more exact than the socket's */
        KeReleaseSpinLock(&f->lock, irql);
        flow_reset(f, why);
        goto out;
    }
    f->sess_idx = sess;

    pool_km_flow_addref(f);                 /* the rx thread's reference */
    if (pool_km_spawn_thread(flow_rx_thread_fn, f, &rx_thr) != 0) {
        pool_km_flow_release(f);
        rx_thr = NULL;
        flow_reset(f, "could not start the receive thread");
    }
    msg = (uint8_t *)pool_km_alloc(POOL_KM_FLOW_MSG_MAX);
    if (!msg)
        flow_reset(f, "no memory for the send buffer");

    while (msg && !flow_aborted(f)) {
        struct pool_km_flow_chunk *done = NULL;
        BOOLEAN stop, fin;
        uint32_t n;

        KeAcquireSpinLock(&f->lock, &irql);
        stop = f->peer_done;
        n = stop ? 0 : q_pop(&f->app_tx, msg, POOL_KM_FLOW_MSG_MAX, &done);
        fin = (BOOLEAN)(f->app_fin && f->app_tx.bytes == 0);
        if (!stop && n == 0 && !fin)
            KeClearEvent(&f->tx_ev);
        KeReleaseSpinLock(&f->lock, irql);
        flow_chunk_free(done);

        if (stop)
            break;
        if (n > 0) {
            do {
                rc = pool_km_send((uint32_t)sess, 0, 0, msg, n);
            } while (rc == POOL_WIN_ERR_TIMEDOUT && !flow_aborted(f));
            if (rc < 0) {
                KeAcquireSpinLock(&f->lock, &irql);
                stop = f->peer_done;
                KeReleaseSpinLock(&f->lock, irql);
                if (!stop)
                    flow_reset(f, "POOL send failed");
                break;
            }
            continue;
        }
        if (fin)
            break;              /* all sent: close the session (CLOSE + FIN) */
        flow_wait(&f->tx_ev, 0);
    }

    /* CLOSE and a FIN to the peer when it went well; the engine resets the
     * connection (fs_abort) when the flow already failed */
    (void)pool_km_close_session((uint32_t)sess);
    if (rx_thr) {
        (void)KeWaitForSingleObject(rx_thr, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(rx_thr);
    }

out:
    if (msg)
        RtlSecureZeroMemory(msg, POOL_KM_FLOW_MSG_MAX);
    pool_km_free(msg);
    KeAcquireSpinLock(&f->lock, &irql);
    f->finished = TRUE;
    resume = f->rx_deferred;
    f->rx_deferred = FALSE;
    {
        struct pool_km_flow_chunk *a = q_take_all(&f->app_tx);
        struct pool_km_flow_chunk *b = q_take_all(&f->wire_rx);
        KeReleaseSpinLock(&f->lock, irql);
        flow_chunk_free(a);
        flow_chunk_free(b);
    }
    if (flow_aborted(f)) {
        const char *why;
        BOOLEAN external;

        KeAcquireSpinLock(&f->lock, &irql);
        why = f->why;
        external = f->external;
        KeReleaseSpinLock(&f->lock, irql);
        flow_reset(f, why);                 /* no-op if already reset */
        if (counted && mode != FLOW_PASS && !external) {
            InterlockedIncrement64(&g_flows_failed);
            flow_journal(f, why ? why : "reset");
        }
    } else if (resume) {
        flow_resume_rx(f);                  /* nothing deferred stays stuck */
    }

    KeAcquireSpinLock(&g_flows_lock, &irql);
    if (f->slot >= 0 && g_flows[f->slot].flow == f) {
        g_flows[f->slot].flow = NULL;
        g_flows[f->slot].done = TRUE;
        InterlockedDecrement(&g_flows_active);
    }
    KeReleaseSpinLock(&g_flows_lock, irql);
    pool_km_flow_release(f);                /* the worker's reference */
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* ---- table ---- */

int32_t pool_km_flows_init(void)
{
    KeInitializeSpinLock(&g_flows_lock);
    KeInitializeSpinLock(&g_peer_cache_lock);
    pool_wfp_peer_cache_init(&g_peer_cache);
    RtlZeroMemory(g_flows, sizeof(g_flows));
    InterlockedExchange(&g_flows_stopping, 0);
    InterlockedExchange(&g_flows_active, 0);
    InterlockedExchange64(&g_flows_total, 0);
    InterlockedExchange64(&g_flows_failed, 0);
    InterlockedExchange64(&g_flow_mem, 0);
    return 0;
}

void pool_km_flows_cleanup(void)
{
    POOL_KM_FLOW *live[POOL_KM_MAX_FLOWS];
    PKTHREAD thr[POOL_KM_MAX_FLOWS];
    KIRQL irql;
    int i;

    InterlockedExchange(&g_flows_stopping, 1);
    KeAcquireSpinLock(&g_flows_lock, &irql);
    for (i = 0; i < POOL_KM_MAX_FLOWS; i++) {
        live[i] = g_flows[i].flow;
        if (live[i])
            pool_km_flow_addref(live[i]);
    }
    KeReleaseSpinLock(&g_flows_lock, irql);

    for (i = 0; i < POOL_KM_MAX_FLOWS; i++) {
        if (!live[i])
            continue;
        if (pool_km_flow_is_pool(live[i]))
            flow_reset(live[i], "driver stopping");
        else
            flow_mark_failed(live[i], "driver stopping");
        pool_km_flow_release(live[i]);
    }

    for (;;) {
        BOOLEAN any = FALSE;

        KeAcquireSpinLock(&g_flows_lock, &irql);
        for (i = 0; i < POOL_KM_MAX_FLOWS; i++) {
            thr[i] = NULL;
            if (g_flows[i].starting) {
                any = TRUE;
            } else if (g_flows[i].thread &&
                       (g_flows[i].done || !g_flows[i].flow)) {
                thr[i] = g_flows[i].thread;
                g_flows[i].thread = NULL;
                g_flows[i].done = FALSE;
            } else if (g_flows[i].flow) {
                any = TRUE;
            }
        }
        KeReleaseSpinLock(&g_flows_lock, irql);
        for (i = 0; i < POOL_KM_MAX_FLOWS; i++) {
            if (thr[i]) {
                (void)KeWaitForSingleObject(thr[i], Executive, KernelMode,
                                            FALSE, NULL);
                ObDereferenceObject(thr[i]);
            }
        }
        if (!any)
            break;
        {
            LARGE_INTEGER t;
            t.QuadPart = -10LL * 1000 * 20;     /* 20 ms */
            (void)KeDelayExecutionThread(KernelMode, FALSE, &t);
        }
    }
    pool_km_peer_cache_clear();
}

POOL_KM_FLOW *pool_km_flow_create_ex(const struct pool_win_connect_req *req,
                                     const POOL_KM_FLOW_IO *io,
                                     int dir, int policy, int cached_pool,
                                     size_t io_ctx_size, void **io_ctx)
{
    POOL_KM_FLOW *f;
    size_t head = FLOW_ALIGN(sizeof(*f));

    if (io_ctx)
        *io_ctx = NULL;
    if (!req || !io || !io->inject ||
        InterlockedCompareExchange(&g_flows_stopping, 0, 0) != 0)
        return NULL;
    f = (POOL_KM_FLOW *)pool_km_zalloc(head + io_ctx_size);
    if (!f)
        return NULL;
    KeInitializeSpinLock(&f->lock);
    KeInitializeEvent(&f->tx_ev, NotificationEvent, FALSE);
    KeInitializeEvent(&f->rx_ev, NotificationEvent, FALSE);
    KeInitializeEvent(&f->inj_ev, NotificationEvent, FALSE);
    KeInitializeEvent(&f->wire_ev, NotificationEvent, FALSE);
    KeInitializeEvent(&f->inj_gate, SynchronizationEvent, TRUE);
    f->refcount = 1;                        /* the transport's */
    f->req = *req;
    f->req.pool_version = POOL_VERSION;
    f->io = *io;
    f->io_ctx = io_ctx_size ? (uint8_t *)f + head : NULL;
    f->mode = FLOW_UNDECIDED;
    f->dir = dir;
    f->policy = policy;
    f->cached_pool = cached_pool ? TRUE : FALSE;
    f->sess_idx = -1;
    f->slot = -1;
    if (io_ctx)
        *io_ctx = f->io_ctx;
    return f;
}

POOL_KM_FLOW *pool_km_flow_create(const struct pool_win_connect_req *req,
                                  const POOL_KM_FLOW_IO *io,
                                  size_t io_ctx_size, void **io_ctx)
{
    return pool_km_flow_create_ex(req, io, POOL_KM_FLOW_DIR_OUTBOUND,
                                  POOL_KM_FLOW_STRICT, 0, io_ctx_size, io_ctx);
}

int32_t pool_km_flow_start(POOL_KM_FLOW *f)
{
    PKTHREAD old = NULL, thr = NULL;
    KIRQL irql;
    int i, slot = -1;

    if (!f || InterlockedCompareExchange(&g_flows_stopping, 0, 0) != 0)
        return POOL_WIN_ERR_NOTCONN;

    KeAcquireSpinLock(&g_flows_lock, &irql);
    for (i = 0; i < POOL_KM_MAX_FLOWS; i++) {
        if (g_flows[i].flow || g_flows[i].starting ||
            (g_flows[i].thread && !g_flows[i].done))
            continue;
        old = g_flows[i].thread;
        g_flows[i].thread = NULL;
        g_flows[i].done = FALSE;
        g_flows[i].starting = TRUE;
        g_flows[i].flow = f;
        slot = i;
        break;
    }
    if (slot >= 0) {
        f->slot = slot;
        InterlockedIncrement(&g_flows_active);
    }
    KeReleaseSpinLock(&g_flows_lock, irql);

    if (old) {
        (void)KeWaitForSingleObject(old, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(old);
    }
    if (slot < 0)
        return POOL_WIN_ERR_NOSPC;

    pool_km_flow_addref(f);                 /* the worker's reference */
    if (pool_km_spawn_thread(flow_worker_fn, f, &thr) != 0) {
        KeAcquireSpinLock(&g_flows_lock, &irql);
        if (g_flows[slot].flow == f) {
            g_flows[slot].flow = NULL;
            InterlockedDecrement(&g_flows_active);
        }
        g_flows[slot].starting = FALSE;
        KeReleaseSpinLock(&g_flows_lock, irql);
        f->slot = -1;
        pool_km_flow_release(f);
        return POOL_WIN_ERR_GENERIC;
    }
    /* the slot stayed reserved (starting), even if the worker already
     * ended: it is joined by the next user of the slot or at cleanup */
    KeAcquireSpinLock(&g_flows_lock, &irql);
    g_flows[slot].thread = thr;
    g_flows[slot].starting = FALSE;
    KeReleaseSpinLock(&g_flows_lock, irql);
    return 0;
}

void pool_km_flows_stats(uint32_t *active, uint64_t *total, uint64_t *failed)
{
    if (active)
        *active = (uint32_t)InterlockedCompareExchange(&g_flows_active, 0, 0);
    if (total)
        *total = (uint64_t)InterlockedCompareExchange64(&g_flows_total, 0, 0);
    if (failed)
        *failed = (uint64_t)InterlockedCompareExchange64(&g_flows_failed, 0, 0);
}
