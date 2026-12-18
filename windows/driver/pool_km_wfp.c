/*
 * pool_km_wfp.c - WFP callouts that give outbound TCP connections to POOL
 * ports to pool_km_flow.c
 *
 * Windows Filtering Platform is the kernel's own hook into its TCP/IP
 * stack (the Windows Firewall is one user of it). Two callouts per IP
 * version, in a sublayer of POOL's own:
 *
 *   ALE_FLOW_ESTABLISHED  an outbound TCP connection to a POOL port is up:
 *                         make a flow for it and start the flow's thread
 *   STREAM                every byte of a connection to a POOL port, both
 *                         ways: the flow takes it out of the stream (or
 *                         lets it pass, for a client that speaks POOL)
 *
 * The stream filter matches the remote port, not the flow: a connection to
 * a POOL port that has no flow (made before the filters were added, or when
 * no flow could be made) is reset rather than let out in the clear.
 *
 * Out of band as the WFP docs describe it: every indicated segment the
 * flow takes is blocked and later replacement bytes are injected
 * (FwpsStreamInjectAsync0); inbound data the flow has no room for is
 * deferred (FWPS_STREAM_ACTION_DEFER, then FwpsStreamContinue0).
 *
 * The management objects (sublayer, callouts, filters) are in a dynamic
 * session: they go when the engine handle closes. Interception is on for
 * port 9253 at load; IOCTL_POOL_INTERCEPT changes that until the next load.
 */

#include "pool_km_internal.h"

/* The port-list parse, shared with tests/unit/test_wfp_ports.c so that the
 * test runs the code the driver runs. See the header for why it is a header. */
#include "pool_wfp_ports.h"

#pragma warning(push)
#pragma warning(disable: 4201 4324)
#define NDIS630 1
#include <ndis.h>
#include <fwpsk.h>
#pragma warning(pop)
#include <initguid.h>           /* the FWPM_* layer and condition GUIDs */
#include <fwpmk.h>

#ifndef RPC_C_AUTHN_WINNT
#define RPC_C_AUTHN_WINNT 10
#endif

/* {2b8e6d41-7c3a-4f19-9a52-1e6bd0925300} and the four callouts after it */
static const GUID POOL_WFP_SUBLAYER =
    { 0x2b8e6d41, 0x7c3a, 0x4f19, { 0x9a, 0x52, 0x1e, 0x6b, 0xd0, 0x92, 0x53, 0x00 } };
static const GUID POOL_WFP_EST_V4 =
    { 0x2b8e6d41, 0x7c3a, 0x4f19, { 0x9a, 0x52, 0x1e, 0x6b, 0xd0, 0x92, 0x53, 0x01 } };
static const GUID POOL_WFP_EST_V6 =
    { 0x2b8e6d41, 0x7c3a, 0x4f19, { 0x9a, 0x52, 0x1e, 0x6b, 0xd0, 0x92, 0x53, 0x02 } };
static const GUID POOL_WFP_STREAM_V4 =
    { 0x2b8e6d41, 0x7c3a, 0x4f19, { 0x9a, 0x52, 0x1e, 0x6b, 0xd0, 0x92, 0x53, 0x03 } };
static const GUID POOL_WFP_STREAM_V6 =
    { 0x2b8e6d41, 0x7c3a, 0x4f19, { 0x9a, 0x52, 0x1e, 0x6b, 0xd0, 0x92, 0x53, 0x04 } };

#define POOL_WFP_DEFAULT_PORT 9253
/* There used to be POOL_WFP_REJECT ((UINT64)1) and POOL_WFP_BYPASS ((UINT64)2)
 * here, flow contexts the ALE callout could associate in place of a real one.
 * Their producers went with commit 4e4b59a, which removed the calls that
 * associated them; what was left were two tests that could never pass and two
 * labels that always agreed. Every context associated now is
 * (UINT64)(ULONG_PTR)w of a struct pool_wfp_flow, whose first member is a
 * LIST_ENTRY and which pool_km_flow_create_ex() places at FLOW_ALIGN of the
 * flow -- 16-byte aligned, so neither 1 nor 2 can ever be one. What the ALE
 * callout does instead of naming those two outcomes is nothing: a strict port
 * with no flow is dropped by the stream callout's default (its res
 * initialiser), and a non-strict one is passed by wfp_is_preexisting_non_strict().
 * See wfp_stream_classify, where that contract is met. */
#define POOL_WFP_NCALLOUTS    4            /* est v4, est v6, stream v4, stream v6 */
#define POOL_WFP_BYPASS_MAX   128

/*
 * Interception ports are a configuration item, not a constant.
 *
 * HKLM\SYSTEM\CurrentControlSet\Services\POOLDriver\Parameters\Ports is a
 * REG_MULTI_SZ of remote ports. A site that serves 80 rather than 9253 would
 * otherwise be unreachable by any means shipped: the default list holds one
 * port, IOCTL_POOL_INTERCEPT can replace it but no artifact in the tree ever
 * called it, and the driver read no registry value at all. So a browser on
 * such a host never opened a POOL port, the filters never matched, and every
 * connection left in the clear -- while the driver reported itself
 * intercepting (RT-K02's impact, reached by configuration rather than by an
 * overlay).
 *
 * Absent or unreadable the list falls back to the single default port, so an
 * install that never wrote the value behaves exactly as before.
 *
 * HKLM\SYSTEM\CurrentControlSet\Services\POOLDriver\Parameters\AnyPort is a
 * REG_DWORD (default 1). When non-zero, non-configured ports are also
 * intercepted with preference given to POOL and plain TCP kept as fallback:
 * outbound connections probe unknown peers over WSK and cache capability;
 * inbound connections sniff the first segment for a POOL INIT header.
 */
#define POOL_WFP_PORTS_KEY    L"\\Registry\\Machine\\System\\CurrentControlSet" \
                              L"\\Services\\POOLDriver\\Parameters"
#define POOL_WFP_PORTS_VALUE  L"Ports"
#define POOL_WFP_ANYPORT_VALUE L"AnyPort"
/* The header in front of a KEY_VALUE_PARTIAL_INFORMATION's Data, unsigned so
 * it compares cleanly with the lengths the registry reports. */
#define POOL_WFP_KVPI_DATA_OFF \
    ((uint32_t)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data))

/* a flow's WFP state; lives inside the flow (pool_km_flow_create io_ctx) */
struct pool_wfp_flow {
    LIST_ENTRY link;            /* g_wfp.flows (list_lock) */
    POOL_KM_FLOW *flow;
    UINT64 flow_id;
    UINT16 stream_layer;
    UINT32 stream_callout;
    UINT32 defer_flags;         /* stream flags of the deferred indication */
    BOOLEAN strict;             /* TRUE: configured Ports (fail closed) */
    volatile LONG associated;
    volatile LONG work_queued;  /* a one-shot latch, NOT a queue state:
                                 *   0  the work item may be queued (pre-first queue)
                                 *   1  queued or running -- never queued again
                                 *   2  deleted: the work item is freed and the
                                 *      flow's work is never queued again
                                 * Nothing resets 1 to 0. wfp_start_work frees the
                                 * work item and leaves w->work pointing at it, so a
                                 * reset would let the next request free it twice;
                                 * NULLing it instead would make a second request
                                 * drop on the !w->work test rather than queue.
                                 * Either way the flow starts once, and a second
                                 * request is redundant: the work item exists to
                                 * start the flow thread, and pool_km_flow_start()
                                 * has already run. */
    PIO_WORKITEM work;
};

struct pool_wfp_bypass_slot {
    uint16_t port;
    uint16_t refs;
    /* When this slot was last added to or hit, in the same clock
     * pool_km_mono_ns() reports. Only the ordering matters, and it is read and
     * written under bypass_lock, so no interlock is owed here. */
    uint64_t last_used_ns;
};

/* one injection in flight */
struct pool_wfp_inj {
    POOL_KM_FLOW *flow;
    PMDL     mdl;
    uint32_t len;
    int      dir;
    uint8_t  data[1];
};

static volatile LONG g_wfp_bypass_ready;

/*
 * The bypass table's clock, and the eviction counter that rate-limits its
 * journal.
 *
 * Both are plain increments, not interlocked, because every writer of them
 * holds bypass_lock -- pool_wsk_connect()'s add and pool_wsk_teardown()'s del,
 * the only two places that reach this table, both PASSIVE_LEVEL. bypass_lock is
 * what makes a slot consistent across the two IRQLs that read it (the WSK paths
 * at PASSIVE, the stream callout's lookup at DISPATCH), so the lock is the
 * interlock here and a second one on a counter nobody reads is noise.
 *
 * The counter counts evictions rather than marking time, so the journal's rate
 * limit is "one entry per N evictions": exact, and it needs no clock
 * conversion. (Nothing here reads the clock on the dispatch-level path -- the
 * callout's lookup only compares ports.)
 */
static volatile LONG64 g_wfp_bypass_clock;
static volatile LONG64 g_wfp_bypass_evictions;

/* Evictions between two bypass journal entries. See
 * pool_km_wfp_bypass_journal: a full table evicts on every add. */
#define POOL_WFP_BYPASS_JOURNAL_EVERY 64

static struct {
    PDEVICE_OBJECT dev;
    NDIS_HANDLE ndis;
    NDIS_HANDLE nbl_pool;
    HANDLE inj;
    HANDLE engine;              /* cfg_lock */
    HANDLE bfe_sub;
    PIO_WORKITEM bfe_work;
    volatile LONG bfe_work_queued;
    volatile LONG bfe_state;    /* last FWPM_SERVICE_STATE seen */
    UINT32 callout_id[POOL_WFP_NCALLOUTS];
    BOOLEAN registered[POOL_WFP_NCALLOUTS];
    UINT64 filter_id[POOL_WFP_NCALLOUTS];
    BOOLEAN filters_in;

    POOL_KM_MUTEX cfg_lock;
    uint32_t enabled;           /* POOL_INTERCEPT_OFF / _PORTS_ONLY / _ANY_PORT */
    uint32_t any_port;          /* 1 = any-port enabled (default) */
    uint32_t port_count;
    uint16_t ports[POOL_INTERCEPT_MAX_PORTS];

    /* DISPATCH_LEVEL read-only snapshot of enabled/ports (policy_lock) */
    KSPIN_LOCK policy_lock;
    uint32_t snap_enabled;
    uint32_t snap_port_count;
    uint16_t snap_ports[POOL_INTERCEPT_MAX_PORTS];

    /* Local ephemeral ports of pool.sys's own WSK connections / probes */
    KSPIN_LOCK bypass_lock;
    struct pool_wfp_bypass_slot bypass_ports[POOL_WFP_BYPASS_MAX];

    volatile LONG state;        /* POOL_WFP_* */
    int32_t last_error;

    KSPIN_LOCK list_lock;
    LIST_ENTRY flows;
    volatile LONG inflight;
    volatile LONG work_pending; /* wfp_start_work queued, not yet done */
    volatile LONG unloading;
    volatile LONG reconfig;     /* new strict connections are refused meanwhile */
    BOOLEAN inited;
} g_wfp;

static void wfp_sync_policy(void)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_wfp.policy_lock, &irql);
    g_wfp.snap_enabled = g_wfp.enabled;
    g_wfp.snap_port_count = g_wfp.port_count;
    memcpy(g_wfp.snap_ports, g_wfp.ports, sizeof(g_wfp.snap_ports));
    KeReleaseSpinLock(&g_wfp.policy_lock, irql);
}

/* The number formatters wfp_journal_ports uses; defined further down, next to
 * the registry-port journal they were written for. */
static size_t wfp_append_str(char *dst, size_t cap, size_t at, const char *s);
static size_t wfp_append_u32(char *dst, size_t cap, size_t at, uint32_t v);

/*
 * Record one bypass-table eviction.
 *
 * A full bypass table evicts on every subsequent add, so an unthrottled entry
 * per eviction would be one journal line per new WSK connection for the rest of
 * the driver's life -- the journal is bounded and append-only, so the eviction
 * lines would push the entries that matter (connects, rekeys, config) out of
 * the window peers read in heartbeats. Every POOL_WFP_BYPASS_JOURNAL_EVERY-th
 * eviction journals instead, carrying the running total, so the rate is visible
 * without one line per connection.
 *
 * Both ports are named because the eviction alone does not say what it cost:
 * the evicted port's bytes go back to being inspected until that port's next
 * indication re-adds it, and the new port is the connection that paid for it.
 * RT-K02's impact is a driver reporting itself intercepting while its own
 * bypass is short of slots, and this is the only record of that trade.
 *
 * PASSIVE_LEVEL only: pool_km_journal_add takes a KMUTEX and hashes. Its only
 * caller is pool_km_wfp_bypass_add, which pool_wsk_connect() calls while
 * opening a socket, and that is PASSIVE_LEVEL. Called after
 * KeReleaseSpinLock(&g_wfp.bypass_lock) for exactly this reason.
 */
static void pool_km_wfp_bypass_journal(uint16_t evicted_port,
                                       uint16_t new_port)
{
    char detail[160];
    size_t at = 0;
    uint64_t n;

    at = wfp_append_str(detail, sizeof(detail), 0, "intercept: bypass table full");
    at = wfp_append_str(detail, sizeof(detail), at, " (evicted port ");
    at = wfp_append_u32(detail, sizeof(detail), at, (uint32_t)evicted_port);
    at = wfp_append_str(detail, sizeof(detail), at, " for ");
    at = wfp_append_u32(detail, sizeof(detail), at, (uint32_t)new_port);
    at = wfp_append_str(detail, sizeof(detail), at, ")");
    n = (uint64_t)InterlockedCompareExchange64(&g_wfp_bypass_evictions, 0, 0);
    if (n > 1u) {
        at = wfp_append_str(detail, sizeof(detail), at, " x");
        at = wfp_append_u32(detail, sizeof(detail), at, (uint32_t)n);
    }

    pool_km_journal_add(POOL_JOURNAL_CONFIG, detail);
}

void pool_km_wfp_bypass_add(uint16_t local_port)
{
    KIRQL irql;
    int i, empty = -1;

    if (local_port == 0 ||
        InterlockedCompareExchange(&g_wfp_bypass_ready, 0, 0) == 0)
        return;

    KeAcquireSpinLock(&g_wfp.bypass_lock, &irql);
    for (i = 0; i < POOL_WFP_BYPASS_MAX; i++) {
        if (g_wfp.bypass_ports[i].refs > 0 &&
            g_wfp.bypass_ports[i].port == local_port) {
            if (g_wfp.bypass_ports[i].refs < 0xFFFFu)
                g_wfp.bypass_ports[i].refs++;
            g_wfp.bypass_ports[i].last_used_ns = ++g_wfp_bypass_clock;
            KeReleaseSpinLock(&g_wfp.bypass_lock, irql);
            return;
        }
        if (g_wfp.bypass_ports[i].refs == 0 && empty < 0)
            empty = i;
    }
    /* Every slot taken, and the caller still needs one.
     *
     * The table is the set of local ephemeral ports of this node's own WSK
     * connections and probes -- the sockets through which pool.sys talks to
     * itself, so that interception does not recurse. Each distinct port holds
     * a slot with a reference count, so the 128 entries are shared by every
     * connection that happens to reuse a port, but they are not unbounded:
     * 128 concurrent POOL connections each on their own local port exhaust
     * it, and POOL_KM_MAX_FLOWS is 64, so this is reachable.
     *
     * Silently dropping the add was the worse answer. wfp_is_preexisting_
     * non_strict() and the outbound path both consult wfp_bypass_contains()
     * and skip interception when it hits, so a port with no slot is a port
     * whose bytes get inspected -- and for pool.sys's own WSK connection to
     * another POOL node, inspection means starting a flow, which means a new
     * WSK connection, whose local port wants a slot. Recursion is bounded
     * only by POOL_KM_MAX_FLOWS running out, and the failure arrives as a
     * flow that resets rather than as anything that names this table.
     *
     * So steal the slot: drop the least-recently-used entry's reference
     * count. The port it belonged to is a live one, so its next indication
     * finds no slot and re-adds itself -- one re-add per port per eviction,
     * and a port that is used often enough to matter keeps its slot, because
     * a hit refreshes last_used_ns. An eviction is journalled, throttled,
     * because a driver reporting itself intercepting while its own bypass is
     * short of slots is RT-K02's impact by another route.
     *
     * The steal happens under bypass_lock, which every reader of this table
     * takes, so no reader can observe a half-evicted entry. */
    if (empty < 0) {
        int lru = 0;
        uint16_t evicted_port;
        BOOLEAN do_journal;

        for (i = 1; i < POOL_WFP_BYPASS_MAX; i++) {
            if (g_wfp.bypass_ports[i].last_used_ns <
                g_wfp.bypass_ports[lru].last_used_ns)
                lru = i;
        }
        evicted_port = g_wfp.bypass_ports[lru].port;
        g_wfp.bypass_ports[lru].port = local_port;
        g_wfp.bypass_ports[lru].refs = 1;
        g_wfp.bypass_ports[lru].last_used_ns = ++g_wfp_bypass_clock;
        g_wfp_bypass_evictions++;
        do_journal = (BOOLEAN)(g_wfp_bypass_evictions %
                               POOL_WFP_BYPASS_JOURNAL_EVERY == 0);
        KeReleaseSpinLock(&g_wfp.bypass_lock, irql);
        if (do_journal)
            pool_km_wfp_bypass_journal(evicted_port, local_port);
        return;
    }
    if (empty >= 0) {
        g_wfp.bypass_ports[empty].port = local_port;
        g_wfp.bypass_ports[empty].refs = 1;
        g_wfp.bypass_ports[empty].last_used_ns = ++g_wfp_bypass_clock;
    }
    KeReleaseSpinLock(&g_wfp.bypass_lock, irql);
}

void pool_km_wfp_bypass_del(uint16_t local_port)
{
    KIRQL irql;
    int i;

    if (local_port == 0 ||
        InterlockedCompareExchange(&g_wfp_bypass_ready, 0, 0) == 0)
        return;

    KeAcquireSpinLock(&g_wfp.bypass_lock, &irql);
    for (i = 0; i < POOL_WFP_BYPASS_MAX; i++) {
        if (g_wfp.bypass_ports[i].refs > 0 &&
            g_wfp.bypass_ports[i].port == local_port) {
            g_wfp.bypass_ports[i].refs--;
            if (g_wfp.bypass_ports[i].refs == 0)
                g_wfp.bypass_ports[i].port = 0;
            break;
        }
    }
    KeReleaseSpinLock(&g_wfp.bypass_lock, irql);
}

static BOOLEAN wfp_bypass_contains(uint16_t local_port)
{
    KIRQL irql;
    int i;
    BOOLEAN hit = FALSE;

    if (local_port == 0)
        return FALSE;

    KeAcquireSpinLock(&g_wfp.bypass_lock, &irql);
    for (i = 0; i < POOL_WFP_BYPASS_MAX; i++) {
        if (g_wfp.bypass_ports[i].refs > 0 &&
            g_wfp.bypass_ports[i].port == local_port) {
            hit = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_wfp.bypass_lock, irql);
    return hit;
}

static void wfp_query_policy(uint16_t port, BOOLEAN *is_strict,
                             uint32_t *mode_out)
{
    KIRQL irql;
    uint32_t i;
    BOOLEAN strict = FALSE;

    KeAcquireSpinLock(&g_wfp.policy_lock, &irql);
    *mode_out = g_wfp.snap_enabled;
    for (i = 0; i < g_wfp.snap_port_count; i++) {
        if (g_wfp.snap_ports[i] == port) {
            strict = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_wfp.policy_lock, irql);
    *is_strict = strict;
}

static BOOLEAN wfp_is_loopback(const uint8_t addr[16], uint8_t family)
{
    static const uint8_t v6_loopback[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    if (family == AF_INET)
        return (BOOLEAN)(addr[12] == 127);
    if (memcmp(addr, v6_loopback, 16) == 0)
        return TRUE;
    return (BOOLEAN)(pool_km_is_v4mapped(addr) && addr[12] == 127);
}

static BOOLEAN wfp_is_preexisting_non_strict(const FWPS_INCOMING_VALUES0 *in)
{
    BOOLEAN v6 = (BOOLEAN)(in->layerId == FWPS_LAYER_STREAM_V6);
    UINT16 lport, rport;
    BOOLEAN strict = FALSE;
    uint32_t mode = 0;

    lport = in->incomingValue[v6 ? FWPS_FIELD_STREAM_V6_IP_LOCAL_PORT
                                 : FWPS_FIELD_STREAM_V4_IP_LOCAL_PORT].value.uint16;
    if (wfp_bypass_contains(lport) || pool_km_is_listen_port(lport))
        return TRUE;

    rport = in->incomingValue[v6 ? FWPS_FIELD_STREAM_V6_IP_REMOTE_PORT
                                 : FWPS_FIELD_STREAM_V4_IP_REMOTE_PORT].value.uint16;
    wfp_query_policy(rport, &strict, &mode);
    return (BOOLEAN)(mode == POOL_INTERCEPT_ANY_PORT && !strict);
}

/* ---- transport for pool_km_flow.c ---- */

static void NTAPI wfp_inject_done(void *context, NET_BUFFER_LIST *nbl,
                                  BOOLEAN dispatch_level)
{
    struct pool_wfp_inj *it = (struct pool_wfp_inj *)context;
    NTSTATUS st = nbl ? NET_BUFFER_LIST_STATUS(nbl) : STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(dispatch_level);
    if (nbl)
        FwpsFreeNetBufferList0(nbl);
    if (!it)
        return;                 /* a FIN (no buffer) */
    IoFreeMdl(it->mdl);
    RtlSecureZeroMemory(it->data, it->len);     /* plaintext toward the app */
    pool_km_flow_injected(it->flow, it->dir, it->len, NT_SUCCESS(st));
    pool_km_free(it);
    InterlockedDecrement(&g_wfp.inflight);
}

static int wfp_inject(void *io_ctx, int dir, const uint8_t *data, uint32_t len,
                      int fin)
{
    struct pool_wfp_flow *w = (struct pool_wfp_flow *)io_ctx;
    UINT32 sf = dir == POOL_KM_FLOW_TO_WIRE ? FWPS_STREAM_FLAG_SEND
                                            : FWPS_STREAM_FLAG_RECEIVE;
    struct pool_wfp_inj *it;
    NET_BUFFER_LIST *nbl = NULL;
    NTSTATUS st;

    if (!g_wfp.inj)
        return -1;
    if (fin)
        sf |= dir == POOL_KM_FLOW_TO_WIRE ? FWPS_STREAM_FLAG_SEND_DISCONNECT
                                          : FWPS_STREAM_FLAG_RECEIVE_DISCONNECT;
    if (len == 0) {
        if (!fin)
            return 0;
        st = FwpsStreamInjectAsync0(g_wfp.inj, NULL, 0, w->flow_id,
                                    w->stream_callout, w->stream_layer, sf,
                                    NULL, 0, wfp_inject_done, NULL);
        return NT_SUCCESS(st) ? 0 : -1;
    }

    it = (struct pool_wfp_inj *)pool_km_alloc(
        FIELD_OFFSET(struct pool_wfp_inj, data) + len);
    if (!it)
        return -1;
    memcpy(it->data, data, len);
    it->flow = w->flow;
    it->len = len;
    it->dir = dir;
    it->mdl = IoAllocateMdl(it->data, len, FALSE, FALSE, NULL);
    if (!it->mdl) {
        pool_km_free(it);
        return -1;
    }
    MmBuildMdlForNonPagedPool(it->mdl);
    st = FwpsAllocateNetBufferAndNetBufferList0(g_wfp.nbl_pool, 0, 0, it->mdl,
                                                0, len, &nbl);
    if (!NT_SUCCESS(st)) {
        IoFreeMdl(it->mdl);
        pool_km_free(it);
        return -1;
    }
    InterlockedIncrement(&g_wfp.inflight);
    st = FwpsStreamInjectAsync0(g_wfp.inj, NULL, 0, w->flow_id,
                                w->stream_callout, w->stream_layer, sf,
                                nbl, len, wfp_inject_done, it);
    if (!NT_SUCCESS(st)) {
        /* the completion is not called */
        FwpsFreeNetBufferList0(nbl);
        IoFreeMdl(it->mdl);
        pool_km_free(it);
        InterlockedDecrement(&g_wfp.inflight);
        return -1;
    }
    return 0;
}

static void wfp_resume_rx(void *io_ctx)
{
    struct pool_wfp_flow *w = (struct pool_wfp_flow *)io_ctx;

    (void)FwpsStreamContinue0(w->flow_id, w->stream_callout, w->stream_layer,
                              w->defer_flags);
}

static void wfp_abort(void *io_ctx)
{
    struct pool_wfp_flow *w = (struct pool_wfp_flow *)io_ctx;

    /* if this fails the stream callout drops the connection at its next
     * indication: the flow is marked failed */
    (void)FwpsFlowAbort0(w->flow_id);
}

static int wfp_probe(void *io_ctx, const struct pool_win_connect_req *req)
{
    UNREFERENCED_PARAMETER(io_ctx);
    return pool_km_probe_peer(req, POOL_KM_PROBE_TIMEOUT_MS);
}

static VOID wfp_start_work(PDEVICE_OBJECT dev, PVOID ctx);

static void wfp_request_start(void *io_ctx)
{
    struct pool_wfp_flow *w = (struct pool_wfp_flow *)io_ctx;

    if (!w || !w->work)
        return;
    InterlockedIncrement(&g_wfp.work_pending);
    if (InterlockedCompareExchange(&g_wfp.unloading, 0, 0) != 0) {
        InterlockedDecrement(&g_wfp.work_pending);
        return;
    }
    if (InterlockedCompareExchange(&w->work_queued, 1, 0) != 0) {
        InterlockedDecrement(&g_wfp.work_pending);
        return;
    }
    pool_km_flow_addref(w->flow);
    IoQueueWorkItem(w->work, wfp_start_work, DelayedWorkQueue, w);
}

static const POOL_KM_FLOW_IO g_wfp_io = {
    wfp_inject,
    wfp_resume_rx,
    wfp_abort,
    wfp_probe,
    wfp_request_start
};

static void wfp_copy(void *dst, const void *src, size_t len)
{
    SIZE_T got = 0;

    FwpsCopyStreamDataToBuffer0((const FWPS_STREAM_DATA0 *)src, dst, len, &got);
}

/* ---- callouts ---- */

static VOID wfp_start_work(PDEVICE_OBJECT dev, PVOID ctx)
{
    struct pool_wfp_flow *w = (struct pool_wfp_flow *)ctx;
    PIO_WORKITEM wi = w->work;
    POOL_KM_FLOW *f = w->flow;
    BOOLEAN strict = w->strict;

    UNREFERENCED_PARAMETER(dev);
    if (pool_km_flow_start(f) != 0) {
        if (strict)
            pool_km_flow_fail(f, "too many intercepted connections");
        else
            pool_km_flow_degrade_to_tcp(f);
    }
    pool_km_flow_release(f);            /* the work item's reference */
    IoFreeWorkItem(wi);
    /* w->work is left dangling on purpose. It was freed, and nothing reads it
     * again: work_queued is a latch, so a flow whose item ran never reaches the
     * !w->work test in wfp_request_start() a second time. See the field's
     * comment for why it is not NULLed here. */
    InterlockedDecrement(&g_wfp.work_pending);
}

static void NTAPI wfp_flow_established(const FWPS_INCOMING_VALUES0 *in,
                                       const FWPS_INCOMING_METADATA_VALUES0 *meta,
                                       void *layer_data,
                                       const void *classify_ctx,
                                       const FWPS_FILTER1 *filter,
                                       UINT64 flow_ctx,
                                       FWPS_CLASSIFY_OUT0 *out)
{
    struct pool_win_connect_req req;
    struct pool_wfp_flow *w = NULL;
    POOL_KM_FLOW *f;
    BOOLEAN v6 = (BOOLEAN)(in->layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6);
    UINT16 slayer = v6 ? FWPS_LAYER_STREAM_V6 : FWPS_LAYER_STREAM_V4;
    UINT32 scallout = g_wfp.callout_id[v6 ? 3 : 2];
    UINT32 dir, mode = POOL_INTERCEPT_OFF;
    UINT16 local_port;
    UINT8 proto;
    BOOLEAN strict = FALSE;
    BOOLEAN unloading_or_reconf;
    int flow_dir, flow_policy, cached_pool = 0;
    NTSTATUS st;

    UNREFERENCED_PARAMETER(layer_data);
    UNREFERENCED_PARAMETER(classify_ctx);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flow_ctx);
    /* flow_ctx is suppressed rather than read because the ALE callout decides
     * nothing from it: the only context associated anywhere is
     * (UINT64)(ULONG_PTR)w, stored on the flow, and the stream callout is what
     * tests it. See the POOL_WFP_REJECT note at the top of this file. */

    /* an inspection callout: it decides nothing about the connection */
    if (out->rights & FWPS_RIGHT_ACTION_WRITE)
        out->actionType = FWP_ACTION_CONTINUE;

    if (!FWPS_IS_METADATA_FIELD_PRESENT(meta, FWPS_METADATA_FIELD_FLOW_HANDLE))
        return;                         /* no context: the stream callout drops it */
    dir = in->incomingValue[v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_DIRECTION
                               : FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_DIRECTION].value.uint32;
    proto = in->incomingValue[v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_PROTOCOL
                                 : FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_PROTOCOL].value.uint8;
    if (proto != IPPROTO_TCP ||
        (dir != FWP_DIRECTION_OUTBOUND && dir != FWP_DIRECTION_INBOUND))
        return;

    local_port = in->incomingValue[v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_PORT
                                      : FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_PORT].value.uint16;

    RtlZeroMemory(&req, sizeof(req));
    if (v6) {
        const FWP_BYTE_ARRAY16 *a = in->incomingValue[
            FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS].value.byteArray16;
        if (!a)
            goto bypass;
        memcpy(req.peer_addr, a->byteArray16, 16);
        req.addr_family = AF_INET6;
        req.peer_port = in->incomingValue[
            FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT].value.uint16;
    } else {
        UINT32 ip = in->incomingValue[
            FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS].value.uint32;
        req.peer_addr[10] = 0xFF;       /* IPv4-mapped (spec 12) */
        req.peer_addr[11] = 0xFF;
        req.peer_addr[12] = (uint8_t)(ip >> 24);
        req.peer_addr[13] = (uint8_t)(ip >> 16);
        req.peer_addr[14] = (uint8_t)(ip >> 8);
        req.peer_addr[15] = (uint8_t)ip;
        req.addr_family = AF_INET;
        req.peer_port = in->incomingValue[
            FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT].value.uint16;
    }
    req.pool_version = POOL_VERSION;

    unloading_or_reconf = (BOOLEAN)(
        InterlockedCompareExchange(&g_wfp.unloading, 0, 0) != 0 ||
        InterlockedCompareExchange(&g_wfp.reconfig, 0, 0) != 0);

    if (dir == FWP_DIRECTION_OUTBOUND) {
        if (wfp_bypass_contains(local_port))
            goto bypass;

        wfp_query_policy(req.peer_port, &strict, &mode);
        if (!strict && mode != POOL_INTERCEPT_ANY_PORT)
            goto bypass;
        if (mode == POOL_INTERCEPT_OFF)
            goto bypass;
        if (unloading_or_reconf)
            goto bypass;                /* strict needs no reject of its own */

        flow_dir = POOL_KM_FLOW_DIR_OUTBOUND;
        flow_policy = strict ? POOL_KM_FLOW_STRICT : POOL_KM_FLOW_PREFER;
        if (!strict) {
            int cst;
            if (wfp_is_loopback(req.peer_addr, req.addr_family))
                goto bypass;
            cst = pool_km_peer_cache_lookup(req.peer_addr, req.peer_port);
            if (cst == POOL_WFP_PEER_NO)
                goto bypass;
            if (cst == POOL_WFP_PEER_YES)
                cached_pool = 1;
        }
    } else {
        /* Inbound TCP: any-port only, never on pool.sys's own listener port,
         * and only when an identity is loaded and integrity is intact. */
        wfp_query_policy(local_port, &strict, &mode);
        strict = FALSE;
        if (mode != POOL_INTERCEPT_ANY_PORT || unloading_or_reconf ||
            wfp_is_loopback(req.peer_addr, req.addr_family) ||
            pool_km_is_listen_port(local_port) ||
            !pool_km_ident_loaded() || !pool_km_integrity_ok())
            goto bypass;

        flow_dir = POOL_KM_FLOW_DIR_INBOUND;
        flow_policy = POOL_KM_FLOW_PREFER;
    }

    f = pool_km_flow_create_ex(&req, &g_wfp_io, flow_dir, flow_policy,
                               cached_pool, sizeof(*w), (void **)&w);
    if (!f)
        goto bypass;                    /* strict: no context, the stream drops */
    w->flow = f;
    w->flow_id = meta->flowHandle;
    w->stream_layer = slayer;
    w->stream_callout = scallout;
    w->strict = strict;
    InitializeListHead(&w->link);
    w->work = IoAllocateWorkItem(g_wfp.dev);
    if (!w->work) {
        pool_km_flow_release(f);
        goto bypass;                    /* strict: no context, the stream drops */
    }
    st = FwpsFlowAssociateContext0(meta->flowHandle, slayer, scallout,
                                   (UINT64)(ULONG_PTR)w);
    if (!NT_SUCCESS(st)) {
        /* no context: the stream callout resets strict ports; free work item */
        IoFreeWorkItem(w->work);
        w->work = NULL;
        pool_km_flow_release(f);
        return;
    }
    InterlockedExchange(&w->associated, 1);
    {
        KIRQL irql;
        KeAcquireSpinLock(&g_wfp.list_lock, &irql);
        InsertTailList(&g_wfp.flows, &w->link);
        KeReleaseSpinLock(&g_wfp.list_lock, irql);
    }

    /* Outbound flows always run a worker (either strict POOL or side-probe);
     * inbound flows start lazily only if the first bytes might be POOL. */
    if (flow_dir == POOL_KM_FLOW_DIR_OUTBOUND) {
        InterlockedIncrement(&g_wfp.work_pending);
        if (InterlockedCompareExchange(&g_wfp.unloading, 0, 0) != 0) {
            InterlockedDecrement(&g_wfp.work_pending);
            return;
        }
        if (InterlockedCompareExchange(&w->work_queued, 1, 0) == 0) {
            pool_km_flow_addref(f);         /* the work item's reference */
            IoQueueWorkItem(w->work, wfp_start_work, DelayedWorkQueue, w);
        } else {
            InterlockedDecrement(&g_wfp.work_pending);
        }
    }
    return;

bypass:
    return;
}

static void NTAPI wfp_stream_classify(const FWPS_INCOMING_VALUES0 *in,
                                      const FWPS_INCOMING_METADATA_VALUES0 *meta,
                                      void *layer_data,
                                      const void *classify_ctx,
                                      const FWPS_FILTER1 *filter,
                                      UINT64 flow_ctx,
                                      FWPS_CLASSIFY_OUT0 *out)
{
    FWPS_STREAM_CALLOUT_IO_PACKET0 *io = (FWPS_STREAM_CALLOUT_IO_PACKET0 *)layer_data;
    FWPS_STREAM_DATA0 *sd;
    int res = POOL_KM_FLOW_DROP;

    UNREFERENCED_PARAMETER(meta);
    UNREFERENCED_PARAMETER(classify_ctx);

    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE))
        return;                         /* a higher filter already decided */
    if (!io || !io->streamData) {
        out->actionType = FWP_ACTION_CONTINUE;
        return;
    }
    sd = io->streamData;
    io->countBytesRequired = 0;
    io->countBytesEnforced = 0;
    io->streamAction = FWPS_STREAM_ACTION_NONE;

    if (flow_ctx != 0) {
        struct pool_wfp_flow *w = (struct pool_wfp_flow *)(ULONG_PTR)flow_ctx;
        UINT32 fl = sd->flags;
        int fin = (fl & (FWPS_STREAM_FLAG_SEND_DISCONNECT |
                         FWPS_STREAM_FLAG_RECEIVE_DISCONNECT)) != 0;
        int abort = (fl & (FWPS_STREAM_FLAG_SEND_ABORT |
                           FWPS_STREAM_FLAG_RECEIVE_ABORT)) != 0;

        if (io->missedBytes != 0)
            res = POOL_KM_FLOW_DROP;    /* bytes went by unseen: give up */
        else if (fl & FWPS_STREAM_FLAG_SEND)
            res = pool_km_flow_on_send(w->flow, sd->dataLength, fin, abort,
                                       wfp_copy, sd);
        else
            res = pool_km_flow_on_recv(w->flow, sd->dataLength, fin, abort,
                                       wfp_copy, sd);
        if (res == POOL_KM_FLOW_DEFER)
            w->defer_flags = fl;
    } else if (wfp_is_preexisting_non_strict(in)) {
        res = POOL_KM_FLOW_PERMIT;
    }

    /* Fail closed, by two branches rather than by a named context. The ALE
     * callout associates (UINT64)(ULONG_PTR)w or nothing at all, so there is
     * no third value to test:
     *
     *   a context          the flow decides (above)
     *   no context, non-   this node's own WSK traffic and its listener ports
     *     strict            pass, because a flow there would recurse
     *   no context, strict nothing above matched: the connection is not POOL,
     *     or it is, and POOL could not be made for it. res is still its
     *     POOL_KM_FLOW_DROP initialiser and the switch's default resets the
     *     connection -- the outcome the old POOL_WFP_REJECT context produced,
     *     reached without a producer for it.
     *
     * RT-K02's mitigation is that default branch, so the scenario's two greps
     * read it here rather than a sentinel: the drop below, and the
     * flow-context test above the PERMIT case. */

    switch (res) {
    case POOL_KM_FLOW_PERMIT:
        io->countBytesEnforced = sd->dataLength;    /* the whole segment */
        out->actionType = FWP_ACTION_PERMIT;
        if (filter->flags & FWPS_FILTER_FLAG_CLEAR_ACTION_RIGHT)
            out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        break;
    case POOL_KM_FLOW_ABSORB:
        io->countBytesEnforced = sd->dataLength;
        out->actionType = FWP_ACTION_BLOCK;
        out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        break;
    case POOL_KM_FLOW_DEFER:
        io->streamAction = FWPS_STREAM_ACTION_DEFER;
        out->actionType = FWP_ACTION_NONE;
        break;
    default:
        /* a stream action goes with FWP_ACTION_NONE */
        io->streamAction = FWPS_STREAM_ACTION_DROP_CONNECTION;
        out->actionType = FWP_ACTION_NONE;
        out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        break;
    }
}

static void NTAPI wfp_flow_delete(UINT16 layer_id, UINT32 callout_id,
                                  UINT64 flow_ctx)
{
    struct pool_wfp_flow *w;
    KIRQL irql;

    UNREFERENCED_PARAMETER(layer_id);
    UNREFERENCED_PARAMETER(callout_id);
    if (flow_ctx == 0)                  /* no context was ever associated */
        return;
    w = (struct pool_wfp_flow *)(ULONG_PTR)flow_ctx;
    if (InterlockedExchange(&w->associated, 0) == 0)
        return;
    if (InterlockedCompareExchange(&w->work_queued, 2, 0) == 0 && w->work) {
        IoFreeWorkItem(w->work);
        w->work = NULL;
    }
    KeAcquireSpinLock(&g_wfp.list_lock, &irql);
    RemoveEntryList(&w->link);
    InitializeListHead(&w->link);
    KeReleaseSpinLock(&g_wfp.list_lock, irql);
    pool_km_flow_on_delete(w->flow);    /* may free w */
}

static NTSTATUS NTAPI wfp_notify(FWPS_CALLOUT_NOTIFY_TYPE type,
                                 const GUID *filter_key, FWPS_FILTER1 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(filter_key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

/* ---- management objects (cfg_lock held, PASSIVE_LEVEL) ---- */

static const GUID *wfp_layer_key(int i)
{
    switch (i) {
    case 0:  return &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4;
    case 1:  return &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6;
    case 2:  return &FWPM_LAYER_STREAM_V4;
    default: return &FWPM_LAYER_STREAM_V6;
    }
}

static const GUID *wfp_callout_key(int i)
{
    switch (i) {
    case 0:  return &POOL_WFP_EST_V4;
    case 1:  return &POOL_WFP_EST_V6;
    case 2:  return &POOL_WFP_STREAM_V4;
    default: return &POOL_WFP_STREAM_V6;
    }
}

static NTSTATUS wfp_add_filters(void)
{
    FWPM_FILTER_CONDITION0 cond[2 + POOL_INTERCEPT_MAX_PORTS];
    FWPM_FILTER0 flt;
    NTSTATUS st;
    uint32_t p;
    int i;

    for (i = 0; i < POOL_WFP_NCALLOUTS; i++) {
        UINT32 n = 0;

        RtlZeroMemory(cond, sizeof(cond));
        if (g_wfp.enabled == POOL_INTERCEPT_ANY_PORT) {
            if (i < 2) {
                /* outbound and inbound TCP on any port */
                cond[n].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                cond[n].matchType = FWP_MATCH_EQUAL;
                cond[n].conditionValue.type = FWP_UINT8;
                cond[n].conditionValue.uint8 = IPPROTO_TCP;
                n++;
            }
        } else {
            if (i < 2) {
                /* outbound TCP connections only */
                cond[n].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                cond[n].matchType = FWP_MATCH_EQUAL;
                cond[n].conditionValue.type = FWP_UINT8;
                cond[n].conditionValue.uint8 = IPPROTO_TCP;
                n++;
                cond[n].fieldKey = FWPM_CONDITION_DIRECTION;
                cond[n].matchType = FWP_MATCH_EQUAL;
                cond[n].conditionValue.type = FWP_UINT32;
                cond[n].conditionValue.uint32 = FWP_DIRECTION_OUTBOUND;
                n++;
            }
            /* same field more than once: any of these ports */
            for (p = 0; p < g_wfp.port_count; p++) {
                cond[n].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                cond[n].matchType = FWP_MATCH_EQUAL;
                cond[n].conditionValue.type = FWP_UINT16;
                cond[n].conditionValue.uint16 = g_wfp.ports[p];
                n++;
            }
        }

        RtlZeroMemory(&flt, sizeof(flt));
        flt.layerKey = *wfp_layer_key(i);
        flt.subLayerKey = POOL_WFP_SUBLAYER;
        flt.weight.type = FWP_EMPTY;
        flt.displayData.name = (wchar_t *)(i < 2 ? L"POOL connections"
                                                 : L"POOL stream");
        flt.action.type = i < 2 ? FWP_ACTION_CALLOUT_INSPECTION
                                : FWP_ACTION_CALLOUT_TERMINATING;
        flt.action.calloutKey = *wfp_callout_key(i);
        flt.numFilterConditions = n;
        flt.filterCondition = n ? cond : NULL;
        st = FwpmFilterAdd0(g_wfp.engine, &flt, NULL, &g_wfp.filter_id[i]);
        if (!NT_SUCCESS(st))
            return st;
    }
    g_wfp.filters_in = TRUE;
    return STATUS_SUCCESS;
}

static NTSTATUS wfp_del_filters(void)
{
    NTSTATUS st;
    int i;

    if (!g_wfp.filters_in)
        return STATUS_SUCCESS;
    for (i = 0; i < POOL_WFP_NCALLOUTS; i++) {
        st = FwpmFilterDeleteById0(g_wfp.engine, g_wfp.filter_id[i]);
        if (!NT_SUCCESS(st))
            return st;
    }
    g_wfp.filters_in = FALSE;
    return STATUS_SUCCESS;
}

static NTSTATUS wfp_add_objects(void)
{
    FWPM_SESSION0 session;
    FWPM_SUBLAYER0 sl;
    FWPM_CALLOUT0 co;
    NTSTATUS st;
    int i;

    if (g_wfp.engine)
        return STATUS_SUCCESS;
    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    st = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_wfp.engine);
    if (!NT_SUCCESS(st)) {
        g_wfp.engine = NULL;
        return st;
    }
    st = FwpmTransactionBegin0(g_wfp.engine, 0);
    if (!NT_SUCCESS(st))
        goto fail;

    RtlZeroMemory(&sl, sizeof(sl));
    sl.subLayerKey = POOL_WFP_SUBLAYER;
    sl.displayData.name = (wchar_t *)L"POOL";
    sl.displayData.description = (wchar_t *)L"POOL protocol on TCP connections to POOL ports";
    sl.weight = 0xFFFF;                 /* first: nothing sees the bytes before us */
    st = FwpmSubLayerAdd0(g_wfp.engine, &sl, NULL);
    if (!NT_SUCCESS(st))
        goto abort;

    for (i = 0; i < POOL_WFP_NCALLOUTS; i++) {
        RtlZeroMemory(&co, sizeof(co));
        co.calloutKey = *wfp_callout_key(i);
        co.displayData.name = (wchar_t *)L"POOL";
        co.applicableLayer = *wfp_layer_key(i);
        st = FwpmCalloutAdd0(g_wfp.engine, &co, NULL, NULL);
        if (!NT_SUCCESS(st))
            goto abort;
    }
    g_wfp.filters_in = FALSE;
    if (g_wfp.enabled) {
        st = wfp_add_filters();
        if (!NT_SUCCESS(st))
            goto abort;
    }
    st = FwpmTransactionCommit0(g_wfp.engine);
    if (!NT_SUCCESS(st))
        goto fail;
    return STATUS_SUCCESS;

abort:
    (void)FwpmTransactionAbort0(g_wfp.engine);
fail:
    g_wfp.filters_in = FALSE;
    (void)FwpmEngineClose0(g_wfp.engine);
    g_wfp.engine = NULL;
    return st;
}

static void wfp_close_engine(void)
{
    if (g_wfp.engine) {
        (void)FwpmEngineClose0(g_wfp.engine);   /* dynamic: objects go too */
        g_wfp.engine = NULL;
    }
    g_wfp.filters_in = FALSE;
}

/* ---- flows ---- */

/* PASSIVE_LEVEL: resets every connection carrying POOL (pass-through flows
 * stay); with remove, also takes every flow context off its connection */
static void wfp_sweep(BOOLEAN remove, const char *why)
{
    struct pool_wfp_flow **snap = NULL;
    ULONG n = 0, i;
    PLIST_ENTRY e;
    KIRQL irql;

    /* Two walks of the list, so the first one's count is stale by the time the
     * second runs, and it was padded by 16 to cover that. This list is not
     * bounded by POOL_KM_MAX_FLOWS: every intercepted connection's flow joins
     * it, and that cap is on the thread table in pool_km_flow.c, not here. The
     * pad is therefore not a bound, it is a guess -- and a 17th arrival between
     * the two walks was dropped, which on the remove = FALSE path means a flow
     * that is never reset at all (its context stays associated, so a later sweep
     * sees it, but this one did not).
     *
     * One walk, sized to the list at the moment it is taken. Nothing can join
     * between the count and the copy, because both hold list_lock; a flow
     * arriving after the lock is released is on the list for the next sweep,
     * which is this function's own contract -- it resets what it found, and
     * pool_km_wfp_cleanup() re-runs it after the filters go. */
    KeAcquireSpinLock(&g_wfp.list_lock, &irql);
    for (e = g_wfp.flows.Flink; e != &g_wfp.flows; e = e->Flink)
        n++;
    if (n == 0) {
        KeReleaseSpinLock(&g_wfp.list_lock, irql);
        return;
    }
    snap = (struct pool_wfp_flow **)pool_km_zalloc(n * sizeof(*snap));
    if (!snap) {
        KeReleaseSpinLock(&g_wfp.list_lock, irql);
        return;
    }
    n = 0;
    for (e = g_wfp.flows.Flink; e != &g_wfp.flows; e = e->Flink) {
        struct pool_wfp_flow *w = CONTAINING_RECORD(e, struct pool_wfp_flow, link);
        pool_km_flow_addref(w->flow);   /* keeps w (inside the flow) too */
        snap[n++] = w;
    }
    KeReleaseSpinLock(&g_wfp.list_lock, irql);

    for (i = 0; i < n; i++) {
        struct pool_wfp_flow *w = snap[i];
        POOL_KM_FLOW *f = w->flow;

        if (pool_km_flow_is_pool(f))
            pool_km_flow_reset(f, why);
        if (remove && InterlockedCompareExchange(&w->associated, 0, 0) != 0)
            (void)FwpsFlowRemoveContext0(w->flow_id, w->stream_layer,
                                         w->stream_callout);
        pool_km_flow_release(f);
    }
    pool_km_free(snap);
}

static void wfp_sleep_ms(uint32_t ms)
{
    LARGE_INTEGER t;

    t.QuadPart = -(LONGLONG)ms * 10000LL;
    (void)KeDelayExecutionThread(KernelMode, FALSE, &t);
}

/* ---- the filtering engine (BFE) coming and going ---- */

static VOID wfp_bfe_work(PDEVICE_OBJECT dev, PVOID ctx)
{
    NTSTATUS st;

    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(ctx);
    pool_km_mutex_lock(&g_wfp.cfg_lock);
    if (InterlockedCompareExchange(&g_wfp.unloading, 0, 0) == 0) {
        if (InterlockedCompareExchange(&g_wfp.bfe_state, 0, 0) == FWPM_SERVICE_RUNNING) {
            st = wfp_add_objects();
            g_wfp.last_error = NT_SUCCESS(st) ? 0 : (int32_t)st;
            InterlockedExchange(&g_wfp.state, NT_SUCCESS(st) ? POOL_WFP_ACTIVE
                                                             : POOL_WFP_FAILED);
            if (!NT_SUCCESS(st))
                pool_km_journal_add(POOL_JOURNAL_ERROR,
                                    "intercept: could not add WFP filters");
        } else {
            wfp_close_engine();
            InterlockedExchange(&g_wfp.state, POOL_WFP_WAIT_BFE);
        }
    }
    pool_km_mutex_unlock(&g_wfp.cfg_lock);
    InterlockedExchange(&g_wfp.bfe_work_queued, 0);
}

static void NTAPI wfp_bfe_change(void *ctx, FWPM_SERVICE_STATE st)
{
    UNREFERENCED_PARAMETER(ctx);
    if (st != FWPM_SERVICE_RUNNING && st != FWPM_SERVICE_STOP_PENDING)
        return;
    InterlockedExchange(&g_wfp.bfe_state, (LONG)st);
    if (InterlockedCompareExchange(&g_wfp.unloading, 0, 0) == 0 &&
        g_wfp.bfe_work &&
        InterlockedCompareExchange(&g_wfp.bfe_work_queued, 1, 0) == 0)
        IoQueueWorkItem(g_wfp.bfe_work, wfp_bfe_work, DelayedWorkQueue, NULL);
}

/* ---- init / cleanup ---- */

static NTSTATUS wfp_register(void)
{
    FWPS_CALLOUT1 c;
    NTSTATUS st;
    int i;

    for (i = 0; i < POOL_WFP_NCALLOUTS; i++) {
        RtlZeroMemory(&c, sizeof(c));
        c.calloutKey = *wfp_callout_key(i);
        c.classifyFn = i < 2 ? wfp_flow_established : wfp_stream_classify;
        c.notifyFn = wfp_notify;
        c.flowDeleteFn = i < 2 ? NULL : wfp_flow_delete;
        st = FwpsCalloutRegister1(g_wfp.dev, &c, &g_wfp.callout_id[i]);
        if (!NT_SUCCESS(st))
            return st;
        g_wfp.registered[i] = TRUE;
    }
    return STATUS_SUCCESS;
}

static void wfp_unregister(void)
{
    int i, tries;

    for (i = 0; i < POOL_WFP_NCALLOUTS; i++) {
        if (!g_wfp.registered[i])
            continue;
        /* busy while a flow still has our context: wait for flow deletes */
        for (tries = 0; tries < 100; tries++) {
            if (FwpsCalloutUnregisterById0(g_wfp.callout_id[i]) != STATUS_DEVICE_BUSY)
                break;
            wfp_sleep_ms(20);
        }
        g_wfp.registered[i] = FALSE;
        /* Ten attempts of 20 ms is two seconds, and after that the callout is
         * still registered: WFP refused because a flow still holds our context,
         * and two lines from now pool_km_wfp_cleanup() frees the NDIS object the
         * callout was registered against. That is the give-up this records --
         * without an entry the driver simply stops intercepting and nothing says
         * so, which is the same blind spot the bounded waits have.
         *
         * registered[i] is set FALSE either way, and that is deliberate rather
         * than an oversight. The field has exactly one reader -- the continue
         * test above, in this same loop -- and wfp_unregister has exactly one
         * caller, pool_km_wfp_cleanup(), which returns early once g_wfp.inited is
         * FALSE and clears it on the way out. So the value this writes is never
         * read again, and writing TRUE instead would only suggest a retry that
         * nothing performs. It is left FALSE because "do not try to unregister
         * this again" is the true statement about a give-up. */
        if (tries >= 100) {
            /* Named by role rather than by id alone: the id is WFP's own
             * allocation and means nothing to whoever reads the journal, while
             * "stream v6" says which of the four stopped working. i maps to the
             * same roles wfp_callout_key() does. */
            static const char *const names[POOL_WFP_NCALLOUTS] = {
                "est v4", "est v6", "stream v4", "stream v6"
            };
            char detail[128];
            size_t at = 0;

            at = wfp_append_str(detail, sizeof(detail), 0, "intercept: ");
            at = wfp_append_str(detail, sizeof(detail), at, names[i]);
            at = wfp_append_str(detail, sizeof(detail), at,
                                " callout still registered after 2 s");
            pool_km_journal_add(POOL_JOURNAL_ERROR, detail);
        }
    }
}

/* Journal the list that was read, not merely that one was.
 *
 * T5/T7: the journal is the only external record of what the driver believes
 * it is doing, and RT-K02's whole impact is a driver reporting itself
 * intercepting while its filter matches a port nobody chose. The ioctl's
 * "intercept: ports set" has the same blind spot one level down -- it says a
 * list arrived without saying which. This is the registry path's answer to it,
 * and it is the only place a configured list is written anywhere.
 *
 * `dropped` is appended rather than journalled on its own: a list that does
 * not fit is still the list in force, and a second entry for the tail would
 * read as a second configuration.
 */
static size_t wfp_append_str(char *dst, size_t cap, size_t at, const char *s)
{
    while (*s && at + 1 < cap)
        dst[at++] = *s++;
    if (cap > 0)
        dst[at] = '\0';
    return at;
}

static size_t wfp_append_u32(char *dst, size_t cap, size_t at, uint32_t v)
{
    char rev[12];
    size_t n = 0;

    do {
        rev[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0 && n < sizeof(rev));
    while (n > 0 && at + 1 < cap)
        dst[at++] = rev[--n];
    if (cap > 0)
        dst[at] = '\0';
    return at;
}

static void wfp_journal_ports(const uint16_t *ports, uint32_t n,
                              uint32_t dropped)
{
    /* 16 ports of at most 5 digits and 15 commas cannot exceed this, so the
     * list itself is never truncated; the room after it is the dropped note. */
    char list[112];
    char detail[192];
    size_t at = 0;
    uint32_t i;

    list[0] = '\0';
    for (i = 0; i < n; i++) {
        if (i > 0) {
            if (at + 1 >= sizeof(list))
                break;
            list[at++] = ',';
            list[at] = '\0';
        }
        at = wfp_append_u32(list, sizeof(list), at, (uint32_t)ports[i]);
    }

    detail[0] = '\0';
    at = wfp_append_str(detail, sizeof(detail), 0,
                        "intercept: registry ports = ");
    at = wfp_append_str(detail, sizeof(detail), at, list);
    if (dropped > 0) {
        at = wfp_append_str(detail, sizeof(detail), at, " (");
        at = wfp_append_u32(detail, sizeof(detail), at, dropped);
        (void)wfp_append_str(detail, sizeof(detail), at, " dropped)");
    }

    pool_km_journal_add(POOL_JOURNAL_CONFIG, detail);
}

/*
 * The bounded waits, and what each one costs when it expires.
 *
 * Every wait in pool_km_wfp_cleanup() is a loop of at most 250 wfp_sleep_ms(20)
 * calls -- five seconds -- and each one expired silently: it fell out of the
 * loop and the driver went on to free the thing it had been waiting for. Those
 * are the three places a teardown can lose work without a word, and they are
 * journalled from there. The reason is the same as wfp_journal_ports': the
 * journal is the only external record of what the driver believes it did, and
 * "the driver stopped" is not a record of a wait that ran out with POOL still
 * on the wire.
 *
 * The expiry counts are read once, after the loop, not per iteration: they are
 * diagnostics, and a loop that exited early must not journal at all. Nothing
 * here journals a wait that finished in time, for the reason wfp_read_ports()
 * journals neither a missing nor an empty Ports value.
 */
static void wfp_journal_timeout(const char *what, uint32_t left)
{
    char detail[128];
    size_t at = 0;

    at = wfp_append_str(detail, sizeof(detail), 0, what);
    at = wfp_append_str(detail, sizeof(detail), at, " still outstanding after 5 s (");
    at = wfp_append_u32(detail, sizeof(detail), at, left);
    at = wfp_append_str(detail, sizeof(detail), at, ")");

    pool_km_journal_add(POOL_JOURNAL_ERROR, detail);
}

/* PASSIVE_LEVEL: read the interception ports from the service's Parameters key.
 *
 * Runs before wfp_add_objects(), which is the only thing that consumes the
 * list, and before the BFE notification can fire -- so a configured port is
 * never missed by a filter added later.
 *
 * Silence and a reason are different answers. No key and no value are the
 * stock install, which behaves exactly as it always has and must not journal
 * on every load; an empty value is likewise not a misconfiguration. Everything
 * else that costs a configured list says why, because a list that vanished
 * without a word is the RT-K02 impact again by another route.
 *
 * The value replaces the default list rather than adding to it, as
 * IOCTL_POOL_INTERCEPT's SET does: a site that wants 80 and 9253 lists both.
 */
static void wfp_read_ports(void)
{
    UNICODE_STRING key_name, value_name;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    KEY_VALUE_PARTIAL_INFORMATION *pv = NULL;
    struct pool_wfp_ports_result parsed;
    uint32_t len = 0;
    uint32_t buf_len;
    NTSTATUS st;

    g_wfp.port_count = 1;
    g_wfp.ports[0] = POOL_WFP_DEFAULT_PORT;

    RtlInitUnicodeString(&key_name, POOL_WFP_PORTS_KEY);
    RtlInitUnicodeString(&value_name, POOL_WFP_PORTS_VALUE);
    InitializeObjectAttributes(&oa, &key_name, OBJ_KERNEL_HANDLE, NULL, NULL);

    st = ZwOpenKey(&key, KEY_READ, &oa);
    if (!NT_SUCCESS(st))
        goto done;                   /* no Parameters key: nothing configured */

    /* One call for the length, one for the value: the size is not known up
     * front and a REG_MULTI_SZ can be arbitrarily long.
     *
     * The sizing call never succeeds. Given no buffer, a value that exists
     * answers STATUS_BUFFER_TOO_SMALL (STATUS_BUFFER_OVERFLOW once the buffer
     * holds the header) and sets len: those two are the "it is there, and
     * this long" answer. Tested with NT_SUCCESS they read as "no value", so a
     * Ports list an admin set was never read -- the host intercepted the
     * default port alone, and the journal stayed as quiet as for an install
     * that never wrote the value. Anything else, not-found included, leaves
     * the default standing. */
    st = ZwQueryValueKey(key, &value_name, KeyValuePartialInformation,
                         NULL, 0, &len);
    if (st != STATUS_BUFFER_TOO_SMALL && st != STATUS_BUFFER_OVERFLOW)
        goto done;                   /* no Ports value: the default stands */
    if (len == 0)
        goto done;                   /* an empty value: the default stands */
    if (len > (16u * 1024u)) {
        pool_km_journal_add(POOL_JOURNAL_CONFIG,
                            "intercept: Ports value too large");
        goto done;
    }

    pv = (KEY_VALUE_PARTIAL_INFORMATION *)pool_km_zalloc(len);
    if (!pv) {
        pool_km_journal_add(POOL_JOURNAL_CONFIG,
                            "intercept: Ports out of memory");
        goto done;
    }

    /*
     * The second call can still fail -- the value grew between the two -- and
     * that is a different reason from the value never having been readable.
     *
     * The failure must SKIP the parse, not merely journal: on a failed
     * ZwQueryValueKey nothing guarantees pv->Type or pv->DataLength were
     * written, so falling into the checks below would read whatever the
     * (zeroed) buffer holds as a MULTI_SZ image and hand pool_wfp_ports_parse
     * a char count that never described the bytes in it -- an out-of-bounds
     * read of the allocation at DriverEntry, on a value an admin (or a race
     * with the value growing) can arrange. The default port list stands.
     *
     * And a successful read is not enough either: DataLength is the value's
     * own length claim, so it is re-checked against the room the allocation
     * has for it and against whole-WCHAR alignment before the parse. The room
     * is buf_len less the header in front of Data: the parse reads from
     * pv->Data, so a bound of buf_len itself let a DataLength up to
     * FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) bytes too large
     * through, and the parse read that far past the allocation. An odd
     * DataLength floors to chars and drops the last byte silently. Both are
     * refused with the default list standing, which is the fail-closed
     * direction for an interception port list. (len is the call's result
     * length from here on, so the allocation's size is kept apart.)
     */
    buf_len = len;
    st = ZwQueryValueKey(key, &value_name, KeyValuePartialInformation,
                         pv, buf_len, &len);
    if (!NT_SUCCESS(st)) {
        pool_km_journal_add(POOL_JOURNAL_CONFIG,
                            "intercept: Ports could not be read");
    } else if (pv->Type != REG_MULTI_SZ) {
        pool_km_journal_add(POOL_JOURNAL_CONFIG,
                            "intercept: Ports is not REG_MULTI_SZ");
    } else if (pv->DataLength < sizeof(WCHAR) ||
               (pv->DataLength % sizeof(WCHAR)) != 0 ||
               buf_len < POOL_WFP_KVPI_DATA_OFF ||
               pv->DataLength > buf_len - POOL_WFP_KVPI_DATA_OFF) {
        /* Less than one WCHAR, not a whole number of them, or more than the
         * buffer holds: the image is not a MULTI_SZ the parse may read. */
        pool_km_journal_add(POOL_JOURNAL_CONFIG,
                            "intercept: Ports data length is not usable");
    } else {
        const PWSTR buf = (const PWSTR)pv->Data;
        const uint32_t chars =
            (uint32_t)(pv->DataLength / sizeof(WCHAR));

        /* chars < buf_len / sizeof(WCHAR) <= 8192 here: the first call
         * reported at most 16 KiB and DataLength is bounded by the room after
         * the header, so the parse's bounded loop cannot run away. */

        /* Each entry is a decimal port, and so is a comma-separated run
         * inside one entry: the value is read for the ports in it rather than
         * validated as text, so one typo cannot disable interception on every
         * port. pool_wfp_ports_parse is the same function the unit test runs. */
        parsed = pool_wfp_ports_parse((const uint16_t *)buf, chars,
                                      g_wfp.ports, POOL_INTERCEPT_MAX_PORTS);
        if (parsed.count > 0) {
            g_wfp.port_count = parsed.count;
            wfp_journal_ports(g_wfp.ports, parsed.count, parsed.dropped);
        } else {
            pool_km_journal_add(POOL_JOURNAL_CONFIG,
                                "intercept: Ports holds no usable port");
        }
    }
    /* The old silent "a REG_MULTI_SZ that holds nothing" branch is gone: a
     * value that short is now the DataLength branch above, which says so. */

    pool_km_free(pv);

done:
    if (key)                         /* the failed ZwOpenKey comes here too */
        ZwClose(key);
}

static void wfp_read_any_port(void)
{
    UNICODE_STRING key_name, value_name;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    KEY_VALUE_PARTIAL_INFORMATION *pv = NULL;
    uint32_t len = 0;
    NTSTATUS st;

    g_wfp.any_port = 1;

    RtlInitUnicodeString(&key_name, POOL_WFP_PORTS_KEY);
    RtlInitUnicodeString(&value_name, POOL_WFP_ANYPORT_VALUE);
    InitializeObjectAttributes(&oa, &key_name, OBJ_KERNEL_HANDLE, NULL, NULL);

    st = ZwOpenKey(&key, KEY_READ, &oa);
    if (!NT_SUCCESS(st))
        return;

    /* As in wfp_read_ports: a value that exists answers the sizing call with
     * STATUS_BUFFER_TOO_SMALL or STATUS_BUFFER_OVERFLOW, never success, so
     * NT_SUCCESS here ignored the value and any-port stayed on whatever
     * AnyPort said. */
    st = ZwQueryValueKey(key, &value_name, KeyValuePartialInformation,
                         NULL, 0, &len);
    if ((st != STATUS_BUFFER_TOO_SMALL && st != STATUS_BUFFER_OVERFLOW) ||
        len == 0 || len > 4096u)
        goto done;

    pv = (KEY_VALUE_PARTIAL_INFORMATION *)pool_km_zalloc(len);
    if (!pv)
        goto done;

    st = ZwQueryValueKey(key, &value_name, KeyValuePartialInformation,
                         pv, len, &len);
    if (NT_SUCCESS(st)) {
        if (pv->Type != REG_DWORD || pv->DataLength != sizeof(uint32_t)) {
            pool_km_journal_add(POOL_JOURNAL_CONFIG,
                                "intercept: AnyPort is not REG_DWORD");
        } else {
            uint32_t val = 0;
            memcpy(&val, pv->Data, sizeof(val));
            g_wfp.any_port = val ? 1u : 0u;
            pool_km_journal_add(POOL_JOURNAL_CONFIG,
                                g_wfp.any_port ? "intercept: any-port = on"
                                               : "intercept: any-port = off");
        }
    }
    pool_km_free(pv);

done:
    ZwClose(key);
}

NTSTATUS pool_km_wfp_init(PDRIVER_OBJECT drv, PDEVICE_OBJECT dev)
{
    NET_BUFFER_LIST_POOL_PARAMETERS np;
    NTSTATUS st;

    RtlZeroMemory(&g_wfp, sizeof(g_wfp));
    g_wfp.dev = dev;
    pool_km_mutex_init(&g_wfp.cfg_lock);
    KeInitializeSpinLock(&g_wfp.policy_lock);
    KeInitializeSpinLock(&g_wfp.bypass_lock);
    KeInitializeSpinLock(&g_wfp.list_lock);
    InitializeListHead(&g_wfp.flows);
    wfp_read_ports();
    wfp_read_any_port();
    g_wfp.enabled = g_wfp.any_port ? POOL_INTERCEPT_ANY_PORT
                                   : POOL_INTERCEPT_PORTS_ONLY;
    wfp_sync_policy();
    InterlockedExchange(&g_wfp_bypass_ready, 1);
    g_wfp.inited = TRUE;

    g_wfp.ndis = NdisAllocateGenericObject(drv, POOL_KM_TAG, 0);
    if (!g_wfp.ndis) {
        st = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    RtlZeroMemory(&np, sizeof(np));
    np.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    np.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    np.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    np.fAllocateNetBuffer = TRUE;
    np.PoolTag = POOL_KM_TAG;
    np.DataSize = 0;
    g_wfp.nbl_pool = NdisAllocateNetBufferListPool(g_wfp.ndis, &np);
    if (!g_wfp.nbl_pool) {
        st = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    st = FwpsInjectionHandleCreate0(AF_UNSPEC, FWPS_INJECTION_TYPE_STREAM,
                                    &g_wfp.inj);
    if (!NT_SUCCESS(st)) {
        g_wfp.inj = NULL;
        goto fail;
    }
    st = wfp_register();
    if (!NT_SUCCESS(st))
        goto fail;
    g_wfp.bfe_work = IoAllocateWorkItem(dev);
    if (!g_wfp.bfe_work) {
        st = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }

    pool_km_mutex_lock(&g_wfp.cfg_lock);
    if (FwpmBfeStateGet0() == FWPM_SERVICE_RUNNING) {
        st = wfp_add_objects();
        g_wfp.last_error = NT_SUCCESS(st) ? 0 : (int32_t)st;
        InterlockedExchange(&g_wfp.state, NT_SUCCESS(st) ? POOL_WFP_ACTIVE
                                                         : POOL_WFP_FAILED);
    } else {
        InterlockedExchange(&g_wfp.state, POOL_WFP_WAIT_BFE);
        st = STATUS_SUCCESS;
    }
    pool_km_mutex_unlock(&g_wfp.cfg_lock);
    if (!NT_SUCCESS(FwpmBfeStateSubscribeChanges0(dev, wfp_bfe_change, NULL,
                                                  &g_wfp.bfe_sub)))
        g_wfp.bfe_sub = NULL;
    if (!NT_SUCCESS(st))
        pool_km_journal_add(POOL_JOURNAL_ERROR,
                            "intercept: could not add WFP filters");
    return st;

fail:
    g_wfp.last_error = (int32_t)st;
    InterlockedExchange(&g_wfp.state, POOL_WFP_FAILED);
    pool_km_journal_add(POOL_JOURNAL_ERROR, "intercept: WFP unavailable");
    /* Cleanup on a partially built g_wfp, and it is safe by construction
     * rather than by ordering: every step tests the handle it is about to
     * release; wfp_unregister() skips a callout whose registered[] is FALSE, so
     * a wfp_register() that failed part-way unregisters only what registered;
     * and the three bounded waits find their counters already at zero, because
     * nothing was queued yet. It also means cleanup is the only teardown,
     * reached from here and from PoolDriverUnload -- so a change to it has to
     * stay correct on the half-built path too. */
    pool_km_wfp_cleanup();
    InterlockedExchange(&g_wfp.state, POOL_WFP_FAILED);
    return st;
}

void pool_km_wfp_cleanup(void)
{
    int i;
    PLIST_ENTRY e;
    ULONG left = 0;
    uint32_t inflight = 0;

    if (!g_wfp.inited)
        return;
    InterlockedExchange(&g_wfp.unloading, 1);  /* no new flows */
    if (g_wfp.bfe_sub) {
        (void)FwpmBfeStateUnsubscribeChanges0(g_wfp.bfe_sub);
        g_wfp.bfe_sub = NULL;
    }
    /* flows made just before: let their start work run first (it starts
     * no thread now and resets the connection) */
    for (i = 0; i < 250 &&
         InterlockedCompareExchange(&g_wfp.work_pending, 0, 0) != 0; i++)
        wfp_sleep_ms(20);
    {
        LONG pending = (LONG)InterlockedCompareExchange(&g_wfp.work_pending, 0, 0);
        if (pending != 0)
            wfp_journal_timeout("intercept: start work", (uint32_t)pending);
    }

    /* Reset every connection carrying POOL while the filters still see
     * its bytes, and stop the flow threads; only then remove the filters,
     * so no byte of a POOL connection goes out unprotected. */
    wfp_sweep(FALSE, "driver stopping");
    pool_km_flows_cleanup();

    pool_km_mutex_lock(&g_wfp.cfg_lock);
    wfp_close_engine();
    pool_km_mutex_unlock(&g_wfp.cfg_lock);

    wfp_sweep(TRUE, "driver stopping");
    {
        /* Declared here, not in the loop below: the count-walk after
         * it takes the same lock. It was inside the loop body, where that
         * walk cannot see it -- error C2065, which this file's only build
         * (build-driver.ps1) is the first thing to have ever reported. */
        KIRQL irql;

        for (i = 0; i < 250; i++) {     /* flow deletes, injections: <= 5 s */
            BOOLEAN empty;

            KeAcquireSpinLock(&g_wfp.list_lock, &irql);
            empty = (BOOLEAN)IsListEmpty(&g_wfp.flows);
            KeReleaseSpinLock(&g_wfp.list_lock, irql);
            if (empty && InterlockedCompareExchange(&g_wfp.inflight, 0, 0) == 0)
                break;
            wfp_sleep_ms(20);
        }
        /* Both counts, and the entry only if one is non-zero. A flow left on
         * the list with nothing in flight is a different teardown from one
         * whose injection has not completed, so an entry naming only one of
         * them would name the wrong half. */
        KeAcquireSpinLock(&g_wfp.list_lock, &irql);
        for (e = g_wfp.flows.Flink; e != &g_wfp.flows; e = e->Flink)
            left++;
        KeReleaseSpinLock(&g_wfp.list_lock, irql);
        inflight = (uint32_t)InterlockedCompareExchange(&g_wfp.inflight, 0, 0);
        if (left != 0 || inflight != 0) {
            char detail[128];
            size_t at = 0;

            at = wfp_append_str(detail, sizeof(detail), 0,
                                "intercept: flows not drained after 5 s (");
            at = wfp_append_u32(detail, sizeof(detail), at, left);
            at = wfp_append_str(detail, sizeof(detail), at, " on the list, ");
            at = wfp_append_u32(detail, sizeof(detail), at, inflight);
            at = wfp_append_str(detail, sizeof(detail), at, " injecting)");
            pool_km_journal_add(POOL_JOURNAL_ERROR, detail);
        }
    }
    if (g_wfp.inj) {
        (void)FwpsInjectionHandleDestroy0(g_wfp.inj);
        g_wfp.inj = NULL;
    }
    wfp_unregister();
    for (i = 0; i < 250 &&
         InterlockedCompareExchange(&g_wfp.bfe_work_queued, 0, 0) != 0; i++)
        wfp_sleep_ms(20);
    if (InterlockedCompareExchange(&g_wfp.bfe_work_queued, 0, 0) != 0)
        pool_km_journal_add(POOL_JOURNAL_ERROR,
                            "intercept: BFE work still queued after 5 s");
    if (g_wfp.bfe_work) {
        IoFreeWorkItem(g_wfp.bfe_work);
        g_wfp.bfe_work = NULL;
    }
    if (g_wfp.nbl_pool) {
        NdisFreeNetBufferListPool(g_wfp.nbl_pool);
        g_wfp.nbl_pool = NULL;
    }
    if (g_wfp.ndis) {
        NdisFreeGenericObject((PNDIS_GENERIC_OBJECT)g_wfp.ndis);
        g_wfp.ndis = NULL;
    }
    InterlockedExchange(&g_wfp.state, POOL_WFP_OFF);
    InterlockedExchange(&g_wfp_bypass_ready, 0);
    g_wfp.inited = FALSE;
}

/* ---- IOCTL_POOL_INTERCEPT ---- */

void pool_km_wfp_intercept(struct pool_win_intercept *r)
{
    uint32_t i, j;
    int32_t res = 0;

    if (r->op == POOL_INTERCEPT_SET) {
        if (r->enabled > POOL_INTERCEPT_ANY_PORT || r->port_count == 0 ||
            r->port_count > POOL_INTERCEPT_MAX_PORTS) {
            res = POOL_WIN_ERR_INVAL;
        } else {
            for (i = 0; i < r->port_count && res == 0; i++) {
                if (r->ports[i] == 0)
                    res = POOL_WIN_ERR_INVAL;
                for (j = 0; j < i; j++)
                    if (r->ports[j] == r->ports[i])
                        res = POOL_WIN_ERR_INVAL;
            }
        }
        if (res == 0 && !g_wfp.inited)
            res = POOL_WIN_ERR_IO;
        if (res == 0) {
            uint32_t old_en, old_any, old_n;
            uint16_t old_ports[POOL_INTERCEPT_MAX_PORTS];
            NTSTATUS st = STATUS_SUCCESS;

            pool_km_mutex_lock(&g_wfp.cfg_lock);
            old_en = g_wfp.enabled;
            old_any = g_wfp.any_port;
            old_n = g_wfp.port_count;
            memcpy(old_ports, g_wfp.ports, sizeof(old_ports));

            /* Connections carrying POOL are reset first: a port that loses
             * its filter would otherwise let their bytes out in the clear.
             * New strict connections meanwhile are refused (reset). */
            InterlockedExchange(&g_wfp.reconfig, 1);
            wfp_sweep(FALSE, "interception settings changed");
            pool_km_peer_cache_clear();

            g_wfp.enabled = r->enabled;
            if (r->enabled == POOL_INTERCEPT_ANY_PORT)
                g_wfp.any_port = 1;
            else if (r->enabled == POOL_INTERCEPT_PORTS_ONLY)
                g_wfp.any_port = 0;
            g_wfp.port_count = r->port_count;
            RtlZeroMemory(g_wfp.ports, sizeof(g_wfp.ports));
            memcpy(g_wfp.ports, r->ports, r->port_count * sizeof(uint16_t));
            if (g_wfp.engine) {
                st = FwpmTransactionBegin0(g_wfp.engine, 0);
                if (NT_SUCCESS(st))
                    st = wfp_del_filters();
                if (NT_SUCCESS(st) && g_wfp.enabled)
                    st = wfp_add_filters();
                if (NT_SUCCESS(st))
                    st = FwpmTransactionCommit0(g_wfp.engine);
                else
                    (void)FwpmTransactionAbort0(g_wfp.engine);
                if (!NT_SUCCESS(st)) {
                    /* the transaction left the old filters in place */
                    g_wfp.enabled = old_en;
                    g_wfp.any_port = old_any;
                    g_wfp.port_count = old_n;
                    memcpy(g_wfp.ports, old_ports, sizeof(old_ports));
                    g_wfp.filters_in = old_en ? TRUE : FALSE;
                    g_wfp.last_error = (int32_t)st;
                    res = POOL_WIN_ERR_IO;
                }
            }
            wfp_sync_policy();
            InterlockedExchange(&g_wfp.reconfig, 0);
            pool_km_mutex_unlock(&g_wfp.cfg_lock);
            if (res == 0)
                pool_km_journal_add(POOL_JOURNAL_CONFIG,
                                    g_wfp.enabled == POOL_INTERCEPT_ANY_PORT
                                        ? "intercept: any-port"
                                        : g_wfp.enabled
                                            ? "intercept: ports set"
                                            : "intercept: off");
        }
    } else if (r->op != POOL_INTERCEPT_GET) {
        res = POOL_WIN_ERR_INVAL;
    }

    pool_km_mutex_lock(&g_wfp.cfg_lock);
    r->enabled = g_wfp.enabled;
    r->port_count = g_wfp.port_count;
    memcpy(r->ports, g_wfp.ports, sizeof(r->ports));
    pool_km_mutex_unlock(&g_wfp.cfg_lock);
    r->result = res;
    r->wfp_state = (uint32_t)InterlockedCompareExchange(&g_wfp.state, 0, 0);
    pool_km_flows_stats(&r->flows_active, &r->flows_total, &r->flows_failed);
}
