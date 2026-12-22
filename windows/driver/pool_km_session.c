/*
 * pool_km_session.c - POOL v2 session, handshake & framing engine for pool.sys
 */

#include "pool_km_internal.h"
#include "../pool_win_crypto.h"

#ifndef POOL_KM_USERMODE
#include <ntimage.h>
#include <stdarg.h>
#endif

#define POOL_KM_HS_NSEC         1000000000ULL
#define POOL_KM_HS_TS_WINDOW_NS ((uint64_t)POOL_HS2_TS_WINDOW_SEC * POOL_KM_HS_NSEC)
#define POOL_KM_PKT_BUF_SIZE    (POOL_HEADER_SIZE + POOL_MAX_PAYLOAD + POOL_TAG_SIZE)

POOL_KM_GLOBAL g_pool;

/* ---- Forward declarations ---- */
static VOID pool_km_rx_thread_fn(PVOID ctx);
static VOID pool_km_listen_thread_fn(PVOID ctx);
static VOID pool_km_hs_worker_fn(PVOID ctx);
static VOID pool_km_heartbeat_fn(PVOID ctx);
static int32_t pool_km_send_packet(POOL_KM_SESSION *sess, uint8_t type,
                                   uint16_t flags, uint8_t channel,
                                   const void *payload, uint32_t plen);
static int  pool_km_credit_take(POOL_KM_SESSION *sess, uint8_t ch, uint32_t len);
static void pool_km_credit_used(POOL_KM_SESSION *sess, uint8_t ch, uint32_t len);
static void pool_km_proto_error(POOL_KM_SESSION *sess, uint8_t pkt_type,
                                const char *what);

struct pool_km_hs_keys {
    uint8_t secret[32], seed[32], th0[32], th1[32], th2[32];
    uint8_t es[32], ss[32], ee[32], se[32], k_seal[32];
    uint8_t proof[32], master[32], confirm[32];
    uint8_t e_priv[32], e_pub[32];
    /* v3 only: the ML-KEM-768 shared secret, which joins es/ss/ee/se in
     * pool_hs2_master().  NULL for v2, and the ikm length is what tells the
     * two forms apart.  Mirrors struct pool_hs_keys on Linux. */
    uint8_t kem_ss[POOL_MLKEM768_SSBYTES];
    int     kem_used;
};

struct pool_km_hs_client {
    struct pool_km_hs_keys k;
    struct pool_kel_state st;
    struct pool_hs2_chal ch;
    uint8_t s0[32], addr0[POOL_ADDR_SIZE], cert0[64];
    /* The server's KEM public key, copied out of the first CHALLENGE: rx is
     * reused by later rounds, and those rounds are checked against the
     * first one's the same way s0/cert0 are. */
    uint8_t kem_pk0[POOL_MLKEM768_PKBYTES];
    /* Our ciphertext, sealed to that key. It leaves in the RESPONSE, built
     * after the loop, so it cannot live in rx. */
    uint8_t kem_ct[POOL_MLKEM768_CTBYTES];
    uint64_t sn0;
    uint8_t me_addr[POOL_ADDR_SIZE], me_cert[64];
    uint64_t me_sn;
    uint32_t me_kel_len;
    /* ephemeral clients (spec 5: type-2 address): the per-connection
     * static key C; node clients use the node's certified key instead */
    uint8_t c_priv[32], c_pub[32];
    uint8_t me_kel[POOL_KEL_MAX_LEN];
    uint8_t kel[POOL_KEL_MAX_LEN];
    uint8_t rx[POOL_HS_BUF_SIZE];
    uint8_t tx[POOL_HS_BUF_SIZE];
};

struct pool_km_hs_worker_ctx {
    int slot;
    POOL_KM_SOCKET *sock;
};

static int pool_km_within(uint64_t a, uint64_t b, uint64_t w)
{
    return a > b ? (a - b <= w) : (b - a <= w);
}

int32_t pool_km_spawn_thread(PKSTART_ROUTINE fn, PVOID ctx,
                             PKTHREAD *out_thr)
{
#ifdef POOL_KM_USERMODE
    if (out_thr)
        *out_thr = NULL;
    return pool_um_spawn_thread(fn, ctx, out_thr) == 0 ? 0 : POOL_WIN_ERR_GENERIC;
#else
    HANDLE hThread = NULL;
    NTSTATUS st;

    st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                              fn, ctx);
    if (!NT_SUCCESS(st))
        return POOL_WIN_ERR_GENERIC;

    if (out_thr) {
        st = ObReferenceObjectByHandle(hThread, THREAD_ALL_ACCESS,
                                       *PsThreadType, KernelMode,
                                       (PVOID *)out_thr, NULL);
        if (!NT_SUCCESS(st))
            *out_thr = NULL;
    }
    ZwClose(hThread);
    return 0;
#endif
}

static void pool_km_drain_rx_queue(POOL_KM_SESSION *sess)
{
    KIRQL irql;
    LONG64 freed = 0;

    KeAcquireSpinLock(&sess->rx_lock, &irql);
    while (!IsListEmpty(&sess->rx_queue)) {
        PLIST_ENTRY entry = RemoveHeadList(&sess->rx_queue);
        POOL_KM_RX_ITEM *item = CONTAINING_RECORD(entry, POOL_KM_RX_ITEM, link);
        freed += item->len;
        pool_km_free(item->data);
        pool_km_free(item);
    }
    sess->rx_queue_count = 0;
    sess->rx_queue_bytes = 0;
    KeReleaseSpinLock(&sess->rx_lock, irql);
    if (freed)
        InterlockedExchangeAdd64(&g_pool.rx_mem, -freed);
}

/* ---- RX memory bound (N04 by bytes as well as by count) ---- */

static int pool_km_rx_mem_charge(uint32_t n)
{
    LONG64 now = InterlockedExchangeAdd64(&g_pool.rx_mem, (LONG64)n) + (LONG64)n;
    if (now > POOL_RX_MEM_MAX_BYTES) {
        InterlockedExchangeAdd64(&g_pool.rx_mem, -(LONG64)n);
        return -1;
    }
    return 0;
}

static void pool_km_rx_mem_uncharge(uint32_t n)
{
    if (n)
        InterlockedExchangeAdd64(&g_pool.rx_mem, -(LONG64)n);
}

/* Queues a received message; takes ownership of data (already charged
 * to rx_mem). Returns -1, with the message freed, at the count or byte
 * bound. Grants never reach these bounds (spec 14), so only a fault in
 * this engine's accounting can; the caller ends the session. */
static int pool_km_rx_enqueue(POOL_KM_SESSION *sess, uint8_t channel,
                              uint8_t *data, uint32_t len)
{
    POOL_KM_RX_ITEM *item = (POOL_KM_RX_ITEM *)pool_km_zalloc(sizeof(*item));
    KIRQL irql;

    if (item) {
        item->data = data;
        item->len = len;
        item->channel = channel;
        KeAcquireSpinLock(&sess->rx_lock, &irql);
        if (sess->rx_queue_count < POOL_RX_QUEUE_MAX &&
            sess->rx_queue_bytes + len <= POOL_RX_SESS_MAX_BYTES) {
            InsertTailList(&sess->rx_queue, &item->link);
            sess->rx_queue_count++;
            sess->rx_queue_bytes += len;
            KeSetEvent(&sess->rx_event, IO_NO_INCREMENT, FALSE);
            KeReleaseSpinLock(&sess->rx_lock, irql);
            return 0;
        }
        KeReleaseSpinLock(&sess->rx_lock, irql);
        pool_km_free(item);
    }
    pool_km_free(data);
    pool_km_rx_mem_uncharge(len);
    return -1;
}

/* ---- N02: 64-packet anti-replay window ---- */

/* 0 if seq has not been seen and is inside the window */
static int pool_km_replay_check(const struct pool_km_replay *w, uint64_t seq)
{
    uint64_t d;
    if (!w->seen || seq > w->top)
        return 0;
    d = w->top - seq;
    if (d >= POOL_KM_REPLAY_WINDOW)
        return -1;
    return (w->bitmap & (1ULL << d)) ? -1 : 0;
}

/* records seq; only after the packet has been authenticated */
static void pool_km_replay_commit(struct pool_km_replay *w, uint64_t seq)
{
    if (!w->seen) {
        w->seen = 1;
        w->top = seq;
        w->bitmap = 1;
    } else if (seq > w->top) {
        uint64_t shift = seq - w->top;
        w->bitmap = (shift >= POOL_KM_REPLAY_WINDOW) ? 0 : (w->bitmap << shift);
        w->bitmap |= 1;
        w->top = seq;
    } else {
        w->bitmap |= 1ULL << (w->top - seq);
    }
}

/* ---- P04: fragment reassembly (pool_data.c semantics) ---- */

static void pool_km_frag_free(struct pool_km_frag *f)
{
    if (f->data) {
        pool_km_free(f->data);
        pool_km_rx_mem_uncharge(f->total_len);
    }
    RtlZeroMemory(f, sizeof(*f));
}

static void pool_km_frag_free_all(POOL_KM_SESSION *sess)
{
    int i;
    for (i = 0; i < POOL_KM_FRAG_SLOTS; i++)
        pool_km_frag_free(&sess->frags[i]);
}

/* Drops a message being assembled. Its first fragment counted the whole
 * message against credit (spec 14.1), so that is returned as delivered. */
static void pool_km_frag_drop(POOL_KM_SESSION *sess, struct pool_km_frag *f)
{
    uint8_t ch = f->channel;
    uint32_t total = f->total_len;
    int counted = f->data != NULL;

    pool_km_frag_free(f);
    if (counted) {
        pool_km_proto_error(sess, POOL_PKT_DATA, "fragment dropped");
        pool_km_journal_add(POOL_JOURNAL_ERROR, "frag-drop");
        pool_km_credit_used(sess, ch, total);
    }
}

/*
 * Round-5 H1: fragment COVERAGE tracking (linux/pool_data.c, same design).
 *
 * Completion used to be "LAST_FRAG arrived and received == total_len",
 * where `received` summed every byte of every fragment with no idea which
 * bytes those were. Zero-length fragments and overlapping ones therefore
 * delivered truncated or zero-filled messages -- spec 6 broken by an
 * authenticated peer -- and `received` could wrap its u32 on enough
 * overlaps. Every slot now records which half-open byte ranges actually
 * arrived, as a sorted, merged set of intervals, and a message is complete
 * only when those intervals cover EVERY byte of [0, total_len). LAST_FRAG
 * is still honoured for ordering and timeout, never for completeness.
 *
 * `received` now counts only bytes that were NOT already covered, so it is
 * a true covered count by construction: it can never exceed total_len and
 * can never wrap, and credit can be returned for the part of a fragment
 * that repeated bytes already held.
 *
 * The Windows engine delivers over TCP, where a message's fragments arrive
 * in order, so the "must continue where the last one ended" check is kept:
 * a fragment that does not extend the covered prefix is refused rather than
 * tracked out of order. The coverage set still bounds what a peer can make
 * a slot hold, and the completion check still ignores LAST_FRAG.
 */
static void pool_km_frag_ranges_merge(struct pool_km_frag_range *r,
                                      uint32_t n)
{
    /* Over TCP fragments arrive in order, so the set is small and already
     * near-sorted; insertion sort keeps the no-libc dependency. */
    uint32_t i, j;

    for (i = 1; i < n; i++) {
        struct pool_km_frag_range v = r[i];
        j = i;
        while (j > 0 && (r[j - 1].off > v.off ||
                         (r[j - 1].off == v.off && r[j - 1].len > v.len))) {
            r[j] = r[j - 1];
            j--;
        }
        r[j] = v;
    }
    /* Merge overlapping or adjacent intervals. */
    if (n >= 2) {
        uint32_t out = 1;
        for (i = 1; i < n; i++) {
            uint64_t prev_end = (uint64_t)r[out - 1].off + r[out - 1].len;
            uint64_t this_end = (uint64_t)r[i].off + r[i].len;

            if (r[i].off <= prev_end) {
                if (this_end > prev_end)
                    r[out - 1].len = (uint32_t)(this_end - r[out - 1].off);
            } else {
                r[out++] = r[i];
            }
        }
        n = out;
    }
    /* Keep only the merged count by zeroing the tail (callers read
     * [0, n) only; RtlZeroMemory on the tail is cheap and keeps the
     * structure clean for the next add). */
    for (i = n; i < POOL_KM_FRAG_RANGES_MAX; i++) {
        r[i].off = 0;
        r[i].len = 0;
    }
}

/* 1 when the merged intervals cover every byte of [0, total). */
static int pool_km_frag_ranges_complete(const struct pool_km_frag_range *r,
                                        uint32_t n, uint32_t total)
{
    uint64_t covered = 0;
    uint32_t i;

    for (i = 0; i < n; i++) {
        if (r[i].off > covered)
            return 0;   /* a gap before the first interval or between two */
        covered = (uint64_t)r[i].off + r[i].len;
        if (covered >= total)
            return 1;
    }
    return covered >= total;
}

/* Add [off, off + len) to the set; returns the bytes NOT already covered
 * (0 when the fragment repeated bytes this slot already held). `n` is the
 * current count and is updated in place; the array must have room for n+1. */
static uint32_t pool_km_frag_ranges_add(struct pool_km_frag_range *r,
                                        uint32_t *n, uint32_t off,
                                        uint32_t len)
{
    uint64_t f_off = off, f_end = (uint64_t)off + len;
    uint64_t new_off = f_off, new_end = f_end;
    uint32_t i, w = 0, added = 0;

    /* Every existing interval that touches or overlaps the new one is
     * absorbed; the rest are kept untouched. One pass, in offset order. */
    for (i = 0; i < *n; i++) {
        uint64_t i_off = r[i].off, i_end = (uint64_t)r[i].off + r[i].len;

        if (i_end < new_off || i_off > new_end) {
            if (w != i)
                r[w] = r[i];
            w++;
            continue;
        }
        if (i_off < new_off)
            new_off = i_off;
        if (i_end > new_end)
            new_end = i_end;
    }
    if (new_end > new_off) {
        r[w].off = (uint32_t)new_off;
        r[w].len = (uint32_t)(new_end - new_off);
        w++;
    }
    *n = w;

    /* Bytes this fragment did not already hold: the merged span minus the
     * part the other intervals covered. Recomputed from the merged set so
     * an overlap cannot inflate `added`. */
    for (i = 0; i < *n; i++) {
        uint64_t i_off = r[i].off, i_end = i_off + r[i].len;
        uint64_t lo = i_off > f_off ? i_off : f_off;
        uint64_t hi = i_end < f_end ? i_end : f_end;

        if (hi > lo)
            added += (uint32_t)(hi - lo);
    }
    return added;
}

/*
 * Adds one fragment: 8-byte header {be32 msg_id, be16 offset, be16 total}
 * then data. At most POOL_KM_FRAG_SLOTS messages are assembled at once; an
 * incomplete one is dropped after POOL_FRAG_TIMEOUT_MS, and when all slots
 * are busy the one started longest ago is evicted. Over TCP the fragments
 * of a message arrive in order, so each must extend the covered prefix
 * (no gaps or overlaps to track), and a message is complete only when the
 * covered ranges span every byte of [0, total_len) -- Round-5 H1, below.
 *
 * A message counts against its channel's credit in full when its first
 * fragment arrives (spec 14.1), so its reassembly buffer is memory the
 * receiver already promised.
 *
 * Returns 1 with the message in *out (still charged to rx_mem), 0 when
 * more fragments are needed, -1 when the fragment is refused (the message
 * it belongs to is dropped), -2 when a new message is past its channel's
 * credit (spec 14.5), -3 when there is no memory for it.
 */
static int pool_km_frag_input(POOL_KM_SESSION *sess, uint16_t flags,
                              uint8_t channel, const uint8_t *p, uint32_t plen,
                              uint8_t **out, uint32_t *out_len, uint8_t *out_ch)
{
    struct pool_km_frag *fb = NULL;
    uint64_t now = pool_km_mono_ns();
    uint32_t msg_id, off, total, dlen, added;
    int i, free_slot = -1, lru = -1;

    if (plen <= POOL_KM_FRAG_HDR)
        return -1;
    msg_id = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
             ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    off = ((uint32_t)p[4] << 8) | (uint32_t)p[5];
    total = ((uint32_t)p[6] << 8) | (uint32_t)p[7];
    dlen = plen - POOL_KM_FRAG_HDR;
    /* Round-5 H1: an empty fragment carries no bytes to cover, so it can
     * never advance reassembly -- and with completion gated on LAST_FRAG
     * alone it could deliver a message whose tail was never sent. Refuse
     * it outright rather than count it. */
    if (dlen == 0)
        return -1;
    if (total == 0 || off + dlen > total)
        return -1;

    for (i = 0; i < POOL_KM_FRAG_SLOTS; i++) {
        struct pool_km_frag *f = &sess->frags[i];
        if (f->data && now - f->start_ns > POOL_KM_FRAG_TIMEOUT_NS)
            pool_km_frag_drop(sess, f);
        if (!f->data) {
            if (free_slot < 0)
                free_slot = i;
            continue;
        }
        if (f->msg_id == msg_id) {
            fb = f;
            continue;
        }
        if (lru < 0 || f->start_ns < sess->frags[lru].start_ns)
            lru = i;
    }

    if (!fb) {
        if (off != 0)
            return -1;
        if (free_slot < 0) {
            if (lru < 0)
                return -1;
            pool_km_frag_drop(sess, &sess->frags[lru]);
            free_slot = lru;
        }
        if (pool_km_credit_take(sess, channel, total) != 0)
            return -2;
        if (pool_km_rx_mem_charge(total) != 0) {
            pool_km_credit_used(sess, channel, total);
            return -3;
        }
        fb = &sess->frags[free_slot];
        fb->data = (uint8_t *)pool_km_alloc(total);
        if (!fb->data) {
            pool_km_rx_mem_uncharge(total);
            pool_km_credit_used(sess, channel, total);
            return -3;
        }
        fb->msg_id = msg_id;
        fb->total_len = total;
        fb->received = 0;
        fb->nranges = 0;
        fb->start_ns = now;
        fb->channel = channel;
    } else if (fb->total_len != total || fb->channel != channel) {
        /* Round-5: the slot matched on msg_id alone. A reused id (the
         * sender's counter wraps at 2^32) would otherwise re-charge the
         * channel's credit for a message already resident, and the old
         * per-fragment checks would have compared a new total_len against
         * the buffer allocated for the old one. */
        pool_km_frag_drop(sess, fb);
        return -1;
    }

    /* Over TCP the fragments of a message arrive in order: each must
     * extend the covered prefix. A fragment that does not is refused (the
     * message it belongs to is dropped), as before. */
    if (off != fb->received) {
        pool_km_frag_drop(sess, fb);
        return -1;
    }
    memcpy(fb->data + off, p + POOL_KM_FRAG_HDR, dlen);

    if (fb->nranges >= POOL_KM_FRAG_RANGES_MAX) {
        /* Round-5: the coverage set is full. Over TCP this cannot happen
         * for an in-order message (one range per fragment, merged), so a
         * full set means a peer is spraying overlapping ranges; drop. */
        pool_km_frag_drop(sess, fb);
        return -1;
    }
    added = pool_km_frag_ranges_add(fb->ranges, &fb->nranges, off, dlen);
    pool_km_frag_ranges_merge(fb->ranges, fb->nranges);
    fb->received += added;
    /* The invariant the old code could not keep: covered bytes never pass
     * the message's own length, so `received` cannot wrap and a peer
     * cannot satisfy an early completion by repeating a range. */
    if (fb->received > fb->total_len)
        fb->received = fb->total_len;

    /* Round-5 H1: completion is COVERAGE, not the LAST_FRAG flag. Every
     * byte of [0, total_len) must have arrived; a peer that sends a
     * LAST_FRAG over a message it has only partly delivered gets nothing
     * until the rest shows up (or the timeout sweep drops it). LAST_FRAG
     * is still honoured for ordering and timeout, never for completeness. */
    if (pool_km_frag_ranges_complete(fb->ranges, fb->nranges,
                                     fb->total_len)) {
        *out = fb->data;
        *out_len = fb->total_len;
        *out_ch = fb->channel;
        fb->data = NULL;            /* the caller owns it, and its charge */
        RtlZeroMemory(fb, sizeof(*fb));
        return 1;
    }

    /* LAST_FRAG on a partly-covered message is a protocol error (the peer
     * claims to have sent everything it has not): drop, as before. */
    if (flags & POOL_FLAG_LAST_FRAG) {
        pool_km_frag_drop(sess, fb);
        return -1;
    }

    /* Spec 14.1: the message was counted in full on its first fragment.
     * A fragment that added no new bytes is a repeat, not a delivery, so
     * hand back only the credit for what it did not cover. */
    if (added < dlen)
        pool_km_credit_used(sess, channel, dlen - added);
    return 0;
}

/* ---- Alerts and notices ----
 * pool.sys: DbgPrintEx, alerts at the error level (always printed) and
 * notices at the info level. pool_service.exe: debugger output and stderr.
 */

void pool_km_alert(const char *msg)
{
#ifdef POOL_KM_USERMODE
    char buf[256];

    snprintf(buf, sizeof(buf), "POOL: ALERT: %s\n", msg ? msg : "");
    OutputDebugStringA(buf);
    fputs(buf, stderr);
#else
    DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL, "POOL: ALERT: %s\n",
               msg ? msg : "");
#endif
}

static void pool_km_notice(const char *fmt, ...)
{
    va_list ap;
#ifdef POOL_KM_USERMODE
    char buf[256];

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    OutputDebugStringA(buf);
    fputs(buf, stderr);
#else
    va_start(ap, fmt);
    vDbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, fmt, ap);
    va_end(ap);
#endif
}

/* ---- Change journal (T5, T7; linux/pool_journal.c) ----
 * Bounded and append-only: when it is full the oldest entry goes. As on
 * Linux each entry's hash is SHA-256(previous hash || timestamp (8, LE) ||
 * type (2, LE) || detail), so the newest hash commits to the whole history.
 * Its first 8 bytes go to peers in every heartbeat (journal_head), and the
 * whole of it to the log every minute.
 */

void pool_km_journal_add(uint16_t change_type, const char *detail)
{
    struct pool_km_journal_entry *e;
    struct pool_iov v[4];
    uint8_t ts_le[8], type_le[2];
    size_t dlen = detail ? strlen(detail) : 0;
    int b, n = 0;

    if (!g_pool.journal)
        return;                 /* not set up yet, or already torn down */
    pool_km_mutex_lock(&g_pool.journal_lock);
    if (!g_pool.journal)
        goto out;

    e = &g_pool.journal[g_pool.journal_next];
    e->timestamp = pool_km_unix_ns();
    e->change_type = change_type;
    e->detail_length = (uint16_t)(dlen > 0xFFFF ? 0xFFFF : dlen);
    for (b = 0; b < 8; b++)
        ts_le[b] = (uint8_t)(e->timestamp >> (8 * b));
    type_le[0] = (uint8_t)change_type;
    type_le[1] = (uint8_t)(change_type >> 8);

    if (g_pool.journal_total > 0) {
        v[n].base = g_pool.journal_head;
        v[n].len = 32;
        n++;
    }
    v[n].base = ts_le;
    v[n].len = sizeof(ts_le);
    n++;
    v[n].base = type_le;
    v[n].len = sizeof(type_le);
    n++;
    if (dlen > 0) {
        v[n].base = detail;
        v[n].len = e->detail_length;
        n++;
    }
    if (pool_win_sha256_iov(v, n, e->change_hash) != 0)
        RtlZeroMemory(e->change_hash, sizeof(e->change_hash));  /* as Linux */
    memcpy(g_pool.journal_head, e->change_hash, 32);

    g_pool.journal_next = (g_pool.journal_next + 1) % POOL_KM_JOURNAL_MAX;
    if (g_pool.journal_count < POOL_KM_JOURNAL_MAX)
        g_pool.journal_count++;
    g_pool.journal_total++;
out:
    pool_km_mutex_unlock(&g_pool.journal_lock);
}

/* telemetry journal_head: the first 8 bytes of the head, big-endian */
static uint64_t pool_km_journal_head64(void)
{
    uint64_t h = 0;
    int b;

    if (!g_pool.journal)
        return 0;
    pool_km_mutex_lock(&g_pool.journal_lock);
    for (b = 0; b < 8; b++)
        h = (h << 8) | g_pool.journal_head[b];
    pool_km_mutex_unlock(&g_pool.journal_lock);
    return h;
}

/* T7: this engine's journal head, and each peer's when it has changed */
static void pool_km_journal_publish(void)
{
    static const char hexd[] = "0123456789abcdef";
    char hex[65];
    uint8_t head[32];
    uint64_t total;
    int i;

    if (!g_pool.journal)
        return;
    pool_km_mutex_lock(&g_pool.journal_lock);
    memcpy(head, g_pool.journal_head, sizeof(head));
    total = g_pool.journal_total;
    pool_km_mutex_unlock(&g_pool.journal_lock);
    for (i = 0; i < 32; i++) {
        hex[2 * i] = hexd[head[i] >> 4];
        hex[2 * i + 1] = hexd[head[i] & 15];
    }
    hex[64] = 0;
    pool_km_notice("POOL: journal chain head %s (entries=%lu)\n", hex,
                   (unsigned long)total);

    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        POOL_KM_SESSION *s = &g_pool.sessions[i];
        uint64_t ph;

        if (InterlockedCompareExchange(&s->active, 0, 0) == 0 ||
            s->state != POOL_STATE_ESTABLISHED)
            continue;
        ph = s->peer_journal_head;
        if (ph == s->peer_journal_logged)
            continue;
        s->peer_journal_logged = ph;
        pool_km_notice("POOL: session %d peer journal head %08lx%08lx\n", i,
                       (unsigned long)(ph >> 32),
                       (unsigned long)(ph & 0xFFFFFFFFULL));
    }
}

/* ---- Runtime integrity (T1, T2, T8; spec/RUNTIME_INTEGRITY.md) ----
 * A failed check marks the engine compromised, once: it is logged and
 * journaled, and from then on no new session is set up (T8). Sessions
 * already running carry on, as on Linux.
 */

void pool_km_integrity_fail(const char *reason)
{
    if (InterlockedCompareExchange(&g_pool.integrity_compromised, 1, 0) != 0)
        return;
    g_pool.integrity_reason = reason;
    pool_km_alert(reason);
    pool_km_alert("engine integrity compromised: new sessions are refused (T8)");
    pool_km_journal_add(POOL_JOURNAL_ERROR, "integrity");
}

int pool_km_integrity_ok(void)
{
    return InterlockedCompareExchange(&g_pool.integrity_compromised, 0, 0) == 0;
}

/*
 * T1 (RT-C01): SHA-256 of the engine's code, every section of the loaded
 * image that is executable and not discardable (pool.sys: .text and PAGE;
 * INIT is freed after DriverEntry). Taken at start, compared every minute.
 */
static int pool_km_text_hash(uint8_t out[32])
{
    const uint8_t *base = (const uint8_t *)g_pool.image_base;
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS *nt;
    const IMAGE_SECTION_HEADER *sec;
    struct pool_iov v[16];
    unsigned int i;
    int n = 0;

    if (!base)
        return -1;
    dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        dos->e_lfanew > 0x10000)
        return -1;
    nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.NumberOfSections > 96)
        return -1;
    sec = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        uint32_t ch = sec[i].Characteristics;

        if (!(ch & IMAGE_SCN_MEM_EXECUTE) || (ch & IMAGE_SCN_MEM_DISCARDABLE) ||
            sec[i].Misc.VirtualSize == 0)
            continue;
        if (n == (int)(sizeof(v) / sizeof(v[0])))
            return -1;
        v[n].base = base + sec[i].VirtualAddress;
        v[n].len = sec[i].Misc.VirtualSize;
        n++;
    }
    if (n == 0)
        return -1;
    return pool_win_sha256_iov(v, n, out);
}

/* Every POOL_KM_INTEGRITY_BEATS heartbeats (heartbeat thread) */
static void pool_km_integrity_tick(void)
{
    uint8_t h[32];

    if (++g_pool.hb_count % POOL_KM_INTEGRITY_BEATS != 0)
        return;
    if (pool_km_integrity_ok()) {
        if (pool_km_crypto_runtime_check() != 0)
            pool_km_integrity_fail("runtime crypto self-test failed (T1, T2)");
        else if (pool_win_crypto_rng_failures() != 0)
            pool_km_integrity_fail("RNG health test failed (RT-C06)");
        else if (g_pool.text_hash_valid &&
                 (pool_km_text_hash(h) != 0 ||
                  !pool_ct_eq(h, g_pool.text_hash, 32)))
            pool_km_integrity_fail("engine code changed since it started "
                                   "(T1, RT-C01)");
    }
    pool_km_journal_publish();
}

/* ---- Session state digest (T4, RT-S01) ----
 * CRC-32 as Linux computes it (crc32_le: seed 0, no inversion) over
 * local_seq, remote_seq, packets_since_rekey and state, in memory order.
 * Not a security function; it lets the two ends' views be compared.
 */

static uint32_t pool_km_crc32_le(uint32_t crc, const void *data, size_t n)
{
    const uint8_t *p = (const uint8_t *)data;
    int k;

    while (n--) {
        crc ^= *p++;
        for (k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return crc;
}

static uint32_t pool_km_state_digest(POOL_KM_SESSION *sess)
{
    uint64_t lseq, rseq;
    uint32_t psr, crc;
    uint8_t st = sess->state;

    pool_km_mutex_lock(&sess->crypto_lock);
    lseq = sess->crypto.local_seq;
    rseq = sess->crypto.remote_seq;
    psr = sess->crypto.packets_since_rekey;
    pool_km_mutex_unlock(&sess->crypto_lock);

    crc = pool_km_crc32_le(0, &lseq, sizeof(lseq));
    crc = pool_km_crc32_le(crc, &rseq, sizeof(rseq));
    crc = pool_km_crc32_le(crc, &psr, sizeof(psr));
    return pool_km_crc32_le(crc, &st, sizeof(st));
}

/* ---- Telemetry (linux/pool_telemetry.c) ---- */

/* RTT and jitter as EWMAs (7/8), from the ACKs to this end's packets
 *
 * Known limitation, both engines: (prev * 7 + sample) can overflow. The
 * fields are u64 nanoseconds, so prev * 7 has to reach ~2^64, i.e. an
 * accumulated RTT near 2.6e18 ns -- about 84 years of one session's RTTs.
 * Unreachable, and unlike the two bounds below it is not worth a guard.
 * Documented, not fixed, and identical on Linux.
 */
static void pool_km_rtt_sample(POOL_KM_SESSION *sess, uint64_t rtt)
{
    struct pool_telemetry *t = &sess->telemetry;
    uint64_t diff;

    t->rtt_ns = t->rtt_ns ? (t->rtt_ns * 7 + rtt) / 8 : rtt;
    diff = rtt > t->rtt_ns ? rtt - t->rtt_ns : t->rtt_ns - rtt;
    t->jitter_ns = t->jitter_ns ? (t->jitter_ns * 7 + diff) / 8 : diff;
}

/* Heartbeat thread: loss, throughput over the last interval, and the rest
 * of what the next HEARTBEAT carries */
static void pool_km_telemetry_update(POOL_KM_SESSION *sess, uint64_t now)
{
    struct pool_telemetry *t = &sess->telemetry;
    uint64_t lost = sess->packets_lost;
    uint64_t total = sess->packets_recv + lost;
    uint64_t sent = sess->bytes_sent;

    /*
     * loss_ppm = lost * 1e6 / total, and the multiply has to come first:
     * dividing first truncates lost / total to zero for every session that
     * has not lost its whole send.  The multiply itself wraps once
     * packets_lost passes ~0ULL / 1e6 (~1.8e13); because the counter never
     * resets, that would corrupt every later sample, not just one, so
     * bound it as linux/pool_telemetry.c's pool_telemetry_record_recv()
     * does.  Past that point the answer is what the 32-bit wire field
     * carries anyway (100%), so saturate rather than wrap, and clamp the
     * quotient too: packets_lost is fed by the gap accounting and a gap can
     * overshoot the true loss.  ~0ULL, not UINT64_MAX, because this file is
     * compiled both by the WDK and by mingw and the two disagree on whether
     * stdint.h's macro reaches here; the file already spells ceilings this
     * way (0xFFFFFFFFULL).
     */
    {
        const uint64_t max_lost = ~0ULL / 1000000ULL;
        uint64_t ppm;

        if (!total || lost >= max_lost || lost >= total) {
            ppm = total ? 1000000ULL : 0;
        } else {
            ppm = (lost * 1000000ULL) / total;
            if (ppm > 1000000ULL)
                ppm = 1000000ULL;
        }
        t->loss_rate_ppm = (uint32_t)ppm;
    }

    if (now > sess->tput_ns + 1000000ULL) {
        /*
         * bps = delta * 8e6 / us, likewise multiply first -- and likewise
         * bound the multiply.  The bound is ~0ULL / 8e6, ~2.3e12 bytes in
         * one interval.  The interval is one heartbeat -- tput_ns is reset
         * on every call -- so reaching it needs ~1845 s at 10 Gbps, some
         * 369 heartbeats at the 5 s default without the thread having
         * advanced the sample.  Not reachable, but nothing here is bounded
         * by the wire either.  Past it the rate is past the 32-bit field's
         * 4.29 Gbps ceiling regardless, so saturate.  As on Linux this
         * trusts that the interval counter (tput_bytes) only ever moves
         * forward with bytes_sent, so the difference cannot underflow.
         */
        const uint64_t max_delta = ~0ULL / 8000000ULL;
        uint64_t delta = sent - sess->tput_bytes;
        uint64_t us = (now - sess->tput_ns) / 1000ULL;
        uint64_t bps;

        if (delta > max_delta)
            bps = 0xFFFFFFFFULL;
        else
            bps = (delta * 8ULL * 1000000ULL) / us;
        t->throughput_bps = bps > 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)bps;
        sess->tput_ns = now;
        sess->tput_bytes = sent;
    }
    t->mtu_current = POOL_DEFAULT_MTU;
    t->queue_depth = (uint16_t)sess->rx_queue_count;
    t->uptime_ns = now > sess->connect_time_ns ? now - sess->connect_time_ns : 0;
    t->rekey_count = sess->rekey_count;
    t->state_digest = pool_km_state_digest(sess);
    t->journal_head = pool_km_journal_head64();
}

/* ---- Protocol errors (ROB-05) ----
 * An authenticated packet that cannot be used -- a type unknown or not
 * valid in the session's state, or a malformed payload -- is counted per
 * session and in total, and logged at most once a minute.
 */
static void pool_km_proto_error(POOL_KM_SESSION *sess, uint8_t pkt_type,
                                const char *what)
{
    uint64_t now = pool_km_mono_ns();
    LONG64 last = InterlockedCompareExchange64(&g_pool.proto_err_log_ns, 0, 0);
    LONG64 total;

    InterlockedIncrement64(&sess->proto_errors);
    total = InterlockedIncrement64(&g_pool.proto_errors);
    if ((last == 0 || now - (uint64_t)last >= 60ULL * POOL_KM_HS_NSEC) &&
        InterlockedCompareExchange64(&g_pool.proto_err_log_ns, (LONG64)now,
                                     last) == last)
        pool_km_notice("POOL: protocol error: %s (type 0x%x) on session %d; "
                       "%lu in total\n", what, (unsigned int)pkt_type,
                       (int)(sess - g_pool.sessions), (unsigned long)total);
}

/* ---- Spec 14: receive credit ----
 *
 * The rules are common/pool_credit.c's; this part holds the budget and the
 * locking. g_pool.credit_lock guards every session's credit and the totals
 * in g_pool. It is the innermost lock: nothing else is taken and nothing
 * is sent while it is held. A session's subscribed channels share
 * POOL_RX_SESS_MAX_BYTES and POOL_RX_QUEUE_MAX messages; all sessions share
 * POOL_RX_MEM_MAX_BYTES, in which every free session slot keeps channel 0's
 * floor. Grants never exceed these, so a peer within its credit never meets
 * the receive-queue bounds.
 *
 * Each subscribed channel has a share of the session's budget: an equal
 * part that leaves one part over for the next subscription. Its window
 * starts at a quarter of that and grows with what the application takes,
 * up to the share (pool_credit_rx_window), so idle channels hold little
 * and subscribing a channel seldom finds the budget spent.
 */

typedef char pool_km_telemetry_is_56[(sizeof(struct pool_telemetry) == 56) ? 1 : -1];

struct pool_km_credit_waiter {
    KEVENT ev;
    LIST_ENTRY link;        /* in sess->credit_waiters while it waits */
};

/* credit_lock held: wakes every sender waiting on sess */
static void pool_km_credit_wake(POOL_KM_SESSION *sess)
{
    while (!IsListEmpty(&sess->credit_waiters)) {
        struct pool_km_credit_waiter *w = CONTAINING_RECORD(
            RemoveHeadList(&sess->credit_waiters),
            struct pool_km_credit_waiter, link);
        InitializeListHead(&w->link);
        KeSetEvent(&w->ev, IO_NO_INCREMENT, FALSE);
    }
}

/* credit_lock held: channel c held hm0 messages and hb0 bytes before a
 * change; keep the session's and the engine's totals */
static void pool_km_credit_reheld(struct pool_km_credit *cr,
                                  const struct pool_credit_rx *c,
                                  uint64_t hm0, uint64_t hb0)
{
    uint64_t hm1 = pool_credit_rx_held_msgs(c);
    uint64_t hb1 = pool_credit_rx_held_bytes(c);

    cr->held_msgs = cr->held_msgs - hm0 + hm1;
    cr->held_bytes = cr->held_bytes - hb0 + hb1;
    g_pool.credit_held_bytes = g_pool.credit_held_bytes - hb0 + hb1;
}

/* credit_lock held: how much more the session may hold */
static void pool_km_credit_spare(const struct pool_km_credit *cr,
                                 uint64_t *spare_m, uint64_t *spare_b)
{
    uint64_t all = (uint64_t)POOL_RX_MEM_MAX_BYTES;
    uint64_t kept = g_pool.credit_held_bytes +
                    (uint64_t)(POOL_MAX_SESSIONS - g_pool.credit_sessions) *
                    POOL_CREDIT_FLOOR_BYTES;
    uint64_t g = all > kept ? all - kept : 0;
    uint64_t s = (uint64_t)POOL_RX_SESS_MAX_BYTES > cr->held_bytes
                 ? (uint64_t)POOL_RX_SESS_MAX_BYTES - cr->held_bytes : 0;

    *spare_m = (uint64_t)POOL_RX_QUEUE_MAX > cr->held_msgs
               ? (uint64_t)POOL_RX_QUEUE_MAX - cr->held_msgs : 0;
    *spare_b = s < g ? s : g;
}

/* credit_lock held: channel c's window. Sessions split the engine's
 * budget evenly (less the floors kept for free slots), up to
 * POOL_RX_SESS_MAX_BYTES each. */
static void pool_km_credit_window(const struct pool_km_credit *cr,
                                  const struct pool_credit_rx *c,
                                  uint64_t *win_m, uint64_t *win_b)
{
    uint64_t share = (uint64_t)POOL_RX_SESS_MAX_BYTES;
    /* The floors must come off the budget before the remainder is split.
     * POOL_MAX_SESSIONS * POOL_CREDIT_FLOOR_BYTES only exceeds the budget
     * above ~512 sessions, so this cannot underflow at today's 64 -- but
     * the day MAX_SESSIONS is raised the subtraction would wrap to ~2^64
     * and every window would revert to the full share, quietly ending the
     * engine-wide split. Clamp instead of trusting the constant. */
    uint64_t floors = (uint64_t)POOL_MAX_SESSIONS * POOL_CREDIT_FLOOR_BYTES;
    uint64_t even = ((uint64_t)POOL_RX_MEM_MAX_BYTES > floors
                     ? (uint64_t)POOL_RX_MEM_MAX_BYTES - floors : 0) /
                    (g_pool.credit_sessions ? g_pool.credit_sessions : 1);
    uint64_t parts = (uint64_t)cr->subscribed + 1;

    if (even < share)
        share = even;
    pool_credit_rx_window(c, (uint64_t)POOL_RX_QUEUE_MAX / parts,
                          share / parts, win_m, win_b);
}

/* credit_lock held: grants channel ch what its window and the budget
 * allow. Fills *e and returns 1 when the peer should hear the limits:
 * with every set, always (spec 14.4 rule 1), else when rule 2 says so. */
static int pool_km_credit_grant(struct pool_km_credit *cr, uint8_t ch,
                                int every, struct pool_credit_entry *e)
{
    struct pool_credit_rx *c = &cr->rx[ch];
    uint64_t wm, wb, sm, sb, hm0, hb0;

    if (!c->subscribed)
        return 0;
    pool_km_credit_window(cr, c, &wm, &wb);
    pool_km_credit_spare(cr, &sm, &sb);
    hm0 = pool_credit_rx_held_msgs(c);
    hb0 = pool_credit_rx_held_bytes(c);
    /* budget_bytes is this channel's share of the session budget (wb, the
     * window cap pool_credit_rx_window() already bounded at the share): the
     * grant must never push max_bytes past it, or the rx queue -- bounded at
     * exactly POOL_RX_SESS_MAX_BYTES -- could not hold it. */
    pool_credit_rx_grant(c, wm, wb, sm, sb, wb);
    pool_km_credit_reheld(cr, c, hm0, hb0);
    if (!every &&
        !pool_credit_rx_should_tell(c, wm, wb, c->got_msgs == c->used_msgs))
        return 0;
    pool_credit_rx_tell(c, ch, e);
    return 1;
}

/* A HEARTBEAT: telemetry (spec 7), then a credit block (spec 14.4) of n
 * entries, n <= POOL_CREDIT_MAX_ENTRIES */
static int32_t pool_km_send_heartbeat(POOL_KM_SESSION *sess,
                                      const struct pool_credit_entry *e,
                                      unsigned n)
{
    uint8_t buf[POOL_TELEMETRY_WIRE_LEN + POOL_CREDIT_BLOCK_MAX];
    struct pool_telemetry t = sess->telemetry;
    size_t blen;

    pool_telemetry_encode(buf, &t);
    blen = pool_credit_encode(buf + POOL_TELEMETRY_WIRE_LEN,
                              sizeof(buf) - POOL_TELEMETRY_WIRE_LEN, e, n);
    if (blen == 0)
        return POOL_WIN_ERR_INVAL;
    return pool_km_send_packet(sess, POOL_PKT_HEARTBEAT, POOL_FLAG_TELEMETRY,
                               0, buf, (uint32_t)(POOL_TELEMETRY_WIRE_LEN + blen));
}

/* Spec 14.4 rule 1 (and 14.2 when the session is established): grants
 * and tells every subscribed channel, in as many HEARTBEATs as that takes
 * -- one, as the budget allows at most 64 subscriptions a session. Sends
 * at least one HEARTBEAT. */
static void pool_km_credit_heartbeat(POOL_KM_SESSION *sess)
{
    struct pool_credit_entry e[POOL_CREDIT_MAX_ENTRIES];
    unsigned ch = 0;

    do {
        unsigned n = 0;
        KIRQL irql;

        KeAcquireSpinLock(&g_pool.credit_lock, &irql);
        if (!sess->credit)
            ch = POOL_CREDIT_CHANNELS;
        for (; ch < POOL_CREDIT_CHANNELS && n < POOL_CREDIT_MAX_ENTRIES; ch++)
            n += (unsigned)pool_km_credit_grant(sess->credit, (uint8_t)ch, 1,
                                                &e[n]);
        KeReleaseSpinLock(&g_pool.credit_lock, irql);
        if (pool_km_send_heartbeat(sess, e, n) != 0)
            return;
    } while (ch < POOL_CREDIT_CHANNELS);
}

/* Spec 14.2: the starting credit, before the session is established */
static int32_t pool_km_credit_open(POOL_KM_SESSION *sess)
{
    struct pool_km_credit *cr =
        (struct pool_km_credit *)pool_km_zalloc(sizeof(*cr));
    KIRQL irql;

    if (!cr)
        return POOL_WIN_ERR_GENERIC;
    pool_credit_tx_init(cr->tx);
    pool_credit_rx_init(cr->rx);
    cr->held_msgs = pool_credit_rx_held_msgs(&cr->rx[0]);
    cr->held_bytes = pool_credit_rx_held_bytes(&cr->rx[0]);
    cr->subscribed = 1;
    KeAcquireSpinLock(&g_pool.credit_lock, &irql);
    /* channel 0's floor moves from the free slots' reserve to the session */
    sess->credit = cr;
    g_pool.credit_sessions++;
    g_pool.credit_held_bytes += cr->held_bytes;
    KeReleaseSpinLock(&g_pool.credit_lock, irql);
    return 0;
}

static void pool_km_credit_close(POOL_KM_SESSION *sess)
{
    struct pool_km_credit *cr;
    KIRQL irql;

    KeAcquireSpinLock(&g_pool.credit_lock, &irql);
    cr = sess->credit;
    sess->credit = NULL;
    if (cr) {
        g_pool.credit_sessions--;
        g_pool.credit_held_bytes -= cr->held_bytes;
    }
    pool_km_credit_wake(sess);
    KeReleaseSpinLock(&g_pool.credit_lock, irql);
    if (cr)
        pool_km_free(cr);
}

/* The session is ending: senders waiting for credit return at once */
static void pool_km_credit_end(POOL_KM_SESSION *sess)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_pool.credit_lock, &irql);
    pool_km_credit_wake(sess);
    KeReleaseSpinLock(&g_pool.credit_lock, irql);
}

/* Spec 14.5: counts a message of len bytes on channel ch against what
 * this end granted. -1: past it (an overrun; nothing is counted). */
static int pool_km_credit_take(POOL_KM_SESSION *sess, uint8_t ch, uint32_t len)
{
    KIRQL irql;
    int rc = -1;

    KeAcquireSpinLock(&g_pool.credit_lock, &irql);
    if (sess->credit)
        rc = pool_credit_rx_take(&sess->credit->rx[ch], len);
    KeReleaseSpinLock(&g_pool.credit_lock, irql);
    return rc;
}

/* A message counted on channel ch was delivered to the application or
 * discarded: grant its room again, and tell the peer at once when spec
 * 14.4 rule 2 says so. */
static void pool_km_credit_used(POOL_KM_SESSION *sess, uint8_t ch, uint32_t len)
{
    struct pool_credit_entry e;
    int tell = 0;
    KIRQL irql;

    KeAcquireSpinLock(&g_pool.credit_lock, &irql);
    if (sess->credit) {
        struct pool_km_credit *cr = sess->credit;
        struct pool_credit_rx *c = &cr->rx[ch];
        uint64_t hm0 = pool_credit_rx_held_msgs(c);
        uint64_t hb0 = pool_credit_rx_held_bytes(c);

        pool_credit_rx_used(c, len);
        pool_km_credit_reheld(cr, c, hm0, hb0);
        tell = pool_km_credit_grant(cr, ch, 0, &e);
    }
    KeReleaseSpinLock(&g_pool.credit_lock, irql);
    if (tell)
        (void)pool_km_send_heartbeat(sess, &e, 1);
}

/*
 * Spec 14.1: waits until channel ch has credit for one more message of
 * len bytes, and counts the message. Returns 0, POOL_WIN_ERR_AGAIN for a
 * non-blocking caller, POOL_WIN_ERR_TIMEDOUT after POOL_KM_CREDIT_WAIT_MS,
 * or POOL_WIN_ERR_NOTCONN once the session (the one with this sid) ends.
 * Each waiter has its own event, so a grant wakes every waiter.
 */
static int32_t pool_km_credit_charge(POOL_KM_SESSION *s,
                                     const uint8_t sid[POOL_SESSION_ID_SIZE],
                                     uint8_t ch, uint32_t len, int nonblock)
{
    struct pool_km_credit_waiter w;
    uint64_t deadline = pool_km_mono_ns() +
                        (uint64_t)POOL_KM_CREDIT_WAIT_MS * 1000000ULL;

    KeInitializeEvent(&w.ev, NotificationEvent, FALSE);
    InitializeListHead(&w.link);
    for (;;) {
        LARGE_INTEGER to;
        uint64_t now = 0;
        int32_t rc;
        KIRQL irql;

        KeAcquireSpinLock(&g_pool.credit_lock, &irql);
        if (!IsListEmpty(&w.link)) {        /* timed out while queued */
            RemoveEntryList(&w.link);
            InitializeListHead(&w.link);
        }
        if (!s->credit || s->state != POOL_STATE_ESTABLISHED ||
            !RtlEqualMemory(s->session_id, sid, POOL_SESSION_ID_SIZE)) {
            rc = POOL_WIN_ERR_NOTCONN;
        } else if (pool_credit_tx_fits(&s->credit->tx[ch], len)) {
            pool_credit_tx_charge(&s->credit->tx[ch], len);
            rc = 0;
        } else if (nonblock) {
            rc = POOL_WIN_ERR_AGAIN;
        } else if ((now = pool_km_mono_ns()) >= deadline) {
            rc = POOL_WIN_ERR_TIMEDOUT;
        } else {
            KeClearEvent(&w.ev);
            InsertTailList(&s->credit_waiters, &w.link);
            rc = 1;
        }
        KeReleaseSpinLock(&g_pool.credit_lock, irql);
        if (rc != 1)
            return rc;
        to.QuadPart = -(LONGLONG)((deadline - now) / 100ULL);
        (void)KeWaitForSingleObject(&w.ev, Executive, KernelMode, FALSE, &to);
    }
}

/* HEARTBEAT from the peer: its telemetry (spec 7) and its credit block
 * (spec 14.4). Returns -1, having counted a protocol error, when the
 * payload is not exactly 56 + 2 + 17 x count bytes; it is then ignored. */
static int pool_km_rx_heartbeat(POOL_KM_SESSION *sess, const uint8_t *payload,
                                uint32_t plen)
{
    struct pool_credit_entry e[POOL_CREDIT_MAX_ENTRIES];
    struct pool_telemetry t;
    int n, i, raised = 0;
    KIRQL irql;

    if (plen < POOL_TELEMETRY_WIRE_LEN ||
        (n = pool_credit_decode(payload + POOL_TELEMETRY_WIRE_LEN,
                                plen - POOL_TELEMETRY_WIRE_LEN, e,
                                POOL_CREDIT_MAX_ENTRIES)) < 0) {
        pool_km_proto_error(sess, POOL_PKT_HEARTBEAT, "malformed HEARTBEAT");
        return -1;
    }
    pool_telemetry_decode(payload, &t);
    /* T7: keep the peer's journal head. Its RTT, jitter and loss are its
     * own measurements, not this end's. */
    sess->peer_journal_head = t.journal_head;

    KeAcquireSpinLock(&g_pool.credit_lock, &irql);
    if (sess->credit) {
        for (i = 0; i < n; i++)
            raised |= pool_credit_tx_raise(&sess->credit->tx[e[i].channel],
                                           e[i].max_msgs, e[i].max_bytes);
        if (raised)
            pool_km_credit_wake(sess);
    }
    KeReleaseSpinLock(&g_pool.credit_lock, irql);
    return 0;
}

/* ---- Handshake load (linux/pool_session.c) ---- */

/* CHALLENGE token bucket: the X25519 for each INIT is the server's cost */
static int pool_km_hs_take_token(void)
{
    uint64_t now = pool_km_mono_ns();
    int ok = 0;

    pool_km_mutex_lock(&g_pool.hs_lock);
    if (now > g_pool.hs_refill_ns) {
        /* delta * POOL_HS_CHAL_RATE overflows once the delta reaches
         * 2^64/256 ns (~2.3 years without a CHALLENGE), and the wrapped
         * add would leave the bucket refilling at ~0 for the life of the
         * driver. Divide first: POOL_KM_HS_NSEC / POOL_HS_CHAL_RATE is
         * 3906250 ns per token exactly, and the bucket caps at BURST
         * anyway, so a lost sub-token remainder costs nothing. */
        uint64_t add = (now - g_pool.hs_refill_ns) /
                       (POOL_KM_HS_NSEC / POOL_HS_CHAL_RATE);

        if (add > 0) {
            uint64_t t = (uint64_t)g_pool.hs_tokens + add;

            g_pool.hs_tokens = (uint32_t)(t > POOL_HS_CHAL_BURST
                                          ? POOL_HS_CHAL_BURST : t);
            g_pool.hs_refill_ns = now;
        }
    }
    if (g_pool.hs_tokens > 0) {
        g_pool.hs_tokens--;
        ok = 1;
    }
    pool_km_mutex_unlock(&g_pool.hs_lock);
    return ok;
}

/* Spec 13.8 (P11): at least 16 bits; more as handshakes pile up */
static uint16_t pool_km_hs_difficulty(void)
{
    LONG busy = InterlockedCompareExchange(&g_pool.hs_inflight, 0, 0) / 8;

    if (busy < 0)
        busy = 0;
    if (busy > POOL_HS2_DIFF_MAX - POOL_HS2_DIFF_MIN)
        busy = POOL_HS2_DIFF_MAX - POOL_HS2_DIFF_MIN;
    return (uint16_t)(POOL_HS2_DIFF_MIN + busy);
}

/* c8a1752: CONNECT on a full session table fails with ENOSPC up front */
static int pool_km_session_slot_free(void)
{
    int i;

    for (i = 0; i < POOL_MAX_SESSIONS; i++)
        if (InterlockedCompareExchange(&g_pool.sessions[i].active, 0, 0) == 0)
            return 1;
    return 0;
}

/* ---- Session Initialization & Cleanup ---- */

/*
 * W-D: what pool_km_sessions_init got as far as, it gives back. Every
 * failure there goes through here, so the journal it allocated and the six
 * KMUTEXes it initialised are gone by the time it returns, and its caller
 * can call pool_km_sessions_cleanup() unconditionally — as the other two
 * failure paths in DriverEntry already do.
 */
static void pool_km_sessions_init_fail(void)
{
    int i;

    if (g_pool.journal) {
        pool_km_free(g_pool.journal);
        g_pool.journal = NULL;
    }
    pool_km_mutex_destroy(&g_pool.listen_lock);
    pool_km_mutex_destroy(&g_pool.sessions_lock);
    pool_km_mutex_destroy(&g_pool.ident_lock);
    pool_km_mutex_destroy(&g_pool.hs_lock);
    pool_km_mutex_destroy(&g_pool.hs_socks_lock);
    pool_km_mutex_destroy(&g_pool.journal_lock);
    /* the table's locks are initialised only once the journal is in hand */
    for (i = 0; i < (g_pool.sessions_ready ? POOL_MAX_SESSIONS : 0); i++) {
        POOL_KM_SESSION *s = &g_pool.sessions[i];
        pool_km_mutex_destroy(&s->send_lock);
        pool_km_mutex_destroy(&s->frag_send_lock);
        pool_km_mutex_destroy(&s->crypto_lock);
        pool_km_mutex_destroy(&s->state_lock);
        pool_km_mutex_destroy(&s->close_lock);
    }
    g_pool.sessions_ready = 0;   /* credit_lock is a spin lock: nothing to free */
}

int32_t pool_km_sessions_init(void)
{
    int i;

    /* W-D: every failure below unwinds through pool_km_sessions_init_fail */
    pool_km_mutex_init(&g_pool.listen_lock);
    pool_km_mutex_init(&g_pool.sessions_lock);
    pool_km_mutex_init(&g_pool.ident_lock);
    pool_km_mutex_init(&g_pool.hs_lock);
    pool_km_mutex_init(&g_pool.hs_socks_lock);
    pool_km_mutex_init(&g_pool.journal_lock);
    KeInitializeSpinLock(&g_pool.credit_lock);
    g_pool.credit_held_bytes = 0;
    g_pool.credit_sessions = 0;

    g_pool.journal = (struct pool_km_journal_entry *)pool_km_zalloc(
        sizeof(struct pool_km_journal_entry) * POOL_KM_JOURNAL_MAX);
    if (!g_pool.journal)
        goto fail;
    g_pool.hs_tokens = POOL_HS_CHAL_BURST;
    g_pool.hs_refill_ns = pool_km_mono_ns();

    /* T1: the code hash every later check compares against */
#ifdef POOL_KM_USERMODE
    if (!g_pool.image_base)
        g_pool.image_base = (PVOID)GetModuleHandleW(NULL);
#endif
    g_pool.text_hash_valid = pool_km_text_hash(g_pool.text_hash) == 0;
    if (!g_pool.text_hash_valid)
        pool_km_alert("engine code hash unavailable; the T1 code check is off");

    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        POOL_KM_SESSION *s = &g_pool.sessions[i];
        RtlZeroMemory(s, sizeof(*s));
        KeInitializeSpinLock(&s->rx_lock);
        KeInitializeEvent(&s->rx_event, NotificationEvent, FALSE);
        InitializeListHead(&s->rx_queue);
        InitializeListHead(&s->credit_waiters);
        pool_km_mutex_init(&s->send_lock);
        pool_km_mutex_init(&s->frag_send_lock);
        pool_km_mutex_init(&s->crypto_lock);
        pool_km_mutex_init(&s->state_lock);
        pool_km_mutex_init(&s->close_lock);
    }
    g_pool.sessions_ready = 1;
    InterlockedExchange(&g_pool.ident_loaded_flag, 0);
    InterlockedExchange(&g_pool.listen_port_active, 0);

    g_pool.hb_interval_ns = (uint64_t)POOL_HEARTBEAT_SEC * POOL_KM_HS_NSEC;
    g_pool.dead_peer_ns = (uint64_t)POOL_KM_DEAD_PEER_SEC * POOL_KM_HS_NSEC;
    g_pool.rekey_client_ns = (uint64_t)POOL_KM_REKEY_CLIENT_SEC * POOL_KM_HS_NSEC;
    g_pool.rekey_server_ns = (uint64_t)POOL_KM_REKEY_SERVER_SEC * POOL_KM_HS_NSEC;

    if (pool_km_x25519_keypair(g_pool.node_privkey, g_pool.node_pubkey) != 0)
        goto fail;

    /*
     * The responder's ML-KEM-768 keypair for v3, likewise RAM only (RT-C03).
     * A failure here is not fatal: v4 sessions do not use it and a v3
     * connect is refused rather than answered with half a KEM.
     */
    if (pool_km_mlkem_keygen(g_pool.node_kem_pk, g_pool.node_kem_sk) == 0) {
        g_pool.kem_present = 1;
    } else {
        g_pool.kem_present = 0;
        pool_km_alert("ML-KEM-768 keygen failed; v3 handshakes unavailable");
    }

    KeInitializeEvent(&g_pool.hb_event, SynchronizationEvent, FALSE);
    InterlockedExchange(&g_pool.hb_stop, 0);
    if (pool_km_spawn_thread(pool_km_heartbeat_fn, NULL, &g_pool.hb_thread) != 0)
        goto fail;

    return 0;

fail:
    pool_km_sessions_init_fail();
    return POOL_WIN_ERR_GENERIC;
}

static void pool_km_heartbeat_stop(void)
{
    PKTHREAD thr = g_pool.hb_thread;

    InterlockedExchange(&g_pool.hb_stop, 1);
    if (!thr)
        return;
    KeSetEvent(&g_pool.hb_event, IO_NO_INCREMENT, FALSE);
    KeWaitForSingleObject(thr, Executive, KernelMode, FALSE, NULL);
    ObDereferenceObject(thr);
    g_pool.hb_thread = NULL;
}

static void pool_km_hs_abort_and_wait_all(void)
{
    int i;
    PKTHREAD to_wait[POOL_HS_MAX_INFLIGHT];

    RtlZeroMemory(to_wait, sizeof(to_wait));

    /* Abort while holding the lock: a worker clears its slot under this
     * lock before it frees the socket, so every socket seen here is still
     * allocated (no use after free). */
    pool_km_mutex_lock(&g_pool.hs_socks_lock);
    for (i = 0; i < POOL_HS_MAX_INFLIGHT; i++) {
        if (g_pool.hs_socks[i])
            pool_wsk_abort(g_pool.hs_socks[i]);
        to_wait[i] = g_pool.hs_threads[i];
        g_pool.hs_threads[i] = NULL;
    }
    pool_km_mutex_unlock(&g_pool.hs_socks_lock);

    for (i = 0; i < POOL_HS_MAX_INFLIGHT; i++) {
        if (to_wait[i]) {
            KeWaitForSingleObject(to_wait[i], Executive, KernelMode, FALSE, NULL);
            ObDereferenceObject(to_wait[i]);
        }
    }
}

void pool_km_sessions_cleanup(void)
{
    int i;

    InterlockedExchange(&g_pool.unloading, 1);
    pool_km_heartbeat_stop();
    (void)pool_km_stop_listen();
    pool_km_hs_abort_and_wait_all();

    for (i = 0; i < POOL_MAX_SESSIONS; i++)
        (void)pool_km_close_session((uint32_t)i);

    pool_km_mutex_lock(&g_pool.ident_lock);
    if (g_pool.ident_kel) {
        RtlSecureZeroMemory(g_pool.ident_kel, g_pool.ident_kel_len);
        pool_km_free(g_pool.ident_kel);
        g_pool.ident_kel = NULL;
    }
    g_pool.ident_kel_len = 0;
    g_pool.ident_loaded = 0;
    InterlockedExchange(&g_pool.ident_loaded_flag, 0);
    pool_km_mutex_unlock(&g_pool.ident_lock);

    pool_km_mutex_lock(&g_pool.hs_lock);
    RtlSecureZeroMemory(g_pool.hs_secret, sizeof(g_pool.hs_secret));
    RtlSecureZeroMemory(g_pool.hs_replay, sizeof(g_pool.hs_replay));
    pool_km_mutex_unlock(&g_pool.hs_lock);

    RtlSecureZeroMemory(g_pool.node_privkey, sizeof(g_pool.node_privkey));
    RtlSecureZeroMemory(g_pool.node_pubkey, sizeof(g_pool.node_pubkey));
    /* RT-C03 for the KEM: the secret key is RAM only and dies with the
     * engine. The public key is left alone -- it is not secret. */
    RtlSecureZeroMemory(g_pool.node_kem_sk, sizeof(g_pool.node_kem_sk));
    g_pool.kem_present = 0;

    if (g_pool.journal) {
        struct pool_km_journal_entry *j;

        pool_km_mutex_lock(&g_pool.journal_lock);
        j = g_pool.journal;
        g_pool.journal = NULL;
        pool_km_mutex_unlock(&g_pool.journal_lock);
        pool_km_free(j);
    }
}

/* ---- Node Identity ---- */

int32_t pool_km_get_hskey(uint8_t pub[POOL_KEY_SIZE])
{
    memcpy(pub, g_pool.node_pubkey, POOL_KEY_SIZE);
    return 0;
}

int32_t pool_km_set_identity(const uint8_t cert_sig[64],
                             const uint8_t *kel, uint32_t kel_len)
{
    struct pool_kel_state *st;
    uint8_t *copy;

    if (!kel || kel_len == 0 || kel_len > POOL_KEL_MAX_LEN ||
        (kel_len % POOL_KEL_EVENT_LEN) != 0)
        return POOL_WIN_ERR_INVAL;

    st = (struct pool_kel_state *)pool_km_zalloc(sizeof(*st));
    if (!st)
        return POOL_WIN_ERR_GENERIC;

    if (pool_kel_verify(kel, kel_len, st) != 0) {
        pool_km_free(st);
        return POOL_WIN_ERR_INVAL;
    }

    if (pool_hscert_verify(st, st->sn, g_pool.node_pubkey, cert_sig) != 0) {
        pool_km_free(st);
        return POOL_WIN_ERR_INVAL;
    }

    copy = (uint8_t *)pool_km_alloc(kel_len);
    if (!copy) {
        pool_km_free(st);
        return POOL_WIN_ERR_GENERIC;
    }
    memcpy(copy, kel, kel_len);

    pool_km_mutex_lock(&g_pool.ident_lock);
    if (g_pool.ident_loaded) {
        if (!pool_ct_eq(g_pool.ident.aid, st->aid, 32) ||
            st->sn < g_pool.ident.sn) {
            pool_km_mutex_unlock(&g_pool.ident_lock);
            pool_km_free(copy);
            pool_km_free(st);
            return POOL_WIN_ERR_INVAL;
        }
    }
    if (g_pool.ident_kel) {
        RtlSecureZeroMemory(g_pool.ident_kel, g_pool.ident_kel_len);
        pool_km_free(g_pool.ident_kel);
    }
    g_pool.ident_kel = copy;
    g_pool.ident_kel_len = kel_len;
    g_pool.ident = *st;
    memcpy(g_pool.ident_cert, cert_sig, 64);
    memcpy(g_pool.node_addr, st->addr, POOL_ADDR_SIZE);
    g_pool.ident_loaded = 1;
    InterlockedExchange(&g_pool.ident_loaded_flag, 1);
    pool_km_mutex_unlock(&g_pool.ident_lock);

    pool_km_free(st);
    pool_km_journal_add(POOL_JOURNAL_CONFIG, "identity");
    return 0;
}

static int32_t pool_km_ident_snapshot(uint8_t addr[POOL_ADDR_SIZE], uint64_t *sn,
                                      uint8_t cert[64], uint32_t *kel_len,
                                      uint8_t *kel_out, uint32_t off,
                                      uint32_t maxlen, uint32_t *copied)
{
    uint32_t n = 0;
    int32_t ret = 0;

    pool_km_mutex_lock(&g_pool.ident_lock);
    if (!g_pool.ident_loaded) {
        ret = POOL_WIN_ERR_ENOKEY;
        goto out;
    }
    memcpy(addr, g_pool.node_addr, POOL_ADDR_SIZE);
    *sn = g_pool.ident.sn;
    memcpy(cert, g_pool.ident_cert, 64);
    *kel_len = g_pool.ident_kel_len;
    if (kel_out) {
        if (off > g_pool.ident_kel_len) {
            ret = POOL_WIN_ERR_INVAL;
            goto out;
        }
        n = g_pool.ident_kel_len - off;
        if (n > maxlen)
            n = maxlen;
        memcpy(kel_out, g_pool.ident_kel + off, n);
    }
out:
    if (copied)
        *copied = n;
    pool_km_mutex_unlock(&g_pool.ident_lock);
    return ret;
}

/* ---- Handshake Replay / Secret / KEL Floor Tables ---- */

static int32_t pool_km_hs_secret(uint32_t epoch, int create, uint8_t out[32])
{
    struct pool_km_hs_secret *s = &g_pool.hs_secret[epoch % POOL_HS2_EPOCHS_KEPT];
    int32_t ret = 0;

    pool_km_mutex_lock(&g_pool.hs_lock);
    if (!s->valid || s->epoch != epoch) {
        if (!create) {
            ret = POOL_WIN_ERR_CONNRESET;
            goto out;
        }
        s->valid = 0;
        if (pool_km_random(s->key, sizeof(s->key)) != 0) {
            ret = POOL_WIN_ERR_GENERIC;
            goto out;
        }
        s->epoch = epoch;
        s->valid = 1;
    }
    memcpy(out, s->key, 32);
out:
    pool_km_mutex_unlock(&g_pool.hs_lock);
    return ret;
}

static int32_t pool_km_hs_replay(const uint8_t tag[16], uint64_t now_sec,
                                 uint64_t expires_sec, int insert)
{
    int i, free_slot = -1;
    int32_t ret = 0;

    pool_km_mutex_lock(&g_pool.hs_lock);
    for (i = 0; i < POOL_HS_REPLAY_SLOTS; i++) {
        struct pool_km_hs_replay *e = &g_pool.hs_replay[i];
        if (e->expires_sec <= now_sec) {
            if (free_slot < 0)
                free_slot = i;
            continue;
        }
        if (pool_ct_eq(e->tag, tag, 16)) {
            ret = POOL_WIN_ERR_CONNRESET;
            goto out;
        }
    }
    if (insert) {
        if (free_slot < 0) {
            ret = POOL_WIN_ERR_NOSPC;     /* every slot live: fail closed */
            goto out;
        }
        memcpy(g_pool.hs_replay[free_slot].tag, tag, 16);
        g_pool.hs_replay[free_slot].expires_sec = expires_sec;
    }
out:
    pool_km_mutex_unlock(&g_pool.hs_lock);
    return ret;
}

static int32_t pool_km_kel_floor(const uint8_t aid[32], uint64_t sn, int update)
{
    int i, slot = -1;
    int32_t ret = 0;

    pool_km_mutex_lock(&g_pool.hs_lock);
    for (i = 0; i < POOL_KEL_FLOORS; i++) {
        if (g_pool.kel_floor[i].used &&
            pool_ct_eq(g_pool.kel_floor[i].aid, aid, 32)) {
            slot = i;
            break;
        }
    }
    if (slot >= 0 && sn < g_pool.kel_floor[slot].sn) {
        ret = POOL_WIN_ERR_CONNRESET;
    } else if (update) {
        if (slot < 0) {
            slot = g_pool.kel_floor_next;
            g_pool.kel_floor_next = (slot + 1) % POOL_KEL_FLOORS;
            memcpy(g_pool.kel_floor[slot].aid, aid, 32);
            g_pool.kel_floor[slot].used = 1;
            g_pool.kel_floor[slot].sn = sn;
        } else if (sn > g_pool.kel_floor[slot].sn) {
            g_pool.kel_floor[slot].sn = sn;
        }
    }
    pool_km_mutex_unlock(&g_pool.hs_lock);
    return ret;
}

/* ---- Plaintext Handshake Framing ---- */

static int32_t pool_km_send_plain(POOL_KM_SOCKET *sock, uint8_t type,
                                  uint8_t version,
                                  const uint8_t sid[POOL_SESSION_ID_SIZE],
                                  const void *payload, uint32_t plen,
                                  uint64_t *ts_out)
{
    uint8_t *buf;
    struct pool_header *hdr;
    uint64_t ts;
    int rc;

    if (!sock || plen > POOL_MAX_PAYLOAD)
        return POOL_WIN_ERR_INVAL;

    buf = (uint8_t *)pool_km_zalloc(POOL_HEADER_SIZE + plen);
    if (!buf)
        return POOL_WIN_ERR_GENERIC;

    hdr = (struct pool_header *)buf;
    hdr->ver_type = pool_make_ver_type(version, type);
    if (sid)
        memcpy(hdr->session_id, sid, POOL_SESSION_ID_SIZE);
    ts = pool_km_unix_ns();
    hdr->timestamp = pool_km_be64(ts);
    hdr->payload_len = pool_km_be16((uint16_t)plen);
    if (plen > 0 && payload)
        memcpy(buf + POOL_HEADER_SIZE, payload, plen);

    rc = pool_wsk_send_all(sock, buf, POOL_HEADER_SIZE + plen, POOL_NET_TIMEOUT_MS);
    pool_km_free(buf);
    if (rc < 0)
        return rc;
    if (ts_out)
        *ts_out = ts;
    return 0;
}

static int32_t pool_km_recv_plain(POOL_KM_SOCKET *sock, struct pool_header *hdr,
                                  uint8_t *buf, uint32_t cap, uint32_t *plen_out,
                                  uint32_t timeout_ms)
{
    uint32_t plen;
    int rc;

    rc = pool_wsk_recv_all(sock, hdr, sizeof(*hdr), timeout_ms);
    if (rc < 0)
        return rc;

    plen = pool_km_be16(hdr->payload_len);
    if (plen > cap)
        return POOL_WIN_ERR_INVAL;

    if (plen > 0) {
        rc = pool_wsk_recv_all(sock, buf, plen, timeout_ms);
        if (rc < 0)
            return rc;
    }
    *plen_out = plen;
    return 0;
}

static void pool_km_hs_send_close(POOL_KM_SOCKET *sock, uint8_t err_code)
{
    /* A refusal carries this engine's own version, as on Linux: the peer
     * reads only the error byte. */
    (void)pool_km_send_plain(sock, POOL_PKT_CLOSE, POOL_VERSION, NULL,
                             &err_code, 1, NULL);
}

/* ---- Session Slot Allocation & Installation ---- */

static POOL_KM_SESSION *pool_km_session_alloc(int32_t *out_idx)
{
    int i;

    if (!pool_km_integrity_ok())
        return NULL;        /* T8: a compromised engine takes no new sessions */
    pool_km_mutex_lock(&g_pool.sessions_lock);
    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        if (InterlockedCompareExchange(&g_pool.sessions[i].active, 1, 0) == 0) {
            POOL_KM_SESSION *s = &g_pool.sessions[i];
            s->state = POOL_STATE_IDLE;
            s->sock = NULL;
            s->rx_thread = NULL;
            s->stop_rx = 0;
            s->bytes_sent = 0;
            s->bytes_recv = 0;
            s->packets_sent = 0;
            s->packets_recv = 0;
            s->expected_remote_seq = 0;
            s->rekey_count = 0;
            RtlZeroMemory(&s->telemetry, sizeof(s->telemetry));
            RtlZeroMemory(&s->crypto, sizeof(s->crypto));
            RtlZeroMemory(s->session_id, sizeof(s->session_id));
            RtlZeroMemory(s->peer_node_addr, sizeof(s->peer_node_addr));
            s->peer_kel_sn = 0;
            pool_km_drain_rx_queue(s);
            pool_km_frag_free_all(s);
            RtlZeroMemory(&s->rx_win, sizeof(s->rx_win));
            s->next_msg_id = 0;
            s->is_client = FALSE;
            s->flow_owned = FALSE;
            s->rk_pending = 0;
            s->rk_old_valid = 0;
            s->rk_alt_valid = 0;
            RtlSecureZeroMemory(&s->rk_old, sizeof(s->rk_old));
            RtlSecureZeroMemory(&s->rk_alt, sizeof(s->rk_alt));
            RtlZeroMemory(&s->rk_old_win, sizeof(s->rk_old_win));
            RtlZeroMemory(&s->rk_alt_win, sizeof(s->rk_alt_win));
            s->last_rekey_ns = 0;
            s->last_recv_ns = 0;
            s->pkts_since_rekey = 0;
            s->rekey_epoch_tx = 0;
            s->rekey_epoch_rx = 0;
            s->rk_since_ns = 0;
            s->shadow_local_seq = 0;
            s->packets_lost = 0;
            s->tput_ns = 0;
            s->tput_bytes = 0;
            s->peer_journal_head = 0;
            s->peer_journal_logged = 0;
            s->disc_tokens = 0;
            s->disc_refill_ns = 0;
            s->proto_errors = 0;
            if (out_idx)
                *out_idx = i;
            pool_km_mutex_unlock(&g_pool.sessions_lock);
            return s;
        }
    }
    pool_km_mutex_unlock(&g_pool.sessions_lock);
    return NULL;
}

static int32_t pool_km_hs_install(POOL_KM_SESSION *sess, int32_t sess_idx,
                                  POOL_KM_SOCKET *sock, uint8_t version,
                                  const uint8_t sid[POOL_SESSION_ID_SIZE],
                                  const struct pool_km_hs_keys *k,
                                  const uint8_t remote_pub[32],
                                  const uint8_t peer_node_addr[POOL_ADDR_SIZE],
                                  uint64_t peer_kel_sn, BOOLEAN is_client,
                                  BOOLEAN flow_owned)
{
    PKTHREAD rx_thr = NULL;

    sess->sock = sock;
    sess->is_client = is_client;
    sess->flow_owned = flow_owned;
    /* The version the handshake ran at, fixed for the life of the session
     * (POOL_KM_SESSION::version, as on Linux) */
    sess->version = version;
    memcpy(sess->crypto.local_privkey, k->e_priv, POOL_KEY_SIZE);
    memcpy(sess->crypto.local_pubkey, k->e_pub, POOL_KEY_SIZE);
    memcpy(sess->crypto.remote_pubkey, remote_pub, POOL_KEY_SIZE);
    memcpy(sess->crypto.shared_secret, k->master, POOL_KEY_SIZE);

    if (pool_km_derive_keys(&sess->crypto) != 0) {
        /* RT-C04: shared_secret was copied in above and derive_keys has
         * already written session_key and hmac_key, so all three are live
         * secrets by now. The two sibling failure paths below each wipe;
         * this one did not, which made it the single gap in the "every
         * secret is wiped on every exit path" claim. */
        RtlSecureZeroMemory(&sess->crypto, sizeof(sess->crypto));
        return POOL_WIN_ERR_GENERIC;
    }
    /* T2: derive_keys picked the random sequence start; the shadow
     * counter starts there too (rekeys keep the counter) */
    sess->shadow_local_seq = sess->crypto.local_seq;

    memcpy(sess->session_id, sid, POOL_SESSION_ID_SIZE);
    memcpy(sess->peer_node_addr, peer_node_addr, POOL_ADDR_SIZE);
    sess->peer_kel_sn = peer_kel_sn;
    (void)pool_wsk_peer_ip(sock, sess->peer_addr, &sess->peer_port,
                           &sess->addr_family);

    sess->connect_time_ns = pool_km_mono_ns();
    sess->last_send_ns = sess->connect_time_ns;
    sess->last_recv_ns = sess->connect_time_ns;
    sess->last_rekey_ns = sess->connect_time_ns;
    sess->tput_ns = sess->connect_time_ns;
    sess->tput_bytes = 0;
    sess->disc_tokens = POOL_KM_DISCOVER_BURST;
    sess->disc_refill_ns = sess->connect_time_ns;
    sess->telemetry.mtu_current = POOL_DEFAULT_MTU;
    sess->telemetry.journal_head = pool_km_journal_head64();

    if (pool_km_credit_open(sess) != 0) {       /* spec 14.2 */
        RtlSecureZeroMemory(&sess->crypto, sizeof(sess->crypto));
        return POOL_WIN_ERR_GENERIC;
    }

    /* The session becomes ESTABLISHED and gets its rx thread in one step:
     * pool_km_close_session leaves a session that is still IDLE alone, so
     * it never frees the socket under a thread it does not know about. */
    pool_km_mutex_lock(&sess->state_lock);
    sess->state = POOL_STATE_ESTABLISHED;
    if (pool_km_spawn_thread(pool_km_rx_thread_fn, sess, &rx_thr) != 0) {
        sess->state = POOL_STATE_IDLE;
        pool_km_mutex_unlock(&sess->state_lock);
        pool_km_credit_close(sess);
        RtlSecureZeroMemory(&sess->crypto, sizeof(sess->crypto));
        return POOL_WIN_ERR_GENERIC;
    }
    sess->rx_thread = rx_thr;
    pool_km_mutex_unlock(&sess->state_lock);
    pool_km_journal_add(POOL_JOURNAL_CONNECT, is_client ? "connect" : "accept");
    /* spec 14.2: tell the peer this end's limits at once */
    pool_km_credit_heartbeat(sess);
    return sess_idx;
}

int32_t pool_km_close_session(uint32_t idx)
{
    POOL_KM_SESSION *s;
    POOL_KM_SOCKET *sock = NULL;
    PKTHREAD thr = NULL;
    int send_close = 0;

    if (idx >= POOL_MAX_SESSIONS)
        return POOL_WIN_ERR_INVAL;

    s = &g_pool.sessions[idx];
    /* one close at a time: a second caller must not mark the slot free
     * (and let it be reused) while the first is still tearing it down */
    pool_km_mutex_lock(&s->close_lock);
    pool_km_mutex_lock(&s->state_lock);
    if (InterlockedCompareExchange(&s->active, 0, 0) == 0) {
        pool_km_mutex_unlock(&s->state_lock);
        pool_km_mutex_unlock(&s->close_lock);
        return 0;
    }
    if (s->state == POOL_STATE_IDLE) {
        /* a handshake is still installing it; that path frees it on failure */
        pool_km_mutex_unlock(&s->state_lock);
        pool_km_mutex_unlock(&s->close_lock);
        return POOL_WIN_ERR_NOTCONN;
    }

    if (s->sock && s->state == POOL_STATE_ESTABLISHED)
        send_close = 1;
    thr = s->rx_thread;
    s->rx_thread = NULL;
    InterlockedExchange(&s->stop_rx, 1);
    pool_km_mutex_unlock(&s->state_lock);

    if (send_close)
        (void)pool_km_send_packet(s, POOL_PKT_CLOSE, 0, 0, NULL, 0);

    pool_km_mutex_lock(&s->send_lock);
    s->state = POOL_STATE_CLOSING;
    sock = s->sock;
    s->sock = NULL;
    pool_km_mutex_unlock(&s->send_lock);

    if (sock) {
        if (send_close)
            pool_wsk_shutdown(sock);
        else
            pool_wsk_abort(sock);
    }

    KeSetEvent(&s->rx_event, IO_NO_INCREMENT, FALSE);

    if (thr) {
        KeWaitForSingleObject(thr, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(thr);
    }

    if (sock)
        pool_wsk_release(sock);

    pool_km_drain_rx_queue(s);
    pool_km_frag_free_all(s);       /* S02: the rx thread is gone */
    pool_km_credit_close(s);        /* and wakes any sender waiting */

    pool_km_mutex_lock(&s->state_lock);
    pool_km_mutex_lock(&s->crypto_lock);
    RtlSecureZeroMemory(&s->crypto, sizeof(s->crypto));
    RtlSecureZeroMemory(&s->rk_old, sizeof(s->rk_old));
    RtlSecureZeroMemory(&s->rk_alt, sizeof(s->rk_alt));
    s->rk_old_valid = 0;
    s->rk_alt_valid = 0;
    s->rk_pending = 0;
    pool_km_mutex_unlock(&s->crypto_lock);
    RtlZeroMemory(s->session_id, sizeof(s->session_id));
    RtlZeroMemory(s->peer_node_addr, sizeof(s->peer_node_addr));
    s->state = POOL_STATE_IDLE;
    s->flow_owned = FALSE;
    InterlockedExchange(&s->active, 0);
    pool_km_mutex_unlock(&s->state_lock);
    pool_km_mutex_unlock(&s->close_lock);
    pool_km_journal_add(POOL_JOURNAL_DISCONNECT, "close");
    return 0;
}

/* ---- Established Packet Send & Receive ---- */

static int32_t pool_km_send_packet(POOL_KM_SESSION *sess, uint8_t type,
                                   uint16_t flags, uint8_t channel,
                                   const void *payload, uint32_t plen)
{
    uint8_t *pkt = NULL;
    struct pool_header *hdr;
    uint32_t enc_len = 0, total_len;
    uint64_t seq;
    int32_t rc = 0;

    /* payload_len is 16 bits and carries the AEAD tag as well */
    if (!sess || plen > POOL_MAX_PAYLOAD - POOL_TAG_SIZE)
        return POOL_WIN_ERR_INVAL;

    pkt = (uint8_t *)pool_km_zalloc(POOL_HEADER_SIZE + plen + POOL_TAG_SIZE);
    if (!pkt)
        return POOL_WIN_ERR_GENERIC;

    pool_km_mutex_lock(&sess->send_lock);
    if (!sess->sock || sess->state != POOL_STATE_ESTABLISHED) {
        rc = POOL_WIN_ERR_NOTCONN;
        goto out_unlock;
    }

    hdr = (struct pool_header *)pkt;
    hdr->ver_type = pool_make_ver_type(sess->version, type);
    memcpy(hdr->session_id, sess->session_id, POOL_SESSION_ID_SIZE);
    hdr->timestamp = pool_km_be64(pool_km_mono_ns());
    hdr->channel = channel;

    pool_km_mutex_lock(&sess->crypto_lock);
    if (sess->crypto.local_seq >= POOL_KM_SEQ_LIMIT) {
        /* P01: never let the counter (and with it the nonce) wrap */
        pool_km_mutex_unlock(&sess->crypto_lock);
        rc = POOL_WIN_ERR_GENERIC;
        goto out_unlock;
    }
    sess->crypto.local_seq++;
    if (++sess->shadow_local_seq != sess->crypto.local_seq) {
        /* T2 (RT-S02): the counters moved apart -- memory corruption or
         * tampering. Send nothing more on this session. */
        pool_km_mutex_unlock(&sess->crypto_lock);
        pool_km_integrity_fail("sequence counter mismatch (T2, RT-S02)");
        sess->state = POOL_STATE_CLOSING;
        pool_wsk_abort(sess->sock);
        KeSetEvent(&sess->rx_event, IO_NO_INCREMENT, FALSE);
        rc = POOL_WIN_ERR_IO;
        goto out_unlock;
    }
    sess->crypto.packets_since_rekey++;
    sess->pkts_since_rekey++;
    seq = sess->crypto.local_seq;
    hdr->seq = pool_km_be64(seq);
    hdr->ack = pool_km_be64(sess->crypto.remote_seq);

    if (payload && plen > 0) {
        if (pool_km_packet_encrypt(&sess->crypto, (const uint8_t *)payload, plen,
                                   pkt + POOL_HEADER_SIZE, &enc_len, seq) != 0) {
            pool_km_mutex_unlock(&sess->crypto_lock);
            rc = POOL_WIN_ERR_GENERIC;
            goto out_unlock;
        }
        flags |= POOL_FLAG_ENCRYPTED;
    }
    hdr->flags = pool_km_be16(flags);
    hdr->payload_len = pool_km_be16((uint16_t)enc_len);

    if (pool_km_packet_hmac(&sess->crypto, pkt, POOL_HEADER_SIZE + enc_len,
                            hdr->hmac) != 0) {
        pool_km_mutex_unlock(&sess->crypto_lock);
        rc = POOL_WIN_ERR_GENERIC;
        goto out_unlock;
    }
    pool_km_mutex_unlock(&sess->crypto_lock);

    total_len = POOL_HEADER_SIZE + enc_len;
    sess->last_send_ns = pool_km_mono_ns();
    rc = pool_wsk_send_all(sess->sock, pkt, total_len, 5000);
    if (rc >= 0) {
        sess->packets_sent++;
        sess->bytes_sent += total_len;
        rc = 0;
    } else {
        /* A packet may have been cut off mid-stream; every later packet
         * would be misframed at the peer. End the session instead. */
        sess->state = POOL_STATE_CLOSING;
        pool_wsk_abort(sess->sock);
        KeSetEvent(&sess->rx_event, IO_NO_INCREMENT, FALSE);
    }

out_unlock:
    pool_km_mutex_unlock(&sess->send_lock);
    pool_km_free(pkt);
    return rc;
}

/*
 * Reads one packet and authenticates it. Keys tried: the current ones, then
 * during a rekey the previous keys (rk_old) and, on a responder, the keys
 * an initiator that switched without waiting uses (rk_alt). The first
 * packet under the current keys retires the other two.
 *
 * Returns 0 (payload decrypted in place, *plain_len_out set),
 * POOL_KM_RX_DROP for an authentic packet that is discarded -- a replay or
 * a packet older than the window (N02), or a payload sent unencrypted --
 * or a negative error that ends the session (I/O, failed authentication).
 */
static int32_t pool_km_recv_packet(POOL_KM_SESSION *sess,
                                   POOL_KM_SOCKET *sock,
                                   struct pool_header *hdr,
                                   uint8_t *pkt_buf,
                                   uint32_t *plain_len_out)
{
    POOL_KM_CRYPTO *cs = NULL;
    struct pool_km_replay *win = NULL;
    uint8_t saved_hmac[POOL_HMAC_SIZE];
    uint8_t *dec = NULL;
    uint32_t plen, dec_len = 0, dec_cap = 0;
    uint16_t flags;
    uint64_t seq;
    int32_t rc;
    int current = 0;

    rc = pool_wsk_recv_all(sock, pkt_buf, POOL_HEADER_SIZE, 0);
    if (rc < 0)
        return rc;

    memcpy(hdr, pkt_buf, POOL_HEADER_SIZE);
    plen = pool_km_be16(hdr->payload_len);
    if (plen > 0) {
        rc = pool_wsk_recv_all(sock, pkt_buf + POOL_HEADER_SIZE, plen,
                               POOL_NET_TIMEOUT_MS);
        if (rc < 0)
            return rc;
        dec_cap = plen;
        dec = (uint8_t *)pool_km_alloc(dec_cap);
        if (!dec)
            return POOL_WIN_ERR_GENERIC;
    }

    memcpy(saved_hmac, ((struct pool_header *)pkt_buf)->hmac, POOL_HMAC_SIZE);
    RtlZeroMemory(((struct pool_header *)pkt_buf)->hmac, POOL_HMAC_SIZE);
    seq = pool_km_be64(hdr->seq);
    flags = pool_km_be16(hdr->flags);

    pool_km_mutex_lock(&sess->crypto_lock);
    if (pool_km_packet_hmac_verify(&sess->crypto, pkt_buf,
                                   POOL_HEADER_SIZE + plen, saved_hmac) == 0) {
        cs = &sess->crypto;
        win = &sess->rx_win;
        current = 1;
    } else if (sess->rk_old_valid &&
               pool_km_packet_hmac_verify(&sess->rk_old, pkt_buf,
                                          POOL_HEADER_SIZE + plen,
                                          saved_hmac) == 0) {
        cs = &sess->rk_old;
        win = &sess->rk_old_win;
    } else if (sess->rk_alt_valid &&
               pool_km_packet_hmac_verify(&sess->rk_alt, pkt_buf,
                                          POOL_HEADER_SIZE + plen,
                                          saved_hmac) == 0) {
        cs = &sess->rk_alt;
        win = &sess->rk_alt_win;
    }
    if (!cs) {
        rc = POOL_WIN_ERR_CONNRESET;
        goto out;
    }

    /* N02: replays and packets behind the window are dropped silently;
     * so is any payload sent without encryption (there is no plaintext
     * mode). */
    if (pool_km_replay_check(win, seq) != 0 ||
        (plen > 0 && !(flags & POOL_FLAG_ENCRYPTED))) {
        rc = POOL_KM_RX_DROP;
        goto out;
    }

    if (plen > 0 &&
        pool_km_packet_decrypt(cs, pkt_buf + POOL_HEADER_SIZE, plen,
                               dec, &dec_len, seq) != 0) {
        rc = POOL_WIN_ERR_CONNRESET;
        goto out;
    }

    /* a gap in the peer's sequence is loss (telemetry); the first packet
     * under new keys has nothing to compare with */
    if (current && win->seen && seq > win->top + 1) {
        uint64_t gap = seq - win->top - 1;
        sess->packets_lost += gap > POOL_KM_LOSS_GAP_MAX
                              ? POOL_KM_LOSS_GAP_MAX : gap;
    }
    pool_km_replay_commit(win, seq);
    if (current && (sess->rk_old_valid || sess->rk_alt_valid ||
                    sess->rk_pending)) {
        /* the peer sends under the new keys: the rekey has settled */
        RtlSecureZeroMemory(&sess->rk_old, sizeof(sess->rk_old));
        RtlSecureZeroMemory(&sess->rk_alt, sizeof(sess->rk_alt));
        sess->rk_old_valid = 0;
        sess->rk_alt_valid = 0;
        sess->rk_pending = 0;
    }
    sess->crypto.remote_seq = seq;
    sess->pkts_since_rekey++;
    rc = 0;

out:
    pool_km_mutex_unlock(&sess->crypto_lock);

    if (rc == 0) {
        uint64_t now = pool_km_mono_ns();
        if (plen > 0) {
            memcpy(pkt_buf + POOL_HEADER_SIZE, dec, dec_len);
            plen = dec_len;
        }
        sess->last_recv_ns = now;
        /* RTT: an ACK to the last packet this end sent */
        if (pool_pkt_type(hdr) == POOL_PKT_ACK &&
            pool_km_be64(hdr->ack) == sess->crypto.local_seq &&
            sess->last_send_ns && now >= sess->last_send_ns)
            pool_km_rtt_sample(sess, now - sess->last_send_ns);
        sess->packets_recv++;
        sess->bytes_recv += POOL_HEADER_SIZE + plen;
        *plain_len_out = plen;
    }
    if (dec) {
        RtlSecureZeroMemory(dec, dec_cap);
        pool_km_free(dec);
    }
    return rc;
}

/*
 * DATA from the peer. Returns -1 when the session must end, and the caller
 * closes it with CLOSE OVERLOAD: the message is past its channel's credit
 * (spec 14.5: a protocol error, recorded in the journal), or there is no
 * memory for a message within credit, which is never dropped quietly.
 */
static int pool_km_rx_data(POOL_KM_SESSION *sess, const struct pool_header *hdr,
                           const uint8_t *payload, uint32_t plen)
{
    uint16_t flags = pool_km_be16(hdr->flags);
    uint8_t channel = hdr->channel;
    uint8_t *data = NULL;
    uint32_t len = 0;

    if (flags & POOL_FLAG_FRAGMENT) {
        int rc = pool_km_frag_input(sess, flags, hdr->channel, payload, plen,
                                    &data, &len, &channel);
        if (rc == 0 || rc == -1)
            return 0;       /* more to come, or a refused fragment */
        if (rc == -2)
            goto overrun;
        if (rc < 0)
            goto nomem;
    } else {
        if (pool_km_credit_take(sess, channel, plen) != 0)
            goto overrun;
        if (plen == 0) {
            /* an empty message: counted, nothing to deliver */
            pool_km_credit_used(sess, channel, 0);
            return 0;
        }
        if (pool_km_rx_mem_charge(plen) != 0)
            goto nomem;
        data = (uint8_t *)pool_km_alloc(plen);
        if (!data) {
            pool_km_rx_mem_uncharge(plen);
            goto nomem;
        }
        memcpy(data, payload, plen);
        len = plen;
    }
    if (pool_km_rx_enqueue(sess, channel, data, len) == 0)
        return 0;

nomem:
    pool_km_journal_add(POOL_JOURNAL_ERROR, "rx-no-memory");
    return -1;

overrun:
    pool_km_proto_error(sess, POOL_PKT_DATA, "DATA past its channel's credit");
    pool_km_journal_add(POOL_JOURNAL_ERROR, "credit-overrun");
    return -1;
}

/* ---- Rekey (spec 4.4, P06, RT-S03) ----
 *
 * A REKEY carries a new X25519 public key; this engine appends a be32
 * epoch that rises with every REKEY it sends (P06). Linux and the browser
 * client send the bare key and read only the first 32 bytes. Both ends
 * then derive traffic keys from ECDH between their newest keys. Sequence
 * numbers carry on (P01 bounds them), so the peer's replay window keeps
 * accepting what follows.
 *
 * Initiator: sends REKEY{a} under the current keys and switches at once
 * to ECDH(a, peer key) -- what a Linux or browser peer computes when it
 * takes a REKEY. A Windows peer answers REKEY{b} instead; on that answer
 * the initiator moves to ECDH(a, b).
 * Responder: answers REKEY{b} under the current keys -- a Linux initiator
 * keeps its old keys until this answer arrives -- and switches to
 * ECDH(b, x), still accepting ECDH(own previous key, x) from an initiator
 * that switched at once (rk_alt).
 * Either way, packets under the previous keys stay acceptable (rk_old)
 * until the peer is seen using the new ones.
 *
 * Only one end starts rekeys on time: the client after
 * POOL_KM_REKEY_CLIENT_SEC, ahead of a Linux peer's hourly rekey; the
 * server only after POOL_KM_REKEY_SERVER_SEC, i.e. when its client never
 * rekeys (the browser client). The two never start together.
 */

static int pool_km_rekey_derive(const uint8_t priv[32], const uint8_t pub[32],
                                POOL_KM_CRYPTO *out)
{
    if (pool_km_x25519_shared(priv, pub, out->shared_secret) != 0)
        return -1;
    return pool_km_derive_traffic_keys(out);
}

static void pool_km_rekey_payload(uint8_t out[POOL_KM_REKEY_PAYLOAD],
                                  const uint8_t pub[32], uint64_t epoch)
{
    int b;

    /*
     * Round-5 (P06): payload = be64(epoch) || 32-byte pubkey. The epoch
     * prefix rises with every REKEY this end sends, so a peer can tell a
     * fresh REKEY from a delayed or replayed one and the two ends agree on
     * which key material is newer. Big-endian, 8 bytes, ahead of the key.
     *
     * The lexicographic session_id tie-break the spec also asks for is NOT
     * implemented here: this engine generates the session id locally
     * (pool_km_random in the handshake) and both ends use the SAME sid, so
     * the two ids are equal and a lexicographic comparison cannot pick a
     * winner. A real tie-break needs the two ends to derive distinct,
     * comparable ids -- a change to the shared handshake, not to this file.
     */
    for (b = 0; b < 8; b++)
        out[b] = (uint8_t)(epoch >> (56 - 8 * b));
    memcpy(out + 8, pub, POOL_KEY_SIZE);
}

/* crypto_lock held: make nk the current keys */
static void pool_km_rekey_install(POOL_KM_SESSION *sess, const POOL_KM_CRYPTO *nk,
                                  const uint8_t *local_priv,
                                  const uint8_t *local_pub,
                                  const uint8_t *remote_pub)
{
    POOL_KM_CRYPTO *c = &sess->crypto;

    if (local_priv) {
        memcpy(c->local_privkey, local_priv, POOL_KEY_SIZE);
        memcpy(c->local_pubkey, local_pub, POOL_KEY_SIZE);
    }
    if (remote_pub)
        memcpy(c->remote_pubkey, remote_pub, POOL_KEY_SIZE);
    memcpy(c->shared_secret, nk->shared_secret, POOL_KEY_SIZE);
    memcpy(c->session_key, nk->session_key, POOL_KEY_SIZE);
    memcpy(c->hmac_key, nk->hmac_key, POOL_KEY_SIZE);
    c->packets_since_rekey = 0;
    RtlZeroMemory(&sess->rx_win, sizeof(sess->rx_win));
    sess->pkts_since_rekey = 0;
    sess->last_rekey_ns = pool_km_mono_ns();
}

/* crypto_lock held: keep the current keys acceptable for a while
 * (at most POOL_KM_REKEY_OLD_SEC; see pool_km_heartbeat_one) */
static void pool_km_rekey_keep_old(POOL_KM_SESSION *sess)
{
    sess->rk_old = sess->crypto;
    sess->rk_old_win = sess->rx_win;
    sess->rk_old_valid = 1;
    sess->rk_since_ns = pool_km_mono_ns();
}

/* Starts a rekey (heartbeat thread). */
static int32_t pool_km_rekey_initiate(POOL_KM_SESSION *sess)
{
    POOL_KM_CRYPTO *nk;
    uint8_t priv[32], pub[32], payload[POOL_KM_REKEY_PAYLOAD];
    uint64_t epoch = 0;
    int32_t rc = 0;
    int done = 0;

    nk = (POOL_KM_CRYPTO *)pool_km_zalloc(sizeof(*nk));
    if (!nk)
        return POOL_WIN_ERR_GENERIC;

    /* send_lock: nothing else is sent between the REKEY and the switch */
    pool_km_mutex_lock(&sess->send_lock);
    if (!sess->sock || sess->state != POOL_STATE_ESTABLISHED)
        goto out;
    if (pool_km_x25519_keypair(priv, pub) != 0) {
        rc = POOL_WIN_ERR_GENERIC;
        goto out;
    }

    pool_km_mutex_lock(&sess->crypto_lock);
    if (sess->rk_pending || sess->rk_old_valid) {
        /* the previous rekey has not settled yet */
        pool_km_mutex_unlock(&sess->crypto_lock);
        goto out;
    }
    if (pool_km_rekey_derive(priv, sess->crypto.remote_pubkey, nk) != 0)
        rc = POOL_WIN_ERR_GENERIC;
    /* P06: the epoch rises with every REKEY this end sends. A peer with a
     * lexicographically lower session_id wins a simultaneous rekey (see
     * pool_km_rx_rekey); this end only starts on its own timer. */
    epoch = sess->rekey_epoch_tx + 1;
    pool_km_mutex_unlock(&sess->crypto_lock);
    if (rc != 0)
        goto out;

    pool_km_rekey_payload(payload, pub, epoch);
    rc = pool_km_send_packet(sess, POOL_PKT_REKEY, 0, 0, payload,
                             sizeof(payload));
    if (rc != 0)
        goto out;

    pool_km_mutex_lock(&sess->crypto_lock);
    pool_km_rekey_keep_old(sess);
    sess->rk_alt_valid = 0;
    pool_km_rekey_install(sess, nk, priv, pub, NULL);
    sess->rk_pending = 1;
    sess->rekey_epoch_tx = epoch;
    sess->rekey_count++;
    sess->telemetry.rekey_count = sess->rekey_count;
    pool_km_mutex_unlock(&sess->crypto_lock);
    done = 1;

out:
    pool_km_mutex_unlock(&sess->send_lock);
    RtlSecureZeroMemory(priv, sizeof(priv));
    RtlSecureZeroMemory(nk, sizeof(*nk));
    pool_km_free(nk);
    if (done)
        pool_km_journal_add(POOL_JOURNAL_REKEY, "initiate");
    return rc;
}

/* REKEY from the peer (rx thread). Negative only when the answer could not
 * be sent, which ends the session. */
static int32_t pool_km_rx_rekey(POOL_KM_SESSION *sess, const uint8_t *p,
                                uint32_t plen)
{
    POOL_KM_CRYPTO *kb, *kalt;
    uint8_t priv[32], pub[32], payload[POOL_KM_REKEY_PAYLOAD];
    const uint8_t *peer_key;
    uint64_t epoch_in = 0, epoch = 0;
    int32_t rc = 0;
    int done = 0;
    int has_epoch;

    if (plen < POOL_KEY_SIZE) {
        pool_km_proto_error(sess, POOL_PKT_REKEY, "short REKEY");
        return 0;
    }
    /*
     * Round-5 (P06): the peer's REKEY carries be64(epoch) || pubkey when it
     * is at least 8 + POOL_KEY_SIZE bytes. A bare 32-byte key (a Linux or
     * browser peer that has not moved to the epoch prefix yet) is still
     * accepted and read as "no epoch", so the two ends stay wire-compatible
     * during the transition.
     */
    has_epoch = (plen >= 8 + POOL_KEY_SIZE);
    peer_key = has_epoch ? p + 8 : p;
    if (has_epoch) {
        int b;

        for (b = 0; b < 8; b++)
            epoch_in = (epoch_in << 8) | p[b];
        /* P06: refuse an equal or older epoch -- a delayed or replayed
         * REKEY must not move the keys back. Do not rekey; log and drop. */
        if (epoch_in <= sess->rekey_epoch_rx) {
            pool_km_notice("POOL: session %d refused REKEY epoch %llu "
                           "(last %llu)\n",
                           (int)(sess - g_pool.sessions),
                           (unsigned long long)epoch_in,
                           (unsigned long long)sess->rekey_epoch_rx);
            return 0;
        }
    }

    kb = (POOL_KM_CRYPTO *)pool_km_zalloc(sizeof(*kb));
    kalt = (POOL_KM_CRYPTO *)pool_km_zalloc(sizeof(*kalt));
    if (!kb || !kalt) {
        pool_km_free(kb);
        pool_km_free(kalt);
        return 0;
    }

    pool_km_mutex_lock(&sess->send_lock);
    pool_km_mutex_lock(&sess->crypto_lock);
    if (sess->rk_pending) {
        /* Our own REKEY is outstanding and the peer answered -- or, if the
         * peer started one at the same moment, this is its REKEY crossing
         * ours. Both ends now use ECDH(our new key, the peer's). (The
         * spec's lexicographic session_id tie-break is not applied here:
         * both ends derive the SAME session id, so there is nothing to
         * break the tie with -- see pool_km_rekey_payload.) */
        if (pool_km_rekey_derive(sess->crypto.local_privkey, peer_key, kb) == 0) {
            /* If the peer started a rekey at the same moment, what it sent
             * before seeing ours used ECDH(our previous key, its key). */
            sess->rk_alt_valid =
                sess->rk_old_valid &&
                pool_km_rekey_derive(sess->rk_old.local_privkey, peer_key,
                                     kalt) == 0;
            if (sess->rk_alt_valid) {
                sess->rk_alt = *kalt;
                RtlZeroMemory(&sess->rk_alt_win,
                              sizeof(sess->rk_alt_win));
            }
            pool_km_rekey_install(sess, kb, NULL, NULL, peer_key);
            sess->rk_pending = 0;
            if (epoch_in)
                sess->rekey_epoch_rx = epoch_in;
        }
        pool_km_mutex_unlock(&sess->crypto_lock);
        goto out;
    }
    pool_km_mutex_unlock(&sess->crypto_lock);

    /* The peer started it: answer with a new key of our own. */
    if (!sess->sock || sess->state != POOL_STATE_ESTABLISHED ||
        pool_km_x25519_keypair(priv, pub) != 0)
        goto out;

    pool_km_mutex_lock(&sess->crypto_lock);
    if (pool_km_rekey_derive(priv, peer_key, kb) != 0 ||
        pool_km_rekey_derive(sess->crypto.local_privkey, peer_key, kalt) != 0) {
        pool_km_mutex_unlock(&sess->crypto_lock);
        goto out;                   /* unusable key: ignore the REKEY */
    }
    epoch = sess->rekey_epoch_tx + 1;
    pool_km_mutex_unlock(&sess->crypto_lock);

    pool_km_rekey_payload(payload, pub, epoch);
    rc = pool_km_send_packet(sess, POOL_PKT_REKEY, 0, 0, payload,
                             sizeof(payload));
    if (rc != 0)
        goto out;

    pool_km_mutex_lock(&sess->crypto_lock);
    pool_km_rekey_keep_old(sess);
    sess->rk_alt = *kalt;
    RtlZeroMemory(&sess->rk_alt_win, sizeof(sess->rk_alt_win));
    sess->rk_alt_valid = 1;
    pool_km_rekey_install(sess, kb, priv, pub, peer_key);
    sess->rekey_epoch_tx = epoch;
    if (epoch_in)
        sess->rekey_epoch_rx = epoch_in;
    sess->rekey_count++;
    sess->telemetry.rekey_count = sess->rekey_count;
    pool_km_mutex_unlock(&sess->crypto_lock);
    done = 1;

out:
    pool_km_mutex_unlock(&sess->send_lock);
    RtlSecureZeroMemory(priv, sizeof(priv));
    RtlSecureZeroMemory(kb, sizeof(*kb));
    RtlSecureZeroMemory(kalt, sizeof(*kalt));
    pool_km_free(kb);
    pool_km_free(kalt);
    if (done)
        pool_km_journal_add(POOL_JOURNAL_REKEY, "peer");
    return rc;
}

/* ---- Heartbeat, dead-peer detection and timed rekey ---- */

static void pool_km_heartbeat_one(POOL_KM_SESSION *sess)
{
    uint64_t now, last, due, pkts;

    if (InterlockedCompareExchange(&sess->active, 0, 0) == 0 ||
        sess->state != POOL_STATE_ESTABLISHED)
        return;

    now = pool_km_mono_ns();
    last = sess->last_recv_ns;
    if (now > last && now - last > g_pool.dead_peer_ns) {
        /* not even an ACK to our heartbeats: end the session */
        pool_km_mutex_lock(&sess->send_lock);
        if (sess->sock && sess->state == POOL_STATE_ESTABLISHED) {
            sess->state = POOL_STATE_CLOSING;
            pool_wsk_abort(sess->sock);
            KeSetEvent(&sess->rx_event, IO_NO_INCREMENT, FALSE);
        }
        pool_km_mutex_unlock(&sess->send_lock);
        return;
    }

    /* spec 5.4: previous keys a peer never moved off are wiped anyway */
    pool_km_mutex_lock(&sess->crypto_lock);
    if ((sess->rk_old_valid || sess->rk_alt_valid || sess->rk_pending) &&
        now > sess->rk_since_ns &&
        now - sess->rk_since_ns > (uint64_t)POOL_KM_REKEY_OLD_SEC * POOL_KM_HS_NSEC) {
        RtlSecureZeroMemory(&sess->rk_old, sizeof(sess->rk_old));
        RtlSecureZeroMemory(&sess->rk_alt, sizeof(sess->rk_alt));
        sess->rk_old_valid = 0;
        sess->rk_alt_valid = 0;
        sess->rk_pending = 0;
    }
    pool_km_mutex_unlock(&sess->crypto_lock);

    pool_km_telemetry_update(sess, now);
    pool_km_credit_heartbeat(sess);     /* telemetry and credit, spec 14.4 */

    due = sess->is_client ? g_pool.rekey_client_ns : g_pool.rekey_server_ns;
    pkts = sess->is_client ? POOL_KM_REKEY_CLIENT_PKTS : POOL_KM_REKEY_SERVER_PKTS;
    last = sess->last_rekey_ns;
    if ((now > last && now - last >= due) || sess->pkts_since_rekey >= pkts)
        (void)pool_km_rekey_initiate(sess);
}

static VOID pool_km_heartbeat_fn(PVOID ctx)
{
    UNREFERENCED_PARAMETER(ctx);

    while (InterlockedCompareExchange(&g_pool.hb_stop, 0, 0) == 0) {
        LARGE_INTEGER to;
        int i;

        to.QuadPart = -(LONGLONG)(g_pool.hb_interval_ns / 100ULL);
        (void)KeWaitForSingleObject(&g_pool.hb_event, Executive, KernelMode,
                                    FALSE, &to);
        if (InterlockedCompareExchange(&g_pool.hb_stop, 0, 0) != 0)
            break;
        pool_km_integrity_tick();
        for (i = 0; i < POOL_MAX_SESSIONS; i++)
            pool_km_heartbeat_one(&g_pool.sessions[i]);
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

/*
 * DISCOVER from the peer (spec section 6, linux/pool_mtu.c). An MTU probe
 * is echoed back with flags 0, which is how the prober knows the answer.
 * Linux sends its probes without REQUIRE_ACK, so both forms are answered;
 * this engine never probes, so no DISCOVER is an answer to it. A DISCOVER
 * with TELEMETRY is the peer-list exchange, which this engine does not
 * take part in. P05: answers per session are limited to a burst of
 * POOL_KM_DISCOVER_BURST, then one a second.
 */
static void pool_km_rx_discover(POOL_KM_SESSION *sess, uint16_t flags,
                                const uint8_t *payload, uint32_t plen)
{
    uint64_t now;

    if (flags & POOL_FLAG_TELEMETRY)
        return;
    if (plen < sizeof(uint16_t)) {
        pool_km_proto_error(sess, POOL_PKT_DISCOVER, "short DISCOVER");
        return;
    }
    now = pool_km_mono_ns();
    if (now > sess->disc_refill_ns) {
        uint64_t add = (now - sess->disc_refill_ns) / POOL_KM_HS_NSEC;

        if (add > 0) {
            uint64_t t = (uint64_t)sess->disc_tokens + add;

            sess->disc_tokens = (uint32_t)(t > POOL_KM_DISCOVER_BURST
                                           ? POOL_KM_DISCOVER_BURST : t);
            sess->disc_refill_ns += add * POOL_KM_HS_NSEC;
        }
    }
    if (sess->disc_tokens == 0)
        return;
    sess->disc_tokens--;
    (void)pool_km_send_packet(sess, POOL_PKT_DISCOVER, 0, 0, payload, plen);
}

static VOID pool_km_rx_thread_fn(PVOID ctx)
{
    POOL_KM_SESSION *sess = (POOL_KM_SESSION *)ctx;
    /* close_session clears sess->sock but frees the socket only after this
     * thread has ended, so this copy stays valid for the thread's life */
    POOL_KM_SOCKET *sock = sess->sock;
    uint8_t *pkt_buf = (uint8_t *)pool_km_alloc(POOL_KM_PKT_BUF_SIZE);
    struct pool_header hdr;
    int graceful = 0;

    if (!pkt_buf) {
        sess->state = POOL_STATE_CLOSING;
        KeSetEvent(&sess->rx_event, IO_NO_INCREMENT, FALSE);
        PsTerminateSystemThread(STATUS_INSUFFICIENT_RESOURCES);
        return;
    }

    while (InterlockedCompareExchange(&sess->stop_rx, 0, 0) == 0 &&
           InterlockedCompareExchange(&sess->active, 0, 0) != 0 &&
           sess->state == POOL_STATE_ESTABLISHED) {
        const uint8_t *payload = pkt_buf + POOL_HEADER_SIZE;
        uint32_t plen = 0;
        int32_t rc = pool_km_recv_packet(sess, sock, &hdr, pkt_buf, &plen);
        uint8_t pkt_type;

        if (rc == POOL_KM_RX_DROP)
            continue;
        if (rc < 0)
            break;

        pkt_type = pool_pkt_type(&hdr);

        /* RT-S05: the state machine decides what a session processes */
        if (!pool_state_valid_pkt(sess->state, pkt_type)) {
            pool_km_proto_error(sess, pkt_type, "type not valid in this state");
            continue;
        }

        if (pkt_type == POOL_PKT_DATA) {
            if (pool_km_rx_data(sess, &hdr, payload, plen) < 0) {
                uint8_t code = POOL_ERR_OVERLOAD;      /* spec 14.5 */
                (void)pool_km_send_packet(sess, POOL_PKT_CLOSE, 0, 0, &code, 1);
                graceful = 1;
                break;
            }
        } else if (pkt_type == POOL_PKT_HEARTBEAT) {
            /* a malformed HEARTBEAT is ignored: no ACK */
            if (pool_km_rx_heartbeat(sess, payload, plen) == 0)
                (void)pool_km_send_packet(sess, POOL_PKT_ACK, 0, 0, NULL, 0);
        } else if (pkt_type == POOL_PKT_REKEY) {
            if (pool_km_rx_rekey(sess, payload, plen) < 0)
                break;
        } else if (pkt_type == POOL_PKT_DISCOVER) {
            pool_km_rx_discover(sess, pool_km_be16(hdr.flags), payload, plen);
        } else if (pkt_type == POOL_PKT_CLOSE) {
            sess->state = pool_state_transition(sess->state, POOL_PKT_CLOSE);
            pool_km_journal_add(POOL_JOURNAL_DISCONNECT, "peer-close");
            graceful = 1;
            break;
        }
        /* ACK: RTT was taken in recv_packet. CONFIG and ROLLBACK (this
         * engine has no runtime configuration), JOURNAL, INTEGRITY and the
         * DISCOVER peer exchange are not implemented here and are ignored;
         * an INTEGRITY challenge goes unanswered. */
    }

    sess->state = POOL_STATE_CLOSING;
    /* Nothing more can be received: shut the connection down so the peer
     * learns at once rather than at its dead-peer timeout. Graceful on CLOSE
     * so the packet flushes; abortive otherwise. (After
     * pool_km_close_session's own shutdown/abort this does nothing; the
     * socket is freed only once this thread has ended.) When
     * pool_km_close_session stopped this thread, it shuts the socket down
     * itself after its CLOSE: an abort here first would reset the
     * connection and could lose that CLOSE. */
    if (InterlockedCompareExchange(&sess->stop_rx, 0, 0) != 0)
        ;
    else if (graceful)
        pool_wsk_shutdown(sock);
    else
        pool_wsk_abort(sock);
    KeSetEvent(&sess->rx_event, IO_NO_INCREMENT, FALSE);
    pool_km_credit_end(sess);
    pool_km_free(pkt_buf);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* ---- Server Side Handshake & Accept Loop ---- */

static int32_t pool_km_hs_on_init(POOL_KM_SOCKET *sock,
                                  const struct pool_header *hdr,
                                  uint8_t *rx, uint32_t plen,
                                  const uint8_t ip[16],
                                  uint8_t *tx,
                                  struct pool_km_hs_keys *k,
                                  uint8_t version)
{
    struct pool_hs2_init in;
    struct pool_hs2_chal ch;
    uint64_t ts = pool_km_be64(hdr->timestamp);
    uint64_t now_ns = pool_km_unix_ns();
    uint32_t kel_len = 0, n = 0, cap;
    uint16_t chal_fixed;
    size_t clen;
    int32_t ret;

    if (pool_hs2_init_parse(rx, plen, &in) != 0)
        return POOL_WIN_ERR_CONNRESET;

    if (!pool_km_within(ts, now_ns, POOL_KM_HS_TS_WINDOW_NS))
        return POOL_WIN_ERR_TIMEDOUT;
    if (pool_addr_check(in.addr_c) != 0)
        return POOL_WIN_ERR_CONNRESET;
    if (in.addr_c[0] == POOL_ADDR_TYPE_EPHEMERAL) {
        uint8_t want[POOL_ADDR_SIZE];
        if (pool_addr_ephemeral(in.c, want) != 0 ||
            !pool_ct_eq(want, in.addr_c, POOL_ADDR_SIZE))
            return POOL_WIN_ERR_CONNRESET;
    }

    if (!pool_km_hs_take_token()) {
        /* CHALLENGE rate limit (POOL_HS_CHAL_RATE) reached */
        pool_km_hs_send_close(sock, POOL_ERR_OVERLOAD);
        return POOL_WIN_ERR_GENERIC;
    }

    /* A v3 CHALLENGE names a second public key and is 1184 bytes longer,
     * so it must fit inside the INIT that asked for it: pool_km_connect is
     * the other half of that, opening v3 INITs 1184 bytes longer. */
    chal_fixed = pool_hs2_is_pq(version) ? POOL_HS2_CHAL_FIXED_V3
                                         : POOL_HS2_CHAL_FIXED;
    if (plen <= chal_fixed)
        return POOL_WIN_ERR_INVAL;

    cap = plen - chal_fixed;
    if (cap > 0xFFFFu)
        cap = 0xFFFFu;

    RtlZeroMemory(&ch, sizeof(ch));
    ret = pool_km_ident_snapshot(ch.addr_s, &ch.cert_sn, ch.cert_sig, &kel_len,
                                 rx, in.kel_offset, cap, &n);
    if (ret != 0)
        return ret;

    memcpy(ch.s, g_pool.node_pubkey, 32);
    ch.difficulty = pool_km_hs_difficulty();
    ch.epoch = pool_hs2_epoch_of(now_ns / POOL_KM_HS_NSEC);
    memcpy(ch.client_ip, ip, 16);
    ch.kel_total = kel_len;
    ch.kel_offset = in.kel_offset;
    ch.chunk_len = (uint16_t)n;
    ch.chunk = rx;
    /* The responder's KEM key rides in the CHALLENGE beside its X25519
     * static and points into rx, as ch.chunk does; th0 binds it below. */
    if (pool_hs2_is_pq(version))
        ch.kem_pk = g_pool.node_kem_pk;

    ret = pool_km_hs_secret(ch.epoch, 1, k->secret);
    if (ret == 0 && pool_hs2_seed(k->secret, ip, ts, in.e_c, in.c, in.addr_c,
                                  ch.difficulty, ch.epoch, k->seed) != 0)
        ret = POOL_WIN_ERR_GENERIC;
    if (ret == 0 && pool_hs2_th0(in.e_c, in.c, in.addr_c, ts, ch.s, ch.addr_s,
                                 ch.cert_sn, ch.cert_sig, ch.difficulty,
                                 ch.epoch, ip, ch.kem_pk, k->th0) != 0)
        ret = POOL_WIN_ERR_GENERIC;
    if (ret == 0 && pool_km_x25519_shared(g_pool.node_privkey, in.e_c, k->es) != 0)
        ret = POOL_WIN_ERR_CONNRESET;
    if (ret == 0 && pool_hs2_seal_key(k->th0, k->es, k->k_seal) != 0)
        ret = POOL_WIN_ERR_GENERIC;
    if (ret == 0 && pool_km_seal(k->k_seal, k->th0, 32, k->seed, 32, ch.sealed) != 0)
        ret = POOL_WIN_ERR_GENERIC;
    if (ret != 0)
        return ret;

    clen = pool_hs2_chal_build(version, tx, POOL_HS_BUF_SIZE, &ch);
    if (clen == 0 || clen > plen)
        return POOL_WIN_ERR_INVAL;

    return pool_km_send_plain(sock, POOL_PKT_CHALLENGE, version, NULL, tx,
                              (uint32_t)clen, NULL);
}

static int32_t pool_km_hs_on_response(POOL_KM_SOCKET *sock,
                                      const uint8_t *rx, uint32_t plen,
                                      const uint8_t ip[16],
                                      struct pool_km_hs_keys *k,
                                      int *sock_owned,
                                      uint8_t version,
                                      int32_t *out_sess_idx,
                                      BOOLEAN flow_owned)
{
    struct pool_hs2_resp r;
    struct pool_kel_state *cst = NULL;
    POOL_KM_SESSION *sess = NULL;
    int32_t sess_idx = -1, ret = 0;
    uint8_t me_addr[POOL_ADDR_SIZE], me_cert[64], sid[POOL_SESSION_ID_SIZE];
    uint8_t ack[POOL_HS2_ACK_LEN];
    uint64_t me_sn = 0, peer_sn = 0;
    uint64_t now_ns = pool_km_unix_ns();
    uint64_t now_sec = now_ns / POOL_KM_HS_NSEC;
    uint32_t me_kel_len = 0;
    int is_node;

    if (pool_hs2_resp_parse(version, rx, plen, &r) != 0)
        return POOL_WIN_ERR_CONNRESET;

    if (r.ts > now_ns + POOL_KM_HS_TS_WINDOW_NS ||
        (r.ts < now_ns && now_ns - r.ts > (uint64_t)POOL_HS_REPLAY_SEC * POOL_KM_HS_NSEC))
        return POOL_WIN_ERR_TIMEDOUT;
    if (!pool_hs2_epoch_ok(r.epoch, now_sec))
        return POOL_WIN_ERR_TIMEDOUT;
    if (r.difficulty < POOL_HS2_DIFF_MIN || r.difficulty > POOL_HS2_DIFF_MAX)
        return POOL_WIN_ERR_INVAL;

    ret = pool_km_hs_secret(r.epoch, 0, k->secret);
    if (ret != 0)
        return ret;
    if (pool_hs2_seed(k->secret, ip, r.ts, r.e_c, r.c, r.addr_c,
                      r.difficulty, r.epoch, k->seed) != 0)
        return POOL_WIN_ERR_GENERIC;
    if (!pool_hs2_puzzle_ok(k->seed, r.nonce, r.difficulty))
        return POOL_WIN_ERR_CONNRESET;

    ret = pool_km_ident_snapshot(me_addr, &me_sn, me_cert, &me_kel_len,
                                 NULL, 0, 0, NULL);
    if (ret != 0)
        return ret;
    if (pool_hs2_th0(r.e_c, r.c, r.addr_c, r.ts, g_pool.node_pubkey, me_addr,
                     me_sn, me_cert, r.difficulty, r.epoch, ip,
                     pool_hs2_is_pq(version) ? g_pool.node_kem_pk : NULL,
                     k->th0) != 0 ||
        pool_hs2_th1(k->th0, k->seed, r.nonce, k->th1) != 0)
        return POOL_WIN_ERR_GENERIC;

    ret = pool_km_hs_replay(k->th1, now_sec, 0, 0);
    if (ret != 0)
        return ret;

    if (pool_km_x25519_shared(g_pool.node_privkey, r.e_c, k->es) != 0 ||
        pool_km_x25519_shared(g_pool.node_privkey, r.c, k->ss) != 0 ||
        pool_hs2_client_proof(k->th1, k->es, k->ss, k->proof) != 0 ||
        !pool_ct_eq(k->proof, r.proof, POOL_HMAC_SIZE)) {
        pool_km_hs_send_close(sock, POOL_ERR_AUTH_FAIL);
        return POOL_WIN_ERR_CONNRESET;
    }

    /*
     * The KEM half.  The ciphertext was sealed to the public key this
     * engine published in its own CHALLENGE, so Decaps with the matching
     * secret key recovers the initiator's secret; a ciphertext sealed to
     * another key recovers a different one, which shows up as a master
     * secret the ACK's confirm will not match.  FIPS 203 §7.3 makes
     * Decaps total, so there is no error to check here.
     */
    if (pool_hs2_is_pq(version)) {
        if (r.kem_ct == NULL)
            return POOL_WIN_ERR_INVAL;
        if (pool_km_mlkem_decaps(g_pool.node_kem_sk, r.kem_ct, k->kem_ss) != 0)
            return POOL_WIN_ERR_GENERIC;
        k->kem_used = 1;
    }

    if (pool_addr_check(r.addr_c) != 0)
        return POOL_WIN_ERR_CONNRESET;

    is_node = (r.addr_c[0] == POOL_ADDR_TYPE_NODE);
    if (is_node) {
        cst = (struct pool_kel_state *)pool_km_zalloc(sizeof(*cst));
        if (!cst)
            return POOL_WIN_ERR_GENERIC;
        if (pool_kel_verify(r.kel, r.kel_len, cst) != 0 ||
            !pool_ct_eq(cst->addr, r.addr_c, POOL_ADDR_SIZE) ||
            r.cert_sn != cst->sn ||
            pool_hscert_verify(cst, r.cert_sn, r.c, r.cert_sig) != 0 ||
            pool_km_kel_floor(cst->aid, cst->sn, 0) != 0) {
            pool_km_hs_send_close(sock, POOL_ERR_AUTH_FAIL);
            pool_km_free(cst);
            return POOL_WIN_ERR_CONNRESET;
        }
        peer_sn = cst->sn;
    } else {
        uint8_t want[POOL_ADDR_SIZE];
        if (pool_addr_ephemeral(r.c, want) != 0 ||
            !pool_ct_eq(want, r.addr_c, POOL_ADDR_SIZE))
            return POOL_WIN_ERR_CONNRESET;
    }

    ret = pool_km_hs_replay(k->th1, now_sec,
                            r.ts / POOL_KM_HS_NSEC + POOL_HS_REPLAY_SEC + 1, 1);
    if (ret == POOL_WIN_ERR_NOSPC)
        pool_km_hs_send_close(sock, POOL_ERR_OVERLOAD);   /* replay cache full */
    if (ret != 0) {
        pool_km_free(cst);
        return ret;
    }
    if (is_node && cst) {
        (void)pool_km_kel_floor(cst->aid, cst->sn, 1);
        pool_km_free(cst);
        cst = NULL;
    }

    sess = pool_km_session_alloc(&sess_idx);
    if (!sess) {
        pool_km_hs_send_close(sock, POOL_ERR_OVERLOAD);
        return POOL_WIN_ERR_GENERIC;
    }

    if (pool_km_x25519_keypair(k->e_priv, k->e_pub) != 0 ||
        pool_km_random(sid, sizeof(sid)) != 0 ||
        pool_hs2_th2(k->th1, r.proof, k->e_pub, sid, k->th2) != 0 ||
        pool_km_x25519_shared(k->e_priv, r.e_c, k->ee) != 0 ||
        pool_km_x25519_shared(k->e_priv, r.c, k->se) != 0 ||
        pool_hs2_master(k->th2, k->es, k->ss, k->ee, k->se,
                        k->kem_used ? k->kem_ss : NULL, k->master) != 0 ||
        pool_hs2_confirm(k->th2, k->master, k->confirm) != 0) {
        InterlockedExchange(&sess->active, 0);
        return POOL_WIN_ERR_GENERIC;
    }

    memcpy(ack, k->e_pub, 32);
    memcpy(ack + 32, k->confirm, 32);
    ret = pool_km_send_plain(sock, POOL_PKT_ACK, version, sid, ack,
                             sizeof(ack), NULL);
    if (ret != 0) {
        InterlockedExchange(&sess->active, 0);
        return ret;
    }

    *sock_owned = 1;
    ret = pool_km_hs_install(sess, sess_idx, sock, version, sid, k, r.e_c,
                             r.addr_c, peer_sn, FALSE, flow_owned);
    if (ret < 0) {
        sess->sock = NULL;
        *sock_owned = 0;
        InterlockedExchange(&sess->active, 0);
    } else if (out_sess_idx) {
        *out_sess_idx = sess_idx;
    }
    return ret;
}

static void pool_km_hs_serve(POOL_KM_SOCKET *sock, int *sock_owned,
                             int32_t *out_sess_idx, BOOLEAN flow_owned)
{
    struct pool_km_hs_keys *k;
    struct pool_header hdr;
    uint8_t *rx, *tx;
    uint8_t ip[16];
    uint64_t deadline_ns;
    uint8_t hs_version;
    int npkt;

    *sock_owned = 0;
    if (out_sess_idx)
        *out_sess_idx = -1;
    if (pool_wsk_peer_ip(sock, ip, NULL, NULL) != 0)
        return;

    k = (struct pool_km_hs_keys *)pool_km_zalloc(sizeof(*k));
    rx = (uint8_t *)pool_km_alloc(POOL_HS_BUF_SIZE);
    tx = (uint8_t *)pool_km_alloc(POOL_HS_BUF_SIZE);
    if (!k || !rx || !tx) {
        pool_km_free(k);
        pool_km_free(rx);
        pool_km_free(tx);
        return;
    }

    deadline_ns = pool_km_mono_ns() + (uint64_t)POOL_HS_TOTAL_SEC * POOL_KM_HS_NSEC;

    for (npkt = 0; npkt < POOL_HS_MAX_PACKETS; npkt++) {
        uint64_t now_ns = pool_km_mono_ns();
        uint32_t wait_ms, plen = 0;
        int32_t rc;
        uint8_t ptype, version;

        if (now_ns >= deadline_ns)
            break;
        wait_ms = (uint32_t)((deadline_ns - now_ns) / 1000000ULL);
        if (npkt == 0 && wait_ms > POOL_HS_INIT_WAIT_SEC * 1000U)
            wait_ms = POOL_HS_INIT_WAIT_SEC * 1000U;
        if (wait_ms == 0)
            wait_ms = 1;

        rc = pool_km_recv_plain(sock, &hdr, rx, POOL_HS_BUF_SIZE, &plen, wait_ms);
        if (rc != 0)
            break;

        /*
         * The version is the peer's opening statement, checked on the first
         * packet and held for the rest of the handshake.  v4 is X25519
         * alone; v3 is that handshake plus ML-KEM-768, and asking for it
         * requires a responder keypair.
         */
        version = pool_pkt_version(&hdr);
        if (npkt == 0 && version != POOL_VERSION &&
            !(version == POOL_VERSION_PQC && g_pool.kem_present)) {
            pool_km_hs_send_close(sock, POOL_ERR_VERSION_MISMATCH);
            break;
        }
        if (npkt > 0 && version != hs_version) {
            pool_km_hs_send_close(sock, POOL_ERR_VERSION_MISMATCH);
            break;
        }
        hs_version = version;

        ptype = pool_pkt_type(&hdr);
        if (ptype == POOL_PKT_INIT) {
            rc = pool_km_hs_on_init(sock, &hdr, rx, plen, ip, tx, k, version);
            RtlSecureZeroMemory(k, sizeof(*k));
            if (rc != 0)
                break;
        } else if (ptype == POOL_PKT_RESPONSE) {
            rc = pool_km_hs_on_response(sock, rx, plen, ip, k, sock_owned,
                                        version, out_sess_idx, flow_owned);
            if (*sock_owned)
                sock = NULL;
            break;
        } else {
            break;
        }
    }

    RtlSecureZeroMemory(k, sizeof(*k));
    pool_km_free(k);
    pool_km_free(rx);
    pool_km_free(tx);
}

static VOID pool_km_hs_worker_fn(PVOID ctx)
{
    struct pool_km_hs_worker_ctx *w = (struct pool_km_hs_worker_ctx *)ctx;
    int slot = w->slot;
    POOL_KM_SOCKET *sock = w->sock;
    int owned = 0;

    pool_km_free(w);

    pool_km_hs_serve(sock, &owned, NULL, FALSE);

    pool_km_mutex_lock(&g_pool.hs_socks_lock);
    if (g_pool.hs_socks[slot] == sock)
        g_pool.hs_socks[slot] = NULL;
    InterlockedExchange(&g_pool.hs_active[slot], 0);
    InterlockedDecrement(&g_pool.hs_inflight);
    pool_km_mutex_unlock(&g_pool.hs_socks_lock);

    if (!owned)
        pool_wsk_close(sock);

    PsTerminateSystemThread(STATUS_SUCCESS);
}

static int32_t pool_km_accept_async(POOL_KM_SOCKET *csock)
{
    struct pool_km_hs_worker_ctx *w;
    PKTHREAD thr = NULL;
    int i, slot = -1;

    w = (struct pool_km_hs_worker_ctx *)pool_km_alloc(sizeof(*w));
    if (!w)
        return POOL_WIN_ERR_GENERIC;

    pool_km_mutex_lock(&g_pool.hs_socks_lock);
    for (i = 0; i < POOL_HS_MAX_INFLIGHT; i++) {
        if (InterlockedCompareExchange(&g_pool.hs_active[i], 0, 0) == 0) {
            if (g_pool.hs_threads[i]) {
                KeWaitForSingleObject(g_pool.hs_threads[i], Executive,
                                      KernelMode, FALSE, NULL);
                ObDereferenceObject(g_pool.hs_threads[i]);
                g_pool.hs_threads[i] = NULL;
            }
            slot = i;
            InterlockedExchange(&g_pool.hs_active[i], 1);
            InterlockedIncrement(&g_pool.hs_inflight);
            g_pool.hs_socks[i] = csock;
            break;
        }
    }
    pool_km_mutex_unlock(&g_pool.hs_socks_lock);

    if (slot < 0) {
        pool_km_free(w);
        pool_km_hs_send_close(csock, POOL_ERR_OVERLOAD);
        return POOL_WIN_ERR_GENERIC;
    }

    w->slot = slot;
    w->sock = csock;
    if (pool_km_spawn_thread(pool_km_hs_worker_fn, w, &thr) != 0) {
        pool_km_mutex_lock(&g_pool.hs_socks_lock);
        g_pool.hs_socks[slot] = NULL;
        InterlockedExchange(&g_pool.hs_active[slot], 0);
        InterlockedDecrement(&g_pool.hs_inflight);
        pool_km_mutex_unlock(&g_pool.hs_socks_lock);
        pool_km_free(w);
        return POOL_WIN_ERR_GENERIC;
    }

    pool_km_mutex_lock(&g_pool.hs_socks_lock);
    g_pool.hs_threads[slot] = thr;
    pool_km_mutex_unlock(&g_pool.hs_socks_lock);
    return 0;
}

static VOID pool_km_listen_thread_fn(PVOID ctx)
{
    POOL_KM_SOCKET *lsock = (POOL_KM_SOCKET *)ctx;

    while (InterlockedCompareExchange(&g_pool.stop_listen, 0, 0) == 0 &&
           InterlockedCompareExchange(&g_pool.unloading, 0, 0) == 0) {
        POOL_KM_SOCKET *csock = NULL;
        int rc = pool_wsk_accept(lsock, &csock, NULL, NULL, NULL);
        if (rc != 0 || !csock)
            break;
        if (pool_km_accept_async(csock) != 0)
            pool_wsk_close(csock);
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

int32_t pool_km_listen(uint16_t port)
{
    POOL_KM_SOCKET *lsock = NULL;
    PKTHREAD lthr = NULL;
    int32_t rc;

    pool_km_mutex_lock(&g_pool.listen_lock);
    if (g_pool.listening) {
        pool_km_mutex_unlock(&g_pool.listen_lock);
        return 0;
    }

    rc = pool_wsk_listen(port, &lsock);
    if (rc != 0) {
        pool_km_mutex_unlock(&g_pool.listen_lock);
        return rc;
    }

    InterlockedExchange(&g_pool.stop_listen, 0);
    g_pool.listen_sock = lsock;
    g_pool.listen_port = port;
    g_pool.listening = TRUE;
    InterlockedExchange(&g_pool.listen_port_active, (LONG)port);

    rc = pool_km_spawn_thread(pool_km_listen_thread_fn, lsock, &lthr);
    if (rc != 0) {
        g_pool.listen_sock = NULL;
        g_pool.listening = FALSE;
        InterlockedExchange(&g_pool.listen_port_active, 0);
        pool_km_mutex_unlock(&g_pool.listen_lock);
        pool_wsk_close(lsock);
        return rc;
    }
    g_pool.listen_thread = lthr;
    pool_km_mutex_unlock(&g_pool.listen_lock);
    pool_km_journal_add(POOL_JOURNAL_CONNECT, "listen");
    return 0;
}

int32_t pool_km_stop_listen(void)
{
    POOL_KM_SOCKET *lsock = NULL;
    PKTHREAD lthr = NULL;

    pool_km_mutex_lock(&g_pool.listen_lock);
    InterlockedExchange(&g_pool.stop_listen, 1);
    lsock = g_pool.listen_sock;
    lthr = g_pool.listen_thread;
    g_pool.listen_sock = NULL;
    g_pool.listen_thread = NULL;
    g_pool.listening = FALSE;
    InterlockedExchange(&g_pool.listen_port_active, 0);
    pool_km_mutex_unlock(&g_pool.listen_lock);

    if (lsock)
        pool_wsk_abort(lsock);
    if (lthr) {
        KeWaitForSingleObject(lthr, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(lthr);
    }
    if (lsock)
        pool_wsk_release(lsock);

    return 0;
}

/* ---- Client Side Handshake ---- */

static int32_t pool_km_close_code_to_err(const uint8_t *p, uint32_t plen)
{
    if (plen < 1)
        return POOL_WIN_ERR_CONNRESET;
    if (p[0] == POOL_ERR_VERSION_MISMATCH)
        return POOL_WIN_ERR_INVAL;
    return POOL_WIN_ERR_CONNRESET;
}

/*
 * Connects over external_sock when it is given (a stream the caller already
 * has, such as an intercepted TCP flow, pool_km_flow.c) or else over a new
 * WSK connection. external_sock is consumed either way. With
 * POOL_KM_CONNECT_EPHEMERAL_OK and no identity loaded, the client is an
 * ephemeral one (spec 5): a fresh static key C for this connection and the
 * type-2 address made from it.
 */
int32_t pool_km_connect_ex(const struct pool_win_connect_req *req,
                           POOL_KM_SOCKET *external_sock, uint32_t flags)
{
    const uint8_t *c_priv = NULL, *c_pub = NULL;
    struct pool_km_hs_client *c;
    struct pool_hs2_init in;
    struct pool_hs2_resp r;
    struct pool_header hdr;
    POOL_KM_SESSION *sess = NULL;
    POOL_KM_SOCKET *sock = external_sock;
    uint8_t sid[POOL_SESSION_ID_SIZE];
    uint32_t have = 0, init_len, kel_total = 0;
    uint64_t init_ts = 0, nonce = 0;
    uint8_t version;
    uint16_t chal_fixed;
    size_t len;
    uint32_t plen = 0;
    int round;
    int32_t ret, sess_idx = -1;

    /* D: one fixed suite per version, no negotiation.  0 means the default,
     * and asking for the PQC one also requires a responder keypair. */
    if (!req) {
        if (sock)
            pool_wsk_close(sock);
        return POOL_WIN_ERR_INVAL;
    }
    if (req->pool_version == 0)
        version = POOL_VERSION;
    else if (req->pool_version == POOL_VERSION ||
             req->pool_version == POOL_VERSION_PQC)
        version = req->pool_version;
    else
        version = 0xFF;               /* refused below */
    if (version == 0xFF ||
        (version == POOL_VERSION_PQC && !g_pool.kem_present)) {
        if (sock)
            pool_wsk_close(sock);
        return POOL_WIN_ERR_INVAL;
    }
    if (!pool_km_integrity_ok()) {
        if (sock)
            pool_wsk_close(sock);
        return POOL_WIN_ERR_IO;         /* T8: no new sessions */
    }
    if (!pool_km_session_slot_free()) {
        if (sock)
            pool_wsk_close(sock);
        return POOL_WIN_ERR_NOSPC;      /* nothing to install it in */
    }

    c = (struct pool_km_hs_client *)pool_km_zalloc(sizeof(*c));
    if (!c) {
        if (sock)
            pool_wsk_close(sock);
        return POOL_WIN_ERR_GENERIC;
    }

    ret = pool_km_ident_snapshot(c->me_addr, &c->me_sn, c->me_cert,
                                 &c->me_kel_len, c->me_kel, 0,
                                 POOL_KEL_MAX_LEN, NULL);
    if (ret == POOL_WIN_ERR_ENOKEY && (flags & POOL_KM_CONNECT_EPHEMERAL_OK)) {
        if (pool_km_x25519_keypair(c->c_priv, c->c_pub) != 0 ||
            pool_addr_ephemeral(c->c_pub, c->me_addr) != 0) {
            ret = POOL_WIN_ERR_GENERIC;
            goto out;
        }
        c->me_kel_len = 0;
        c_priv = c->c_priv;
        c_pub = c->c_pub;
        ret = 0;
    } else if (ret != 0) {
        goto out;
    } else {
        c_priv = g_pool.node_privkey;
        c_pub = g_pool.node_pubkey;
    }

    if (pool_km_x25519_keypair(c->k.e_priv, c->k.e_pub) != 0) {
        ret = POOL_WIN_ERR_GENERIC;
        goto out;
    }

    if (!sock) {
        ret = pool_wsk_connect(req->peer_addr, req->addr_family, req->peer_port,
                               &sock);
        if (ret != 0)
            goto out;
    }

    RtlZeroMemory(&in, sizeof(in));
    memcpy(in.e_c, c->k.e_pub, 32);
    memcpy(in.c, c_pub, 32);
    memcpy(in.addr_c, c->me_addr, POOL_ADDR_SIZE);

    /*
     * A CHALLENGE is never longer than the INIT that asked for it, and a v3
     * CHALLENGE names a second public key and is 1184 bytes longer.  So a v3
     * client opens with the KEL budget a v2 client would have had, plus the
     * room the KEM key now needs.
     */
    chal_fixed = pool_hs2_is_pq(version) ? POOL_HS2_CHAL_FIXED_V3
                                         : POOL_HS2_CHAL_FIXED;
    init_len = POOL_HS_INIT_LEN +
               (pool_hs2_is_pq(version) ? POOL_MLKEM768_PKBYTES : 0);

    for (round = 0; round < POOL_HS_MAX_PACKETS - 1; round++) {
        in.kel_offset = have;
        if (pool_hs2_init_build(c->tx, init_len, &in) != 0) {
            ret = POOL_WIN_ERR_INVAL;
            goto out;
        }
        ret = pool_km_send_plain(sock, POOL_PKT_INIT, version, NULL, c->tx,
                                 init_len, &init_ts);
        if (ret != 0)
            goto out;

        ret = pool_km_recv_plain(sock, &hdr, c->rx, POOL_HS_BUF_SIZE, &plen,
                                 POOL_HS_INIT_WAIT_SEC * 1000U);
        if (ret != 0)
            goto out;

        if (pool_pkt_type(&hdr) == POOL_PKT_CLOSE) {
            ret = pool_km_close_code_to_err(c->rx, plen);
            goto out;
        }
        if (pool_pkt_version(&hdr) != version ||
            pool_pkt_type(&hdr) != POOL_PKT_CHALLENGE ||
            pool_hs2_chal_parse(version, c->rx, plen, &c->ch) != 0 ||
            c->ch.kel_offset != have) {
            ret = POOL_WIN_ERR_CONNRESET;
            goto out;
        }

        if (round == 0) {
            kel_total = c->ch.kel_total;
            if (kel_total == 0 || kel_total > POOL_KEL_MAX_LEN ||
                (kel_total % POOL_KEL_EVENT_LEN) != 0) {
                ret = POOL_WIN_ERR_CONNRESET;
                goto out;
            }
            if (!pool_is_zero(req->expect_addr, POOL_ADDR_SIZE) &&
                !pool_ct_eq(req->expect_addr, c->ch.addr_s, POOL_ADDR_SIZE)) {
                ret = POOL_WIN_ERR_CONNRESET;
                goto out;
            }
            memcpy(c->s0, c->ch.s, 32);
            memcpy(c->addr0, c->ch.addr_s, POOL_ADDR_SIZE);
            memcpy(c->cert0, c->ch.cert_sig, 64);
            if (c->ch.kem_pk)
                memcpy(c->kem_pk0, c->ch.kem_pk, POOL_MLKEM768_PKBYTES);
            c->sn0 = c->ch.cert_sn;
        } else if (c->ch.kel_total != kel_total ||
                   c->ch.cert_sn != c->sn0 ||
                   !pool_ct_eq(c->ch.s, c->s0, 32) ||
                   !pool_ct_eq(c->ch.addr_s, c->addr0, POOL_ADDR_SIZE) ||
                   !pool_ct_eq(c->ch.cert_sig, c->cert0, 64)) {
            ret = POOL_WIN_ERR_CONNRESET;
            goto out;
        } else if (pool_hs2_is_pq(version) &&
                   (c->ch.kem_pk == NULL ||
                    !pool_ct_eq(c->ch.kem_pk, c->kem_pk0,
                                POOL_MLKEM768_PKBYTES))) {
            ret = POOL_WIN_ERR_CONNRESET;
            goto out;
        }

        memcpy(c->kel + have, c->ch.chunk, c->ch.chunk_len);
        have += c->ch.chunk_len;
        if (have == kel_total)
            break;
        if (c->ch.chunk_len == 0) {
            ret = POOL_WIN_ERR_CONNRESET;
            goto out;
        }
        init_len = chal_fixed + (kel_total - have);
        if (init_len > POOL_HS_BUF_SIZE)
            init_len = POOL_HS_BUF_SIZE;
        if (init_len < POOL_HS2_INIT_MIN)
            init_len = POOL_HS2_INIT_MIN;
    }

    if (have != kel_total) {
        ret = POOL_WIN_ERR_CONNRESET;
        goto out;
    }

    if (pool_kel_verify(c->kel, have, &c->st) != 0 ||
        !pool_ct_eq(c->st.addr, c->ch.addr_s, POOL_ADDR_SIZE) ||
        c->ch.cert_sn != c->st.sn ||
        pool_hscert_verify(&c->st, c->ch.cert_sn, c->ch.s, c->ch.cert_sig) != 0) {
        ret = POOL_WIN_ERR_CONNRESET;
        goto out;
    }

    ret = pool_km_kel_floor(c->st.aid, c->st.sn, 0);
    if (ret != 0)
        goto out;

    if (pool_km_x25519_shared(c->k.e_priv, c->ch.s, c->k.es) != 0 ||
        pool_hs2_th0(in.e_c, in.c, in.addr_c, init_ts, c->ch.s,
                     c->ch.addr_s, c->ch.cert_sn, c->ch.cert_sig,
                     c->ch.difficulty, c->ch.epoch, c->ch.client_ip,
                     c->ch.kem_pk, c->k.th0) != 0 ||
        pool_hs2_seal_key(c->k.th0, c->k.es, c->k.k_seal) != 0 ||
        pool_km_open(c->k.k_seal, c->k.th0, 32, c->ch.sealed,
                     POOL_HS2_SEALED_LEN, c->k.seed) != 0) {
        ret = POOL_WIN_ERR_CONNRESET;
        goto out;
    }

    /*
     * Seal to the KEM key the server just proved.  th0 binds it, so the
     * seal opening above is what makes this ciphertext one the right secret
     * key can open.
     */
    if (pool_hs2_is_pq(version)) {
        if (c->ch.kem_pk == NULL) {
            ret = POOL_WIN_ERR_INVAL;
            goto out;
        }
        if (pool_km_mlkem_encaps(c->ch.kem_pk, c->kem_ct, c->k.kem_ss) != 0) {
            ret = POOL_WIN_ERR_GENERIC;
            goto out;
        }
        c->k.kem_used = 1;
    }

    if (c->ch.difficulty < POOL_HS2_DIFF_MIN ||
        c->ch.difficulty > POOL_HS2_DIFF_MAX) {
        ret = POOL_WIN_ERR_CONNRESET;
        goto out;
    }

    if (pool_km_solve_puzzle(c->k.seed, c->ch.difficulty, &nonce) != 0 ||
        pool_km_x25519_shared(c_priv, c->ch.s, c->k.ss) != 0 ||
        pool_hs2_th1(c->k.th0, c->k.seed, nonce, c->k.th1) != 0 ||
        pool_hs2_client_proof(c->k.th1, c->k.es, c->k.ss, c->k.proof) != 0) {
        ret = POOL_WIN_ERR_GENERIC;
        goto out;
    }

    RtlZeroMemory(&r, sizeof(r));
    memcpy(r.e_c, in.e_c, 32);
    memcpy(r.c, in.c, 32);
    memcpy(r.addr_c, in.addr_c, POOL_ADDR_SIZE);
    r.ts = init_ts;
    r.epoch = c->ch.epoch;
    r.difficulty = c->ch.difficulty;
    r.nonce = nonce;
    memcpy(r.proof, c->k.proof, 32);
    r.cert_sn = c->me_sn;
    memcpy(r.cert_sig, c->me_cert, 64);
    r.kel_len = (uint16_t)c->me_kel_len;
    r.kel = c->me_kel;
    if (pool_hs2_is_pq(version))
        r.kem_ct = c->kem_ct;

    len = pool_hs2_resp_build(version, c->tx, POOL_HS_BUF_SIZE, &r);
    if (!len) {
        ret = POOL_WIN_ERR_INVAL;
        goto out;
    }

    ret = pool_km_send_plain(sock, POOL_PKT_RESPONSE, version, NULL, c->tx,
                             (uint32_t)len, NULL);
    if (ret != 0)
        goto out;

    ret = pool_km_recv_plain(sock, &hdr, c->rx, POOL_HS_BUF_SIZE, &plen,
                             POOL_HS_INIT_WAIT_SEC * 1000U);
    if (ret != 0)
        goto out;

    if (pool_pkt_type(&hdr) == POOL_PKT_CLOSE) {
        ret = pool_km_close_code_to_err(c->rx, plen);
        goto out;
    }
    if (pool_pkt_type(&hdr) != POOL_PKT_ACK || plen != POOL_HS2_ACK_LEN ||
        pool_pkt_version(&hdr) != version) {
        ret = POOL_WIN_ERR_CONNRESET;
        goto out;
    }

    memcpy(sid, hdr.session_id, POOL_SESSION_ID_SIZE);
    if (pool_hs2_th2(c->k.th1, c->k.proof, c->rx, sid, c->k.th2) != 0 ||
        pool_km_x25519_shared(c->k.e_priv, c->rx, c->k.ee) != 0 ||
        pool_km_x25519_shared(c_priv, c->rx, c->k.se) != 0 ||
        pool_hs2_master(c->k.th2, c->k.es, c->k.ss, c->k.ee, c->k.se,
                        c->k.kem_used ? c->k.kem_ss : NULL,
                        c->k.master) != 0 ||
        pool_hs2_confirm(c->k.th2, c->k.master, c->k.confirm) != 0 ||
        !pool_ct_eq(c->k.confirm, c->rx + 32, 32)) {
        ret = POOL_WIN_ERR_CONNRESET;
        goto out;
    }

    (void)pool_km_kel_floor(c->st.aid, c->st.sn, 1);

    sess = pool_km_session_alloc(&sess_idx);
    if (!sess) {
        /* the table filled up during the handshake (or T8) */
        ret = pool_km_integrity_ok() ? POOL_WIN_ERR_NOSPC : POOL_WIN_ERR_IO;
        goto out;
    }

    ret = pool_km_hs_install(sess, sess_idx, sock, version, sid, &c->k,
                             c->rx, c->ch.addr_s, c->st.sn, TRUE,
                             external_sock != NULL ? TRUE : FALSE);
    if (ret < 0) {
        sess->sock = NULL;
        InterlockedExchange(&sess->active, 0);
        goto out;
    }
    sock = NULL;

out:
    if (sock)
        pool_wsk_close(sock);
    RtlSecureZeroMemory(c, sizeof(*c));
    pool_km_free(c);
    return ret;
}

int32_t pool_km_connect(const struct pool_win_connect_req *req)
{
    return pool_km_connect_ex(req, NULL, 0);
}

int pool_km_ident_loaded(void)
{
    return InterlockedCompareExchange(&g_pool.ident_loaded_flag, 0, 0) != 0 ? 1 : 0;
}

int pool_km_kem_present(void)
{
    return g_pool.kem_present ? 1 : 0;
}

int pool_km_is_listen_port(uint16_t port)
{
    LONG p = InterlockedCompareExchange(&g_pool.listen_port_active, 0, 0);
    return (port != 0 && p == (LONG)port) ? 1 : 0;
}

int pool_km_session_is_flow_owned(uint32_t idx)
{
    POOL_KM_SESSION *s;

    if (idx >= POOL_MAX_SESSIONS)
        return 0;
    s = &g_pool.sessions[idx];
    if (InterlockedCompareExchange(&s->active, 0, 0) == 0)
        return 0;
    return s->flow_owned ? 1 : 0;
}

int32_t pool_km_accept_ex(POOL_KM_SOCKET *external_sock)
{
    int owned = 0;
    int32_t sess_idx = -1;
    LONG inflight;

    if (!external_sock)
        return POOL_WIN_ERR_INVAL;
    if (!pool_km_integrity_ok()) {
        pool_wsk_close(external_sock);
        return POOL_WIN_ERR_IO;
    }
    if (!pool_km_ident_loaded()) {
        pool_wsk_close(external_sock);
        return POOL_WIN_ERR_ENOKEY;
    }
    if (!pool_km_session_slot_free()) {
        pool_km_hs_send_close(external_sock, POOL_ERR_OVERLOAD);
        pool_wsk_close(external_sock);
        return POOL_WIN_ERR_NOSPC;
    }

    inflight = InterlockedIncrement(&g_pool.hs_inflight);
    if (inflight > POOL_HS_MAX_INFLIGHT) {
        InterlockedDecrement(&g_pool.hs_inflight);
        pool_km_hs_send_close(external_sock, POOL_ERR_OVERLOAD);
        pool_wsk_close(external_sock);
        return POOL_WIN_ERR_NOSPC;
    }

    pool_km_hs_serve(external_sock, &owned, &sess_idx, TRUE);
    InterlockedDecrement(&g_pool.hs_inflight);

    if (!owned) {
        pool_wsk_close(external_sock);
        return POOL_WIN_ERR_CONNRESET;
    }
    if (sess_idx < 0)
        return POOL_WIN_ERR_CONNRESET;
    return sess_idx;
}

/*
 * Ephemeral side-probe used by outbound any-port interception. Opens a
 * separate TCP connection (bypassed by WFP via its local ephemeral port),
 * sends a POOL v4 INIT, and checks whether the peer answers with a valid
 * POOL CHALLENGE header within timeout_ms. Never touches the application's
 * stream; aborts fast on any non-CHALLENGE first byte (e.g. HTTP/SSH/TLS).
 */
struct pool_km_probe_buf {
    uint8_t e_priv[POOL_KEY_SIZE];
    uint8_t e_pub[POOL_KEY_SIZE];
    uint8_t c_priv[POOL_KEY_SIZE];
    uint8_t c_pub[POOL_KEY_SIZE];
    uint8_t addr_c[POOL_ADDR_SIZE];
    struct pool_hs2_init in;
    uint8_t pkt[POOL_HEADER_SIZE + POOL_HS_INIT_LEN];
    uint8_t rx[POOL_HEADER_SIZE];
};

int pool_km_probe_peer(const struct pool_win_connect_req *req, uint32_t timeout_ms)
{
    struct pool_km_probe_buf *p;
    POOL_KM_SOCKET *sock = NULL;
    struct pool_header *hdr;
    uint32_t wait_ms = timeout_ms ? timeout_ms : POOL_KM_PROBE_TIMEOUT_MS;
    uint64_t deadline_ns, now_ns;
    uint32_t got = 0;
    int ok = 0;
    int rc;

    if (!req || !pool_km_integrity_ok())
        return 0;

    p = (struct pool_km_probe_buf *)pool_km_zalloc(sizeof(*p));
    if (!p)
        return 0;

    if (pool_km_x25519_keypair(p->e_priv, p->e_pub) != 0 ||
        pool_km_x25519_keypair(p->c_priv, p->c_pub) != 0 ||
        pool_addr_ephemeral(p->c_pub, p->addr_c) != 0)
        goto out;

    memcpy(p->in.e_c, p->e_pub, 32);
    memcpy(p->in.c, p->c_pub, 32);
    memcpy(p->in.addr_c, p->addr_c, POOL_ADDR_SIZE);
    p->in.kel_offset = 0;

    if (pool_hs2_init_build(p->pkt + POOL_HEADER_SIZE, POOL_HS_INIT_LEN, &p->in) != 0)
        goto out;

    hdr = (struct pool_header *)p->pkt;
    hdr->ver_type = pool_make_ver_type(POOL_VERSION, POOL_PKT_INIT);
    hdr->timestamp = pool_km_be64(pool_km_unix_ns());
    hdr->payload_len = pool_km_be16((uint16_t)POOL_HS_INIT_LEN);

    rc = pool_wsk_connect_timeout(req->peer_addr, req->addr_family,
                                  req->peer_port, wait_ms, &sock);
    if (rc != 0 || !sock)
        goto out;

    deadline_ns = pool_km_mono_ns() + (uint64_t)wait_ms * 1000000ULL;
    rc = pool_wsk_send_all(sock, p->pkt, (uint32_t)sizeof(p->pkt), wait_ms);
    if (rc < 0)
        goto out;

    while (got < POOL_HEADER_SIZE) {
        uint64_t rem_ns;
        uint32_t rem_ms;
        int n;

        now_ns = pool_km_mono_ns();
        if (now_ns >= deadline_ns)
            break;
        rem_ns = deadline_ns - now_ns;
        rem_ms = (uint32_t)((rem_ns + 999999ULL) / 1000000ULL);
        if (rem_ms == 0)
            rem_ms = 1;

        n = pool_wsk_recv_some(sock, p->rx + got,
                               (uint32_t)(POOL_HEADER_SIZE - got), rem_ms);
        if (n <= 0)
            break;
        got += (uint32_t)n;
        /* Fast reject on the very first byte if the peer speaks something else */
        if (p->rx[0] != pool_make_ver_type(POOL_VERSION, POOL_PKT_CHALLENGE))
            break;
    }

    if (got == POOL_HEADER_SIZE)
        ok = pool_wfp_challenge_valid(p->rx, POOL_HEADER_SIZE,
                                      pool_km_unix_ns(), POOL_VERSION);

out:
    if (sock)
        pool_wsk_close(sock);
    RtlSecureZeroMemory(p, sizeof(*p));
    pool_km_free(p);
    return ok ? 1 : 0;
}

/* ---- IOCTL Data & Status API ---- */

/*
 * Sends one message, as pool_data_send does on Linux: up to
 * POOL_KM_DATA_MTU bytes go in one DATA packet, larger messages in
 * fragments of POOL_KM_FRAG_CHUNK bytes behind an 8-byte header
 * {be32 msg_id, be16 offset, be16 total}. A message is at most
 * POOL_MAX_PAYLOAD bytes (EMSGSIZE above that, never cut short). The
 * engine chooses the packet flags. The message counts against the
 * channel's credit in full before its first packet goes out (spec 14.1);
 * without credit the call waits up to POOL_KM_CREDIT_WAIT_MS, or with
 * POOL_WIN_SEND_NONBLOCK in flags fails with POOL_WIN_ERR_AGAIN.
 * Returns the number of bytes sent or a POOL_WIN_ERR_* code.
 */
int32_t pool_km_send(uint32_t idx, uint8_t channel, uint8_t flags,
                     const uint8_t *data, uint32_t len)
{
    POOL_KM_SESSION *s;
    uint8_t *frag;
    uint8_t sid[POOL_SESSION_ID_SIZE];
    uint32_t off = 0, msg_id;
    int32_t rc = 0;

    if (idx >= POOL_MAX_SESSIONS)
        return POOL_WIN_ERR_INVAL;
    if (len > POOL_MAX_PAYLOAD)
        return POOL_WIN_ERR_MSGSIZE;
    if (!data || len == 0)
        return POOL_WIN_ERR_INVAL;
    s = &g_pool.sessions[idx];
    if (InterlockedCompareExchange(&s->active, 0, 0) == 0 ||
        s->state != POOL_STATE_ESTABLISHED)
        return POOL_WIN_ERR_NOTCONN;
    memcpy(sid, s->session_id, sizeof(sid));
    rc = pool_km_credit_charge(s, sid, channel, len,
                               (flags & POOL_WIN_SEND_NONBLOCK) != 0);
    if (rc != 0)
        return rc;

    if (len <= POOL_KM_DATA_MTU) {
        rc = pool_km_send_packet(s, POOL_PKT_DATA, POOL_FLAG_REQUIRE_ACK,
                                 channel, data, len);
        return (rc == 0) ? (int32_t)len : rc;
    }

    frag = (uint8_t *)pool_km_alloc(POOL_KM_FRAG_HDR + POOL_KM_FRAG_CHUNK);
    if (!frag)
        return POOL_WIN_ERR_GENERIC;
    pool_km_mutex_lock(&s->frag_send_lock);
    msg_id = (uint32_t)InterlockedIncrement(&s->next_msg_id);
    while (off < len) {
        uint32_t chunk = len - off;
        uint16_t fl = POOL_FLAG_FRAGMENT | POOL_FLAG_REQUIRE_ACK;

        if (chunk > POOL_KM_FRAG_CHUNK)
            chunk = POOL_KM_FRAG_CHUNK;
        if (off + chunk >= len)
            fl |= POOL_FLAG_LAST_FRAG;
        frag[0] = (uint8_t)(msg_id >> 24);
        frag[1] = (uint8_t)(msg_id >> 16);
        frag[2] = (uint8_t)(msg_id >> 8);
        frag[3] = (uint8_t)msg_id;
        frag[4] = (uint8_t)(off >> 8);
        frag[5] = (uint8_t)off;
        frag[6] = (uint8_t)(len >> 8);
        frag[7] = (uint8_t)len;
        memcpy(frag + POOL_KM_FRAG_HDR, data + off, chunk);
        rc = pool_km_send_packet(s, POOL_PKT_DATA, fl, channel, frag,
                                 POOL_KM_FRAG_HDR + chunk);
        if (rc != 0)
            break;
        off += chunk;
    }
    pool_km_mutex_unlock(&s->frag_send_lock);
    RtlSecureZeroMemory(frag, POOL_KM_FRAG_HDR + POOL_KM_FRAG_CHUNK);
    pool_km_free(frag);
    return (rc == 0) ? (int32_t)len : rc;
}

/*
 * Takes the oldest message on the channel (0 = any). As on Linux, a
 * message larger than max_len stays queued and POOL_WIN_ERR_MSGSIZE comes
 * back with the size needed in *out_len; nothing is ever cut short.
 * Returns the message length, or POOL_WIN_ERR_TIMEDOUT after ~500 ms.
 */
int32_t pool_km_recv(uint32_t idx, uint8_t channel, uint8_t *out,
                     uint32_t max_len, uint32_t *out_len, uint32_t timeout_ms)
{
    POOL_KM_SESSION *s;
    POOL_KM_RX_ITEM *found = NULL;
    PLIST_ENTRY entry;
    KIRQL irql;
    LARGE_INTEGER timeout;
    uint64_t deadline, now;
    uint32_t len;
    uint8_t ch;

    *out_len = 0;
    if (idx >= POOL_MAX_SESSIONS)
        return POOL_WIN_ERR_INVAL;
    s = &g_pool.sessions[idx];
    /* 0 means "use the default". The bound is stated here rather than trusted
     * from the caller: the request field is uint16_t on both platforms, and a
     * zero would otherwise make the deadline be now. */
    if (timeout_ms == 0)
        timeout_ms = POOL_KM_RECV_TIMEOUT_MS;
    deadline = pool_km_mono_ns() + (uint64_t)timeout_ms * 1000000ULL;

    for (;;) {
        KeAcquireSpinLock(&s->rx_lock, &irql);
        for (entry = s->rx_queue.Flink; entry != &s->rx_queue; entry = entry->Flink) {
            POOL_KM_RX_ITEM *item = CONTAINING_RECORD(entry, POOL_KM_RX_ITEM, link);
            if (channel == 0 || item->channel == channel) {
                if (item->len > max_len || !out) {
                    *out_len = item->len;
                    KeReleaseSpinLock(&s->rx_lock, irql);
                    return POOL_WIN_ERR_MSGSIZE;
                }
                RemoveEntryList(entry);
                s->rx_queue_count--;
                s->rx_queue_bytes -= item->len;
                found = item;
                break;
            }
        }
        if (found) {
            KeReleaseSpinLock(&s->rx_lock, irql);
            break;
        }
        KeClearEvent(&s->rx_event);
        KeReleaseSpinLock(&s->rx_lock, irql);

        if (InterlockedCompareExchange(&s->active, 0, 0) == 0 ||
            s->state != POOL_STATE_ESTABLISHED)
            return POOL_WIN_ERR_NOTCONN;

        now = pool_km_mono_ns();
        if (now >= deadline)
            return POOL_WIN_ERR_TIMEDOUT;

        {
            uint64_t rem_100ns = (deadline - now + 99ULL) / 100ULL;
            if (rem_100ns == 0)
                rem_100ns = 1;
            timeout.QuadPart = -(LONGLONG)rem_100ns;
        }
        (void)KeWaitForSingleObject(&s->rx_event, Executive, KernelMode,
                                    FALSE, &timeout);
    }

    if (!found)
        return POOL_WIN_ERR_TIMEDOUT;

    len = found->len;
    ch = found->channel;
    memcpy(out, found->data, len);
    *out_len = len;
    pool_km_free(found->data);
    pool_km_free(found);
    pool_km_rx_mem_uncharge(len);
    pool_km_credit_used(s, ch, len);    /* spec 14.3: grant the room again */
    return (int32_t)len;
}

/*
 * POOL_CMD_CHANNEL / IOCTL_POOL_CHANNEL. Only subscribed channels get
 * credit (spec 14.3). Channel 0 is subscribed from the start and stays so:
 * its floor is the part of the budget every session slot keeps. SUBSCRIBE
 * sets aside one maximum message for the channel, or fails with
 * POOL_WIN_ERR_NOSPC when the budget cannot; credit already granted stays
 * usable after UNSUBSCRIBE. LIST fills subs (one bit per channel) and
 * returns how many channels are subscribed.
 */
int32_t pool_km_channel(uint32_t idx, uint8_t channel, uint8_t op,
                        uint8_t subs[32])
{
    POOL_KM_SESSION *s;
    struct pool_km_credit *cr;
    struct pool_credit_entry e;
    int tell = 0;
    int32_t rc = 0;
    KIRQL irql;

    if (idx >= POOL_MAX_SESSIONS)
        return POOL_WIN_ERR_INVAL;
    s = &g_pool.sessions[idx];
    KeAcquireSpinLock(&g_pool.credit_lock, &irql);
    cr = s->credit;
    if (!cr || s->state != POOL_STATE_ESTABLISHED) {
        rc = POOL_WIN_ERR_NOTCONN;
    } else if (op == POOL_WIN_CHAN_SUBSCRIBE) {
        struct pool_credit_rx *c = &cr->rx[channel];
        if (!c->subscribed) {
            uint64_t hm0 = pool_credit_rx_held_msgs(c);
            uint64_t hb0 = pool_credit_rx_held_bytes(c);
            uint64_t sm, sb;

            pool_km_credit_spare(cr, &sm, &sb);
            if ((hm0 < POOL_CREDIT_FLOOR_MSGS &&
                 POOL_CREDIT_FLOOR_MSGS - hm0 > sm) ||
                (hb0 < POOL_CREDIT_FLOOR_BYTES &&
                 POOL_CREDIT_FLOOR_BYTES - hb0 > sb)) {
                rc = POOL_WIN_ERR_NOSPC;
            } else {
                c->subscribed = 1;
                cr->subscribed++;
                pool_km_credit_reheld(cr, c, hm0, hb0);
                tell = pool_km_credit_grant(cr, channel, 0, &e);
            }
        }
    } else if (op == POOL_WIN_CHAN_UNSUBSCRIBE) {
        struct pool_credit_rx *c = &cr->rx[channel];
        if (channel == 0) {
            rc = POOL_WIN_ERR_INVAL;
        } else if (c->subscribed) {
            uint64_t hm0 = pool_credit_rx_held_msgs(c);
            uint64_t hb0 = pool_credit_rx_held_bytes(c);

            c->subscribed = 0;
            cr->subscribed--;
            pool_km_credit_reheld(cr, c, hm0, hb0);
        }
    } else if (op == POOL_WIN_CHAN_LIST && subs) {
        unsigned i;

        RtlZeroMemory(subs, 32);
        for (i = 0; i < POOL_CREDIT_CHANNELS; i++)
            if (cr->rx[i].subscribed)
                subs[i / 8] |= (uint8_t)(1u << (i % 8));
        rc = (int32_t)cr->subscribed;
    } else {
        rc = POOL_WIN_ERR_INVAL;
    }
    KeReleaseSpinLock(&g_pool.credit_lock, irql);
    if (tell)
        (void)pool_km_send_heartbeat(s, &e, 1);
    return rc;
}

uint32_t pool_km_list_sessions(struct pool_win_session_info *out,
                               uint32_t max_count)
{
    uint32_t i, count = 0;
    uint64_t now = pool_km_mono_ns();

    for (i = 0; i < POOL_MAX_SESSIONS && count < max_count; i++) {
        POOL_KM_SESSION *s = &g_pool.sessions[i];
        if (InterlockedCompareExchange(&s->active, 0, 0) == 0 || s->flow_owned)
            continue;
        RtlZeroMemory(&out[count], sizeof(out[count]));
        out[count].index = i;
        memcpy(out[count].peer_addr, s->peer_addr, 16);
        out[count].peer_port = s->peer_port;
        out[count].addr_family = s->addr_family;
        out[count].state = s->state;
        memcpy(out[count].session_id, s->session_id, POOL_SESSION_ID_SIZE);
        out[count].bytes_sent = s->bytes_sent;
        out[count].bytes_recv = s->bytes_recv;
        out[count].packets_sent = s->packets_sent;
        out[count].packets_recv = s->packets_recv;
        out[count].rekey_count = s->rekey_count;
        out[count].rtt_ns = s->telemetry.rtt_ns;
        out[count].jitter_ns = s->telemetry.jitter_ns;
        out[count].loss_rate_ppm = s->telemetry.loss_rate_ppm;
        out[count].throughput_bps = s->telemetry.throughput_bps;
        out[count].mtu_current = s->telemetry.mtu_current;
        out[count].queue_depth = (uint16_t)s->rx_queue_count;
        out[count].uptime_ns = (now >= s->connect_time_ns)
                               ? (now - s->connect_time_ns) : 0;
        out[count].tel_rekey_count = s->rekey_count;
        out[count].config_version = s->telemetry.config_version;
        out[count].state_digest = s->telemetry.state_digest;
        out[count].journal_head = s->telemetry.journal_head;
        count++;
    }
    return count;
}

#ifdef POOL_KM_USERMODE
/* Tests only: shorter timers (0 keeps a default). The heartbeat thread
 * picks up a new interval on its next pass, which this call triggers. */
void pool_km_test_set_timers(uint32_t heartbeat_ms, uint32_t dead_peer_ms,
                             uint32_t rekey_client_ms, uint32_t rekey_server_ms)
{
    g_pool.hb_interval_ns = heartbeat_ms
        ? (uint64_t)heartbeat_ms * 1000000ULL
        : (uint64_t)POOL_HEARTBEAT_SEC * POOL_KM_HS_NSEC;
    g_pool.dead_peer_ns = dead_peer_ms
        ? (uint64_t)dead_peer_ms * 1000000ULL
        : (uint64_t)POOL_KM_DEAD_PEER_SEC * POOL_KM_HS_NSEC;
    g_pool.rekey_client_ns = rekey_client_ms
        ? (uint64_t)rekey_client_ms * 1000000ULL
        : (uint64_t)POOL_KM_REKEY_CLIENT_SEC * POOL_KM_HS_NSEC;
    g_pool.rekey_server_ns = rekey_server_ms
        ? (uint64_t)rekey_server_ms * 1000000ULL
        : (uint64_t)POOL_KM_REKEY_SERVER_SEC * POOL_KM_HS_NSEC;
    KeSetEvent(&g_pool.hb_event, IO_NO_INCREMENT, FALSE);
}
#endif
