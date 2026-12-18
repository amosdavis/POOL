/*
 * pool_km_um.h - User-mode environment for the pool.sys session engine
 *
 * pool_km_session.c and pool_km_crypto.c are written against the small
 * part of the kernel API listed below. Built with -DPOOL_KM_USERMODE,
 * this header supplies that part on top of Win32, so the same engine
 * (POOL v2 handshake, AEAD, HMAC, anti-replay, fragmentation, rekey)
 * runs inside pool_service.exe -- the fallback used when pool.sys is not
 * loaded -- and can be tested without loading a driver.
 *
 *   spin locks      -> SRW locks (not recursive, like spin locks)
 *   KMUTEX          -> CRITICAL_SECTION (recursive, like KMUTEX)
 *   KEVENT          -> SRW lock + condition variable (no handles to leak)
 *   system threads  -> CreateThread; KeWaitForSingleObject joins them
 *   pool memory     -> process heap
 *   CNG             -> the same BCrypt API, from bcrypt.dll
 *   WSK             -> Winsock (pool_km_umsock.c)
 */

#ifndef POOL_KM_UM_H
#define POOL_KM_UM_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(st) (((NTSTATUS)(st)) >= 0)
#endif
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_UNSUCCESSFUL
#define STATUS_UNSUCCESSFUL           ((NTSTATUS)0xC0000001L)
#endif
#ifndef STATUS_INSUFFICIENT_RESOURCES
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#endif
#define POOL_UM_STATUS_TIMEOUT        ((NTSTATUS)0x00000102L)

/* Kernel type names some SDK headers also declare (winnt.h has a
 * KSPIN_LOCK, for one): each is a macro over a type of our own. */
typedef void *POOL_UM_PDEVICE_OBJECT;
typedef UCHAR POOL_UM_KIRQL;
#define PDEVICE_OBJECT POOL_UM_PDEVICE_OBJECT
#define KIRQL          POOL_UM_KIRQL

#define IO_NO_INCREMENT      0
#define Executive            0
#define KernelMode           0
#define NotificationEvent    0
#define SynchronizationEvent 1

/* ---- Debug output ---- */

static __inline void pool_um_dbgprint(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}
#define KdPrint(args) pool_um_dbgprint args

/* ---- Spin locks ---- */

typedef SRWLOCK POOL_UM_SPIN_LOCK;
#define KSPIN_LOCK POOL_UM_SPIN_LOCK
#define KeInitializeSpinLock(l)     InitializeSRWLock(l)
#define KeAcquireSpinLock(l, pirql) (AcquireSRWLockExclusive(l), *(pirql) = 0)
#define KeReleaseSpinLock(l, irql)  ((void)(irql), ReleaseSRWLockExclusive(l))

/* ---- Waitable objects: events and threads ---- */

#define POOL_UM_OBJ_EVENT  0x45564E54 /* 'EVNT' */
#define POOL_UM_OBJ_THREAD 0x54485244 /* 'THRD' */

typedef struct _POOL_UM_EVENT {
    int kind;
    int manual;
    int signaled;
    SRWLOCK lock;
    CONDITION_VARIABLE cv;
} POOL_UM_EVENT;
#define KEVENT  POOL_UM_EVENT
#define PKEVENT POOL_UM_EVENT *

typedef VOID (*POOL_UM_START_ROUTINE)(PVOID ctx);
#define PKSTART_ROUTINE POOL_UM_START_ROUTINE

typedef struct _POOL_UM_THREAD {
    int kind;
    HANDLE handle;
    PKSTART_ROUTINE fn;
    PVOID ctx;
    int detached;
} POOL_UM_THREAD, *POOL_UM_PTHREAD;
#define PKTHREAD POOL_UM_PTHREAD

static __inline void pool_um_event_init(KEVENT *ev, int type, BOOLEAN state)
{
    ev->kind = POOL_UM_OBJ_EVENT;
    /*
     * The kernel's mapping is the other way round from what this used to say,
     * and it was the wrong way round: a NotificationEvent is AUTO-reset, a
     * SynchronizationEvent MANUAL-reset (ntdef.h's two event types). `manual`
     * is read at pool_um_wait's `if (ok && !ev->manual) ev->signaled = 0;`,
     * i.e. "clear it when a waiter wakes", so an inverted flag gives every
     * manual-reset event auto-reset behaviour and every auto-reset event
     * manual-reset behaviour.
     *
     * The one that bites is f->inj_gate (pool_km_flow.c), created
     * SynchronizationEvent and initialised TRUE: it is a one-at-a-time gate
     * for the injector, meant to stay latched until flow_gate_leave re-sets
     * it. Auto-reset instead cleared it on the first wake, so two threads
     * each needing the gate open at the same time could both find it shut and
     * wait for a third KeSetEvent that only one of them would ever send -- a
     * deadlock in pool_service.exe that pool.sys, which runs the real
     * SynchronizationEvent, never has.
     */
    ev->manual = (type == SynchronizationEvent);
    ev->signaled = state ? 1 : 0;
    InitializeSRWLock(&ev->lock);
    InitializeConditionVariable(&ev->cv);
}

static __inline LONG pool_um_event_set(KEVENT *ev)
{
    LONG prev;
    AcquireSRWLockExclusive(&ev->lock);
    prev = ev->signaled;
    ev->signaled = 1;
    ReleaseSRWLockExclusive(&ev->lock);
    WakeAllConditionVariable(&ev->cv);
    return prev;
}

static __inline void pool_um_event_clear(KEVENT *ev)
{
    AcquireSRWLockExclusive(&ev->lock);
    ev->signaled = 0;
    ReleaseSRWLockExclusive(&ev->lock);
}

/* Relative kernel timeouts are negative 100 ns units; NULL waits forever.
 * The magnitude is taken unsigned: -v overflowed for LLONG_MIN, and v + 9999
 * for any v within 9999 of LLONG_MAX, both undefined; 2^63 + 9999 fits. */
static __inline DWORD pool_um_timeout_ms(const LARGE_INTEGER *t)
{
    ULONGLONG v;
    if (!t)
        return INFINITE;
    if (t->QuadPart >= 0)
        return 0;
    v = 0 - (ULONGLONG)t->QuadPart;
    v = (v + 9999) / 10000;
    if (v >= (ULONGLONG)INFINITE)
        v = (ULONGLONG)INFINITE - 1;
    return (DWORD)v;
}

static __inline NTSTATUS pool_um_wait(void *obj, const LARGE_INTEGER *timeout)
{
    DWORD ms = pool_um_timeout_ms(timeout);

    if (*(const int *)obj == POOL_UM_OBJ_THREAD) {
        PKTHREAD th = (PKTHREAD)obj;
        return WaitForSingleObject(th->handle, ms) == WAIT_OBJECT_0
               ? STATUS_SUCCESS : POOL_UM_STATUS_TIMEOUT;
    } else {
        KEVENT *ev = (KEVENT *)obj;
        ULONGLONG start = GetTickCount64();
        int ok;

        AcquireSRWLockExclusive(&ev->lock);
        while (!ev->signaled) {
            DWORD wait = ms;
            if (ms != INFINITE) {
                ULONGLONG el = GetTickCount64() - start;
                if (el >= ms)
                    break;
                wait = (DWORD)(ms - el);
            }
            (void)SleepConditionVariableSRW(&ev->cv, &ev->lock, wait, 0);
        }
        ok = ev->signaled;
        if (ok && !ev->manual)
            ev->signaled = 0;
        ReleaseSRWLockExclusive(&ev->lock);
        return ok ? STATUS_SUCCESS : POOL_UM_STATUS_TIMEOUT;
    }
}

#define KeInitializeEvent(ev, type, state) pool_um_event_init((ev), (type), (state))
#define KeSetEvent(ev, inc, wait)          ((void)(inc), (void)(wait), pool_um_event_set(ev))
#define KeClearEvent(ev)                   pool_um_event_clear(ev)
#define KeWaitForSingleObject(obj, reason, mode, alertable, timeout) \
    pool_um_wait((obj), (timeout))

static DWORD WINAPI pool_um_thread_tramp(LPVOID p)
{
    PKTHREAD th = (PKTHREAD)p;
    th->fn(th->ctx);
    if (th->detached) {
        CloseHandle(th->handle);
        HeapFree(GetProcessHeap(), 0, th);
    }
    return 0;
}

/* Starts fn(ctx). With out_thr the caller owns the thread object and must
 * join it with KeWaitForSingleObject + ObDereferenceObject; without it the
 * thread frees itself. */
static __inline int pool_um_spawn_thread(PKSTART_ROUTINE fn, PVOID ctx,
                                         PKTHREAD *out_thr)
{
    PKTHREAD th = (PKTHREAD)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                      sizeof(*th));
    if (!th)
        return -1;
    th->kind = POOL_UM_OBJ_THREAD;
    th->fn = fn;
    th->ctx = ctx;
    th->detached = out_thr ? 0 : 1;
    th->handle = CreateThread(NULL, 0, pool_um_thread_tramp, th,
                              CREATE_SUSPENDED, NULL);
    if (!th->handle) {
        HeapFree(GetProcessHeap(), 0, th);
        return -1;
    }
    if (out_thr)
        *out_thr = th;
    ResumeThread(th->handle);
    return 0;
}

static __inline void pool_um_thread_release(PKTHREAD th)
{
    if (!th)
        return;
    CloseHandle(th->handle);
    HeapFree(GetProcessHeap(), 0, th);
}

#define ObDereferenceObject(th)      pool_um_thread_release(th)
#define PsTerminateSystemThread(st)  ((void)(st))

static __inline NTSTATUS pool_um_delay(const LARGE_INTEGER *t)
{
    DWORD ms = pool_um_timeout_ms(t);
    Sleep(ms == INFINITE ? 0 : ms);
    return STATUS_SUCCESS;
}
#define KeDelayExecutionThread(mode, alertable, interval) pool_um_delay(interval)

/* ---- Doubly linked lists (wdm.h semantics) ---- */

static __inline void InitializeListHead(PLIST_ENTRY h)
{
    h->Flink = h->Blink = h;
}

static __inline BOOLEAN IsListEmpty(const LIST_ENTRY *h)
{
    return (BOOLEAN)(h->Flink == h);
}

static __inline BOOLEAN RemoveEntryList(PLIST_ENTRY e)
{
    PLIST_ENTRY b = e->Blink, f = e->Flink;
    b->Flink = f;
    f->Blink = b;
    return (BOOLEAN)(f == b);
}

static __inline PLIST_ENTRY RemoveHeadList(PLIST_ENTRY h)
{
    PLIST_ENTRY e = h->Flink;
    RemoveEntryList(e);
    return e;
}

static __inline void InsertTailList(PLIST_ENTRY h, PLIST_ENTRY e)
{
    PLIST_ENTRY b = h->Blink;
    e->Flink = h;
    e->Blink = b;
    b->Flink = e;
    h->Blink = e;
}

static __inline void InsertHeadList(PLIST_ENTRY h, PLIST_ENTRY e)
{
    PLIST_ENTRY f = h->Flink;
    e->Flink = f;
    e->Blink = h;
    f->Blink = e;
    h->Flink = e;
}

#endif /* POOL_KM_UM_H */
