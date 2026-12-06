/*
 * kstub.h - the kernel API, approximated, so that gcc can run
 * -fsyntax-only over linux/*.c on a host with no kernel headers.
 * Not part of the build; see tests\unit\README note in the report.
 */
#ifndef POOL_KSTUB_H
#define POOL_KSTUB_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

/* ---- scalar typedefs the kernel headers would provide ---- */

/* MinGW's <sys/types.h> already provides these and disagrees about the width
 * (it uses long long for pid_t, short for mode_t). The kernel's own typedefs
 * win, because linux/*.c is kernel code and the stub exists to stand in for
 * the real headers rather than to match a hosted libc. */
#ifndef _POOL_KSTUB_TYPES_DEFINED
#define _POOL_KSTUB_TYPES_DEFINED
typedef int      mode_t;
typedef int      pid_t;
#endif

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t   s8;
typedef int16_t  s16;
typedef int32_t  s32;
typedef int64_t  s64;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef uint64_t __be64;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint64_t __le64;
typedef uint16_t __wsum;
typedef uint32_t __u32;
typedef uint32_t uid_t;
typedef uint32_t gid_t;
typedef uint32_t socklen_t;
typedef long     loff_t;
/* ssize_t, which <linux/types.h> gives the kernel and struct file's proc_read
 * and proc_write members are declared with (kstub.h's own struct file_ops
 * below, and seq_read()). stddef.h has size_t and ptrdiff_t but not this, so
 * under -std=gnu11 with no kernel headers the two members failed to parse.
 *
 * The host libc usually provides one already — MinGW's corecrt.h typedefs it
 * __int64 under _WIN64, glibc's bits/types.h provides it from <stddef.h>/<bits/
 * typesizes.h> — and a second typedef of the same name is a hard error even
 * when the widths agree. So this is guarded on the macro each host actually
 * sets, not on the identifier: `#ifndef ssize_t` never fires, because neither
 * host declares it as a macro. The kernel's own is `long`, which is what the
 * two struct members and seq_read() are declared with; on x86-64 the host's is
 * also 64-bit, so whichever one wins the TU parses the same. */
#if !defined(_SSIZE_T_T_) && !defined(_SSIZE_T_DEFINED) && !defined(__ssize_t_defined)
#define _SSIZE_T_T_ 1
typedef signed long ssize_t;
#endif
/* sparse address-space annotations. Without these, struct proc_ops' members
 * fail to parse and every proc_ops initialiser in the tree follows. */
#ifndef __user
#define __user
#endif
#ifndef __kernel
#define __kernel
#endif
#ifndef __iomem
#define __iomem
#endif
#ifndef __force
#define __force
#endif
#ifndef __must_check
#define __must_check
#endif
struct timespec64_stub { long tv_sec; long tv_nsec; };
struct __kernel_sock_timeval { long tv_sec; long tv_usec; };
#define __kernel_sock_timeval_stub 1
typedef uint64_t u64_k;
typedef int      gfp_t;
typedef unsigned int irqflags_t;

#ifndef true
#define true  1
#define false 0
#endif
#define bool _Bool

/* ---- constants ---- */

#define GFP_KERNEL    0
#define GFP_ATOMIC    1
#define MSG_NOSIGNAL  0x4000
#define MSG_WAITALL   0x100
#define MSG_DONTWAIT  0x40
#define MSG_MORE      0x8000
#define MSG_EOR       0x80
#define SHUT_RDWR     2
/*
 * The _IOC family, which <asm/ioctls.h> defines in the kernel and
 * kstub/linux/ioctl.h is an empty stub for. pool.h's POOL_IOC_NONE / _R / _W
 * / _RW call all four on the __KERNEL__ path, so without them every request
 * number in the tree is an implicit declaration and every `case POOL_IOC_*:`
 * in pool_ioctl is a case label that does not reduce to a constant.
 *
 * Linux's encoding, from <asm-generic/ioctls.h>: direction in the top two
 * bits of the top byte, the size in bits 16-27, the type magic at 8, the
 * number at 0. The size field is why _IOR/_IOW/_IOWR take a type rather than
 * a length, and why POOL_IOC_NONE's size is 0.
 */
#ifndef _IOC_NONE
#define _IOC_NRBITS     8
#define _IOC_TYPEBITS   8
#define _IOC_SIZEBITS   14
#define _IOC_DIRBITS    2
#define _IOC_NRMASK     ((1 << _IOC_NRBITS) - 1)
#define _IOC_TYPEMASK   ((1 << _IOC_TYPEBITS) - 1)
#define _IOC_SIZEMASK   ((1 << _IOC_SIZEBITS) - 1)
#define _IOC_DIRMASK    ((1 << _IOC_DIRBITS) - 1)
#define _IOC_NRSHIFT    0
#define _IOC_TYPESHIFT  (_IOC_NRSHIFT + _IOC_NRBITS)
#define _IOC_SIZESHIFT  (_IOC_TYPESHIFT + _IOC_TYPEBITS)
#define _IOC_DIRSHIFT   (_IOC_SIZESHIFT + _IOC_SIZEBITS)
#define _IOC_NONE       0U
#define _IOC_WRITE      1U
#define _IOC_READ       2U
#define _IOC(dir, type, nr, size) \
    (((dir)  << _IOC_DIRSHIFT) | ((type) << _IOC_TYPESHIFT) | \
     ((nr)   << _IOC_NRSHIFT) | ((size) << _IOC_SIZESHIFT))
#define _IOC_TYPECHECK(t) (sizeof(t))
#define _IO(type, nr)             _IOC(_IOC_NONE, (type), (nr), 0)
#define _IOR(type, nr, size)      _IOC(_IOC_READ, (type), (nr), _IOC_TYPECHECK(size))
#define _IOW(type, nr, size)      _IOC(_IOC_WRITE, (type), (nr), _IOC_TYPECHECK(size))
#define _IOWR(type, nr, size)     _IOC(_IOC_READ | _IOC_WRITE, (type), (nr), _IOC_TYPECHECK(size))
#endif

/* KERNEL_SOCKPTR is defined once, beside its sockptr_t typedef below. Two
 * definitions with different bodies are a silent redefinition (identical
 * redefinition is legal, so this only surfaced under -Werror). */
#define IS_ERR(p)     (0)
#define ERR_PTR(e)    ((void *)(long)(e))
#define PTR_ERR(p)    ((long)(p))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - __builtin_offsetof(type, member)))
#define min(a, b)     ((a) < (b) ? (a) : (b))
#define max(a, b)     ((a) > (b) ? (a) : (b))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define READ_ONCE(x)  (*(volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, v) (*(volatile typeof(x) *)&(x) = (v))
#define ULLONG_MAX    0xFFFFFFFFFFFFFFFFULL
#define ULONG_MAX     0xFFFFFFFFFFFFFFFFUL
/* Guarded: these exist in glibc's errno.h too, and an unguarded #define here
 * is a redefinition warning on every hosted platform while proving nothing. */
#ifndef EKEYREJECTED
#define EKEYREJECTED    124
#endif
#ifndef ENODATA
#define ENODATA       125
#endif
#ifndef EOWNERDEAD
#define EOWNERDEAD    126
#endif
#ifndef ENOTCAPABLE
#define ENOTCAPABLE   127
#endif
#ifndef EDQUOT
#define EDQUOT        122
#endif
#ifndef ESTALE
#define ESTALE        116
#endif
#ifndef ENOKEY
#define ENOKEY        128
#endif
#ifndef EOPNOTSUPP
#define EOPNOTSUPP    95
#endif
#ifndef EILSEQ
#define EILSEQ        84
#endif

#define pr_debug(...)         ((void)0)
#define pr_info(...)          ((void)0)
#define pr_info_ratelimited(...)  ((void)0)
#define pr_warn(...)          ((void)0)
#define pr_warn_ratelimited(...)  ((void)0)
#define pr_err(...)           ((void)0)
#define pr_err_ratelimited(...)   ((void)0)
#define pr_crit(...)          ((void)0)
#define pr_notice(...)        ((void)0)
#define pr_cont(...)          ((void)0)
#define pr_fmt(fmt)           (fmt)
#define MODULE_PARM_DESC(a, b)
#define module_param_named(a, b, c, d)
#define THIS_MODULE           ((struct module *)0)
#define EXPORT_SYMBOL_GPL(s)

/* KERNEL_VERSION / LINUX_VERSION_CODE come from <linux/version.h>, not from
 * here. Duplicating them was worse than a missing definition: this line said
 * 6.8.0, so every `#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)` gate in
 * pool_internal.h and pool_main.c silently took the *newer* branch while the
 * header the build actually reads said something else. One source of truth. */
#include <linux/version.h>
#define IS_ENABLED(x)         0

#define AF_INET    2
#define AF_INET6   10
#define SOCK_STREAM 1
#define IPPROTO_TCP  6
#define IPPROTO_UDP  17
#define SOCK_DGRAM   2
#define SOL_IP       0
#define IP_ADD_MEMBERSHIP 35
#define IP_MULTICAST_TTL  33
#define IP_MULTICAST_IF   30
#define IP_RECVIF        20
#define MCAST_JOIN_GROUP 42
#define SOL_SOCKET   1
#define SOL_IPV6     41
#define SO_REUSEADDR 2
#define IPV6_V6ONLY  26
#define SOCK_STREAM_K 1
#define INIT_NET       0

/* Interface flags and the carrier test pool_discover.c applies when it picks
 * the device an announce leaves by (IFF_UP|IFF_RUNNING, netif_carrier_ok,
 * IFF_LOOPBACK, dev->ifindex). */
#define IFF_LOOPBACK  0x8
#define IFF_RUNNING   0x40
#define IFF_UP        0x1
static inline int netif_carrier_ok(const void *dev) { (void)dev; return 1; }

/* The thread state the discovery thread sets around its interruptible sleep.
 * set_current_state()/__set_current_state() are the two forms the kernel
 * exposes; the stub keeps the assignment so a typo'd state name is still a
 * compile error rather than a silent no-op. */
#define TASK_RUNNING          0
#define TASK_INTERRUPTIBLE    1
#define TASK_UNINTERRUPTIBLE  2
static inline void set_current_state(int s) { (void)s; }
static inline void __set_current_state(int s) { (void)s; }

/* RCU read-side section and the netdev iterator over it. for_each_netdev_rcu
 * expands to a for(;;) in the kernel, so the stub must too — a plain call
 * would leave the loop body's `{` dangling and fail to parse. */
static inline void rcu_read_lock(void) { }
static inline void rcu_read_unlock(void) { }
struct net_generic_stub;
#define for_each_netdev_rcu(np, dev) \
    for ((void)(np), (dev) = ((struct net_device *)0); (dev); )

/* ---- byte order ---- */

static inline uint64_t cpu_to_be64(uint64_t v) { return v; }
static inline uint64_t be64_to_cpu(uint64_t v) { return v; }
static inline uint32_t cpu_to_be32(uint32_t v) { return v; }
static inline uint32_t be32_to_cpu(uint32_t v) { return v; }
static inline uint16_t cpu_to_be16(uint16_t v) { return v; }
static inline uint16_t be16_to_cpu(uint16_t v) { return v; }
static inline uint16_t cpu_to_le16(uint16_t v) { return v; }
static inline uint16_t le16_to_cpu(uint16_t v) { return v; }
static inline uint32_t cpu_to_le32(uint32_t v) { return v; }
static inline uint32_t le32_to_cpu(uint32_t v) { return v; }
static inline uint64_t cpu_to_le64(uint64_t v) { return v; }
static inline uint64_t le64_to_cpu(uint64_t v) { return v; }
static inline uint32_t htonl(uint32_t v) { return v; }
static inline uint32_t ntohl(uint32_t v) { return v; }
static inline uint16_t htons(uint16_t v) { return v; }
static inline uint16_t ntohs(uint16_t v) { return v; }
static inline uint32_t crc32(uint32_t c, const void *p, size_t l)
{ (void)c; (void)p; (void)l; return 0; }

/* ---- memory and strings ---- */

static inline void *kmalloc(size_t n, int f) { (void)f; return (void *)n; }
static inline void *kzalloc(size_t n, int f) { (void)f; return (void *)n; }
static inline void *kcalloc(size_t n, size_t s, int f)
{ (void)f; return (void *)(n * s); }
static inline void  kfree(const void *p) { (void)p; }
static inline void *kvfree(const void *p) { (void)p; return NULL; }
static inline void  kmem_cache_free(void *c, void *p) { (void)c; (void)p; }
static inline void  memzero_explicit(void *p, size_t n) { memset(p, 0, n); }
static inline int   crypto_memneq(const void *a, const void *b, size_t n)
{ return memcmp(a, b, n); }
static inline int   strscpy(char *d, const char *s, size_t l)
{ (void)d; (void)s; (void)l; return 0; }
static inline char *strim(char *s) { return s; }

/* ---- time ---- */

extern unsigned long jiffies;
static inline unsigned long msecs_to_jiffies(unsigned long m) { return m; }
static inline unsigned long jiffies_to_msecs(unsigned long j) { return j; }
static inline int time_after(unsigned long a, unsigned long b)
{ return (long)((b) - (a)) < 0; }
static inline int time_before(unsigned long a, unsigned long b)
{ return (long)((a) - (b)) < 0; }
static inline int time_is_after_jiffies(unsigned long a) { (void)a; return 1; }
#define HZ 1000UL
#define MAX_JIFFY_OFFSET ((long)0x7fffffff)
#define MAX_SCHEDULE_TIMEOUT ((long)0x7fffffff)
static inline uint64_t ktime_get_ns(void) { return 0; }
static inline uint64_t ktime_get_mono_fast_ns(void) { return 0; }

/* ---- locks / waitqueues / lists / timers / work ---- */

struct mutex { int locked; };
struct spinlock { int locked; };
struct rw_semaphore { int locked; };
struct task_struct { int pid; };
struct completion { int done; };
struct wait_queue_head { int wq; };
struct timer_list { unsigned long expires; void (*fn)(struct timer_list *); };
struct workqueue_struct { int wq; };
struct work_struct { int fn; };
struct rcu_head { struct rcu_head *next; void (*fn)(struct rcu_head *); };
struct list_head { struct list_head *next, *prev; };
struct hlist_head { struct hlist_node *first; };
struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_bl_head { struct hlist_bl_node *first; };
struct hlist_bl_node { struct hlist_bl_node *next, **pprev; };

#define LIST_HEAD_INIT(n) { &(n), &(n) }
#define LIST_HEAD(n) struct list_head n = LIST_HEAD_INIT(n)

static inline void mutex_init(struct mutex *m) { m->locked = 0; }
static inline int  mutex_lock(struct mutex *m) { m->locked = 1; return 0; }
static inline int  mutex_lock_interruptible(struct mutex *m)
{ m->locked = 1; return 0; }
static inline int  mutex_trylock(struct mutex *m) { m->locked = 1; return 1; }
static inline void mutex_unlock(struct mutex *m) { m->locked = 0; }
static inline void mutex_destroy(struct mutex *m) { (void)m; }
static inline void spin_lock_init(struct spinlock *s) { s->locked = 0; }
static inline void spin_lock(struct spinlock *s) { s->locked = 1; }
static inline void spin_unlock(struct spinlock *s) { s->locked = 0; }
static inline unsigned long spin_lock_irqsave(struct spinlock *s,
                                              unsigned long f)
{ (void)f; s->locked = 1; return f; }
static inline void spin_unlock_irqrestore(struct spinlock *s, unsigned long f)
{ (void)f; s->locked = 0; }
static inline int  down_read_trylock(struct rw_semaphore *s) { (void)s; return 1; }
static inline void up_read(struct rw_semaphore *s) { (void)s; }
static inline void down_write(struct rw_semaphore *s) { (void)s; }
static inline void up_write(struct rw_semaphore *s) { (void)s; }

static inline void init_waitqueue_head(struct wait_queue_head *w) { w->wq = 0; }
static inline void wake_up_interruptible(struct wait_queue_head *w) { (void)w; }
static inline void wake_up_all(struct wait_queue_head *w) { (void)w; }
static inline void msleep(unsigned int m) { (void)m; }
static inline void usleep_range(unsigned long a, unsigned long b)
{ (void)a; (void)b; }
static inline void schedule_timeout(long t) { (void)t; }
static inline void cpu_relax(void) { }
static inline void barrier(void) { }
static inline void smp_mb(void) { }

static inline void INIT_LIST_HEAD(struct list_head *h) { h->next = h; h->prev = h; }
static inline void list_add_tail(struct list_head *n, struct list_head *h)
{ (void)n; (void)h; }
static inline void list_add(struct list_head *n, struct list_head *h)
{ (void)n; (void)h; }
static inline void list_del(struct list_head *h) { h->next = h; h->prev = h; }
static inline int  list_empty(const struct list_head *h)
{ return h->next == h; }
#define list_entry(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))
#define list_first_entry(ptr, type, member) \
    list_entry((ptr)->next, type, member)
#define list_for_each_entry(pos, head, member) \
    for (pos = list_entry((head)->next, typeof(*pos), member); \
         &pos->member != (head); \
         pos = list_entry(pos->member.next, typeof(*pos), member))
#define list_for_each_entry_safe(pos, n, head, member) \
    for (pos = list_entry((head)->next, typeof(*pos), member), \
         n = list_entry(pos->member.next, typeof(*pos), member); \
         &pos->member != (head); \
         pos = n, n = list_entry(n->member.next, typeof(*n), member))

static inline void init_completion(struct completion *c) { c->done = 0; }
static inline void reinit_completion(struct completion *c) { c->done = 0; }
static inline int  wait_for_completion_timeout(struct completion *c,
                                               unsigned long t)
{ (void)c; (void)t; return 1; }
static inline void complete(struct completion *c) { c->done = 1; }

typedef struct { int refcount; } atomic_t;
typedef struct { int refs; } refcount_t;
typedef struct { long counter; } atomic_long_t;
static inline void atomic_set(atomic_t *a, int v) { a->refcount = v; }
static inline int  atomic_read(const atomic_t *a) { return a->refcount; }
static inline void atomic_inc(atomic_t *a) { a->refcount++; }
static inline void atomic_dec(atomic_t *a) { a->refcount--; }
static inline int  atomic_dec_and_test(atomic_t *a) { return --a->refcount == 0; }
static inline int  atomic_inc_and_test(atomic_t *a) { return ++a->refcount == 0; }
static inline void atomic_long_set(atomic_long_t *a, long v) { a->counter = v; }
static inline long atomic_long_read(const atomic_long_t *a) { return a->counter; }
static inline void refcount_set(refcount_t *r, int v) { r->refs = v; }
static inline void refcount_inc(refcount_t *r) { r->refs++; }
static inline void refcount_dec(refcount_t *r) { r->refs--; }
static inline bool refcount_dec_and_test(refcount_t *r) { return --r->refs == 0; }

static inline void INIT_WORK(struct work_struct *w,
                             void (*fn)(struct work_struct *))
{ (void)fn; w->fn = 0; }
static inline void schedule_work(struct work_struct *w) { (void)w; }
static inline void queue_work(struct workqueue_struct *q, struct work_struct *w)
{ (void)q; (void)w; }
static inline void flush_work(struct work_struct *w) { (void)w; }
static inline void cancel_work_sync(struct work_struct *w) { (void)w; }
static inline void init_workqueues(void *q) { (void)q; }

static inline void timer_setup(struct timer_list *t,
                               void (*fn)(struct timer_list *), unsigned f)
{ (void)f; t->fn = fn; }
static inline void mod_timer(struct timer_list *t, unsigned long e)
{ t->expires = e; }
static inline int  del_timer_sync(struct timer_list *t) { (void)t; return 0; }

/* ---- threads ---- */

static inline struct task_struct *kthread_create(int (*t)(void *), void *d,
                                                 const char *n, ...)
{ (void)t; (void)d; (void)n; return (struct task_struct *)0; }
static inline struct task_struct *kthread_run(int (*t)(void *), void *d,
                                              const char *n, ...)
{ (void)t; (void)d; (void)n; return (struct task_struct *)0; }
static inline int  kthread_stop(struct task_struct *t) { (void)t; return 0; }
static inline bool kthread_should_stop(void) { return false; }
static inline void wake_up_process(struct task_struct *t) { (void)t; }
static inline void get_task_struct(struct task_struct *t) { (void)t; }
static inline void put_task_struct(struct task_struct *t) { (void)t; }
static inline int  wait_for_completion_interruptible(struct completion *c)
{ (void)c; return 0; }

/* ---- crypto API ---- */

struct crypto_aead { int id; };
struct crypto_shash { int id; };
struct crypto_skcipher { int id; };
struct crypto_sync_skcipher { int id; };
struct crypto_wait { int done; };
struct aead_request { void *ctx; };
struct skcipher_request { void *ctx; };
struct shash_desc { struct crypto_shash *tfm; unsigned char buf[64]; };
#define POOL_SHASH_DESC_BUF 64
struct scatterlist { unsigned long page_link; unsigned int offset, length; };

#define CRYPTO_TFM_REQ_MAY_BACKLOG 0
#define CRYPTO_TFM_REQ_MAY_SLEEP   0
#define CRYPTO_ALG_TYPE_AEAD       0

typedef void (*crypto_comp_func)(struct aead_request *, int);

static inline struct crypto_aead *crypto_alloc_aead(const char *n, unsigned a,
                                                    unsigned f)
{ (void)n; (void)a; (void)f; return (struct crypto_aead *)0; }
static inline struct crypto_shash *crypto_alloc_shash(const char *n,
                                                      unsigned a, unsigned f)
{ (void)n; (void)a; (void)f; return (struct crypto_shash *)0; }
static inline struct crypto_skcipher *
crypto_alloc_skcipher(const char *n, unsigned a, unsigned f)
{ (void)n; (void)a; (void)f; return (struct crypto_skcipher *)0; }
static inline void crypto_free_aead(struct crypto_aead *a) { (void)a; }
static inline void crypto_free_shash(struct crypto_shash *a) { (void)a; }
static inline void crypto_free_skcipher(struct crypto_skcipher *a) { (void)a; }
static inline int crypto_aead_setauthsize(struct crypto_aead *a, unsigned s)
{ (void)a; (void)s; return 0; }
static inline int crypto_aead_setkey(struct crypto_aead *a, const uint8_t *k,
                                     unsigned l)
{ (void)a; (void)k; (void)l; return 0; }
static inline int crypto_shash_setkey(struct crypto_shash *a, const uint8_t *k,
                                      unsigned l)
{ (void)a; (void)k; (void)l; return 0; }
static inline int crypto_shash_init(struct shash_desc *d) { (void)d; return 0; }
static inline int crypto_shash_update(struct shash_desc *d, const uint8_t *p,
                                      size_t l)
{ (void)d; (void)p; (void)l; return 0; }
static inline int crypto_shash_final(struct shash_desc *d, uint8_t *out)
{ (void)d; (void)out; return 0; }
static inline int crypto_shash_digest(struct shash_desc *d, const uint8_t *p,
                                      size_t l, uint8_t *out)
{ (void)d; (void)p; (void)l; (void)out; return 0; }
static inline unsigned int crypto_shash_descsize(const struct crypto_shash *t)
{ (void)t; return 64; }
struct shash_desc *_pool_kstub_shash(struct crypto_shash *tfm,
                                     unsigned int descsize);
#define SHASH_DESC_ON_STACK(shash, tfm) \
    struct shash_desc *shash = _pool_kstub_shash((tfm), 64)
#define SHASH_DESC_ON_STACK_SIZE(t, d, size) \
    struct shash_desc *d = _pool_kstub_shash((t), (size))

static inline struct aead_request *aead_request_alloc(struct crypto_aead *a, int g)
{ (void)a; (void)g; return (struct aead_request *)0; }
static inline void aead_request_free(struct aead_request *r) { (void)r; }
static inline struct skcipher_request *skcipher_request_alloc(
    struct crypto_skcipher *c, int g)
{ (void)c; (void)g; return (struct skcipher_request *)0; }
static inline void skcipher_request_free(struct skcipher_request *r) { (void)r; }
static inline void sg_init_one(struct scatterlist *sg, const void *b, unsigned l)
{ (void)b; sg->length = l; }
static inline void sg_init_table(struct scatterlist *sg, unsigned n)
{ (void)sg; (void)n; }
static inline void sg_set_buf(struct scatterlist *sg, const void *b, unsigned l)
{ (void)sg; (void)b; sg->length = l; }
static inline void aead_request_set_crypt(struct aead_request *r,
                                          struct scatterlist *s,
                                          struct scatterlist *d, unsigned l,
                                          const uint8_t *iv)
{ (void)r; (void)s; (void)d; (void)l; (void)iv; }
static inline void aead_request_set_ad(struct aead_request *r, unsigned l)
{ (void)r; (void)l; }
static inline void aead_request_set_callback(struct aead_request *r,
                                             unsigned f, crypto_comp_func cb,
                                             void *cbdata)
{ (void)r; (void)f; (void)cb; (void)cbdata; }
static inline void skcipher_request_set_crypt(struct skcipher_request *r,
                                              struct scatterlist *s,
                                              struct scatterlist *d,
                                              unsigned l, uint8_t *iv)
{ (void)r; (void)s; (void)d; (void)l; (void)iv; }
static inline void crypto_req_done(struct aead_request *r, int err)
{ (void)r; (void)err; }
static inline int crypto_aead_encrypt(struct aead_request *r) { (void)r; return 0; }
static inline int crypto_aead_decrypt(struct aead_request *r) { (void)r; return 0; }
static inline int crypto_skcipher_encrypt(struct skcipher_request *r)
{ (void)r; return 0; }
#define DECLARE_CRYPTO_WAIT(name) struct crypto_wait name = { 0 }
static inline int crypto_wait_req(int err, struct crypto_wait *w)
{ (void)w; return err; }
#define CRYPTO_MAX_ALG_NAME 64

/* ---- network ---- */

struct socket { int state; void *sk; void *ops; };
struct sock { int dummy; };
struct msghdr {
    void        *msg_name;
    socklen_t    msg_namelen;
    int          msg_flags;
    void        *msg_control;
    void        *msg_iter;
};
struct kvec { void *iov_base; size_t iov_len; };
struct sockaddr { unsigned short sa_family; char sa_data[14]; };
struct in_addr { uint32_t s_addr; };
struct in6_addr { unsigned char s6_addr[16]; };
struct sockaddr_in {
    unsigned short sin_family;
    uint16_t       sin_port;
    struct in_addr sin_addr;
    unsigned char  sin_zero[8];
};
struct sockaddr_in6 {
    unsigned short sin6_family;
    uint16_t       sin6_port;
    uint32_t       sin6_flowinfo;
    struct in6_addr sin6_addr;
    uint32_t       sin6_scope_id;
};
struct sockaddr_storage { unsigned short ss_family; char __ss_padding[126]; };
struct sockaddr_unsized { unsigned short sa_family; };
struct ip_mreq {
    struct in_addr imr_multiaddr;
    struct in_addr imr_interface;
};
struct ip_mreqn {
    struct in_addr imr_multiaddr;
    struct in_addr imr_address;
    int            imr_ifindex;
};
extern struct task_struct *_pool_kstub_current;
#define current _pool_kstub_current

#define in6addr_any ((struct in6_addr){ { { 0 } } })
#define in6addr_loopback ((struct in6_addr){ { { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 } } })

static inline int sock_create_kern(void *net, int family, int type,
                                   int proto, struct socket **s)
{ (void)net; (void)family; (void)type; (void)proto; *s = 0; return 0; }
static inline void sock_release(struct socket *s) { (void)s; }
static inline int kernel_bind(struct socket *s, void *a, int l)
{ (void)s; (void)a; (void)l; return 0; }
static inline int kernel_connect(struct socket *s, void *a, int l, int f)
{ (void)s; (void)a; (void)l; (void)f; return 0; }
static inline int kernel_listen(struct socket *s, int b)
{ (void)s; (void)b; return 0; }
static inline int kernel_accept(struct socket *s, struct socket **n, int f)
{ (void)s; (void)f; *n = 0; return 0; }
static inline int kernel_sock_shutdown(struct socket *s, int how)
{ (void)s; (void)how; return 0; }
/* const void *, not void *: pool_net.c passes a const struct tcp_md5sig_key
 * / const option value, and a non-const stub hides that the real API takes
 * const here. */
static inline int sock_setsockopt(struct socket *s, int lvl, int opt,
                                  const void *val, int len)
{ (void)s; (void)lvl; (void)opt; (void)val; (void)len; return 0; }
static inline int kernel_sendmsg(struct socket *s, struct msghdr *m,
                                 const struct kvec *iov, int n, size_t len)
{ (void)s; (void)m; (void)iov; (void)n; (void)len; return (int)len; }
static inline int kernel_recvmsg(struct socket *s, struct msghdr *m,
                                 const struct kvec *iov, int n, size_t len,
                                 int flags)
{ (void)s; (void)m; (void)iov; (void)n; (void)len; (void)flags; return (int)len; }
static inline int kernel_getpeername(struct socket *s, void *addr)
{ (void)s; (void)addr; return 0; }
/* The loopback-peer match in pool_session.c reads the peer session's own local
 * address to compare it against this session's peer, so it needs getsockname
 * as well as getpeername. Same shape as the real kernel_getsockname():
 * (struct socket *, struct sockaddr *), returning the address length. */
static inline int kernel_getsockname(struct socket *s, void *addr)
{ (void)s; (void)addr; return 0; }

/* ---- extra network plumbing used by the linux/ sources ---- */

typedef struct spinlock      spinlock_t;
typedef struct wait_queue_head wait_queue_head_t;
typedef struct mutex         mutex_t;
typedef const void          *sockptr_t;
typedef int                  fmode_t;
typedef int                  phys_addr_t;
typedef uint64_t             phys_addr64_t;
typedef int                  blk_status_t;

#define MODULE_TEXT_ALIGN 16
#define sockptr_is_nonnull(p) ((p) != 0)
#define sockptr_is_null(p)    ((p) == 0)
#define sockptr_is_kernel(p)  ((p) != 0)
#define KERNEL_SOCKPTR(p)     ((sockptr_t)(p))
#define USER_SOCKPTR(p)       ((sockptr_t)(p))
#define IN6_IS_ADDR_UNSPECIFIED(a) ((a)->s6_addr[0] == 0 && (a)->s6_addr[1] == 0 && \
    (a)->s6_addr[2] == 0 && (a)->s6_addr[3] == 0)
#define IN6_IS_ADDR_LOOPBACK(a) ((a)->s6_addr[15] == 1)
#define IN6_IS_ADDR_LINKLOCAL(a) (0)
#define IN6_IS_ADDR_MC_GLOBAL(a) (0)
#define IN6_IS_ADDR_MC_LINKLOCAL(a) (0)
#define IN6_IS_ADDR_V4MAPPED(a) (0)
#define SO_KEEPALIVE     9
#define SO_SNDTIMEO_NEW  20
#define SO_RCVTIMEO_NEW  21
#define SO_TIMESTAMPING  37
#define SO_REUSEPORT     15
#define TCP_NODELAY      1
#define IPV6_RECVPKTINFO 49
#define INADDR_ANY       0u
#define INADDR_LOOPBACK  0x7f000001u

struct module_layout { const void *base; unsigned int size; };
#define DEFINE_MUTEX(name) struct mutex name = { 0 }
#define DEFINE_SPINLOCK(name) struct spinlock name = { 0 }
#define DEFINE_PER_CPU(type, name) typedef type name;
#define EXPORT_PER_CPU_SYMBOL(s)
#define DECLARE_HASHTABLE(h, b)
#define MODULE_AUTHOR(s)
#define MODULE_DESCRIPTION(s)
#define MODULE_LICENSE(s)
#define MODULE_VERSION(s)

struct module { const struct module_layout mem[1]; const void *sechdrs;
                unsigned long mem_len; struct module_layout core_layout;
                int k; };
#define MOD_TEXT 0

extern struct net_generic_stub init_net;
struct net_generic_stub { int k; };

static inline uint64_t ktime_get_real_ns(void) { return 0; }
static inline uint64_t ktime_get_boottime_ns(void) { return 0; }
static inline uint64_t ktime_get_coarse_ns(void) { return 0; }
/* Forward declaration: ktime_get_ts64's parameter named this type 19 lines
 * before its own definition, so without this the parameter list declared a
 * *new* struct timespec_stub scoped to the prototype, and every later call
 * passed an incompatible pointer. */
struct timespec_stub;
static inline int ktime_get_ts64(struct timespec_stub *ts)
{ (void)ts; return 0; }
static inline int timespec64_trunc(void *ts, long ns) { (void)ts; (void)ns; return 0; }
static inline int tcp_sock_set_keepidle(struct sock *sk, int v)
{ (void)sk; (void)v; return 0; }
static inline int tcp_sock_set_keepintvl(struct sock *sk, int v)
{ (void)sk; (void)v; return 0; }
static inline int tcp_sock_set_keepcnt(struct sock *sk, int v)
{ (void)sk; (void)v; return 0; }
static inline int tcp_sock_set_syncnt(struct sock *sk, int v)
{ (void)sk; (void)v; return 0; }
static inline int tcp_sock_set_quickack(struct sock *sk, int v)
{ (void)sk; (void)v; return 0; }
static inline int tcp_sock_set_user_timeout(struct sock *sk, int v)
{ (void)sk; (void)v; return 0; }

struct timeval_stub { long tv_sec; long tv_usec; };
typedef struct timeval_stub timeval_t;
typedef struct { union { unsigned char _6[128]; long long _align; } _s; } sockaddr_storage_stub;
struct timespec_stub { long tv_sec; long tv_nsec; };

/* ---- plumbing ---- */

/* Declared before struct class, whose devnode member takes one. */
typedef unsigned short umode_t;

struct proc_dir_entry { int n; };
struct device { int k; };
/* class::devnode is the hook pool_main.c assigns to set /dev/pool to 0640
 * (IOC-02), so it is a real member with the real signature — the placeholder
 * `struct class { int k; }` made that assignment parse as a plain int and the
 * 0640 behaviour went unverified. */
struct class {
    char *name;
    char *(*devnode)(const struct device *, umode_t *);
};
struct file { void *private_data; void *f; };
struct inode { int k; };
struct dentry { int k; };
struct seq_file { char *buf; size_t size; size_t from; size_t count;
                  loff_t *index; void *private; };
struct tpm_chip { int nr_allocated_banks; void *allocated_banks;
                  struct device dev; };
struct tpm_digest { uint16_t alg_id; unsigned char digest[64]; };
struct tpm_pcr_read_out { unsigned char digest[64]; };
/* flags and ifindex are real members because pool_discover.c reads both when
 * it chooses the announce's source device; `struct net_device { int k; }`
 * made `dev->flags & IFF_UP` an error and the whole selection unverified. */
struct net_device { unsigned int flags; int ifindex; int k; };
struct sk_buff { int k; };
struct pci_dev { int k; };
struct acpi_device { int k; };
struct device_attribute { struct device_attribute *a; };
struct class_attribute { int k; };
struct device_driver { int k; };
struct of_device_id { const char *compatible; };
struct platform_driver { int k; };
struct regulator { int k; };

/* const void *, not void *: pool_sysinfo.c passes `const struct proc_ops`
 * (the real API does too — the ops tables are const). A non-const stub
 * reports a discarded-qualifier warning on every one of its seven procfs
 * files and would hide a genuine const mismatch. */
static inline struct proc_dir_entry *proc_create(const char *n, mode_t m,
                                                 struct proc_dir_entry *d,
                                                 const void *ops)
{ (void)n; (void)m; (void)d; (void)ops; return (struct proc_dir_entry *)0; }
static inline struct proc_dir_entry *proc_create_single(const char *n,
                                                        mode_t m,
                                                        struct proc_dir_entry *d,
                                                        const void *show)
{ (void)n; (void)m; (void)d; (void)show; return (struct proc_dir_entry *)0; }
static inline void remove_proc_entry(const char *n, struct proc_dir_entry *d)
{ (void)n; (void)d; }
static inline void *seq_printf(struct seq_file *s, const char *f, ...)
{ (void)s; (void)f; return s; }
static inline void *seq_puts(struct seq_file *s, const char *p)
{ (void)s; (void)p; return s; }
/* The real tpm_default_chip / tpm_pcr_extend take u32 for the PCR index and a
 * non-const digest array (linux/tpm.h). These had `int idx` and a const
 * third parameter; both disagreed with the kernel, and a declaration cannot
 * hide a mismatch the way a definition can. */
struct tpm_chip *tpm_default_chip(void);
int tpm_pcr_extend(struct tpm_chip *chip, u32 pcr_idx,
                   struct tpm_digest *digests);
static inline void put_device(struct device *d) { (void)d; }

/* ---- Fill-ins for helpers the sources call that the stub tree did not
 * declare yet ----
 *
 * Each one was producing "implicit declaration", which in C means the call
 * compiles but its *return type is assumed int*. That is not a cosmetic gap
 * here: a pointer-returning helper silently becomes an int, which on a
 * 32/64-bit split truncates, and the syntax check reports it as a warning
 * rather than an error. Declaring them is what makes the check honest. */

/* ---- seq_file: proc_ops carries the open/read members ---- */
struct proc_ops {
    int  (*proc_open)(struct inode *, struct file *);
    int  (*proc_release)(struct inode *, struct file *);
    ssize_t (*proc_read)(struct file *, char __user *, size_t, loff_t *);
    ssize_t (*proc_write)(struct file *, const char __user *, size_t,
                          loff_t *);
    loff_t (*proc_lseek)(struct file *, loff_t, int);
};

#ifndef single_open
static inline int single_open(struct file *f, int (*show)(struct seq_file *,
                                                         void *), void *p)
{ (void)f; (void)show; (void)p; return 0; }
#endif

#ifndef single_release
static inline int single_release(struct inode *i, struct file *f)
{ (void)i; (void)f; return 0; }
#endif

/* ---- slab ---- */
#ifndef kmalloc_array
static inline void *kmalloc_array(size_t n, size_t size, int flags)
{ (void)n; (void)flags; return kmalloc(n * size, flags); }
#endif

#ifndef kmemdup
static inline void *kmemdup(const void *src, size_t len, int flags)
{ (void)flags; return kmalloc(len, GFP_KERNEL); }
#endif

#ifndef kstrdup
static inline char *kstrdup(const char *s, int flags)
{ (void)flags; return s ? (char *)kmalloc(strlen(s) + 1, flags) : (char *)0; }
#endif

#ifndef kfree_const
static inline void kfree_const(const void *p) { (void)p; }
#endif

/* ---- math ---- */
#ifndef DIV_ROUND_UP
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#endif

#ifndef DIV_ROUND_CLOSEST
#define DIV_ROUND_CLOSEST(n, d) \
    (((d) < 0) ? -DIV_ROUND_CLOSEST(-(n), -(d)) \
               : (((n) + (d) / 2) / (d)))
#endif

#ifndef div64_u64
static inline uint64_t div64_u64(uint64_t n, uint64_t d)
{ return d ? n / d : 0; }
#endif

#ifndef div_s64
static inline int64_t div_s64(int64_t n, int64_t d)
{ return d ? n / d : 0; }
#endif

/* ---- wait queues ---- */
#ifndef wait_event_interruptible_timeout
#define wait_event_interruptible_timeout(wq, condition, timeout) \
    ({ int __ret = 0; \
       if (!(condition)) \
           __ret = (timeout); \
       __ret; })
#endif

#ifndef wait_event_interruptible
#define wait_event_interruptible(wq, condition) \
    ({ int __ret = 0; if (!(condition)) __ret = -ERESTARTSYS; __ret; })
#endif

#ifndef wake_up
static inline void wake_up(wait_queue_head_t *q) { (void)q; }
#endif

/* ---- modules and capabilities ---- */
#ifndef try_module_get
static inline int try_module_get(struct module *m) { (void)m; return 1; }
#endif

#ifndef module_put
static inline void module_put(struct module *m) { (void)m; }
#endif

#ifndef capable
static inline int capable(int cap) { (void)cap; return 1; }
#endif

#ifndef capable_rlimit
#define CAP_NET_ADMIN 12
#define CAP_NET_RAW   13
#endif

/* ---- crypto API ---- */
#ifndef crypto_alloc_kpp
static inline struct crypto_kpp *crypto_alloc_kpp(const char *alg,
                                                  unsigned int type,
                                                  unsigned int mask)
{ (void)alg; (void)type; (void)mask; return (struct crypto_kpp *)0; }
#endif

#ifndef crypto_free_kpp
static inline void crypto_free_kpp(struct crypto_kpp *k) { (void)k; }
#endif

#ifndef crypto_kpp_set_secret
static inline int crypto_kpp_set_secret(struct crypto_kpp *k, void *s,
                                        unsigned int len)
{ (void)k; (void)s; (void)len; return 0; }
#endif

/* Takes a request, not a kpp handle: pool_crypto.c calls
 * crypto_kpp_generate_public_key(req) inside crypto_wait_req(). */
/* Defined, not merely forward-declared: an opaque `struct kpp_request *`
 * that no translation unit has completed still typechecks against a
 * differently-declared one, which is exactly the kind of mismatch this stub
 * exists to catch. */
struct kpp_request {
    struct crypto_kpp *base;
    void *ctx;
};

#ifndef crypto_kpp_generate_public_key
static inline int crypto_kpp_generate_public_key(struct kpp_request *req)
{ (void)req; return 0; }
#endif

/* ---- networking ---- */
#ifndef tcp_sock_set_nodelay
static inline int tcp_sock_set_nodelay(const struct sock *sk)
{ (void)sk; return 0; }
#endif


#ifndef SOCK_RAW
#define SOCK_RAW 3
#endif

/* ---- misc ---- */
#ifndef get_random_bytes
static inline void get_random_bytes(void *buf, int len)
{ memset(buf, 0, (size_t)len); }
#endif

#ifndef random32
static inline u32 random32(void) { return 0; }
#endif

#ifndef seq_read
static inline ssize_t seq_read(struct file *f, char *buf, size_t n,
                               loff_t *ppos)
{ (void)f; (void)buf; (void)n; (void)ppos; return 0; }
#endif

#ifndef copy_from_user
static inline unsigned long copy_from_user(void *to, const void *from,
                                           unsigned long n)
{ (void)from; return n; }
#endif

#ifndef copy_to_user
static inline unsigned long copy_to_user(void *to, const void *from,
                                         unsigned long n)
{ (void)to; return n; }
#endif

#ifndef copy_from_user_nofault
static inline unsigned long copy_from_user_nofault(void *to, const void *from,
                                                   unsigned long n)
{ (void)from; return n; }
#endif

#ifndef kvzalloc
static inline void *kvzalloc(size_t n, int flags)
{ (void)flags; return kzalloc(n, flags); }
#endif

#ifndef kvmalloc
static inline void *kvmalloc(size_t n, int flags)
{ (void)flags; return kmalloc(n, flags); }
#endif

#ifndef atomic_inc_return
static inline int atomic_inc_return(atomic_t *v)
{ v->refcount++; return v->refcount; }
#endif

#ifndef atomic_dec_return
static inline int atomic_dec_return(atomic_t *v)
{ v->refcount--; return v->refcount; }
#endif


#ifndef kpp_request_alloc
static inline struct kpp_request *kpp_request_alloc(struct crypto_kpp *k,
                                                    int flags)
{ (void)k; (void)flags; return (struct kpp_request *)0; }
#endif

#ifndef kpp_request_free
static inline void kpp_request_free(struct kpp_request *r) { (void)r; }
#endif

#ifndef kpp_request_set_output
static inline void kpp_request_set_output(struct kpp_request *r, void *sgl,
                                          unsigned int len)
{ (void)r; (void)sgl; (void)len; }
#endif

#ifndef kpp_request_set_input
static inline void kpp_request_set_input(struct kpp_request *r, void *sgl,
                                         unsigned int len)
{ (void)r; (void)sgl; (void)len; }
#endif

#ifndef seq_lseek
static inline loff_t seq_lseek(struct file *f, loff_t off, int base)
{ (void)f; (void)off; (void)base; return 0; }
#endif

/* Section and init macros. Undefined, `static int __init pool_init(void)`
 * parses as a call to an undeclared function and every module_init() becomes
 * an implicit int. */
#ifndef __init
#define __init
#endif
#ifndef __exit
#define __exit
#endif
#ifndef __initdata
#define __initdata
#endif
#ifndef __initconst
#define __initconst
#endif
#ifndef __devinit
#define __devinit
#endif
#ifndef __maybe_unused
#define __maybe_unused
#endif
#ifndef __always_inline
#define __always_inline inline
#endif

#ifndef module_init
#define module_init(fn) int __pool_mod_init_dummy(void) { (void)fn; return 0; }
#endif

#ifndef module_exit
#define module_exit(fn) int __pool_mod_exit_dummy(void) { (void)fn; }
#endif

#ifndef MODULE_LICENSE
#define MODULE_LICENSE(s)
#endif

#ifndef MODULE_DESCRIPTION
#define MODULE_DESCRIPTION(s)
#endif

#ifndef MODULE_AUTHOR
#define MODULE_AUTHOR(s)
#endif

#ifndef MODULE_VERSION
#define MODULE_VERSION(s)
#endif

#ifndef fatal_signal_pending
static inline int fatal_signal_pending(struct task_struct *t) { (void)t; return 0; }
#endif

#ifndef cond_resched
static inline int cond_resched(void) { return 0; }
#endif

#ifndef maybe_unused
#define maybe_unused
#endif

#ifndef proc_mkdir
static inline struct proc_dir_entry *proc_mkdir(const char *n,
                                                struct proc_dir_entry *d)
{ (void)n; (void)d; return (struct proc_dir_entry *)0; }
#endif

#ifndef proc_remove
static inline void proc_remove(struct proc_dir_entry *d) { (void)d; }
#endif

/* /dev/pool's file_operations. Every member is declared so an initialiser
 * naming one that the kernel dropped is an error here rather than a silent
 * drop; `owner`, `open`, `release`, `unlocked_ioctl` and `compat_ioctl` are
 * the ones pool_main.c actually sets. */
struct file_operations {
    struct module *owner;
    int  (*open)(struct inode *, struct file *);
    int  (*release)(struct inode *, struct file *);
    long (*unlocked_ioctl)(struct file *, unsigned int, unsigned long);
    long (*compat_ioctl)(struct file *, unsigned int, unsigned long);
};

/* Forward-declared here rather than used as an incomplete type inside the
 * parameter list, which gcc warns about and which would make the member's
 * type different at every use site. */
struct vm_area_struct;

#ifndef kpp_request_set_callback
static inline void kpp_request_set_callback(struct kpp_request *r,
                                            unsigned int f, void *cb,
                                            void *data)
{ (void)r; (void)f; (void)cb; (void)data; }
#endif

#ifndef crypto_kpp_compute_shared_secret
static inline int crypto_kpp_compute_shared_secret(struct kpp_request *r)
{ (void)r; return 0; }
#endif

#ifndef register_chrdev
static inline int register_chrdev(unsigned int major, const char *name,
                                  const struct file_operations *fops)
{ (void)major; (void)name; (void)fops; return 0; }
#endif

#ifndef unregister_chrdev
static inline void unregister_chrdev(unsigned int major, const char *name)
{ (void)major; (void)name; }
#endif

/* class_create() lost its owner parameter in kernel 6.4, so pool_main.c
 * calls it one way or the other depending on LINUX_VERSION_CODE. The stub is
 * variadic so BOTH branches of that #if typecheck; a stub with only the
 * one-argument form would leave the pre-6.4 branch unchecked. */
#ifndef class_create
static inline struct class *class_create(const char *name, ...)
{ (void)name; return (struct class *)0; }
#endif

#ifndef MKDEV
#define MKDEV(major, minor) (((major) << 20) | ((minor) & 0xfffff))
#endif

#ifndef alloc_workqueue
static inline void *alloc_workqueue(const char *fmt, unsigned int flags,
                                    int max_active, ...)
{ (void)fmt; (void)flags; (void)max_active; return (void *)0; }
#endif

#ifndef destroy_workqueue
static inline void destroy_workqueue(void *wq) { (void)wq; }
#endif

#ifndef flush_workqueue
static inline void flush_workqueue(void *wq) { (void)wq; }
#endif

#ifndef WQ_UNBOUND
#define WQ_UNBOUND       (1u << 1)
#define WQ_MEM_RECLAIM   (1u << 3)
#endif

#ifndef class_destroy
static inline void class_destroy(struct class *c) { (void)c; }
#endif

#ifndef device_create
static inline void *device_create(struct class *c, struct device *parent,
                                  int devid, void *drvdata,
                                  const char *fmt, ...)
{ (void)c; (void)parent; (void)devid; (void)drvdata; (void)fmt; return (void *)0; }
#endif

#ifndef device_destroy
static inline void device_destroy(struct class *c, int devid)
{ (void)c; (void)devid; }
#endif

#endif /* POOL_KSTUB_H */
