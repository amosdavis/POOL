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
/* Pulled in before the scalar typedefs below, not after them. Both hosted
 * libcs define mode_t and pid_t here -- MinGW's <sys/types.h> gives mode_t
 * `short unsigned int`, glibc's gives it an unsigned __mode_t -- and a second
 * typedef of the same tag is a hard error even when the widths agree. The
 * stub's own prototypes further down are the only consumer of either name, so
 * letting the host win costs nothing and stops -Werror from rejecting a TU
 * that merely happened to include <stdlib.h> first. */
#include <sys/types.h>

/* ---- scalar typedefs the kernel headers would provide ---- */

/* <sys/types.h> is included above, before the scalar typedefs, so that a host
 * which already has a name in place keeps it: MinGW's gives mode_t `short
 * unsigned int` and glibc's an unsigned __mode_t, and a second typedef of the
 * same tag is a hard error under -Werror even when the widths agree.
 *
 * Detecting "already defined" by macro does not work here -- MinGW guards on
 * _PID_T_ and _MODE_T_, glibc sets neither that nor __MODE_T_DEFINED nor
 * __pid_t_defined -- so the probe is a typeof: well-formed only where the tag
 * exists. The guard that used to live here (_POOL_KSTUB_TYPES_DEFINED, a macro
 * of this file's own making) let whichever block ran first win and made the
 * other adopt its type, which is how glibc's sys/types.h -- reached second,
 * through test_pqc.c's <stdlib.h> -- ended up colliding on the Linux runner.
 *
 * Neither linux/*.c nor test_pqc.c names mode_t or pid_t; the proc_create()
 * and kthread prototypes further down are the only consumer, so the hosted
 * width is what a wrong one would show up in. */
/* Each host names the underlying typedefs, so re-declare from those rather
 * than from a width: a redundant typedef of the identical type is legal in C11
 * and later, while one of a different type is the error this avoids. The
 * underlying names are typedefs rather than macros, so `defined()` cannot see
 * them -- the host has to be identified by the macro it does set.
 *
 *   MinGW (win32) : _mode_t = unsigned short, _pid_t = __int64
 *   glibc / musl  : __mode_t = unsigned int,  __pid_t = int
 *   bare kernel   : neither, so the kernel's own `int` is the right answer and
 *                   is what the real <linux/types.h> would have given.
 *
 * _PID_T_ / _MODE_T_ are the guards MinGW's <sys/types.h> uses, and they are
 * the macros that actually exist, which is why the earlier _POOL_KSTUB_TYPES_
 * DEFINED guard could not work: it was this file's own, so it let whichever
 * block ran first win and made the other adopt its type. */
#if defined(_MODE_T_) || defined(_PID_T_)
typedef _mode_t mode_t;
typedef _pid_t  pid_t;
#elif defined(__GLIBC__) || defined(__linux__)
typedef __mode_t mode_t;
typedef __pid_t  pid_t;
#else
typedef int mode_t;
typedef int pid_t;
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
typedef unsigned int __poll_t;   /* <linux/types.h>: what a .poll returns */
typedef uint32_t __be32;
typedef uint64_t __be64;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint64_t __le64;
typedef uint16_t __wsum;
/*
 * The uapi __u* family, which the real <linux/types.h> gives the kernel and
 * <asm/types.h> gives the host.
 *
 * This is not a nicety. pool_discover.c includes <linux/netdevice.h>, and on
 * an Ubuntu runner that resolves to the *real* header (kstub/ has no
 * netdevice.h of its own), whose include chain is
 *
 *     netdevice.h -> if_packet.h -> asm/byteorder.h -> byteorder/little_endian.h
 *                                           -> swab.h -> asm/swab.h
 *            -> if_link.h -> netlink.h
 *
 * Every one of those declares fields in __u8 / __u16 / __u64 /
 * __aligned_u64 / __kernel_sa_family_t. Without these typedefs all 129 of
 * the 142 diagnostics kstub-syntax reported were "unknown type name '__u8'"
 * and friends, and they were all one #include away from being nothing.
 */
typedef int8_t    __s8;
typedef uint8_t   __u8;
typedef int16_t   __s16;
typedef uint16_t  __u16;
typedef int32_t   __s32;
typedef int64_t   __s64;
typedef uint32_t  __u32;
typedef uint64_t  __u64;
typedef uint8_t   __kernel_sa_family_t;
typedef int       __kernel_sd_t;
/* __aligned_u64: a u64 the compiler must not pack. Without the attribute the
 * netlink structs parse but their alignment is wrong, which a -fsyntax-only
 * check would not catch anyway -- the point is to name the type at all. */
#ifndef __aligned_u64
#define __aligned_u64 __u64 __attribute__((aligned(8)))
#endif
#ifndef __aligned_be64
#define __aligned_be64 __be64 __attribute__((aligned(8)))
#endif
#ifndef __aligned_le64
#define __aligned_le64 __le64 __attribute__((aligned(8)))
#endif
/* __fswab16 / __fswab64: what <linux/swab.h> uses on a constant-expression
 * host, which is this one. The kernel's own versions call __swab16p /
 * __swab64p, both of which need the same typedefs above. */
#ifndef __fswab16
#define __fswab16(x) ((uint16_t)(__builtin_bswap16((uint16_t)(x))))
#endif
#ifndef __fswab32
#define __fswab32(x) ((uint32_t)(__builtin_bswap32((uint32_t)(x))))
#endif
#ifndef __fswab64
#define __fswab64(x) ((uint64_t)(__builtin_bswap64((uint64_t)(x))))
#endif
#ifndef __swab16
#define __swab16(x)  __fswab16(x)
#endif
#ifndef __swab32
#define __swab32(x)  __fswab32(x)
#endif
#ifndef __swab64
#define __swab64(x)  __fswab64(x)
#endif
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

/* <limits.h> is what INT_MAX comes from, and pool_takeover.c clamps three
 * read/write lengths against it. stddef.h has size_t and ptrdiff_t but not
 * this, and the kernel's own <linux/kernel.h> pulls limits.h in. */
#include <limits.h>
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
#define SHUT_RD       0
#define SHUT_WR       1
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

#define IS_ERR(p)     (0)
#define ERR_PTR(e)    ((void *)(intptr_t)(e))
/* intptr_t, not long: the cast is the same width as a pointer on every
 * hosted platform the stub is built on, where `long` is not (32-bit
 * Windows, MinGW's LLP64). */
#define PTR_ERR(p)    ((intptr_t)(p))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - __builtin_offsetof(type, member)))
#define min(a, b)     ((a) < (b) ? (a) : (b))
#define max(a, b)     ((a) > (b) ? (a) : (b))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
/*
 * The real READ_ONCE/WRITE_ONCE reach through __unqual_scalar_typeof and a
 * __rwonce that drops the qualifier on the assignment side, so
 * `WRITE_ONCE(sk->sk_prot, sk->sk_prot_creator)` -- writing a
 * `const struct proto *` through a member that is itself const-qualified --
 * compiles. A macro that casts to `volatile typeof(x) *` keeps the const on
 * the left and discards it on the right.
 *
 * The cast has to be `volatile T *` where T is the unqualified pointee of x.
 * Taking `const void *` and dereferencing it yields void, which is not a
 * type, so the size of the lvalue is gone and the assignment has no target
 * to write -- seven copies of that error, one per write.
 */
#define __pool_kstub_qual(x) typeof(*(typeof(x) *)(&(x)))
#define __pool_kstub_unq(x) __typeof__(*(__pool_kstub_qual(x) *)(&(x)))
#define READ_ONCE(x)  (*(volatile __pool_kstub_qual(x) *)&(x))
#define WRITE_ONCE(x, v) \
    (*(volatile __pool_kstub_unq(x) *)&(x) = (__pool_kstub_qual(x))(v))
/* Guarded: <limits.h> already has both, and an unguarded #define here is a
 * redefinition warning in every one of the 15 translation units while
 * proving nothing. */
#ifndef ULLONG_MAX
#define ULLONG_MAX    0xFFFFFFFFFFFFFFFFULL
#endif
#ifndef ULONG_MAX
#define ULONG_MAX     0xFFFFFFFFFFFFFFFFUL
#endif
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
#ifndef O_NONBLOCK
#define O_NONBLOCK    00004000
#endif

#define pr_debug(...)         ((void)0)
#define pr_info(...)          ((void)0)
#define pr_info_ratelimited(...)  ((void)0)
#define pr_warn(...)          ((void)0)
#define pr_warn_ratelimited(...)  ((void)0)
#define pr_err(...)           ((void)0)
#define pr_err_ratelimited(...)   ((void)0)
#define pr_debug_ratelimited(...) ((void)0)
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
#define AF_UNSPEC   0
#define PF_INET    2
#define PF_INET6   10
#define PF_KTHREAD  0x00200000
#define SOCK_STREAM 1
#define IPPROTO_TCP  6
#define IPPROTO_UDP  17
#define IPPROTO_ICMPV6 58
#define SOCK_DGRAM   2
#define SOL_IP       0
#define IP_ADD_MEMBERSHIP 35
#define IP_MULTICAST_TTL  33
/* pool_discover.c pins the announce to the interface it joined. The real
 * number is 35 for IP_ADD_MEMBERSHIP *and* 35 for IP_MULTICAST_IF? No: on
 * the ip_mreqn kernel IP_MULTICAST_IF is 30 and IP_ADD_MEMBERSHIP is 35 --
 * see <linux/in.h>, IP_MULTICAST_IF 30. */
#define IP_MULTICAST_IF   30
#define IP_RECVIF        20
#define MCAST_JOIN_GROUP 42
#define IPV6_JOIN_GROUP  20
#define IPV6_LEAVE_GROUP 21
#define MCAST_MSFILTER   48
#define SOL_TCP      6
#define SOL_RAW      255
#define TCP_ZEROCOPY_RECEIVE 43
#define SOL_SOCKET   1
#define SOL_IPV6     41
#define SO_REUSEADDR 2
#define IPV6_V6ONLY  26
#define SOCK_STREAM_K 1
#define INIT_NET       0
#define SS_CONNECTED   1
/* SIOCINQ is FIONREAD on every kernel and every libc: pool_takeover.c's
 * proto->ioctl compares against it to answer a queued-bytes query. */
#define FIONREAD       0x541B
#define SIOCINQ        FIONREAD
#define MSG_PEEK    0x2
#define MSG_OOB     0x1
#define MSG_TRUNC   0x20
#define MSG_ERRQUEUE 0x2000
#define SOCK_DONE   0x01
#define SOCK_NOSPACE 8
#define RCV_SHUTDOWN 1
#define SEND_SHUTDOWN 2
#define SHUTDOWN_MASK (RCV_SHUTDOWN | SEND_SHUTDOWN)
#define TCPF_ESTABLISHED 0x04
#define TCPHDR_FIN 0x01
#define TCPHDR_SYN 0x02
#define TCP_LISTEN  10
#define TCP_SYN_RECV 3
#define TCP_ESTABLISHED 1
#define POLL_IN   4
#define SOCK_WAKE_WAITD 0

/* Interface flags and the carrier test pool_discover.c applies when it picks
 * the device an announce leaves by (IFF_UP|IFF_RUNNING, netif_carrier_ok,
 * IFF_LOOPBACK, dev->ifindex).
 *
 * The full IFF_* table, netif_* helpers, struct net_device and every
 * for_each_netdev* form live in the network block further down, next to the
 * struct they read. Only the net_generic forward declaration and init_net are
 * needed here, because for_each_netdev_rcu() names struct net_device before
 * that block has defined it. */
struct net_generic_stub;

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
/* void, not void *: kvfree frees, it does not return. The `void *` version
 * made every call site a value where nothing wanted one, and 15 TUs each
 * warned "no return statement in function returning non-void". */
static inline void  kvfree(const void *p) { (void)p; }
static inline void  kmem_cache_free(void *c, void *p) { (void)c; (void)p; }
/* Also suppresses linux/pool_mlkem.h's own copy when it is pulled in here. */
#define POOL_MLKEM_HOST_MEMZERO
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
/* The signed, inclusive comparison pool_tko_settle uses to bound its sniff
 * window: time_after_eq(jiffies, t->first_jiffies + msecs_to_jiffies(250)).
 * Without it the deadline test is an implicit int and a wrong sign is a
 * silent wrap, not an error. */
static inline int time_after_eq(unsigned long a, unsigned long b)
{ return (long)((a) - (b)) >= 0; }
static inline int time_before_eq(unsigned long a, unsigned long b)
{ return (long)((a) - (b)) <= 0; }
/* NSEC_PER_SEC and friends, which <linux/time64.h> gives the kernel and
 * pool_takeover.c's timestamp-window check multiplies by. */
#define NSEC_PER_SEC   1000000000ULL
#define NSEC_PER_MSEC  1000000ULL
#define NSEC_PER_USEC  1000ULL
#define USEC_PER_SEC   1000000ULL
#define MSEC_PER_SEC   1000ULL
#define HZ 1000UL
#define MAX_JIFFY_OFFSET ((long)0x7fffffff)
#define MAX_SCHEDULE_TIMEOUT ((long)0x7fffffff)
static inline uint64_t ktime_get_ns(void) { return 0; }
static inline uint64_t ktime_get_mono_fast_ns(void) { return 0; }

/* ---- locks / waitqueues / lists / timers / work ---- */

struct mutex { int locked; };
struct spinlock { int locked; };
struct rw_semaphore { int locked; };
/*
 * flags, not just pid. pool_takeover.c tests
 *
 *     ((current->flags & PF_KTHREAD) && kthread_should_stop())
 *
 * in both its read and its write path, to decide whether a blocked call may
 * be interrupted by the module going away. Without the member that is a
 * struct with no member named flags, and the two tests are errors rather
 * than checks.
 */
struct task_struct { int pid; unsigned int flags; };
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
static inline void wake_up_interruptible_all(struct wait_queue_head *w)
{ (void)w; }
static inline void wake_up_all(struct wait_queue_head *w) { (void)w; }
static inline void msleep(unsigned int m) { (void)m; }
static inline void usleep_range(unsigned long a, unsigned long b)
{ (void)a; (void)b; }
static inline void schedule_timeout(long t) { (void)t; }
static inline void cpu_relax(void) { }
static inline void barrier(void) { }
static inline void smp_mb(void) { }

/* ---- task state ----
 *
 * pool_discover.c and pool_telemetry.c both end their sleeps with the
 * kernel's own pair:
 *
 *     set_current_state(TASK_INTERRUPTIBLE);
 *     if (!kthread_should_stop())
 *         schedule_timeout(...);
 *     __set_current_state(TASK_RUNNING);
 *
 * Without TASK_* and the two setters that whole pattern is an implicit
 * declaration plus an undeclared identifier, i.e. the sleeps that make a
 * stop or an unload wait at most one interval parsed only by luck. */
#define TASK_RUNNING            0
#define TASK_INTERRUPTIBLE      1
#define TASK_UNINTERRUPTIBLE    2
#define TASK_STOPPED            4
#define TASK_TRACED             8
#define TASK_KILLABLE           (TASK_WAKEKILL | TASK_UNINTERRUPTIBLE)
#define TASK_WAKEKILL           128
#define TASK_IDLE               (TASK_INTERRUPTIBLE | TASK_NOLOAD)
#define TASK_NOLOAD             512
#define TASK_DEAD               128

static inline void set_current_state(int s) { (void)s; }
static inline void __set_current_state(int s) { (void)s; }
static inline int signal_pending(const struct task_struct *t) { (void)t; return 0; }
static inline int signal_pending_state(int s, const struct task_struct *t)
{ (void)s; (void)t; return 0; }

/* ---- RCU ----
 *
 * rcu_read_lock()/unlock() and the pointer macros are what let a reader
 * walk a list that a writer may be changing. pool_discover.c's
 * pool_discover_pick_ifaddr() is the one this file reaches today: it walks
 * every netdev under rcu_read_lock() to find the interface to announce
 * from. The rest are here because pool_takeover.c's ULP is entirely
 * written against them and the whole of that file is inside a
 * `#if LINUX_VERSION_CODE >= 6.6 && defined(CONFIG_TASKS_RCU)`. */
static inline void rcu_read_lock(void) { }
static inline void rcu_read_unlock(void) { }
static inline void rcu_read_lock_bh(void) { }
static inline void rcu_read_unlock_bh(void) { }
static inline void rcu_read_lock_sched(void) { }
static inline void rcu_read_unlock_sched(void) { }
static inline void synchronize_rcu(void) { }
static inline void synchronize_rcu_tasks(void) { }
static inline void synchronize_rcu_bh(void) { }
static inline void synchronize_rcu_tasks_trace(void) { }
static inline void rcu_barrier(void) { }
static inline void rcu_barrier_tasks(void) { }
static inline void call_rcu(struct rcu_head *h, void (*fn)(struct rcu_head *))
{ (void)h; (void)fn; }
#ifndef container_of_const
#define container_of_const(p, t, m) ((t *)(void *)(p))
#endif
#ifndef rcu_dereference
#define rcu_dereference(p) ((typeof(*(p)) *)(void *)(p))
#endif
#ifndef rcu_access_pointer
#define rcu_access_pointer(p) ((typeof(*(p)) *)(void *)(p))
#endif
#ifndef rcu_dereference_protected
#define rcu_dereference_protected(p, c) ((typeof(*(p)) *)(void *)(p))
#endif
#ifndef rcu_dereference_check
#define rcu_dereference_check(p, c) ((typeof(*(p)) *)(void *)(p))
#endif
#ifndef rcu_dereference_bh
#define rcu_dereference_bh(p) ((typeof(*(p)) *)(void *)(p))
#endif
#ifndef rcu_assign_pointer
#define rcu_assign_pointer(p, v) \
    do { *(void **)(void *)&(p) = (void *)(v); smp_mb(); } while (0)
#endif
#ifndef rcu_replace_pointer
#define rcu_replace_pointer(p, v, c) \
    ({ typeof(p) __old = (p); rcu_assign_pointer((p), (v)); __old; })
#endif
#ifndef kfree_rcu
/*
 * pool_tko_put() defers the free with kfree_rcu(t, rcu), naming the struct
 * pool_tko member that is the rcu_head. The stub expanded to
 * `(void)(rcu)`, which is the *identifier* -- and t->rcu is a member, not a
 * variable in scope, so the expansion was an undeclared name. The field has
 * to be named through the pointer.
 */
#define kfree_rcu(ptr, rhdfld) do { (void)(ptr); (void)&(ptr)->rhdfld; } while (0)
#endif
#ifndef kvfree_rcu
#define kvfree_rcu(rhdfld, ptr) do { (void)&(ptr)->rhdfld; } while (0)
#endif

/* wait_var_event / wake_up_var: pool_takeover.c's unload waits on
 * pool_tko_calls this way, so the pair has to exist for rmmod to have
 * anything to wait on. */
#ifndef wait_var_event
#define wait_var_event(var, condition) \
    ({ int __ret = 0; if (!(condition)) __ret = -ERESTARTSYS; __ret; })
#endif
#ifndef wait_var_event_timeout
#define wait_var_event_timeout(var, condition, timeout) \
    ({ int __ret = 0; if (!(condition)) __ret = (timeout); __ret; })
#endif
#ifndef wake_up_var
static inline void wake_up_var(const volatile void *v) { (void)v; }
#endif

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
/* ATOMIC_INIT, which pool_takeover.c seeds its call counter with. Without
 * it the initialiser is an implicit int and the count starts as garbage. */
#define ATOMIC_INIT(i)  { (i) }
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
#ifndef xchg
#define xchg(ptr, v) ({ \
    __typeof__(*(ptr)) __kstub_xchg_old = *(ptr); \
    *(ptr) = (v); \
    __kstub_xchg_old; \
})
#endif
static inline void refcount_set(refcount_t *r, int v) { r->refs = v; }
static inline void refcount_inc(refcount_t *r) { r->refs++; }
/* Takes no reference on a zeroed count and says so, which is what lets
 * pool_tko_get drop a ULP that was going away under it. Without it the
 * check is an implicit int and a freed object looks live. */
static inline bool refcount_inc_not_zero(refcount_t *r)
{ return r->refs != 0 ? (++r->refs, true) : false; }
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

struct pipe_inode_info;
struct file;
struct proto_ops;
struct sk_buff;
struct sk_buff_head;
/*
 * Every struct the prototypes below name, declared up front. Inside a
 * parameter list an undeclared struct tag declares a *new* type scoped to
 * that list, so `int (*connect)(struct sock *, struct sockaddr *, int)`
 * with struct sockaddr defined further down produced 60 "declared inside
 * parameter list" warnings and, worse, a signature that matched nothing.
 */
struct sockaddr;
struct sockaddr_in;
struct sockaddr_in6;
struct socket {
    int                 state;
    struct sock        *sk;
    struct file        *file;
    const struct proto_ops *ops;
    unsigned long       flags;
    void               *wq_head;
    unsigned int        type;
    unsigned int        err;
};

/*
 * The real members pool_takeover.c reaches through a struct socket:
 *
 *     so = sk->sk_socket;
 *     if (!ok || !so || !so->file || ...)
 *         v = POOL_TKO_V_TCP;
 *     WRITE_ONCE(so->ops, &pool_tko_aops[i]);
 *     set_bit(SOCK_NOSPACE, &sk->sk_socket->flags);
 *     err = sock_create_lite(sk->sk_family, SOCK_STREAM, IPPROTO_TCP, &ks);
 *     ks->ops = &pool_tko_kops[i];
 *     ks->state = SS_CONNECTED;
 *     ks->sk = sk;
 *
 * `file` is what decides that a socket with no struct file is a
 * sock_create_lite'd one and therefore not an application's. `flags` carries
 * SOCK_NOSPACE, which is how a non-blocking writer tells poll it has no
 * room. ops and sk are typed, not void *: the file compares them against
 * &pool_tko_aops[i] and &pool_tko_kops[i] and assigns them. The placeholder
 * `{ int state; void *sk; void *ops; }` that was here typechecked none of
 * those six uses.
 */
struct msghdr {
    void        *msg_name;
    socklen_t    msg_namelen;
    int          msg_flags;
    void        *msg_control;
    size_t       msg_controllen;
    void        *msg_iter;
};

/*
 * sockptr_t. `const void *`, not `void *`: pool_net.c passes a const struct
 * tcp_md5sig_key, pool_discover.c passes the address of a stack ifindex, and
 * the real API takes const. Declared here rather than in the "extra network
 * plumbing" block further down, because struct proto and struct proto_ops
 * below take one and the typedef has to precede them.
 */
typedef const void          *sockptr_t;

/*
 * ---- struct proto and the ULP surface ----
 *
 * linux/pool_takeover.c is 1300 lines of TCP upper-layer protocol. Until
 * CONFIG_TASKS_RCU was defined in kstub/linux/kernel.h it never reached the
 * compiler at all, so every one of these was unchecked. The shapes below are
 * the ones the file actually writes: proto's ops table it copies and
 * overrides, inet_connection_sock's icsk_ulp_ops/icsk_ulp_data pair it
 * publishes under rcu_assign_pointer, tcp_ulp_ops' four callbacks, and
 * tcp_sock's receive-queue walk.
 *
 * `struct sock` and `struct socket` above are placeholders that the two
 * files which used them (pool_session.c's sock_setsockopt sites and
 * pool_net.c's) never dereference. pool_takeover.c dereferences both, so it
 * gets real members here and the placeholders are gone from below.
 */
struct sk_buff;
struct skb_cb;
struct sk_buff_head;
struct socket_wq;
struct inet_connection_sock;
struct tcp_sock;
struct request_sock;
struct tracepoint;
struct sock_common;
struct poll_table_struct;
struct socket_wq {
    struct wait_queue_head wait;
    unsigned long flags;
};

struct proto {
    void (*close)(struct sock *sk, long timeout);
    int  (*connect)(struct sock *sk, struct sockaddr *uaddr, int addr_len);
    int  (*disconnect)(struct sock *sk, int flags);
    int  (*ioctl)(struct sock *sk, int cmd, int *karg);
    int  (*init)(struct sock *sk);
    int  (*getsockopt)(struct sock *sk, int level, int optname,
                       char __user *optval, int __user *optlen);
    int  (*setsockopt)(struct sock *sk, int level, int optname,
                       sockptr_t optval, unsigned int optlen);
    int  (*recvmsg)(struct sock *sk, struct msghdr *msg, size_t len,
                    int flags);
    int  (*sendmsg)(struct sock *sk, struct msghdr *msg, size_t len);
    int  (*shutdown)(struct sock *sk, int how);
    void (*splice_eof)(struct socket *sock);
    bool (*sock_is_readable)(struct sock *sk);
    int  (*poll)(struct sock *sk, struct poll_table_struct *wait);
    int  (*backlog_rcv)(struct sock *sk, struct sk_buff *skb);
    void (*destroy)(struct sock *sk);
    void (*hash)(struct sock *sk);
    void (*unhash)(struct sock *sk);
};

/*
 * The socket operation table. pool_takeover.c's pool_tko_stream_ops() reads
 * s->ops off a freshly created socket and then copies and overrides it:
 *
 *     pool_tko_kops[i] = *pool_tko_base[i];
 *     pool_tko_kops[i].owner    = NULL;
 *     pool_tko_kops[i].release  = pool_tko_k_release;
 *     pool_tko_kops[i].recvmsg  = pool_tko_k_recvmsg;
 *     pool_tko_kops[i].sendmsg  = pool_tko_k_sendmsg;
 *     pool_tko_kops[i].splice_read = NULL;
 *     pool_tko_kops[i].read_sock   = NULL;
 *     pool_tko_kops[i].read_skb    = NULL;
 *
 * Every one of those member assignments needs a member. A stub that left
 * struct proto_ops incomplete -- which is what it was -- typechecked none of
 * them, and the file that does them is the whole of POOL's any-port path.
 *
 * The signatures are the kernel's, so an override whose parameter types the
 * file got wrong is an incompatible-assignment error here.
 */
struct proto_ops {
    struct module      *owner;
    int  (*release)(struct socket *sock);
    int  (*bind)(struct socket *sock, struct sockaddr *addr, int addrlen);
    int  (*connect)(struct socket *sock, struct sockaddr *addr, int addrlen,
                    int flags);
    int  (*socketpair)(struct socket *sock1, struct socket *sock2);
    int  (*accept)(struct socket *sock, struct socket *newsock, int flags,
                   bool kern);
    int  (*getname)(struct socket *sock, struct sockaddr *addr, int peer,
                    int *addr_len);
    int  (*ioctl)(struct socket *sock, unsigned int cmd,
                  unsigned long arg);
    int  (*socketpoll)(struct socket *sock, struct file *filp,
                       struct poll_table_struct *wait);
    int  (*recvmsg)(struct socket *sock, struct msghdr *msg, size_t len,
                    int flags);
    int  (*sendmsg)(struct socket *sock, struct msghdr *msg, size_t len);
    int  (*shutdown)(struct socket *sock, int mode);
    int  (*setsockopt)(struct socket *sock, int level, int optname,
                       sockptr_t optval, int optlen);
    int  (*getsockopt)(struct socket *sock, int level, int optname,
                       sockptr_t optval, int __user *optlenptr);
    ssize_t (*splice_read)(struct socket *sock, loff_t *ppos,
                           struct pipe_inode_info *pipe, size_t len,
                           unsigned int flags);
    ssize_t (*read_sock)(struct sock *sk, char __user *buf, size_t len,
                         loff_t *ppos);
    int  (*read_skb)(struct sock *sk, struct sk_buff *skb, int flags);
};

/*
 * ---- the recvmsg / sendmsg / close / splice_eof / sock_is_readable
 *      signatures, as this module writes them ----
 *
 * The kernel's struct proto takes `int (*close)(struct sock *, long)` and
 * `ssize_t (*recvmsg)(...)`; pool_takeover.c's own functions are
 *
 *     static void pool_tko_close(struct sock *sk, long timeout)
 *     static int  pool_tko_recvmsg(struct sock *sk, struct msghdr *msg,
 *                                  size_t len, int flags)
 *     static int  pool_tko_sendmsg(struct sock *sk, struct msghdr *msg,
 *                                  size_t len)
 *     static void pool_tko_splice_eof(struct socket *sock)
 *     static bool pool_tko_sock_is_readable(struct sock *sk)
 *     static int  pool_tko_k_recvmsg(struct socket *ks, struct msghdr *m,
 *                                    size_t len, int flags)
 *     static int  pool_tko_k_sendmsg(struct socket *ks, struct msghdr *m,
 *                                    size_t len)
 *
 * and pool_takeover_init assigns all seven into the table. Every one of
 * those is an incompatible-pointer-type error against the kernel's own
 * prototype: void vs int, int vs ssize_t, and pool_tko_k_recvmsg taking
 * four arguments where inet_stream_ops' recvmsg takes three.
 *
 * The stub's members are declared to match what the module writes, and the
 * note here records where it departs from the kernel. A stub that copied the
 * kernel exactly would hide all seven; a stub that followed the module would
 * hide a genuine mismatch on a kernel whose API agrees with the kernel's.
 */

/* inet_connection_sock's ULP pair: pool_takeover.c publishes t under
 * icsk_ulp_data with rcu_assign_pointer and the ULP's ops under
 * icsk_ulp_ops, and reads both back under rcu_dereference*. */
struct inet_connection_sock {
    struct sock      *sk_common_head;
    struct sock      *icsk_sk;
    const struct tcp_ulp_ops *icsk_ulp_ops;
    void             *icsk_ulp_data;
    void             *icsk_inet;
    int               icsk_syn_retries;
    unsigned int      icsk_retransmits;
    unsigned char     icsk_ca_state;
};

struct tcp_ulp_ops {
    const char *name;
    struct module *owner;
    int  (*init)(struct sock *sk);
    void (*release)(struct sock *sk);
    void (*clone)(const struct request_sock *req, struct sock *newsk,
                  const gfp_t priority);
};

/* tcp_sock's receive-queue walk: pool_tko_peek_locked walks
 * sk->sk_receive_queue and reads copied_seq, rcv_nxt, bytes_received and
 * urg_data off it. */
struct tcp_sock {
    struct sock   *sk_head;
    u32            copied_seq;
    u32            rcv_nxt;
    u64            bytes_received;
    u8             urg_data;
    u8             urg_flag;
    u16            rx_opt;
    struct list_head delivered_cache;
    unsigned long  total_retrans;
    /* an owner's close waits for snd_una to reach write_seq
     * (pool_session_tx_idle) */
    u32            snd_una;
    u32            write_seq;
};

/* inet_sock's inet_sport, which pool_tko_work_fn prints in its session log
 * line: ntohs(inet_sk(sk)->inet_sport). */
struct inet_sock {
    struct sock    *sk_head;
    __be16          inet_sport;
    __be16          inet_dport;
    unsigned int    inet_iif;
    unsigned char   ip_ecn;
    unsigned char   recverr;
    unsigned char   freebind;
    unsigned char   mc_loop;
};

struct request_sock {
    struct sock   *sk_head;
    struct list_head list;
    u32             rcv_nxt;
    u32             rcv_wup;
};

struct tracepoint {
    const char *name;
    void       *funcs;
    int         key;
    void      **probes;
};

/*
 * The receive queue's head. Defined before struct sock, because struct sock
 * holds one by value and a forward declaration is not enough for a member:
 * `struct sk_buff_head sk_receive_queue;` with the type only declared is an
 * incomplete-type error.
 */
struct sk_buff_head {
    struct sk_buff *next;
    struct sk_buff *prev;
    __u32           qlen;
    struct spinlock lock;   /* IP 253's per-session queue takes it */
};

/* struct sock, real members now. pool_takeover.c reads and writes all of
 * these; `int dummy` typechecked none of them. */
struct sock {
    struct socket        *sk_socket;
    struct socket_wq     *sk_wq;
    struct proto         *sk_prot;
    const struct proto   *sk_prot_creator;
    /*
     * An sk_buff_head, not a list_head. pool_tko_peek_locked walks
     * sk->sk_receive_queue with skb_queue_walk(), whose loop variable is a
     * struct sk_buff * and whose terminator is the queue head itself:
     *
     *     skb_queue_walk(&sk->sk_receive_queue, skb)
     *
     * Declaring the member a list_head made that assignment an incompatible
     * pointer type rather than a walk.
     */
    struct sk_buff_head   sk_receive_queue;
    struct sk_buff_head   sk_error_queue;
    void                 *sk_wq_head;
    void                 *sk_forward_alloc_head;
    void                 *sk_buff_head_head;
    struct module        *sk_wmem_alloc_head;
    unsigned int          sk_rcvlowat;
    unsigned int          sk_sndtimeo;
    unsigned int          sk_rcvtimeo;
    unsigned int          sk_family;
    unsigned short        sk_type;
    unsigned short        sk_protocol;
    unsigned char         sk_kern_sock;
    unsigned char         sk_state;
    unsigned char         sk_shutdown;
    int                   sk_err;
    int                   sk_err_soft;
    void                (*sk_state_change)(struct sock *sk);
    void                (*sk_data_ready)(struct sock *sk);
    void                (*sk_write_space)(struct sock *sk);
    void                (*sk_error_report)(struct sock *sk);
    void                (*sk_backlog_rcv)(struct sock *sk, struct sk_buff *skb);
    void                (*sk_destruct)(struct sock *sk);
    refcount_t            sk_wmem_alloc;
    refcount_t            sk_rmem_alloc;
    refcount_t            sk_drops;
    struct sockaddr      *sk_state_addr;
};

/* skbuff's control block, before the struct that embeds it. */
struct skb_cb {
    __u32 seq;
    __u32 end_seq;
    __u8  tcp_flags;
};

struct sk_buff {
    struct sk_buff      *next;
    struct sk_buff      *prev;
    struct sock         *sk;
    unsigned int         len;
    unsigned int         data_len;
    unsigned char       *head;
    unsigned char       *data;
    struct skb_cb       cb;
};

/* The receive-queue walk pool_tko_peek_locked does:
 *
 *     skb_queue_walk(&sk->sk_receive_queue, skb)
 *         u32 off = seq - TCP_SKB_CB(skb)->seq;
 *         if (TCP_SKB_CB(skb)->tcp_flags & TCPHDR_SYN)
 *             off--;
 *         if (off < skb->len) ...
 *
 * The loop terminates on the queue head, which is a distinct type from the
 * elements it yields, so the comparison is cast. That is what the kernel's
 * own macro does for the same reason.
 *
 * The control block is a union member in the real header; here it is the
 * one member the walk reads, so a wrong member name is an error rather than
 * a silently-zeroed field. */
#define TCP_SKB_CB(skb)   ((struct skb_cb *)&(skb)->cb)
#define skb_queue_walk(q, skb) \
    for (skb = (q)->next; skb != (struct sk_buff *)(q); \
         skb = skb->next)
#define skb_queue_walk_safe(q, skb, tmp) \
    for (skb = (q)->next, tmp = skb->next; \
         skb != (struct sk_buff *)(q); \
         skb = tmp, tmp = skb->next)
#define skb_queue_empty(q)  ((q)->next == (q))

static inline int skb_copy_bits(const struct sk_buff *skb, int offset,
                                void *to, int len)
{ (void)skb; (void)offset; (void)to; (void)len; return 0; }
static inline struct sk_buff *__skb_dequeue(struct sk_buff_head *q)
{ (void)q; return (struct sk_buff *)0; }
static inline void kfree_skb(struct sk_buff *skb) { (void)skb; }
static inline int skwq_has_sleeper(struct socket_wq *w) { (void)w; return 0; }
static inline void sk_wake_async(struct sock *sk, int how, int band)
{ (void)sk; (void)how; (void)band; }
static inline void *sk_sleep(struct sock *sk) { (void)sk; return (void *)0; }
static inline int  tcp_inq(const struct sock *sk) { (void)sk; return 0; }
static inline int  tcp_inq_has_writeq(const struct sock *sk)
{ (void)sk; return 0; }
static inline struct inet_connection_sock *inet_csk(const struct sock *sk)
{ (void)sk; return (struct inet_connection_sock *)0; }
static inline struct tcp_sock *tcp_sk(const struct sock *sk)
{ (void)sk; return (struct tcp_sock *)0; }
static inline struct inet_sock *inet_sk(const struct sock *sk)
{ (void)sk; return (struct inet_sock *)0; }
static inline struct sock *inet_sk_sock(const struct inet_sock *isin)
{ (void)isin; return (struct sock *)0; }
static inline void lock_sock(struct sock *sk) { (void)sk; }
static inline void release_sock(struct sock *sk) { (void)sk; }
static inline void sock_hold(struct sock *sk) { (void)sk; }
static inline void sock_put(struct sock *sk) { (void)sk; }
static inline int  sock_flag(const struct sock *sk, int flag)
{ (void)sk; (void)flag; return 0; }
static inline long sock_rcvtimeo(const struct sock *sk, int nb)
{ (void)sk; (void)nb; return MAX_SCHEDULE_TIMEOUT; }
static inline long sock_sndtimeo(const struct sock *sk, int nb)
{ (void)sk; (void)nb; return MAX_SCHEDULE_TIMEOUT; }
static inline int  sock_intr_errno(long timeo)
{ (void)timeo; return -EINTR; }
static inline int  sock_error(const struct sock *sk) { (void)sk; return 0; }
static inline int  sock_no_linger(struct sock *sk) { (void)sk; return 0; }
static inline int  sk_stream_wspace(const struct sock *sk) { (void)sk; return 0; }
static inline int  sk_stream_error(const struct sock *sk, int flags, int err)
{ (void)sk; (void)flags; (void)err; return err; }
static inline int  sk_stream_is_writable(const struct sock *sk)
{ (void)sk; return 1; }
static inline size_t copy_to_iter(const void *from, size_t n, void *iter)
{ (void)from; (void)iter; return n; }
static inline size_t copy_from_iter(void *to, size_t n, void *iter)
{ (void)to; (void)iter; return n; }
static inline void iov_iter_revert(void *iter, size_t n) { (void)iter; (void)n; }
static inline void set_bit(int nr, volatile unsigned long *addr)
{ (void)nr; (void)addr; }
static inline void clear_bit(int nr, volatile unsigned long *addr)
{ (void)nr; (void)addr; }
static inline int test_bit(int nr, const volatile unsigned long *addr)
{ (void)nr; (void)addr; return 0; }
static inline int sock_create_lite(int family, int type, int proto,
                                   struct socket **s)
{ (void)family; (void)type; (void)proto; *s = (struct socket *)0; return 0; }

/* The TCP protocol objects pool_takeover_init copies and overrides. Two of
 * them, and tcp_prot's name is what makes the copy visible: a stub with one
 * `struct proto` and no tcpv6_prot hides the second family. */
extern struct proto tcp_prot;
extern struct proto tcpv6_prot;

/* Tracepoints. pool_takeover.c finds inet_sock_set_state by walking every
 * tracepoint in the kernel and registers a probe on it, then unregisters on
 * unload; the four functions below are the whole of that. */
extern struct tracepoint *__start___tracepoints_ptrs;
extern struct tracepoint *__stop___tracepoints_ptrs;
#ifndef for_each_kernel_tracepoint
#define for_each_kernel_tracepoint(f, priv) \
    do { \
        struct tracepoint **__tp = &__start___tracepoints_ptrs; \
        while (__tp < &__stop___tracepoints_ptrs) { \
            if (*(struct tracepoint **)__tp) { \
                struct tracepoint *__t = **(struct tracepoint ***)__tp; \
                (void)__t; \
            } \
            __tp++; \
        } \
        (void)f; (void)priv; \
    } while (0)
#endif
#ifndef TRACE_EVENT
#define TRACE_EVENT(name, args, proto)
#endif
#ifndef DECLARE_TRACE
#define DECLARE_TRACE(name, proto, args)
#endif
static inline int tracepoint_probe_register(struct tracepoint *tp, void *p,
                                            void *d)
{ (void)tp; (void)p; (void)d; return 0; }
static inline int tracepoint_probe_unregister(struct tracepoint *tp, void *p,
                                              void *d)
{ (void)tp; (void)p; (void)d; return 0; }
static inline void tracepoint_synchronize_unregister(void) { }

/* The struct proto member list pool_takeover_init assigns to. Each one is a
 * real member above, so an initialiser naming a member the kernel dropped is
 * an error here rather than a silent drop. */
#define TCP_ZEROCOPY_RECEIVE_OPT 43
#define SOL_TCP_OPT 6

/* The two socket helpers pool_session.c pairs with kernel_getpeername().
 * pool_hs_install() calls kernel_getsockname(other->sock, ...) to match a
 * session's peer against another session's local address: without it the
 * loopback-pairing check is an implicit declaration whose assumed int
 * return hides the fact that the real call yields a length. */
static inline int kernel_getsockname(struct socket *s, void *addr)
{ (void)s; (void)addr; return 0; }
static inline int kernel_getpeername(struct socket *s, void *addr)
{ (void)s; (void)addr; return 0; }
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

/*
 * The kernel's in6addr_* are structs with one member, s6_addr[16]. The
 * double-braced initialisers here came from glibc's in6_addr, whose member
 * is a union of struct and array; against a plain array they are braces
 * around a scalar and gcc says so. One pair of braces is the kernel's.
 */
#define in6addr_any ((struct in6_addr){ { 0 } })
#define in6addr_loopback ((struct in6_addr){ { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 } })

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

/* ---- net_device ----
 *
 * pool_discover.c picks the interface POOL announces from by walking every
 * netdev under rcu_read_lock() and reading dev->flags, dev->ifindex and
 * netif_carrier_ok(dev). The stub had `struct net_device { int k; }` and no
 * netdevice.h of its own, so on a hosted runner the *real* <linux/netdevice.h>
 * won the include and its chain dragged in if_packet.h, if_link.h, netlink.h,
 * swab.h and little_endian.h -- the 129 __u* errors.
 *
 * This header is what shadows them. Every member and macro below is one the
 * file actually reads, with the real width and the real value, so a wrong
 * IFF_* bit or a wrong flags type is an error here rather than a silent
 * truncation. */
struct net_device {
    unsigned int ifindex;
    unsigned int flags;
    unsigned int gflags;
    unsigned short type;
    const char *name;
    struct list_head dev_list;
    struct net_device *next;
};

/* <linux/if.h>, whose IFF_* bits pool_discover.c tests. The values are the
 * kernel's: they are bit positions, not opaque constants, and a wrong one
 * changes which interfaces the announce goes out of. */
#define IFF_UP         0x1u      /* interface is up */
#define IFF_BROADCAST  0x2u      /* broadcast address valid */
#define IFF_DEBUG      0x4u      /* turning on debugging */
#define IFF_LOOPBACK   0x8u      /* is a loopback net */
#define IFF_POINTOPOINT 0x10u    /* interface is point-to-point link */
#define IFF_RUNNING    0x40u     /* resources allocated */
#define IFF_PROMISC    0x100u    /* receive all packets */
#define IFF_ALLMULTI   0x200u    /* receive all multicast packets */
#define IFF_MASTER     0x400u    /* load balancing */
#define IFF_SLAVE      0x800u    /* load balancing */
#define IFF_MULTICAST  0x1000u   /* supports multicast */
#define IFF_PORTSEL    0x2000u   /* can set media type */
#define IFF_AUTOMEDIA  0x4000u   /* auto media select active */
#define IFF_DYNAMIC    0x8000u   /* dialup interface with no device */
#define IFF_LOWER_UP   0x10000u  /* driver signals L1 up */
#define IFF_DORMANT    0x20000u  /* driver signals dormant */
#define IFF_ECHO       0x40000u  /* echo sent packets */

#define netif_up(dev)         ((dev)->flags & IFF_UP)
#define netif_running(dev)    ((dev)->flags & IFF_RUNNING)
#define netif_carrier_ok(dev) 1
#define netif_device_present(dev) 1
#define netif_is_loopback(dev) (((dev)->flags & IFF_LOOPBACK) != 0)

/* Both loop forms: pool_discover.c's for_each_netdev_rcu() is the one under
 * rcu_read_lock(), but the kernel's header defines both and a future switch
 * to the plain form must not silently drop out. */
#define for_each_netdev(net, dev) \
    for (dev = NULL; dev != NULL; dev = (dev)->next)
#define for_each_netdev_rcu(net, dev) \
    for (dev = NULL; dev != NULL; dev = (dev)->next)
#define for_each_netdev_safe(net, dev, n) \
    for (dev = NULL; (dev != NULL && ((n) = (dev)->next, 1)); dev = (n))

/* ---- extra network plumbing used by the linux/ sources ---- */

typedef struct spinlock      spinlock_t;
typedef struct wait_queue_head wait_queue_head_t;
typedef struct mutex         mutex_t;
/* sockptr_t is declared in the network block above, beside struct msghdr:
 * struct proto and struct proto_ops take one and have to precede it here. */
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
/* f_op: POOL_IOC_ACCEPT's POOL_ACCEPT_INTO checks the target is /dev/pool */
struct file_operations;
struct file { void *private_data; void *f; unsigned int f_flags;
              const struct file_operations *f_op; };
struct inode { int k; };
struct dentry { int k; };
struct seq_file { char *buf; size_t size; size_t from; size_t count;
                  loff_t *index; void *private; };
struct tpm_chip { int nr_allocated_banks; void *allocated_banks;
                  struct device dev; };
struct tpm_digest { uint16_t alg_id; unsigned char digest[64]; };
struct tpm_pcr_read_out { unsigned char digest[64]; };
/* net_device and sk_buff are defined in the network block above: net_device
 * with the flags/ifindex members pool_discover.c reads when it chooses the
 * announce's source device, sk_buff with the fields pool_takeover.c's
 * receive-queue walk reads. Repeating either here would be a second,
 * differently-shaped definition of the same tag. */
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

/* No owner member here, because the kernel has none: struct proc_ops in
 * linux/proc_fs.h is proc_flags plus a set of proc_* pointers (eleven in 6.x
 * and 7.0, ten in 5.9) and no module field in any version -- absent in 5.6,
 * where the struct was introduced, as well as 5.9, 6.12 and 7.0. What the
 * kernel keeps on the entry is synchronisation, not a refcount: fs/proc's
 * use_pde() bumps pde->in_use and unuse_pde() completes pde_unload_completion,
 * so proc_remove() drains readers and force-releases the rest. Neither this
 * stub nor the seven tables in linux/pool_sysinfo.c declare an owner. A stub
 * that did would keep approving a field the kernel does not have -- which is
 * exactly how `.owner = THIS_MODULE` on all seven tables got as far as
 * `make -C linux` before being caught. */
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
#define CAP_NET_BIND_SERVICE 10
#define CAP_NET_ADMIN 12
#define CAP_NET_RAW   13
#endif
#ifndef ns_capable_noaudit
#define ns_capable_noaudit(ns, cap) ((void)(ns), (void)(cap), 1)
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

/*
 * crypto_kpp_set_secret. The kernel's takes `const void *`: the secret is
 * read, never written, and pool_crypto.c passes a `const uint8_t *` at
 * :833. A `void *` here makes that call site discard const.
 */
#ifndef crypto_kpp_set_secret
static inline int crypto_kpp_set_secret(struct crypto_kpp *k, const void *s,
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

/*
 * The three copy helpers. The real ones take `const void __user *` and
 * `void __user *`: the __user annotation is what tells sparse (and, here,
 * what documents the address space). pool_main.c casts through
 * `(void __user *)arg` at thirteen call sites, and a stub that takes
 * `const void *` / `void *` silently discards the annotation -- which reads
 * as "cast to pointer from integer of different size" the moment the cast
 * is through an integer, and hides it on a platform where it is not.
 */
#ifndef copy_from_user
static inline unsigned long copy_from_user(void *to, const void __user *from,
                                           unsigned long n)
{ (void)from; return n; }
#endif

#ifndef copy_to_user
static inline unsigned long copy_to_user(void __user *to, const void *from,
                                         unsigned long n)
{ (void)to; return n; }
#endif

#ifndef copy_from_user_nofault
static inline unsigned long copy_from_user_nofault(void *to,
                                                   const void __user *from,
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
/*
 * The kernel spells these `__attribute__((unused))`; a bare empty macro
 * leaves the attribute off and -Wunused-variable fires on every annotated
 * declaration -- pool_takeover.c:478's `alen`, the address length the
 * MSG_TRUNC path does not need on this branch.
 */
#ifndef __maybe_unused
#define __maybe_unused __attribute__((unused))
#endif
#ifndef __always_unused
#define __always_unused __attribute__((unused))
#endif
#ifndef __nonstring
#define __nonstring __attribute__((nonstring))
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

/* WARN_ON_ONCE: pool_tko_k_release and pool_tko_work_fn both assert an
 * invariant and log it once. Without it the assertion is an implicit int
 * whose value the surrounding code reads as a truth test, so a wrong
 * condition still "works" -- the warning is the point. */
#ifndef WARN_ON_ONCE
#define WARN_ON_ONCE(cond) ({ int __c = (cond); (void)__c; __c; })
#endif
#ifndef WARN_ON
#define WARN_ON(cond) ({ int __c = (cond); (void)__c; __c; })
#endif
#ifndef BUILD_BUG_ON
#define BUILD_BUG_ON(cond) ((void)sizeof(char[1 - 2 * !!(cond)]))
#endif

/* ERESTARTSYS, which the wait_var_event stubs below return on a pending
 * signal. errno.h has no ERESTARTSYS: it is a kernel-only errno, defined in
 * <linux/err.h>. */
#ifndef ERESTARTSYS
#define ERESTARTSYS 518
#endif
#ifndef ERESTARTNOINTR
#define ERESTARTNOINTR 517
#endif
#ifndef ERESTARTNOHAND
#define ERESTARTNOHAND 514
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
struct poll_table_struct;
struct file_operations {
    struct module *owner;
    int  (*open)(struct inode *, struct file *);
    int  (*release)(struct inode *, struct file *);
    long (*unlocked_ioctl)(struct file *, unsigned int, unsigned long);
    long (*compat_ioctl)(struct file *, unsigned int, unsigned long);
    __poll_t (*poll)(struct file *, struct poll_table_struct *);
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

/* ---- poll, file references, user words, and the helpers pool_arq.c and
 * the TCP telemetry use (<linux/poll.h>, <linux/file.h>, <linux/uaccess.h>,
 * <linux/list.h>, <linux/overflow.h>, <linux/minmax.h>, <linux/math64.h>,
 * <net/tcp.h>) ---- */
#ifndef EPOLLIN
#define EPOLLIN      0x00000001u
#define EPOLLPRI     0x00000002u
#define EPOLLOUT     0x00000004u
#define EPOLLERR     0x00000008u
#define EPOLLHUP     0x00000010u
#define EPOLLRDNORM  0x00000040u
#endif
typedef struct poll_table_struct { int _key; } poll_table;
static inline void poll_wait(struct file *f, wait_queue_head_t *q, poll_table *p)
{ (void)f; (void)q; (void)p; }

static inline struct file *fget(unsigned int fd) { (void)fd; return NULL; }
static inline void fput(struct file *f) { (void)f; }

#ifndef get_user
#define get_user(x, ptr) ({ (x) = *(ptr); 0; })
#define put_user(x, ptr) ({ *(ptr) = (x); 0; })
#endif

static inline void kstub_list_splice(struct list_head *list,
                                     struct list_head *prev,
                                     struct list_head *next)
{
    struct list_head *first = list->next, *last = list->prev;

    first->prev = prev;
    prev->next = first;
    last->next = next;
    next->prev = last;
}
static inline void list_splice_init(struct list_head *list,
                                    struct list_head *head)
{
    if (!list_empty(list)) {
        kstub_list_splice(list, head, head->next);
        list->next = list;
        list->prev = list;
    }
}
static inline int list_empty_careful(const struct list_head *h)
{ return list_empty(h); }

static inline void kfree_sensitive(const void *p) { (void)p; }
#ifndef struct_size
#define struct_size(p, member, n) \
    (sizeof(*(p)) + sizeof((p)->member[0]) * (size_t)(n))
#endif
#ifndef clamp_t
#define clamp_t(t, v, lo, hi) min_t(t, max_t(t, v, lo), hi)
#endif
#ifndef div_u64
static inline uint64_t div_u64(uint64_t n, uint32_t d) { return d ? n / d : 0; }
#endif

/* The part of <uapi/linux/tcp.h>'s struct tcp_info the telemetry reads */
struct tcp_info {
    uint32_t tcpi_rtt, tcpi_rttvar, tcpi_pmtu, tcpi_total_retrans;
    uint32_t tcpi_segs_out;
};
struct sock;
static inline void tcp_get_info(struct sock *sk, struct tcp_info *ti)
{ (void)sk; memset(ti, 0, sizeof(*ti)); }

/* ---- IP protocol 253's raw sockets and per-session datagram queues
 * (pool_net_raw.c, pool_session.c): <linux/ip.h>, <linux/socket.h>,
 * <linux/skbuff.h>, <net/ip.h> ---- */
#ifndef IPPROTO_RAW
#define IPPROTO_RAW      255
#endif
#ifndef SO_SNDBUF
#define SO_SNDBUF        7
#define SO_RCVBUF        8
#define SO_SNDBUFFORCE   32
#define SO_RCVBUFFORCE   33
#endif
#ifndef IP_PMTUDISC_WANT
#define IP_PMTUDISC_DONT 0
#define IP_PMTUDISC_WANT 1
#define IP_PMTUDISC_DO   2
#endif
#ifndef IPV6_DONTFRAG
#define IPV6_DONTFRAG    62
#endif
#ifndef IP_DF
#define IP_DF            0x4000
#endif
#ifndef __GFP_NOFAIL
#define __GFP_NOFAIL     0x8000
#endif
#ifndef __aligned
#define __aligned(x)     __attribute__((aligned(x)))
#endif

struct iphdr {
    uint8_t  ihl:4, version:4;
    uint8_t  tos;
    __be16   tot_len, id, frag_off;
    uint8_t  ttl, protocol;
    uint16_t check;
    __be32   saddr, daddr;
};

struct cmsghdr {
    size_t cmsg_len;
    int    cmsg_level;
    int    cmsg_type;
};
#ifndef CMSG_ALIGN
#define CMSG_ALIGN(len)  (((len) + sizeof(long) - 1) & ~(sizeof(long) - 1))
#define CMSG_SPACE(len)  (CMSG_ALIGN(sizeof(struct cmsghdr)) + CMSG_ALIGN(len))
#define CMSG_LEN(len)    (CMSG_ALIGN(sizeof(struct cmsghdr)) + (len))
#define CMSG_DATA(c)     ((unsigned char *)(c) + CMSG_ALIGN(sizeof(struct cmsghdr)))
#endif

static inline int ip_sock_set_mtu_discover(struct sock *sk, int val)
{ (void)sk; (void)val; return 0; }

static inline void spin_lock_bh(struct spinlock *s) { s->locked = 1; }
static inline void spin_unlock_bh(struct spinlock *s) { s->locked = 0; }

#ifndef wait_event_killable_timeout
#define wait_event_killable_timeout(wq, condition, timeout) \
    wait_event_interruptible_timeout(wq, condition, timeout)
#endif

static inline void skb_queue_head_init(struct sk_buff_head *q)
{
    q->next = q->prev = (struct sk_buff *)q;
    q->qlen = 0;
    spin_lock_init(&q->lock);
}
static inline __u32 skb_queue_len(const struct sk_buff_head *q)
{ return q->qlen; }
static inline int skb_queue_empty_lockless(const struct sk_buff_head *q)
{ return q->next == (const struct sk_buff *)q; }
static inline void __skb_queue_tail(struct sk_buff_head *q, struct sk_buff *n)
{
    struct sk_buff *last = q->prev;

    n->next = (struct sk_buff *)q;
    n->prev = last;
    last->next = n;
    q->prev = n;
    q->qlen++;
}
static inline struct sk_buff *skb_dequeue(struct sk_buff_head *q)
{
    struct sk_buff *s = q->next;

    if (s == (struct sk_buff *)q)
        return NULL;
    q->next = s->next;
    s->next->prev = (struct sk_buff *)q;
    q->qlen--;
    s->next = s->prev = NULL;
    return s;
}
static inline void __skb_queue_purge(struct sk_buff_head *q)
{
    struct sk_buff *s;

    while ((s = skb_dequeue(q)))
        kfree_skb(s);
}
static inline void skb_queue_purge(struct sk_buff_head *q)
{ __skb_queue_purge(q); }
static inline struct sk_buff *alloc_skb(unsigned int size, int flags)
{ (void)size; (void)flags; return NULL; }
static inline void *skb_put_data(struct sk_buff *skb, const void *d,
                                 unsigned int len)
{ (void)skb; (void)d; (void)len; return NULL; }

/* <linux/sprintf.h>: the hosted declaration is the same function */
#include <stdio.h>

#endif /* POOL_KSTUB_H */
