/* Minimal stand-in for the kernel's <linux/unaligned.h>, for compiling
 * linux/*.c on a hosted toolchain that has no kernel headers. */
#ifndef _KSTUB_LINUX_UNALIGNED_H
#define _KSTUB_LINUX_UNALIGNED_H
#include <string.h>
static inline __attribute__((always_inline)) uint16_t
get_unaligned_le16(const void *p)
{
    uint16_t v;
    memcpy(&v, p, 2);
    return v;
}
static inline __attribute__((always_inline)) uint32_t
get_unaligned_le32(const void *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}
static inline __attribute__((always_inline)) uint64_t
get_unaligned_le64(const void *p)
{
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}
static inline __attribute__((always_inline)) uint16_t
get_unaligned_be16(const void *p)
{
    uint16_t v;
    memcpy(&v, p, 2);
    return __builtin_bswap16(v);
}
static inline __attribute__((always_inline)) uint32_t
get_unaligned_be32(const void *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return __builtin_bswap32(v);
}
static inline __attribute__((always_inline)) uint64_t
get_unaligned_be64(const void *p)
{
    uint64_t v;
    memcpy(&v, p, 8);
    return __builtin_bswap64(v);
}
/* The store-side counterpart: linux/pool_session.c writes the rekey epoch
 * with put_unaligned_be64 into a kmalloc'd buffer whose 8-byte alignment is
 * not guaranteed. The kernel's <linux/unaligned.h> provides it; this is the
 * hosted stand-in so pool_session.c parses under the syntax gate. */
static inline __attribute__((always_inline)) void
put_unaligned_be64(uint64_t v, void *p)
{
    v = __builtin_bswap64(v);
    memcpy(p, &v, 8);
}
#endif
