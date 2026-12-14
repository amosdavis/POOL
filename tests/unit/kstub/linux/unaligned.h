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
#endif