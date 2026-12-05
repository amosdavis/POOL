#ifndef _POOL_STUB_LINUX_TYPES_H
#define _POOL_STUB_LINUX_TYPES_H
/* The real <linux/types.h> forwards to <asm/types.h> and uapi/linux/types.h.
 * Empty was enough for the unit tests, which pull uint*_t in themselves, but
 * linux/pool.h includes it first and then declares uint32_t fields. */
#include <stdint.h>
#endif

