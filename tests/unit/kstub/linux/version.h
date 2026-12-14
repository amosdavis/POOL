#ifndef _POOL_STUB_LINUX_VERSION_H
#define _POOL_STUB_LINUX_VERSION_H
/* The real header defines KERNEL_VERSION() and LINUX_VERSION_CODE from
 * UTS_RELEASE. Without them every `#if LINUX_VERSION_CODE >=
 * KERNEL_VERSION(6, 4, 0)` compat gate in pool_internal.h evaluates to 0 and
 * silently takes the *else* branch, so the syntax check would validate the
 * oldest supported kernel and never the newest one it actually builds on.
 *
 * Set POOL_STUB_KERNEL_MAJOR/MINOR/PATCH to select which side of the gate to
 * check; the defaults match the newest kernel this module targets, because
 * that is the branch a compile error is most likely to be hiding in. */
#include <stdint.h>

#ifndef KERNEL_VERSION
#define KERNEL_VERSION(a, b, c) \
    (((a) << 16) + ((b) << 8) + (c))
#endif

#ifndef POOL_STUB_KERNEL_MAJOR
#define POOL_STUB_KERNEL_MAJOR 6
#endif

#ifndef POOL_STUB_KERNEL_MINOR
#define POOL_STUB_KERNEL_MINOR 19
#endif

#ifndef POOL_STUB_KERNEL_PATCH
#define POOL_STUB_KERNEL_PATCH 0
#endif

#define LINUX_VERSION_MAJOR     POOL_STUB_KERNEL_MAJOR
#define LINUX_VERSION_PATCHLEVEL POOL_STUB_KERNEL_PATCH
#define LINUX_VERSION_SUBLEVEL   POOL_STUB_KERNEL_MINOR
#ifndef LINUX_VERSION_CODE
#define LINUX_VERSION_CODE \
    KERNEL_VERSION(POOL_STUB_KERNEL_MAJOR, \
                   POOL_STUB_KERNEL_MINOR, \
                   POOL_STUB_KERNEL_PATCH)
#endif
#endif
