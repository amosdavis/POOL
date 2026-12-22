/* Minimal stand-in for the kernel's <linux/ktime.h>, for compiling
 * linux/*.c on a hosted toolchain that has no kernel headers.
 *
 * KTIME_MAX is the ktime namespace's ceiling. linux/pool_config.c bounds the
 * CONFIG rollback_deadline_ns (a peer-controlled 64-bit value) against it, so
 * the constant has to exist for the syntax gate; the kernel's own value is
 * LLONG_MAX (include/linux/ktime.h). ktime_get_ns() below is the stub's
 * zero-returning placeholder already declared in kstub.h. */
#ifndef _KSTUB_LINUX_KTIME_H
#define _KSTUB_LINUX_KTIME_H

#include <limits.h>

#ifndef KTIME_MAX
#define KTIME_MAX  LLONG_MAX
#endif

#endif
