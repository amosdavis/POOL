#ifndef _POOL_STUB_LINUX_KERNEL_H
#define _POOL_STUB_LINUX_KERNEL_H
/* IS_ENABLED() decides whether a whole #if block compiles. Undefined, it is a
 * parse error; defined as 0, every CONFIG_ block silently drops out and the
 * syntax check never sees the code it is meant to check.
 *
 * The defaults here enable the blocks POOL's fail-hard rule depends on: a
 * missing primitive must be a build error, not a silent fallback.
 *
 * struct module and friends live in kstub.h, which the syntax check pulls in
 * with -include before anything else, so they are not redeclared here. */
#include <stdint.h>

#ifndef IS_ENABLED
#define IS_ENABLED(x) 1
#endif

#ifndef IS_BUILTIN
#define IS_BUILTIN(x) 1
#endif

#ifndef IS_MODULE
#define IS_MODULE(x) 1
#endif

#ifndef IS_REACHABLE
#define IS_REACHABLE(x) 1
#endif

#endif
