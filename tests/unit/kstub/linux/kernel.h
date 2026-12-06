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

/*
 * The same trap, for the bare `defined(CONFIG_*)` form. IS_ENABLED() only
 * reaches the `#if IS_ENABLED(CONFIG_X)` blocks; linux/pool_takeover.c:67 is
 *
 *     #if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0) && defined(CONFIG_TASKS_RCU)
 *
 * and CONFIG_TASKS_RCU was never defined, so lines 67-1394 preprocessed away
 * and the gate checked nothing but the four #else stubs. That file is 74
 * symbols deep -- struct proto, inet_connection_sock, tcp_ulp_ops, the whole
 * ULP -- and the syntax check never saw one line of it. Defining it here is
 * what makes the file's contents reach the compiler at all.
 *
 * Every CONFIG_ the tree tests is listed, so no other block drops out. */
#define CONFIG_TASKS_RCU       1
#define CONFIG_IPV6            1
#define CONFIG_INET            1
#define CONFIG_MODULES         1
#define CONFIG_PROC_FS         1
#define CONFIG_SYSCTL          1
#define CONFIG_TPM             1
#define CONFIG_CRYPTO           1
#define CONFIG_WORKQUEUE       1

#endif
