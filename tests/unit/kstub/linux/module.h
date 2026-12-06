/* module.h pulls in the module macros; kernel.h carries the ones the compat
 * gates need. Include both so neither order breaks. */
#ifndef _POOL_STUB_LINUX_KERNEL_H
#include <linux/kernel.h>
#endif
