/* stub: current_uid() for the code that records who owns a session */
#ifndef KSTUB_LINUX_CRED_H
#define KSTUB_LINUX_CRED_H
#include <linux/uidgid.h>

static inline kuid_t current_uid(void) { return GLOBAL_ROOT_UID; }

#endif
