/*
 * The real <linux/netdevice.h> is enormous and mostly irrelevant here: pool
 * only includes it for the net_device / struct net plumbing that
 * pool_discover.c names. kstub/linux/in.h, if.h and net/if.h already carry the
 * few structures the module touches, so this stub exists so the include
 * resolves rather than to model the device layer.
 */
#ifndef _POOL_STUB_LINUX_NETDEVICE_H
#define _POOL_STUB_LINUX_NETDEVICE_H

#include <linux/if.h>
#include <linux/in.h>

#endif /* _POOL_STUB_LINUX_NETDEVICE_H */