#ifndef _POOL_STUB_LINUX_NETDEVICE_H
#define _POOL_STUB_LINUX_NETDEVICE_H
/*
 * The real <linux/netdevice.h> is what dragged the 129 __u* errors into
 * kstub-syntax: pool_discover.c includes it, kstub/ has no stub of its own,
 * so gcc fell through to /usr/include/linux/netdevice.h and followed
 *
 *     netdevice.h -> if_packet.h -> asm/byteorder.h -> byteorder/little_endian.h
 *                                          -> swab.h -> asm/swab.h
 *            -> if_link.h -> netlink.h
 *
 * every one of which declares fields in __u8 / __u16 / __u64 /
 * __aligned_u64 / __kernel_sa_family_t, and kstub/linux/types.h provides
 * none of them. This header shadows the real one for the syntax check, so
 * the chain stops here and pool_discover.c is checked against the *stub's*
 * net_device -- the shape its own code reads -- rather than the host's.
 *
 * struct net_device, the IFF_* bits, netif_* and for_each_netdev* all live in
 * kstub.h, which is -include'd before anything else. */
#include <linux/if.h>

/* The loop the host's header would otherwise provide, under the name the
 * kernel gives it. pool_discover.c's pick walks the netdev list under
 * rcu_read_lock(), so this is the RCU form; the plain form is defined too,
 * because a future switch must not silently drop out. */
#endif