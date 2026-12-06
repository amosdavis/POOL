#ifndef _POOL_STUB_LINUX_IF_H
#define _POOL_STUB_LINUX_IF_H
/*
 * <linux/if.h> is the IFF_* bit list pool_discover.c tests against:
 *
 *     if (!(dev->flags & (IFF_UP | IFF_RUNNING)))
 *         continue;
 *     if (dev->flags & IFF_LOOPBACK)
 *
 * The bits are defined in kstub.h because the struct they index lives there
 * too. This header exists only so that <linux/if.h> resolves to the stub and
 * not to the host's, whose own net_device/if_link chain is what kstub's
 * netdevice.h is here to shadow. */
#endif
