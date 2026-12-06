/*
 * The real <linux/ioctl.h> pulls in <asm/ioctls.h>, which is where _IO, _IOR,
 * _IOW and _IOWR come from -- the four pool.h's POOL_IOC_* macros call on the
 * __KERNEL__ path. kstub.h defines them, and kstub.h is force-included before
 * anything else, so this stub only has to stand in for the include itself.
 */
