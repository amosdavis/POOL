package steps

// The module's ioctl numbers come from pool.h's POOL_IOC_* macros, and
// pool_ioctl() dispatches on `switch (cmd)` — the whole 32-bit command,
// direction bits included. A call that encodes the wrong direction reaches
// `default: -ENOTTY` and the test sees errno 25 instead of what it asked
// for. The helpers below mirror each macro exactly:
//
//	POOL_IOC_NONE(nr)  _IO    dir 0  no argument
//	POOL_IOC_W(nr, t)  _IOW   dir 1  userspace writes the struct
//	POOL_IOC_R(nr, t)  _IOR   dir 2  the driver writes the struct
//	POOL_IOC_RW(nr, t) _IOWR  dir 3  both
//
// iow, iwr and iowr encode the size field the way _IOC_SIZE does: 14 bits
// at bit 16.

// iwr is _IOR: the driver returns the request struct to userspace.
func iwr(magic, nr, size uintptr) uintptr {
	return (2 << 30) | (magic << 8) | nr | (size << 16)
}

// iowr is _IOWR: the request struct is an in/out parameter.
func iowr(magic, nr, size uintptr) uintptr {
	return (3 << 30) | (magic << 8) | nr | (size << 16)
}