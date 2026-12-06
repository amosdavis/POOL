/*
 * linux/compiler.h — the attribute vocabulary the tree compiles against.
 *
 * The real header pulls in <linux/types.h> and a dozen others; nothing in
 * linux/*.c depends on that, and pulling the real chain in is what the
 * stub exists to avoid. This defines only the annotations the tree uses.
 *
 * Without it, `static const uint8_t aead_plain[114] __nonstring` at
 * pool_crypto.c:469 fails to parse and the whole array -- which the AEAD
 * test vector copies from at :552 -- disappears from the translation unit.
 */
#ifndef _LINUX_COMPILER_H
#define _LINUX_COMPILER_H

#ifndef __maybe_unused
#define __maybe_unused        __attribute__((unused))
#endif
#ifndef __always_unused
#define __always_unused       __attribute__((unused))
#endif

/* Marks a char array initialised from a string literal where the NUL is
 * part of the data's length and is deliberately not counted. -Wstring-
 * initializer-overruns reports it; __nonstring is what silences that. */
#ifndef __nonstring
#define __nonstring           __attribute__((nonstring))
#endif

/* The countof()/array_size()/struct_size() family. */
#ifndef __has_attribute
#define __has_attribute(x) 0
#endif

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(arr) \
    (sizeof(arr) / sizeof((arr)[0]) + __must_be_array(arr))
#endif
#ifndef __must_be_array
/* A declaration whose size is unknown to the compiler, so a non-array
 * argument fails to compile rather than silently computing garbage. */
#define __must_be_array(a) \
    BUILD_BUG_ON_ZERO(__same_type((a)[0], &(a)[0][0]))
#endif
#ifndef __same_type
#define __same_type(a, b) __builtin_types_compatible_p(__typeof__(a), \
                                                      __typeof__(b))
#endif
#ifndef BUILD_BUG_ON_ZERO
#define BUILD_BUG_ON_ZERO(e) ((int)(sizeof(struct { int:(-!!(e)); })))
#endif

#ifndef __packed
#define __packed              __attribute__((__packed__))
#endif
#ifndef __packed__
#define __packed__            __attribute__((__packed__))
#endif
#ifndef __aligned
#define __aligned(x)          __attribute__((__aligned__(x)))
#endif
#ifndef __section
#define __section(s)          __attribute__((__section__(s)))
#endif
#ifndef __always_inline
#define __always_inline       inline __attribute__((__always_inline__))
#endif
#ifndef __pure
#define __pure                __attribute__((__pure__))
#endif
#ifndef __nocast
#define __nocast              __attribute__((noderef, address_space(2)))
#endif
#ifndef __user
#define __user
#endif
#ifndef __kernel
#define __kernel
#endif
#ifndef __bitwise
#define __bitwise             __attribute__((bitwise))
#endif
#ifndef falls_through
#define falls_through
#endif

#endif /* _LINUX_COMPILER_H */