/*
 * pool_mlkem.h - FIPS 203 ML-KEM-768, the pure part.
 *
 * This is the computational core of POOL's post-quantum KEM.  It is
 * deliberately free of kernel services beyond integer types, memcpy and
 * memset: no crypto API, no allocator, no RNG.  Everything random arrives as
 * `coins` on the entry point, which is what FIPS 203 permits — KeyGen needs
 * 64 random bytes and Encaps needs 32, and Decaps needs none.  Handing the
 * randomness in rather than reaching for it is what makes the module
 * testable from userspace (tests/unit/test_pqc.c), so the arithmetic is
 * finally checked by behaviour instead of by grepping the source.
 *
 * "Free of kernel services" includes free of include-path luck: everything
 * the core calls is declared by this header, because linux/pool_mlkem.c
 * includes it first and alone and a kernel build has no -I outside linux/.
 *
 * The kernel-facing wrapper that draws the RNG, checks its health and does
 * the allocation lives in linux/pool_pqc.c.
 *
 * Sizes are FIPS 203 Table 2, ML-KEM-768 (k = 3).
 */

#ifndef POOL_MLKEM_H
#define POOL_MLKEM_H

#ifdef __KERNEL__
#include <linux/types.h>
/*
 * memcpy, memset and memzero_explicit, which the core below uses and which
 * linux/pool_internal.h's include order used to supply by accident. This
 * header is also included on its own by linux/pool_mlkem.c, and a build with
 * no -I outside linux/ cannot borrow them from anywhere else.
 *
 * overflow.h is where memzero_explicit is declared on recent kernels and
 * string.h on older ones; both are header-guarded.
 */
#include <linux/string.h>
#include <linux/overflow.h>
#else
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>

/*
 * Off-kernel spellings of what this transcription is written against.
 * Everything here is integer arithmetic over fixed-width words, so the only
 * thing <linux/types.h> and <stdint.h> differ on is the name. The Windows
 * engine compiles this same core (windows/Makefile: ENGINE_SRCS), which is
 * the point of it being dependency-free.
 */
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t   s8;
typedef int16_t  s16;
typedef int32_t  s32;
typedef int64_t  s64;

/*
 * The kernel's, whose point is that the compiler may not decide a store of
 * zeroes is dead and drop it. A volatile pointer says the same thing here.
 *
 * tests/unit/kstub.h supplies its own and is force-included ahead of this
 * header, so POOL_MLKEM_HOST_MEMZERO tells it apart from a real host.
 */
#ifndef POOL_MLKEM_HOST_MEMZERO
static inline void memzero_explicit(void *dst, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)dst;

    while (len--)
        *p++ = 0;
}
#endif
#endif

/*
 * The four FIPS 203 byte counts live in common/pool_proto.h, not here:
 * common/pool_hs2.h needs them to lay out the v3 CHALLENGE and RESPONSE,
 * and common/ sits above linux/ in the architecture model, so an include
 * in the other direction would be drift.  linux/pool.h repeats them for
 * consumers that include that header instead, exactly as it already
 * repeats POOL_VERSION and the other wire constants.
 *
 * Under the kernel that header is the reachable one -- the build has no
 * -I pointing at common/ -- and linux/pool_mlkem.c includes this header
 * on its own, so it has to be pulled in here rather than left to the
 * caller.  Off-kernel, common/pool_proto.h is on the include path.
 *
 * Either way the guard is the idiom common/pool_state.h and
 * common/pool_credit.h use: both headers define struct pool_header, and a
 * translation unit that has one has the other already.
 */
#ifdef __KERNEL__
#ifndef _POOL_H
#include "pool.h"
#endif
#else
#ifndef _POOL_H
#include "pool_proto.h"
#endif
#endif

/* Randomness each operation consumes. */
#define POOL_MLKEM768_COINS_KG    64   /* KeyGen  d = 2 * 32 */
#define POOL_MLKEM768_COINS_ENC   32   /* Encaps  m = 32     */

/* ---- Lattice constants ------------------------------------------------- */

#define POOL_MLKEM_Q        3329
#define POOL_MLKEM_N         256
#define POOL_MLKEM_K           3
#define POOL_MLKEM_POLYBYTES 384   /* 12 bits x 256 coefficients */
#define POOL_MLKEM_POLYVECBYTES (POOL_MLKEM_K * POOL_MLKEM_POLYBYTES)

/* Element of R_q = Z_q[X]/(X^256 + 1). */
struct pool_mlkem_poly {
	s16 coeffs[POOL_MLKEM_N];
};

struct pool_mlkem_polyvec {
	struct pool_mlkem_poly v[POOL_MLKEM_K];
};

/*
 * Scratch for one operation.
 *
 * The caller owns this, so pool_mlkem.c never allocates and never fails:
 * the only error any of the three entry points can report is a failed RNG
 * draw, and that belongs to the wrapper, not to the arithmetic.  About
 * 13 KB, allocated once per operation by the caller — cheaper than the
 * ten separate kmallocs this replaced, it keeps the whole working set in
 * one cache-warm region, and it still fits in two pages so a KeyGen
 * allocation is order-2 rather than order-3.
 */
struct pool_mlkem768_ws {
	/* Public matrix A (or its transpose), regenerated per operation. */
	struct pool_mlkem_polyvec at[POOL_MLKEM_K];
	/*
	 * The secret vector and its error vector.  FIPS 203 calls these s and
	 * e in KeyGen (§6.1) and sp and ep in Encaps (§6.2); they occupy the
	 * same slots in the same operations, so one pair of buffers serves
	 * both and the workspace stays inside two pages.
	 */
	struct pool_mlkem_polyvec sp;
	struct pool_mlkem_polyvec ep;
	/* Encaps/Decaps: the compressed half of the ciphertext, in NTT domain. */
	struct pool_mlkem_polyvec b;
	/* KeyGen: the accumulator t = A*s + e.  Encaps: the decoded pk. */
	struct pool_mlkem_polyvec pkpv;
	/* Scalars: v = t*s + e2 + msg, k = encoded msg, epp, s^T*u. */
	struct pool_mlkem_poly v;
	struct pool_mlkem_poly k;
	struct pool_mlkem_poly epp;
	struct pool_mlkem_poly mp;
	/* SHAKE128 stream buffer for SampleNTT; see pool_gen_matrix(). */
	uint8_t sample[504];
	/* SampleNoisy extraction buffer: ETA * N / 4 bytes, ETA <= 2 here. */
	uint8_t noise[128];
};

/*
 * Generate a keypair from 64 coins (FIPS 203 §7.1).
 *
 * pk, sk: POOL_MLKEM768_PKBYTES / _SKBYTES output buffers.
 * coins:  POOL_MLKEM768_COINS_KG bytes; the second half becomes the
 *         rejection key z stored at sk[SKBYTES - 32].
 */
void pool_mlkem768_keygen(uint8_t *pk, uint8_t *sk, const uint8_t *coins,
			  struct pool_mlkem768_ws *ws);

/*
 * Encapsulate: produce a ciphertext and shared secret from pk (FIPS 203 §7.2).
 *
 * ct:   POOL_MLKEM768_CTBYTES output.
 * ss:   POOL_MLKEM768_SSBYTES output.
 * pk:   POOL_MLKEM768_PKBYTES input.
 * coins: POOL_MLKEM768_COINS_ENC bytes.
 */
void pool_mlkem768_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
			  const uint8_t *coins, struct pool_mlkem768_ws *ws);

/*
 * Decapsulate: recover the shared secret from ct and sk (FIPS 203 §7.3).
 *
 * A ciphertext that does not verify yields R(z, ct) rather than a failure,
 * so this never reports an error either.
 */
void pool_mlkem768_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk,
			  struct pool_mlkem768_ws *ws);

#endif /* POOL_MLKEM_H */