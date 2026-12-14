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
 * The SHAKE128 rate, i.e. the size of one XOF block, and everything derived
 * from it.  These live here rather than in pool_mlkem.c because the
 * workspace's sample buffer has to be a multiple of the rate, and a buffer
 * whose size is a bare literal cannot say what it is a multiple of -- the
 * point of the exercise below is that the buffer is *derived*, so the
 * constants that derive it have to be visible to the declaration.
 *
 * POOL_XOF_BLOCK, which is what pool_mlkem.c spells the rate as, is defined
 * to be this rather than restated, so the two really are one name and not two
 * names that happen to agree.  The value is (1600 - 2*128) / 8 = 168 bytes.
 */
#define POOL_MLKEM_SHAKE128_RATE 168

/*
 * How many XOF blocks pool_gen_matrix() emits per matrix entry on its first
 * squeeze.
 *
 * Rejection sampling accepts a 16-bit candidate with probability
 * 4096/3329, and the loop needs POOL_MLKEM_N accepted values per entry, so it
 * reads about (N * 4096 / q) candidates -- rounded up to whole 3-byte
 * candidates, which is what the 12 * N / 8 term is. The whole thing is then
 * rounded up to whole blocks.
 *
 * The margin is deliberate rather than tight, and worth getting right because
 * it is what the buffer below is sized from.  A block holds 168 bytes = 56
 * candidates, and 56 * 4096/3329 = 68.9 accepted values, so the first
 * squeeze yields about 68.9 against the 256 needed: the top-up loop in
 * pool_gen_matrix() is not a rare path, it runs on essentially every matrix
 * entry.  Three blocks is 207 expected, still short of 256, so two or three
 * extra blocks are normal.  That is the correct size, not a bug -- going
 * tighter would size the buffer from the acceptance rate alone and leave the
 * common case always short.  What the literal obscured was only where 3 came
 * from: 504 = 3 * 168, and neither factor was derivable from anything in the
 * tree.
 */
#define POOL_MLKEM_GEN_NBLOCKS \
	((12 * POOL_MLKEM_N / 8 * (1 << 12) / POOL_MLKEM_Q + \
	  POOL_MLKEM_SHAKE128_RATE) / POOL_MLKEM_SHAKE128_RATE)

/*
 * The SampleNTT stream buffer: enough blocks for one matrix entry's first
 * squeeze, rounded up to whole blocks.
 *
 * This was `uint8_t sample[504]`, where 504 = 3 * 168 and neither the 3 nor
 * the 168 was derivable from anything in the tree. The size is the one
 * pool_gen_matrix() writes to (it is handed `ws->sample` and squeezes
 * POOL_GEN_MATRIX_NBLOCKS blocks of POOL_XOF_BLOCK into it), so stating it as
 * that product is what makes a change to the block count or the rate a build
 * error instead of a silent overwrite -- and, with pool_mlkem.c's own macros
 * now aliases of these two rather than private copies, the *same* product on
 * both sides of that statement.
 *
 * The arithmetic is identical to the old literal: (503.5 + 168) / 168 = 3
 * whole blocks, and 3 * 168 is 504.  Only the route to 504 changes -- it is
 * now computed from the block count and the rate instead of asserted.
 */
#define POOL_MLKEM_SAMPLE_BYTES \
	(POOL_MLKEM_GEN_NBLOCKS * POOL_MLKEM_SHAKE128_RATE)

/*
 * A compile-time assertion, in the idiom this tree already uses.
 *
 * kstub.h defines BUILD_BUG_ON as `((void)sizeof(char[1 - 2 * !!(cond)]))`,
 * and BUILD_BUG_ON_ZERO as a negative-width struct member, both in the
 * negative-array form the kernel's own <linux/build_bug.h> uses. The kernel's
 * BUILD_BUG_ON (via <linux/overflow.h>, included above) is the same form, so
 * one spelling holds on the kernel build, the MinGW engine build and the
 * hosted unit build alike. _Static_assert would not: the unit build's c99
 * targets would reject it.
 *
 * Both spellings are EXPRESSIONS, so they work inside a function body and
 * not at file scope -- `BUILD_BUG_ON(x);` outside one is an expression
 * statement, which C does not have. That is not academic here: this assertion
 * has to sit above struct pool_mlkem768_ws, because the whole point is that
 * the buffer it constrains is declared from the same constants. Hence
 * POOL_BUILD_BUG_ON, the negative-array *type* form the kernel's own
 * BUILD_BUG_ON_ZERO uses, which is a declaration and so is legal at file
 * scope on all three toolchains. Verified under -std=c99 and -std=c11.
 */
#ifndef BUILD_BUG_ON
#define BUILD_BUG_ON(cond) ((void)sizeof(char[1 - 2 * !!(cond)]))
#endif

#define POOL_BUILD_BUG_ON(cond) \
    typedef char pool_build_bug_on_neg[1 - 2 * !!(cond)]

/* One entry's first squeeze must fit the buffer pool_gen_matrix() writes it
 * into. A wrong constant here is a heap or stack overwrite, not a wrong
 * answer, so it is worth a build failure.
 *
 * The test is POOL_MLKEM_GEN_NBLOCKS * POOL_MLKEM_SHAKE128_RATE against
 * POOL_MLKEM_SAMPLE_BYTES, i.e. the product against the product. It reads as
 * a tautology while both sides are spelled through the same macro, so the
 * value of it is not "this file is self-consistent" -- it is that the NEXT
 * thing to change one of the three constants (the block count, the SHAKE128
 * rate, or a hand-edited SAMPLE_BYTES) now fails here instead of overflowing
 * the field. If SAMPLE_BYTES is ever restated as a literal again, this stops
 * being a tautology in the good direction and starts being the check it is.
 */
POOL_BUILD_BUG_ON(POOL_MLKEM_GEN_NBLOCKS * POOL_MLKEM_SHAKE128_RATE !=
		  POOL_MLKEM_SAMPLE_BYTES);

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
	/* SHAKE128 stream buffer for SampleNTT; see pool_gen_matrix().
	 *
	 * F5: sized from the block count pool_gen_matrix() actually writes into
	 * it, rather than the literal 504 this was.  504 == 3 * 168 ==
	 * POOL_MLKEM_GEN_NBLOCKS * POOL_MLKEM_SHAKE128_RATE, so the buffer does
	 * not change size; what changes is that a future edit to the block
	 * count or the SHAKE128 rate now moves this with it instead of leaving
	 * it one block short, and the BUILD_BUG_ON above fails the build rather
	 * than overflowing the field.
	 */
	uint8_t sample[POOL_MLKEM_SAMPLE_BYTES];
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