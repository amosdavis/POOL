/*
 * pool_pqc.c - POOL Post-Quantum Cryptography (ML-KEM-768 hybrid)
 *
 * Every version 5 handshake runs an ML-KEM-768 key encapsulation alongside
 * the four X25519 Diffie-Hellmans already in it.  The responder holds the
 * KEM keypair (made once per module load) and publishes it in the CHALLENGE
 * next to its X25519 static; the initiator encapsulates and returns the
 * ciphertext in the RESPONSE.  The KEM's shared secret then joins the four
 * DH results in pool_hs2_master(), so it is bound to the transcript by the
 * same th2 as they are.
 *
 * That placement is the whole design, and it is worth stating why:
 *
 *   - The initiator does not author the KEM key, so it never has to fit a
 *     1184-byte public key into a 1200-byte INIT.
 *   - The responder is the side that already introduces a public key mid
 *     handshake (X25519 `s`), so the KEM key travels beside it and gets
 *     authenticated by pool_hs2_th0() exactly as `s` is.
 *   - Nothing negotiates.  A handshake carries the KEM material or it is
 *     refused; there is no handshake without it.
 *
 * This file is the *wrapper*, not the arithmetic.  Everything computational
 * lives in linux/pool_mlkem.c, which takes its randomness as an argument and
 * therefore needs no crypto API, no allocator and no RNG.  That split is what
 * lets tests/unit/test_pqc.c execute the arithmetic and diff it against the
 * FIPS 203 reference: the arithmetic used to live here, reach for kmalloc()
 * and crypto_alloc_shash(), and could only ever be checked by grepping its
 * own source text.
 *
 * What is left here is exactly the three things the core deliberately does
 * not do:
 *
 *   1. Draw the randomness, checking pool_crypto_rng()'s health-test result
 *      *before* any arithmetic runs.  The core is deterministic in its
 *      coins, so a rejected draw has to stop the operation here or it would
 *      surface as a silently half-random keypair that reports success.
 *   2. Allocate and, on every exit path, erase the workspace.  One
 *      allocation replaces the ten separate kmallocs this file used to make,
 *      and one memzero_explicit() over it covers every secret-bearing
 *      intermediate instead of the three buffers that used to be cleared.
 *   3. Report errors.  pool_mlkem768_*() cannot fail, so the only errno this
 *      file produces is -ENOMEM from the workspace or -EINVAL from a NULL
 *      argument.
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "pool_internal.h"
#include "pool_mlkem.h"

/*
 * Scratch for one operation: the arithmetic workspace plus the randomness it
 * will consume.  Allocated together so that both can be erased and freed by
 * a single pair of calls on every exit path, which is the whole point of the
 * cleanup finding.
 *
 * coins is sized for KeyGen (64 bytes) and Encaps uses only its first half;
 * the whole buffer is erased regardless.
 */
struct pool_pqc_scratch {
	struct pool_mlkem768_ws ws;
	uint8_t coins[POOL_MLKEM768_COINS_KG];
};

/*
 * ML-KEM-768 KeyGen
 *
 * Generates a public/secret keypair from 64 bytes of RNG output.
 *
 *   pk = encode(t) || rho
 *   sk = encode(s) || pk || H(pk) || z
 *
 * where H is SHA3-256 and z is the implicit-rejection key, both per
 * FIPS 203 §7.1.
 */
int pool_pqc_keygen(uint8_t *pk, uint8_t *sk)
{
	struct pool_pqc_scratch *s;
	int ret;

	if (!pk || !sk)
		return -EINVAL;

	s = kmalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;

	/*
	 * L3-08/RT-C06: fail closed.  The health test rejects a draw, so a
	 * rejected draw must stop the keygen rather than seed a keypair from
	 * untested bytes -- and because every random byte is drawn here, ahead
	 * of any arithmetic, there is no partially random keypair to leak.
	 */
	ret = pool_crypto_rng(s->coins, sizeof(s->coins));
	if (!ret)
		pool_mlkem768_keygen(pk, sk, s->coins, &s->ws);

	memzero_explicit(s->coins, sizeof(s->coins));
	memzero_explicit(&s->ws, sizeof(s->ws));
	kfree(s);
	return ret;
}

/*
 * ML-KEM-768 Encapsulate
 *
 * Given a public key pk, produces ciphertext ct and shared secret ss.  Both
 * come from G(m || H(pk)), so the coins that blinded the message are bound
 * to the key that sealed them (FIPS 203 §7.2).
 */
int pool_pqc_encaps(const uint8_t *pk, uint8_t *ct, uint8_t *ss)
{
	struct pool_pqc_scratch *s;
	int ret;

	if (!pk || !ct || !ss)
		return -EINVAL;

	s = kmalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;

	/* L3-08/RT-C06: a rejected health test stops the encapsulation rather
	 * than sealing from untested bytes. */
	ret = pool_crypto_rng(s->coins, POOL_MLKEM768_COINS_ENC);
	if (!ret)
		pool_mlkem768_encaps(ct, ss, pk, s->coins, &s->ws);

	memzero_explicit(s->coins, sizeof(s->coins));
	memzero_explicit(&s->ws, sizeof(s->ws));
	kfree(s);
	return ret;
}

/*
 * ML-KEM-768 Decapsulate
 *
 * Given secret key sk and ciphertext ct, recovers shared secret ss.
 *
 * There is nothing here for the RNG to fail at: FIPS 203 §7.3 derives the
 * fallback secret from z and ct, so a ciphertext that does not re-encrypt
 * cleanly still yields a pseudorandom secret rather than an error.
 */
int pool_pqc_decaps(const uint8_t *sk, const uint8_t *ct, uint8_t *ss)
{
	struct pool_pqc_scratch *s;

	if (!sk || !ct || !ss)
		return -EINVAL;

	s = kmalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;

	pool_mlkem768_decaps(ss, ct, sk, &s->ws);

	memzero_explicit(&s->ws, sizeof(s->ws));
	kfree(s);
	return 0;
}
