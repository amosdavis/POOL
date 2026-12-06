/*
 * pool_pqc.c - POOL Post-Quantum Cryptography (Hybrid Key Exchange)
 *
 * Implements a hybrid key exchange combining X25519 (classical) with
 * ML-KEM-768 (NIST post-quantum KEM, formerly Kyber). The combined
 * shared secret is derived as:
 *
 *   shared = HKDF-SHA256(x25519_shared || mlkem_shared,
 *                        "pool-hybrid-v2", 32)
 *
 * This follows the NIST SP 800-227 hybrid approach: even if ML-KEM
 * is broken, X25519 still provides classical security; and if X25519
 * is broken by a quantum computer, ML-KEM provides post-quantum security.
 *
 * Version negotiation:
 *   - POOL v1 (version field = 0x1): X25519-only (current)
 *   - POOL v3 (version field = 0x3): Hybrid X25519 + ML-KEM-768
 *
 * The INIT packet carries the version field in the header. If the
 * responder supports v3, it responds with v3 CHALLENGE including
 * the ML-KEM public key. Otherwise it falls back to v1.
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
 * Module-level: which version we support.
 *
 * This used to be a private POOL_CRYPTO_V2 literal equal to 2, while
 * pool.h and pool_proto.h both publish POOL_VERSION_PQC == 3 and
 * pool_connect_req documents version 3 as the PQC one.  Two names for one
 * concept is how a handshake ended up advertising a version the module did
 * not think it spoke; take the number from the one place that defines it.
 */
static int pool_pqc_version = POOL_VERSION_PQC;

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

/*
 * Hybrid key exchange: combine X25519 and ML-KEM-768 shared secrets.
 *
 * combined_ss = HKDF-SHA256(x25519_ss || mlkem_ss, "pool-hybrid-v2", 32)
 */
int pool_pqc_hybrid_combine(const uint8_t *x25519_ss,
			    const uint8_t *mlkem_ss,
			    uint8_t *combined_ss)
{
	uint8_t combined_input[2 * POOL_KEY_SIZE];  /* 32 + 32 */
	int ret;

	memcpy(combined_input, x25519_ss, POOL_KEY_SIZE);
	memcpy(combined_input + POOL_KEY_SIZE, mlkem_ss, POOL_KEY_SIZE);

	ret = pool_crypto_hkdf(combined_input, sizeof(combined_input),
			       (const uint8_t *)"pool-hybrid-v2", 14,
			       combined_ss, POOL_KEY_SIZE);

	memzero_explicit(combined_input, sizeof(combined_input));
	return ret;
}

/* Check if post-quantum crypto is enabled */
int pool_pqc_enabled(void)
{
	return pool_pqc_version >= POOL_VERSION_PQC;
}

/* Get the crypto version we support */
int pool_pqc_get_version(void)
{
	return pool_pqc_version;
}

/*
 * Verify crypto version compatibility with peer.
 *
 * POOL design tenet: each protocol version has a fixed cipher suite
 * with no negotiation.  A v3 node MUST NOT silently downgrade to v1.
 * If versions are incompatible the handshake must be refused so that
 * a pool_bridge can mediate the transition (§6.2 of SECURITY.md).
 *
 * Returns: the agreed version (>0) on success, -EPROTONOSUPPORT on
 *          version mismatch.
 */
int pool_pqc_check_version(int peer_version)
{
	if (peer_version == pool_pqc_version)
		return pool_pqc_version;

	pr_warn("POOL: version mismatch (local=%d, peer=%d) — refusing handshake\n",
		pool_pqc_version, peer_version);
	return -EPROTONOSUPPORT;
}