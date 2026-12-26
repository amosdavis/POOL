/*
 * pool_crypto_policy.h - POOL Crypto Suite Policy (Entity layer)
 *
 * Clean Architecture: this header is the innermost Entity — the stable,
 * enterprise-wide business rule that names POOL's fixed cipher suite
 * and the no-negotiation / fail-hard contract. It depends on nothing
 * outside the common/ layer. The kernel implementation in
 * linux/pool_crypto.c is an *adapter* that satisfies this policy by
 * dispatching to the Linux kernel crypto API.
 *
 * This header declares NO functions and defines NO runtime behavior. It
 * exists so that:
 *   1. The cipher suite policy is expressed in one inner-layer place,
 *      independent of any framework (Clean Architecture: "Independent
 *      of Frameworks").
 *   2. The architecture drift linter (scripts/check-architecture.sh,
 *      RT-X01) can verify that the policy is not bypassed by an adapter
 *      that re-implements a primitive.
 *   3. The BDD suite can assert the policy textually without loading
 *      kernel code.
 *
 * Per .github/copilot-instructions.md and spec/PROTOCOL.md:
 *   - Never add cipher fallbacks or negotiation to any wire version.
 *   - If a primitive is unavailable, FAIL HARD — do not substitute.
 *   - Cross-version interop is handled by pool_bridge, not by endpoint
 *     negotiation.
 *
 * Mapping to the SAMM typed architecture model
 * (docs/architecture/model.toml): this is a [frame] artifact. Adapters in
 * [framework] (linux/pool_crypto.c, macos, windows) depend on it via the
 * Dependency-Inversion ports declared in model.toml.
 */
#ifndef POOL_CRYPTO_POLICY_H
#define POOL_CRYPTO_POLICY_H

/* ---- Fixed cipher suite (wire version 5) ---- */

/* Both, in every handshake: the ML-KEM-768 shared secret joins the four
 * X25519 results in the master secret (pool_hs2_master). Neither runs alone. */
#define POOL_POLICY_KEX_ALG      "X25519+ML-KEM-768" /* Key exchange: hybrid only */
/* One key and nonce prefix per direction; the 48-byte header is the
 * associated data, so the tag is every packet's only authentication. */
#define POOL_POLICY_AEAD_ALG     "ChaCha20-Poly1305" /* AEAD only */
/* Not a packet MAC since version 5: the handshake's proofs, its key
 * confirmation and the puzzle seed, and HKDF's PRF. */
#define POOL_POLICY_AUTH_ALG     "HMAC-SHA256"       /* Handshake auth only */
#define POOL_POLICY_KDF_ALG      "HKDF-SHA256"       /* Key derivation only */
/* Node identity (since version 2). Ed25519 (KERI's default) signs key event
 * log entries and handshake-key certificates, and nothing else. One
 * implementation: common/pool_ed25519.c. */
#define POOL_POLICY_SIG_ALG      "Ed25519"           /* Identity signatures only */

/* ---- Policy contract (asserted by BDD, not negotiated at runtime) ---- */

/*
 * POOL does NOT negotiate algorithms. Any code path that introduces a
 * second cipher, a fallback, or a negotiation step violates this policy
 * and the Crypto Suite tenet, and is rejected by review (RT-X01 catches
 * the structural form; this macro documents the intent).
 */
#define POOL_POLICY_NO_NEGOTIATION 1

/*
 * If a primitive is unavailable at load time, the module MUST refuse to
 * load rather than substituting an alternative. Adapters translate this
 * into -EACCES / -ENODEV on init failure.
 */
#define POOL_POLICY_FAIL_HARD     1

/*
 * Auth-tag comparison MUST use a constant-time comparison primitive
 * (crypto_memneq in the kernel adapter). Standard memcmp is forbidden for
 * any security-sensitive comparison (RT-C02).
 */
#define POOL_POLICY_CONSTANT_TIME_AUTH 1

#endif /* POOL_CRYPTO_POLICY_H */
