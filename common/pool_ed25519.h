/*
 * pool_ed25519.h - Ed25519 signatures for POOL node identity
 *
 * The one Ed25519 implementation in POOL. pool.ko links it (through the
 * crypto adapter in linux/pool_crypto.c) to verify key event logs and
 * handshake-key certificates; the userspace tools link it to create and
 * sign them. Verification only ever runs over short, fixed-format
 * messages (at most POOL_ED25519_MAX_MSG bytes), so no heap is needed.
 *
 * Based on TweetNaCl (public domain).
 */
#ifndef POOL_ED25519_H
#define POOL_ED25519_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#include <stddef.h>
#endif

#define POOL_ED25519_SEED_SIZE  32
#define POOL_ED25519_PK_SIZE    32
#define POOL_ED25519_SK_SIZE    64   /* seed || public key */
#define POOL_ED25519_SIG_SIZE   64
#define POOL_ED25519_MAX_MSG    256

/* Derive the key pair for a 32-byte seed. sk = seed || pk. */
int pool_ed25519_keypair(const uint8_t seed[POOL_ED25519_SEED_SIZE],
                         uint8_t pk[POOL_ED25519_PK_SIZE],
                         uint8_t sk[POOL_ED25519_SK_SIZE]);

/* Sign msg (len <= POOL_ED25519_MAX_MSG). Returns 0 or -1. */
int pool_ed25519_sign(const uint8_t sk[POOL_ED25519_SK_SIZE],
                      const uint8_t *msg, size_t len,
                      uint8_t sig[POOL_ED25519_SIG_SIZE]);

/* Verify sig over msg (len <= POOL_ED25519_MAX_MSG). Returns 0 if valid,
 * -1 otherwise. Rejects non-canonical S (S >= L), like OpenSSL and
 * BoringSSL, so the kernel and the browser accept the same signatures. */
int pool_ed25519_verify(const uint8_t pk[POOL_ED25519_PK_SIZE],
                        const uint8_t *msg, size_t len,
                        const uint8_t sig[POOL_ED25519_SIG_SIZE]);

#endif /* POOL_ED25519_H */
