/*
 * pool_win_crypto.h - the Windows crypto port beyond pool_platform.h
 *
 * pool_win_platform.c is the one crypto implementation on Windows (CNG,
 * RT-X01). pool_platform.h covers the primitives every platform provides;
 * these are the Windows extras the POOL engine (windows/driver) needs:
 * provider set-up, hashing over buffer lists for the pool_ident and
 * pool_hs2 hooks, the handshake puzzle search and the RNG health count.
 * Kernel mode (pool.sys) and user mode (pool_service.exe) alike.
 */

#ifndef POOL_WIN_CRYPTO_H
#define POOL_WIN_CRYPTO_H

#include "../common/pool_proto.h"
#include "../common/pool_platform.h" /* pool_crypto_* */
#include "../common/pool_ident.h"    /* struct pool_iov */

/* Opens every provider; -1 if any primitive is missing (W01: no fallback).
 * Every crypto call fails until this has succeeded. */
int  pool_win_crypto_init(void);
void pool_win_crypto_cleanup(void);

/* RT-C06: RNG outputs the health tests have rejected since the last read.
 * The read clears the count, so a caller asking "is the RNG healthy now?"
 * is answered for the current interval and not for the driver's whole life
 * (W-T). */
uint32_t pool_win_crypto_rng_failures(void);

int pool_win_sha256_iov(const struct pool_iov *v, int n, uint8_t out[32]);
int pool_win_hmac_sha256_iov(const uint8_t *key, size_t key_len,
                             const struct pool_iov *v, int n,
                             uint8_t out[32]);

/* First n below limit with SHA-256(prefix || be64(n)) starting with
 * zero_bits zero bits; keep_going (optional) is asked every 65536 tries.
 *
 * Returns 0 and stores the winner in *found, or -1 if there is none. *found
 * is written ONLY on the success path, so a -1 leaves it untouched and a
 * caller that reads it without testing the return gets whatever was there
 * before -- which is why every caller here tests first, and why the puzzle
 * wrapper zeroes it before the call rather than relying on that. */
int pool_win_sha256_search(const uint8_t prefix[32], unsigned int zero_bits,
                           uint64_t limit, int (*keep_going)(void),
                           uint64_t *found);

#endif /* POOL_WIN_CRYPTO_H */
