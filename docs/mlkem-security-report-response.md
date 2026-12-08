# Response: `amosdavis-POOL-security-report.md`

Fifteen findings against `linux/pool_pqc.c` at `f7e15ae`. All fifteen are
resolved, in `3e3596f` — "mlkem: extract a FIPS 203 core and make it run in
tests", PR #14, merged as `13e193b` — with the call sites rewired in
`02f3353` ("Speak POOL v3: wire ML-KEM-768 into the handshake", PR #18) and
this document's own answers in `2c96508`. The subject lines are given because
the short SHAs move whenever the tail is rewritten; the subjects do not.

**Reported by Liheng Ji (Ant Group & Tsinghua University).** The report is
credited on every commit above and on the commit that closed the two gaps
this response had conceded, as `Reported-by:`.

## The shape of the fix

Eleven of the fifteen findings are defects *in* the arithmetic; four are
defects in how the arithmetic was *called* (unchecked returns, a random
fallback, uncleared buffers). Fixing them one at a time would have meant
patching eleven sites in a file whose correctness nobody could observe:
`kstub.h` is a syntax harness, so `kmalloc` returned `(void *)n` and every
shash call was a no-op. Nothing had ever run.

So the response is structural rather than local:

- **`linux/pool_mlkem.c` / `.h`** is now a straight transcription of FIPS 203.
  No crypto API, no allocator, no RNG — everything random arrives as `coins`
  on the entry point, which is what the standard permits (KeyGen 64 bytes,
  Encaps 32, Decaps none). SHA3-256/512, SHAKE128 and SHAKE256 are inline.
- **`linux/pool_pqc.c`** is the wrapper: it draws the randomness, checks
  `pool_crypto_rng()`'s health result *before* any arithmetic runs, allocates
  one caller-owned workspace, and erases it on every exit path.
- **`tests/unit/test_pqc.c`** executes it. `mlkem768_golden.h` holds PQClean's
  clean `ml-kem-768` reference and the test diffs public key, secret key,
  ciphertext and shared secret against it **byte for byte**, then checks
  round-trip over 64 keypairs, implicit rejection, public-key binding and
  workspace reuse. 46 checks over seven suites, wired into
  `make -C tests/unit check` and into the BDD suite as a real scenario.

That last point is the justification for most of what follows. Once a
byte-exact comparison against the reference implementation exists, "does this
twiddle table have 128 correct entries" stops being a question anyone argues
about — the public key is a function of every one of them.

Findings whose subject **ceased to exist** in the rewrite are marked as such;
those are the ones where the honest answer is "the construction that had the
defect is gone", not "the defect was patched".

---

## 1. ML-KEM message decoding flips the legitimate coefficient 2496 to zero

**Resolved.** `pool_poly_tomsg()` (`linux/pool_mlkem.c:691`) no longer tests a
band at all. It evaluates the standard's own fixed-point rounding,
`((2t + 1665) * 80635) >> 28`, whose acceptance band is `[833, 2496]`
inclusive by construction. The comment records that the band test it replaced
(`t > q/4 && t < 3*q/4`) excluded 2496 and so flipped exactly one input.

**And the suggested test is now there.** `test_decode_band()` in
`tests/unit/test_pqc.c` asserts the four coefficients the report named — 832
decodes to 0, 833 to 1, 2496 to 1, 2497 to 0 — and then measures the band
rather than restating the expression: over all 3329 inputs exactly 1664
decode to 1, running from 833 to 2496 inclusive.

Reaching those four required `pool_poly_tomsg` to be visible, and it is
`static`. `test_pqc.c` now **includes** `linux/pool_mlkem.c` instead of
linking it — the distinction `test_tko_verdict.c` already draws for
`pool_tko_verdict()`. The earlier answer here was that the boundary was
unreachable from the entry points and the expression was the better defence;
both are true, but "unreachable" was a fact about the harness, not about the
code, and it cost a test that could have been written.

The measurement half is the part worth keeping. Put the old band test back and
`test_decode_band()` fails three assertions while all five original suites
still pass — 2496 is one input in 3329, and nothing else in the tree noticed
it. That is the finding, stated as a regression.

## 2. Matrix rejection sampling repeats an all-rejected block forever

**Resolved.** `pool_rej_uniform()` (`:846`) walks a byte stream with an
independent position: `while (ctr < len && pos + 3 <= buflen)`, advancing
`pos` by 3 for every candidate pair whether or not either value is accepted.
Acceptance count no longer drives progress, so an all-rejected block cannot
reproduce its own input. The loop is bounded by `buflen` and the caller
squeezes more from the XOF if it comes up short — the bound the report asked
for is now a property of the buffer, not a magic iteration cap.

## 3. ML-KEM base multiplication applies one twiddle to all 128 coefficient pairs

**Resolved.** `pool_basemul()` (`:442`) still takes one `zeta`, because that
is what a 2-element base multiplication needs; the per-pair schedule now lives
in its caller. `pool_poly_basemul_montgomery()` (`:480`) loops
`i = 0 .. N/4` and applies `+zetas[64 + i]` to each even half and
`-zetas[64 + i]` to the odd half, so every pair position gets its own twiddle
with the sign the incomplete-NTT base modulus requires. The comment records
that the old code "multiplied one twiddle factor across" all pairs and that
the transform was self-consistent — which is exactly why it round-tripped
nothing.

## 4. ML-KEM decapsulation returns a public value for invalid ciphertexts

**Resolved.** Decapsulation now implements FIPS 203 §7.3: recover the message,
derive `K` and the coins from `G(m ‖ H(pk))`, re-encrypt, compare in constant
time, and on mismatch derive the secret from `z` and the ciphertext. `z` is
stored at `sk[SKBYTES - 32]`.

`test_implicit_rejection()` flips one bit of a genuine ciphertext and asserts
three things: the secret differs from the valid one, the result is
deterministic across repeats, and the intact ciphertext still recovers the
correct secret. It then decapsulates an **all-zero** ciphertext — the report's
third case, and the degenerate one, since no Encaps of this key produces it —
and asserts its secret differs from the valid one *and* from the one-bit
flip's, so the rejection path is not merely taken but distinguishable.
The rejection value itself is pinned — each of the three golden vectors carries
an `ss_reject` computed by the reference from
`ct` with byte 500 XORed by 0x01, so a decapsulator that leaked a public value
instead of deriving from `z` would fail on all three.

## 5. Matrix generation substitutes iterated SHA-256 for ML-KEM SampleNTT

**Resolved.** SampleNTT is SHAKE128 over the specified seed and index encoding
with continuous XOF and rejection sampling; `POOL_SHAKE128_RATE` (`:111`) and
the squeeze loop implement it. There is no `crypto_shash` in the core to
substitute for.

Interoperability is the evidence: PQClean's `ml-kem-768` produces the same
1184-byte public key from the same seed, byte for byte, for all three vectors.

## 6. The final seven ML-KEM NTT twiddle constants are incorrect

**Resolved.** `pool_zetas[128]` (`:366`) is regenerated from the construction
the comment records: root of unity 17 and `MONT = R mod q = 2285`, the chain
`tmp[0] = MONT`, `tmp[k] = tmp[k-1] * 17 mod q`, each entry placed at the
reversed index `zetas[bitrev7(k)]`. Entries 121–127 were the root cause of the
KEM never round-tripping, and the comment says so.

**The comment's own recipe was wrong, and the suggested test is what found
it.** Checked against the table, the recipe as written — `tmp[i] = tmp[i-1] *
(MONT * 17 mod q)` — reproduces neither the table nor its reverse: the ratio
is 17, not `MONT * 17`, and carrying `MONT` into every step drifts one
Montgomery factor per entry. The table was right and its description was not,
which is a smaller defect than the one it replaced but the same kind. Both the
comment and this paragraph now state the construction the table obeys.

`test_zeta_table()` regenerates all 128 entries from that recipe and compares
them against the table through `bitrev7`. The earlier answer here was that a
regeneration test was subsumed by the golden vectors, and that is true of the
*values* — the public key is a function of every entry, so a wrong one fails
`test_golden_vectors()`. What it does not cover is the *reason*: the vectors
pass for a table whose documented construction does not produce it. Corrupting
one entry makes both suites fail, with the regeneration test naming the index.

## 7. Matrix generation ignores hash failures and parses invalid output

**Resolved by removal.** `mlkem_gen_poly_uniform()` returned `void` because
there was nothing to return: the shash calls were the only failure source and
SHAKE128 is now inline, with no allocation and no transform to fail. The
function is `static int`-free by construction and the failure the report asked
to propagate has no origin left.

The general instruction survives in the core's error discipline: every entry
point returns `int`, and `pool_pqc.c` propagates rather than swallowing.

## 8. ML-KEM encapsulation derives neither secret nor coins with public-key binding

**Resolved.** Encaps derives both `K` and the encryption coins from
`G(m ‖ H(pk))` and uses those coins for deterministic encryption, so
re-encryption in decapsulation reproduces the ciphertext exactly.

`test_key_binding()` is the regression test: the same encaps coins fed against
two different public keys must give two different ciphertexts *and* two
different secrets, and each key must still decrypt its own ciphertext. The
first two assertions fail against the old construction, which sampled `r`,
`e1`, `e2` independently and so bound nothing to `H(pk)`.

## 9. Ten-bit compression lets value 1024 corrupt the next coefficient

**Resolved.** Every quantised value is masked with `0x3ff` before packing
(`:774`, `:803`). The comment at `:753` records why the mask is
load-bearing: `1665 + (t << 10) * 1290167 >> 32` reaches 1024 for exactly one
input (`t = 3328`), and without the mask bit 10 spills into the following
coefficient.

## 10. Key generation adds noise in a different Montgomery representation

**Resolved.** One representation invariant now holds everywhere: `pool_poly_add`
and `pool_poly_sub` (`:504`, `:514`) are plain per-coefficient operations with
no hidden scaling, `pool_poly_tomont()` (`:495`) does the single
`R = 2^32 mod q` conversion explicitly, and the inverse transform uses the
Montgomery-aware scale rather than plain `128⁻¹`. The Python port that
discovered these defects recovered a matching shared secret in 0 of 25 round
trips; it now recovers one every time, over 64 keypairs.

## 11. ML-KEM private keys store SHA-256 instead of SHA3-256 public-key hashes

**Resolved.** `H(pk)` is SHA3-256, computed by the core's inline SHA3-256
(`pool_sha3_256`, `:201`, reached through the `pool_hash_h` alias at `:241`),
at the documented offset `sk + SKBYTES - 64`. The secret-key layout
is `s ‖ pk ‖ H(pk) ‖ z`.

The secret key is one of the compared golden vectors, so the layout and the
hash algorithm are both pinned byte for byte.

## 12. Hash allocation failure silently substitutes a random matrix

**Resolved by removal.** The random fallback existed because
`crypto_alloc_shash()` could fail. There is no shash in the core, so there is
no allocation to fail and no path that reports success while having produced
something else. Failure now has one source — the wrapper's RNG draw and
workspace allocation — and both propagate.

## 13. ML-KEM generation ignores RNG health-check failures

**Resolved.** The core has no RNG by design, so the check cannot be forgotten
inside it. `pool_pqc.c` checks `pool_crypto_rng()`'s result at each of the
three call sites and fails closed *before* any arithmetic runs: keygen at
`:107`, encaps at `:138`. Decaps needs no randomness (FIPS 203 §7.3). Each
site is labelled `L3-08/RT-C06`.

This also repairs the runtime-integrity claim at
`spec/RUNTIME_INTEGRITY.md:1227`, which listed `pool_pqc.c` as routed through
the RNG health test "but never called" — the matrix row now says its keygen,
encaps and decaps each draw through it at handshake time.

## 14. Key generation continues after seed HKDF failure

**Resolved by removal.** KeyGen expands the seed with `J(s1 ‖ s2)` — SHA3-256
over the concatenation — not HKDF, so there is no HKDF result to ignore and no
`noise_seed` store to copy from an uninitialized second half. That store was
deleted outright; it was the dead field the report's line range pointed at.

## 15. ML-KEM cleanup leaves secret-bearing intermediate copies uncleared

**Resolved, and stronger than asked.** The intermediate copies the report
listed (`msg_poly`, `e`/`e1`/`e2`, `tmp`/`acc`, uncompressed `u`/`v`) are all
fields of one caller-owned `struct pool_mlkem768_ws`, so erasure does not need
a cleanup path per object. `pool_pqc.c` allocates that workspace once and
applies `memzero_explicit()` to it on **every** exit path — `:111-113`
(keygen), `:142-144` (encaps), `:170-171` (decaps) — including the error
paths, which is where the report noted the gap.

`test_workspace_is_reusable()` is the behavioural guard: it poisons the
reused workspace, interleaves an unrelated operation, and asserts both
keygen and encaps repeat identically, then repeats against a virgin workspace.
A stale or uncleaned field cannot hide behind that.

---

## What the report could not have known

Three of its findings — #7, #12, #14 — ask for error propagation out of
functions that no longer exist. That is worth stating plainly rather than
claiming credit for: the defects were real against the pinned snapshot, and
the reason they are gone is that the code they lived in was replaced, not
repaired.

Two findings once carried an acknowledged gap, and both are closed. #1's
boundary test (832/833/2496/2497) and #6's table-regeneration test were each
declined on the grounds that the internal they name is `static` and so
unreachable from the entry points. That is a fact about the harness, not about
the code: `test_pqc.c` now includes `linux/pool_mlkem.c` rather than linking
it, which reaches both. Writing them paid for itself immediately — #6's
regeneration check found that the comment describing the table did not
describe it.

The gate is 46 checks over seven suites, all green: the three PQClean golden
vectors, a 64-keypair round-trip sweep, implicit rejection including the
all-zero ciphertext, key binding, workspace reuse, the message-decoding band,
and the twiddle table's construction.