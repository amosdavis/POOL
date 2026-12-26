# POOL Behavioral Numbers Specification

## Protected Orchestrated Overlay Link — Behavioral Number System

**Scope:** Provides a deterministic, human-readable encoding of cryptographic
function behavior for attestation, audit, and cross-peer verification.

**Classification:** Design specification. This document defines the Behavioral
Number primitive that all POOL implementations MAY use to satisfy Tenets T2
and T5 of `RUNTIME_INTEGRITY.md`.

**Revision note (v1.1):** BNs were originally encoded in balanced ternary
(digits T/0/1). That encoding was a bijective re-encoding of the SHA-256
digest — it added no detection power, tripled the string length (163 vs 64
characters), required a bespoke encoder/decoder, and did not match the raw
digest constants embedded in the kernel's `pool_crypto_bn_digest_check()`.
As of v1.1 a BN **is** the digest, in lowercase hex. The underlying digest
values are unchanged; only their representation changed. See §3.

---

## 1. Motivation

A SHA-256 checksum of a binary gives a *structural fingerprint* — it tells you
whether the bytes of a program changed. It says nothing about whether the
program still computes correctly.

A **Behavioral Number (BN)** is different. It is derived from what a function
*does* — the actual outputs it produces for a fixed set of known-good test
vectors. If the function's behavior changes (even if its bytes remain the same,
as in a hardware-overlay attack), the BN changes.

> "Verify what code **does**, not what it **is**." — Tenet T2

---

## 2. Formal Definition

For a deterministic function `f` and a fixed ordered set of test vector inputs
`V = {v₁, v₂, …, vₙ}`:

```
BN(f, V) = hex( SHA-256( f(v₁) ‖ f(v₂) ‖ … ‖ f(vₙ) ) )
```

Where:
- `f(vᵢ)` is the byte output of applying `f` to test vector input `vᵢ`
- `‖` is byte concatenation
- `SHA-256(…)` produces a 32-byte digest
- `hex(…)` is the lowercase hexadecimal encoding of the digest

---

## 3. Encoding

A BN is exactly **64 lowercase hex characters** (`0–9`, `a–f`), the standard
encoding of a 32-byte SHA-256 digest. No prefix, no padding, no separators.

**Comparison rule:** BN comparison is case-insensitive. Tools MUST normalize
to lowercase before comparing, so an operator pasting an uppercase digest
cannot produce a false mismatch.

### 3.1 Properties

| Property | Description |
|----------|-------------|
| **Deterministic** | Same input → identical BN on all platforms |
| **Avalanche** | A 1-bit change in any `f(vᵢ)` output changes ~half the digest (SHA-256 property) |
| **Fixed-width** | Always 64 characters; truncation is detectable by length |
| **Kernel-aligned** | Byte-for-byte identical to the reference constants in `pool_crypto_bn_digest_check()` (`linux/pool_crypto.c`) |
| **Toolchain-free** | Verifiable with `sha256sum` / any standard library; no bespoke decoder |

All security properties of a BN come from SHA-256 over the primitive's
outputs. The string encoding is presentation only; it carries no security
weight, which is why the simplest standard encoding is used.

---

## 4. Reference Behavioral Numbers

All reference BNs are computed using POOL's canonical reference tool
(`tools/pool_behavioral_number`). Test vectors are taken exclusively from IETF
RFCs so any independent implementation can reproduce them.

The BN for a single-vector primitive is:
```
BN = hex( SHA-256( <primitive output> ) )
```

### 4.1 HMAC-SHA256 — RFC 4231 Test Case 2

```
Key:    "Jefe"  (4 bytes, ASCII)
Data:   "what do ya want for nothing?"  (28 bytes, ASCII)

HMAC output (hex):
  5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843

Behavioral Number:
  86ea816be859ea16764f6371c1b0e0b5577efb5e6e72b20ed5f683c503f8e80f
```

### 4.2 ChaCha20-Poly1305 — RFC 7539 §2.8.2

```
Key (hex):    808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
Nonce (hex):  070000004041424344454647
AAD (hex):    50515253c0c1c2c3c4c5c6c7
Plaintext:    "Ladies and Gentlemen of the class of '99: If I could offer
               you only one tip for the future, sunscreen would be it."

Ciphertext+Tag (hex):
  d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
  3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
  92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
  3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd060
  0691

Behavioral Number:
  4e54427e462f3beb69677d39865c5da8d57f603a85f7bf71368dce8ec9b9933c
```

### 4.3 HKDF-SHA256 — RFC 5869 Test Case 1

```
IKM  (hex): 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b  (22 bytes)
Salt (hex): 000102030405060708090a0b0c  (13 bytes)
Info (hex): f0f1f2f3f4f5f6f7f8f9  (10 bytes)
L = 42 bytes

OKM (hex):
  3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf
  34007208d5b887185865

Behavioral Number:
  b421bf493199866037dfe54b7dc67467326bad6055cdb78e48525eb1db5841a8
```

### 4.4 X25519 — RFC 7748 §6.1

```
Alice's private key (hex):
  77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a

Bob's public key (hex):
  de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f

Shared secret = X25519(alice_priv, bob_pub) (hex):
  4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742

Behavioral Number:
  dead45a1d43d6902aa9240b43c0d75a0b5fc750660590d6d45461cbfc4010684
```

---

## 5. Reference Tool

`tools/pool_behavioral_number` is a standalone Go CLI that computes BNs for
all four POOL crypto primitives. It computes them with Go's standard library
and `golang.org/x/crypto`, an implementation independent of POOL's own: it
never loads, calls or reads `pool.ko`. That independence is its use. It shows
the §4 values are what the RFC vectors give, which is what makes them fit to
be the references the module checks itself against (§6).

### 5.1 Usage

```
pool_behavioral_number <primitive>
pool_behavioral_number --verify <expected_bn> <primitive>
```

**Primitives:** `hmac` | `aead` | `hkdf` | `ecdh` | `all`

### 5.2 Output Format

For each primitive, two fields are printed:

```
<primitive>
  output: <hex encoding of the raw crypto output>
  bn:     <64-char hex BN = SHA-256 of output>
```

### 5.3 Attestation Mode (`--verify`)

When `--verify <expected_bn>` is supplied:
- The tool exits **0** if the computed BN equals the expected BN
  (case-insensitive).
- The tool exits **1** if they differ, printing the discrepancy to stderr.

CI uses this to pin the reference values (`.github/workflows/attestation.yml`):
```sh
pool_behavioral_number --verify "86ea816be859..." hmac || { echo "HMAC reference value drifted"; exit 1; }
```

A pass says that this build of the tool, on this machine, computes the RFC
answer. It says nothing about that machine's `pool.ko`.

Because a BN is a standard SHA-256 hex digest, it can also be cross-checked
without the tool:
```sh
pool_behavioral_number hmac | awk '/output:/{print $2}' | xxd -r -p | sha256sum
```

---

## 6. Integration with Runtime Integrity Tenets

### 6.1 T2: Behavioral Verification

T2 asks that what a primitive *outputs* be checked, rather than what its bytes
are. Two mechanisms do that with BNs, and they answer different questions:

1. **The module checks itself.** `pool_crypto_bn_digest_check()` runs
   `pool.ko`'s own HMAC-SHA256 and ChaCha20-Poly1305 on the §4.1 and §4.2
   vectors, hashes the outputs and compares them with the BNs, which are
   compiled into the module as bytes; `pool_crypto_selftest_hkdf()` checks its
   HKDF against the §4.3 output the same way, at load and with every runtime
   self-test. A primitive that has broken, or been replaced without the check
   being touched, fails, and `/proc/pool/attestation` says so. An attacker who
   can change the module can change the constants and the comparison with it
   (RT-C01), so this is a check against breakage and careless tampering, not
   against an attacker in the kernel.
2. **The reference tool checks the references.** `pool_behavioral_number`
   computes the same BNs with an independent implementation, so the values
   the module compares against are not the module's own say-so. CI runs it on
   every change, and `tests/steps/bn_constants_test.go` holds the module's
   compiled-in copies to the same values. Running the tool on a deployed
   system tests that system's Go toolchain, not its POOL crypto.

Neither shows that a running module is the module that was built.

### 6.2 T5: Cryptographic Execution Proofs

A BN is not an execution proof. It is derived from a function's outputs on
fixed, public vectors, so it is a constant: computing it shows that an
implementation gets the RFC answers, but anyone can print it without computing
anything, and a party that presents one has proved nothing about what it ran.
What a BN is good for:
- a compact, implementation-independent name for the expected behaviour,
  which `pool.ko`, the Windows engine and the reference tool can all be
  compared on;
- a leaf value an audit chain can cite.

A proof of execution would need a challenge the prover cannot precompute,
fresh inputs the verifier chooses, and even that is answered correctly by
whoever controls the prover's code (`spec/RUNTIME_INTEGRITY.md`, T3 and T5).

### 6.3 Relationship to `pool_crypto_spot_check`

`pool_crypto_spot_check` (in `linux/pool_crypto.c`) is a **kernel-space
runtime check** — it verifies behavior inline during operation. Its companion
`pool_crypto_bn_digest_check()` embeds the HMAC and AEAD reference digests
from §4 as raw byte constants; those constants are the binary form of the BNs
in this document.

The BN tool is a **reference implementation**: it computes, independently of
the kernel, the values the kernel's checks compare against. It never looks at
the kernel. They are complementary.

| Mechanism | Where | When | Checks |
|-----------|-------|------|--------|
| `pool_crypto_spot_check` | Kernel (in-process) | Periodic, during heartbeat | the module's AEAD on its own vectors, pass/fail |
| `pool_crypto_bn_digest_check` | Kernel (in-process) | Periodic, after spot-check | the module's HMAC and AEAD against §4.1–4.2, `/proc/pool/attestation` |
| `pool_crypto_selftest_hkdf` | Kernel (in-process) | At load, and with the runtime self-tests | the module's HKDF against §4.3 |
| `pool_behavioral_number` | Userspace | In CI, and on demand | the reference values themselves, with Go's crypto |

X25519 (§4.4) has no check in the module: every handshake exercises it
against the peer's implementation, and a wrong result fails the handshake.

---

## 7. Failure Mode Coverage

This mechanism helps against:

| Failure mode | How BN helps |
|---|---|
| RT-C01 (binary mod after insmod) | The module's digest check fails on a primitive whose output changed, unless the change rewrote the check too; the tool never looks at the module |
| RT-C02 (tag/proof verification bypass) | The module's HMAC must reproduce the §4.1 digest; one that returns the wrong output fails |
| RT-C05 (HKDF replacement) | The module's HKDF must reproduce the §4.3 output, at load and in every runtime self-test |
| RT-A04 (telemetry manipulation) | The reference values do not come from the node being checked |
