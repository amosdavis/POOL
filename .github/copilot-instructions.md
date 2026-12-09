# POOL Project Rules — Copilot Instructions

## Project Overview

POOL (Protected Orchestrated Overlay Link) is a secure transport protocol
implemented as a Linux kernel module. It replaces TCP/IP's trust-by-default
model with mandatory mutual authentication, always-on encryption, and
cryptographic sequence numbers.

## Critical Design Tenets

All code changes MUST comply with these tenets. No change shall be accepted
if it violates a tenet or creates a new path for a documented failure mode.

### Crypto Suite Policy (Fixed, No Negotiation)

POOL v1 uses a fixed cipher suite with NO algorithm negotiation:
- **Key Exchange:** X25519 ECDH only
- **AEAD:** ChaCha20-Poly1305 only
- **Packet Auth:** HMAC-SHA256 only
- **Key Derivation:** HKDF-SHA256 only

**Rules:**
- Never add cipher fallbacks or negotiation to v1
- If a primitive is unavailable, FAIL HARD — do not substitute
- Cross-version interop is handled by `pool_bridge`, not by endpoint negotiation

### Runtime Integrity Tenets (spec/RUNTIME_INTEGRITY.md)

These 8 tenets address the threat of runtime binary modification and hardware
overlay attacks. All future design must satisfy them:

1. **T1: Continuous Runtime Attestation** — Code integrity must be verified
   continuously during execution, not only at load time. Self-tests must be
   re-executable, not one-shot.

2. **T2: Behavioral Verification Over Binary Verification** — Verify what
   code *does*, not what it *is*. Monitor outputs against known-good models.
   Prefer cross-peer verification of crypto operations.

3. **T3: Hardware Root of Trust** — Verification must exist in a physically
   separate domain immune to overlay. Provide TPM/attestation hooks even if
   hardware is not yet available.

4. **T4: Replicated Execution with Consensus** — Critical computations must
   be verified by N independent systems. POOL's mutual HMAC authentication
   is already a primitive form of this.

5. **T5: Cryptographic Execution Proofs** — Computations must prove
   correctness independently of the binary. Journal entries must be
   Merkle-chained. Key derivation must be cross-verifiable.

6. **T6: Self-Verifying Code (Canaries)** — Code must embed integrity
   checksums, use stack protectors, and support control flow integrity.

7. **T7: Append-Only External Audit Logs** — Audit evidence must be
   written to an immutable external log. Journal entries must be replicated
   to remote peers. Telemetry must be cross-checked.

8. **T8: Assume Compromise, Design for Detection** — Every component is
   assumed modifiable. Architecture must detect and recover from compromise
   via redundant verification paths and out-of-band alerting.

### Documented Failure Modes

36 failure modes are documented in `spec/RUNTIME_INTEGRITY.md` §2, in seven
families:

- **RT-C01–C06:** Crypto path tampering (binary mod after insmod, HMAC
  bypass, key extraction, nonce leak, HKDF replacement, RNG compromise)
- **RT-S01–S05:** Session/state tampering (struct modification, sequence
  overlay, rekey suppression, puzzle bypass, state machine override)
- **RT-A01–A04:** Audit tampering (procfs falsification, journal forgery,
  self-test falsification, telemetry manipulation)
- **RT-U01–U05:** Userspace tampering (binary replacement, bridge plaintext
  intercept, shim redirect, vault path bypass, relay score manipulation)
- **RT-X01:** Architecture lint (§2.5)
- **RT-K01–K09:** The Windows kernel path — `pool.sys` and the user-mode
  engine (§2.6)
- **RT-T01–T06:** The Linux takeover path — POOL on any TCP port a
  userspace listener owns, whose per-connection verdict is made at runtime
  from bytes the peer chose (§2.7)

**Before approving any code change, verify it does not create or worsen
any of these failure modes.**

## Code Quality Standards

- Follow Clean Code Principles (Robert C. Martin). His 2017 *Clean Architecture*
  is also the origin of the layering and its Dependency Rule — see
  `docs/architecture/iso-references.md` §2.
- All tests are BDD (Cucumber/godog) — see `tests/features/*.feature`
- Use constant-time comparison (`crypto_memneq`) for all auth tag checks
- Never use standard `memcmp` for security-sensitive comparisons
- Kernel code must handle all error paths with proper cleanup (goto chains)
- All state changes must go through the state machine in `pool_state.h`

## Architecture Description and Gates

`docs/architecture/` holds the repository's **ISO/IEC/IEEE 42010** architecture
description and its **42020** process-conformance claim: `model.toml` is the
typed layer model, `conformance.md` states the claim, `traceability.md` maps
tenets and failure modes to BDD scenarios, and `protocol-architecture.md` /
`.html` walk the system component by component (C1-C48).

- Three gates check that description against the code:
  `bash scripts/check-architecture.sh` (include graph vs `model.toml`),
  `bash scripts/check-model-consistency.sh` (the linter's copied tables vs
  `model.toml`) and `bash scripts/check-traceability.sh` (`traceability.md` vs
  `tests/features/*.feature` and `spec/RUNTIME_INTEGRITY.md`).
- `make check` runs all three plus `unit` and `exporter` — the same set CI
  runs. Run it before pushing.
- A change to `docs/architecture/model.toml`, or to a C file's `#include`s, must
  be accompanied by `bash scripts/check-architecture.sh &&
  bash scripts/check-model-consistency.sh` — an include the model does not
  declare is architecture drift (failure mode RT-X01).
- `docs/architecture/iso-references.md` is the citation register, and
  `docs/architecture/conformance.md` is where a conformance claim is argued.

## Key Files

| Purpose | File |
|---------|------|
| Protocol spec | `spec/PROTOCOL.md` |
| Security playbook | `spec/SECURITY.md` |
| Runtime integrity tenets | `spec/RUNTIME_INTEGRITY.md` |
| Failure modes (74 scenarios) | `tests/features/failure_modes.feature` |
| Runtime integrity tests | `tests/features/runtime_integrity.feature` |
| State machine | `common/pool_state.h` |
| Crypto implementation | `linux/pool_crypto.c` |

## Working Efficiency

These rules exist because the development box is memory-constrained (~7.4 GB
RAM, low disk headroom) and the Go BDD suite is large. Verification *style*
matters as much as verification *coverage*.

### Scope Go checks to what you changed

The Go module is `tests/` (module `github.com/pool-protocol/pool/tests`), whose
only package is `./steps`. **`cd tests` first** — the repo root is not a module.

- Prefer `go vet ./steps/` and `go test ./steps/` over `go test -count=1 ./...`
  when you touched a single step file. Use `-run TestXxx` for one scenario.
- Reserve the full suite (`go test -count=1 ./...`) for a final pass, not after
  each intermediate edit. A full-suite run costs ~70s; a scoped run costs <2s.
- `-count=1` defeats the test result cache by design — only add it when you
  need a genuine re-execution (e.g. after a runtime-integrity change).

### Do not re-prepend Go to PATH

`C:\Program Files\Go\bin` is already on the **machine** PATH. Prepended it 400+
times in a past session for zero benefit. (`C:\msys64\mingw64\bin` is *not* on
PATH — that one does need prepending for gcc.)

### Concurrency, not blocking

- **Launch subagents with `mode: "background"`** and read them once at the end.
  Blocking `read_agent` polls burned 2.8h in a past session, 27 of which timed
  out and had to be re-issued.
- **Poll CI asynchronously.** `Start-Sleep -Seconds 240; gh run view` in the
  foreground cost 1.7h of dead time. Start `gh run watch` in a background shell
  and continue other work.
- Prefer issuing independent tool calls in parallel over sequencing them.

### Search cheaply

Repo-wide `grep` is fine, but scope with `paths`/`glob` when you know the
directory — `linux/`, `common/`, `spec/`, `tests/` each answer most questions.
