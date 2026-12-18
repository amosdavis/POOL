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

- Follow Clean Code Principles (Robert C. Martin)
- All tests are BDD (Cucumber/godog) — see `tests/features/*.feature`
- Use constant-time comparison (`crypto_memneq`) for all auth tag checks
- Never use standard `memcmp` for security-sensitive comparisons
- Kernel code must handle all error paths with proper cleanup (goto chains)
- All state changes must go through the state machine in `pool_state.h`

### Arithmetic and Length Handling

Each of these has shipped here as a bug at least once. A change must not
reintroduce one:

- **Know each call's success convention.** `POOL_IOC_RECV` returns 0 and
  writes `req.len`; a registry sizing query answers `STATUS_BUFFER_TOO_SMALL`;
  a dropped packet reports length 0 and never leaves the caller's capacity
  standing in for the length.
- **Subtract only after proving the order.** Unsigned `a - b` needs `a >= b`
  checked first: header lengths, timestamp deltas, byte counters.
- **Check each addition, not the sum.** Caller-supplied lengths (iovecs) are
  bounded term by term against the remaining budget, or the total wraps.
- **Bound before narrowing.** `size_t` into `int`, `ULONG` or `uint16_t`
  (EVP, `RAND_bytes`, BCrypt, `getrandom`, ports) is range-checked first;
  ports are parsed with `strtoul`, the whole string, `0..65535`, never
  `(uint16_t)atoi`.
- **Read a shared field once.** A field another thread can change
  (`peer_sess_idx`, `last_send_ts`) is snapshotted with `READ_ONCE`, and
  the snapshot is both tested and used.
- **Balance every counter.** A path that leaves a count (IRP users, receive
  credit) entered it with the same amount; both ends charge the same total.
- **Cap fixed-width counters at their limit.** HKDF output stops at
  255 * HashLen; 32-bit `jiffies` and `useconds_t` arithmetic is done on
  elapsed values in a wide type.
- **Keep your own copy of a length a loop consumes.** `while (len--)` leaves
  `len` at `SIZE_MAX`.
- **Initialise what leaves the function.** A struct copied into state or onto
  the wire is zeroed before its fields are filled.
- **Treat a full buffer as truncated.** A `readlink` or
  `GetModuleFileNameA` result that fills the buffer is refused.
- **Do crypto intermediates in unsigned arithmetic.** Signed overflow and
  left shifts of negative values are undefined even where the compiler
  happens to agree.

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
