# POOL Requirements Traceability Matrix

Maps each design tenet and failure mode in `spec/RUNTIME_INTEGRITY.md`
to the BDD scenario in `tests/features/runtime_integrity.feature` that
verifies it. This closes the gap between spec and tests: every tenet and
every failure mode has at least one named scenario.

Derived from Chinese software-architecture research (jos_5749 SAMM
typed-architecture modelling) — the matrix is the requirements-traceability
artifact that accompanies the typed architecture model in
`docs/architecture/model.toml`.

## Tenets → Scenarios

| Tenet | Scenario | Feature line |
|-------|----------|--------------|
| T1 Continuous Runtime Attestation | `T1 - Continuous Runtime Attestation is specified` | runtime_integrity.feature |
| T2 Behavioral Verification | `T2 - Behavioral Verification is specified` | runtime_integrity.feature |
| T3 Hardware Root of Trust | `T3 - Hardware Root of Trust is specified` | runtime_integrity.feature |
| T4 Replicated Execution | `T4 - Replicated Execution is specified` | runtime_integrity.feature |
| T5 Cryptographic Execution Proofs | `T5 - Cryptographic Execution Proofs is specified` | runtime_integrity.feature |
| T6 Self-Verifying Code | `T6 - Self-Verifying Code is specified` | runtime_integrity.feature |
| T7 Append-Only External Audit Logs | `T7 - Append-Only External Audit Logs is specified` | runtime_integrity.feature |
| T8 Assume Compromise | `T8 - Assume Compromise is specified` | runtime_integrity.feature |

## Failure Modes → Scenarios

| Failure mode | Scenario | Category |
|--------------|----------|----------|
| RT-C01 Module binary mod after insmod | `RT-C01 - Module must support periodic self-test re-execution` | Crypto |
| RT-C02 HMAC verify always-pass | `RT-C02 - HMAC verification must use constant-time comparison` | Crypto |
| RT-C03 X25519 private key extraction | `RT-C03 - ECDH keypair must be generated per node` | Crypto |
| RT-C04 ChaCha20 key/nonce exfiltration | `RT-C04 - Nonce construction must include entropy prefix` | Crypto |
| RT-C05 HKDF output replacement | `RT-C05 - HKDF output replacement gap is documented` | Crypto |
| RT-C06 RNG compromise | `RT-C06 - RNG health tests mitigate biased output with documented limit` | Crypto |
| RT-S01 Session struct modification | `RT-S01 - Session access must be serialized by mutex` | Session |
| RT-S02 Sequence number overlay | `RT-S02 - Anti-replay window must enforce sequence ordering` | Session |
| RT-S03 Rekey suppression | `RT-S03 - Rekey must trigger after packet threshold` | Session |
| RT-S04 Puzzle bypass | `RT-S04 - Handshake proof must use constant-time verification` | Session |
| RT-S05 State machine override | `RT-S05 - State machine must reject invalid transitions` | Session |
| RT-A01 procfs falsification | `RT-A01 - Procfs falsification gap is documented` | Audit |
| RT-A02 Journal chain forgery | `RT-A02 - Journal chain forgery is mitigated by Merkle chaining` | Audit |
| RT-A03 Self-test falsification | `RT-A03 - Self-test failure must prevent all crypto operations` | Audit |
| RT-A04 Telemetry manipulation | `RT-A04 - Telemetry must be verifiable by peer` | Audit |
| RT-U01 poolctl/poold replacement | `RT-U01 - ioctl must require module reference before execution` | Userspace |
| RT-U02 Bridge plaintext interception | `RT-U02 - Bridge re-encryption gap must be documented` | Userspace |
| RT-U03 Shim interception | `RT-U03 - Shim attests itself at load time` | Userspace |
| RT-U04 Vault path bypass | `RT-U04 - Vault must reject path traversal attempts` | Userspace |
| RT-U05 Relay score manipulation | `RT-U05 - Relay generosity score computation is documented with overlay limit` | Userspace |
| RT-X01 Architecture drift | `RT-X01 - Typed architecture model declares five layers` + `RT-X01 - Architecture drift linter is present and executable` | Architecture |

## Implementation verification → Scenarios

| Implementation item | Scenario |
|---------------------|----------|
| P0-1 Journal Merkle chaining | `P0-1 - Journal entries use hash chaining` |
| P0-2 Runtime self-tests | `P0-2 - Runtime self-tests execute periodically` |
| P0-3 Compiler security flags | `P0-3 - Compiler security flags are enabled` |
| P1-1 .text checksumming | `P1-1 - Module text section is checksummed` |
| P1-2 Shadow sequence counter | `P1-2 - Shadow sequence counter detects divergence` |
| P1-3 Integrity alert | `P1-3 - Integrity alert mechanism is operational` |
| P1-4 State digest | `P1-4 - Heartbeat includes state digest` |
| P2-1 Peer crypto challenge | `P2-1 - Peer crypto challenge is implemented` |
| P3-1 RNG health tests | `P3-1 - RNG output passes continuous health tests` |
| P3-2 Hardware TPM PCR | `P3-2 - Hardware TPM PCR forwarding when available` |
| P3-3 Journal head publication | `P3-3 - Journal chain head is published externally` |
| P3-4 Peer journal replication | `P3-4 - Peer journal head is replicated` |
| P3-5 Userspace self-integrity | `P3-5 - Userspace tools verify their own integrity` |
| P3-6 Shim self-attestation | `P3-6 - Shim attests itself at load time` |
| P3-7 Config-gated stack protector | `P3-7 - Kernel module stack protector is config-gated` |

## Coverage rule

Every tenet and every failure mode in `spec/RUNTIME_INTEGRITY.md` MUST
appear in exactly one row above. When a new failure mode is added to the
spec, a corresponding row and BDD scenario must be added in the same
change set — the architecture drift linter does not enforce this, so it is
a manual review checkpoint (see RT-X01 gap note in the spec).

**Outstanding:** the nine `RT-K*` Windows kernel-path modes
(`spec/RUNTIME_INTEGRITY.md` §2.6) have no scenario in
`tests/features/runtime_integrity.feature` yet — 46 of its 47 scenarios
cover the other 21 modes — so they violate the rule above until one is
added. Their IDs are also provisional in the spec: no file under
`windows/`, `common/`, `tests/` or `.github/` cites them, and
`tests/features/windows.feature` (`Feature: Windows POOL Service`, five
scenarios) covers `pool_service.exe` behaviour, not the `RT-K*` failure
modes.
