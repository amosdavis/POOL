# POOL Requirements Traceability Matrix

Maps each design tenet and failure mode in `spec/RUNTIME_INTEGRITY.md`
to the BDD scenario that verifies it — in `tests/features/runtime_integrity.feature`
for the tenets and the RT-C/RT-S/RT-A/RT-U/RT-X families, and in
`tests/features/failure_modes.feature` for the RT-K (Windows kernel path,
Category 8) and RT-T (Linux takeover path, Category 9) families. This closes
the gap between spec and tests: every tenet and every failure mode has at
least one named scenario.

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
| RT-K01 Driver unload order | `RT-K01 - Driver unload order frees what an IRP still uses` | Windows kernel path |
| RT-K02 WFP callout bypass | `RT-K02 - WFP callout fails closed when it has no flow context` + `RT-K02 - The interception port list is configurable, not fixed` + `RT-K02 - The port-list parse is run, not merely described` | Windows kernel path |
| RT-K03 IRQL / non-paged-pool discipline | `RT-K03 - Every allocation is non-paged and memory-bounded` | Windows kernel path |
| RT-K04 Buffered IOCTL boundary | `RT-K04 - The buffered IOCTL boundary validates every length` | Windows kernel path |
| RT-K05 Three live replay windows | `RT-K05 - Three live replay windows are selected by HMAC key` | Windows kernel path |
| RT-K06 Handshake replay cache exhaustion | `RT-K06 - The handshake replay cache fails closed when full` | Windows kernel path |
| RT-K07 Driver integrity attestation | `RT-K07 - The driver attests its own loaded image` | Windows kernel path |
| RT-K08 Degraded journal on Windows | `RT-K08 - A degraded Windows journal is distinguishable` | Windows kernel path |
| RT-K09 Lifetime RNG count as health test | `RT-K09 - The RNG failure count is a window, not a lifetime total` | Windows kernel path |
| RT-T01 Per-connection verdict from the stream | `RT-T01 - The per-connection verdict is the module's own listener's` | Takeover path |
| RT-T02 Sniff bound wall-clock race | `RT-T02 - The sniff bound is finite and re-tested at every exit` | Takeover path |
| RT-T03 ULP displacement | `RT-T03 - A socket that already carries a ULP is never watched` | Takeover path |
| RT-T04 Reference disciplines and rmmod | `RT-T04 - Every reference the takeover path takes has a drop site` | Takeover path |
| RT-T05 Takeover parameter re-read | `RT-T05 - The takeover parameter is re-read at every decision` | Takeover path |
| RT-T06 Closed takeover session slot | `RT-T06 - A closed takeover session keeps its slot until close` | Takeover path |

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

**Resolved:** the nine `RT-K*` Windows kernel-path modes
(`spec/RUNTIME_INTEGRITY.md` §2.6) and the six `RT-T*` takeover-path modes
(§2.7) each have a named scenario above — the `RT-K*` ones in
`tests/features/failure_modes.feature` Category 8 (eleven scenarios; RT-K02
carries three), the `RT-T*` ones in Category 9 (six scenarios, `@rtt`, one
of which builds and runs `tests/unit/test_tko_verdict.c` rather than grepping
the file). The `RT-K*` IDs are no longer un-cited: `windows/driver/pool_km_wfp.c`
cites RT-K02, and `tests/steps/phase1_steps.go` cites RT-K05. They remain
*provisional* in the spec in the narrower sense that §2.6 says so until a
reviewer ratifies the numbering; the coverage rule above is satisfied
either way, because it is about scenarios existing, not about the spec's
provenance note.

## What the gate checks, and what it does not

`scripts/check-traceability.sh` enforces the correspondence between the
three hand-maintained inputs this matrix names: the matrix itself,
`tests/features/*.feature`, and the `RT-` ids `spec/RUNTIME_INTEGRITY.md`
names. It checks in both directions — that every back-ticked scenario title
a row cites is a real `Scenario:` line in a feature file, that every `RT-`
id a row cites is the id the row is labelled with, and that every id the
spec names appears in a row here while every id cited here is named there.
It runs in CI (`.github/workflows/kernel-build.yml`, with `tests/features/**`
and the script path in both of that workflow's `paths:` filters so that an
edit to a scenario title alone re-runs the gate that reads it), as
`make trace`, and as part of `make check`. Exit 0 is correspondence, 1 is
drift, and 2 is the linter not being able to read its inputs — 2 is a
failure rather than a warning, so a truncated matrix cannot pass for having
no rows. It prints the counts it reached those verdicts from (citations
checked, traceability rows, spec ids, feature files), because a matcher that
silently stops matching must not read as green.

What the gate does **not** check is the expensive half, and this section is
where that is recorded rather than left to be discovered. A row may cite a
scenario that exists and still cite the wrong one: nothing here compares a
row's failure mode with the steps under the scenario it names. A row may
also cite two scenarios that both exist and be right about neither. And a
*tenet* is not an `RT-` id — the Tenets table above is keyed `T1`–`T8`, so
the id rule reads nothing from it and the spec→matrix coverage check covers
the failure-mode half of CR-3 only; tenet coverage rests on the feature
files and on review. Rule 2 is narrow for the same reason it is worth having:
it checks that a cited scenario's title begins with the row's own `RT-` id,
which rules out a row quietly covering two failure modes but not a row
covering the wrong one. That is the narrower reason G-3 in
`docs/architecture/architecture-description.md` §8 is recorded as closed *by
a linter and narrower than the rule it stands for*, not as closed outright.