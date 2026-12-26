Feature: POOL Runtime Integrity Failure Tenets
  As a POOL implementer
  I need all 20 runtime integrity failure modes to be properly mitigated
  So that POOL is resilient against runtime binary modification attacks

  # ---- Category 1: Crypto Path Tampering (RT-C01 through RT-C06) ----

  @runtime-integrity @crypto
  Scenario: RT-C01 - Module must support periodic self-test re-execution
    Given the POOL crypto source code
    When the self-test functions are analyzed
    Then pool_crypto_selftest_hmac should use known RFC 4231 test vectors
    And pool_crypto_selftest_aead should verify encrypt-decrypt round-trip
    And pool_crypto_init should refuse to load on self-test failure

  @runtime-integrity @crypto
  Scenario: RT-C02 - HMAC verification must use constant-time comparison
    Given the POOL crypto source code
    When the HMAC verification path is analyzed
    Then crypto_memneq should be used for HMAC tag comparison
    And standard memcmp should not be used for HMAC verification
    And HMAC verification failure should return EBADMSG

  @runtime-integrity @crypto
  Scenario: RT-C03 - ECDH keypair must be generated per node
    Given the POOL main source code
    When the module initialization is analyzed
    Then a keypair should be generated at module load
    And pool_crypto_gen_keypair should fail hard without curve25519 KPP

  @runtime-integrity @crypto
  Scenario: RT-C04 - Nonce construction must include entropy prefix
    Given the POOL crypto source code
    When the nonce construction is analyzed
    Then the nonce should start with the traffic key's own prefix, not zeros
    And the nonce should include the big-endian sequence number
    And rekeying should be triggered before nonce reuse

  # RT-C05: HKDF output replacement with attacker-known values.
  # Per spec/RUNTIME_INTEGRITY.md §2.1, the existing mitigation is "None":
  # HKDF output is trusted without independent verification. This scenario
  # asserts that the gap is documented and tracked (Tenet T5 cross-verification
  # is the planned mitigation), not that a partial mitigation covers it.
  @runtime-integrity @crypto
  Scenario: RT-C05 - HKDF output replacement gap is documented
    Given the POOL runtime integrity specification
    When the RT-C05 failure mode is analyzed
    Then the spec should document that HKDF output is trusted without independent verification
    And the spec should document the lack of cross-verification of derived key material as a gap

  # RT-C06: Random number generator compromise.
  # Per spec/RUNTIME_INTEGRITY.md §2.1, the existing mitigation (continuous
  # health tests via pool_crypto_rng) catches stuck/grossly biased output but
  # NOT a cryptographically backdoored generator. This scenario asserts the
  # partial mitigation that exists AND documents its honest limit, rather than
  # claiming self-test load-time checks (which address RT-A03) cover RT-C06.
  @runtime-integrity @crypto
  Scenario: RT-C06 - RNG health tests mitigate biased output with documented limit
    Given the POOL crypto source code
    When the RNG wrapper is analyzed
    Then pool_crypto_rng should run a repetition count test
    And pool_crypto_rng should run an adaptive proportion test
    And RNG health failure should set integrity_compromised
    And the spec should document that health tests do not catch a backdoored generator

  # ---- Category 2: Session & State Tampering (RT-S01 through RT-S05) ----

  @runtime-integrity @session
  Scenario: RT-S01 - Session access must be serialized by mutex
    Given the POOL session source code
    When the session access patterns are analyzed
    Then sessions_lock should protect session table iteration
    And session state transitions should be validated before execution

  @runtime-integrity @session
  Scenario: RT-S02 - Anti-replay window must enforce sequence ordering
    Given the POOL network source code
    When the anti-replay implementation is analyzed
    Then packets outside the 64-entry replay window should be rejected
    And the expected_remote_seq should be updated on valid packets
    And sequence gaps should be counted as packet loss

  @runtime-integrity @session
  Scenario: RT-S03 - Rekey must trigger after packet threshold
    Given the POOL crypto source code
    When the rekey mechanism is analyzed
    Then packets_since_rekey should be tracked
    And a rekey trigger should occur at POOL_REKEY_PACKETS threshold

  @runtime-integrity @session
  Scenario: RT-S04 - Handshake proof must use constant-time verification
    Given the POOL session source code
    When the handshake proof verification is analyzed
    Then crypto_memneq should be used for proof comparison
    And proof verification failure should reject the handshake

  @runtime-integrity @session
  Scenario: RT-S05 - State machine must reject invalid transitions
    Given the POOL state machine definition
    When the state transition logic is analyzed
    Then each state should have a defined set of valid packet types
    And invalid packet types should not change the session state
    And the IDLE state should only accept INIT packets

  # ---- Category 3: Observability & Audit Tampering (RT-A01 through RT-A04) ----

  # RT-A01: /proc/pool/* output falsification.
  # Per spec/RUNTIME_INTEGRITY.md §2.3, the existing mitigation is "None":
  # procfs output is trusted without independent verification. This scenario
  # asserts that the gap is documented and tracked (out-of-band verification
  # channel is the planned mitigation), not that journal hashing (which
  # addresses RT-A02) covers RT-A01.
  @runtime-integrity @audit
  Scenario: RT-A01 - Procfs falsification gap is documented
    Given the POOL runtime integrity specification
    When the RT-A01 failure mode is analyzed
    Then the spec should document that procfs output is trusted without independent verification
    And the spec should document the lack of an out-of-band verification channel as a gap

  @runtime-integrity @audit
  Scenario: RT-A02 - Journal chain forgery is mitigated by Merkle chaining
    Given the POOL journal source code
    When the journal add function is analyzed
    Then each entry should be hashed with SHA256
    And the hash should cover timestamp and change_type and detail
    And the previous entry hash should be included in SHA256 input
    And the journal should use a circular buffer with version tracking

  @runtime-integrity @audit
  Scenario: RT-A03 - Self-test failure must prevent all crypto operations
    Given the POOL crypto source code
    When the self-test failure path is analyzed
    Then self-test failure should return EACCES
    And pool_crypto_init should propagate the failure to module init
    And no crypto operations should proceed after self-test failure

  @runtime-integrity @audit
  Scenario: RT-A04 - Telemetry must be verifiable by peer
    Given the POOL telemetry source code
    When the heartbeat mechanism is analyzed
    Then heartbeat packets should carry timestamps
    And both peers should independently compute RTT from heartbeat round-trip

  # ---- Category 4: Userspace & Adoption Tool Tampering (RT-U01 through RT-U05) ----

  @runtime-integrity @userspace
  Scenario: RT-U01 - ioctl must require module reference before execution
    Given the POOL main source code
    When the ioctl protection is analyzed
    Then try_module_get should be called before ioctl processing
    And module_put should be called on all ioctl exit paths
    And ioctl during module unload should fail with ENODEV

  @runtime-integrity @userspace
  Scenario: RT-U02 - Bridge re-encryption gap must be documented
    Given the POOL security specification
    When the bridge security documentation is analyzed
    Then the bridge plaintext transit risk should be documented
    And the bridge must be designated as a trusted hardened node

  # RT-U03: Shim library interception (libpool_shim.so redirection).
  # Per spec/RUNTIME_INTEGRITY.md §2.4, the shim attests itself at load via
  # dladdr self-hash and aborts on pinned-hash mismatch.
  @runtime-integrity @userspace
  Scenario: RT-U03 - Shim attests itself at load time
    Given the POOL shim source code
    When the shim initialization is analyzed
    Then the shim should hash its own shared object via dladdr
    And a shim hash mismatch should abort the host process

  # RT-U04: Vault path validation bypass.
  # Per spec/RUNTIME_INTEGRITY.md §2.4, path traversal rejection is implemented
  # but the validation code itself can be bypassed by overlay.
  @runtime-integrity @userspace
  Scenario: RT-U04 - Vault must reject path traversal attempts
    Given the POOL vault source code
    When the path validation logic is analyzed
    Then dot-dot-slash sequences should be detected and rejected
    And path length should be validated against VAULT_MAX_PATH

  # RT-U05: Relay generosity score manipulation.
  # Per spec/RUNTIME_INTEGRITY.md §2.4, generosity scores are computed locally
  # from observed bandwidth counters; both counters and computation can be overlaid.
  @runtime-integrity @userspace
  Scenario: RT-U05 - Relay generosity score computation is documented with overlay limit
    Given the POOL relay source code
    When the generosity score computation is analyzed
    Then generosity score computation should be serialized
    And the spec should document that relay counters and computation can be overlaid

  # ---- Category 2.5: Architecture Drift (RT-X01) ----
  # RT-X01: silent inward-dependency bypass of the crypto suite.
  # Derived from Chinese software-architecture research (jos_5749 SAMM
  # typed-architecture modelling). The mitigation is a typed architecture
  # model (docs/architecture/model.toml) plus a CI linter
  # (scripts/check-architecture.sh) that rejects outward or layer-skipping
  # includes.
  @runtime-integrity @architecture
  Scenario: RT-X01 - Typed architecture model declares five layers
    Given the POOL architecture model
    When the layer declarations are analyzed
    Then the model should declare the interface layer
    And the model should declare the container layer
    And the model should declare the component layer
    And the model should declare the framework layer
    And the model should declare the frame layer
    And the model should order layers interface greater than container greater than component greater than framework greater than frame

  @runtime-integrity @architecture
  Scenario: RT-X01 - Architecture drift linter is present and executable
    Given the POOL architecture drift linter
    When the linter is analyzed
    Then the linter should reference the architecture model
    And the linter should enforce outward dependency rejection
    And the linter should exit non-zero on drift

  # Requirements traceability matrix (jos_5749 SAMM). Verifies that every
  # tenet and every failure mode documented in spec/RUNTIME_INTEGRITY.md
  # has a corresponding row in docs/architecture/traceability.md.
  @runtime-integrity @architecture
  Scenario: RT-X01 - Traceability matrix covers all tenets and failure modes
    Given the POOL requirements traceability matrix
    When the matrix coverage is analyzed
    Then the matrix should cover Tenet T1
    And the matrix should cover Tenet T2
    And the matrix should cover Tenet T3
    And the matrix should cover Tenet T4
    And the matrix should cover Tenet T5
    And the matrix should cover Tenet T6
    And the matrix should cover Tenet T7
    And the matrix should cover Tenet T8
    And the matrix should cover failure mode RT-C01
    And the matrix should cover failure mode RT-C02
    And the matrix should cover failure mode RT-C03
    And the matrix should cover failure mode RT-C04
    And the matrix should cover failure mode RT-C05
    And the matrix should cover failure mode RT-C06
    And the matrix should cover failure mode RT-S01
    And the matrix should cover failure mode RT-S02
    And the matrix should cover failure mode RT-S03
    And the matrix should cover failure mode RT-S04
    And the matrix should cover failure mode RT-S05
    And the matrix should cover failure mode RT-A01
    And the matrix should cover failure mode RT-A02
    And the matrix should cover failure mode RT-A03
    And the matrix should cover failure mode RT-A04
    And the matrix should cover failure mode RT-U01
    And the matrix should cover failure mode RT-U02
    And the matrix should cover failure mode RT-U03
    And the matrix should cover failure mode RT-U04
    And the matrix should cover failure mode RT-U05
    And the matrix should cover failure mode RT-X01

  # Additional userspace hardening not tied to a specific RT-U failure mode.
  @runtime-integrity @userspace
  Scenario: Module shutdown must close sessions before workqueue flush
    Given the POOL main source code
    When the module exit sequence is analyzed
    Then all sessions should be closed before workqueue flush
    And no flushed work should reference freed session data

  # ---- Category 5: Design Tenet Verification ----

  @runtime-integrity @tenet
  Scenario: T1 - Continuous Runtime Attestation is specified
    Given the POOL runtime integrity specification
    When Tenet T1 is analyzed
    Then periodic text section checksumming should be required
    And self-test re-execution should be required
    And external attestation hook should be required

  @runtime-integrity @tenet
  Scenario: T2 - Behavioral Verification is specified
    Given the POOL runtime integrity specification
    When Tenet T2 is analyzed
    Then crypto output spot-checks should be required
    And peer-side behavioral verification should be required

  @runtime-integrity @tenet
  Scenario: T3 - Hardware Root of Trust is specified
    Given the POOL runtime integrity specification
    When Tenet T3 is analyzed
    Then TPM-based module attestation should be required
    And out-of-band attestation channel should be required

  @runtime-integrity @tenet
  Scenario: T4 - Replicated Execution is specified
    Given the POOL runtime integrity specification
    When Tenet T4 is analyzed
    Then cross-peer HMAC verification should be required
    And session state consistency checks should be required

  @runtime-integrity @tenet
  Scenario: T5 - Cryptographic Execution Proofs is specified
    Given the POOL runtime integrity specification
    When Tenet T5 is analyzed
    Then journal chain integrity via Merkle chain should be required
    And key derivation verification should be required

  @runtime-integrity @tenet
  Scenario: T6 - Self-Verifying Code is specified
    Given the POOL runtime integrity specification
    When Tenet T6 is analyzed
    Then function-level checksums should be required
    And stack canary enablement should be required
    And control flow integrity should be required

  @runtime-integrity @tenet
  Scenario: T7 - Append-Only External Audit Logs is specified
    Given the POOL runtime integrity specification
    When Tenet T7 is analyzed
    Then remote journal replication should be required
    And tamper-evident Merkle chain should be required
    And out-of-band telemetry export should be required

  @runtime-integrity @tenet
  Scenario: T8 - Assume Compromise is specified
    Given the POOL runtime integrity specification
    When Tenet T8 is analyzed
    Then redundant verification paths should be required
    And fail-open alerting should be required
    And graceful degradation should be required
    And recovery without trust in compromised system should be required

  # ---- Implementation Verification Scenarios ----

  @runtime-integrity @implementation
  Scenario: P0-1 - Journal entries use hash chaining
    Given the POOL journal source code
    When the hash computation is analyzed
    Then the previous entry hash should be included in SHA256 input
    And the first entry should use a zero-initialized previous hash

  @runtime-integrity @implementation
  Scenario: P0-2 - Runtime self-tests execute periodically
    Given the POOL telemetry source code
    When the heartbeat thread is analyzed
    Then pool_crypto_runtime_selftest should be called periodically
    And pool_crypto_spot_check should be called periodically
    And integrity_compromised should be set on failure

  @runtime-integrity @implementation
  Scenario: P0-3 - Compiler security flags are enabled
    Given the POOL build configuration
    When the compiler flags are analyzed
    Then fstack-protector-strong should be enabled
    And Wformat-security should be enabled

  @runtime-integrity @implementation
  Scenario: P1-1 - Module text section is checksummed
    Given the POOL main source code
    When the module initialization is analyzed
    Then text_crc32 should be computed at init via CRC32
    And the text section CRC should be re-verified in heartbeat

  @runtime-integrity @implementation
  Scenario: P1-2 - Shadow sequence counter detects divergence
    Given the POOL network source code
    When the send path is analyzed
    Then shadow_local_seq should be incremented independently
    And shadow and primary sequence counters should be compared
    And divergence should set integrity_compromised

  @runtime-integrity @implementation
  Scenario: P1-3 - Integrity alert mechanism is operational
    Given the POOL sysinfo source code
    When the procfs entries are analyzed
    Then proc_pool_integrity should report integrity status
    And proc_pool_attestation should report text CRC32
    And session allocation should refuse when integrity is compromised

  @runtime-integrity @implementation
  Scenario: P1-4 - Heartbeat includes state digest
    Given the POOL protocol definitions
    When the telemetry structure is analyzed
    Then state_digest field should exist in pool_telemetry
    And state_digest should be CRC32 of session state

  @runtime-integrity @implementation
  Scenario: P2-1 - The peer checks this node's crypto on every packet
    # v5 has no INTEGRITY challenge: answering it under the session key
    # proved what every authenticated packet proves, and the answer reused
    # the packet's own AEAD nonce. The peer opens every packet instead.
    Given the POOL session source code
    When the packet dispatch is analyzed
    Then no packet type should be assigned 0xC, the INTEGRITY challenge v5 removed
    And every session packet should open under the sender's traffic key before it is dispatched
    And a TCP packet that does not open should end the session
    And an IP 253 datagram that does not open should be counted as BAD-AUTH and dropped

  # ---- P3: formerly out-of-scope gaps (RT-C06, T3 hardware, T7 external, RT-U01/U02/U03) ----

  @runtime-integrity @implementation
  Scenario: P3-1 - RNG output passes continuous health tests
    Given the POOL crypto source code
    When the RNG wrapper is analyzed
    Then pool_crypto_rng should run a repetition count test
    And pool_crypto_rng should run an adaptive proportion test
    And RNG health failure should set integrity_compromised
    And key generation should draw randomness through pool_crypto_rng

  @runtime-integrity @implementation
  Scenario: P3-2 - Hardware TPM PCR forwarding when available
    Given the POOL TPM source code
    When the PCR extension path is analyzed
    Then measurements should be forwarded to the hardware TPM when present
    And the software PCR should remain the fallback without hardware

  @runtime-integrity @implementation
  Scenario: P3-3 - Journal chain head is published externally
    Given the POOL telemetry source code
    When the heartbeat thread is analyzed
    Then the journal chain head should be logged to syslog periodically
    And the journal chain head should be carried in heartbeat telemetry

  @runtime-integrity @implementation
  Scenario: P3-4 - Peer journal head is replicated
    Given the POOL session source code
    When the heartbeat handler is analyzed
    Then the peer journal head should be stored on heartbeat receipt
    And the peer journal head should be exposed via the attestation procfs

  @runtime-integrity @implementation
  Scenario: P3-5 - Userspace tools verify their own integrity
    Given the POOL integrity header
    When the self-check implementation is analyzed
    Then the self-check should hash the tool's own executable with SHA-256
    And LD_PRELOAD should be detected and reported
    And a pinned hash mismatch should refuse to run
    And poolctl, poold and pool_bridge should call the self-check at startup

  @runtime-integrity @implementation
  Scenario: P3-6 - Shim attests itself at load time
    Given the POOL shim source code
    When the shim initialization is analyzed
    Then the shim should hash its own shared object via dladdr
    And a shim hash mismatch should abort the host process

  @runtime-integrity @implementation
  Scenario: P3-7 - Kernel module stack protector is config-gated
    Given the POOL build configuration
    When the compiler flags are analyzed
    Then fstack-protector-strong should be enabled
    And the Kbuild stack protector should be gated on the kernel config
