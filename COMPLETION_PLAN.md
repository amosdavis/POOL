# POOL Completion Plan — What's Needed Before Ubiquitous Deployment

## Problem Statement

POOL (Protected Orchestrated Overlay Link) is a secure transport protocol implemented as a Linux kernel module. The core protocol is **working** — 500 MB encrypted transfers have been tested between two QEMU VMs. However, for POOL to be deployed "everywhere" (across organizations, operating systems, and use cases), several gaps must be addressed across the kernel module, adoption tools, cross-platform support, testing, and operational readiness.

## Current State Summary

| Component | Status | Completeness |
|-----------|--------|-------------|
| Kernel module (pool.ko) | ✅ Working | ~98% — all protocol features implemented |
| Userspace tools (poolctl, poold, pool_test) | ✅ Working | 100% |
| Shim (libpool_shim.so) | ✅ Implemented | 100% code, 100% test coverage |
| Bridge (pool_bridge, pool_migrate) | ✅ Implemented | 100% code, 100% test coverage |
| Vault (pool_vault) | ✅ Implemented | 100% code, 100% test coverage |
| Relay (pool_relay) | ✅ Implemented | 100% code, 100% test coverage |
| Windows service | ✅ Implemented | Platform layer + service + BDD tests |
| macOS/BSD daemon | ✅ Implemented | Platform layer + daemon + launchd + BDD tests |
| Common (cross-platform) | ✅ Implemented | pool_proto.h, pool_platform.h, pool_state.h |
| Tools (additional) | ✅ Implemented | Prometheus exporter, install script |
| BDD tests | ✅ Complete | All step defs implemented across 8 feature files |
| Specs/docs | ✅ Complete | 5 specs, README, man pages, completion plan |

**Note (audit reconciliation):** some rows below have since been annotated
in place where a claim stopped being true — §5.1 (post-quantum, downgraded
to ⚠️ PARTIAL: `pool_pqc.c` is compiled in and called by nothing) and
§9.4 (downgraded), plus notes under §6.8 and §8.1 and a qualifier on §9.2.
The table above is left as written.

**§5.1's downgrade has since been reversed.** `pool_pqc.c` is no longer
called by nothing. PR #18 wired ML-KEM-768 into the handshake, and the four
call sites are `pool_pqc_responder_ready()` (`linux/pool_main.c:103`),
`pool_pqc_keygen()` (`linux/pool_main.c:708`), `pool_pqc_decaps()`
(`linux/pool_session.c:1582`) and `pool_pqc_encaps()`
(`linux/pool_session.c:2109`). §5.1 reads ✅ DONE again, and Priority Order
row 19 has been put back to match. Since wire version 5 there are three:
`pool_pqc_responder_ready()` lost its caller when the connect ioctl stopped
taking a post-quantum version, and was removed (§5.1).

Two cells in the table above are also stale on their own terms, recorded
here rather than by editing the row:

- **"Specs/docs — 5 specs"**: `spec/` now holds seven (`BEHAVIORAL_NUMBERS.md`
  and `STALLED_PROTOCOLS.md` were added after the row was written).
- **"BDD tests — All step defs implemented across 8 feature files"**:
  `tests/features/` now holds fourteen, and three of them are new since —
  `behavioral_number.feature`, `extension.feature` and `windows.feature`.
  `extension.feature` has since gone with the browser extension, leaving
  fourteen.

Four more rows overclaimed when they were written, recorded here for the same
reason:

- **"100% code, 100% test coverage"** (shim, bridge, vault, relay): nothing
  measures coverage, and the code was not complete. The vault had no
  authorization (it served every node session) and is not storage
  encryption; the vault and relay daemons drove the session ioctls wrongly;
  the relay had no FORWARD builder; the shim needed CAP_NET_ADMIN (it now
  needs only access to `/dev/pool`, group `pool` — the ioctls it issues are
  not in the admin-only set; a listener below port 1024 still needs
  `CAP_NET_BIND_SERVICE`, as `bind()` does). The vault
  is now a deny-by-default file transfer between named peers, and the relay a
  hop-by-hop relay with a reciprocity ledger (`spec/OPERATORS.md`).
- **"Kernel module — all protocol features implemented"**: IP protocol 253
  could not set up a session (the handshake ran over TCP only), and nothing
  read which peer a session had authenticated. Wire version 5 runs the whole
  protocol on IP 253 with its own reliable delivery, and TCP is the migration
  path (`spec/PROTOCOL.md` §1).
- **"macOS/BSD daemon — Implemented"**: the macOS tree has a platform layer
  and a daemon but no POOL engine; it does not speak POOL.

## Completion Plan

### Area 1: Kernel Module Gaps

These are features the spec promises but the code doesn't implement yet.

#### 1.1 Fragment Reassembly (receive side) — ✅ DONE
- Implemented `pool_data_handle_fragment()` in `pool_data.c`
- RX thread dispatches fragments through reassembly
- Fixed bug: fragment cleanup only freed 4/16 slots

#### 1.2 MTU Discovery — ✅ DONE
- Implemented `pool_mtu.c` with DISCOVER packet (type 0xA)
- Binary search between POOL_MIN_MTU and POOL_DEFAULT_MTU
- Auto re-probe every 60 seconds
- Data send now uses dynamic MTU from `pool_mtu_effective()`

#### 1.3 Atomic Configuration & Rollback — ✅ DONE
- Implemented `pool_config.c` with CONFIG (0x8) and ROLLBACK (0x9) handlers
- Versioned config with automatic rollback on deadline expiry
- CONFIG/ROLLBACK dispatch added to RX thread
- Config deadline checking in maintenance loop

#### 1.4 Loss Rate Telemetry — ✅ DONE
- Added sequence gap detection in `pool_net.c` receive path
- `pool_telemetry_record_recv()` now computes loss_rate_ppm
- Added `expected_remote_seq` and `packets_lost` to session struct

#### 1.5 IP Protocol 253 Support — ✅ DONE
- Created `pool_net_raw.c`: Raw IP protocol 253 transport
- Dual transport: TCP overlay + raw IP (configurable: tcp/raw/auto)
- Session struct carries transport mode field
- Auto mode tries raw first, falls back to TCP
- POOL_IP_PROTO=253 constant added to pool.h and pool_proto.h

### Area 2: Test Infrastructure Completion

#### 2.1 Kernel Module Test Steps — ✅ DONE
- Implemented all remaining stubs (fragment timeout, dead peer, loss telemetry)
- Added fragment reassembly scenario and loss rate telemetry scenario

#### 2.2 Bridge Test Steps — ✅ DONE
- Implemented `exactlyBridgeThreadsAreCreated()` (reads /proc/pid/task)
- Implemented `noDuplicateBridgesExist()` (process health check)
- Implemented `noFileDescriptorsAreLeaked()` (reads /proc/pid/fd)

#### 2.3 Shim Test Steps — ✅ DONE
- Complete rewrite: all 25+ stubs replaced with real implementations

#### 2.4 Missing Test Suites — ✅ DONE
- Created `vault.feature` (6 scenarios) + `vault_steps.go`
- Created `relay.feature` (7 scenarios) + `relay_steps.go`
- Registered InitializeVaultScenario and InitializeRelayScenario
- Added test-vault and test-relay Makefile targets

### Area 3: Cross-Platform Support

#### 3.1 Windows Driver — ✅ DONE
- Created `windows/pool_win_platform.c`: BCrypt crypto, Winsock2 networking, Windows threads
- Created `windows/pool_win_service.c`: Windows service with named pipe control interface
- Service install/uninstall/console modes
- BCrypt-based crypto: ChaCha20-Poly1305, X25519, HMAC-SHA256, HKDF
- BDD tests: `windows.feature` + `windows_steps.go`

#### 3.2 macOS/BSD Support — ✅ DONE
- Created `macos/pool_darwin_platform.c`: CommonCrypto (macOS) + OpenSSL (BSD) backends
- Created `macos/pool_darwin_daemon.c`: Unix domain socket daemon
- Created `macos/com.pool.protocol.plist`: launchd integration
- Supports macOS, FreeBSD, OpenBSD, NetBSD, DragonFly BSD
- BDD tests: `macos_bsd.feature` + `darwin_steps.go`

#### 3.3 Common Cross-Platform Code — ✅ DONE
- Created `pool_proto.h`: All protocol constants, packet formats, wire structures
- Created `pool_platform.h`: Platform abstraction layer (crypto, networking, memory, threading)
- Created `pool_state.h`: Session state machine (transitions, packet validation)

### Area 4: Operational Readiness

#### 4.1 Packaging & Distribution — ✅ DONE
- Created systemd units: pool-module.service, poold.service, pool-relay.service, pool-bridge.service, pool-exporter.service
- Created DKMS configuration (dkms.conf)
- Created install.sh script with --dkms, --systemd, --all options

#### 4.2 Configuration Management — ✅ DONE (via config-rollback)

#### 4.3 Monitoring & Alerting Integration — ✅ DONE
- Created `pool_exporter.py`: Prometheus exporter reading /proc/pool/sessions and /proc/pool/telemetry
- Exposes per-session and aggregate metrics on :9258/metrics
- Health check endpoint on /health
- **Note (S10):** the exporter parses `/proc/pool/sessions` *positionally* —
  `SESSION_COLUMNS` is the single table of column names, zipped against the
  split fields, with an arity check that names a mismatch on stderr and skips
  the row — while the kernel prints
  `IDX PEER PORT STATE SENT RECV PKTS_SENT REKEYS` with values
  `bytes_sent bytes_recv packets_sent packets_since_rekey`
  (`linux/pool_sysinfo.c:195-208`). A column change in the kernel therefore
  silently mislabels rather than failing to parse. Two names already
  mislabel: `packets_recv` is fed `bytes_recv` because the file carries no
  received packet count, and `pool_session_rtt_microseconds` is
  emitted as a constant `0` because there is no per-session RTT column.
  `/proc/pool/telemetry` is coupled the same way and worse: the exporter
  looked for `key: value` lines (`parse_telemetry()`) while the kernel prints
  a positional header row for that file
  (`linux/pool_sysinfo.c:232-234`), so no telemetry value was ever parsed.
- **Since resolved (architecture reconciliation):** the exporter now parses
  `/proc/pool/telemetry` *positionally* against a `TELEMETRY_COLUMNS` table
  (`IDX RTT(us) JITTER(us) LOSS(ppm) THRU(Mbps) MTU UPTIME(s)`, one row per
  ESTABLISHED session), so RTT, jitter, loss, throughput, MTU and uptime are
  exported as per-session gauges; `pool_session_rtt_microseconds` carries the
  real per-session RTT instead of a constant `0`; and the mislabelled
  `packets_recv` series is gone (the kernel exposes received bytes, not a
  received-packet count — a byte counter under a packet name is worse than no
  series). `python3 tools/pool_exporter.py --self-test` pins both parsers to
  the kernel's exact formats and runs anywhere, with or without a Linux host.

#### 4.4 Security Hardening (Crypto Self-Tests) — ✅ DONE
- Added HMAC-SHA256 known-answer test (RFC 4231 Test Case 2)
- Added ChaCha20-Poly1305 AEAD round-trip self-test
- Module refuses to load if any self-test fails

#### 4.5 Documentation Gaps — ✅ DONE
- Created man pages: poolctl(8), poold(8), pool_bridge(8), pool_vault(8), pool_relay(8), pool_test(8)

### Area 5: Protocol Maturity

#### 5.1 Cipher Negotiation / Post-quantum — ✅ DONE (hybrid; X25519 still in the suite)
- Created `pool_pqc.c`: ML-KEM-768 (FIPS 203) software implementation
- Full keygen/encaps/decaps with NTT, Barrett/Montgomery reduction
- The two halves meet in the handshake key schedule, not in a combine step:
  `kem_pk` is hashed into `th0` and `kem_ss` joins `es‖ss‖ee‖se` in the
  `master` HKDF (`common/pool_hs2.c`). The earlier
  `HKDF(x25519_ss || mlkem_ss, "pool-hybrid-v2")` was deleted — it had no
  `th2` salt, so the KEM secret would have entered key material bound to
  nothing, and it derived the master secret a second time
- ~~Version negotiation: v1 = X25519-only, v2 = hybrid X25519 + ML-KEM-768~~
  — superseded by §7.3: there is no negotiation. At the time this was
  written `POOL_VERSION` was 4 and `POOL_VERSION_PQC` was **3**, not 2
  ("v2 handshake plus an ML-KEM-768 hybrid key exchange";
  `common/pool_proto.h:26-27`, `linux/pool.h:26-27`). Both numbers are
  history: wire version 5 has one `POOL_VERSION` (5) and no `POOL_VERSION_PQC`.
- `POOL_VERSION_PQC=2` constant added to pool.h and pool_proto.h — the
  constant's value has since changed to 3
- **Correction (audit L3-03/L3-04):** none of the seven `pool_pqc_*`
  functions has a call site anywhere in `linux/`, `bridge/` or `windows/`.
  `linux/Kbuild:8` compiles `pool_pqc.o` in, so the code ships as dead code.
  The "PQC is enabled" test passes vacuously: `postQuantumCryptoIsEnabled()`
  greps dmesg for "hybrid" and then reads a `/proc/pool/crypto` that the
  module never creates, returning nil when the read fails. Since resolved
  for wire version 5 (see the two bullets below): the three entry points
  have call sites, and the version accessors are gone.
  (`tests/steps/kernel_module_steps_linux.go:645-659`).
  `mlkem_gen_poly_uniform()` was fail-soft (`& 0x0FFF`, ~19% biased against
  q=3329) in a fail-hard module; it now returns `int`
  (`linux/pool_pqc.c:242`).
  - **Since resolved:** the three entry points now all have call sites —
    keygen at module load, encaps on the initiator, decaps on the
    responder — and `postQuantumCryptoIsEnabled()` reads
    `PQC (ML-KEM-768): ready|absent` from `/proc/pool/status` instead of
    grepping dmesg for a word the module never printed.
- **Correction (security report, 15 findings):** the arithmetic was not
  correct, and nothing could have shown it. A port of the C to Python
  recovered a matching shared secret in **0 of 25** round trips; the defects
  were a zeta table wrong at indices 121–127, a `basemul` that applied one
  twiddle across all 128 coefficient pairs, an inverse-NTT scale that was
  plain 128⁻¹ rather than R²/128, a `poly_tomsg` band that excluded 2496, a
  10-bit compress that let value 1024 spill into the next coefficient, a
  decapsulator with no implicit rejection, a matrix generator built on
  iterated SHA-256 rather than SampleNTT, and Encaps deriving neither its
  secret nor its coins from `G(m ‖ H(pk))`.
  - The arithmetic now lives in **`linux/pool_mlkem.c` / `.h`** as a pure FIPS
    203 core: no crypto API, no allocator, no RNG. Everything random arrives
    as `coins` on the entry point, which is what FIPS 203 permits (KeyGen 64
    bytes, Encaps 32, Decaps none).
  - **`linux/pool_pqc.c` is now the wrapper**: it draws the randomness, checks
    `pool_crypto_rng()`'s health result *before* any arithmetic runs, allocates
    one caller-owned workspace, and erases it on every exit path.
  - **`tests/unit/test_pqc.c`** diffs the core against PQClean's clean
    ml-kem-768 reference byte for byte (`tests/unit/mlkem768_golden.h`,
    3 vectors: pk, sk, ct, ss and the implicit-rejection secret), then checks
    round-trip over 64 keypairs, implicit rejection, public-key binding and
    workspace reuse. It also reaches two `static` internals the security
    report named by number — `pool_poly_tomsg()`'s acceptance band and
    `pool_zetas[]`'s construction — by **including** the core rather than
    linking it, the way `test_tko_verdict.c` does for `pool_takeover.c`.
    Wired into `make -C tests/unit check`.
  - The round-trip scenario in `tests/features/kernel_module.feature:192`
    now runs that test instead of four step bodies that returned nil.
- **Wiring (`POOL_VERSION_PQC` 3):** `pool_pqc_keygen` runs at module load and
  the keypair is held as the node's static KEM key; `pool_pqc_encaps` runs in
  the initiator's handshake and `pool_pqc_decaps` in the responder's. The
  CHALLENGE carries `kem_pk` at offset 220 and the RESPONSE carries `kem_ct`
  at offset 152, which widens every v3 handshake message by 1184/1088 bytes;
  a v3 client therefore opens its INITs at `POOL_HS_INIT_LEN + 1184` so the
  amplification bound (a CHALLENGE never exceeds its INIT) keeps v2's KEL
  budget. `POOL_IOC_CONNECT` and `pool_bridge --pool-version 3` select the
  version, and `/proc/pool/status` reports whether a KEM key is loaded. The
  Windows engine mirrors all of it over the same `common/pool_hs2.c` codec and
  the same `linux/pool_mlkem.c` core.
- **Wire version 5:** there is no separate post-quantum version any more.
  `POOL_VERSION` is 5, `POOL_VERSION_PQC` is gone, and ML-KEM-768 runs in
  every handshake; `pool_bridge --pool-version` accepts only 5. The four
  accessors (`pool_pqc_responder_ready`, `pool_pqc_enabled`,
  `pool_pqc_get_version`, `pool_pqc_check_version`) had no caller left and
  were removed; the three entry points remain.
#### 5.2 Multi-Channel Multiplexing API — ✅ DONE
- Added POOL_IOC_CHANNEL ioctl (command 8)
- Subscribe/Unsubscribe/List operations
- Per-session channel subscription bitmap (256 bits)

#### 5.3 Peer Discovery — ✅ DONE
- Created `pool_discover.c`: Three discovery mechanisms
  1. Multicast LAN discovery (239.253.0.1:9253)
  2. Peer exchange protocol (share known peers with sessions)
  3. Static peer list support
- Peer table with 256 entries, automatic expiry after 120s
- Background discovery thread with 30s announce interval
- DISCOVER packets with POOL_FLAG_TELEMETRY distinguish MTU probes from peer exchange

## Priority Order (for "use everywhere")

| # | Priority | Item | Status |
|---|----------|------|--------|
| 1 | **P0** | Fragment reassembly (1.1) | ✅ Done |
| 2 | **P0** | Complete shim tests (2.3) | ✅ Done |
| 3 | **P0** | Vault & relay BDD tests (2.4) | ✅ Done |
| 4 | **P1** | Complete kernel module tests (2.1) | ✅ Done |
| 5 | **P1** | Complete bridge tests (2.2) | ✅ Done |
| 6 | **P1** | Loss rate telemetry (1.4) | ✅ Done |
| 7 | **P1** | MTU discovery (1.2) | ✅ Done |
| 8 | **P1** | Systemd units & DKMS (4.1) | ✅ Done |
| 9 | **P1** | Cross-platform core library (3.3) | ✅ Done |
| 10 | **P2** | Config & rollback (1.3) | ✅ Done |
| 11 | **P2** | Monitoring integration (4.3) | ✅ Done |
| 12 | **P2** | Man pages & ops docs (4.5) | ✅ Done |
| 13 | **P2** | Crypto self-tests on load (4.4) | ✅ Done |
| 14 | **P2** | Multi-channel multiplexing API (5.2) | ✅ Done |
| 15 | **P0** | Windows driver/support (3.1) | ✅ Done |
| 16 | **P0** | macOS/BSD support (3.2) | ✅ Done |
| 17 | **P0** | IP proto 253 native (1.5) | ✅ Done |
| 18 | **P0** | Peer discovery (5.3) | ✅ Done |
| 19 | **P0** | Post-quantum crypto (5.1) | ✅ Done — wired into the handshake by PR #18; see 5.1 |

## Phase 6: Failure Mode Hardening

All 52 identified failure modes have been addressed across 8 implementation phases.
(The count has since moved: `tests/features/failure_modes.feature` now
carries 74 `Scenario:` blocks, and `spec/RUNTIME_INTEGRITY.md` carries 36
runtime-integrity modes across 7 families.)

### 6.1 Memory Safety (8 fixes) — ✅ DONE
- M01: Fragment reassembly buffer overflow bounds checking
- M02: Session table out-of-bounds index validation
- M03: Peer table overflow with LRU eviction
- M04: Telemetry counter overflow with rollover detection
- M05: Config payload size validation
- M06: Journal circular buffer overflow protection
- M07: MTU probe size bounds clamping
- M08: Discovery packet length validation

### 6.2 Cryptographic Failures (7 fixes) — ✅ DONE
- C01: ChaCha20-Poly1305 nonce reuse prevention (sequence-based + rekey)
- C02: X25519 weak key rejection (all-zero and low-order point checks)
- C03: HMAC verification timing attack mitigation (constant-time compare)
- C04: HKDF output length validation
- C05: Key rotation deadline enforcement
- C06: Self-test failure hard abort
- C07: Random number generation failure detection

### 6.3 Platform Crypto Failures (3 fixes) — ✅ DONE
- D01: macOS OpenSSL EVP-based ChaCha20-Poly1305 and X25519
- D02: BSD OpenSSL fallback for all crypto operations
- W01: Windows BCrypt ChaCha20-Poly1305 fail-hard (no AES-GCM fallback — violates POOL design tenet of fixed cipher suite)

### 6.4 Network Failures (7 fixes) — ✅ DONE
- N01: TCP connect timeout (10-second SO_SNDTIMEO)
- N02: Anti-replay window (64-packet sliding window) — **now a 64-bit
  bitmap**, so a duplicate *inside* the window is rejected and not only a
  packet below the floor (`pool_replay_check()`/`pool_replay_commit()`,
  `linux/pool_net.c:241-268`; `struct pool_replay_window`,
  `linux/pool_internal.h:114-120`). A bare range check
  (`remote_seq < expected && expected - remote_seq > 64`) admitted a
  duplicate again and again. The window is dropped on every key install
  because the sequence start is re-drawn from the CSPRNG (L1-02).
- N03: Half-open connection detection via keepalive
- N04: Listen socket cleanup on module unload
- N05: Raw IP socket permission check
- N06: Fragment timeout for incomplete reassembly
- N07: Multicast TTL scoping for discovery

### 6.5 Module Lifecycle (6 fixes) — ✅ DONE
- L01: Module unload with active sessions (forced teardown)
- L02: Double module load prevention (state checks)
- L03: Character device registration failure rollback
- L04: Proc filesystem entry cleanup
- L05: Kernel thread stop ordering
- L06: Workqueue flush before module exit

### 6.6 Session & Configuration (9 fixes) — ✅ DONE
- S01: Handshake timeout enforcement
- S02: Session state machine invalid transition rejection
- S03: Concurrent ioctl serialization
- S04: Config version mismatch detection
- S05: Rollback timer race condition prevention
- S06: Channel subscription bitmap overflow check
- S07: Peer exchange flooding rate limit
- S08: Discovery thread restart after failure
- S09: DKMS build failure recovery

### 6.7 Protocol Specification (5 fixes) — ✅ DONE
- Amended SECURITY.md §5 with fixed cipher suite policy
- Amended SECURITY.md §6.1 with v1 design philosophy (no negotiation)
- Amended SECURITY.md §7 with vulnerability disclosure process
- Amended SECURITY.md §8 with cipher agility roadmap for v2+
- Added PROTOCOL.md §9 wire format versioning rules

### 6.8 BDD Test Coverage (7 additions) — ✅ DONE
- 52 BDD scenarios in `tests/features/failure_modes.feature`
  (74 `Scenario:` blocks today)
- Step definitions in `tests/steps/failure_mode_steps.go`
- Coverage across all 8 failure categories
- **Note:** `.github/workflows/behavioural-tests.yml` now runs the suite —
  `go vet` (GOOS=linux and native) plus `go test ./...` from `tests/`, with
  `Strict: true` in `tests/steps/godog_test.go:24` so an undefined or
  pending step fails the run. It also builds and runs the C unit tests
  (`tests/unit/`, including `test_replay`, which asserts the N02 anti-replay
  bitmap on its semantics). This replaces an
  earlier state where nothing ran in CI.

## Phase 7: Design Tenet Enforcement

### 7.1 AES-GCM Cipher Fallback Removal — ✅ DONE
- Removed AES-256-GCM fallback from `windows/pool_win_platform.c` encrypt and decrypt functions
- POOL design mandates fixed cipher suite (ChaCha20-Poly1305) with no negotiation or fallback
- Windows platform now fails hard if ChaCha20-Poly1305 is unavailable via BCrypt
- Updated W01 BDD scenario to verify fail-hard behavior instead of fallback

### 7.2 X25519 SHA-256 Fallback Removal — ✅ DONE
- Removed insecure SHA-256-based ECDH fallback from `linux/pool_crypto.c` (both keygen and shared secret)
- The SHA-256 fallback had no CDH security — any eavesdropper who saw both public keys could compute the shared secret
- Both `pool_crypto_gen_keypair()` and `pool_crypto_ecdh()` now fail hard with `-ENOENT` if curve25519 KPP is unavailable
- Updated C02 BDD scenario to verify fail-hard behavior instead of fallback

### 7.3 PQC Version Negotiation Removal — ✅ DONE
- Replaced `pool_pqc_negotiate()` with `pool_pqc_check_version()` in `linux/pool_pqc.c`
- Old function silently downgraded v2→v1 when peer was v1, violating fixed-cipher-suite tenet
- New function refuses handshake with `-EPROTONOSUPPORT` if versions differ
- Cross-version traffic handled by `pool_bridge` per §6.2 of SECURITY.md
- **Note (audit L3-03):** the function is correct but was unreachable — no call
  site existed (§5.1). Its own header comment used to claim it "falls back
  to v1" while the body refuses; that comment is fixed, and the version it
  reports now comes from `POOL_VERSION_PQC` rather than a private literal
  equal to 2 (`linux/pool_pqc.c`). Cross-version traffic handled by
  `pool_bridge` per §6.2 of SECURITY.md.
- **Since resolved:** `pool_pqc_responder_ready()` is what `POOL_IOC_CONNECT`
  calls to decide whether a v3 connect is servable, so the check is reached.
  Since wire version 5 that accessor and its v3 decision are gone: the
  connect ioctl refuses any version but 5, and the handshake refuses a peer
  that does not run it (§5.1).
- **Note (security report):** the three failure-mode scenarios that cover it
  (C05/C06/C07 in `tests/features/failure_modes.feature:36-58`) were
  source-text greps over `pool_pqc.c` over a file whose arithmetic was wrong.
  They are still greps — the wrapper is the layer that owns allocation and
  RNG error handling — but they now also read `linux/pool_mlkem.c` for C05,
  and the arithmetic itself has `tests/unit/test_pqc.c` behind it (§5.1).
- **Wire version 5:** `pool_pqc_check_version()` and
  `pool_pqc_responder_ready()` are gone (§5.1). The version gates are
  `POOL_IOC_CONNECT`'s, which refuses any version but 5 with
  `-EPROTONOSUPPORT`, and the handshake's, which refuses one with
  VERSION_MISMATCH.

### 7.4 SECURITY.md §8 Cipher Agility Rewrite — ✅ DONE
- Rewrote §8 to eliminate cipher negotiation language that contradicted §6.1
- Removed AES-256-GCM cipher suite IDs (0x03, 0x04) that implied runtime cipher selection
- Replaced "Negotiation Rules" (§8.2) with "Version Compatibility" — nodes refuse mismatched versions
- Replaced "Emergency Cipher Rotation" (§8.3) with version-based migration per §6.2
- **Wire version 5:** SECURITY.md was rewritten for the version 5 suite. §8
  now follows §7 (Reserved Resources, formerly §6.5) instead of interrupting
  §5, and its suite table gives version 5 the documentation ID 0x03. That
  number is not the AES-256-GCM 0x03 removed above: like the rest of the
  table, it names a whole version's fixed suite, and nothing selects it at
  runtime.

## Phase 8: CI/CD Pipeline & Packaging

### 8.1 GitHub Actions Workflows — ✅ DONE

Four workflows covering all platforms:

| Workflow | File | Trigger | Status |
|----------|------|---------|--------|
| Kernel Module Build | `kernel-build.yml` | push/PR to linux/, common/ | ✅ Passing |
| Windows Build | `windows-build.yml` | push/PR + workflow_dispatch + v* tags | ✅ Passing |
| macOS Build | `macos-build.yml` | push/PR to macos/, common/, bridge/, vault/, relay/ + workflow_dispatch + v* tags | ✅ Passing |
| Debian Package & APT Repo | `debian-package.yml` | push/PR + workflow_dispatch + v* tags | ✅ Passing |

(The trigger column is as written when this table was made; the path filters
have since been widened — `windows-build.yml` now also watches `bridge/`,
`vault/`, `relay/`, several `linux/` files and the tools, and
`macos-build.yml` and `windows-build.yml` both fire on `v*` tags.)

- **Note:** there are now **seven** workflows — `attestation.yml`,
  `behavioural-tests.yml` and `tests.yml` were added since this
  table was written.
- **Note (RT-X01):** the architecture-drift linter now runs in CI —
  `kernel-build.yml` has an "Architecture layering check" step that invokes
  `scripts/check-architecture.sh`, and the script's own path is in that
  workflow's `paths:` filter. It exits 2 on linter misconfiguration as well
  as 1 on drift.

### 8.2 Debian Packaging — ✅ DONE
- `debian/` directory with 7 files (control, rules, changelog, copyright, compat, source/format, pool-tools.manpages)
- Two binary packages: `pool-dkms` (kernel module via DKMS) and `pool-tools` (all userspace binaries)
- dpkg-buildpackage produces .deb artifacts uploaded to GitHub Actions

(Note: `debian/pool-dkms.dkms`, `pool-dkms.install` and `pool-tools.install` have since
 been deleted — 7 files, not the 10 listed above. Nothing read the two `.install` files:
 `override_dh_install` is a no-op comment, and the DKMS config now lives only in
 `linux/packaging/dkms.conf`, which `debian/rules` stages into
 `usr/src/pool-<version>/` and hands to `dh_dkms -p pool-dkms -V $(DKMS_VERSION)`.)

### 8.3 Cross-Platform Build Fixes — ✅ DONE
- Kernel: `class_create()` API compat for kernel 6.4+, `sock_setsockopt` for removed `kernel_setsockopt`, `sockaddr_in6` include, `pool_net_set_keepalive` forward declaration, ML-KEM NTT zeta constants completion
- Windows: MinGW BCrypt constant stubs, `-municode` for `wmain` entry point, `winsock2.h` include ordering, `__thread` TLS syntax
- macOS: OpenSSL EVP includes in `__APPLE__` block, `errno.h` in pool_migrate.c, pkgbuild version extraction fix

### 8.4 APT Repository Publishing — ✅ DONE (on v* tag push)
- GitHub Pages on `gh-pages` branch
- `apt-ftparchive` for Packages/Release generation
- GPG-signed Release file (requires `GPG_PRIVATE_KEY` Actions secret)
- Install instructions auto-generated in index.html

### 8.5 Platform-Specific Packaging — ✅ DONE
- macOS: `.pkg` installer via `pkgbuild --identifier com.pool.protocol`
- Windows: `pool_service.exe` via MinGW cross-compilation
- Both attached to GitHub Release on v* tag push

## Phase 9: Runtime Integrity Failure Tenets

### 9.1 Threat Model Documentation — ✅ DONE
- Created `spec/RUNTIME_INTEGRITY.md`: formal failure tenets document
- Threat model: runtime binary modification and hardware overlay circuitry
- 20 POOL-specific failure modes across 4 categories:
  - Crypto Path Tampering (RT-C01 through RT-C06)
  - Session & State Tampering (RT-S01 through RT-S05)
  - Observability & Audit Tampering (RT-A01 through RT-A04)
  - Userspace & Adoption Tool Tampering (RT-U01 through RT-U05)
- Two later families were added and are not counted above:
  **RT-X01** (architecture drift, §2.5) and **RT-K01–RT-K09** (Windows
  kernel path, §2.6), so the document now carries 30 modes. The RT-K IDs
  were assigned by the reconciliation pass and are flagged provisional in
  the spec until `tests/` cites them.
- 8 binding design tenets (T1–T8):
  - T1: Continuous Runtime Attestation
  - T2: Behavioral Verification Over Binary Verification
  - T3: Hardware Root of Trust
  - T4: Replicated Execution with Consensus
  - T5: Cryptographic Execution Proofs
  - T6: Self-Verifying Code (Canaries)
  - T7: Append-Only External Audit Logs
  - T8: Assume Compromise, Design for Detection
- Mitigation matrix mapping all 20 failure modes to applicable tenets
  (now **31 rows** — `RT-C01` plus a Windows variant, `RT-A02` plus a
  Windows variant, `RT-X01`, and the nine `RT-K*` Windows modes were added
  in the reconciliation pass; each `RT-K*` row names a `pool_km_*` or
  `pool_win_*` artefact in its §2.6 entry. The implementation-priority
  table is 17 rows, seven of which are new.)
- Analysis of existing POOL mechanisms and their gaps under this threat model
- Implementation priority roadmap (P0–P3)

### 9.2 BDD Test Coverage — ✅ DONE (run in CI, but text-matching)
- Created `tests/features/runtime_integrity.feature` (47 scenarios; the
  figure was 28 when this was written)
- Created `tests/steps/runtime_integrity_steps.go` (step definitions)
- Coverage across all 4 failure categories and all 8 tenets
- Static analysis style tests verifying POOL code contains required mitigations
- **Note:** "static analysis style" is doing real work here — these 47
  scenarios grep source text rather than execute the module. They are run
  in CI by `.github/workflows/behavioural-tests.yml` (`go test ./...` from
  `tests/`, Strict), so "passes" means "the text is there". Three of the
  `failure_modes.feature` scenarios (C05/C06/C07, over `pool_pqc.c` and
  `pool_mlkem.c`) used to pass against code that nothing called (§5.1); the
  arithmetic they describe is the one part of that path with a behavioural
  test behind it (`tests/unit/test_pqc.c`).

### 9.3 Project Rules — ✅ DONE
- Created `.github/copilot-instructions.md` with runtime integrity tenets
- Ensures any future agent incorporates the tenets into design decisions

### 9.4 Mitigation Implementation (P0–P3) — ⚠️ PARTIAL
> Outstanding: `RT-K03`–`RT-K08` (six of the nine Windows modes, gaps
> throughout), `RT-T01` (nothing counts a plaintext downgrade) and `RT-T04`
> (`pool_tko_calls` is exported nowhere, so a hung `rmmod` is undiagnosable).
> `RT-X01` — the reason this heading used to cite — is closed: see below.
- P0-1: Journal Merkle chain linking (`pool_journal.c`)
- P0-2: Periodic crypto self-test re-execution every ~60s (`pool_crypto.c`, `pool_telemetry.c`)
- P0-3: Compiler security flags (`-fstack-protector-strong`, `-Wformat-security`)
  — present in `linux/Makefile:15` and gated in `linux/Kbuild:48-59` on
  `CONFIG_STACKPROTECTOR[_STRONG]`. Since this pass every Makefile uses
  `CFLAGS ?=` so `dpkg-buildflags` can supply its own set:
  `bridge/`, `relay/`, `shim/`, `vault/` and `macos/` carry the full set
  (`-Wextra` and `-Werror` included, `macos/Makefile:16-21` for the
  `_FORTIFY_SOURCE`-at-`-O0` guard); only `windows/` stops short, at
  `windows/Makefile:9` (`-Werror` behind `POOL_WERROR=1`, `:17-20`).
- P0-4: Crypto behavioral spot-check with known-answer vectors (`pool_crypto.c`)
- P1-1: Module `.text` CRC32 at init + heartbeat re-read; reports a change and refuses nothing, since the kernel patches module text itself (`pool_main.c`, `pool_telemetry.c`)
- P1-2: Shadow sequence counter with divergence detection (`pool_net.c`)
- P1-3: Integrity alert: `/proc/pool/integrity`, `/proc/pool/attestation`, session refusal (`pool_sysinfo.c`, `pool_session.c`)
- P1-4: Heartbeat state digest exchange via CRC32 (`pool_telemetry.c`, `pool_proto.h`)
- P2-1: The peer checks this node's crypto on every packet; version 4's `POOL_PKT_INTEGRITY` 0xC challenge proved nothing more and was removed in version 5 (`pool_net.c`)
- P2-2: Attestation procfs with text CRC32, pubkey, status (`pool_sysinfo.c`)
- P3-1: Added §9 Implementation Status to `RUNTIME_INTEGRITY.md`
- P3-2: Added BDD implementation-verification scenarios + step definitions
  (the `P0-1`…`P3-7` block, `tests/features/runtime_integrity.feature:328-441`;
  the figure was 9 when this was written)
- **Partly done:** of the nine `RT-K*` modes, §2.6 records **three** as
  having had their principal gap closed, and each still carries a residual
  gap it names:
  - **RT-K01** — the driver's unload quiesce: `unloading` first, then
    `open_count`/`irp_users` drained, then the device deleted, then WFP,
    sessions, WSK and crypto (`windows/driver/pool_km_main.c:308-336`).
    Residual: both waits are unbounded.
  - **RT-K02** (its *second* gap only) — the interception port list is
    configurable rather than a hardcoded `{9253}`, and the parse it runs is
    shared with `tests/unit/test_wfp_ports.c`, which builds and runs it.
    Closed by PR #20 (`4ebeccb`). Residual: the callout table is fixed at
    four entries and `wfp_unregister()`'s retry budget gives up silently.
  - **RT-K09** — the Windows RNG health count is per interval
    (`InterlockedExchange`) rather than per lifetime
    (`windows/pool_win_platform.c:296-305`). Residual: the latch is still
    permanent once a tick sees a failure, as on Linux.

  The other six (`RT-K03`–`RT-K08`) are gaps throughout.
  RT-X01's linter *is* wired in —
  `kernel-build.yml` runs `scripts/check-architecture.sh` — so that row is
  no longer outstanding.
- **Note (any-port):** POOL fronts any TCP port a userspace listener owns
  (`linux/pool_takeover.c`, built into `pool.ko` by `linux/Kbuild:8`,
  documented in `docs/linux-any-port.md`). RT-K* did not cover the takeover
  path — it names `pool.sys` and the user-mode engine only — so the
  takeover-specific failure modes are now written as their own family,
  **§2.7 "Takeover Path" (`RT-T01`–`RT-T06`)**, which cross-references the
  `TKO-*` ids `linux/pool_takeover.c` already carries in its comments rather
  than renaming them. BDD coverage is Category 9 of
  `tests/features/failure_modes.feature` (`@rtt`), including one scenario
  that **builds and runs** `tests/unit/test_tko_verdict.c` rather than
  grepping the file. Two of the six are recorded as outstanding rather than
  fixed and appear in §6's priority table: RT-T01 (nothing counts a
  downgrade) and RT-T04 (`pool_tko_calls`/`pool_tko_live` are exported
  nowhere, so a hung `rmmod` is undiagnosable from the module).
- **Note (L3-09):** every engine now derives **two** session keys.
  `"pool-seq-key"` was removed from the kernel and from the Windows driver
  (`windows/driver/pool_km_crypto.c:104-129`), because nothing read the
  third key and the sequence start comes from the CSPRNG. `spec/PROTOCOL.md`
  §4.5 and RT-C05's note record the change. The two stale assertions that
  contradicted this lived in `tests/features/extension.feature:38` and
  `tests/steps/extension_steps.go:277-289`, and are gone with the browser
  extension.
