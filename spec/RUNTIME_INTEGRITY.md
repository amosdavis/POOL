# POOL Runtime Integrity Failure Tenets

## Protected Orchestrated Overlay Link — Runtime Binary Modification Threat Model

**Scope:** All POOL components — kernel module (`pool.ko`), Windows kernel
driver (`pool.sys`), userspace tools
(`poolctl`, `poold`, `pool_test`), bridge (`pool_bridge`, `pool_migrate`),
shim (`libpool_shim.so`), vault (`pool_vault`), relay (`pool_relay`),
platform implementations (Windows, macOS/BSD), and the hardware they execute on.

**Classification:** Design-level threat model. This document defines binding
failure tenets that all future POOL development must satisfy.

---

## 1. Threat Model

### 1.1 Scenario

Technology has progressed to enable immediate modification of running binaries
on live systems. Compiled code no longer needs recompilation to change behavior.
Hardware itself can have "overlay" circuitry where bit flow is intercepted and
redirected, making binaries behave as if they were modified — even when the
on-disk binary remains unchanged.

This threat model encompasses:

- **Live binary patching:** Modification of executable code pages in memory
  after a process or kernel module is loaded.
- **Hardware overlay circuitry:** Physical or firmware-level interception of
  instruction fetch, data read/write, or bus signals, substituting different
  bit patterns at the circuit level.
- **Microcode/firmware modification:** Alteration of CPU microcode, NIC firmware,
  or other subsystem firmware to change computation semantics.
- **Memory bus interception:** Man-in-the-middle attacks on the memory bus,
  PCIe bus, or other interconnects to modify data in transit between CPU
  and memory.

### 1.2 Fundamental Assumption Violated

Modern computing assumes a static boundary between "the code" and "the
execution." POOL's entire security model depends on this assumption:

| POOL Guarantee | Assumption Required | Broken By |
|---------------|---------------------|-----------|
| Mandatory mutual authentication | X25519 ECDH executes correctly | Overlay on crypto path |
| Always-on encryption | ChaCha20-Poly1305 encrypts faithfully | Key/nonce exfiltration via overlay |
| Every packet authenticated | The AEAD tag (and the handshake's HMAC-SHA256 proofs) are computed and verified honestly | Verification overlaid to always pass |
| Cryptographic sequence numbers | A CSPRNG draws an unpredictable start | CSPRNG output predictable, or the counter overlaid |
| Crypto self-tests at load | Self-tests validate primitive correctness | Self-test results falsified |
| SHA256-chained audit journal | Journal entries are immutable once written | Journal chain forged |

### 1.3 Attacker Model

The attacker can:

1. Modify any binary in memory after it has been loaded and after any
   integrity checks have passed.
2. Intercept and modify hardware signals at the circuit level, including
   between CPU and memory, between CPU and network interface, and within
   the CPU execution pipeline.
3. Selectively target specific functions or code paths — the modification
   need not affect the entire binary.
4. Operate persistently — modifications survive across function calls and
   can be applied conditionally (e.g., only when a specific function is called).
5. Evade detection by modifying the detection mechanisms themselves (the
   "quis custodiet" problem).

The attacker cannot:

1. Violate the laws of physics (e.g., cannot intercept photons without
   detection in a quantum channel).
2. Compromise a physically air-gapped, tamper-evident verification coprocessor
   without physical access (Tenet T3).
3. Simultaneously compromise all N independent systems performing replicated
   execution, if they use different architectures and are in different
   physical locations (Tenet T4).
4. Forge a valid zero-knowledge proof of correct execution without actually
   performing the correct execution (Tenet T5).

---

## 2. POOL-Specific Failure Modes

Families RT-C*, RT-S*, RT-A* and RT-U* name a `linux/` or userspace file.
RT-X01 (§2.5) is about the source tree itself. RT-K* (§2.6) is the Windows
kernel path — `pool.sys` and the user-mode build of the same engine — which
the other families reach only obliquely, because `pool_km_session.c` shares
`common/pool_state.c`, `common/pool_credit.c` and `common/pool_integrity.h`
with Linux but owns the rest. RT-T* (§2.7) is the Linux *takeover* path —
`linux/pool_takeover.c`, POOL on any TCP port a userspace listener owns —
which is the one component in the repository whose per-connection decision is
made at runtime from the application's first read or write rather than from a
fixed port, a driver load, or a configuration value.

### 2.1 Crypto Path Tampering

**RT-C01: Kernel module binary modification after insmod**

- **Component:** `pool_crypto.c`, `pool_main.c`; on Windows,
  `windows/driver/pool_km_session.c` (`pool_km_text_hash`) — see RT-K07
- **Attack:** Modify `pool.ko` code pages in kernel memory after `insmod`
  completes and crypto self-tests pass.
- **Impact:** All crypto guarantees void. Self-tests passed at load time but
  the code that runs afterward is different.
- **Existing mitigation (partial):** `pool_crypto_selftest_hmac()`,
  `pool_crypto_selftest_hkdf()` (RFC 5869 TC1), `pool_crypto_selftest_aead()`
  and `pool_crypto_selftest_ed25519()` run at `pool_crypto_init()` during
  module load. Module refuses to load if tests fail. The same self-tests are
  re-run continuously by `pool_crypto_runtime_selftest()`, which the
  telemetry thread calls every 12 heartbeats (~60 s) alongside
  `pool_crypto_spot_check()`, so T1's "re-executable, not one-shot" is met.
  The heartbeat also re-reads the CRC32 of the module's `.text` and reports a
  change (`/proc/pool/integrity`, the journal, the kernel log) without
  refusing anything, for the reasons T1 gives. Whoever can write module text
  can write these checks too, so neither stands against this attack by
  itself: they catch a primitive that has broken, or a change made by
  someone who did not know they were there.
- **Gap:** The self-test *at load* still runs once. What re-runs is the
  check, not the load-time decision: a failure sets
  `integrity_compromised` and is reported in `/proc/pool/integrity`, but
  the module keeps serving.

**RT-C02: AEAD-tag / handshake-proof verification overlaid to always return success**

- **Component:** `pool_crypto.c` (`pool_crypto_open_packet()`, which opens
  every session packet's ChaCha20-Poly1305 tag; version 5 has no per-packet
  HMAC, the tag covers the header) and `pool_session.c` (the handshake's
  HMAC-SHA256 proof and confirmation, compared with `crypto_memneq()`). The
  packet path that calls the first is `pool_net.c` (`pool_net_open()`).
- **Attack:** Overlay the tag check, the branch that reads its result, or a
  handshake proof's `crypto_memneq()`, so that it always reports a match.
- **Impact:** Packet injection, session hijacking, and replay attacks become
  trivial — the exact attacks POOL was designed to prevent.
- **Existing mitigation (partial):** Tag and proof comparisons are
  constant-time (`crypto_memneq()`; the AEAD's own tag check runs inside the
  kernel's rfc7539 implementation). Anti-replay window (64 packets) per
  receiving key: `pool_replay_check()` / `pool_replay_commit()` in
  `linux/pool_crypto.c`, consulted before the AEAD and committed only once
  the packet opens. Each direction seals under its own key with its own nonce
  prefix (spec §4.2, §13.1), so the two directions never share a (key, nonce)
  pair, and a packet reflected back to its sender opens under neither of its
  receiving keys. Version 4 shared one key and one prefix between the
  directions; that is what version 5 replaced.
- **Gap:** Constant-time comparison protects against timing attacks but not
  against overlaying the comparison result itself.

**RT-C03: X25519 private key extraction during ECDH**

- **Component:** `pool_crypto.c` (`pool_crypto_gen_keypair()`,
  `pool_crypto_ecdh()`)
- **Attack:** Overlay on the ECDH computation path to copy the private key
  to an attacker-accessible memory location, or exfiltrate via a covert channel.
- **Impact:** All sessions using the compromised keypair are decryptable —
  past (if recorded), present, and future — because X25519 does not provide
  forward secrecy within a single keypair's lifetime.
- **Existing mitigation (partial):** Keypair regenerated per-node at module
  init (pool_main.c:653). Automatic rekeying after configurable packet count
  or hour (POOL_REKEY_PACKETS 2^28 / POOL_REKEY_SEC 3600; trigger at
  pool_telemetry.c:220).
- **Gap:** No protection against key exfiltration during computation.

**RT-C04: ChaCha20-Poly1305 key/nonce exfiltration**

- **Component:** `pool_crypto.c` (`pool_crypto_encrypt()`,
  `pool_crypto_decrypt()`)
- **Attack:** Overlay on the encrypt/decrypt path to leak the session key or
  nonce to an attacker via a side channel (e.g., encoding in packet timing,
  unused header bits, or a covert memory location).
- **Impact:** Confidentiality loss for all data encrypted under the leaked key.
  If the nonce is also leaked, decryption of captured ciphertext is trivial.
- **Existing mitigation (partial):** Nonce construction: a 4-byte prefix from
  each traffic key's own derivation and the 8-byte sequence number (spec §4.2,
  §13.1), with a separate key for each direction and each epoch. Automatic
  rekeying limits exposure window.
- **Gap:** Rekeying helps bound exposure but does not prevent exfiltration.

**RT-C05: HKDF output replacement with attacker-known values**

- **Component:** `pool_crypto.c` (`pool_crypto_hkdf()`)
- **Attack:** Overlay the HKDF function to return attacker-chosen key material
  instead of properly derived keys.
- **Impact:** All derived keys (each epoch's two traffic keys and the
  handshake's seal and proof keys) are known to the attacker. Encryption and
  authentication are both compromised.
- **Existing mitigation:** None. HKDF output is trusted without independent
  verification.
- **Gap:** No cross-verification of derived key material.
- **Note:** Each key epoch's chain secret is expanded under two labels,
  `"pool v5 i2r"` and `"pool v5 r2i"`: one traffic key and nonce prefix per
  direction (`pool_crypto_epoch_keys()`), and a rekey chains the secret under
  `"pool v5 rekey"` (spec §4.2, §4.4). The `"pool-seq-key"` expansion of
  earlier versions is gone: the sequence number comes from the CSPRNG (spec
  §4.5), nothing read the key, and it was never on the wire. The HKDF
  known-answer test (`pool_crypto_selftest_hkdf()`, RFC 5869 test case 1)
  runs at load and with the runtime self-tests.

**RT-C06: Random number generator compromise**

- **Component:** Kernel CSPRNG (`get_random_bytes()`), used in key generation,
  session start sequence numbers (`pool_crypto.c:989`), puzzle nonces, and
  session IDs. `pool_crypto_rng()` is the only door: every POOL draw in the
  module goes through it, so the health test covers all of them.
- **Attack:** Overlay the kernel's CSPRNG to produce predictable output.
- **Impact:** Key generation predictable (keys reconstructable by attacker),
  session IDs guessable (session hijacking), puzzle nonces predictable
  (DoS protection defeated).
- **Existing mitigation (partial):** All POOL randomness is drawn through
  `pool_crypto_rng()` (`pool_crypto.c:634`), which runs SP 800-90B-style
  continuous health tests (repetition count + adaptive proportion) on every
  output. A failure sets `integrity_compromised` (`pool_crypto.c:672`),
  returns `-EIO` and fails key generation closed
  (`pool_crypto.c:696-699`), and the running count is reported in
  `/proc/pool/attestation` as `RNG health failures:` (`pool_sysinfo.c:330`).
- **Gap:** Health tests catch stuck/grossly biased output, not a
  cryptographically backdoored generator that emits plausible-looking
  values. Full mitigation requires hardware entropy attestation (T3).

### 2.2 Session & State Tampering

**RT-S01: Session struct modification in kernel memory**

- **Component:** `pool_session.c` (`struct pool_session`)
- **Attack:** Directly modify the `pool_session` struct in kernel memory to
  change session_id, keys, peer address, or state.
- **Impact:** Session hijacking (change peer address), key substitution (replace
  keys with known values), state machine bypass (force state to ESTABLISHED).
- **Existing mitigation (partial):** Session access serialized by `sessions_lock`
  mutex. State machine in `common/pool_state.{h,c}` validates transitions.
  The state byte is also inside the heartbeat's T4 state digest, a CRC-32
  over `local_seq`, `remote_seq`, `packets_since_rekey` and `state`
  (`pool_telemetry.c:168-178`; the Windows engine computes the same
  function over the same four fields at
  `windows/driver/pool_km_session.c:595-611`, its CRC-32 helper at
  `:582-593`), computed identically by both
  ends and carried on the wire (`state_digest`, `common/pool_credit.c:275`,
  decoded at `:291`). Neither end *compares* the two digests and the decode
  keeps only the peer's own values, so no code path can see the two ends'
  views side by side — a human or the exporter cannot either, until that
  comparison exists.
- **Gap:** Mutex protects against concurrent kernel access but not against
  direct memory modification.

**RT-S02: Sequence number generation overlay**

- **Component:** `pool_session.c`, `pool_crypto.c`
- **Attack:** Overlay the sequence number increment or HKDF-derived sequence
  generation to produce predictable or repeated values.
- **Impact:** Replay attacks become possible. Anti-replay window ineffective
  if sequences are predictable. Nonce reuse if sequence feeds into nonce
  construction.
- **Existing mitigation (partial):** The session's first sequence number is
  drawn from the health-tested CSPRNG (pool_crypto.c:989), and the
  anti-replay window (64 packets) validates sequence ordering on receive.
- **Gap:** Anti-replay window trusts that the local sequence counter is honest.
- **Note:** The *receive* side is now backed by a bitmap
  (`struct pool_replay_window`, pool_internal.h:116-120; `pool_replay_check()`
  / `pool_replay_commit()` at pool_net.c:241-268), so a duplicate anywhere
  inside the window is rejected rather than only a sequence below the floor.
  The *transmit* counter is still the one this mode overlays:
  `pool_crypto_next_seq()` (pool_crypto.c:1223-1235) increments
  `cs->local_seq`, whose start `pool_crypto_derive_keys()` draws from the
  CSPRNG (pool_crypto.c:989). A second counter, `shadow_local_seq`, is
  incremented independently on every send and compared against the primary
  one; divergence raises `integrity_compromised` and a `pr_crit`
  (pool_net.c:128-135). It is resynced to the new start at each key install
  (pool_session.c:979, :1843), because derive_keys picks a fresh random start.

**RT-S03: Rekey mechanism suppression**

- **Component:** `pool_session.c`, `pool_crypto.c`
- **Attack:** Overlay the rekey threshold check to never trigger, or overlay
  the rekey packet handler to silently discard rekey requests.
- **Impact:** Session keys never rotate. If a key is compromised via any other
  means, the exposure window extends indefinitely instead of being bounded by
  the rekey interval.
- **Existing mitigation (partial):** Rekey triggers logged via rate-limited
  `pr_info` message. Telemetry tracks packets_since_rekey.
- **Gap:** Logging can also be overlaid. No independent verification that
  rekeying actually occurred.
- **Note:** `pool_session_install_keys()` sets `POOL_STATE_REKEYING`
  (pool_session.c:1848) and resets the receive window and shadow counter
  with the epoch it ends (:1843, :1846); `pool_session_rekey_settled()`
  (:1857-1862) clears it again on the first packet the peer sends under the
  new keys. So a suppressed rekey is now *observable* in
  `/proc/pool/sessions`, which reports the state name (`pool_sysinfo.c:152`,
  printed at `:165`) — a session that stays REKEYING never heard its peer.
  The state name comes from the `state_names[]` table at
  `linux/pool_sysinfo.c:151-152` and the column order is
  `IDX PEER PORT STATE SENT RECV PKTS_SENT REKEYS` (`:155-157`), so
  RT-S03's evidence is the *fourth* field.

**RT-S04: Puzzle difficulty check bypass**

- **Component:** `pool_session.c` (handshake proof-of-work verification)
- **Attack:** Overlay the puzzle difficulty verification to always accept,
  regardless of the solution provided.
- **Impact:** Proof-of-work DoS protection defeated. Attackers can flood a
  POOL node with connection attempts at zero computational cost (SYN flood
  equivalent).
- **Existing mitigation (partial):** Minimum puzzle difficulty of 16 bits
  (spec §13.8). The puzzle seed is an HMAC-SHA256 the server recomputes from
  the RESPONSE, and the solution is checked as SHA-256(seed || nonce) (spec §3).
- **Gap:** Verification code itself can be bypassed via overlay.

**RT-S05: State machine transition override**

- **Component:** `pool_session.c`, `common/pool_state.c`
  (`pool_state_transition()`)
- **Attack:** Overlay `pool_state_transition()` or `pool_state_valid_pkt()`
  to permit any transition, allowing the session to jump from IDLE directly
  to ESTABLISHED without completing the handshake.
- **Impact:** Authentication bypass. Sessions established without mutual
  authentication, without key exchange, without puzzle proof-of-work.
- **Existing mitigation (partial):** Valid packet matrix in
  `common/pool_state.c` (`pool_state_valid_pkt()`, lines 17-59). Explicit
  state checks at each handshake stage. The matrix has a full REKEYING
  case (`common/pool_state.c:38-52`), not a default-0 one: REKEYING admits
  every packet an established peer may send, because the rekey is a window
  in which traffic keeps flowing on the new keys. The state is also inside
  the heartbeat's T4 digest (`pool_telemetry.c:168-178`). The matrix is shared
  rather than reimplemented: both callers call `pool_state_valid_pkt()` itself
  — `linux/pool_session.c:396` and the Windows driver at
  `windows/driver/pool_km_session.c:2374` — so no engine can drift from the
  others.
- **Gap:** All checks are in software and can be overlaid.

### 2.3 Observability & Audit Tampering

**RT-A01: /proc/pool/* output falsification**

- **Component:** `pool_sysinfo.c`
- **Attack:** Overlay the procfs read handlers to report fabricated status,
  session counts, telemetry values, and journal entries.
- **Impact:** Operators see a healthy system while the module is compromised.
  Monitoring and alerting (e.g., Prometheus exporter reading /proc/pool/*)
  receive false data.
- **Existing mitigation:** None. Procfs output is trusted without independent
  verification.
- **Gap:** No out-of-band verification channel.

**RT-A02: Journal SHA256 chain forgery**

- **Component:** `pool_journal.c` (`pool_journal_add()`)
- **Attack:** Modify journal entries in the circular buffer, or overlay the
  SHA256 hash computation to produce hashes consistent with falsified data.
- **Impact:** Audit trail rewritten. Malicious state transitions hidden.
  Post-incident forensics based on the journal are unreliable.
- **Existing mitigation (partial):** Journal entries are Merkle-chained:
  each entry's SHA256 includes the prior entry's hash (pool_journal.c), and
  every entry extends the software PCR. The chain head is published to
  syslog every ~60s and replicated to peers in the heartbeat
  (`journal_head` field), so retroactive rewrites diverge from externally
  held commitments (T7). An entry the shash could not hash is stamped with
  the `0xA5` sentinel rather than left as 32 zero bytes, sets
  `journal_degraded`, and is reported as `DEGRADED` in `/proc/pool/journal`
  and `/proc/pool/attestation` and on the syslog line that publishes the
  head (pool_journal.c:100-116, pool_sysinfo.c:238-249 and :335-354,
  pool_telemetry.c:141-147), so a chain that stopped being hashed cannot be
  mistaken for one that agrees with its peers by default.
- **Gap:** An attacker who controls the node from the first entry onward
  can fabricate a self-consistent chain; only the external copies
  (peer replicas, remote syslog) expose the rewrite. The `DEGRADED` marker
  is itself written by the code being overlaid, and only Linux sets it:
  `pool_km_journal_add()` zeroes the hash on a SHA failure instead
  (windows/driver/pool_km_session.c:425, "as Linux").

**RT-A03: Crypto self-test result falsification**

- **Component:** `pool_crypto.c` (`pool_crypto_selftest_hmac()`,
  `pool_crypto_selftest_aead()`, `pool_crypto_selftest_ed25519()`)
- **Attack:** Overlay the self-test functions to always return 0 (success),
  or overlay the branch in `pool_crypto_init()` that checks the return value.
- **Impact:** Module loads even when crypto primitives are broken or overlaid.
  The self-test mechanism — POOL's first line of defense — is neutralized.
- **Existing mitigation:** Self-tests return `-EACCES` on failure, preventing
  module load. The same self-tests are re-run every 12 heartbeats (~60 s) by
  `pool_crypto_runtime_selftest()` (pool_telemetry.c, pool_crypto.c), which
  also runs `pool_crypto_spot_check()` against different vectors. Each
  failure sets `pool.integrity_compromised` rather than being swallowed, so
  falsifying the load-time result alone no longer hides a broken primitive
  for long. (The `.text` CRC32 re-read in the same heartbeat reports a
  change and refuses nothing: T1.)
- **Gap:** Self-tests are a single point of failure. If overlaid, no backup
  verification exists — the spot-check at least uses different vectors, but
  the runtime re-run is the same functions, so an overlay on them
  defeats both at once.

**RT-A04: Telemetry data manipulation**

- **Component:** `pool_telemetry.c`
- **Attack:** Overlay telemetry recording functions to report false RTT,
  jitter, throughput, and loss rate values.
- **Impact:** Anomaly detection systems (including the Prometheus exporter)
  are blinded. A degraded or compromised link appears healthy. Loss-based
  triggers (e.g., automatic failover) never fire.
- **Existing mitigation:** Heartbeat packets carry timestamps verified by
  both peers.
- **Gap:** If both peers' telemetry code is overlaid consistently, the
  falsification is undetectable from within the POOL network.

### 2.4 Userspace & Adoption Tool Tampering

**RT-U01: poolctl/poold binary replacement or overlay**

- **Component:** `poolctl.c`, `poold.c`
- **Attack:** Modify poolctl or poold binaries (on disk or in memory) to issue
  malicious ioctls to the kernel module — e.g., close all sessions, change
  configuration, or exfiltrate session keys via the char device interface.
- **Impact:** Full control over the POOL module from userspace. Attacker can
  terminate sessions, modify config, or extract sensitive data.
- **Existing mitigation (partial):** ioctl requires `/dev/pool` access
  (restricted by file permissions). Module reference counting prevents
  ioctl during unload. At startup both tools run
  `pool_integrity_selfcheck()` (`common/pool_integrity.h:456-547`): they
  hash their own binary, report the SHA-256 to stderr and syslog, refuse to
  run if it differs from the pin (`POOL_EXPECTED_SHA256` from the
  environment, else the sidecar digest file beside the executable), and
  warn (or refuse, under `POOL_STRICT_INTEGRITY=1`) when started under
  `LD_PRELOAD`.
  **The pin is wired, by a sidecar rather than a `-D`.** The header's earlier
  promise of a build-time `POOL_BUILTIN_EXPECTED_SHA256` is gone: the digest
  is the tool's own SHA-256, knowable only after the link and changed by the
  link itself (build path, timestamps, `-static-libgcc`), so a `-D` on the
  compile line could never have carried a digest any artifact of that build
  had. `scripts/stamp-pin.sh` writes `<binary>.sha256` in place instead, and
  five call sites run it — `debian/rules` `override_dh_auto_install`, and the
  `install:` target of `linux/`, `bridge/`, `relay/` and `vault/`'s Makefiles.
  Four tools also pass `argv[0]` so the sidecar is found by name
  (`linux/poolctl.c:832`, `bridge/pool_bridge.c:595`,
  `relay/pool_relay.c:701`, `vault/pool_vault.c:784`); the rest, including
  `poold`, rely on the header resolving the path from the OS
  (`pool_integrity_self_path`, `/proc/self/exe` or `GetModuleFileNameA`), so a
  stamped tool is pinned whatever its caller passes.
  Where neither a sidecar nor `POOL_EXPECTED_SHA256` exists the tool says so
  plainly — `pin=ABSENT` — rather than implying a verification that did not
  happen. A bare `make` in a fresh tree is therefore unpinned until something
  installs, which is the honest answer; `stamp-pin.sh --check` is the
  release-gate form, failing the build when a sidecar has drifted from the
  binary beside it. RT-U01's refusal branch is reachable wherever the
  sidecar ships, and is exercised by the packaged build.
- **Gap:** The self-check runs at startup; a binary overlaid *after* exec
  is not detected by this mechanism (kernel-side T1/T2 checks and the
  external syslog trail are the backstop).

**RT-U02: Bridge plaintext interception during re-encryption**

- **Component:** `pool_bridge.c`
- **Attack:** A bridge holds the plaintext of everything it carries:
  `tcp2pool` and `pool2tcp` pass it between a TCP connection and a POOL
  session. An overlay on the bridge process captures it there.
- **Impact:** Complete confidentiality loss for all traffic traversing the
  bridge; the POOL session protects only the path between the bridges.
- **Existing mitigation (partial):** SECURITY.md §6.2 notes that "the bridge
  must be a trusted, hardened node." `pool_bridge` now runs
  `pool_integrity_selfcheck()` at startup (self-hash attestation to syslog,
  a hard failure on a pin mismatch, and LD_PRELOAD detection) and is built
  with stack-protector/fortify hardening flags. It passes `argv[0]`
  (`bridge/pool_bridge.c:595`), so it is one of the four tools whose pin
  resolves from a sidecar — see RT-U01.
- **Gap:** Startup attestation does not protect the plaintext window
  against a runtime overlay; T4 multi-path bridging remains the full
  mitigation.

**RT-U03: Shim library interception**

- **Component:** `pool_shim.c` (`libpool_shim.so`)
- **Attack:** Modify the LD_PRELOAD shim to redirect application traffic
  (e.g., route curl or nginx traffic to an attacker-controlled destination
  instead of the intended POOL peer).
- **Impact:** Application traffic silently redirected. Users believe they
  are communicating over POOL when traffic is actually routed elsewhere.
- **Existing mitigation (partial):** The shim attests itself at load: it
  hashes its own shared object (located via `dladdr`), reports the SHA-256
  to stderr and syslog, and aborts the host process if the hash differs from
  its pin. The pin resolves from `POOL_SHIM_EXPECTED_SHA256`, else the
  `<libpool_shim.so>.sha256` sidecar written post-link beside the object by
  `scripts/stamp-pin.sh` — the same order the tools use, and `dladdr`'s path
  is both what is hashed and where the sidecar is looked for, so a relocated
  `.so` is pinned by whatever sits next to it. With neither present it says
  so plainly — `pin=ABSENT` — rather than let an unmeasured digest read as a
  verified attestation. The shim is LD_PRELOAD code itself and cannot forbid
  preloading; the other POOL tools do, via `pool_integrity_selfcheck()`,
  which warns on a non-empty `LD_PRELOAD` and refuses under
  `POOL_STRICT_INTEGRITY=1`
  (`common/pool_integrity.h:456-547`; `POOL_ALLOW_PRELOAD=1` acknowledges
  it at :483).
- **Gap:** LD_PRELOAD is inherently a modification of running behavior;
  a shim replaced together with its pinned hash cannot be caught locally —
  the syslog-replicated hash trail is the external evidence.

**RT-U04: Vault path validation bypass**

- **Component:** `pool_vault.c`
- **Attack:** Overlay the path traversal check in the vault server to always
  pass, allowing `../../etc/passwd` or similar path traversal.
- **Impact:** Arbitrary file access on the vault server filesystem.
- **Existing mitigation (partial):** `vault_path_is_safe()`
  (vault/pool_vault.c:62-107) rejects absolute paths (:70-72), `..`
  components (:74-90), embedded null bytes (:92-96) and, on Windows, `:`
  drive/ADS specifiers (:98-104) before any lookup; the call site is at
  :596 under a "U01" comment, and BDD scenario U01 verifies it. Oversized
  `path_len` is rejected at :582-584 under a "U02" comment. The tool also
  runs `pool_integrity_selfcheck()` at startup (vault/pool_vault.c:784) and
  is built with stack-protector/fortify flags (`vault/Makefile:6`).
- **Gap:** The validation code itself can be bypassed by overlay.

**RT-U05: Relay generosity score manipulation**

- **Component:** `pool_relay.c`
- **Attack:** Overlay the generosity score calculation to inflate the local
  node's score or deflate peer scores, gaining unfair routing priority.
- **Impact:** Free-riding on the relay network. The bandwidth reciprocity
  incentive model collapses.
- **Existing mitigation (partial):** Generosity scores are computed locally
  from observed bandwidth counters (`update_score()`, relay/pool_relay.c:152-161:
  `total_bytes_relayed / total_bytes_consumed`, with a 10.0 pure-contributor
  and 1.0 neutral floor). The counters persist to disk behind a magic, a
  version and a SHA-256 of the state they hold, and `load_state()` refuses
  the file unless all three agree
  (comment at relay/pool_relay.c:132-140, `RELAY_STATE_MAGIC` "POOLRST1" at
  :142, `load_state()` at :200-234) — so
  a rewritten or stale score file is rejected rather than silently trusted.
  The tool also runs `pool_integrity_selfcheck()` at startup
  (relay/pool_relay.c:701).
- **Gap:** Both the counters and the computation can be overlaid.

### 2.5 Architecture Drift

**RT-X01: Architecture drift — silent inward-dependency bypass of the crypto suite**

- **Component:** all POOL source (`common/`, `linux/`, `macos/`, `windows/`,
  `bridge/`, `shim/`, `relay/`, `vault/`)
- **Attack:** A future change introduces a dependency from an inner layer
  (e.g. `component`) to an outer layer (e.g. `interface`), or skips a layer
  without going through a declared Dependency-Inversion port. The classic
  realization is a component or platform adapter that grows a direct call
  into the userspace CLI surface or that re-implements a crypto primitive
  instead of routing through `pool_crypto.c` — quietly creating a second
  crypto path that bypasses the fixed cipher suite and the self-tests.
- **Impact:** Violates the Crypto Suite Policy (no negotiation, fail-hard)
  and Tenets T1/T2/T6 by opening a code path the continuous attestation,
  behavioral spot-checks, and function-level checksums do not cover. Once
  such a path exists, an attacker need only overlay the *original* path to
  force traffic onto the unmonitored duplicate.
- **Existing mitigation (partial):** The fixed cipher suite is documented in
  `.github/copilot-instructions.md` and `spec/PROTOCOL.md`, and the BDD
  suite asserts no negotiation. Nothing, however, mechanically prevents a
  new commit from adding an inward dependency that quietly establishes a
  parallel path.
- **Mitigation:** A SAMM-style typed architecture model
  (`docs/architecture/model.toml`) declares five layers —
  `interface > container > component > framework > frame` — and a CI linter
  (`scripts/check-architecture.sh`) rejects any outward or layer-skipping
  `#include` that is not a declared Dependency-Inversion port. The linter
  now runs in CI: `.github/workflows/kernel-build.yml` has an
  "Architecture layering check" step invoking it, and the script's own
  path is in that workflow's `paths:` filter, so a PR that changes only the
  linter re-runs it. It exits 2 on linter misconfiguration as well as 1 on
  drift, so an include the linter could not resolve fails the job too.
- **Gap:** The linter guards `#include` structure, not dynamic dispatch
  (function pointers set up at runtime). Runtime DI bypass remains covered
  by T6 (control flow integrity) and T8 (redundant verification paths).

> **Provenance:** RT-X01 and the typed architecture model are derived from
> Chinese software-architecture research (jos_5749 SAMM typed-architecture
> modelling) applied to POOL.

### 2.6 Windows Kernel Path (`pool.sys`)

> **IDs `RT-K01`–`RT-K09` are still provisional, but they are no longer
> unowned.** They were assigned by this document, and when they were, nothing
> outside it cited them. That has since changed: `tests/features/
> failure_modes.feature` carries eleven scenarios titled `RT-K01`–`RT-K09`
> (RT-K02 has three), `tests/features/phase1.feature:61` and
> `tests/steps/phase1_steps.go:906` cite RT-K05, and
> `windows/driver/pool_km_wfp.c:74,758,817` cites RT-K02 in the driver's own
> comments. The one clause of the old note that is still true is its narrow
> one: `tests/features/runtime_integrity.feature` covers `RT-X01` and none of
> these nine. A concurrent edit that numbers the same scenarios differently
> must still be reconciled here.

Every other family names a `linux/` or userspace file. The Windows kernel
driver is the largest single component in the repository —
`windows/driver/pool_km_session.c` is 3,454 lines and carries the whole POOL
v2 engine — and the rows above cover it only obliquely, because it shares
`common/pool_state.c`, `common/pool_credit.c` and `common/pool_integrity.h`
with Linux. What follows are the failure modes that are specific to
`pool.sys` and to `pool_service.exe`'s user-mode build of the same engine
(`-DPOOL_KM_USERMODE`, `windows/Makefile:34-41`).

**RT-K01: Driver lifecycle order — unload frees what an IRP still uses**

- **Component:** `pool_km_main.c` (`PoolDriverUnload`), every `pool_wsk_*`
  consumer
- **Attack:** Overlay or reorder the teardown so a device control dispatch
  already past the `unloading` check runs against freed pools.
- **Impact:** A dereference of a freed or NULLed socket in
  `pool_km_send → pool_wsk_send_all` on a path reachable from user mode with
  no privileges — the device SDDL is `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` and every
  client is local (pool_km_main.c:292-306).
- **Existing mitigation:** `unloading` is set first, then `open_count`
  (`\\.\POOL` handles) and `irp_users` (dispatches inside the engine) are
  spun to zero, then the symlink and device object are deleted, and only
  then WFP, sessions, WSK and crypto are torn down
  (pool_km_main.c:312-333). The IRP count falls *before* `IoCompleteRequest`
  so the completion cannot outlive the pools it uses.
- **Gap:** Both waits are unbounded. A client that never closes its handle
  stalls the unload for good, by the code's own admission (pool_km_main.c:302-305).

**RT-K02: WFP callout bypass or misclassification**

- **Component:** `pool_km_wfp.c` (ALE_FLOW_ESTABLISHED and STREAM callouts,
  four per IP version), `pool_km_flow.c`
- **Attack:** Overlay the stream classify function so a connection to a POOL
  port is classified without a flow context, or overlay the ALE callout so
  the reject path never fires.
- **Impact:** Application bytes leave in the clear while the driver still
  reports itself intercepting — the traffic looks like POOL from the peer's
  side and is not.
- **Existing mitigation (partial):** Fail closed. A connection with no flow
  context is dropped (`FWPS_STREAM_ACTION_DROP_CONNECTION`,
  pool_km_wfp.c:430) or rejected at the ALE callout
  (`POOL_WFP_REJECT`, pool_km_wfp.c:362) rather than passed through.
- **Gap:** The callout table is fixed at four entries
  (`POOL_WFP_NCALLOUTS`, pool_km_wfp.c:62) and `wfp_unregister()` retries at
  most 500 × 20 ms against `STATUS_DEVICE_BUSY` (pool_km_wfp.c:738-753); if
  the budget runs out the give-up is silent. `DriverEntry` also tolerates a
  failed WFP init and still returns `STATUS_SUCCESS`
  (pool_km_main.c:409-417), so interception can be simply absent.
- **Gap (closed):** Reachable by *configuration* rather than by an overlay.
  The filter matched only ports in `g_wfp.ports`, which was a single
  hardcoded `{9253}` settable only by `IOCTL_POOL_INTERCEPT` — and that ioctl
  had no caller outside `driver/`. A host whose site answers 80 was therefore
  invisible to the driver while the driver still reported itself intercepting,
  which is this failure mode's impact reached by the wrong route. The list is
  now read from `HKLM\System\CurrentControlSet\Services\POOLDriver\Parameters
  \Ports` at load (`wfp_read_ports`, pool_km_wfp.c:822-901), falling back to
  the default on a wrong type, an empty value, or every entry out of range.
  The parse itself is `pool_wfp_ports_parse` in `pool_wfp_ports.h`, one
  implementation shared with `tests/unit/test_wfp_ports.c`, which runs it:
  the loop it replaced spun forever on any element holding a comma, and a
  byte-identical copy of it in a print-only harness had proved nothing (T1:
  a self-test that is never re-executed is a comment). A configured list is
  journalled as `intercept: registry ports = …`, with the tail appended when
  the 16-port array could not hold it, so the journal carries the value that
  was read rather than the fact that one was (T5, T7). Preference, not
  filtering, is unchanged: a flow on an intercepted port that does not look
  like POOL still runs (`pool_km_flow.c:552`), so adding port 80 costs
  plain-TCP sites nothing.

**RT-K03: IRQL and non-paged-pool discipline violation**

- **Component:** `pool_km_internal.h` allocation helpers (`pool_km_alloc`,
  `pool_km_zalloc`, `pool_km_free`, `:249-266`), `pool_km_flow.c`, and
  `pool_km_rx_enqueue()` (`pool_km_session.c:137`) — the single place a
  received payload is charged against the per-session and engine limits
- **Attack:** Reach a blocking or paging call from `DISPATCH_LEVEL`, or grow
  a queue that the peer controls without a memory bound.
- **Impact:** A paging fault under a spin lock, or non-paged pool exhausted
  by a peer sending data nobody reads — the driver, unlike the module, has
  no swap to fall back on.
- **Existing mitigation:** Every allocation goes through
  `pool_km_alloc()`/`pool_km_zalloc()` on `NonPagedPoolNx`
  (pool_km_internal.h:249-266) and is bounded by *memory*, not count
  (`POOL_RX_SESS_MAX_BYTES` 4 MiB and `POOL_RX_MEM_MAX_BYTES` 32 MiB at
  pool_km_internal.h:79-80; `POOL_KM_FLOW_TX_MAX` 8 MiB and
  `POOL_KM_FLOW_MEM_MAX` 64 MiB at :759-760). Blocking
  work is confined to `PASSIVE_LEVEL` by the KMUTEX helpers
  (pool_km_internal.h:223-244); the ALE callout defers everything
  heavy to a `DelayedWorkQueue` item (pool_km_wfp.c:357).
- **Gap:** Nothing checks the IRQL at the call sites. A future call that is
  legal only at `PASSIVE_LEVEL` will fault rather than fail.

**RT-K04: Buffered IOCTL boundary — the copy the Linux path never makes**

- **Component:** `pool_ioctl.h`, `pool_km_main.c` (`PoolDeviceControl`),
  `pool_win_service.c` (named pipe)
- **Attack:** Overlay the length validation, or hand the driver a buffer it
  then indexes past its end.
- **Impact:** An unvalidated length becomes an out-of-bounds read of
  non-paged pool, or a truncated reply reported as complete.
- **Existing mitigation:** All eleven IOCTLs are `METHOD_BUFFERED` against a
  `DO_BUFFERED_IO` device (pool_ioctl.h:29-49, pool_km_main.c:394), so the
  I/O manager does the probing and there is no user pointer to fault on;
  every case checks `inLen`/`outLen` against the struct it is about to read
  (pool_km_main.c:97-279) and an oversized payload fails with `EMSGSIZE`
  rather than being cut short (:134-140). The pipe admits SYSTEM and
  Administrators (`POOL_SVC_PIPE_SDDL`, windows/pool_win_service.c:41-43,
  used at :315-316) and rejects remote clients
  (`PIPE_REJECT_REMOTE_CLIENTS`, :343).
- **Gap:** The protection is structural, not checked: one
  `METHOD_NEITHER` IOCTL would silently drop it, and nothing in the code
  records that constraint.

**RT-K05: Three live replay windows per session**

- **Component:** `pool_km_session.c` (`pool_km_recv_packet`, at `:1816`, whose
  HMAC-key trial at `:1854-1872` selects the window), `pool_km_internal.h`
  (`rx_win` at `:469`, `rk_old_win` and `rk_alt_win` at `:486-487`, beside
  `rk_old` and `rk_alt` at `:484-485`)
- **Attack:** Overlay the key-selection loop so the packet is always tested
  against the current window, or so an old-window match is accepted forever.
- **Impact:** A packet accepted under the wrong key epoch, or a legitimate
  in-flight packet dropped because its epoch's window was the wrong one.
- **Existing mitigation (partial):** The receive window is a 64-bit bitmap
  identical to Linux's (`POOL_KM_REPLAY_WINDOW` 64,
  pool_km_internal.h:99; `pool_km_replay_check()`/`pool_km_replay_commit()`
  at pool_km_session.c:168-194), and `pool_km_rekey_install()` wipes it
  (`RtlZeroMemory(&sess->rx_win, ...)`, pool_km_session.c:2057). During a
  rekey the previous keys stay valid until the peer sends under the new
  ones, so up to three windows are live at once and each packet is matched
  against the one whose HMAC key verifies (pool_km_session.c:1854-1872).
- **Gap:** The *sequence counter* deliberately carries across rekeys
  (pool_km_internal.h:101-105) while the window does not, so the two engines
  are deliberately asymmetric — Linux re-draws its sequence start per epoch
  (spec §4.5) and Windows does not. Nothing cross-checks the choice.
- **Not to be confused with:** the "three per session" here are Windows'
  three *windows* (`rx_win`, `rk_old_win`, `rk_alt_win`). Linux has three
  *receive-path* fields with a different job — `rx_replay` (the bitmap,
  pool_internal.h:172), `expected_remote_seq` (the next expected remote seq,
  `:165`, a loss-detection watermark rather than a window) and
  `shadow_local_seq` (`:187`, the transmit counter T2 compares against,
  pool_net.c:129-135). Only the first is an anti-replay window on either
  engine.

**RT-K06: Handshake replay cache exhaustion**

- **Component:** `pool_km_session.c` (`pool_km_hs_replay`),
  `POOL_HS_REPLAY_SLOTS`
- **Attack:** Flood handshakes with distinct RESPONSE tags so every one of
  the 1,024 slots stays live for the 90-second window.
- **Impact:** The cache fills and, because it fails closed, every new
  handshake is refused — a DoS against legitimate clients rather than
  against memory.
- **Existing mitigation:** A live tag match returns `CONNRESET`
  (pool_km_session.c:1380-1382) and a full table returns `NOSPC` rather than
  evicting (:1385-1389). Slots expire after `POOL_HS_REPLAY_SEC` 90
  (pool_km_internal.h:56-57) and the whole table is zeroed at cleanup
  (pool_km_session.c:1222).
- **Gap:** Fail-closed means an attacker needs no privileged position, only
  volume. Linux bounds its handshake replay identically —
  `POOL_HS_REPLAY_SLOTS` 1024 and `POOL_HS_REPLAY_SEC` 90
  (linux/pool_internal.h:222-223), `pool_hs_replay()` failing with `-EBUSY`
  when every slot is live (linux/pool_session.c:770-800) — so the two
  agree here and nothing cross-checks that they still do.

**RT-K07: The driver's own integrity attestation**

- **Component:** `pool_km_session.c` (`pool_km_text_hash`,
  `pool_km_integrity_tick`), `pool_km_main.c:347`
- **Attack:** Overlay `pool.ko`'s self-test path and assume the same holds
  for `pool.sys`; or let the code-hash check report success on a binary it
  never baselined.
- **Impact:** The driver loads, serves sessions, and its code has changed
  underneath it with nothing to show for it.
- **Existing mitigation (partial):** `DriverEntry` records the image base
  (pool_km_main.c:347) and the integrity tick re-hashes every executable,
  non-discardable section of the loaded image with SHA-256 and fails the
  integrity latch on a mismatch (`pool_km_text_hash()` at
  pool_km_session.c:517-553, `pool_km_integrity_tick()` at :556-574, the
  constant-time comparison at :567-571). The same tick runs
  `pool_km_crypto_runtime_check()` and the RNG health test
  (`pool_win_crypto_rng_failures()`, windows/pool_win_platform.c:260), so a
  Windows code overlay is caught by the same continuous-attestation shape
  as RT-C01 on Linux.
  `pool_service.exe` additionally runs `pool_integrity_selfcheck()`
  (pool_win_service.c:611, RT-U01).
- **Gap:** There is no pinned-hash counterpart in `pool.sys` — nothing
  verifies *whose* binary loaded, where `poolctl`, `pool_bridge` and the
  shim do (`POOL_EXPECTED_SHA256`). When the PE has no usable section table
  the check turns itself off with an `ALERT` line and the tick skips it
  (pool_km_session.c:1119-1121, :567), so "unverified" and "verified" both
  leave the driver serving.

**RT-K08: Degraded journal on the Windows path**

- **Component:** `pool_km_session.c` (`pool_km_journal_add`,
  `pool_km_journal_publish` at `:452`, called from the integrity tick at
  `:573`), `windows/pool_win_platform.c`
- **Attack:** Fail the SHA-256 transform and let the chain head be published
  as a value that means nothing.
- **Impact:** The T7 commitment is void from that entry onward, and a remote
  verifier comparing heads sees two chains agree because both are zero.
- **Existing mitigation (partial):** The Windows journal is the same
  algorithm as Linux's — `SHA-256(previous hash ‖ timestamp ‖ type ‖ detail)`
  (pool_km_session.c:377-383) — and the chain head is published on the
  integrity tick via `pool_km_notice()` and carried to peers in the
  heartbeat (`journal_head`).
- **Gap:** On a SHA failure the hash is zeroed, "as Linux" says the comment,
  but Linux stamps `0xA5` and raises `journal_degraded` (pool_journal.c:100-116)
  while Windows has no equivalent flag, so the divergence is in the code and
  not the comment. The publication target is also weaker: DbgPrint
  (pool_km_session.c:359-375) rather than syslog, and lost entirely unless a
  trace viewer is attached.
- **Sentinel (fixed):** the truncated heartbeat head carries the peer's
  degraded marker rather than zero, and `/proc/pool/journal` prints
  `Peer journal head [i]: DEGRADED` for it (`linux/pool_sysinfo.c:348-354`),
  so a degraded chain is distinguishable from a matching one. The sender
  side is complete: `pool_journal_add()` stamps `0xA5` over the unhashable
  entry (`pool_journal.c:100-116`) and the heartbeat carries that entry's
  head verbatim (`pool_telemetry.c:185-194`), so the receiver's
  `0xA5A5A5A5A5A5A5A5` test is live rather than aspirational.

**RT-K09: A lifetime RNG count read as a health test**

- **Component:** `windows/pool_win_platform.c`
  (`pool_win_crypto_rng_failures`), `windows/driver/pool_km_session.c`
  (`pool_km_integrity_tick`), `windows/driver/pool_km_crypto.c`
  (`pool_km_rng_check`)
- **Attack:** None — a mis-measured tenet rather than an overlay. RT-C06 on
  Linux counts RNG health failures for the life of the module and reports
  the count; the Windows integrity tick read the same counter with
  `InterlockedCompareExchange(&g_rng_failures, 0, 0)`, a read that never
  clears it, and latched `integrity_compromised` on any non-zero value.
- **Impact:** Availability, not integrity. One transient
  `BCryptGenRandom` failure refused every new session for the lifetime of
  the driver (`pool_km_session_alloc` returns NULL, `pool_km_connect_ex`
  returns `POOL_WIN_ERR_IO`), with no way back short of reloading `pool.sys`
  or restarting `pool_service.exe`.
- **Existing mitigation:** The draw itself was already discarded —
  `pool_crypto_random()` zeroizes the buffer and returns `-1`, and
  `pool_km_rng_check()` latches on the count at the moment of the failure
  (`pool_km_crypto.c:39-43`), which is the RT-C06 behaviour Linux has. Only
  the *accounting* was stale.
- **Mitigation (this audit):** The read is an `InterlockedExchange`, so each
  tick measures the failures since the last tick — which is what a "health
  test" means and what the alert text claims. A lifetime total would need a
  threshold to be usable, and the tick has none.
- **Gap:** The latch is still permanent once a tick does see a failure.
  Linux behaves the same way, and neither engine recovers.

### 2.7 Takeover Path (`linux/pool_takeover.c`)

> **IDs `RT-T01`–`RT-T06` are provisional**, in the same sense §2.6's were
> when it was written, and for a different reason. This family *cross
> references* the ids `linux/pool_takeover.c` already carries in its own
> comments — `TKO-01`, `-02`, `-03`, `-05`, `-09`, `-10`, `-11`, `-12` —
> rather than renaming them, so the code comments stay valid and the reader
> can follow either. (`TKO-04`, `-06`, `-07` and `-08` are not in the file;
> the numbering has gaps.) The mapping is: **RT-T01** owns no `TKO-` id —
> the verdict is new ground; **RT-T02** is `TKO-12`; **RT-T03** owns none —
> the ULP-displacement limit is documented in `docs/linux-any-port.md`
> rather than numbered; **RT-T04** is `TKO-02`, `TKO-03`, `TKO-05` and
> `TKO-09`; **RT-T05** owns none; **RT-T06** is `TKO-10` and `TKO-11`, which
> pair with `SESS-01`.

Every other Linux family names a component whose behaviour is fixed before
the first packet: a crypto path, a state machine, a session table, a procfs
file. `pool_takeover.c` is different in kind. It is 1,475 lines that decide,
*per connection, at the application's first read or write*, whether the
stream is POOL or plain TCP — a decision made from bytes the peer chose and
from the state of the host (an identity loaded? integrity in doubt? the
`takeover` parameter set?). The protocol underneath is the module's own, so
RT-C\*–RT-U\* apply to a taken-over session unchanged; what is new here is
the **decision**, and a decision that is wrong is wrong silently.

**RT-T01: The per-connection verdict is taken from the stream, and a
downgrade is silent**

- **Component:** `pool_tko_verdict()` (`linux/pool_takeover.c:282-307`),
  `pool_tko_settle()` (`:348-444`, the `ok` predicate at `:373-374`),
  `pool_tko_peek_locked()` (`:249-275`)
- **Attack:** Overlay `pool_tko_verdict()` to return `POOL_TKO_V_TCP`, or
  send first bytes that differ by one bit. No privileged position is needed:
  the peer picks the verdict by picking its first segment.
- **Impact:** Bytes leave in the clear on a host that still reports itself
  fronting port 80. This is RT-K02's impact reached from the Linux side —
  *"application bytes leave in the clear while the driver still reports
  itself intercepting"* — but per connection, and with no counter to show
  for it.
- **Existing mitigation (partial):** The predicate is the module's own
  listener's, written once: `ver_type == (POOL_VERSION << 4 | POOL_PKT_INIT)`,
  `payload_len` within `[POOL_HS2_INIT_MIN, POOL_HS_BUF_SIZE]`, and the
  timestamp within `POOL_HS2_TS_WINDOW_SEC` (P10)
  (`pool_takeover.c:282-307`). So there is one implementation of "does this
  look like an INIT", not a second weaker one on the any-port path. The peek
  consumes nothing — it walks `sk_receive_queue` with `skb_copy_bits()`
  without dequeuing — so a plain-TCP verdict costs the application nothing:
  the bytes it declined are still queued for `tcp_recvmsg`. And the same
  predicate that admits POOL also gates it on `pool_ident_loaded()` and
  `!pool.integrity_compromised` (`:373-374`), so an endpoint with no identity,
  or one whose own integrity is in doubt, serves plain TCP rather than a
  session it cannot attest — T8's fail direction is *degrade*, not *claim*.
  The plaintext here never crosses a process boundary either: unlike RT-U02's
  bridge, the application's socket *is* the plaintext endpoint.
- **Gap:** Nothing counts the verdicts. `pool_tko_work_fn()` logs one
  `pr_info` per session it takes over (`:643-645`) and nothing at all on the
  plain-TCP path, and `pool_takeover.c` calls `pool_journal_add()` nowhere —
  so a host where every connection is downgraded, a host where every
  connection is taken over, and a host with no POOL clients at all differ
  only in the contents of `/proc/pool/sessions`. T2 would want the downgrade
  counted and compared against the sessions that were accepted; T8 would want
  it visible at all. Recorded rather than papered over: the count would be a
  new field in a struct the heartbeat already digests, so this is a gap of
  effort, not of architecture.

**RT-T02: The sniff bound is a 250 ms wall-clock race held under the
decision mutex**

- **Component:** `POOL_TKO_SNIFF_MS` (`linux/pool_takeover.c:83`), the
  `first_jiffies` latch and its deadline test in `pool_tko_settle()`
  (`:392-398`), `pool_tko_wait_bytes()` (`:320-341`), `TKO-12` (`:358-364`)
- **Attack:** Split the 48-byte INIT header across two segments, or delay the second
  by more than 250 ms — a lossy path, a congested middlebox, a client whose
  scheduler stalled between the two writes.
- **Impact:** A POOL client is decided plain TCP by timing alone, and its
  INIT bytes then reach the application as garbage. The same bound is also a
  latency claim on the host: `t->lock` is held across `lock_sock()` for as
  long as the sniff runs, so a third thread's `read()` or `close()` on that
  socket blocks for up to 250 ms.
- **Existing mitigation:** The bound is finite, latched and re-tested rather
  than trusted. `first_jiffies` is armed at the *first partial observation*,
  not at socket creation, and latched with `jiffies | 1` so a zero-valued
  `jiffies` still counts as armed (`:393-394`). Every exit re-evaluates it
  with `time_after_eq()` rather than depending on one wake-up
  (`:395-397`), and the non-blocking path enforces the same deadline without
  waiting at all. The wait's condition also carries `t->state !=
  POOL_TKO_WATCH` and `!READ_ONCE(pool_tko_on)` (`:331-335`), so a decision
  reached by another thread, or a cleared parameter, wakes the waiter instead
  of leaving it to the timer. `TKO-12` records the mutex hold as the point
  rather than a defect: the decision has to be atomic against a concurrent
  `close()`, and the sniff bound is what makes the hold finite — dropping the
  mutex around `lock_sock()` would let a second thread decide twice.
- **Gap:** 250 ms is a hardcoded constant justified by a comment about what
  POOL clients do — *"POOL clients write the 48-byte header in one write (one
  segment), so this only bounds what a stream starting with '@' waits"*
  (`:80-82`). That is an assumption about the peer's userspace, not a
  protocol property, and it is not a module parameter. A client that writes
  the header under `MSG_MORE`, or a path that re-segments it, is downgraded
  with nothing recorded — so "the header arrived late" and "this was never
  POOL" are the same outcome and the same absence of evidence, which is
  RT-T01's gap seen from the other side.

**RT-T03: A ULP already on the socket displaces POOL, silently**

- **Component:** `pool_tko_probe()`'s early-out (`linux/pool_takeover.c:1285`
  — `icsk->icsk_ulp_ops || sk->sk_prot != sk->sk_prot_creator`),
  `pool_tko_ulp`'s `.name = "pool"` and `.owner` (`:1250-1256`),
  `pool_tko_ulp_init()` returning `-EOPNOTSUPP` (`:1154-1157`)
- **Attack:** kTLS, a BPF `sockmap` update, or any other TCP ULP attaches to
  the child at connection setup — that is, before the application's first
  read or write, which is when POOL would otherwise get its turn.
- **Impact:** The listener's children are never watched, and POOL is absent
  on them by configuration. This is RT-K02's second gap in shape:
  interception absent while the module still reports itself as POOL.
- **Existing mitigation (partial):** POOL claims the ULP slot at
  `LISTEN -> SYN_RECV`, i.e. at the tracepoint, *before* userspace can attach
  anything — so on a host where nothing else wants the socket the conflict
  resolves in POOL's favour. And `pool_tko_ulp_init()` refuses
  `setsockopt(TCP_ULP, "pool")`, so the ULP is installed by the module and by
  nothing else; the kernel's `tcp_ulp` bookkeeping then releases it when the
  socket is destroyed (`pool_tko_ulp_release()`, `:1160-1222`), which is what
  makes RT-T04's reference discipline checkable at all. A plain TCP
  socket that POOL has already declined carries `icsk_ulp_ops == NULL`, so
  `tcp_cleanup_ulp()` early-returns and the two are never in conflict.
- **Gap:** The refusal is silent — `pool_tko_probe()` returns without a
  trace, so a host whose every listener sits behind a sockmap looks exactly
  like a host with no POOL clients. The mitigation is documentation:
  `docs/linux-any-port.md` §Limits names sockmap and kTLS, explains that
  kTLS is set up after the TLS handshake has been read (by which time the
  socket is plain TCP again), and tells the operator to set `takeover=0` on a
  host whose BPF programs add sockets at connection setup. A documented limit
  is not a detected one.

  The same shape occurs one level up, at build time rather than per socket.
  The whole file is wrapped in a kernel-version test: on anything older than
  6.6, or without RCU Tasks, the `#else` arm compiles the takeover path to
  five stubs — `pool_takeover_init()` logs *"POOL: POOL on any port needs
  kernel 6.6 or later with RCU Tasks"* and returns 0, and every other entry
  point is empty or returns `NULL`/`false` (`:1451-1473`). A module loaded on
  such a kernel reports itself as loaded, `/proc/pool` looks idle, and the one
  `pr_info` is the only evidence that the feature the operator asked for is
  not there. `docs/linux-any-port.md:37` states the requirement; nothing
  counts the absence.

**RT-T04: Three reference disciplines make `rmmod` wait, and stranding one
hangs the unload for good**

- **Component:** `pool_tko_enter()`/`pool_tko_leave()` and
  `pool_tko_calls` (`linux/pool_takeover.c:167-179`); the queued handshake's
  reference and `t->work_held` (`TKO-02`, `:115-119`, `:418-435`,
  `:601-651`); the ksock's module reference (`TKO-03`, `pool_tko_ksock()`
  `:568-597`, `pool_tko_k_release()` `:543-566`); the ULP's reference and
  its two puts (`TKO-09`, `pool_tko_ulp_release()` `:1160-1222`,
  `pool_tko_ulp_clone()` `:1227-1248`); `pool_tko_put()` as the sole owner
  of the detached message (`TKO-05`, `:145-156`);
  `pool_takeover_exit()`'s `wait_var_event()` (`:1430-1447`)
- **Attack:** Overlay any one of the four paths so that a `get` has no
  matching `put`.
- **Impact:** Availability, not integrity. `wait_var_event(&pool_tko_calls,
  ...)` is unbounded, so `rmmod pool` blocks forever — and with it T1's
  reload path, which is how the module re-runs its self-tests and re-attests
  itself. The module keeps serving while it is stuck, which is why this reads
  as a hang rather than as an outage.
- **Existing mitigation:** Three distinct references with three named drop
  sites, each recorded in a comment, and three bugs of exactly this shape
  already found and fixed *in this file*. (a) Two `pool_tko_enter()`s against
  one `pool_tko_leave()` per queued handshake stranded `pool_tko_calls` at
  +1 for the life of the module, so `wait_var_event` never returned —
  *"rmmod: ERROR: Module pool is in use" with a refcount that would not
  fall, on a module whose only outstanding work had finished* (`:419-430`);
  `work_held` exists so the work reuses the reference its queue site took.
  (b) `pool_tko_ulp_release()` put the ULP's module reference that
  `tcp_cleanup_ulp()` had already put, producing 16 `module_put` warnings
  from kernel/module/main.c and an lsmod use count clamped at -1 —
  *"-1 is a floor here and not a slope"* (`:1202-1211`). (c) Writing
  `t->state` *above* the `if (t)` test made that test read back the value it
  had just stored, so the condition was false on every call and every
  probed-never-accepted socket stranded its `t->ref` — *"the steady 7 on
  lsmod was seven t leaks, not seven module references"* (`:1212-1218`).
  `pool_tko_kops[i].owner = NULL` with an explicit `try_module_get()` in
  `pool_tko_ksock()` exists because a `sock_create_lite()`d socket has no
  `struct file`, so `f_op->owner` pins nothing (`TKO-03`, `:582-586`).
  `pool_tko_put()` is the only place `t->part` is freed, because that is the
  only place that can see no reader is left (`TKO-05`, `:145-156`), and
  `pool_tko_ulp_clone()` drops the listener's own references rather than
  following the clone, with the self-clone case returning first (`TKO-09`,
  `:1237-1247`).
- **Gap:** The wait has no bound and no diagnostic. Nothing under
  `/proc/pool` reports `pool_tko_calls` or `pool_tko_live`, so a hung `rmmod`
  is diagnosed from lsmod's use count and a dmesg trace rather than from the
  module's own interface — the same shape as RT-K01's unbounded
  `open_count`/`irp_users` quiesce, and for the same reason. The discipline is
  also easy to get wrong: three times in 1,475 lines, each found on a live
  kernel rather than by a test, because nothing hosted can load a module or
  run a workqueue.

**RT-T05: The whole path is one writable 0644 knob, and turning it off is not
an event**

- **Component:** `module_param_named(takeover, pool_tko_on, bool, 0644)`
  (`linux/pool_takeover.c:62-65`); the `READ_ONCE(pool_tko_on)` gates at
  `:1270-1271` (the probe), `:373` (the verdict's `ok`), `:334` (the sniff
  wait's wake condition); the init log at `:1425-1426`
- **Attack:** `echo 0 > /sys/module/pool/parameters/takeover`, or overlay the
  parameter read itself.
- **Impact:** Every new connection is plain TCP while the module still loads,
  still serves 9253 and still reports itself as POOL — RT-K02's "interception
  can be simply absent" in its most deliberate form. The operator's own write
  is indistinguishable from a compromise, which is RT-A01's problem (a
  reported state that can be changed by someone other than the code) with the
  attacker holding the keyboard.
- **Existing mitigation (partial):** `0644` makes the value *readable*, so
  `cat` reports the state rather than the intent. Every consumer re-reads it
  with `READ_ONCE()` at the point of decision rather than caching it,
  including inside `pool_tko_wait_bytes()`' wake condition (`:334`), so
  clearing the parameter mid-sniff downgrades the waiter at once instead of
  at the 250 ms deadline; the probe's own gate is re-read too (`:1270-1271`),
  so clearing it stops new watches immediately. Connections already carrying
  POOL are deliberately left alone — `docs/linux-any-port.md` states that as
  the intended semantics ("new connections stay plain TCP; connections
  already carrying POOL go on until they close") — so the knob cannot tear a
  session out from under a running application.
- **Gap:** The write is journalled nowhere and logged once. `pr_info` at
  `:1425-1426` prints `takeover=%d` at init, so the log line goes stale the
  first time the knob moves, and `/proc/pool/status`, `/proc/pool/integrity`
  and `/proc/pool/attestation` do not report it — a peer comparing
  attestations cannot see that one endpoint stopped taking ports over. T7
  wants the change in an append-only log; today the only record is a sysfs
  read on the host itself.

**RT-T06: A takeover session's slot outlives the session that filled it**

- **Component:** `pool_session_close()`'s `sess->takeover` branch
  (`linux/pool_session.c:2306-2324`), `pool_session_close_takeover()`
  (`:2345-2367`), `pool_session_close_takeover_all()` (`:56-64`) and its
  `pool_exit()` call site (`linux/pool_main.c:791-795`),
  `pool_tko_teardown()` (`linux/pool_takeover.c:1097-1137`); the `-EBUSY`
  guards at `linux/pool_main.c:133`, `:165`, `:229`, `:270`, `:330`
  (`TKO-10`, `TKO-11`, pairing with `SESS-01`)
- **Attack:** `poolctl close N`, `POOL_IOC_STOP`, or the module's own
  teardown ends an any-port session while the application's socket still
  points at its slot.
- **Impact:** The application's next `read()` returns *another* session's
  bytes, or the slot is reused and one stream carries two sessions — RT-S01's
  impact (session state overwritten underneath its user) reached through the
  userspace adoption path rather than through kernel memory.
- **Existing mitigation:** `pool_session_close()` ends a takeover session in
  place — `POOL_STATE_CLOSING`, `kernel_sock_shutdown()`, a CLOSE packet and
  a `POOL_JOURNAL_DISCONNECT` journal entry — and returns *without freeing*,
  so `sess->takeover` and the slot stay the application's until it closes
  (`pool_session.c:2306-2324`, "so it never sees another session's data").
  `pool_tko_teardown()` is the only place that clears `t->sess` and drops the
  ULP, under `t->wlock` — the lock `pool_tko_write()` holds for as long as it
  dereferences the session, which is `TKO-01` and the reason a writer never
  sees the pointer go NULL. `/dev/pool` refuses to drive a takeover session
  at all: `POOL_IOC_SEND`, `POOL_IOC_RECV`, `POOL_IOC_CHANNEL` and
  `POOL_IOC_CLOSE_SESS` answer `-EBUSY` rather than reporting success and
  doing nothing (`TKO-10`, pool_main.c:133/165/270/330), and
  `POOL_IOC_SESSIONS` leaves the session out (`:229`), so `pool_bridge
  pool2tcp`, the relay, the shim and the vault skip takeover sessions by
  construction rather than by discipline. And `pool_exit()` calls
  `pool_session_close_takeover_all()` before the workqueue flush — the only
  route that frees a slot whose application never closes, since nothing else
  will (`TKO-11`, `SESS-01`).
- **Gap:** The `-EBUSY` discipline is per call site, five of them in
  `pool_main.c`, so a new ioctl that touches a session must remember it and
  nothing records the invariant in one place; the audit that produced
  `TKO-10` found one ioctl that had not. `poolctl close N` on a takeover
  session also frees the *session* while leaving the *slot*, which is what
  the documentation describes and what an operator is most likely to read as
  a bug — the distinction is real, and it lives in a comment.

---

## 3. Design Tenets

These eight tenets are binding constraints on all future POOL design and
implementation. No code change shall be accepted if it violates a tenet or
creates a new path for one of the failure modes documented in §2.

### Tenet T1: Continuous Runtime Attestation

> Code integrity must be verified continuously during execution,
> not only at load time.

**Rationale:** RT-C01 and RT-A03 exploit the gap between load-time self-tests
and runtime execution. A one-time check is necessary but insufficient.

**Implementation requirements:**

1. **Periodic `.text` section checksumming:** At module init, compute a CRC32
   or SHA256 hash of the module's `.text` (code) section and store it.
   Periodically (e.g., every 60 seconds in the heartbeat thread) re-hash the
   `.text` section and compare. If the hash differs, report it: log it once
   per new value, journal it and show it in `/proc/pool/integrity`. Do not
   refuse packets or sessions on it. The kernel rewrites module text itself:
   ftrace and kprobes patch function entries, jump labels and static calls
   flip branches, live patching redirects functions. Refusing on a changed
   hash turns tracing a POOL function into a node that refuses every session
   until the module is reloaded, which is RT-K09's failure (a benign event
   latched as a compromise) on Linux. And the hash is computed by the code it
   covers, so it is no defence against whoever can rewrite that code. What
   refuses sessions is the self-tests (requirement 2), which test what the
   code computes rather than what its bytes are.
2. **Self-test re-execution:** Periodically re-run `pool_crypto_selftest_hmac()`
   and `pool_crypto_selftest_aead()` with different test vectors each time
   (selected from a table of known-answer tests). A single test vector is
   easier to spoof via overlay than a rotating set.
3. **External attestation hook:** Expose a `/proc/pool/attestation` interface
   that an external attestation agent (e.g., TPM-based) can query to verify
   module integrity.

**Addresses:** RT-C01, RT-A03

### Tenet T2: Behavioral Verification Over Binary Verification

> Verify what code *does*, not what code *is*. Monitor outputs and
> side effects against known-good behavioral models.

**Rationale:** If the binary can change at any time, verifying the binary's
identity is unreliable. Verifying its *behavior* — that the right outputs are
produced for given inputs — is more robust.

**Implementation requirements:**

1. **Crypto output spot-checks:** Periodically encrypt a known plaintext with
   a known key and verify the ciphertext matches expected output. This tests
   the *runtime behavior* of the crypto path, not just the binary's identity.
2. **HMAC cross-verification:** After computing an HMAC, recompute it via an
   independent code path (e.g., a second HMAC implementation or a software
   fallback) and compare results. If they differ, the primary path is
   compromised.
3. **Sequence number monotonicity assertion:** Independently track sequence
   numbers in a secondary counter and assert that the primary and secondary
   counters agree. Divergence indicates overlay on the primary counter.
4. **Peer-side behavioral verification:** The peer verifies this node's
   crypto on every packet: each one must open under the sender's
   per-direction traffic key, so a crypto path that computes wrong output is
   refused at the peer (a TCP session ends; an IP 253 datagram is counted as
   BAD-AUTH and dropped), which catches compromise that is invisible locally.
   Version 4 also had an INTEGRITY packet, a challenge the node answered under
   the session key. It proved nothing an authenticated packet does not, and
   its answer reused the packet's own AEAD nonce, so version 5 removed it.
   Neither can catch a path that computes correctly and leaks: correct output
   is all a peer can check.

**Addresses:** RT-C02, RT-C04, RT-C05, RT-S02

> **See also:** `spec/BEHAVIORAL_NUMBERS.md` — Behavioral Numbers,
> `BN(f, V) = hex(SHA-256(f(v₁)‖…‖f(vₙ)))`, name what a primitive must output
> on fixed RFC vectors. The module checks its own HMAC and AEAD against them
> (`pool_crypto_bn_digest_check()`); the reference tool computes them with an
> independent implementation and never looks at the module.

### Tenet T3: Hardware Root of Trust

> Verification mechanisms must exist in a physically separate domain
> that is immune to software or circuit overlay.

**Rationale:** Any verification mechanism co-located with the system under
test can be overlaid by the same attacker. The verifier must be in a separate
physical domain.

**Implementation requirements:**

1. **TPM-based module attestation:** On platforms with a TPM, extend a PCR
   with the hash of `pool.ko` at load time. External verifiers can request
   a TPM quote to confirm module integrity.
2. **Software measurement chain (implemented):** `linux/pool_tpm.c` provides a
   software PCR (SHA-256 chained extend, `PCR_new = SHA-256(PCR_old ‖ data)`;
   the lock is held across the hashing so the chain cannot lose an extend)
   that is extended on every journal entry, every crypto spot-check pass and
   every session establishment — those are the only three call sites.
   Readable at `/proc/pool/tpm_pcr`. This is a T3 *hook*, and only that. The
   chain lives in the memory of the module it describes, records events
   rather than code, and is written by whoever controls pool.ko: it lets a
   reader check the events it is shown against the chain, not that pool.ko
   is unmodified. When a TPM is present every extend is mirrored to hardware
   PCR 16, which moves the chain out of the module's memory but not out of
   its control: the module still chooses what is extended, and PCR 16 is the
   debug PCR, which software at locality 0 can reset, so a quote over it shows
   what was extended since its last reset. A measurement of pool.ko's code
   that the module cannot influence comes from the kernel: IMA
   (`measure func=MODULE_CHECK`, PCR 10) hashes the module file before it
   runs, and module signature enforcement refuses a modified one. See
   `tests/features/tpm_pcr.feature`.
3. **Secure enclave integration (future):** On platforms with SGX, TrustZone,
   or equivalent, execute critical crypto operations inside the enclave where
   overlay is infeasible.
4. **Out-of-band attestation channel:** Provide a mechanism for a physically
   separate device (e.g., a hardware security module or a dedicated
   verification appliance) to independently query and verify POOL's state
   via a channel that does not traverse the overlaid system.

**Addresses:** RT-C01, RT-C03, RT-C06, RT-A01, RT-A03

**Note:** T3 describes architectural requirements that cannot be fully
implemented in software alone. POOL's software implementation should provide
the *hooks* (attestation interfaces, enclave-compatible code paths) even if
the hardware is not yet available.

### Tenet T4: Replicated Execution with Consensus

> Critical computations must be performed on N independent systems
> and require consensus on the output.

**Rationale:** An attacker who can overlay one system cannot simultaneously
overlay N independent systems (especially if they use different architectures,
different hardware vendors, and are in different physical locations).

**Implementation requirements:**

1. **Cross-peer HMAC verification:** Each endpoint of a POOL session
   verifies what the other computed: the handshake's HMAC-SHA256 proofs and
   confirmation, then the AEAD tag of every packet the peer seals (version 4
   also carried a per-packet HMAC-SHA256; version 5's tag covers the header
   instead). This is already implemented — it is the core of POOL's packet
   authentication. This tenet recognizes it as a form of replicated
   execution.
2. **Session state consistency checks:** Periodically, both peers exchange
   session state digests (sequence numbers, rekey epoch, bytes transferred).
   Divergence indicates that one peer's state has been tampered with.
3. **Multi-path verification for bridges:** Critical bridge operations
   (the TCP↔POOL hand-over of plaintext) should be performed by two independent bridge
   instances on different hardware. Traffic is only forwarded if both produce
   the same output.

**Addresses:** RT-C02, RT-S01, RT-S03, RT-U02

### Tenet T5: Cryptographic Execution Proofs

> Computations must be able to prove their correctness independently
> of the binary that produced them.

**Rationale:** If a computation produces a *proof* that can be verified
independently, it doesn't matter whether the binary was modified — the
proof speaks for itself.

**Implementation requirements:**

1. **Journal chain integrity (implemented):** `pool_journal_add()` chains
   entries — each entry's hash is
   `SHA-256([prev_hash (32 bytes, only when count > 0)] ‖ timestamp (8
   bytes, LE) ‖ change_type (2, LE) ‖ config_ver_before (4, LE) ‖
   config_ver_after (4, LE) ‖ detail_length (2, LE) ‖ detail)`, the
   fixed little-endian encoding of the stored fields, so a verifier can
   recompute every entry from the exported `/proc/pool/journal` rows.
   The detail bytes are stored in the entry (bounded by
   `POOL_JOURNAL_DETAIL_MAX`, 64 bytes) and hashed from the stored copy,
   and `pool_journal_verify()` re-walks the chain with the same hash
   helper. Any modification to a past entry invalidates all subsequent
   hashes. When the shash is unavailable the entry is not silently
   zeroed: it is stamped `0xA5` and `journal_degraded` is raised, so a
   chain that stopped being hashed says so. See §2.3, RT-A02.
2. **Key derivation verification:** After HKDF derives session keys, both
   peers independently derive the same keys from the same shared secret and
   exchange a proof (e.g., HMAC of a fixed label under the derived key).
   This already happens implicitly during the handshake (the ACK packet
   proves both peers derived compatible keys), but should be re-verified
   periodically after rekeying.
3. **Proof-of-work verification immutability:** Puzzle solutions are
   self-verifying — the solution either hashes to a value with the required
   leading zeros or it doesn't. This property is inherently overlay-resistant
   if the verifier is on a different system (Tenet T4).

**Addresses:** RT-A02, RT-C05, RT-S04

> **See also:** `spec/BEHAVIORAL_NUMBERS.md` — BN strings are *not* execution
> proofs. A BN over fixed, public vectors is a constant: anyone can print it
> without computing anything, so presenting one proves nothing about who ran
> what. They are reference values any implementation can reproduce, which is
> what lets the module's self-checks, the Windows engine and the reference
> tool be compared on the same numbers.

### Tenet T6: Self-Verifying Code (Canaries)

> Code must embed mechanisms to continuously verify its own integrity
> via checksums, canaries, and control flow integrity.

**Rationale:** While self-verification can be defeated by an attacker who also
overlays the verification code (the "quis custodiet" problem), it raises the
bar significantly. Combined with Tenets T3 and T4, canaries detect overlay
attempts that are targeted rather than comprehensive.

**Implementation requirements:**

1. **Function-level checksums:** Critical functions (`pool_crypto_open_packet`,
   `pool_crypto_encrypt`, `pool_hs2_client_proof`, `pool_crypto_ecdh`) should
   compute a checksum of their own instruction bytes at entry and compare
   against a compile-time constant. Mismatch triggers a hard failure.
2. **Stack canaries:** Ensure kernel stack protector (`-fstack-protector-strong`)
   is enabled for `pool.ko`. Verify in the Kbuild configuration.
3. **Control Flow Integrity (CFI):** On kernels that support it (5.13+ with
   Clang CFI), enable CFI for the POOL module to prevent control flow
   hijacking via overlaid function pointers.
4. **Return address verification:** For critical crypto functions, push a
   canary value before the call and verify it on return. A modified return
   address indicates control flow tampering.

**Addresses:** RT-C01, RT-C02, RT-S05

### Tenet T7: Append-Only External Audit Logs

> Execution evidence must be written to an immutable, external log
> outside the modifiable domain.

**Rationale:** RT-A01, RT-A02, and RT-A04 all involve falsifying local
observability data. If audit evidence is also written to an external system
that the attacker cannot overlay, tampering is detectable.

**Implementation requirements:**

1. **Remote journal replication:** Journal entries should be authenticated
   under the session's keys and transmitted to remote peers. Each peer maintains an
   independent copy of the journal chain. Divergence between local and remote
   journals indicates tampering.
2. **Tamper-evident Merkle chain:** When journal entries are chained (Tenet
   T5, item 1), the chain head hash can be periodically published to an
   external service (e.g., a transparency log or a peer's journal) as a
   commitment. Retroactive modification of the chain is detectable. A chain
   that stopped being hashed publishes its `0xA5` sentinel with the word
   `DEGRADED` beside it (`pool_journal.c:100-116`, `pool_sysinfo.c:238-249`),
   and a peer receiving a degraded head is named `DEGRADED` rather than
   printed as a match (`pool_sysinfo.c:348-354`) — "nothing was hashed" never
   reads as a commitment that agrees with the peer's.
3. **Out-of-band telemetry export:** Telemetry data should be exported to
   an external monitoring system (Prometheus exporter already exists) AND
   cross-checked against the peer's independently observed values. If
   Node A reports 0% loss but Node B reports 15% loss to Node A, the
   discrepancy indicates falsification.

**Addresses:** RT-A01, RT-A02, RT-A04

### Tenet T8: Assume Compromise, Design for Detection

> Every component is assumed modifiable at any time. Architecture must
> detect compromise and enable recovery, not merely prevent it.

**Rationale:** Prevention-only security fails when the prevention mechanism
itself can be subverted. Detection-and-recovery is more resilient because
it requires the attacker to also subvert the detection mechanism, which
(per Tenets T3 and T4) may reside in a separate physical domain.

**Implementation requirements:**

1. **Redundant verification paths:** No security-critical check should have
   a single code path. HMAC verification, state machine transitions, and
   key derivation should each have at least two independent verification
   mechanisms that an attacker must simultaneously overlay.
2. **Fail-open alerting:** If any self-check fails, POOL must generate an
   alert that is visible *outside* the POOL process — via syslog, via a
   hardware LED/GPIO (if available), via a pre-established secondary
   communication channel. The alert path must not traverse the potentially
   compromised code.
3. **Graceful degradation:** When compromise is detected, POOL should:
   (a) refuse to establish new sessions, (b) mark existing sessions as
   untrusted, (c) log the detection event to the external journal, and
   (d) alert operators via the out-of-band channel.
4. **Recovery without trust in the compromised system:** Recovery procedures
   must not rely on the compromised system to verify its own recovery.
   Module reload, re-attestation, and session re-establishment must be
   verified by an external system (peer node, TPM, or operator).

**Addresses:** All failure modes (defense in depth)

---

## 4. Mitigation Matrix

This matrix maps each failure mode to the tenets that mitigate it.

| Failure Mode | T1 | T2 | T3 | T4 | T5 | T6 | T7 | T8 |
|-------------|----|----|----|----|----|----|----|----|
| RT-C01 Module binary mod after insmod | ✓ | | ✓ | | | ✓ | | ✓ |
| RT-C01 (Windows) `pool.sys` code hash | ✓ | | ✓ | | | ✓ | | ✓ |
| RT-C02 Auth check always-pass | | ✓ | | ✓ | | ✓ | | ✓ |
| RT-C03 X25519 private key extraction | | | ✓ | | | | | ✓ |
| RT-C04 ChaCha20 key/nonce exfiltration | | ✓ | | | | | | ✓ |
| RT-C05 HKDF output replacement | | ✓ | | | ✓ | | | ✓ |
| RT-C06 RNG compromise | | ✓ | ✓ | | | | | ✓ |
| RT-S01 Session struct modification | | | | ✓ | | | | ✓ |
| RT-S02 Sequence number overlay | | ✓ | | | | | | ✓ |
| RT-S03 Rekey suppression | | | | ✓ | | | | ✓ |
| RT-S04 Puzzle bypass | | | | | ✓ | | | ✓ |
| RT-S05 State machine override | | | | | | ✓ | | ✓ |
| RT-A01 procfs falsification | | | ✓ | | | | ✓ | ✓ |
| RT-A02 Journal chain forgery | | | | | ✓ | | ✓ | ✓ |
| RT-A02 (Windows) journal, no degraded flag | | | | | ✓ | | ✓ | ✓ |
| RT-A03 Self-test falsification | ✓ | | ✓ | | | | | ✓ |
| RT-A04 Telemetry manipulation | | | | | | | ✓ | ✓ |
| RT-U01 poolctl/poold replacement | | | | | | | | ✓ |
| RT-U02 Bridge plaintext interception | | | | ✓ | | | | ✓ |
| RT-U03 Shim interception | | | | | | | | ✓ |
| RT-U04 Vault path bypass | | ✓ | | | | ✓ | | ✓ |
| RT-U05 Relay score manipulation | | | | ✓ | | | ✓ | ✓ |
| RT-X01 Architecture drift | | | | | | ✓ | | ✓ |
| RT-K01 Driver unload order | | | | | | | | ✓ |
| RT-K02 WFP callout bypass | | ✓ | | | | | | ✓ |
| RT-K03 IRQL / non-paged pool | | | | | | | | ✓ |
| RT-K04 Buffered IOCTL boundary | | | | | | | | ✓ |
| RT-K05 Replay window epoch selection | | ✓ | | ✓ | | | | ✓ |
| RT-K06 Handshake replay cache | | | | | | ✓ | ✓ | ✓ |
| RT-K07 Driver integrity attestation | ✓ | | ✓ | | | ✓ | | ✓ |
| RT-K08 Windows journal degradation | | | | | ✓ | | ✓ | ✓ |
| RT-K09 Lifetime RNG count read as a health test | | ✓ | | | | | | ✓ |
| RT-T01 Per-connection verdict, silent downgrade | | ✓ | | | | | | ✓ |
| RT-T02 Sniff bound held under the decision mutex | | ✓ | | | | | | ✓ |
| RT-T03 A ULP already on the socket displaces POOL | | ✓ | | | | | | ✓ |
| RT-T04 Takeover reference discipline and the unload wait | ✓ | | | | | | | ✓ |
| RT-T05 The `takeover` parameter, off without a trace | | | | | | | ✓ | ✓ |
| RT-T06 A closed takeover session keeps its slot | | | | ✓ | | | | ✓ |

Every failure mode is covered by T8 (Assume Compromise). No failure mode
should have fewer than two tenet mitigations; the exceptions are structural
and are recorded rather than papered over — RT-U01, RT-U03, RT-K01, RT-K03
and RT-K04 have exactly one tenet mark, and each of those
§2 entries carries exactly one mitigation bullet for it to name.

The `RT-T*` rows deserve a word, because two of their marks are marks about
the *detection* rather than the prevention. RT-T01's T2 is the tenet that
would count the downgrades and compare them against the sessions accepted;
today neither is counted, so the mark records what the tenet asks for and
the §2 entry records that it is not yet met. RT-T05's T7 is the same shape:
an append-only log would carry the `takeover` write, and the write is not in
one. A row is not a claim that the mitigation ships.

---

## 5. Relationship to Existing POOL Security Mechanisms

This document does not replace existing security mechanisms. It identifies
where they are insufficient against this threat class and prescribes
additional layers.

| Existing Mechanism | Location | Status Under This Threat Model |
|-------------------|----------|-------------------------------|
| Crypto self-tests at module load | `pool_crypto.c` (`pool_crypto_selftest_hmac()`, `..._hkdf()`, `..._aead()`, `..._ed25519()`) | **Necessary but insufficient.** Defeated by RT-C01, RT-A03. Extended by T1 (continuous re-verification — `pool_crypto_runtime_selftest()` is wired into the heartbeat, `pool_telemetry.c`; the `.text` CRC32 re-read there reports a change and refuses nothing). |
| Constant-time tag and proof comparison | `crypto_memneq()` in `pool_session.c` (handshake proof, confirmation) and `pool_crypto.c` (self-tests); the kernel AEAD's own tag check | **Necessary but insufficient.** Protects against timing attacks but not overlay (RT-C02). Extended by T2 (behavioral cross-checks). |
| Anti-replay window (64 packets) | `pool_net.c:241-268` | **Effective against network replay.** A 64-bit bitmap, so a duplicate *inside* the window is rejected and not merely a packet below the floor. The window is dropped when new traffic keys are installed (`pool_session.c:979`, `:1843`), because the sequence start is re-drawn from the CSPRNG on every rekey. Does not address RT-S02 (local sequence overlay). Extended by T2 (shadow counter, `pool_net.c:128-135`). |
| State machine validation | `common/pool_state.c:17-59` | **Effective against protocol violations.** Does not address RT-S05 (overlay on validation code). Extended by T6 (CFI). |
| SHA256 journal hashes | `pool_journal.c` | **Extended.** Entries are Merkle-chained (T5); the chain head is published to syslog and replicated to peers via heartbeat (T7). An entry that could not be hashed is stamped `0xA5` and the chain reports `DEGRADED` in `/proc/pool/journal` and syslog (`pool_journal.c:100-116`, `pool_sysinfo.c:238-249`, `pool_telemetry.c:141-147`), so a broken chain says so instead of publishing 32 zero bytes. |
| Module reference counting | `pool_main.c:50-59` | **Effective for lifecycle management.** Not relevant to this threat model. |
| Heartbeat telemetry | `pool_telemetry.c` | **Partially effective.** Peer can detect anomalies in RTT/loss but not if both sides are overlaid (RT-A04). Extended by T7. |

---

## 6. Implementation Priority

Mitigations are prioritized by implementability and impact:

| Priority | Tenet | Effort | Impact | Notes |
|----------|-------|--------|--------|-------|
| **P0** | T5 (journal chaining) | Low | High | **Implemented.** `pool_journal_add()` hashes the prior entry's hash into every entry (`linux/pool_journal.c:72-93`); the `0xA5` degraded marker at :100-116 closes the silent-zero case |
| **P0** | T1 (periodic self-test re-execution) | Low | High | **Implemented.** The heartbeat re-runs the self-tests (HMAC, HKDF, AEAD, Ed25519) every 12 beats and sets `integrity_compromised` on failure (`linux/pool_telemetry.c`) |
| **P0** | T6 (stack protector verification) | Low | Medium | **Implemented.** `linux/Makefile:15` defaults it in; `linux/Kbuild:48-59` gates it on `CONFIG_STACKPROTECTOR[_STRONG]` so module load never breaks, and records the level actually compiled in as `-DPOOL_STACK_CANARY_LEVEL` (`linux/Kbuild:39-60`) and reports it at `/proc/pool/integrity` (`linux/pool_sysinfo.c:279-303`), so a kernel missing `CONFIG_STACKPROTECTOR` no longer yields a silently uncanaried module — `pool_canary_level_suffix()` names the flag the level came from |
| **P1** | T1 (.text section checksumming) | Medium | High | **Implemented, report only.** CRC32 of the module's `.text` at init (`linux/pool_main.c`), re-read in the heartbeat (`linux/pool_telemetry.c`); a change is logged, journalled and counted in `/proc/pool/integrity`, and refuses nothing, because ftrace, kprobes, jump labels and live patching change module text too. The Windows counterpart has no pinned hash — see RT-K07 |
| **P1** | T2 (crypto spot-checks) | Medium | High | **Implemented.** `pool_crypto_spot_check()` runs in the heartbeat loop (`linux/pool_telemetry.c:107-111`, `linux/pool_crypto.c:317-406`) |
| **P1** | T7 (cross-peer journal replication) | Medium | High | **Implemented.** The truncated chain head rides every heartbeat (`linux/pool_telemetry.c:181-194`) and the receiver stores it as `peer_journal_head` (`linux/pool_session.c:344-348`), exported at `/proc/pool/attestation` |
| **P2** | T2 (peer behavioral challenge) | Medium | Medium | **On every packet.** The peer opens every packet under the sender's traffic key and refuses one that does not open (`linux/pool_net.c`, `pool_net_recv_packet`). Version 4's INTEGRITY challenge proved nothing more and reused its packet's AEAD nonce; version 5 removed it |
| **P2** | T4 (session state consistency) | Medium | Medium | Requires protocol extension |
| **P3** | T3 (TPM attestation hooks) | High | High | Platform-dependent, complex |
| **P3** | T3 (enclave integration) | High | High | Hardware-dependent |
| **P0** | RT-X01 (architecture drift linter) | Low | High | **Wired in.** `scripts/check-architecture.sh` enforces `docs/architecture/model.toml`; `.github/workflows/kernel-build.yml` runs it as an "Architecture layering check" step, and exits 2 on linter misconfiguration so an unresolved include also fails |
| **P1** | RT-K01 (driver unload order) | Low | High | `open_count`/`irp_users` quiesce before WFP and session teardown — `windows/driver/pool_km_main.c:312-333` |
| **P1** | RT-K07 (pinned hash for `pool.sys`) | Medium | High | The userspace tools pin themselves from a sidecar digest written post-link by `scripts/stamp-pin.sh`, and `debian/rules` plus four Makefile `install:` targets now call it, so a packaged or installed tree is pinned while a bare `make` is not (`POOL_EXPECTED_SHA256` overrides either). `stamp-pin.sh --check` is wired into CI: `kernel-build.yml` runs it per directory as each `make` completes and again over all eight before the artefact upload, `debian-package.yml` runs `--check` over the staged tree and `--verify` over the installed `/usr/sbin` copies, and `windows-build.yml` runs `--check` over the seven `.exe` files. A bare `make` in a tree with no sidecars is still `pin=ABSENT` rather than a failure — `POOL_STAMP_GUARD` in every Makefile exits 0 when the script or a SHA-256 tool is missing, so an unpacked source tree builds. The driver has no counterpart at all, and its own code-hash check switches itself off when the PE has no usable section table |
| **P2** | RT-K08 (degraded Windows journal) | Low | Medium | `pool_km_journal_add()` zeroes the hash on a SHA failure; Linux stamps `0xA5`, raises `journal_degraded` and sends the marker to peers (`linux/pool_journal.c:100-116`, `pool_sysinfo.c:348-354`) |
| **P2** | RT-K05 (replay-window epoch cross-check) | Medium | Medium | Three windows live per session during a rekey; nothing verifies the epoch a packet was checked against |
| **P3** | RT-K03 (IRQL assertions at the call sites) | Medium | Medium | Non-paged-pool discipline is documented, not checked |
| **P2** | RT-K09 (RNG health count per interval) | Low | Medium | **Done.** `pool_win_crypto_rng_failures()` takes the count with `InterlockedExchange`, so the Windows integrity tick measures failures since the last tick instead of refusing every session after one transient `BCryptGenRandom` failure (`windows/pool_win_platform.c:260-271`). Linux still reports a lifetime total and latches on it; neither engine recovers once latched |
| **P2** | RT-T01 (count the takeover verdicts) | Low | Medium | **Outstanding.** `pool_takeover.c` logs one `pr_info` per session it takes over (`:643-645`), calls `pool_journal_add()` nowhere, and counts nothing on the plain-TCP path — so a whole-host downgrade is invisible. The counter would be a field in `struct pool_state`, which the heartbeat already digests (`pool_telemetry.c`), and T2 cannot compare what is not counted |
| **P3** | RT-T04 (report the takeover drain count) | Low | Medium | **Outstanding.** `pool_takeover_exit()`'s `wait_var_event(&pool_tko_calls, ...)` is unbounded and `pool_tko_calls`/`pool_tko_live` appear under no `/proc/pool` entry, so a hung `rmmod` is diagnosed from lsmod and dmesg rather than from the module — the same shape as RT-K01's unbounded quiesce |

---

## 7. The Core Insight

The fundamental failure this document addresses is:

> **Modern computing assumes a static boundary between "the code" and "the
> execution." This threat model dissolves that boundary entirely.**

Every security, reliability, and governance mechanism POOL implements is built
on the assumption that *what was loaded is what runs*. Remove that assumption,
and trust must shift from **identity** (what is this binary?) to **behavior**
(what did this computation produce, and can I independently verify it?).

This is the same trust model shift that distributed consensus systems
(blockchains, multi-party computation, zero-knowledge proofs) already
implement — they assume adversarial execution environments and verify
*outputs*, not *processes*.

POOL's existing cross-peer verification (each end opening every packet the other seals) is
already a primitive form of replicated execution (Tenet T4). The tenets in
this document extend that principle to all aspects of POOL's operation.

---

## 8. References

- `spec/SECURITY.md` — Vulnerability response playbook
- `spec/PROTOCOL.md` — The protocol specification (wire version 5)
- `spec/MIGRATION.md` — Three-phase TCP → POOL migration strategy
- `linux/pool_crypto.c` — Cryptography implementation (self-tests, HMAC, AEAD)
- `linux/pool_journal.c` — SHA256 audit journal
- `linux/pool_session.c` — Session lifecycle and state machine
- `linux/pool_net.c` — Packet sealing and opening, TCP transport (anti-replay in `pool_crypto.c`)
- `linux/pool_main.c` — Module init/exit, self-test invocation
- `common/pool_state.h` — State machine definition; transition and validity
  logic in `common/pool_state.c`
- `windows/driver/pool_km_session.c` — Windows kernel engine (RT-K*)
- `tests/features/failure_modes.feature` — Existing 52 failure mode BDD tests
  (74 `Scenario:` blocks today, run in CI by `behavioural-tests.yml`)

---

## 9. Implementation Status

The following mitigations have been implemented in the POOL kernel module
codebase. Each maps to one or more tenets (T1–T8) and failure modes (RT-*).

### 9.1 P0 — Low Effort, High Impact (Complete)

| Mitigation | Tenet | Failure Mode | File(s) |
|-----------|-------|-------------|---------|
| Journal hash chaining (Merkle chain) | T5 | RT-A02 | `pool_journal.c` |
| Periodic crypto self-test re-execution (every ~60s) | T1 | RT-C01, RT-A03 | `pool_crypto.c`, `pool_telemetry.c` |
| Compiler security flags (`-fstack-protector-strong`, `-Wformat-security`, `-D_FORTIFY_SOURCE=2`) | T6 | RT-S05, RT-C01 | `linux/Makefile`, `bridge/`, `shim/`, `vault/`, `relay/`, `macos/` Makefiles (all `CFLAGS ?=`, so `dpkg-buildflags` can override) |
| Kernel-module stack protector, gated on `CONFIG_STACKPROTECTOR[_STRONG]` so module load never breaks | T6 | RT-S05, RT-C01 | `linux/Kbuild` |
| Crypto behavioral spot-check (known-answer test) | T2 | RT-C02, RT-C04, RT-C05 | `pool_crypto.c` |

### 9.2 P1 — Medium Effort, High Impact (Complete)

| Mitigation | Tenet | Failure Mode | File(s) |
|-----------|-------|-------------|---------|
| Module `.text` section CRC32, reported on change (never refuses: the kernel patches module text itself) | T1, T6 | RT-C01, RT-K09 | `pool_main.c`, `pool_telemetry.c`, `pool_sysinfo.c` |
| Shadow sequence counter with divergence detection | T2 | RT-S02 | `pool_internal.h`, `pool_net.c` |
| Integrity alert mechanism (`/proc/pool/integrity`, session refusal) | T8 | All | `pool_sysinfo.c`, `pool_session.c` |
| Heartbeat state digest exchange (CRC32 of session state) | T4 | RT-S01, RT-S03 | `pool_telemetry.c`, `pool_proto.h` |

### 9.3 P2 — Medium Effort, Medium Impact (Complete)

| Mitigation | Tenet | Failure Mode | File(s) |
|-----------|-------|-------------|---------|
| Peer verification on every packet (version 4's `INTEGRITY` 0xC challenge, removed in version 5) | T2, T4 | RT-C02, RT-C04 | `pool_net.c`, `pool_crypto.c` |
| Attestation procfs interface (`/proc/pool/attestation`) | T3 | RT-C01, RT-A03 | `pool_sysinfo.c`, `pool_internal.h` |
| Software PCR measurement chain (`/proc/pool/tpm_pcr`): an event log kept by the module it describes, not a measurement of its code | T3 | RT-A01, RT-A03 | `linux/pool_tpm.c`, `pool_sysinfo.c`, `pool_main.c` |
| Behavioral number digest check in kernel spot-check (HMAC and AEAD; HKDF is a load and runtime self-test) | T1, T2 | RT-C01, RT-C02 | `linux/pool_crypto.c` |
| CI/CD BN verification workflow: pins the reference values with an independent implementation, and the module's copies of them (`tests/steps/bn_constants_test.go`); it never looks at a running module | T2 | — | `.github/workflows/attestation.yml` |
| pool_bridge `--pool-version` cross-version adapter | — | RT-U02 | `bridge/pool_bridge.c`, `linux/pool.h`, `linux/pool_main.c` |

### 9.4 P3 — Formerly Out of Scope, Now Implemented (Software-Feasible Portion)

| Mitigation | Tenet | Failure Mode | File(s) |
|-----------|-------|-------------|---------|
| Continuous RNG health tests (`pool_crypto_rng()`: repetition-count + adaptive-proportion, fail-closed, all module RNG draws routed through it) | T2, T8 | RT-C06 | `pool_crypto.c`, `pool_session.c`, `pool_telemetry.c`, `pool_pqc.c` (its keygen, encaps and decaps each draw through it at handshake time — §5.1 of `COMPLETION_PLAN.md`) |
| Windows engine parity for the above where the platform allows: SHA-256 code hash of every executable non-discardable PE section re-checked on the integrity tick, KMUTEX-confined blocking work, non-paged-pool bounds by memory | T1, T6 | RT-C01, RT-K03, RT-K07 | `windows/driver/pool_km_session.c`, `windows/driver/pool_km_internal.h` |
| Windows RNG health count is per interval, not per lifetime: `pool_win_crypto_rng_failures()` drains the counter with `InterlockedExchange`, so a single transient `BCryptGenRandom` failure no longer latches `integrity_compromised` for the life of the driver | T2, T8 | RT-C06, RT-K09 | `windows/pool_win_platform.c`, `windows/driver/pool_km_session.c` (`pool_km_integrity_tick`), `windows/driver/pool_km_crypto.c` (`pool_km_rng_check`) |
| Windows driver lifecycle quiesce: `unloading` set, then `open_count` and `irp_users` spun to zero at PASSIVE_LEVEL before the symlink, the device object, WFP and the sessions are torn down | T6, T8 | RT-K01 | `windows/driver/pool_km_main.c`, `windows/driver/pool_km_internal.h` |
| Journal chain-head publication from the Windows engine to the debug log on the integrity tick, and the head carried to peers in the heartbeat | T7 | RT-A02, RT-K08 | `windows/driver/pool_km_session.c` (`pool_km_journal_add`, `pool_km_journal_publish`, `pool_km_notice`) |
| Hardware TPM PCR forwarding: every software-PCR extend mirrored to hardware PCR 16 when `CONFIG_TCG_TPM` and a chip are present. PCR 16 is resettable at locality 0 and the module chooses what is extended, so this moves the chain out of module memory, not out of the module's control | T3 | RT-A01, RT-A03 | `linux/pool_tpm.c` |
| Journal chain-head publication to syslog every ~60s (external commitment when remote syslog is configured) | T7 | RT-A02 | `pool_telemetry.c`, `pool_journal.c` |
| Cross-peer journal replication: chain head carried in heartbeat (`journal_head`), peer's head stored and exposed in `/proc/pool/attestation`; a degraded chain publishes a `0xA5` marker that the peer prints as `DEGRADED` rather than as a matching head | T7 | RT-A01, RT-A02, RT-K08 | `pool_telemetry.c`, `pool_session.c`, `pool_sysinfo.c`, `pool_journal.c`, `pool.h`, `pool_proto.h` |
| Userspace self-integrity: startup self-hash (SHA-256 of own binary) reported to stderr+syslog, pinned-hash verification (`POOL_EXPECTED_SHA256`, else the `<binary>.sha256` sidecar written post-link by `scripts/stamp-pin.sh` and called from `debian/rules` and four Makefile `install:` targets; a bare `make` runs `pin=ABSENT` until something installs), LD_PRELOAD detection with strict mode | T8 | RT-U01, RT-U02 | `common/pool_integrity.h`, `poolctl.c`, `poold.c`, `pool_bridge.c`, `scripts/stamp-pin.sh` |
| Shim load-time self-attestation: hashes its own `.so` via `dladdr`, aborts on a pin mismatch (`POOL_SHIM_EXPECTED_SHA256`, else the `<libpool_shim.so>.sha256` sidecar written post-link by `scripts/stamp-pin.sh`) | T8 | RT-U03 | `shim/pool_shim.c`, `common/pool_integrity.h`, `scripts/stamp-pin.sh` |

### 9.5 Remaining Out of Scope (Hardware/Infrastructure Required)

- **SGX/TrustZone enclave execution (T3):** Requires platform enclave
  support; no software equivalent exists. Crypto code paths are kept
  enclave-compatible (no self-modifying code, table-driven vectors).
- **TPM quote verification (T3):** POOL extends hardware PCR 16 when a TPM
  is present, but requesting and verifying quotes is the external
  verifier's job — a verifier inside the modifiable domain proves nothing.
  A quote over PCR 16 is weak evidence even then: it is the resettable debug
  PCR, and pool.ko decides what is extended into it. Measuring pool.ko itself
  is IMA's job (PCR 10), before the module runs.
- **RNG backdoor beyond statistical failure (RT-C06):** Continuous health
  tests catch stuck or biased output; a generator backdoored to emit
  attacker-predictable but well-distributed values requires hardware
  entropy attestation.
- **Hardware overlay detection:** Cannot be fully solved in software.
  Crypto self-tests and spot-checks, BN digest checks and the peer's check of
  every packet provide behavioral detection, and the `.text` CRC32 reports a
  changed module text; circuit-level interception that faithfully emulates
  correct behavior is undetectable from inside.
- **Append-only external storage (T7):** POOL now pushes commitments out
  (syslog, peer heartbeats); operating an actually-immutable store
  (transparency log, WORM storage) is a deployment concern.
