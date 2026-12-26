# POOL Security Vulnerability Response Playbook

## Protected Orchestrated Overlay Link — Vulnerability Management

This document defines the procedures for triaging, disclosing, patching, and
communicating security vulnerabilities in the POOL protocol and its implementations.
It also provides crypto-specific incident playbooks and version transition guidance.

**Scope:** POOL kernel module (`pool.ko`), the Windows engine (`pool.sys` and
its user-mode build `pool_service.exe`), userspace tools (`poolctl`, `poold`,
`pool_test`), bridge (`pool_bridge`, `pool_migrate`), shim (`libpool_shim.so`),
vault (`pool_vault`), and relay (`pool_relay`).

**Crypto suite (wire version 5):** X25519 and ML-KEM-768 together in every
handshake; ChaCha20-Poly1305 AEAD with one key per direction, whose tag
authenticates the whole 48-byte header as well as the payload (there is no
separate packet MAC); HKDF-SHA256 key derivation; HMAC-SHA256 in the
handshake's proofs and puzzle seed; Ed25519 identity signatures.

---

## 1. Vulnerability Triage

### 1.1 Severity Classification

Every reported vulnerability is classified into one of four severity levels.
Classification is based on the impact to confidentiality, integrity, and
availability of POOL-protected communications.

| Severity | Criteria | Examples |
|----------|----------|----------|
| **Critical** | Active exploitation possible. Confidentiality or integrity of encrypted sessions is broken without physical or privileged access. Affects all POOL nodes. | ChaCha20-Poly1305 plaintext recovery; X25519 private key extraction from public key; Poly1305 tag forgery enabling packet injection; remote code execution in `pool.ko` |
| **High** | Exploitable with non-trivial prerequisites (e.g., local access, MITM position, specific timing). Compromises session security for targeted connections. | Nonce reuse under specific rekey race conditions; session ID prediction enabling session hijack; puzzle bypass enabling denial-of-service; privilege escalation via ioctl interface |
| **Medium** | Degrades security guarantees without fully breaking them. Requires significant resources or unlikely conditions to exploit. | Timing side-channel leaking partial key material; telemetry data disclosure to unauthenticated peers; journal entry forgery; sequence number bias reducing unpredictability |
| **Low** | Minimal security impact. Information disclosure of non-sensitive data, or theoretical weaknesses with no practical exploit. | Version fingerprinting via timing; denial-of-service against a single session (not amplified); cosmetic issues in `/proc/pool/*` output; documentation errors |

### 1.2 Response Timelines

| Severity | Acknowledge | Triage Complete | Patch Developed | Patch Released | Disclosure |
|----------|-------------|-----------------|-----------------|----------------|------------|
| **Critical** | 4 hours | 24 hours | 72 hours | 7 days | 14 days after patch |
| **High** | 24 hours | 72 hours | 14 days | 21 days | 30 days after patch |
| **Medium** | 72 hours | 7 days | 30 days | 45 days | 60 days after patch |
| **Low** | 7 days | 14 days | Next release cycle | Next release cycle | With release notes |

### 1.3 Triage Criteria Specific to POOL

When classifying a vulnerability, evaluate these POOL-specific factors:

1. **Crypto primitive affected:** Vulnerabilities in X25519, ML-KEM-768,
   ChaCha20-Poly1305, HMAC-SHA256, HKDF-SHA256 or Ed25519 are presumed
   Critical until proven otherwise, because POOL has no algorithm fallback and
   all sessions use the same fixed crypto suite. The key exchange is the one
   place where two primitives back each other up: a break of X25519 or of
   ML-KEM-768 alone does not expose recorded traffic (§5.1, §5.6).

2. **Kernel vs. userspace:** Kernel module (`pool.ko`) vulnerabilities are elevated
   one severity level compared to equivalent userspace-only issues, due to the
   privileged execution context.

3. **Network-reachable vs. local:** Vulnerabilities exploitable by a remote
   unauthenticated attacker over the network are elevated one severity level compared
   to those requiring local access.

4. **Session scope:** Vulnerabilities affecting all sessions (e.g., a flaw in the
   shared HMAC transform `pool_hmac_tfm`) are more severe than those affecting a
   single session's `pool_crypto_state`.

5. **Rekey interaction:** Vulnerabilities that survive or are worsened by automatic
   rekeying are more severe than those mitigated by key rotation.

---

## 2. Coordinated Disclosure

### 2.1 Reporting Vulnerabilities

POOL is a proprietary protocol. Vulnerability reports shall be submitted through
the following channels, in order of preference:

1. **Encrypted email** to the security team using the project's PGP key
   (key fingerprint and email address to be published on the project website).
2. **Direct secure communication** to a designated security contact via a
   pre-established POOL session (if available).
3. **Private issue** filed in the project's issue tracker with the `security`
   label and restricted visibility.

Reports shall include:
- Affected component(s) and version(s)
- Description of the vulnerability and its impact
- Steps to reproduce or proof-of-concept (if available)
- Suggested severity classification
- Reporter's contact information for follow-up

### 2.2 Responsible Disclosure Timeline

| Phase | Duration | Action |
|-------|----------|--------|
| **Embargo** | Until patch release + 14 days | Vulnerability details restricted to the security team and essential contributors. No public discussion. |
| **Coordinated release** | Patch release day | Patch distributed to all known operators simultaneously. Security advisory published. |
| **Public disclosure** | 14 days after patch release (Critical/High) or with release notes (Medium/Low) | Full technical details published. |

### 2.3 Handling for a Proprietary Project

Because POOL is proprietary and deployment is coordinated:

- The security team maintains a **registry of known deployments** (relay operators,
  bridge sites, vault instances). This registry is used for direct notification.
- **Embargo scope** includes all registered operators. Operators who receive
  early notification must sign a non-disclosure agreement covering the embargo period.
- **Patch distribution** occurs via the existing software distribution channel
  (source code delivery or pre-built kernel module packages).
- If a vulnerability is discovered to be **actively exploited in the wild**, the
  embargo is immediately lifted and an emergency advisory is issued.

---

## 3. Emergency Patching

### 3.1 Kernel Module Hot-Swap Procedure

The POOL kernel module (`pool.ko`) can be replaced without rebooting, but all
active sessions will be terminated during the swap: a session does not survive
the module that held it. The procedure is:

```bash
# 1. Verify the new module before starting
modinfo pool_patched.ko
# Confirm: version, vermagic, description match expectations

# 2. Stop the daemons that hold /dev/pool (the module cannot unload while they do)
systemctl stop poold pool-relay pool-bridge

# 3. Stop listening, then close what is left gracefully
poolctl stop
poolctl sessions
# poolctl close <idx> for each session still listed; each peer gets a CLOSE

# 4. Unload the current module
rmmod pool

# 5. Load the patched module and this node's identity
insmod pool_patched.ko
poolctl identity load
# Verify: dmesg | tail -20 — confirm "POOL: crypto subsystem initialized (self-tests passed)"

# 6. Verify crypto subsystem health
cat /proc/pool/status /proc/pool/integrity
# Confirm: module loaded, integrity status not compromised

# 7. Restart userspace daemons
systemctl start poold pool-relay pool-bridge

# 8. Re-establish sessions
poolctl listen 9253
# Clients must open their sessions again; nothing reconnects for them
```

Where the module is loaded by `pool-module.service` (`modprobe pool`, then
`poolctl identity load`), install the patched module in its place and run
`systemctl restart pool-module` in place of steps 2, 4, 5 and 7: the units
that require it (`poold`, `pool-relay`, `pool-bridge`) stop before the
module unloads and start again after it loads. Steps 1, 3, 6 and 8 still
apply.

### 3.2 Peer Coordination for Network-Wide Upgrades

POOL has no cipher negotiation and each engine speaks one wire version (5), so
all peers in a POOL network must speak the same wire version. A network-wide
patch requires coordinated rollout:

**Rolling upgrade strategy:**

1. **Announce maintenance window** to all registered operators via the
   communication channels defined in §4.
2. **Distribute the patched module** to all operators during the embargo period.
3. **Coordinate the upgrade** using one of two approaches:

   **Approach A — Simultaneous swap (small networks, < 50 nodes, or any
   patch that changes the wire):**
   - All operators swap at the agreed time.
   - Sessions are down for the duration of the swap (typically < 60 seconds),
     and so is everything carried over them: bridges, the shim, vault and
     relay traffic.

   **Approach B — Rolling upgrade (large networks, patches that do not change
   the wire):**
   - Upgrade nodes in batches. A patched node and an unpatched node of the
     same wire version still talk to each other directly, so only the
     sessions of the nodes being swapped drop, and their clients reconnect
     afterwards.
   - A patch that changes the wire version cannot roll this way: the two
     sides would refuse each other's handshakes (VERSION_MISMATCH). Use
     Approach A, or the bridge-assisted transition of §6.2.

4. **Verify** by checking `/proc/pool/sessions` on each node and confirming
   active sessions with correct peer counts.

### 3.3 Rollback Procedure

If the patched module causes regressions:

```bash
# 1. Stop daemons
systemctl stop poold pool-relay pool-bridge

# 2. Unload patched module
rmmod pool

# 3. Reload previous module and this node's identity
insmod pool_previous.ko
poolctl identity load

# 4. Restart daemons and verify
systemctl start poold pool-relay pool-bridge
cat /proc/pool/status
```

Retain the previous module binary (`pool_previous.ko`) alongside every patch
deployment. The module's change journal (`/proc/pool/journal`) lives in the
module and starts empty at every load, so it does not record a swap; the
kernel log's load message and the host's own logs are the record of one.

### 3.4 Testing Requirements Before Deployment

Every security patch must pass the following before release:

1. **Unit verification:** The specific vulnerability is confirmed fixed
   (regression test for the reported issue).
2. **Crypto self-test:** The module's known-answer tests pass at load
   (HMAC-SHA256, HKDF-SHA256, ChaCha20-Poly1305, Ed25519), and
   `tests/unit/test_pqc.c` matches the ML-KEM-768 reference byte for byte.
3. **Handshake test:** Full INIT → CHALLENGE → RESPONSE → ACK handshake
   between two instances of the patched module, over TCP and over IP
   protocol 253 (`poolctl connect ... --tcp` and `--raw`).
4. **Data transfer test:** 500 MB encrypted transfer (using `pool_test bench`)
   with integrity verification.
5. **Rekey test:** Run a session through a rekey and verify session
   continuity. Nothing triggers a rekey on demand, so build the test module
   with a low `POOL_REKEY_PACKETS` (e.g. 2^16) and send past it.
6. **Interoperability test (same wire version):** The patched module
   communicates with another patched module, with an unpatched module of the
   same wire version, and with the Windows engine.
7. **Bridge/shim/vault/relay smoke test:** Verify `pool_bridge`,
   `libpool_shim.so`, `pool_vault` and `pool_relay` function correctly with the
   patched module.

---

## 4. Communication

### 4.1 Notification Tiers

Operators and users are notified based on the severity of the vulnerability and
their deployment type:

| Tier | Audience | Notification Method | Timing |
|------|----------|---------------------|--------|
| **Tier 1** | Relay operators (`pool_relay`) | Direct encrypted communication (POOL session or PGP email) | During embargo — receive patch before public release |
| **Tier 2** | Bridge operators (`pool_bridge`) | Encrypted email with patch and advisory | On patch release day |
| **Tier 3** | Shim users (`libpool_shim.so`) | Encrypted email with advisory and upgrade instructions | On patch release day |
| **Tier 4** | Vault users (`pool_vault`) | Advisory via software update channel | On patch release day |
| **Tier 5** | General public | Public security advisory | After disclosure period |

Relay operators receive earliest notification because they carry traffic for
other nodes and a compromised relay has the widest blast radius.

### 4.2 Security Advisory Format

Every security advisory shall include:

```
POOL Security Advisory — POOL-SA-YYYY-NNN

Severity:       Critical | High | Medium | Low
Affected:       pool.ko versions X.Y through X.Z
                [component names if not pool.ko]
CVE:            CVE-YYYY-NNNNN (if assigned)
Fixed in:       pool.ko version X.Z+1

Summary:        [One-paragraph description of the vulnerability]

Impact:         [What an attacker can achieve, prerequisites, blast radius]

Mitigation:     [Interim steps before patching, if any]

Resolution:     [Upgrade instructions]

Timeline:       [Dates of report, triage, patch, disclosure]

Credit:         [Reporter attribution, if agreed]
```

### 4.3 Severity-Appropriate Notification Channels

| Severity | Channels |
|----------|----------|
| **Critical** | All tiers notified simultaneously. Phone/SMS for Tier 1 operators. Emergency advisory published. |
| **High** | All tiers notified per schedule in §4.1. Email advisory. |
| **Medium** | Tiers 1–4 notified on patch release. Public advisory with release notes. |
| **Low** | Included in release notes. No separate notification. |

---

## 5. Crypto-Specific Incident Playbooks

POOL uses one fixed crypto suite per wire version, with no algorithm
negotiation. If any primitive is broken, the response depends on which
primitive is affected and the severity of the break. Two steps recur below:

- **Stopping POOL on a node:** `poolctl stop` ends its listeners;
  `echo 0 > /sys/module/pool/parameters/takeover` stops any-port listeners
  from answering POOL on new connections; `poolctl close <idx>` ends each
  session `poolctl sessions` lists, and unloading the module (§3.1) ends
  them all.
- **Falling back to TCP:** the applications connect to each other over their
  own TCP, with TLS where the data needs it. `pool_bridge` and the shim are
  not a fallback: both carry their traffic over POOL (the shim's
  `POOL_SHIM_FALLBACK=1` uses plain TCP only where POOL cannot be had at all,
  not where POOL is up but broken).

### 5.1 X25519 (Curve25519 Key Exchange) Broken

**Impact:** The answer differs for recorded traffic and for live attacks.

- **Recorded traffic stays confidential while ML-KEM-768 holds.** Every
  version 5 handshake mixes ML-KEM-768's shared secret into the master secret
  with the four X25519 results (§3.1 of `spec/PROTOCOL.md`), and a rekey
  chains from the old secret, so solving X25519 alone does not give an
  attacker the session keys.
- **Authentication is gone.** A node's handshake key is an X25519 key its
  Ed25519 identity certifies, and Ed25519 uses the same curve in another
  form: an attacker who
  can compute private keys from public ones can forge a node's signatures and
  certificates and answer handshakes as that node, bringing a KEM key of
  their own. Every new session is open to impersonation and active
  interception.

**Immediate actions (within 24 hours):**

1. **Stop POOL** on every node: no new sessions, then close the existing
   ones.
2. **Fall back to TCP** with TLS for essential traffic.
3. **Assess scope:** Determine if the break is theoretical, requires quantum
   computing, or is practically exploitable today.

**Interim mitigations (if partial break, not full ECDLP solve):**

- **Reduce session lifetime** to limit the window of exposure per key:
  rebuild with lower `POOL_REKEY_SEC` and `POOL_REKEY_PACKETS`
  (`common/pool_proto.h` and `linux/pool.h`; e.g. 60 seconds and 2^16
  packets, the lowest a CONFIG may set — §8 of `spec/PROTOCOL.md`).
- **Layer TLS inside the session:** applications that run TLS end to end over
  their POOL session keep a second key exchange that does not use Curve25519
  (ECDHE on a different curve, RSA, or a post-quantum hybrid).

**Long-term resolution:**

- A new wire version (§6) whose identities and handshake keys are off
  Curve25519 — for example ML-DSA (FIPS 204) signatures, with the handshake
  authenticated by them rather than by static X25519 keys.

### 5.2 ChaCha20-Poly1305 (Symmetric Encryption) Broken

**Impact:** An attacker who can break ChaCha20-Poly1305 can decrypt all POOL
payload data in transit. If Poly1305 authentication is broken, nothing else
authenticates a session packet: version 5 has no separate header MAC, so the
attacker can inject or modify headers and payloads alike — sequence numbers,
types and flags included.

**Immediate actions (within 24 hours):**

1. **Assess whether Poly1305 (authentication) or ChaCha20 (confidentiality)
   is broken**, or both.
   - **Poly1305 only:** Packet integrity is lost, headers included.
     Confidentiality is intact.
   - **ChaCha20 only:** Confidentiality is lost, but integrity is intact
     while Poly1305 holds.
   - **Both:** Full loss of payload confidentiality and integrity.
2. **For confidentiality loss:** Immediately classify all POOL-transported data
   as potentially exposed. Cease transmitting sensitive data over POOL sessions.
3. **For integrity loss:** Stop POOL and fall back to TCP with TLS.

**Interim mitigations:**

- **Application-layer encryption:** If ChaCha20 is broken but Poly1305 is
  intact, applications can layer their own encryption (e.g., AES-256-GCM) on
  top of POOL's transport. POOL still provides authentication and
  anti-replay.
- **Reduce the rekey limit** from 2^28 packets to a lower value (e.g., 2^16)
  to limit data encrypted under any single key (§5.1).

**Long-term resolution:**

- A new wire version with an alternative AEAD cipher (e.g., AES-256-GCM, which
  uses a different underlying construction and is widely supported by the
  Linux kernel crypto API via `gcm(aes)`).

### 5.3 HMAC-SHA256 (Handshake Proofs and Key Derivation) Broken

**Impact:** Version 5 does not authenticate packets with HMAC-SHA256 — the
ChaCha20-Poly1305 tag does (§5.2). HMAC-SHA256 is still the PRF inside
HKDF-SHA256, which derives every key (§5.5), and it computes the handshake's
client proof, its key confirmation and the puzzle seed. A forgery break
therefore threatens the handshake — an attacker may complete or tamper with
handshakes it should not — and, through HKDF, every derived key.

**Immediate actions (within 24 hours):**

1. **Assess the nature of the break:** Is it a full forgery (arbitrary HMAC
   computation without the key) or a collision/length-extension attack?
   - **Full forgery:** Critical. All POOL guarantees are void.
   - **Collision attack:** Evaluate whether it enables practical exploitation
     given POOL's use of HMAC (which is resistant to length-extension and
     most collision attacks on the underlying hash).
2. **If full forgery:** Stop POOL and fall back to TCP with TLS.
3. **If collision only:** Evaluate practical impact. HMAC construction may
   remain secure even if SHA-256 collision resistance is weakened (as was the
   case with HMAC-MD5 and HMAC-SHA1 after collision attacks on MD5/SHA-1).

**Interim mitigations:**

- **Double HMAC:** If the break is partial, a second HMAC pass using a
  different key derivation label can back up the handshake proofs. It changes
  what goes on the wire, so it is a new wire version (§6), not a patch.

**Long-term resolution:**

- A new wire version with HMAC-SHA3-256 or KMAC-256 (SHA-3 based), or
  HMAC-BLAKE2b (if performance is a concern). The HKDF derivation function
  would also need to be updated from HKDF-SHA256 to HKDF with the
  replacement hash.

### 5.4 Multiple Primitives Compromised Simultaneously

**Impact:** If advances in cryptanalysis (e.g., practical quantum computing)
break both the key exchange and symmetric primitives, POOL provides no
residual security.

**Immediate actions:**

1. **Full network shutdown** of all POOL sessions.
2. **Fall back to TCP** for all traffic, with whatever protection the
   applications' own TLS still gives. Accept the loss of POOL's security
   guarantees as a temporary measure.
3. **Audit all data** that traversed POOL sessions during the exposure window.
   Assume all recorded ciphertext is decryptable.

**Long-term resolution:**

- Version 5's key exchange is already hybrid: ML-KEM-768 and X25519 both feed
  the master secret (§3.1 of `spec/PROTOCOL.md`), so traffic recorded today
  stays confidential against a quantum adversary as long as ML-KEM-768
  holds. What does not survive one is authentication, which rests on Ed25519
  and X25519 (§5.1). A fully post-quantum version would need:
  - **Signatures:** ML-DSA (FIPS 204) in place of Ed25519
  - **Key exchange:** ML-KEM (FIPS 203), with or without X25519 beside it
  - **AEAD and MAC:** ChaCha20-Poly1305 and HMAC-SHA256 already use 256-bit
    keys, which Grover's algorithm reduces to about 128-bit security; they
    need no change for a quantum adversary alone
- The 4-bit version field leaves room for this transition (§7).

### 5.5 HKDF-SHA256 (Key Derivation) Broken

**Impact:** If HKDF-SHA256 is broken (via a break in the underlying HMAC-SHA256
or the HKDF construction itself), all derived keys are compromised. This
includes every epoch's two traffic keys and nonce prefixes, each rekey's
chain secret, and the handshake's seal and proof keys — even if the X25519 and
ML-KEM-768 secrets are secure, the derived material is not.

**Immediate actions:**

1. Follow the HMAC-SHA256 playbook (§5.3) since HKDF-SHA256 depends on
   HMAC-SHA256 internally.
2. Assess whether the break is in HMAC-SHA256 or in the HKDF extract/expand
   construction specifically.

**Long-term resolution:**

- Replace HKDF-SHA256 with HKDF-SHA3-256 or an alternative KDF such as
  NIST SP 800-108r1 KBKDF with a secure underlying PRF.

### 5.6 ML-KEM-768 (Post-Quantum Key Encapsulation) Broken

**Impact:** Smaller than the others today. The session keys still depend on
the four X25519 results, so an attacker without an X25519 break learns
nothing; what is lost is the protection of recorded traffic against a future
quantum adversary.

**Immediate actions:**

1. **Assess the break:** a flaw in ML-KEM itself, or in the implementation
   (`linux/pool_mlkem.c`, which both engines compile and
   `tests/unit/test_pqc.c` diffs against the reference implementation byte
   for byte).
2. **For an implementation flaw:** patch it (§3). A KEM bug cannot quietly
   drop the KEM from a handshake: a decapsulation that disagrees with the
   encapsulation leaves the two ends with different master secrets, and the
   key confirmation fails.
3. **For a break of ML-KEM itself:** treat traffic recorded from now on as
   protected by X25519 alone, and weigh that against the data's lifetime.

**Long-term resolution:**

- A new wire version with a different KEM (§6). Because no handshake runs
  without the KEM, the replacement cannot be an option inside version 5.

---

## 6. Version Transition Guidance

### 6.1 Design Philosophy

POOL intentionally uses one fixed crypto suite per wire version, with no
algorithm negotiation. This design decision was made after studying 18 failed
transport protocols (documented in `spec/STALLED_PROTOCOLS.md`), many of which
were hindered by negotiation complexity, incompatible implementations, and
deployment friction.

**This playbook does not recommend adding cipher suite negotiation to any
version.**

Instead, crypto evolution is handled through protocol versioning: the 4-bit
version field in the packet header (§2 of `spec/PROTOCOL.md`) allows up to
15 distinct protocol versions, each with its own fixed crypto suite.

Versions 1–4 were retired without the process below: version 5 replaced them
in every engine in this repository at once, with no bridge period. A network
still running an older build has to upgrade every node together (§3.2,
Approach A).

### 6.2 How a New Wire Version Would Be Rolled Out

A new protocol version (e.g., version 6, with a replacement primitive) would be
deployed using the same three-phase migration strategy documented in
`spec/MIGRATION.md`, applied to the version 5 → 6 transition:

**Phase 1 — Bridge coexistence:**

```
v5 Node ──POOL v5──> [bridge v5↔v6] ──POOL v6──> v6 Node
```

- A bridge terminates a version 5 session on one side and initiates a version
  6 session on the other, re-encrypting traffic between them. Today's
  `pool_bridge` bridges TCP and POOL (`tcp2pool`, `pool2tcp`); a version
  bridge would be new work, or a `pool2tcp` bridge on one version chained to a
  `tcp2pool` bridge on the other.
- No changes to version 5 nodes. Version 6 nodes are deployed alongside them.
- **Security note:** During bridge coexistence, traffic transits the bridge
  in plaintext momentarily (between decrypt-v5 and encrypt-v6). The bridge
  must be a trusted, hardened node.

**Phase 2 — Dual-stack nodes:**

- An updated `pool.ko` implements both versions' handshakes.
- The version field in the INIT packet determines which crypto suite is used.
- Nodes prefer version 6 but accept version 5 connections from legacy peers,
  following §13.9 of `spec/PROTOCOL.md`: a node records each known peer's
  maximum supported version and refuses a lower one from that peer.
- Bridges are no longer needed between dual-stack nodes.

**Phase 3 — Version 5 deprecation:**

- After a defined transition period, nodes reject version 5 connections.
- Version 5 bridges are decommissioned.
- The version 5 crypto suite is removed from the module to eliminate attack
  surface.

### 6.3 Deprecation Timeline for the Previous Version

| Milestone | Action |
|-----------|--------|
| v6 release | v6 available. v5 still default. Bridge coexistence begins. |
| v6 release + 6 months | v6 becomes default for new sessions. v5 accepted but deprecated. Warning logged for v5 connections. |
| v6 release + 12 months | v5 acceptance disabled by default. Operators can re-enable it via a module parameter for legacy compatibility. |
| v6 release + 18 months | v5 support removed from codebase. |

### 6.4 What Stays the Same Across Versions

A crypto-only transition should leave the following unchanged:

- Where the version lives: the upper four bits of the first header byte, so
  every version can recognize, and refuse, every other
- ioctl API for userspace tools
- `/proc/pool/*` interface
- Change journal format and SHA256-chained audit trail
- Telemetry structure and heartbeat semantics
- Bridge, shim, vault, and relay tool interfaces

Version 5 was more than a crypto transition: it shrank the header from 80 to
48 bytes, dropped the separate packet MAC, and made the connect ioctl take the
peer's expected address.

---

## 7. Reserved Resources for Future Versions

| Resource | Capacity | Current Use | Available |
|----------|----------|-------------|-----------|
| Version field (4 bits) | 16 values (0–15) | 5 in use; 1–4 retired; 0 never assigned | 10 values (6–15) |
| Packet types 0xC–0xF | 4 types | Unassigned (0xC was version 4's INTEGRITY); an unknown type that opens is ignored | 4 types |
| Flag bits 13–15 | 3 bits | Must be zero; a packet with one set is refused | 3 bits |
| `reserved0` header byte | 8 bits | Zero when sent; authenticated with the header, not otherwise read | 8 bits |
| `reserved1` header byte | 8 bits | As `reserved0` | 8 bits |

These reserved fields provide extension points for future versions without
changing the header size (48 bytes). Because a version 5 receiver does not
read the reserved bytes, a later version cannot use them to make a version 5
node refuse something; the reserved flag bits can.

---

## 8. Cipher Agility Roadmap (P12)

Each wire version has one fixed cipher suite; version 5's is X25519 +
ML-KEM-768, ChaCha20-Poly1305 and HKDF-SHA256, with Ed25519 identities, and
**no algorithm negotiation** (see §6.1). If any primitive is broken, the
entire protocol version must be replaced — not patched with a fallback cipher.

This section records *possible future directions* for versions after 5.
Nothing here applies to version 5 nodes; version 5 MUST NOT implement cipher
negotiation, cipher suite fields, or runtime algorithm selection.

### 8.1 Cipher Suite Identifiers (documentation only)

Each protocol version ships a **single fixed cipher suite**. The identifiers
below are for documentation and bridge interoperability, not for runtime
negotiation between endpoints.

| ID | AEAD | Key Exchange | Packet authentication | Wire version |
|----|------|-------------|-----|------------------|
| 0x01 | ChaCha20-Poly1305 | X25519 | HMAC-SHA256 and the AEAD tag | 1, 2 and 4 (historical; no engine speaks them) |
| 0x02 | ChaCha20-Poly1305 | X25519 + ML-KEM-768 | HMAC-SHA256 and the AEAD tag | 3 (historical; post-quantum was opt-in) |
| 0x03 | ChaCha20-Poly1305, one key per direction | X25519 + ML-KEM-768, always | The AEAD tag, which covers the header | 5 (current) |

The wire version is the upper four bits of the header's `ver_type` byte
(`common/pool_proto.h`), not a separate suite byte, and the identifiers above
are documentation only — no C source reads them. `POOL_VERSION` is **5** in
`common/pool_proto.h` and `linux/pool.h` alike. There is no longer a separate
post-quantum version number (`POOL_VERSION_PQC`, 3): version 5 runs
ML-KEM-768 in every handshake, so there is nothing to opt into.

Additional identifiers (e.g., AES-256-GCM variants) would only be assigned
when a concrete protocol version requires them.

**The policy tension, stated plainly.** A fixed suite with no negotiation
(`POOL_POLICY_NO_NEGOTIATION`, `common/pool_crypto_policy.h`) means a
future version is **additive, not a fallback**. A new suite does not give an
endpoint a second option to fall back to; it gives a bridge something to
bridge *to*. That is what §6.2 assumes — the bridge terminates one version and
initiates another. Today there is one version: `pool_bridge`'s
`--pool-version` accepts only 5, and the connect ioctl refuses any other
with `-EPROTONOSUPPORT`.

From the integrity side, `linux/pool_pqc.c` is compiled in by `linux/Kbuild`,
and all three of its functions run: `pool_pqc_keygen` at load
(`linux/pool_main.c`), `pool_pqc_encaps` on the initiator's side of every
handshake and `pool_pqc_decaps` on the responder's (`linux/pool_session.c`).
The version accessors it used to carry, which nothing called, are gone. The
node's ML-KEM secret key lives in module memory for the life of the load, so
the KEM raises the same RT-C0* failure modes as the X25519 keys — chiefly
RT-C02 (authentication bypass) and RT-C03 (key extraction).

The arithmetic behind those functions was split out to
`linux/pool_mlkem.c` — a FIPS 203 core with no allocator, no crypto API and
no RNG, taking its randomness as an argument — and `linux/pool_pqc.c` is
the wrapper that draws it and owns the error paths. That split is what
gave the KEM a behavioural test (`tests/unit/test_pqc.c`, which diffs the
core against PQClean's reference implementation byte for byte) in place of
the source-text greps it had before; see §5.1 of `COMPLETION_PLAN.md`.

### 8.2 Version Compatibility (replaces "Negotiation Rules")

POOL nodes do **not** negotiate cipher suites. Every packet's header carries
its protocol version (the `ver_type` byte, §2 of `spec/PROTOCOL.md`).
Compatibility rules:

1. A node MUST refuse a handshake at a version it does not implement
   (VERSION_MISMATCH). A node that implements more than one version MUST
   follow §13.9 of `spec/PROTOCOL.md`.
2. Cross-version communication is handled by a bridge (§6.2), which
   terminates one version on each side and re-encrypts between them.
3. There is no "downgrade" or "upgrade" at the endpoint level.

### 8.3 Emergency Cipher Rotation (Response to a Primitive Break)

If a critical break is discovered in a version 5 primitive (e.g.,
ChaCha20-Poly1305):

1. Issue a new protocol version (6) that uses the replacement primitive.
2. Deploy bridges to mediate version 5 ↔ 6 traffic during the transition
   (§6.2).
3. Migrate all nodes to version 6.
4. Deprecate and remove version 5 per the timeline in §6.3.

This approach preserves the fixed-cipher-suite design while allowing the
network to survive a primitive break.

---

## 9. References

- `spec/PROTOCOL.md` — The protocol specification (wire version 5)
- `spec/RUNTIME_INTEGRITY.md` — Runtime integrity failure modes and tenets
- `spec/MIGRATION.md` — Three-phase TCP → POOL migration strategy
- `spec/OPERATORS.md` — Relay operator incentive structure
- `spec/STALLED_PROTOCOLS.md` — Analysis of 18 failed transport protocols
- `linux/pool_crypto.c` — Cryptography implementation
- `linux/pool.h` — Protocol constants and data structures
