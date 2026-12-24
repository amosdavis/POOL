# POOL Protocol Specification v1.0
## Protected Orchestrated Overlay Link

### 1. Overview

POOL is a secure, self-healing transport protocol designed to eliminate the systemic
failures of TCP/IP networking. It operates as IP Protocol Number 253 (experimental)
and provides:

- **Mandatory mutual authentication** on every connection (no trust-by-default)
- **Always-on encryption** with no plaintext mode
- **Stateless handshake** immune to SYN flood / resource exhaustion attacks
- **Cryptographic sequence numbers** preventing hijacking, prediction, and RST injection
- **Self-describing 256-bit addresses** with embedded node identity (no address exhaustion)
- **Automatic MTU discovery** with no silent drops
- **Built-in telemetry** (latency, loss, jitter per-flow)
- **Atomic configuration with automatic rollback** at the protocol level
- **Change journaling** for every state transition
- **Vendor-neutral canonical behavior** — single specification, no vendor-specific defaults

### 2. Packet Format

All POOL packets share a common header. Multi-byte fields are big-endian (network order).

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (4)  |  Type (4)     |          Flags (16)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Sequence Number (64)                     |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Acknowledgment (64)                      |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Session ID (128)                         |
|                                                               |
|                                                               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Timestamp (64)                           |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Payload Length (16)    |    Channel (8)  | Reserved (8)|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      HMAC (256)                               |
|                         ...                                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Payload (variable)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Total header size: 80 bytes** (without payload)

#### Field Descriptions:

| Field | Bits | Description |
|-------|------|-------------|
| Version | 4 | Protocol version (currently 4: §3, §14) |
| Type | 4 | Packet type (see §2.1) |
| Flags | 16 | Bitfield flags (see §2.2) |
| Sequence | 64 | Cryptographic sequence number (CSPRNG-derived) |
| Ack | 64 | Acknowledges peer's last received sequence |
| Session ID | 128 | Unique session identifier (generated during INIT) |
| Timestamp | 64 | Nanosecond-precision monotonic clock for RTT/jitter |
| Payload Len | 16 | Length of encrypted payload in bytes |
| Channel | 8 | Multiplexed channel within session (0-255) |
| Reserved | 8 | Must be zero, for future use |
| HMAC | 256 | HMAC-SHA256 over entire header + payload (pre-encryption) |

### 2.1 Packet Types

| Value | Name | Description |
|-------|------|-------------|
| 0x0 | INIT | Connection initiation (contains ephemeral public key) |
| 0x1 | CHALLENGE | Server challenge (contains puzzle + server ephemeral key) |
| 0x2 | RESPONSE | Client puzzle solution + key agreement completion |
| 0x3 | DATA | Encrypted application data |
| 0x4 | ACK | Pure acknowledgment |
| 0x5 | HEARTBEAT | Keepalive with embedded telemetry |
| 0x6 | REKEY | Session key rotation (payload: be64 epoch ‖ 32-byte X25519 key, §13.6) |
| 0x7 | CLOSE | Graceful authenticated close |
| 0x8 | CONFIG | Configuration change announcement |
| 0x9 | ROLLBACK | Atomic rollback to previous configuration |
| 0xA | DISCOVER | Network/MTU/peer discovery |
| 0xB | JOURNAL | Change journal synchronization |
| 0xF | RESERVED | Reserved for future use |

### 2.2 Flags

| Bit | Name | Description |
|-----|------|-------------|
| 0 | ENCRYPTED | Payload is encrypted (always set after handshake) |
| 1 | COMPRESSED | Payload is compressed before encryption |
| 2 | PRIORITY | High-priority packet (QoS) |
| 3 | FRAGMENT | This is a fragment of a larger message |
| 4 | LAST_FRAG | This is the last fragment |
| 5 | REQUIRE_ACK | Sender requires explicit acknowledgment |
| 6 | TELEMETRY | Heartbeat contains telemetry data |
| 7 | ROLLBACK_READY | Node supports atomic rollback |
| 8 | CONFIG_LOCKED | Configuration changes are frozen |
| 9 | JOURNAL_SYNC | Journal synchronization in progress |
| 10-15 | RESERVED | Must be zero |

### 3. Connection Establishment (Stateless Handshake)

Unlike TCP's 3-way handshake which allocates server resources on SYN receipt,
POOL uses a **stateless challenge-response** that allocates ZERO server resources
until the client proves it can receive replies and solve a computational puzzle.
Protocol version 4 (the only version a browser client speaks) also makes the
server prove **who it is** before the client spends any work. Version 4 is
version 2 (this handshake and these packet formats) with mandatory flow
control (§14); version 3 is version 2 with an ML-KEM-768 key in the CHALLENGE
and its ciphertext in the RESPONSE (§3.1). Each end refuses a packet of any
other version with CLOSE `POOL_ERR_VERSION_MISMATCH` 0x0A, so a peer is turned
away at its first INIT, before any puzzle work. Byte layouts:
`common/pool_hs2.h`; test vectors: `tests/vectors/hs2-vectors.json`.

### 3.1 The v3 Post-Quantum Handshake

Version 3 changes nothing about the handshake above except where the ML-KEM-768
material rides, so the two versions share one transcript, one key schedule and
one set of vectors:

| Field | v2 | v3 |
|-------|----|----|
| CHALLENGE `kem_pk` | absent | the responder's static ML-KEM-768 public key, at offset 220, before the KEL chunk |
| RESPONSE `kem_ct` | absent | the 1088-byte ciphertext, after the proof, before the node identity block |
| `th0` | 11 fields | the same 11 plus `kem_pk` |
| `master` | `HKDF(th2, es‖ss‖ee‖se)` | `HKDF(th2, es‖ss‖ee‖se‖kem_ss)` |

The responder holds a **static** keypair, generated when the module loads, and
the client encapsulates against the key it reads from the CHALLENGE. A static
key is the only shape the packet budget allows: `POOL_HS_INIT_LEN` is 1200 bytes
and every handshake message is one segment, so 104 bytes of INIT plus a
1184-byte client KEM key would not fit an INIT at all.

`kem_pk` is bound into `th0`, so a substituted key fails the sealed seed's seal
open. `kem_ss` is **not** in the transcript — the responder computes `th0`
before it sees the ciphertext — but it is in the `master` derivation, so a wrong
one changes every key and the ACK's `confirm` fails to verify.

The initiator states its version in the INIT and the responder answers at that
version; nothing is negotiated. A responder without a KEM key refuses v3 with
CLOSE `VERSION_MISMATCH`, and still serves v2 clients.

```
Client                                         Server (stateless)
  |                                              |
  |--- INIT (E_c, C, addr_C, KEL offset, pad) -->|  allocates NOTHING
  |                                              |  seed = HMAC(epoch secret,
  |                                              |    client_ip, ts, INIT fields)
  |<-- CHALLENGE (S, addr_S, certificate,        |  still ZERO state
  |      difficulty, epoch, sealed seed,         |
  |      key event log chunk) -------------------|
  |  [repeat INIT/CHALLENGE until the whole      |
  |   key event log has arrived]                 |
  |                                              |
  |  Client checks, BEFORE any puzzle work:      |
  |   - the key event log verifies and its AID   |
  |     derives addr_S (section 5)               |
  |   - addr_S is the address it expects         |
  |   - the log's current key certifies S        |
  |   - the seed opens with X25519(e_c, S)       |
  |  then solves the puzzle and proves C         |
  |                                              |
  |--- RESPONSE (echoed fields, nonce, proof) -->|  recomputes seed, checks
  |                                              |  puzzle, replay, proof;
  |                                              |  NOW allocates the session
  |<-- ACK (E_s, confirmation; new session id) --|
  |                                              |
```

- **INIT** carries the client's ephemeral key E_c, its static key C, its address
  addr_C (derived from C for ephemeral clients) and an offset into the server's
  key event log. Its header timestamp is the client's wall clock (+-30 s, P10).
  The client pads INIT: a CHALLENGE is never longer than the INIT it answers,
  so the handshake cannot be used for amplification.
- **CHALLENGE** carries the server's RAM-only X25519 handshake key S (made at
  every module load), its address addr_S, a certificate in which the current
  key of the server's key event log signs S, the puzzle difficulty (16-24 bits,
  P11) and epoch (300 s, P02), the client IP the server saw, the puzzle seed
  sealed with ChaCha20-Poly1305 under a key from X25519(e_c, S), and a chunk of
  the key event log.
- **RESPONSE** echoes the INIT fields and the epoch, and carries the puzzle
  nonce (SHA-256(seed || nonce) with the required leading zero bits) and a proof
  that the client holds C. Node clients also send their own certificate and
  key event log.
- **ACK** carries the server's ephemeral key E_s and a confirmation over the
  whole transcript. The session key comes from all four X25519 results
  (e_c-S, c-S, e_c-E_s, c-E_s).
- A refusal is a CLOSE with a one-byte reason (AUTH_FAIL, OVERLOAD,
  VERSION_MISMATCH). It is not authenticated: a reason, never proof.

**Why this prevents SYN floods:** The server never stores state for unanswered
connections. The challenge is derived from a keyed hash of the client address and
a rotating server secret — the server can regenerate it statelessly. The client
must solve a hash-based puzzle (difficulty adjustable under load) to prove it is
willing to spend CPU, deterring volumetric attacks.

**Why this prevents IP spoofing:** The client must receive the CHALLENGE packet
to proceed. A spoofed source IP means the challenge goes to the wrong host.

**Why a client cannot be made to work for an impostor:** only the holder of the
certified handshake key can seal a seed the client can open, and the
certificate is checked against the key event log that proves the address the
client asked for.

### 4. Cryptography

#### 4.1 Key Exchange
- X25519 (Curve25519 Diffie-Hellman) for ephemeral key agreement
- Both sides generate ephemeral keypairs per session
- Shared secret derived via ECDH, then HKDF-SHA256 for key derivation

#### 4.2 Symmetric Encryption
- ChaCha20-Poly1305 AEAD for all payload encryption
- 256-bit session key, 96-bit nonce derived from sequence number
- The nonce is the concatenation of the first 4 bytes of the HMAC key
  (per-session, unique) and the 8-byte big-endian sequence number, built
  in place per packet (`linux/pool_crypto.c:1075`, mirrored on the decrypt
  path at `:1134`). It is a concatenation, not an HKDF expansion, and the
  4-byte prefix is drawn from the HMAC key rather than randomised
  independently; the uniqueness argument rests entirely on the sequence
  number. The same construction is what rules out a direction bit (§13.1
  states the layout normatively, so XORing one into `nonce[0:4]` breaks it
  word for word): the AEAD key is deliberately *not* split per direction,
  and the two-time-pad the two directions could meet at one
  (key, nonce) pair is already closed by the sequence construction — the
  header carries the seq the AEAD used on the wire in both directions
  (`linux/pool_crypto.c:1063-1074`).

#### 4.3 Packet Authentication
- HMAC-SHA256 over (header + plaintext_payload) using session HMAC key
- HMAC key derived separately from session key via HKDF
- Prevents header manipulation, RST injection, and sequence corruption

#### 4.4 Key Rotation
- Automatic REKEY every 2^32 packets or 1 hour (whichever first)
- New ephemeral ECDH exchange within encrypted session
- Old keys zeroed from memory immediately after rotation
- Each REKEY carries a monotonically increasing epoch as a big-endian
  64-bit prefix, followed by the initiator's 32-byte X25519 key
  (`be64(epoch) || pubkey`); receivers refuse a REKEY whose epoch is not
  strictly greater than the last accepted one (§13.6)

#### 4.5 Sequence Numbers
- Initial sequence number: output of CSPRNG (cryptographically secure),
  masked below 2^62 on both engines so the counter stays clear of 2^63
  (`POOL_KM_SEQ_INIT_MASK`, `windows/driver/pool_km_crypto.c:138-140`;
  mirrored on the Linux engine at `linux/pool_crypto.c`, whose
  `pool_crypto_derive_keys()` applies the same mask and whose send path
  stops at the 2^63 limit §13.1 sets)
- Subsequent: the counter increments by one per packet
  (`pool_crypto_next_seq()`, `linux/pool_crypto.c:1223-1235`)
- Unpredictable to external observers, prevents prediction attacks
- 64-bit space: no wraparound concern in practice
- No key encrypts the sequence. An earlier draft of this section described
  `seq = AES-CTR(counter, seq_key)`; no implementation ever did that. The
  `"pool-seq-key"` HKDF expansion derived the key and nothing read it, and it
  has now been removed from the implementations that carried it — the kernel
  (`linux/pool_crypto.c:950-997`, with the reasoning recorded at
  `:968-975`) and the Windows driver (`windows/driver/pool_km_crypto.c:113-129`,
  whose comment at `:104-112` carries the same RT-C04 rationale). Every engine
  therefore
  derives exactly two session keys, and there is no engine divergence to
  document: the label was never on the wire and the derived bytes were never
  used. What is protocol-visible is only what §4.5's first bullet says — the
  start comes from the CSPRNG.

### 5. Addressing

POOL uses 256-bit self-describing addresses (`common/pool_ident.h`):

```
[8-bit type: 1 node, 2 ephemeral][8-bit format: 2][8-bit sec][8-bit zero]
[64-bit: organization/network ID]
[64-bit: subnet/segment ID]
[64-bit: node ID]
[32-bit: checksum (CRC-32 of the first 28 bytes)]
```

**Properties:**
- **No exhaustion**: 2^256 address space
- **No conflicts**: Node ID derived from the node's identifier = globally unique
- **Self-authenticating**: anyone can check that a key event log owns an address,
  with no certificate authority, DNS, blockchain or witness servers
- **No NAT needed**: Addresses are globally unique, end-to-end reachable
- **Built-in subnetting**: Organization and segment fields provide hierarchical structure
- **Checksum**: CRC32 catches typos and misconfiguration in manual entry (it is not
  a security check)

#### 5.1 Node identity (key event log)

A node's identity is a key event log in the style of KERI, in POOL's own fixed
binary format: 212-byte events (148-byte body + Ed25519 signature), at most 64.

- The **inception** event names the first Ed25519 signing key, commits to the
  next one by digest (pre-rotation), and fixes sec, organization and segment.
- Each **rotation** event reveals the key the event before it committed to, is
  signed by that key, and commits to the following key.
- The **AID** is the digest of the inception event and never changes. The node
  ID is the first 8 bytes of SHA-256("pool-v2-node-id" || AID). **sec** makes
  forging cost more: SHA-256("pool-v2-sec" || AID) must have 16 x sec leading
  zero bits (sec 0-3).
- The current signing key stays on the node (`/var/lib/pool/identity`, created
  by `poolctl identity new`); the next key belongs offline with the owner.
  If the current key is lost or stolen, the owner rotates to the next key and
  the address stays the same. Software updates do not need the owner.
- The signing key never encrypts traffic: at every module load the node makes a
  new RAM-only X25519 handshake key, and the current signing key certifies it
  (`poolctl identity load`).
- Peers remember the highest key event they have seen for each AID and refuse
  an older one, so a rotated-away key cannot be replayed with a truncated log.

**Ephemeral addresses** (type 2) belong to clients without an identity: the node
ID is SHA-256("pool-v2-eph-id" || C)[0:8] of the client's per-connection static
key C, and organization and segment are zero.

### 6. MTU Discovery & Fragmentation

- DISCOVER packets probe the path MTU using binary search
- No "silent drops" — every fragment requires HMAC verification
- Fragment reassembly with cryptographic ordering (no misordering attacks)
- A reassembled message is complete only when the slots tracked for it
  cover every byte of the announced total: reassembly MUST track received
  byte coverage per slot (not merely a LAST_FRAG flag), MUST reject
  zero-length fragments, MUST NOT treat LAST_FRAG as completing a message
  with holes, and MUST cap received bytes at the announced total (§13.4)
- Minimum MTU: 512 bytes (header + minimum payload)
- MTU re-probed every 60 seconds and on any packet loss detection
- PMTU cached per-session with graceful degradation

### 7. Built-in Telemetry (Self-Monitoring)

Every HEARTBEAT packet (sent every 5 seconds by default) starts with this
56-byte big-endian telemetry block:

```
struct pool_telemetry {
    uint64_t rtt_ns;           // Round-trip time in nanoseconds
    uint64_t jitter_ns;        // Jitter (RTT variance)
    uint32_t loss_rate_ppm;    // Packet loss in parts-per-million
    uint32_t throughput_bps;   // Current throughput estimate
    uint16_t mtu_current;      // Current path MTU
    uint16_t queue_depth;      // Local send queue depth
    uint64_t uptime_ns;        // Session uptime
    uint32_t rekey_count;      // Number of key rotations completed
    uint32_t config_version;   // Current configuration version
    uint32_t state_digest;     // CRC-32 of the session state (T4)
    uint64_t journal_head;     // Change journal chain head commitment (T7)
};
```

In version 4 the credit block of §14.4 follows it, and extra HEARTBEATs are
sent when §14.4 calls for them.

**This eliminates:**
- Need for external monitoring tools to detect degradation
- Blind spots during network changes
- Inability to baseline before/after changes

### 8. Atomic Configuration & Rollback

POOL nodes maintain a versioned configuration state:

```
struct pool_config {
    uint32_t version;          // Monotonically increasing version
    uint32_t prev_version;     // Previous version for rollback
    uint8_t  config_hash[32];  // SHA-256 of serialized config
    uint8_t  prev_hash[32];    // Hash of previous config
    uint64_t timestamp;        // When this config was applied
    uint64_t rollback_deadline; // Auto-rollback if not confirmed by this time
    // ... config fields ...
};
```

**Mechanism:**
1. CONFIG packet proposes new configuration with `rollback_deadline`
2. Peer applies new config **tentatively**
3. If confirmation is not received before deadline → silence is treated as
   confirmation, not failure (spec §13.7, P07). Only an explicit ROLLBACK
   packet rolls a config back.
4. Rollback restores exact previous state (config + prev_hash verified)
5. All config changes are recorded in the change journal

**This eliminates:** Unsaved configs, untested rollbacks, configuration drift,
and the "change window ran out" problem.

### 9. Change Journal

Every POOL node maintains an append-only journal of state changes:

```
struct pool_journal_entry {
    uint64_t timestamp;
    uint32_t config_version_before;
    uint32_t config_version_after;
    uint8_t  change_hash[32];
    uint16_t change_type;      // CONNECT, DISCONNECT, CONFIG, REKEY, ERROR, etc.
    uint16_t detail_length;
    uint8_t  detail[64];       // Serialized change details, bounded by
                               // POOL_JOURNAL_DETAIL_MAX (64 bytes)
};
```

Each entry's `change_hash` is
`SHA-256([prev change_hash (32 bytes, only when this is not the first
entry)] ‖ timestamp (8 bytes, LE) ‖ change_type (2, LE) ‖
config_version_before (4, LE) ‖ config_version_after (4, LE) ‖
detail_length (2, LE) ‖ detail)`, so the chain is recomputable from
the exported journal rows (`/proc/pool/journal` on Linux). If the
hashing transform is unavailable the entry is stamped with 32 bytes of
`0xA5` and the chain is flagged degraded rather than left zeroed.

Journals are synchronized between peers via JOURNAL packets and provide:
- Complete audit trail (compliance: SOX, PCI-DSS, HIPAA)
- Before/after diffs for every change
- Forensic analysis capability
- Automatic documentation of all network state transitions

### 10. Error Handling

POOL never silently drops packets. Every error condition produces:
- A logged journal entry
- A telemetry counter increment
- An optional encrypted error notification to the peer

Error categories:
| Code | Category | Description |
|------|----------|-------------|
| 0x01 | AUTH_FAIL | Authentication/HMAC verification failed |
| 0x02 | DECRYPT_FAIL | Decryption failed |
| 0x03 | SEQ_INVALID | Sequence number outside valid window |
| 0x04 | FRAG_TIMEOUT | Fragment reassembly timed out |
| 0x05 | MTU_EXCEEDED | Packet exceeds negotiated MTU |
| 0x06 | CONFIG_REJECT | Configuration change rejected by policy |
| 0x07 | REKEY_FAIL | Key rotation failed |
| 0x08 | JOURNAL_FULL | Journal storage exhausted |
| 0x09 | OVERLOAD | Node is overloaded (backpressure signal), or its peer sent past its credit (§14.5) |
| 0x0A | VERSION_MISMATCH | Protocol version incompatible |
| 0x0B | SESSION_FULL | No session slot available for the requested session |

### 11. Security Vulnerability Response

See [`SECURITY.md`](SECURITY.md) for the complete vulnerability response playbook,
including triage procedures, emergency patching, crypto-specific incident playbooks,
and version transition guidance.

### 12. IPv6 Support

POOL provides full native IPv6 support across the entire stack. IP addresses are
not carried in POOL packet headers — the underlying TCP transport layer handles
network addressing. This means the wire protocol is unchanged between IPv4 and IPv6.

#### 12.1 Internal Address Representation

All IP addresses are stored internally as 128-bit (16-byte) values:

- **IPv4 addresses** are stored as IPv4-mapped IPv6: `::ffff:x.x.x.x`
- **IPv6 addresses** are stored natively as 16 bytes
- An `addr_family` field (`AF_INET` or `AF_INET6`) accompanies each address
- Helper functions `pool_ipv4_to_mapped()`, `pool_mapped_to_ipv4()`, and
  `pool_addr_is_v4mapped()` handle conversions

#### 12.2 Dual-Stack Listener

The kernel module's TCP listener uses `AF_INET6` with `IPV6_V6ONLY=0`:

- Accepts both IPv4 and IPv6 connections on a single socket
- IPv4 clients appear as `::ffff:x.x.x.x` in the peer address
- No separate IPv4 listener is needed

#### 12.3 Crypto IP Binding

The proof-of-work puzzle in the handshake binds to the client's IP address.
The puzzle input uses the full 16-byte address (28 bytes total: 16-byte address +
8-byte server secret + 4-byte timestamp). This applies identically to IPv4-mapped
and native IPv6 addresses.

#### 12.4 Ioctl Interface

The `pool_connect_req` structure uses:
- `peer_addr[16]` — 128-bit destination address
- `addr_family` — `AF_INET` or `AF_INET6`
- `peer_port` — destination port

The `pool_session_info` structure reports the same fields for active sessions.

#### 12.5 Raw Socket Path

The raw IP socket transport (protocol 253) remains IPv4-only. IPv4-mapped
addresses are converted at the boundary using the helper functions. Raw socket
transport for IPv6 is not currently implemented.

#### 12.6 Userspace Tools

All CLI tools (`poolctl`, `pool_test`, `pool_vault`, `pool_relay`, `pool_bridge`,
`pool_migrate`) accept IPv6 addresses, bracketed IPv6 literals (`[::1]`), and
hostnames via `getaddrinfo()`. Display output uses `inet_ntop()` with column
widths accommodating the longer IPv6 address format.

### 13. How POOL Addresses Each Documented Failure Category

| Failure Category | TCP/IP Problem | POOL Solution |
|-----------------|---------------|---------------|
| No built-in security | Trust-by-default | Mandatory mutual auth + encryption |
| IP Spoofing | Unverified source | Challenge-response proves reachability |
| SYN Flood | Stateful handshake | Stateless challenge, zero pre-allocation |
| Sequence prediction | Predictable ISN | CSPRNG + encrypted counter sequences |
| RST Injection | Unauth'd control | All packets HMAC-authenticated |
| No encryption | Plaintext default | ChaCha20-Poly1305 always-on |
| MITM attacks | No channel binding | ECDH key agreement + HMAC |
| Header manipulation | No header auth | HMAC-SHA256 covers entire packet |
| Address exhaustion | 32-bit IPv4 | 256-bit self-describing addresses |
| Address conflicts | DHCP/static clash | Crypto-derived globally unique IDs |
| MTU silent drops | PMTUD failures | Active probing + mandatory fragmentation |
| No monitoring | External tools only | Built-in per-flow telemetry |
| Config drift | No versioning | Atomic versioned config with rollback |
| No audit trail | External logging | Built-in change journal |
| Unsaved config | Volatile state | Persistent versioned config state |
| Vendor lock-in | Proprietary CLIs | Single open specification |
| BGP hijacking | No route auth | Crypto-bound addresses verify origin |
| DNS dependency | Separate service | Embedded peer discovery, no DNS needed |
| Cascading failure | No backpressure | OVERLOAD signal + built-in flow control (§14) |
| Change window risk | No auto-rollback | Deadline-based automatic rollback |

### 13. Security Amendments (P01–P13)

The following amendments address 13 protocol-level failure modes identified
during comprehensive security analysis. All are normative requirements for
compliant implementations.

#### 13.1 Nonce Construction (P01)

The 96-bit nonce for ChaCha20-Poly1305 MUST be constructed as:

```
nonce[0:3]  = hmac_key[0:4]   (session-unique prefix)
nonce[4:11] = big-endian(seq)  (64-bit sequence number)
```

Implementations MUST trigger rekeying before the sequence counter reaches
2^63 to prevent nonce reuse. After rekeying, the new hmac_key provides a
fresh prefix, guaranteeing nonce uniqueness across key epochs.

**Rationale:** Using zero bytes for nonce[0:3] (as in earlier drafts) reduces
the effective nonce space by 32 bits, increasing collision probability across
concurrent sessions.

#### 13.2 Challenge Secret Rotation (P02)

The server MUST rotate its challenge secret at least every 300 seconds
(5 minutes). During rotation, the server MUST accept challenges generated
with the previous secret for a grace period of 2× the rotation interval
(10 minutes) to avoid rejecting in-flight handshakes.

**Rationale:** Without rotation, captured challenge parameters could be
solved offline and replayed indefinitely.

#### 13.3 HMAC Verification Timing (P03)

All HMAC verification MUST use constant-time comparison
(`crypto_memneq` in kernel, `CRYPTO_memcmp` in userspace). Standard
`memcmp` MUST NOT be used for any authentication tag or HMAC comparison.

**Rationale:** Variable-time comparison leaks tag bytes via timing
side-channels, enabling byte-by-byte forgery.

#### 13.4 Fragment Resource Limits (P04)

Implementations MUST enforce:
- Maximum 16 concurrent fragment reassembly slots per peer
- Maximum 5-second timeout per incomplete fragment sequence
- LRU eviction when all fragment slots are occupied
- Total fragment buffer memory capped at 16 × MTU per peer
- Full byte-coverage completion: a slot completes a message only when the
  bytes received across its fragments cover every byte of the announced
  total. Zero-length fragments MUST be rejected, LAST_FRAG alone MUST NOT
  complete a message with holes, and the received count MUST be capped at
  the announced total so a peer cannot drive reassembly past it.

The timeout MUST fire while the peer is silent. An implementation that only
checks for expired sequences once a packet arrives lets an idle peer hold a
slot, its credit and its memory indefinitely, so the limit is measured
against the incomplete sequence's own clock and not against traffic.

**Rationale:** Without limits, an attacker can exhaust reassembly memory
with many small fragment sequences that are never completed — and a limit
that needs traffic to be enforced is not a limit at all.

#### 13.5 MTU Probe Rate Limiting (P05)

DISCOVER packets used for MTU probing MUST be rate-limited to at most
1 probe per second per peer. Probe responses MUST only be accepted from
peers with established sessions (authenticated by session HMAC).

**Rationale:** Unauthenticated probes can be amplified by spoofing,
causing exponential probe storms between peers.

#### 13.6 Rekey Tie-Breaking (P06)

When both peers initiate REKEY simultaneously, the peer with the
lexicographically lower session_id MUST proceed as the rekey initiator.
The other peer MUST abort its rekey attempt and process the received
REKEY as a responder. Each rekey MUST include a monotonically increasing
epoch number to disambiguate key material.

**Wire format:** the REKEY payload is a big-endian 64-bit epoch followed
by the initiator's 32-byte X25519 public key (`be64(epoch) || pubkey`,
40 bytes). Receivers MUST refuse a REKEY whose epoch is not strictly
greater than the last accepted one for the session, so a replayed or
stale REKEY can never roll a session back to an older key epoch.

**Tie-break:** when both peers initiate REKEY at the same time, the peer
with the lexicographically lower session_id proceeds as initiator; the
other peer MUST abort its own attempt and process the received REKEY as a
responder. The epoch check above is what makes a simultaneous-initiation
collision recoverable rather than fatal: whichever REKEY arrives first
installs its epoch, and the loser's REKEY (if it carries a non-greater
epoch) is refused instead of double-installing key material.

**Rationale:** Without deterministic tie-breaking, both peers may use
inconsistent key material for intermediate packets.

#### 13.7 Config Rollback Semantics (P07)

If no CONFIG_CONFIRM is received within the rollback deadline,
implementations MUST treat silence as confirmation (not as failure).
The CONFIG sender MUST retry the confirmation request at least 3 times
with exponential backoff (1s, 2s, 4s) before the deadline expires.

**Rationale:** An attacker who can suppress a single packet should not
be able to force a rollback to a less secure configuration.

#### 13.8 INIT Replay Protection (P10, P11)

INIT packets MUST include a 64-bit nanosecond timestamp. The server
MUST reject INIT packets with timestamps more than ±30 seconds from
the server's current time. The puzzle difficulty MUST be at least 16
(requiring 2^16 hash operations on average) to prevent free INIT spam.

**Rationale:** Without timestamps, captured INIT packets can be replayed
indefinitely. Without minimum difficulty, INIT→CHALLENGE spam has zero
computational cost.

#### 13.9 Version Downgrade Prevention (P13)

After a successful handshake with a peer,
implementations MUST record the peer's maximum supported version.
Subsequent connections from that peer at a lower version MUST be
rejected with a CLOSE packet containing error code VERSION_DOWNGRADE.

**Rationale:** An active attacker could strip the post-quantum
negotiation, forcing peers into X25519-only mode which lacks
post-quantum protection.

**Implementation (partial):** the rule is normative, not negotiated —
`POOL_POLICY_NO_NEGOTIATION` (`common/pool_crypto_policy.h:55`). No
implementation records a peer's maximum version: each side pins
`POOL_VERSION` 4 and refuses anything else, per packet on an established
session (`linux/pool_net.c:296`) and with a CLOSE at handshake
(`linux/pool_session.c:1318-1321`, `windows/driver/pool_km_session.c:2690`).
So a downgrade attempt never reaches a recorded high-water mark, and
there is no negotiation to strip — the version is checked, not agreed.
On the raw transport a mismatch is `-EPROTOTYPE`; on a session it is
`-EPROTONOSUPPORT` after the CLOSE.

The CLOSE code is also named differently in code: both engines send
`POOL_ERR_VERSION_MISMATCH` 0x0A (`linux/pool.h:179`,
`windows/driver/pool_km_internal.h:49-50`, and the error table at §10 lists
the same name at 0x0A), and `VERSION_DOWNGRADE` appears in this section and
nowhere else. The P13 test asserts the spec text, not the behaviour
(`tests/steps/failure_mode_steps.go:946-947` greps this file for the string
`VERSION_DOWNGRADE`). §3 names the code as the implementations spell it.

The rationale above also names v2 as the post-quantum version. It is not:
`POOL_VERSION` is 4 and `POOL_VERSION_PQC` is 3, and v3 is the post-quantum
one — version 2's handshake plus an ML-KEM-768 key in the CHALLENGE and its
ciphertext in the RESPONSE (§3.1, `common/pool_hs2.h`). See §3.

#### 13.10 Compression Oracle Mitigation (P08)

When the COMPRESSED flag (bit 1) is set, implementations SHOULD be
aware that compression before encryption leaks plaintext information
via ciphertext length (CRIME/BREACH-style attack). Applications
handling secrets (passwords, tokens, keys) SHOULD either:
1. Disable compression for sensitive channels, OR
2. Pad compressed output to fixed block sizes (e.g., 256-byte blocks)

**Rationale:** Compression ratio varies with plaintext content, leaking
information through observable ciphertext sizes.

#### 13.11 Address Checksum Collision Bound (P09)

The CRC32 checksum used in POOL address derivation (§5) has a birthday
bound of approximately 2^16 (~65,536) addresses before a 50% collision
probability. For deployments exceeding 10,000 nodes, implementations
SHOULD upgrade to SHA-256 truncated to its first 4 bytes for address
derivation in protocol v2+.

#### 13.12 Anti-Replay Window (N02)

Implementations MUST maintain a sliding window of at least 64 sequence
numbers. Packets with sequence numbers older than (highest_seen - 64)
MUST be silently discarded. Duplicate sequence numbers within the
window MUST also be discarded.

**Implementation:** the window is a 64-bit bitmap, not a bare floor
comparison — `pool_replay_check()` / `pool_replay_commit()`
(`linux/pool_net.c:241-268`) over `struct pool_replay_window`
(`linux/pool_internal.h:114-120`), and the same algorithm at
`windows/driver/pool_km_session.c:165-194`. A floor test alone
(`remote_seq < expected && expected - remote_seq > 64`) rejects only a
packet too far below the top; it admits a duplicate inside the window
as often as the first copy.

The window is dropped whenever new traffic keys are installed
(`linux/pool_session.c:979` at handshake, `:1843` at rekey;
`pool_km_rekey_install()` on Windows). That is required, not incidental:
the sequence start is re-drawn from the CSPRNG on every epoch (§4.5), so a
window that survived the rekey would be measuring against a floor the new
epoch has no relation to, and roughly half of rekeys would begin below it
with every post-rekey packet silently discarded (L1-02). Windows keeps the
*counter* across rekeys instead of re-drawing it
(`windows/driver/pool_km_internal.h:101-105`); the window is still reset,
and the two engines are deliberately asymmetric here — nothing cross-checks
the choice.

### 14. Flow Control (Receive Credit)

POOL has its own flow control and does not rely on the transport beneath
it. A receiver tells its peer, per channel, how much it may send, and a
sender never sends more. Version 4 (§3) makes this mandatory. There is no
fallback, so there is nothing to downgrade to (§13.9). Before version 4, a
receiver whose queue was full dropped new DATA and the sender was not told
(the "No backpressure" row of §13).

#### 14.1 Credit

Credit is kept per channel and per direction as two running totals since
the session was established:

- **messages**: DATA messages sent on the channel; a fragmented message
  (§6) counts once;
- **bytes**: their payload bytes; a fragmented message counts its whole
  length.

The receiver grants a limit on each total: "you may send up to message M
and byte B on channel c". A sender MUST NOT start a message of L bytes on
channel c unless `sent_msgs + 1 <= M` and `sent_bytes + L <= B`, and it
adds the message to its totals before the message's first packet goes out.
A sender without credit waits, or tells a non-blocking caller that the
call would block. It never discards the message.

Limits only grow. A sender keeps the highest M and B it has been given, so
a repeated, reordered or lost HEARTBEAT can neither grant too much nor take
credit back. Totals and limits are 64-bit, carry across REKEY and end with
the session.

#### 14.2 Starting Credit

When a session is established, each end may send one message of up to
65,535 bytes on channel 0 (M = 1, B = 65,535) and has no credit on any
other channel. Each end MUST send a HEARTBEAT with its limits (§14.4) as
soon as the session is established.

The handshake carries no credit. The server allocates nothing until
RESPONSE (§3), and the protocol version already tells each end that the
other keeps credit.

#### 14.3 Granting Credit

A receiver grants credit only on channels its application receives on
(**subscribed** channels). Channel 0 is subscribed when the session is
established; the application subscribes to other channels and may
unsubscribe. Unsubscribing stops new grants; DATA within credit already
granted is still accepted.

A receiver chooses each channel's **window**: how far past what it has
delivered to its application it grants. It MUST hold memory for everything
it has granted and not yet delivered, and MUST NOT grant more than it can
hold. Once everything that arrived on a subscribed channel has been
delivered, the channel's limits MUST allow at least one more message of
65,535 bytes (`M >= delivered_msgs + 1` and `B >= delivered_bytes + 65535`),
so every channel can make progress by itself, whatever happens on the
others. A receiver that cannot set aside that much for a new channel
refuses the subscription locally.

#### 14.4 HEARTBEAT Credit Block

Limits travel in HEARTBEAT, after the 56-byte telemetry block (§7). The
credit block is big-endian:

```
be16  count              0..64
count times:
  u8    channel
  be64  max_msgs         M
  be64  max_bytes        B
```

A HEARTBEAT whose payload is not exactly 56 + 2 + 17 x count bytes is a
protocol error and is otherwise ignored.

A receiver MUST send a channel's limits:

1. in every periodic HEARTBEAT, for each subscribed channel (at most 64
   per HEARTBEAT; a receiver with more channels uses more HEARTBEATs),
   which repairs any loss; and
2. at once, in an extra HEARTBEAT, when the limits it has granted have
   grown by half the channel's window since it last sent them, or when its
   application has taken everything that arrived on the channel and the
   peer is within half a window (and never less than one 65,535-byte
   message, or one message) of the limits it was told.

Rule 2 means a sender that is waiting for credit never waits for the
periodic HEARTBEAT.

#### 14.5 Overrun

DATA past the limits of its channel, including DATA on a channel without
credit, is a protocol violation. The receiver MUST NOT queue it; it counts
it as a protocol error, records a journal entry and closes the session with
CLOSE OVERLOAD (0x09). The receive-queue bounds stay in place as a backstop
that a peer within its credit never reaches.

Credit bookkeeping: `common/pool_credit.h`; checks: `tests/unit/test_credit.c`.
