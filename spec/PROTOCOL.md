# POOL Protocol Specification (wire version 5)
## Protected Orchestrated Overlay Link

### 1. Overview

POOL is an authenticated, encrypted transport protocol for the connections
TCP carries today. It has two ways onto a network, and both carry the same
packets:

- **IP protocol 253**, POOL's own transport. 253 is one of the two numbers
  RFC 3692 sets aside for experiments, so it works on networks that carry
  it, and it is not a permanent assignment. IP delivers datagrams that can
  be lost, duplicated or reordered, so a session on IP 253 provides its own
  reliable, ordered delivery (§4.6) and finds its own path MTU (§6).
- **TCP**, the migration path: a POOL session inside a TCP connection, for
  networks that drop protocol 253 (most NATs and many firewalls do) and for
  as long as 253 is the only number POOL has. TCP then supplies delivery,
  ordering and the path MTU, and POOL supplies everything else in this
  document.

A node accepts handshakes on both. By default it connects over IP 253
first and falls back to TCP when nothing answers within 1.5 s; a caller can
pin either transport (§12.4). A peer that answered over IP 253 is not
tried again over TCP, so a refused handshake does not become a second
attempt on the other transport.

On either transport POOL provides:

- **Authentication of both ends**: the server always proves its node
  address (§5). The client proves its own, either a node address or an
  ephemeral one, which proves only that the client holds the key the
  address is made from. A client names the address it expects before it
  connects, or says explicitly that any will do, and a listener admits
  only node addresses unless it asks for more (§12.4)
- **Always-on encryption**: every packet after the handshake is sealed
  with ChaCha20-Poly1305 under keys from X25519 and ML-KEM-768; there is no
  plaintext mode
- **A stateless handshake**: a server holds nothing for a client until the
  client has answered a challenge and solved a puzzle (§3)
- **Authenticated headers**: the header is the AEAD's associated data, so
  a forged CLOSE, a rewritten sequence number or a reflected packet does
  not open (§4.3)
- **Self-describing 256-bit addresses** that the key event log behind them
  proves (§5)
- **Built-in telemetry** (latency, loss, jitter per session, §7)
- **Per-session versioned configuration** with rollback (§8)
- **A change journal** of every state transition (§9)
- **Receive credit** per channel, so a sender never overruns a receiver
  (§14)

#### 1.1 What POOL Changes from TCP/IP

| Failure Category | TCP/IP Problem | POOL |
|-----------------|---------------|---------------|
| No built-in security | Trust by default | Both ends authenticated; encryption always on |
| IP spoofing | Unverified source | The client must receive the CHALLENGE to go on (§3) |
| SYN flood | Stateful handshake | Stateless challenge; nothing allocated before RESPONSE |
| Sequence prediction | Predictable ISN | CSPRNG start, and a guessed number buys nothing: every packet is authenticated |
| RST injection | Unauthenticated control | CLOSE is sealed like every session packet |
| No encryption | Plaintext default | ChaCha20-Poly1305, always on |
| MITM attacks | No channel binding | X25519 + ML-KEM-768 keys bound to both proven addresses |
| Header manipulation | No header authentication | The header is the AEAD's associated data |
| Address exhaustion | 32-bit IPv4 | 256-bit self-describing addresses |
| Address conflicts | DHCP/static clash | Node IDs derived from each node's key event log |
| MTU black holes | PMTUD failures | IP 253: probing with DF set (§6); TCP: TCP's own PMTUD |
| No monitoring | External tools only | Per-session telemetry in every HEARTBEAT |
| Config drift | No versioning | Versioned per-session config; ROLLBACK restores the last confirmed version |
| No audit trail | External logging | A hash-chained change journal on every node |
| Vendor lock-in | Proprietary CLIs | Single open specification |
| Route hijacking | No route authentication | A hijacker can drop traffic but cannot pass for the peer: the handshake proves its address |
| DNS dependency | Separate service | LAN discovery, peer exchange and a static peer list (`linux/pool_discover.c`) |
| Cascading failure | No backpressure | Receive credit (§14) and the OVERLOAD close |

### 2. Packet Format

Every POOL packet starts with the same 48-byte header. Multi-byte fields
are big-endian (network order).

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version| Type  | Reserved (8)  |          Flags (16)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Sequence Number (64)                      |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Acknowledgment (64)                      |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Session ID (128)                        |
|                                                               |
|                                                               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Timestamp (64)                         |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Payload Length (16)      |  Channel (8)  | Reserved (8)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Ciphertext (Payload Length - 16 bytes) ...           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Poly1305 tag (128)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Header size: 48 bytes.** On a session packet the header is followed by
the ChaCha20-Poly1305 ciphertext and its 16-byte tag, and Payload Length
counts both; the header itself is the AEAD's associated data (§4.2). On
IP 253 the plaintext starts with a 24-byte transport header (§4.6).
Handshake packets (INIT, CHALLENGE, RESPONSE, the handshake's ACK, and a
CLOSE that refuses a handshake) travel before any key exists: their
payload follows the header in the clear and the handshake transcript
binds it (§3).

#### Field Descriptions:

| Field | Bits | Description |
|-------|------|-------------|
| Version | 4 | 5, the only version (§13.9) |
| Type | 4 | Packet type (§2.1) |
| Reserved | 8 | Zero when sent. Authenticated with the rest of the header and not otherwise read |
| Flags | 16 | Bitfield flags (§2.2) |
| Sequence | 64 | Session packets: the AEAD nonce's counter (§4.2, §4.5). Handshake packets on IP 253: the initiator's random handshake id, which names the handshake where there is no connection to; zero on TCP |
| Ack | 64 | The sequence number of the last packet received from the peer. A sender that finds its own latest number echoed takes an RTT sample; delivery is TCP's or §4.6's, not this field's |
| Session ID | 128 | Chosen by the responder and sent in the header of the handshake's ACK; zero before it. A session packet with another session's ID is refused |
| Timestamp | 64 | Nanoseconds. Handshake packets: the sender's wall clock (INIT's is checked, §13.8). Session packets: the sender's monotonic clock |
| Payload Len | 16 | Bytes after the header: ciphertext and tag on a session packet, the payload on a handshake packet |
| Channel | 8 | Multiplexed channel within session (0-255) |
| Reserved | 8 | As the first Reserved byte |

### 2.1 Packet Types

| Value | Name | Description |
|-------|------|-------------|
| 0x0 | INIT | Handshake: the client's first message (§3) |
| 0x1 | CHALLENGE | Handshake: the server's stateless challenge, identity and ML-KEM-768 key |
| 0x2 | RESPONSE | Handshake: the client's puzzle solution, proof and ML-KEM-768 ciphertext |
| 0x3 | DATA | Application data on a channel (§14) |
| 0x4 | ACK | The handshake's last message (§3). In a session, a packet with nothing to deliver: it answers a HEARTBEAT, a CONFIG or a ROLLBACK (§8), moves a rekey on (§13.6), or on IP 253 carries only acknowledgments (§4.6) |
| 0x5 | HEARTBEAT | Keepalive with telemetry (§7) and receive credit (§14.4) |
| 0x6 | REKEY | Key rotation: a REQUEST or an ANSWER (§13.6) |
| 0x7 | CLOSE | End of the session, with a one-byte reason (§10). Sealed in a session; in the clear, and so a reason rather than proof, when it refuses a handshake |
| 0x8 | CONFIG | A proposal for this session's configuration (§8) |
| 0x9 | ROLLBACK | Back to the session's last confirmed configuration (§8) |
| 0xA | DISCOVER | On IP 253, an MTU probe or its answer (§6); on any session, the sender's known peers (peer exchange) |
| 0xB | JOURNAL | Reserved for journal synchronization (§9); no engine sends it |
| 0xC-0xF | - | Unassigned. 0xC was INTEGRITY, a challenge answered with the session key: every packet that opens already proves that, and the answer reused its packet's AEAD nonce, so v5 has no such packet. A session packet of an unassigned type that opens is ignored |

### 2.2 Flags

| Bit | Name | Description |
|-----|------|-------------|
| 0 | ENCRYPTED | Set on every session packet; a session packet without it is refused. Clear on handshake packets |
| 1 | COMPRESSED | Payload is compressed before encryption (§13.10) |
| 2 | PRIORITY | High-priority packet (QoS) |
| 3 | FRAGMENT | This is a fragment of a larger message (§6) |
| 4 | LAST_FRAG | This is the last fragment |
| 5 | REQUIRE_ACK | The sender asks for an answer. MTU probes carry it, and the peer answers them (§6); so do fragments |
| 6 | TELEMETRY | The HEARTBEAT carries the telemetry block (§7); a DISCOVER carries peer exchange |
| 7 | ROLLBACK_READY | On the ACK that answers a ROLLBACK: the last confirmed configuration is back in force (§8) |
| 8 | CONFIG_LOCKED | On the ACK that answers a CONFIG: the proposal is applied, tentatively (§8) |
| 9 | JOURNAL_SYNC | Reserved for journal synchronization (§9) |
| 10 | PARTIAL | Not sent: a local send option the tests use to cut a message short after its first fragment. A receiver ignores it |
| 11 | CONFIG_CONFIRM_REQ | On the ACK that answers a CONFIG: confirm the apply. The proposer's echo of the flag in its own ACK is the confirmation (§13.7) |
| 12 | RESPONDER | Set on every session packet the responder (the end that accepted the handshake) sends, clear on the initiator's. A packet that claims the receiver's own role is refused (§4.3) |
| 13-15 | RESERVED | Must be zero; a session packet with any of them set is refused |

### 3. Connection Establishment (Stateless Handshake)

Unlike TCP's 3-way handshake which allocates server resources on SYN receipt,
POOL uses a **stateless challenge-response** that allocates ZERO server resources
until the client proves it can receive replies and solve a computational puzzle.
The server also proves **who it is** before the client spends any work.
Version 5 is the only version: each end refuses a packet of any other
version with CLOSE `POOL_ERR_VERSION_MISMATCH` 0x0A, so a peer is turned
away at its first INIT, before any puzzle work. Every handshake carries
ML-KEM-768 beside X25519 (§3.1). Byte layouts: `common/pool_hs2.h`; test
vectors: `tests/vectors/hs2-vectors.json`.

```
Client                                         Server (stateless)
  |                                              |
  |--- INIT (E_c, C, addr_C, KEL offset,         |  allocates NOTHING
  |         service, padding) ------------------>|  seed = HMAC(epoch secret,
  |                                              |    client_ip, ts, INIT fields)
  |<-- CHALLENGE (S, addr_S, certificate,        |  still ZERO state
  |      difficulty, epoch, sealed seed,         |
  |      kem_pk, key event log chunk) -----------|
  |  [repeat INIT/CHALLENGE until the whole      |
  |   key event log has arrived]                 |
  |                                              |
  |  Client checks, BEFORE any puzzle work:      |
  |   - the key event log verifies and its AID   |
  |     derives addr_S (section 5)               |
  |   - addr_S is the address it expects         |
  |   - the log's current key certifies S        |
  |   - the seed opens with X25519(e_c, S)       |
  |  then solves the puzzle, proves C and        |
  |  encapsulates to kem_pk                      |
  |                                              |
  |--- RESPONSE (echoed fields, service,         |  recomputes seed and th0,
  |      nonce, proof, kem_ct) ----------------->|  checks puzzle, replay,
  |                                              |  proof, admission;
  |                                              |  NOW allocates the session
  |<-- ACK (E_s, confirmation; new session id) --|
  |                                              |
```

- **INIT** carries the client's ephemeral key E_c, its static key C, its address
  addr_C (derived from C for ephemeral clients), an offset into the server's
  key event log, and **service**: the port the client asked for. On TCP it
  must be the port the connection reached; on IP 253, which has no ports, it
  is what tells one service of a node from another. Its header timestamp is
  the client's wall clock (+-30 s, P10). The client pads INIT: a CHALLENGE is
  never longer than the INIT it answers, so the handshake cannot be used for
  amplification.
- **CHALLENGE** carries the server's RAM-only X25519 handshake key S (made at
  every module load), its address addr_S, a certificate in which the current
  key of the server's key event log signs S, the puzzle difficulty (16-24 bits,
  P11) and epoch (300 s, P02), the client IP the server saw, the puzzle seed
  sealed with ChaCha20-Poly1305 under a key from X25519(e_c, S) and the
  transcript hash th0, the server's ML-KEM-768 public key kem_pk (§3.1), and a
  chunk of the key event log.
- **RESPONSE** echoes the INIT fields, the timestamp, the epoch, the
  difficulty and the service, and carries the puzzle nonce (SHA-256(seed ||
  nonce) with the required leading zero bits), a proof that the client holds
  C, and the ML-KEM-768 ciphertext kem_ct. Node clients also send their own
  certificate and key event log. The server then applies the listener's
  admission rule (§12.4) to the address the client proved.
- **ACK** carries the server's ephemeral key E_s and a confirmation over the
  whole transcript; its header carries the new session ID. The master secret
  comes from all four X25519 results (e_c-S, c-S, e_c-E_s, c-E_s) and the
  ML-KEM-768 shared secret (§4.1).
- A refusal is a CLOSE with a one-byte reason (AUTH_FAIL, OVERLOAD,
  VERSION_MISMATCH, NO_SERVICE). It is not authenticated: a reason, never proof.
- On IP 253 there is no connection to tie the messages together: every
  handshake packet carries the initiator's random handshake id in the
  header's sequence field, and the initiator resends a message that goes
  unanswered (first after at most 1 s, then at doubling intervals) until
  the handshake's time runs out.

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

### 3.1 The ML-KEM-768 Half

Every handshake runs ML-KEM-768 (FIPS 203) beside the four X25519 results, so
a recorded session stays secret against an attacker who later has a quantum
computer. There is no X25519-only handshake: the codecs refuse to build or
parse a message without the KEM material, and no session key is derived
without the KEM secret.

| Field | Where |
|-------|-------|
| CHALLENGE `kem_pk` | the responder's static ML-KEM-768 public key (1184 bytes), at offset 220, before the KEL chunk |
| RESPONSE `kem_ct` | the 1088-byte ciphertext, after the proof, before the node identity block |
| `th0` | the INIT and CHALLENGE fields, the service, and `kem_pk` |
| `master` | `HKDF(th2, es‖ss‖ee‖se‖kem_ss)` |

The responder holds a **static** keypair, generated when the module loads, and
the client encapsulates against the key it reads from the CHALLENGE. A static
key is the only shape the packet budget allows: `POOL_HS_INIT_LEN` is 1200 bytes
and every handshake message is one segment, so 104 bytes of INIT plus a
1184-byte client KEM key would not fit an INIT at all.

`kem_pk` is bound into `th0`, so a substituted key fails the sealed seed's seal
open. `kem_ss` is **not** in the transcript — the responder computes `th0`
before it sees the ciphertext — but it is in the `master` derivation, so a wrong
one changes every key and the ACK's `confirm` fails to verify.

The handshake's HKDF labels keep their `pool-v2-` names (`pool-v2-seed`,
`pool-v2-th0` ... `pool-v2-master`, `pool-v2-confirm`): they name this
handshake design, which v5 speaks, not a wire version.

### 4. Cryptography

#### 4.1 Key Exchange
- Four X25519 results per handshake: es = X25519(e_c, S), ss = X25519(c, S),
  ee = X25519(e_c, E_s), se = X25519(c, E_s); and one ML-KEM-768
  encapsulation to the responder's kem_pk, giving kem_ss
- E_c and E_s are new for every session. S, the server's handshake key, is
  new at every module load. C is the client's handshake key: a node's is
  certified by its key event log and new at every module load (§5.1); an
  ephemeral client makes one per connection (§5)
- master = HKDF-SHA256(salt = th2, ikm = es‖ss‖ee‖se‖kem_ss,
  info = "pool-v2-master"): the first key epoch's chain secret (§4.2)

#### 4.2 Traffic Keys and Nonces
Each key epoch has a 32-byte chain secret: the handshake's master secret for
the first epoch, and one per rekey after it (§4.4). An epoch expands its
secret into two traffic keys, one per direction, each with its own nonce
prefix:

```
okm    = HKDF-SHA256(salt = 32 zero bytes, ikm = chain secret, info = label, L = 36)
key    = okm[0:32]
prefix = okm[32:36]
label  = "pool v5 i2r"   what the initiator seals and the responder opens
         "pool v5 r2i"   what the responder seals and the initiator opens
```

- ChaCha20-Poly1305 (RFC 8439) seals every session packet: the key is the
  sending direction's, the 96-bit nonce is prefix ‖ big-endian(sequence
  number) (§13.1), the associated data is the 48-byte header as sent, and
  the plaintext is the payload, preceded on IP 253 by the transport header
  (§4.6). One 16-byte tag covers header and payload.
- A key serves one direction of one epoch, and its sequence number grows by
  one per packet (§4.5), so a nonce never repeats under a key. The two
  directions never share a key, so their sequence numbers never have to be
  kept apart, and a packet turned back toward the end that sealed it opens
  under neither of that end's receiving keys.
- v3 and v4 used one AEAD key for both directions, with the nonce prefix
  taken from an HMAC key: a packet reflected back to its sender
  authenticated there. v5 replaces that construction rather than adding a
  direction bit to it.

#### 4.3 Packet Authentication
- The AEAD is the only packet authentication: its tag covers the header and
  the payload. v4's separate HMAC-SHA256 field (and its 80-byte header) is
  gone.
- Before opening a session packet, a receiver refuses it if ENCRYPTED is
  clear, a reserved flag bit is set, RESPONDER names the receiver's own role,
  the session ID is not the session's, or it is shorter than a tag. It then
  checks the anti-replay window (§13.12) and opens the packet under its
  receiving key, or during a rekey under the other receiving key it holds
  (§13.6).
- What happens to a packet that does not open depends on the transport. On
  TCP the stream is no longer known to be the peer's, and nothing after the
  packet can be trusted to be framed right: the session ends. On IP 253 a
  datagram is something anyone can send: one that does not open, repeats one
  that did or carries another version is counted (the BAD-AUTH column of
  `/proc/pool/telemetry`) and dropped, and the session goes on.
- This is what prevents header manipulation, RST injection, sequence
  corruption and reflection.

#### 4.4 Key Rotation
- A session rekeys after 2^28 packets sent under one key
  (`POOL_REKEY_PACKETS`) or 3600 s (`POOL_REKEY_SEC`), whichever comes first.
  A session's configuration (§8) can make both smaller, never larger.
- A rekey is a new X25519 exchange inside the encrypted session (REKEY
  REQUEST and ANSWER, §13.6). The next epoch's chain secret is
  HKDF-SHA256(salt = the current chain secret, ikm = the new X25519 result,
  info = "pool v5 rekey"), so the new keys depend on everything the session
  agreed before as well as on the new exchange.
- Old keys are erased: the sending key when it is replaced, the old receiving
  key 3 s after the first packet that opens under the new one.
- Each REKEY names the epoch it moves the session to, and a receiver ignores
  any other (§13.6).

#### 4.5 Sequence Numbers
- Each traffic key gets its own initial sequence number from the CSPRNG,
  masked below 2^62, so the counter stays clear of the 2^63 limit §13.1 sets
- Subsequent: the counter increments by one per packet sent under the key
- Unpredictable to external observers, though nothing rests on that: every
  packet is authenticated, so a guessed sequence number lets no one in
- No key encrypts the sequence number. An earlier draft of this section
  described `seq = AES-CTR(counter, seq_key)`; no implementation ever did that,
  and the unused `"pool-seq-key"` expansion has been removed from the
  implementations that carried it. The label was never on the wire.

#### 4.6 Reliable Delivery on IP 253
On TCP a session gets every packet once and in order from the stream. On
IP 253 it gets datagrams, so the first 24 bytes of every session packet's
plaintext are a transport header, sealed with the rest: nobody but the peer
can acknowledge, refuse or cause the resend of anything.

```
struct pool_raw_th {     /* 24 bytes, big-endian */
    uint64_t rseq;       /* reliable sequence number from 1; 0 = never resent */
    uint64_t rack;       /* every rseq below this has arrived */
    uint64_t rsack;      /* bit i: rseq rack + 1 + i has arrived too */
};
```

- ACK, CLOSE and DISCOVER packets carry rseq 0 and are never resent. Every
  other packet is reliable: the receiver delivers each rseq once and in
  order, holding what arrives early.
- A resend is a new POOL packet, with a new sequence number, sealed again
  under the current key, so the anti-replay window never sees a number
  twice and a rekey in the middle of a resend loses nothing.
- The Linux engine keeps at most 64 reliable packets in flight (rsack's
  width), fewer while its congestion window is smaller, and opens and
  closes that window as TCP does: slow start, one packet per window after
  ssthresh, half on a fast retransmit, two on a timeout. It resends a
  packet when its timer runs out (RFC 6298: 1 s initially, 200 ms floor,
  8 s ceiling, doubling on expiry, Karn's rule) or when three
  acknowledgments in a row show later packets arriving without it. A pure
  acknowledgment waits up to 20 ms for a packet to ride on. A session ends
  when nothing has been acknowledged for 60 s, or nothing has been heard
  for 90 s. These timers are each engine's own choice; the header above is
  the protocol.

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
- **Independent of the IP address**: a POOL address names the node, not where it
  is attached, so moving or renumbering the node does not change it. It does not
  make the node reachable: IP still routes the packets and NAT still stands
  between networks (IP 253 has no ports for a NAT to translate, one reason TCP
  is the migration path, §1)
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

- **IP 253**: a session probes the path itself. DISCOVER probes (REQUIRE_ACK
  set, padded to the size under test) go out with DF set (§12.5), and the
  peer answers each one. A binary search runs between 512 and 1400 bytes
  (narrower if the session's configuration says so, §8): an answered probe
  raises the lower bound, a probe unanswered for 2 s lowers the upper bound,
  and the search stops when the two are within 16 bytes. The path is probed
  again every 60 seconds. Probes and answers are sealed like every session
  packet and rate-limited (§13.5).
- **TCP**: there is nothing to probe. TCP segments POOL packets itself and
  finds the path MTU on its own, so a TCP session reports TCP's path MTU (§7).
- A DATA message too large for one packet is sent as fragments: FRAGMENT set
  on each, LAST_FRAG on the last, and an 8-byte fragment header (msg_id,
  frag_offset, total_len) at the start of each one's payload. Every fragment
  is a sealed packet of its own, so no fragment is placed before it has been
  authenticated, and none can be forged or moved.
- A reassembled message is complete only when the slots tracked for it
  cover every byte of the announced total: reassembly MUST track received
  byte coverage per slot (not merely a LAST_FRAG flag), MUST reject
  zero-length fragments, MUST NOT treat LAST_FRAG as completing a message
  with holes, and MUST cap received bytes at the announced total (§13.4)
- Minimum MTU: 512 bytes (header + minimum payload)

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

The credit block of §14.4 follows it, and extra HEARTBEATs are sent when §14.4
calls for them. The receiver answers each HEARTBEAT with an ACK.

What the numbers measure depends on the transport. On IP 253 the session
measures for itself: RTT from the peer's acknowledgments, loss from sequence
gaps, the path MTU by probing (§6). On TCP a POOL sequence gap never happens,
because the stream repairs every loss before a POOL packet is read, so a TCP
session reports what TCP measured instead: its smoothed RTT and RTT variance,
the share of its segments it had to send again, and its path MTU. A peer's
telemetry is its own view: the receiver keeps it apart from its own
measurements.

**This eliminates:**
- Need for external monitoring tools to detect degradation
- Blind spots during network changes
- Inability to baseline before/after changes

### 8. Atomic Configuration & Rollback

Each POOL session carries its own versioned configuration: the rekey limits,
the heartbeat interval and the MTU window that session runs with. A CONFIG
changes the session it arrives on and no other; nothing a peer sends
changes another session or the node:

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

The values are the sender's proposal, so the receiver bounds each one, and the
bounds only let a session become stricter than the node's defaults: rekey
after at most 2^28 packets or 3600 s (and no sooner than 2^16 packets or
60 s), a heartbeat between 5 s and 30 s, an MTU window inside [512, 1400].
The payload's puzzle difficulty is read and ignored: the puzzle is the
receiving node's admission policy, which no peer sets. The Linux engine
applies CONFIG proposals (`linux/pool_config.c`) and does not originate them.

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

Each node keeps its own journal, and each entry records the configuration
versions before and after its change. JOURNAL (0xB) is reserved for
synchronizing journals between peers, and no engine sends it. What a peer
does see is the head of the other node's chain: every HEARTBEAT's telemetry
carries it (`journal_head`, T7), and `/proc/pool/attestation` shows the
latest one each peer sent, so a verifier can check it against that node's
own exported journal. The journal provides:
- An audit trail of the node's state changes that can be recomputed and
  checked from the exported rows
- The configuration versions on either side of every change
- A record to examine after an incident

### 10. Error Handling

An error that ends a session is logged, and when the session can still seal
one, the peer is told why in a CLOSE carrying one of the codes below.
Protocol violations (a version mismatch, DATA past its credit, a malformed
HEARTBEAT) are also journaled. Some packets are refused without ending
anything:

- On IP 253, a datagram that does not open, repeats one that opened, or
  carries another version is counted (the BAD-AUTH column of
  `/proc/pool/telemetry`) and dropped (§4.3). It is not journaled: anyone can
  send a datagram, and an entry for each would hand the journal to whoever
  sends them. On TCP the same packet ends the session at once, without a
  CLOSE, since the stream is no longer known to be the peer's.
- A REKEY that names any epoch but the next is ignored (§13.6).
- A HEARTBEAT of the wrong length is journaled as a protocol error and
  otherwise ignored (§14.4).

A CLOSE that refuses a handshake is in the clear (§3): a reason, never proof.

Error categories:
| Code | Category | Description |
|------|----------|-------------|
| 0x01 | AUTH_FAIL | A handshake check failed: a proof, a certificate, a key event log, the address the client expected, or the listener's admission rule (§12.4) |
| 0x02 | DECRYPT_FAIL | Decryption failed |
| 0x03 | SEQ_INVALID | Sequence number outside valid window |
| 0x04 | FRAG_TIMEOUT | Fragment reassembly timed out |
| 0x05 | MTU_EXCEEDED | Packet exceeds negotiated MTU |
| 0x06 | CONFIG_REJECT | Configuration change rejected by policy |
| 0x07 | REKEY_FAIL | Key rotation failed |
| 0x08 | JOURNAL_FULL | Journal storage exhausted |
| 0x09 | OVERLOAD | Node is overloaded (backpressure signal), or its peer sent past its credit (§14.5) |
| 0x0A | VERSION_MISMATCH | The packet's version is not 5 (§13.9) |
| 0x0B | SESSION_FULL | No session slot available for the requested session |
| 0x0C | NO_SERVICE | Nothing listens on the service (port) the INIT asked for |

### 11. Security Vulnerability Response

See [`SECURITY.md`](SECURITY.md) for the complete vulnerability response playbook,
including triage procedures, emergency patching, crypto-specific incident playbooks,
and version transition guidance.

### 12. IPv6 Support

POOL provides full native IPv6 support across the entire stack, on both
transports. IP addresses are not carried in POOL packet headers: the IP header
(IP 253) or the TCP connection (TCP) does the network addressing, so a POOL
packet is the same over IPv4 and IPv6. The one IP address POOL itself reads is
the client's, which the handshake binds (§12.3).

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

On IP 253 the module opens one protocol-253 raw socket per address family
(§12.5).

#### 12.3 Crypto IP Binding

The handshake binds the client's IP address as the server saw it. The puzzle
seed is HMAC-SHA256(epoch secret, "pool-v2-seed" ‖ client IP (16 bytes) ‖
timestamp (8) ‖ E_c ‖ C ‖ addr_C ‖ difficulty (2) ‖ epoch (4)), and the
CHALLENGE echoes the address, which `th0` binds (§3). An IPv4 client's address
is its IPv4-mapped form, so the binding is the same for both families.

#### 12.4 Ioctl Interface

The `pool_connect_req` structure (`linux/pool.h`) carries:
- `peer_addr[16]` — the destination IP address (IPv4 as `::ffff:x.x.x.x`)
- `addr_family` — `AF_INET` or `AF_INET6`
- `peer_port` — the service port (0: 9253)
- `expect_addr[32]` — the POOL address the server must prove
- `flags` — `POOL_CONNECT_ANY_PEER` (0x01: take whatever address the server
  proves), `POOL_CONNECT_TCP` (0x02) and `POOL_CONNECT_RAW` (0x04) to choose
  the transport (both: IP 253 first, then TCP; neither: the node's default,
  which is the same), and `POOL_CONNECT_PERSIST` (0x08: a `CAP_NET_ADMIN`
  caller's session outlives the `/dev/pool` file that made it)

A CONNECT that gives neither `expect_addr` nor `POOL_CONNECT_ANY_PEER` fails
with `EDESTADDRREQ`, and one whose server proves another address fails with
`EACCES`. A listener (`POOL_IOC_LISTEN_EX`) admits clients that prove a node
address; `POOL_LISTEN_EPHEMERAL` also admits ephemeral ones, and
`POOL_LISTEN_ALLOWLIST` only the addresses on the node's `POOL_IOC_PEERS` list.

The `pool_session_info` structure reports, for each session, the peer's IP
address, family and port, the POOL address it proved (`peer_node_addr`), this
end's role, the transport and the service port.

#### 12.5 IP Protocol 253 Path

IP 253 runs over both families: the module opens a protocol-253 raw socket for
IPv4 and, when the host has IPv6, one for IPv6. Session packets stay within
the session's MTU (§6) and go out with DF set where the route's path MTU is
known; the handshake's larger messages may be fragmented by the IP layer. MTU
probes are always sent with DF (on IPv4 through a send-only `IPPROTO_RAW`
socket, on IPv6 with `IPV6_DONTFRAG`), so a hop that cannot carry one drops it.

#### 12.6 Userspace Tools

All CLI tools (`poolctl`, `pool_test`, `pool_vault`, `pool_relay`, `pool_bridge`,
`pool_migrate`) accept IPv6 addresses, bracketed IPv6 literals (`[::1]`), and
hostnames via `getaddrinfo()`. Display output uses `inet_ntop()` with column
widths accommodating the longer IPv6 address format.

### 13. Security Amendments (P01–P13)

The following amendments address 13 protocol-level failure modes identified
during comprehensive security analysis. All are normative requirements for
compliant implementations.

#### 13.1 Nonce Construction (P01)

The 96-bit nonce for ChaCha20-Poly1305 MUST be constructed as:

```
nonce[0:3]  = prefix           (4 bytes from the traffic key's own derivation, §4.2)
nonce[4:11] = big-endian(seq)  (the header's 64-bit sequence number)
```

Each traffic key belongs to one direction of one key epoch and has its own
prefix, and the sequence number grows by one per packet under it, so a
(key, nonce) pair never repeats. A sender MUST NOT send a sequence number of
2^63 or more under a key: it stops sending instead (the Linux engine marks
the session's crypto compromised, which ends the session). Rekeying (§4.4)
comes long before: a key's counter starts below 2^62 and the key is replaced
after at most 2^28 packets. After rekeying, the new key brings a fresh
prefix and a fresh sequence start.

**Rationale:** a nonce repeated under one key gives away the XOR of two
plaintexts and the Poly1305 key. Using zero bytes for nonce[0:3] (as in
earlier drafts) left the sequence number alone to tell nonces apart, and v3
and v4 took the prefix from an HMAC key both directions shared, so the two
directions could meet at one (key, nonce) pair. One key per direction, with
its own prefix, removes both.

#### 13.2 Challenge Secret Rotation (P02)

The server MUST rotate its challenge secret at least every 300 seconds
(5 minutes). During rotation, the server MUST accept challenges generated
with the previous secret for a grace period of 2× the rotation interval
(10 minutes) to avoid rejecting in-flight handshakes.

**Rationale:** Without rotation, captured challenge parameters could be
solved offline and replayed indefinitely.

#### 13.3 Constant-Time Comparison (P03)

Every comparison of an authentication tag, a MAC, a handshake proof or a
handshake confirmation MUST be constant-time (`crypto_memneq` in kernel,
`CRYPTO_memcmp` in userspace). Standard `memcmp` MUST NOT be used for any
authentication tag or HMAC comparison. The AEAD's own tag check runs inside
the cipher implementation, which compares in constant time.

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
1 probe per second per peer, and so MUST the answers to them: a peer that
floods DISCOVER gets at most one answer a second. Probes and their answers
travel only inside established sessions and are authenticated like every
session packet (§4.3), so nobody but the peer can send one.

**Rationale:** Unauthenticated probes can be amplified by spoofing,
causing exponential probe storms between peers.

#### 13.6 Rekey Tie-Breaking (P06)

A rekey is two REKEY packets, sealed like every other session packet:

```
REQUEST  be64(epoch) ‖ 0x01 ‖ pub_a            41 bytes
ANSWER   be64(epoch) ‖ 0x02 ‖ pub_b ‖ pub_a    73 bytes
```

- **Epoch**: each REKEY carries the epoch number the exchange moves the
  session to, which is the current epoch plus one. A receiver ignores a REKEY that
  names any other epoch, so a replayed or stale REKEY can never roll a
  session back to an older key epoch or install the same epoch twice.
- pub_a and pub_b are new X25519 keys. The ANSWER echoes pub_a, so it can
  complete only the request it answers.
- Both ends derive the next chain secret (§4.4) and its two traffic keys
  (§4.2). Each new key has its own sequence start and an empty anti-replay
  window (§13.12).
- No end seals under a key the other cannot yet open. The **requester**, on
  the ANSWER, seals under its new key at once, accepts the peer's new key
  beside its current one, and sends an ACK under the new key so the other
  end need not wait for data. The **answerer**, on the REQUEST, keeps sealing
  under its current key, sends the ANSWER under it, and accepts the
  requester's new key beside the current one; it switches to its own new key
  with the first packet that opens under the requester's, and sends an ACK
  under it so that the requester settles too.
- Each end keeps its old receiving key for 3 s after the first packet that
  opens under the new one, for packets still in flight, and then erases it.
- **Tie-break**: when both ends send a REQUEST at once, the initiator's (the
  end that sent INIT, §3) stands. The initiator ignores the responder's
  REQUEST while its own is outstanding, and the responder answers the
  initiator's REQUEST with the key pair of its own. Earlier drafts let the
  peer with the lexicographically lower session_id proceed; both ends of a
  session share one session_id, so that rule chose neither.
- A REQUEST that goes unanswered for 30 s is given up: the session keeps the
  keys it has and the next trigger tries again. Only the requester gives up;
  once an ANSWER is out, the requester may switch at any moment, and the
  answerer must still be able to open what it sends.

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

Version 5 is the only version, and it is checked, not negotiated
(`POOL_POLICY_NO_NEGOTIATION`, `common/pool_crypto_policy.h`). Every end
refuses a packet of any other version: in a handshake with CLOSE
VERSION_MISMATCH (0x0A), on an established TCP session by closing it with the
same code, and on IP 253 by dropping the datagram (§4.3). There is no older
version a peer can be talked down to, and no negotiation to strip: ML-KEM-768
and the per-direction keys are part of the one version.

An implementation that ever speaks more than one version MUST record each
peer's maximum supported version after a successful handshake, and MUST
reject a later connection from that peer at a lower version. That rejection
is a CLOSE with VERSION_MISMATCH (0x0A); there is no separate
VERSION_DOWNGRADE code.

**Rationale:** An active attacker who could make two peers agree on an older
version would get what that version lacked: v4 had no ML-KEM-768 and shared
one traffic key between both directions, and v3 had no flow control.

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
SHOULD upgrade to SHA-256 truncated to its first 4 bytes for the address
checksum. Version 5 still uses CRC-32 (§5). Two addresses that share a
checksum are still different addresses: the checksum only catches typing
errors, so a collision costs no more than a typo the checksum happens to
miss.

#### 13.12 Anti-Replay Window (N02)

Implementations MUST maintain a sliding window of at least 64 sequence
numbers for each receiving key. A packet whose sequence number is older than
(highest_seen - 64), or repeats one inside the window, MUST be discarded
without being delivered: on IP 253 it is counted and dropped (§4.3); on TCP,
whose stream never repeats a packet, it ends the session.

The window is a 64-bit bitmap, not a bare floor comparison: a floor test
alone (`remote_seq < expected && expected - remote_seq > 64`) rejects only a
packet too far below the top, and admits a duplicate inside the window as
often as the first copy. The window is consulted before any AEAD work and
records a sequence number only once its packet has opened, so a forged packet
cannot move it (`pool_replay_check()` / `pool_replay_commit()` in
`linux/pool_crypto.c`).

Every receiving key has its own window, and a new key's starts empty. That is
required, not incidental: a new key's sequence numbers start wherever its
sender's counter starts (§4.5), so a window carried over from the old key
would measure them against a floor they have no relation to, and roughly half
of rekeys would begin below it with every packet discarded (L1-02). During a
rekey the old receiving key keeps its own window for the packets still in
flight under it (§13.6).

### 14. Flow Control (Receive Credit)

POOL has its own flow control and does not rely on the transport beneath
it. A receiver tells its peer, per channel, how much it may send, and a
sender never sends more. Every version 5 session keeps credit: there is no
session without it, so there is nothing to downgrade to (§13.9). Before
version 4 introduced it, a receiver whose queue was full dropped new DATA and
the sender was not told (the "Cascading failure" row of §1.1).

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
