# POOL Protocol and Architecture — A Numbered Walkthrough

> **Purpose.** This document explains what the POOL protocol *is*, why each
> piece of it exists, and how the repository is arranged to deliver it. Every
> box in every diagram carries a number, and every number is defined in a
> legend next to the diagram it appears in. Nothing here is aspirational: the
> file paths, constants and behaviours cited were read out of the source tree.
>
> **Companions.** [`overview.md`](overview.md) gives the intent-first,
> screaming-architecture summary. [`model.toml`](model.toml) is the
> machine-checked layer model. [`traceability.md`](traceability.md) maps
> tenets and failure modes to BDD scenarios. [`../../spec/PROTOCOL.md`](../../spec/PROTOCOL.md)
> is the normative wire specification.

---

## 1. What POOL is

POOL — **Protected Orchestrated Overlay Link** — is a secure transport
protocol that replaces TCP/IP's trust-by-default model with three
non-negotiables:

| Property | What it means | Where it is enforced |
|----------|---------------|----------------------|
| Mandatory mutual authentication | Both ends prove identity with X25519 ECDH on every session; no anonymous peer | C19, C20 |
| Always-on encryption | ChaCha20-Poly1305 AEAD; there is no plaintext mode to misconfigure | C18, C34 |
| Cryptographic sequence numbers | Sequence starts from the CSPRNG, is carried in the header, and is replay-checked | C17, C18 |
| Fixed cipher suite | No negotiation, no fallback — a missing primitive fails the load | C34 |
| Self-describing addresses | 32-byte addresses carry node identity, so addressing cannot exhaust | C20 |

**Version.** The wire version is `POOL_VERSION 5` (`common/pool_proto.h`).
The v2 identity/handshake of `common/pool_hs2.h` carries mandatory receive
credit (spec §14) and a mandatory ML-KEM-768 hybrid: the ML-KEM-768 shared
secret joins the four X25519 results in the master secret in every handshake
(C32), and there is no post-quantum version number any more — a peer running
any other version is refused with CLOSE `POOL_ERR_VERSION_MISMATCH` (0x0A)
at its first INIT, before any puzzle work is spent. Version 5 also dropped
the per-packet HMAC-SHA256 and the 80-byte header of v4: the 48-byte header
is the AEAD's associated data, so the ChaCha20-Poly1305 tag covers header
and payload, and each direction has its own key and nonce prefix (§8.4).

**Transport.** POOL runs over a TCP overlay or over raw IP protocol 253
(IPv4 and IPv6, `POOL_IP_PROTO 253`), selected by `POOL_TRANSPORT_TCP` /
`POOL_TRANSPORT_RAW` / `POOL_TRANSPORT_AUTO`.

---

## 2. How the numbers in this document work

Each diagram owns one numbering prefix, so a number is unambiguous:

| Prefix | Meaning | Defined in |
|--------|---------|------------|
| `C#`  | A component of the system (box in the master diagram) | §3 legend |
| `L#`  | A Clean Architecture layer | §4 |
| `F#`  | A field of the 48-byte packet header | §5.1 |
| `H#`  | A step of the handshake | §7.2 |
| `D#`  | A step of the send or receive data path | §8 |
| `T#`  | A runtime-integrity tenet (T1–T8) | §11.1 |
| `RT-*`| A documented failure mode (C/S/A/U/K/X families) | §11.3 |

Component numbers are stable: C17 always means the session engine, whether it
appears in the master diagram, a table, or prose.

---

## 3. Master architecture diagram

Seven bands, outermost first. Arrows show the direction of *control*, and every
dependency points inward toward the frame primitives, which is the rule
`scripts/check-architecture.sh` enforces (§4).

```
┌── BAND A · ADOPTION SURFACE ─────────────────────────────────────────────────────┐
│                                                                                   │
│  C1  poolctl             C2  poold             C3  pool_test                      │
│  C4  libpool_shim.so     C5  pool_bridge       C6  pool_migrate                   │
│  C7  pool_vault          C8  pool_relay        C9  pool_exporter.py               │
│                                                                                   │
└──────────────────────────────────────┬────────────────────────────────────────────┘
                                       │  C11 /dev/pool ioctls · C13 named pipe
                                       │  C14 unix domain socket
                                       ▼
┌── BAND B · CONTROL PLANE ────────────────────────────────────────────────────────┐
│                                                                                   │
│  C11 /dev/pool — char device, ioctls 1–10                                         │
│  C12 /proc/pool/*  — seven read-only observability files                          │
│  C13 \\.\pipe\pool_control       (Windows service control)                        │
│  C14 /var/run/pool.sock          (macOS/BSD control)                              │
│                                                                                   │
└──────────────────────────────────────┬────────────────────────────────────────────┘
                                       ▼
┌── BAND C · CONTAINER — pool.ko lifecycle ────────────────────────────────────────┐
│                                                                                   │
│  C15 module init/exit, chrdev registration, identity gating, `takeover` param     │
│  C16 kernel threads: pool_listen, pool_raw_rx, pool_heartbeat, pool_discover,     │
│                      pool_rx_<n> (one per session)                                │
│                                                                                   │
└──────────────────────────────────────┬────────────────────────────────────────────┘
                                       ▼
┌── BAND D · COMPONENTS (the protocol proper) ─────────────────────────────────────┐
│                                                                                   │
│  C17 session engine        C18 crypto engine       C19 handshake (v2)             │
│  C20 identity & KEL        C21 TCP overlay         C22 raw IP proto 253           │
│  C23 fragmentation         C24 credit / flow ctl   C25 MTU discovery              │
│  C26 telemetry & heartbeat C27 audit journal       C28 config & rollback          │
│  C29 peer discovery        C30 any-port takeover   C31 TPM / PCR hook             │
│  C32 ML-KEM-768 hybrid (v5) — mandatory in every handshake                          │
│                                                                                   │
└──────────────────────────────────────┬────────────────────────────────────────────┘
                                       ▼
┌── BAND E · FRAME PRIMITIVES (common/) ───────────────────────────────────────────┐
│                                                                                   │
│  C33 wire-format contract      C34 crypto policy       C35 session state machine  │
│  C36 platform port             C37 Win32 compat        C38 userspace integrity    │
│                                                                                   │
└──────────────────────────────────────┬────────────────────────────────────────────┘
                                       ▼
┌── BAND F · PLATFORM ADAPTERS ────────────────────────────────────────────────────┐
│                                                                                   │
│  C39 pool.sys (\Device\POOL)   C40 pool_service.exe + WFP/WSK interception        │
│  C41 macOS/BSD daemon + launchd unit                                              │
│                                                                                   │
└───────────────────────────────────────────────────────────────────────────────────┘

┌── BAND G · VERIFICATION & RELEASE (not on the data path) ────────────────────────┐
│                                                                                   │
│  C42 BDD suite (godog)       C43 unit tests + kstub        C44 HS2 vectors        │
│  C45 architecture linter     C46 CI workflows              C47 packaging & SBOM   │
│  C48 behavioural-number tool                                                │
│                                                                                   │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Component legend

**Band A — adoption surface.** How a human or an existing application meets POOL
without rewriting it.

| # | Component | Layer | Source | Responsibility |
|---|-----------|-------|--------|----------------|
| C1 | `poolctl` | interface | `linux/poolctl.c` | CLI: `identity`, `listen`, `connect`, `sessions`, `send`, `close`, `stop`. Owns the identity-custody sequence (§6.4). |
| C2 | `poold` | container | `linux/poold.c` | Listener daemon: opens `/dev/pool`, issues `POOL_IOC_LISTEN`, keeps the module active. |
| C3 | `pool_test` | component | `linux/pool_test.c` | Traffic generator and benchmark client (the 500 MB run in the README). |
| C4 | `libpool_shim.so` | framework | `shim/pool_shim.c` | `LD_PRELOAD` interception of `socket()`/`connect()`. Env: `POOL_SHIM_ENABLE`, `POOL_SHIM_PORTS`, `POOL_SHIM_LOG`, `POOL_SHIM_FALLBACK`. Caps: 65536 fds, 64 ports. |
| C5 | `pool_bridge` | framework | `bridge/pool_bridge.c` | TCP↔POOL gateway: `tcp2pool` and `pool2tcp`, `--pool-version N` (only 5 is accepted). Lets a plain TCP client reach a POOL peer. |
| C6 | `pool_migrate` | framework | `bridge/pool_migrate.c` | Drives a fleet from TCP to POOL incrementally. |
| C7 | `pool_vault` | framework | `vault/pool_vault.c` | File transfer over POOL: `serve`, `push`, `pull`, `status`. Deny by default: a server admits only the POOL addresses its `--allow` rules name, checked against `peer_node_addr`, and a client names the address the server must prove (`--peer`). Its own listener on port 9256 (`POOL_IOC_LISTEN_EX` + `POOL_IOC_ACCEPT`). Encryption is in transit only: files are stored as ordinary files. |
| C8 | `pool_relay` | framework | `relay/pool_relay.c` | Hop-by-hop relay between enrolled relays (FORWARD from a client, DELIVER to the destination's inbox), keyed by proven address + relay port (9254). Each pass serves sessions by the ratio this relay observed (delivered here / forwarded for): 8 messages at ≥ 1.0, 2 from 0.5, 1 below; never 0. A peer's SCORE report decides nothing. |
| C9 | `pool_exporter.py` | framework | `tools/pool_exporter.py` | Prometheus exporter: reads C12 and serves metrics on `:9258/metrics`. |

**Band B — control plane.** The only ways into the module.

| # | Component | Layer | Source | Responsibility |
|---|-----------|-------|--------|----------------|
| C11 | `/dev/pool` | container | `linux/pool_main.c` | Character device (`POOL_DEV_NAME "pool"`, `register_chrdev`) carrying the ioctls of §12.1. Only `STOP`, `SET_IDENTITY` and `PEERS` need `CAP_NET_ADMIN` (`pool_ioc_admin_only`); `LISTEN` and `CONNECT` additionally refuse with `-ENOKEY` until an identity is loaded. The device is `0660 root:pool`. |
| C12 | `/proc/pool/*` | component | `linux/pool_sysinfo.c` | `status`, `sessions`, `telemetry`, `journal`, `integrity`, `attestation`, `tpm_pcr` — all mode 0444. |
| C13 | control pipe | framework | `windows/pool_win_ipc.h` | `\\.\pipe\pool_control` (test build: `pool_control_test`). Command codes mirror the Linux ioctls; `POOL_PIPE_MAX_DATA` is 65536 + 64 so a SEND never truncates. |
| C14 | control socket | framework | `macos/pool_darwin_daemon.c` | `/var/run/pool.sock`, pid file `/var/run/poold.pid`. |

**Band C — container.** Process and module boundaries.

| # | Component | Layer | Source | Responsibility |
|---|-----------|-------|--------|----------------|
| C15 | module lifecycle | container | `linux/pool_main.c` | `module_init`/`exit`, chrdev registration, teardown ordering, and the single module parameter `takeover` (`pool_takeover.c:63`, default true, mode 0644). |
| C16 | kernel threads | container | `pool_net.c:503`, `pool_net_raw.c:242`, `pool_telemetry.c:234`, `pool_discover.c:433`, `pool_session.c:1012` | `pool_listen`, `pool_raw_rx`, `pool_heartbeat`, `pool_discover`, and `pool_rx_<n>` per session. |

**Band D — components.** One file, one job; each is the kernel-side adapter that
satisfies a frame-layer rule.

| # | Component | Layer | Source | Responsibility |
|---|-----------|-------|--------|----------------|
| C17 | session engine | component | `linux/pool_session.c` | Session table (max 64), state transitions via C35, per-session RX thread, rekey bookkeeping. |
| C18 | crypto engine | component | `linux/pool_crypto.c` | Adapter over the Linux crypto API for X25519, ChaCha20-Poly1305, HMAC-SHA256, HKDF-SHA256; nonce construction; runtime self-tests. |
| C19 | handshake | component | `common/pool_hs2.c` + C17 | Stateless v2 handshake: INIT → CHALLENGE → RESPONSE → ACK, sealed puzzle, epoch rotation (§7). |
| C20 | identity & KEL | frame | `common/pool_ident.c`, `common/pool_ed25519.c` | 32-byte addresses, the 212-byte key-event log, AID, handshake-key certificate. The Ed25519 signing key never enters the kernel (§6.4). |
| C21 | TCP overlay | component | `linux/pool_net.c` | Framing over TCP, `TCP_NODELAY` + `MSG_MORE`, send/recv, anti-replay window. |
| C22 | raw IP transport | component | `linux/pool_net_raw.c` | IP protocol 253 path (IPv4 and IPv6; the handshake runs on it too). |
| C23 | fragmentation | component | `linux/pool_data.c` | Split/reassemble messages above the path MTU; 16 concurrent reassembly slots per session (`pool_internal.h:175`), `POOL_FRAG_TIMEOUT_MS` 5000. |
| C24 | credit / flow control | frame | `common/pool_credit.c` | Per-channel, per-direction message and byte credit (§9). Bookkeeping only — no locks, no allocation — so Linux and the Windows engine apply one rule set. |
| C25 | MTU discovery | component | `linux/pool_mtu.c` | Binary search between 512 and 1400 using DISCOVER probes; 2 s probe timeout, 60 s re-probe, converges within 16 bytes. |
| C26 | telemetry & heartbeat | component | `linux/pool_telemetry.c` | 5-second HEARTBEAT sweep: EWMA RTT/jitter smoothing, credit delivery, rekey trigger, periodic self-tests (§11.2). |
| C27 | audit journal | component | `linux/pool_journal.c` | Append-only, hash-chained change log; head published to syslog; replicated via JOURNAL packets. |
| C28 | config & rollback | component | `linux/pool_config.c` | CONFIG / ROLLBACK packets: atomic configuration change with a deadline-based automatic rollback. |
| C29 | peer discovery | component | `linux/pool_discover.c` | Three sources: multicast `239.253.0.1:9253`, peer exchange, static `/etc/pool/peers.conf`. |
| C30 | any-port takeover | component | `linux/pool_takeover.c` | Answers the POOL handshake on any TCP port a userspace listener already owns, so nginx on 80 is a POOL service. Requires an identity; one protocol implementation, not two. |
| C31 | TPM / PCR hook | component | `linux/pool_tpm.c` | A software chain of module events, mirrored to TPM PCR 16 when a TPM is present; a hook, not a root of trust, since the module writes it; surfaced at `/proc/pool/tpm_pcr` and `/proc/pool/attestation`. |
| C32 | ML-KEM-768 hybrid | component | `linux/pool_pqc.c`, `linux/pool_mlkem.c` | ML-KEM-768 (FIPS 203) beside X25519 in every version-5 handshake: the responder's static node keypair, encapsulated by the initiator into the RESPONSE (`pool_pqc_encaps`, `pool_pqc_decaps`, `pool_pqc_keygen` — the three entry points; the version accessors are gone). The arithmetic is `linux/pool_mlkem.c`; `pool_pqc.c` draws the randomness and owns the workspace. |

**Band E — frame primitives.** The innermost layer: rules with no framework
knowledge. Everything here is unit-testable without a kernel.

| # | Component | Layer | Source | Responsibility |
|---|-----------|-------|--------|----------------|
| C33 | wire-format contract | interface | `common/pool_proto.h`, `linux/pool.h` | Header layout, packet types, flags, error codes, telemetry struct, ioctl numbers. |
| C34 | crypto policy | frame | `common/pool_crypto_policy.h` | Names the fixed suite and the no-negotiation / fail-hard / constant-time contract. Declares no functions — it exists so an adapter cannot quietly re-implement a primitive. |
| C35 | session state machine | frame | `common/pool_state.{h,c}` | Packet-validity matrix and transitions; compiled separately so it is testable without kernel code. |
| C36 | platform port | frame | `common/pool_platform.h` | The DI port each platform implements. |
| C37 | Win32 compat | framework | `common/pool_win_compat.h` | Portable `pool_dev_ioctl()` and errno names MinGW lacks. |
| C38 | userspace integrity | frame | `common/pool_integrity.h` | Header-only T8 checks linked into every tool: LD_PRELOAD detection and self-hash attestation (§11.2). |

**Band F — platform adapters.**

| # | Component | Layer | Source | Responsibility |
|---|-----------|-------|--------|----------------|
| C39 | `pool.sys` | framework | `windows/driver/` | Kernel driver at `\Device\POOL` with its own crypto, session, flow and WSK paths. |
| C40 | `pool_service.exe` + WFP | framework | `windows/pool_win_service.c`, `windows/driver/pool_km_wfp.c`, `pool_km_wsk.c` | Userspace fallback when the driver is absent, plus Windows Filtering Platform interception. |
| C41 | macOS/BSD daemon | framework | `macos/pool_darwin_daemon.c`, `pool_darwin_platform.c` | Userspace daemon plus launchd unit `com.pool.protocol.plist`. |

**Band G — verification and release.**

| # | Component | Layer | Source | Responsibility |
|---|-----------|-------|--------|----------------|
| C42 | BDD suite | — | `tests/features/*.feature`, `tests/steps/` | 14 feature files run by godog. The suite's invariant is **zero undefined steps** — a scenario that stops matching its step definition fails the build rather than passing silently. |
| C43 | unit tests | — | `tests/unit/test_{credit,replay,v2_identity}.c`, `kstub.h` | Kernel-stubbed tests for the frame primitives: credit arithmetic, replay window, identity/KEL. |
| C44 | HS2 vectors | — | `tests/vectors/hs2-vectors.json`, `hs2_vectors.h`, `gen-hs2-vectors.mjs` | Shared handshake vectors so the kernel and the C tests prove the same bytes. |
| C45 | architecture linter | — | `scripts/check-architecture.sh` | Enforces §4; exit 0 clean, 1 drift, 2 misconfiguration (so an unresolvable include fails the job). |
| C46 | CI workflows | — | `.github/workflows/` | `kernel-build`, `windows-build`, `macos-build`, `behavioural-tests`, `attestation`, `debian-package`, `tests`. |
| C47 | packaging & SBOM | — | `debian/`, `dist/`, `scripts/generate-sbom.py`, `scripts/stamp-pin.sh` | DKMS and tool packages, release artifacts (WiX), CycloneDX SBOM, and the `<binary>.sha256` pin sidecars C38 verifies. |
| C48 | behavioural number | — | `tools/pool_behavioral_number/`, `spec/BEHAVIORAL_NUMBERS.md` | `BN(f,V) = hex(SHA-256(f(v₁)‖…‖f(vₙ)))` over fixed RFC vectors — a 64-character fingerprint of what a primitive *does*, not what it is (T2). |

---

## 4. Layered architecture (L1–L5) and the dependency rule

```
   L1  interface    wire protocol, public headers, userspace CLI surface   rank 0  outermost
   ─────────────────────────────────────────────────────────────────────────────────
   L2  container    process / module boundaries: pool.ko, daemons, services  rank 1
   ─────────────────────────────────────────────────────────────────────────────────
   L3  component    functional components: crypto, session, journal, net,   rank 2
                    telemetry, mtu, discover, config, sysinfo, takeover
   ─────────────────────────────────────────────────────────────────────────────────
   L4  framework    platform adapters: linux/macos/windows glue,             rank 3
                    bridge, shim, relay, vault
   ─────────────────────────────────────────────────────────────────────────────────
   L5  frame        foundational primitives: state machine, crypto policy,   rank 4  innermost
                    identity, handshake layouts, credit, integrity, platform
```

**The rule.** A layer may depend only on the layer immediately inside it, or —
via Dependency Inversion — on a *port* an inner layer declares. A dependency
that skips a layer or points outward is **architecture drift** (failure mode
RT-X01) and is rejected by C45 in CI (`.github/workflows/kernel-build.yml` runs
it as the "Architecture layering check" step, before anything is compiled).

**Permitted edges** (`model.toml [edges]`):
`L1 → L2`, `L2 → L3`, `L3 → L4`, `L4 → L5`.

**Declared ports** (`model.toml [ports]`) — inner layers name the hooks, outer
layers supply them, so there is exactly one hash and one MAC implementation:

| Port | Provided by | Consumed by | Why |
|------|-------------|-------------|-----|
| `common/pool_platform.h` | framework | frame | Platform services the primitives need. |
| `common/pool_crypto_policy.h` | framework | frame | Prevents a parallel crypto path in an adapter. |
| `common/pool_state.h` | framework | frame | One state machine, not one per platform. |
| `common/pool_proto.h` | framework | interface | Wire format shared by kernel and tools. |
| `common/pool_ident.h` | framework | frame | `pool_ident_sha256` is supplied by each platform's crypto. |
| `common/pool_hs2.h` | framework | frame | `pool_hs2_hmac` / `pool_hs2_hkdf` hooks, same reason. |

**Why the directories are still OS-named.** A pure restructuring would rename
`linux/`, `windows/`, `macos/` to `protocol/`, `adapters/`, … . The kernel
build (`linux/Kbuild`, whose `pool-y` object list reaches into `../common/`),
DKMS packaging (`linux/packaging/dkms.conf`, plus the
`usr/src/pool-<version>/{linux,common}` tree `debian/rules` stages that config
into) and the platform service units all encode those paths. The typed model
carries the intent instead, so the directory names stay buildable.

---

## 5. The wire protocol

### 5.1 Packet anatomy (F1–F10)

Every POOL packet is a 48-byte header followed by a payload. All multi-byte
fields are big-endian. On an established session the whole header is the
AEAD's associated data and the payload is ChaCha20-Poly1305 ciphertext plus
its 16-byte tag, so one tag covers header and payload; v4's separate
HMAC-SHA256 field is gone. Handshake packets travel before any key exists
and are bound by the handshake transcript instead.

```
 byte 0        1        2                4                                   12
      ┌────────┬────────┬────────────────┬───────────────────────────────────┐
 F1   │ver(4)  │type(4) │ F2 flags (16)  │ F3 sequence number (64)           │
      ├────────┴────────┴────────────────┤                                   │
      ├────────────────────────────────────┼─────────────────────────────────┤
 F4  │        acknowledgment (64)          │                                   │
      ├────────────────────────────────────┼───────────────────────────────────┤
 F5  │              session id (128)       │                                   │
      ├────────────────────────────────────┴───────────────────────────────────┤
 F6  │              timestamp (64)           │                                 │
      ├──────────────────────────────────────┬──────────┬──────────┬───────────┤
 F7  │  payload length (16) │ F9 ch (8)│F10 rsv│                                         │
      └─────────────────────┴──────────┴────────┴─────────────────────────────────┘
 payload (variable, encrypted; up to POOL_MAX_PAYLOAD = 65535, tag included)
```

| # | Field | Offset | Size | Meaning |
|---|-------|--------|------|---------|
| F1 | Version / Type | 0 | 4 + 4 bits | Upper nibble = version (5), lower nibble = packet type. Split by `pool_pkt_version()` / `pool_pkt_type()` in C33. |
| F2 | Flags | 1 | 16 bits | Bitfield, §5.3. |
| F3 | Sequence | 4 | 64 bits | Per-direction counter; the AEAD nonce is the direction's 4-byte prefix plus `be64(seq)` (§8.4). |
| F4 | Ack | 12 | 64 bits | Acknowledges the peer's last received sequence. |
| F5 | Session ID | 20 | 16 bytes | Generated during INIT; identifies the session on the wire. |
| F6 | Timestamp | 36 | 64 bits | Monotonic clock for RTT and jitter. |
| F7 | Payload length | 44 | 16 bits | Encrypted payload size in bytes, tag included. |
| F9 | Channel | 46 | 8 bits | Multiplexed channel within the session, 0–255. Credit is per channel (§9). |
| F10 | Reserved | 47 | 8 bits | Must be zero. |

The reserved byte at offset 1 (between F1 and F2) is part of F1's two-byte
pair in the packed `struct pool_header` and carries no field number of its
own; there is no F8.

### 5.2 Packet types

| Value | Name | Direction / role |
|-------|------|------------------|
| 0x0 | INIT | Client → server: `E_c`, `C`, `addr_C`, KEL offset, padding. |
| 0x1 | CHALLENGE | Server → client: `S`, `addr_S`, cert, difficulty, epoch, client IP, sealed seed, KEL chunk. |
| 0x2 | RESPONSE | Client → server: keys, timestamp, epoch, puzzle proof, and for node clients a cert signature plus KEL. |
| 0x3 | DATA | Encrypted application data. |
| 0x4 | ACK | Pure acknowledgment. |
| 0x5 | HEARTBEAT | Keepalive carrying the 56-byte telemetry block and then the credit block. |
| 0x6 | REKEY | Session key rotation. |
| 0x7 | CLOSE | Authenticated graceful close, with an error code. |
| 0x8 | CONFIG | Configuration change announcement. |
| 0x9 | ROLLBACK | Atomic rollback to the previous configuration. |
| 0xA | DISCOVER | MTU probing and peer discovery. |
| 0xB | JOURNAL | Change-journal synchronisation. |
| 0xC | — | Unassigned. Version 4's INTEGRITY challenge; version 5 removed it, since every authenticated packet proves what its answer did. |

### 5.3 Flags (F2)

| Bit | Name | Meaning |
|-----|------|---------|
| 0 | ENCRYPTED | Payload is encrypted — always set after the handshake. |
| 1 | COMPRESSED | Payload was compressed before encryption. |
| 2 | PRIORITY | QoS hint. |
| 3 | FRAGMENT | This packet is a fragment (§8.3). |
| 4 | LAST_FRAG | Final fragment of a message. |
| 5 | REQUIRE_ACK | Sender requires explicit acknowledgment. |
| 6 | TELEMETRY | Heartbeat carries telemetry. |
| 7 | ROLLBACK_READY | Node supports atomic rollback. |
| 8 | CONFIG_LOCKED | Configuration changes are frozen. |
| 9 | JOURNAL_SYNC | Journal synchronisation in progress. |
| 10 | PARTIAL | Partial delivery (raw-transport ARQ). |
| 11 | CONFIG_CONFIRM_REQ | Configuration change requires confirmation. |
| 12 | RESPONDER | Set on every session packet the responder sends; clear on the initiator's. The header is authenticated, so a packet reflected back at its sender is refused. |
| 13–15 | reserved | Must be zero; a session packet with any of them set is refused. |

### 5.4 Error codes

CLOSE carries one of these (`common/pool_proto.h`, which `linux/pool.h`'s
list must equal):

| Code | Name | Cause |
|------|------|-------|
| 0x00 | NONE | Graceful close, no error. |
| 0x01 | AUTH_FAIL | AEAD tag check or handshake-proof verification failed. |
| 0x02 | DECRYPT_FAIL | AEAD decryption failed. |
| 0x03 | SEQ_INVALID | Sequence outside the replay window. |
| 0x04 | FRAG_TIMEOUT | Reassembly timed out (5 s). |
| 0x05 | MTU_EXCEEDED | Packet exceeds the negotiated MTU. |
| 0x06 | CONFIG_REJECT | Configuration change rejected by policy. |
| 0x07 | REKEY_FAIL | Key rotation failed. |
| 0x08 | JOURNAL_FULL | Journal storage exhausted. |
| 0x09 | OVERLOAD | Backpressure, or the peer sent past its credit (§9). |
| 0x0A | VERSION_MISMATCH | Protocol version incompatible — sent at the first INIT. |
| 0x0B | SESSION_FULL | Session table full. |
| 0x0C | NO_SERVICE | Nothing listens on the service asked for. |

> Spec §13.9 names `VERSION_DOWNGRADE` where the code sends
> `VERSION_MISMATCH` — a known documentation inconsistency.

---

## 6. Identity and addressing

### 6.1 The 32-byte address

```
 byte  0     1     2     3      4        12       20        28
       ┌─────┬─────┬─────┬──────┬─────────┬────────┬─────────┬────────┐
       │type │fmt  │ sec │ rsvd │ org (8) │seg (8) │node (8) │CRC-32  │
       └─────┴─────┴─────┴──────┴─────────┴────────┴─────────┴────────┘
```

- `type` — `POOL_ADDR_TYPE_NODE` (0x01) or `POOL_ADDR_TYPE_EPHEMERAL` (0x02).
- `format` — `POOL_ADDR_FORMAT` = 0x02.
- `sec` — grinding cost: `H(sec, AID)` must have `16 × sec` leading zero bits,
  with `sec ≤ 3` (`POOL_ADDR_SEC_MAX`). Cheap proof-of-work that makes addresses
  unguessable and self-describing.
- `node id` — first 8 bytes of `H("pool-v2-node-id" || AID)`; for ephemeral
  clients, `H("pool-v2-eph-id" || client key)`.
- `CRC-32` — over bytes 0–27, a typo check only, not a security boundary.

### 6.2 The key event log (KEL)

Identity is a *log*, not a certificate: 212-byte events (148-byte body + 64-byte
Ed25519 signature), at most 64 of them (`POOL_KEL_MAX_EVENTS`). Each event
carries the signing key in force, a commitment `H("pool-v2-next" || next key)`
to the successor, the prior event digest, and a signature over
`"pool-v2-kel" || body`. **AID** (the identity) is the digest of the inception
event. Rotation is therefore a signed append, and verification walks the chain
(`pool_kel_verify`) rather than trusting a CA.

### 6.3 The handshake-key certificate

The KEL proves who a node *is*; the certificate binds the ephemeral-looking
X25519 key used by the handshake to that identity:
`"pool-v2-hscert" || AID || sn || X25519 public key` — 86 bytes
(`POOL_HSCERT_MSG_LEN`), signed by the KEL's current key, with `sn` equal to the
last event's serial.

### 6.4 Key custody — why the signing key never enters the kernel

The Ed25519 signing key lives in userspace. C1 performs a three-step custody
sequence (`linux/poolctl.c:577–603`):

1. `POOL_IOC_HSKEY` (ioctl 9) — read the RAM-only X25519 handshake key the
   module generated.
2. Sign it with the KEL's current Ed25519 key, building the certificate.
3. `POOL_IOC_SET_IDENTITY` (ioctl 10) — load the KEL and the certificate.

Consequences: a compromised kernel cannot extract the signing key; the kernel
holds only what it needs to verify and run the handshake; and re-loading
identity is a userspace operation.

---

## 7. The handshake

### 7.1 Why it is shaped this way

A TCP SYN allocates server state immediately, which is what makes SYN floods
work. POOL's server **allocates nothing** until the client has proved it can
receive replies *and* solved a puzzle. Two further constraints:

- **No amplification.** A CHALLENGE never exceeds the INIT that triggered it,
  so the client pads INIT (to at least `POOL_HS2_INIT_MIN` = 224 bytes) in
  order to fetch larger KEL chunks. The server cannot be turned into a
  reflector.
- **The server proves who it is first.** The puzzle seed is *sealed* — encrypted
  under `X25519(e_c, S)` — so the client learns the difficulty and the seed only
  after the server has demonstrated the private key behind `S`.

### 7.2 Steps H1–H12

```
 client                                                  server (stateless)
   │  H1  INIT  E_c, C, addr_C, kel_offset, padding  ──────▶ │  allocates nothing
   │                                                          │  H2  pick S, epoch, seed
   │  H5  ◀────── CHALLENGE S, addr_S, cert, difficulty,      │
   │                epoch, client_ip, sealed(seed), KEL chunk │
   │  H6  verify addr_S ↔ KEL, cert binds S, open seal        │
   │  H7  solve puzzle (16–24 bits), check ts window          │
   │  H8  RESPONSE E_c, C, addr_C, ts, epoch, difficulty,     │
   │        nonce, proof_c [, cert_sn, cert_sig, KEL] ──────▶ │
   │                                                          │  H9  recompute seed & th0,
   │                                                          │      check puzzle, replay,
   │                                                          │      proof, client identity
   │                                                          │      → NOW take a session slot
   │  H10 ◀──────── ACK  E_s, confirm_s   (new session id)    │
```

| # | Step | Detail |
|---|------|--------|
| H1 | Client sends INIT | `E_c` (ephemeral X25519), `C` (long-term), `addr_C`, a KEL offset, and zero padding up to ≥ 224 bytes. |
| H2 | Server state selection | Picks `S`, the current 300-second `epoch`, and a random puzzle `seed`. Stores nothing per client. |
| H3 | Server key derivation | `es = X25519(e_c, S)`. The seed is sealed with ChaCha20-Poly1305 under a key derived from `es` (`pool-v2-seal`). |
| H4 | KEL chunking | The server streams the client's KEL in chunks sized to its own INIT (`kel_total`, `kel_offset`, `chunk_len`). |
| H5 | CHALLENGE | Fixed overhead 220 bytes plus the chunk. Contains the certificate and its signature. |
| H6 | Client verification | `addr_S` must match the address the KEL proves; the certificate must bind `S` to the KEL's current key; the seal must open under `es`. Only then is any work spent. |
| H7 | Puzzle | Trailing-zeros work of 16–24 bits (`POOL_HS2_DIFF_MIN/MAX`), with `ts` inside ±30 s of the epoch window. |
| H8 | RESPONSE | Base 152 bytes; 228 for a node client, which adds `cert_sn`, `cert_sig` and its KEL. |
| H9 | Server verification | Recomputes the seed and transcript `th0`, checks the puzzle, the replay cache, the proof and the client identity — **then** allocates a session. |
| H10 | ACK | 64 bytes: `E_s` and `confirm_s`. The header carries the new 128-bit session id. |
| H11 | Key schedule | Four ECDH results feed HKDF-SHA256 with labelled info strings: `pool-v2-seed`, `th0`, `th1`, `th2`, `client`, `master`, `confirm`. |
| H12 | Replay memory | The server remembers accepted RESPONSEs in 1024 slots for 90 s (`POOL_HS_REPLAY_SLOTS`, `POOL_HS_REPLAY_SEC`) and rate-limits CHALLENGE generation. |

### 7.3 Handshake constants

| Constant | Value | Source |
|----------|-------|--------|
| `POOL_HS2_PROTO_VERSION` | 2 | `common/pool_hs2.h:31` |
| `POOL_HS2_EPOCH_SEC` | 300 | `:34` — epochs rotate every five minutes |
| `POOL_HS2_EPOCHS_KEPT` | 3 | `:35` — current plus 600 s of grace |
| `POOL_HS2_TS_WINDOW_SEC` | 30 | `:36` |
| `POOL_HS2_DIFF_MIN` / `_MAX` | 16 / 24 | `:33` |
| `POOL_HS2_INIT_MIN` | 224 | `:39` |
| `POOL_HS2_CHAL_FIXED` | 220 | `:40` |
| `POOL_HS2_RESP_BASE` / `_ID_FIXED` | 152 / 228 | `:41–42` |
| `POOL_HS2_ACK_LEN` / `SEALED_LEN` | 64 / 48 | `:43–44` |

---

## 8. The data path

### 8.1 Send path (D1–D8)

```
 application ──▶ C11 ioctl ──▶ C17 session ──▶ C24 credit ──▶ C23 fragment
                                                            │
                     C26 telemetry ◀── C21/C22 transport ◀───┘
                            │
                            ▼
                   C18 crypto: AEAD, nonce = prefix || be64(seq)
                            │
                            ▼
                        the wire
```

| # | Step | What happens |
|---|------|--------------|
| D1 | Accept the write | `POOL_IOC_SEND` (ioctl 3) enters C17; the session must be ESTABLISHED. |
| D2 | Check credit | C24 answers `pool_credit_tx_fits()` for the target channel and message length. No credit → the sender waits on the session's credit condition (`pool_data.c:623`). |
| D3 | Fragment | If the message exceeds the path MTU from C25, C23 splits it and sets FRAGMENT / LAST_FRAG. A fragmented message consumes its full byte cost when its **first** fragment arrives. |
| D4 | Sequence | Increment the session's sequence number. |
| D5 | Seal | C18 encrypts with ChaCha20-Poly1305, appends the 16-byte Poly1305 tag, and sends the 48-byte header as the AEAD's associated data. There is no per-packet HMAC. |
| D6 | Charge credit | `pool_credit_tx_charge()`; the receiver's granted limits only ever rise (`pool_credit_tx_raise`). |
| D7 | Frame and send | C21 writes header + payload to the TCP socket (`MSG_MORE` to coalesce, `TCP_NODELAY` to avoid delay), or C22 to raw IP 253. |
| D8 | Record | Update `packets_since_rekey`; C26 decides whether a REKEY is due (§8.5). |

### 8.2 Receive path (R1–R8)

| # | Step | What happens |
|---|------|--------------|
| R1 | Read header | C21/C22 read 48 bytes and validate version, type and lengths. |
| R2 | Open | AEAD decrypt with the nonce for this direction's key (§8.4); the tag check covers the header and payload. A failure is AUTH_FAIL 0x01. |
| R3 | Replay check | A 64-entry bitmap window (`POOL_REPLAY_WINDOW`, `pool_internal.h:114`) rejects a sequence outside the window — SEQ_INVALID 0x03. The window resets on every key install. |
| R4 | Open | AEAD decrypt with the nonce derived from this packet's sequence (§8.4). |
| R5 | State legality | C35's matrix decides whether the packet type is legal in the session's current state. |
| R6 | Reassemble | C23 collects fragments per message; a slot older than 5 s is evicted and reported as FRAG_TIMEOUT 0x04. |
| R7 | Credit accounting | C24 counts arrived bytes/messages and, once everything subscribed on a channel has been delivered, grants more credit — the next HEARTBEAT carries it. |
| R8 | Deliver | Hand the message to the session's RX thread and the application. |

### 8.3 Fragmentation

`POOL_MAX_PAYLOAD` is 65535 bytes, so anything larger than the path MTU must be
split. Each session holds **16** concurrent reassembly slots
(`struct pool_frag_buf frags[16]`, `pool_internal.h:175`), each with a 5-second
budget (`POOL_FRAG_TIMEOUT_MS`). `POOL_MAX_FRAGS 256` is still defined in C33
but no code path uses it — the real bound is the 16 slots.

### 8.4 Nonce construction (amendment P01)

The 96-bit ChaCha20-Poly1305 nonce is **`prefix || be64(seq)`**: a 4-byte
prefix that comes out of the same key derivation as the key, plus the
header's 64-bit sequence number. One key and one prefix belong to one
direction of one session epoch, and the counter grows by one per packet
under that key, so a (key, nonce) pair never repeats. The RESPONDER flag
(bit 12) tells the two directions apart on the wire, and a packet reflected
back at its sender opens under neither of its receiving keys.

Version 4 shared one key and one HMAC-derived prefix between the
directions, so an outbound and an inbound packet at the same sequence could
meet at one (key, nonce) pair. Per-direction keys are what version 5
replaced that with; spec §13.1 is normative.

### 8.5 Rekey

Rotation is triggered inside the C26 heartbeat sweep
(`linux/pool_telemetry.c:220–223`) when either limit is reached:

| Trigger | Linux (`common/pool_proto.h:39–40`) | Windows client | Windows server |
|---------|-------------------------------------|----------------|----------------|
| Packets | `POOL_REKEY_PACKETS` = 2²⁸ | 2²⁷ | 2²⁷ + 2²⁵ |
| Seconds | `POOL_REKEY_SEC` = 3600 | 3300 | 3540 |

Old keys are retained only until the first packet under the new ones. The
asymmetry exists so the accepting side never runs out of head-room mid-rotation.

> `windows/README.md:28` says the accepting side renews after **3720** s, while
> `windows/driver/pool_km_internal.h:114` defines `POOL_KM_REKEY_SERVER_SEC`
> **3540**. The code is authoritative; the README is stale.

---

## 9. Flow control (receive credit)

Mandatory in version 5. Every session keeps, **per channel and per direction**, running
totals of DATA messages and payload bytes sent, against limits the receiver has
granted (C24, `common/pool_credit.h`).

```
 receiver                                            sender
   │  subscribes channel 0                            │
   │  grants 1 message / 65535 bytes  ── credit ─────▶│  tx_fits() before sending
   │                                                  │  sends, charges credit
   │  delivered → grants ≥ 1 more maximum-size msg    │
   │  next HEARTBEAT carries the new limits ─────────▶│  tx_raise(): limits only grow
   │  sender exceeded its grant  ◀── CLOSE OVERLOAD ──│  error 0x09
```

| Fact | Value | Source |
|------|-------|--------|
| Channels | 256 (`POOL_CREDIT_CHANNELS`) | `common/pool_credit.h` |
| Starting credit | 1 message, 65535 bytes, channel 0 only | `POOL_CREDIT_START_*` |
| Refill floor | ≥ 1 maximum-size message once delivered | `POOL_CREDIT_FLOOR_*` |
| Wire block | `be16 count`, then ≤ 64 entries of `u8 channel + be64 max_msgs + be64 max_bytes` (17 bytes each) | `POOL_CREDIT_ENTRY_LEN`, `POOL_CREDIT_MAX_ENTRIES` |
| Placement | Appended to the HEARTBEAT **after** the 56-byte telemetry block | `POOL_TELEMETRY_WIRE_LEN` |
| Overrun | CLOSE with OVERLOAD 0x09 | §5.4 |

C24 is deliberately lock-free, allocation-free and platform-free: the Linux
module and the Windows engine take their own locks around it, so both ends apply
one rule set — the same idea as C35 for the state machine.

---

## 10. Telemetry, journal, configuration, discovery

### 10.1 Telemetry (56 bytes, C26)

`struct pool_telemetry` (`common/pool_proto.h:122–134`), sent in big-endian
inside HEARTBEAT when the TELEMETRY flag is set:

| Field | Type | Note |
|-------|------|------|
| `rtt_ns` | u64 | Smoothed with an EWMA: `(prev × 7 + sample) / 8` (`pool_telemetry.c:40`). |
| `jitter_ns` | u64 | Mean absolute deviation from the smoothed RTT. |
| `loss_rate_ppm` | u32 | Parts per million. |
| `throughput_bps` | u32 | Bits per second. |
| `mtu_current` | u16 | Negotiated MTU from C25. |
| `queue_depth` | u16 | Backpressure signal. |
| `uptime_ns` | u64 | |
| `rekey_count` | u32 | |
| `config_version` | u32 | Paired with C28. |
| `state_digest` | u32 | **T4**: CRC-32 of session state, for cross-peer verification. |
| `journal_head` | u64 | **T7**: truncated Merkle-chain head commitment. |

### 10.2 Journal (C27)

Append-only and hash-chained; `pool_journal_head()` returns the 32-byte chain
head, published to syslog roughly every 60 s and replicated to peers in JOURNAL
packets. `/proc/pool/journal` exposes it, and `pool_journal_degraded()` reports
storage exhaustion (error 0x08).

### 10.3 Configuration and rollback (C28)

A configuration change is announced in a CONFIG packet and becomes effective
atomically; if the peer does not confirm inside the deadline, ROLLBACK restores
the previous configuration. The ROLLBACK_READY and CONFIG_LOCKED flags in §5.3
are the wire-visible halves of this.

### 10.4 Discovery (C29)

Three sources, in increasing trust: LAN multicast to `239.253.0.1:9253`
(`0xEFFD0001`), peer exchange from known peers, and a static list at
`/etc/pool/peers.conf`. Each learned peer records where it came from
(`source = 0|1|2`), so a stale static entry is distinguishable from a live
multicast one.

---

## 11. Runtime integrity

The premise: assume every component can be modified *after* it was verified, and
design for detection. `spec/RUNTIME_INTEGRITY.md` states this as eight tenets.

### 11.1 Tenets T1–T8 → components

| # | Tenet | Primary components | Mechanism |
|---|-------|--------------------|-----------|
| T1 | Continuous runtime attestation | C26, C18 | Self-tests re-execute on a schedule, not once at load. |
| T2 | Behavioural verification over binary verification | C18, C48 | Verify what crypto *outputs*; the peer opens every packet. |
| T3 | Hardware root of trust | C31 | TPM/PCR hooks only: a software PCR the module keeps itself, mirrored to resettable PCR 16; measuring the module is the kernel's (IMA). |
| T4 | Replicated execution with consensus | C17, C26 | `state_digest` in telemetry is compared across peers; every packet's AEAD tag is checked by the peer. |
| T5 | Cryptographic execution proofs | C27, C20 | Merkle-chained journal; cross-verifiable key derivation. |
| T6 | Self-verifying code | C18, C38 | Embedded checksums, stack protectors, control-flow integrity support. |
| T7 | Append-only external audit logs | C27, C12 | Journal replicated to peers; telemetry cross-checked; evidence leaves the module through procfs and syslog. |
| T8 | Assume compromise, design for detection | C38, C42, C45 | Redundant verification paths and out-of-band alerting. |

### 11.2 What actually runs, and how often

**In the module** (C26, every 12 heartbeats ≈ 60 s — `pool_telemetry.c:99–126`):

1. `pool_crypto_runtime_selftest()` — re-run the crypto self-tests (AEAD,
   HKDF, Ed25519, and the handshake HMAC); a failure marks the module
   `integrity_compromised`.
2. `pool_crypto_spot_check()` — spot-check outputs against known-good values.
3. Re-read the `.text` section CRC-32 and report a change from
   `pool.text_crc32`; it refuses nothing, because the kernel patches module
   text itself (ftrace, kprobes, jump labels, live patching).
4. Publish the journal head to syslog.

`/proc/pool/integrity` and `/proc/pool/attestation` expose the result: module
name, protocol version, `Integrity status: OK|COMPROMISED`, `BN digest status:
PASS|PENDING`, and the text CRC-32 (`/proc/pool/integrity` adds whether it
has changed since load).

**In userspace** (C38, at every tool's start-up):

1. **LD_PRELOAD detection** — a POOL tool started with `LD_PRELOAD` set warns on
   stderr and syslog, and refuses to run when `POOL_STRICT_INTEGRITY=1`.
   `POOL_ALLOW_PRELOAD=1` acknowledges an intentional preload (for example
   running under C4 itself).
2. **Self-hash attestation** — the tool SHA-256s its own executable
   (`/proc/self/exe`, or `GetModuleFileNameA` on Windows) and compares it to
   `POOL_EXPECTED_SHA256`, else to the `<binary>.sha256` sidecar written
   post-link by `scripts/stamp-pin.sh`. A mismatch is a hard failure; with
   neither source it prints `pin=ABSENT` rather than pretending to have
   verified. Because the digest goes to syslog, the evidence lives outside the
   modifiable domain.

This closes the simplest RT-U01/RT-U03 path (swap the binary, or preload a
malicious library, and run silently). It cannot stop an overlay applied *after*
start-up — that is the kernel module's T1/T2 territory.

### 11.3 Failure-mode families

| Family | Count | Subject |
|--------|-------|---------|
| RT-C01…C06 | 6 | Crypto path tampering: binary modified after insmod, AEAD-tag or handshake-proof verification overlaid to always pass, key extraction, nonce leak, HKDF replacement, RNG compromise. |
| RT-S01…S05 | 5 | Session/state tampering: struct modification, sequence overlay, rekey suppression, puzzle bypass, state-machine override. |
| RT-A01…A04 | 4 | Audit tampering: procfs falsification, journal forgery, self-test falsification, telemetry manipulation. |
| RT-U01…U05 | 5 | Userspace tampering: binary replacement, bridge plaintext intercept, shim redirect, vault path bypass, relay score manipulation. |
| RT-X01 | 1 | Architecture drift — caught by C45. |
| RT-K01…K09 | 9 | Windows-specific modes; each has a BDD scenario in `failure_modes.feature` Category 8 (see `traceability.md`). RT-K05 pins `windows/driver/pool_km_crypto.c` `pool_km_open_packet`: the replay window is checked before the AEAD and committed only after the tag verifies, against both receiving keys; `pool_km_stage_next` empties the new window. |

---

## 12. Interfaces

### 12.1 Ioctls on C11 (`linux/pool.h:269–278`)

| # | ioctl | Payload | Purpose |
|---|-------|---------|---------|
| 1 | `POOL_IOC_LISTEN` | `uint16_t` | Start the listener on a port. |
| 2 | `POOL_IOC_CONNECT` | `struct pool_connect_req` | Dial a peer. |
| 3 | `POOL_IOC_SEND` | `struct pool_send_req` | Send a message. |
| 4 | `POOL_IOC_RECV` | `struct pool_recv_req` | Receive (read/write, interruptible with a timeout). |
| 5 | `POOL_IOC_SESSIONS` | `struct pool_session_list` | Enumerate sessions. |
| 6 | `POOL_IOC_CLOSE_SESS` | `uint32_t` | Close one session. |
| 7 | `POOL_IOC_STOP` | — | Stop the module's listeners. |
| 8 | `POOL_IOC_CHANNEL` | `struct pool_channel_req` | Subscribe/query a channel (credit). |
| 9 | `POOL_IOC_HSKEY` | `struct pool_hskey_req` | Read the RAM-only handshake key (§6.4). |
| 10 | `POOL_IOC_SET_IDENTITY` | `struct pool_identity_req` | Load the KEL and certificate. |

`linux/pool.h` re-encodes these macros for `_WIN32` so the same numbers work
under MinGW, where `<sys/ioctl.h>` and the glibc macros are unavailable.

### 12.2 Procfs (C12)

`/proc/pool/{status,sessions,telemetry,journal,integrity,attestation,tpm_pcr}`,
all read-only. C9 parses `sessions` and `telemetry`; the README documents its
caveats (positional parsing, a mislabelled `packets_recv`, and a constant-zero
RTT in that file), which is why the Prometheus path exists at all.

### 12.3 Limits

| Limit | Value |
|-------|-------|
| Max sessions | 64 (`POOL_MAX_SESSIONS`) |
| Max channels per session | 256 (`POOL_MAX_CHANNELS`) |
| Default listen port | 9253 (`POOL_LISTEN_PORT`) |
| Listen backlog | 128 |
| IP protocol number | 253 (IANA experimental) |
| MTU range | 512 – 1400 (`POOL_MIN_MTU`, `POOL_DEFAULT_MTU`) |
| Max payload | 65535 (`POOL_MAX_PAYLOAD`) |
| Heartbeat interval | 5 s (`POOL_HEARTBEAT_SEC`) |

---

## 13. Reading the system by intent

If you want to answer a question, start here:

| Question | Start at |
|----------|----------|
| "Why is there no plaintext mode?" | C34 (`common/pool_crypto_policy.h`) |
| "What stops a replayed packet?" | C21 + §8.2 R3 |
| "How does a peer know who it is talking to?" | C20 + §6 |
| "Why did my write block?" | C24 + §9 |
| "Who decides when keys rotate?" | C26 + §8.5 |
| "How do I prove the module wasn't modified?" | §11.2, `/proc/pool/integrity` |
| "How does an existing TCP app get POOL?" | C4, C5, C30 |
| "How do I get metrics out?" | C9, C12 |
| "Why did the build fail on an include?" | C45, §4 |
| "What breaks if I change the wire format?" | C33, C44, C42 |

---

## 14. Known inconsistencies

Recorded here rather than silently fixed, because each is a fact a reader will
otherwise trip over:

1. Spec §13.9 names `VERSION_DOWNGRADE`; the code sends `VERSION_MISMATCH`.
2. `POOL_MAX_FRAGS 256` is defined but unused; the real bound is 16 slots.
3. `windows/README.md` says 3720 s; `pool_km_internal.h` says 3540.
4. `common/README.md`'s platform table still marks Windows and macOS
   "Not started".
5. `traceability.md` formerly recorded that the nine RT-K Windows failure modes had no BDD scenario yet; resolved — each RT-K mode now has a scenario in `failure_modes.feature` Category 8 (see traceability.md).
6. `spec/SECURITY.md` §8 gives version 5 the documentation ID 0x03, a
   version's fixed suite, not a runtime-selectable cipher ID.

An HTML rendering of this document, with the components as filterable cards,
lives at [`protocol-architecture.html`](protocol-architecture.html).

---

## 15. Where to read next

- [`../../spec/PROTOCOL.md`](../../spec/PROTOCOL.md) — normative wire spec,
  including amendments P01–P13 and §14 flow control.
- [`../../spec/RUNTIME_INTEGRITY.md`](../../spec/RUNTIME_INTEGRITY.md) — tenets
  T1–T8 and the full failure-mode register.
- [`../../spec/SECURITY.md`](../../spec/SECURITY.md),
  [`../../spec/BEHAVIORAL_NUMBERS.md`](../../spec/BEHAVIORAL_NUMBERS.md),
  [`../../spec/MIGRATION.md`](../../spec/MIGRATION.md),
  [`../../spec/OPERATORS.md`](../../spec/OPERATORS.md).
- [`overview.md`](overview.md) — intent-first architecture summary.
- [`model.toml`](model.toml) — the typed layer model C45 checks.
- [`traceability.md`](traceability.md) — tenet/failure-mode → scenario matrix.
- [`../linux-any-port.md`](../linux-any-port.md) — C30 in detail.
- [`../../README.md`](../../README.md) — features, build, usage, benchmark.