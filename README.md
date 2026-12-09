# POOL — Protected Orchestrated Overlay Link

A secure transport protocol implemented as a Linux kernel module. POOL replaces TCP/IP's trust-by-default model with mandatory mutual authentication, always-on encryption, and cryptographic sequence numbers.

## Status

✅ **Working** — 500 MB encrypted data transfer tested between two QEMU VMs at 24.3 Mbps with full HMAC-SHA256 authentication and ChaCha20-Poly1305 encryption.

## Features

- **Mandatory mutual authentication** — X25519 ECDH key exchange on every connection; protocol version 3 hybridises it with ML-KEM-768 (FIPS 203), chosen per connection with no negotiation
- **Always-on encryption** — ChaCha20-Poly1305 AEAD, no plaintext mode
- **Stateless handshake** — INIT → CHALLENGE (with proof-of-work puzzle) → RESPONSE → ACK; immune to SYN flood attacks
- **HMAC-SHA256 on every packet** — prevents hijacking, injection, and replay
- **Cryptographic sequence numbers** — derived from HKDF, not predictable
- **Built-in telemetry** — per-session RTT, jitter, loss, throughput via HEARTBEAT packets
- **Built-in flow control** — per-channel receive credit carried in HEARTBEATs (protocol version 4). A sender waits for credit, so a receiver never drops data in silence. A peer that sends past its credit is closed with OVERLOAD.
- **Automatic rekeying** — after configurable packet count or time interval
- **Change journaling** — SHA256-chained audit log of all state transitions
- **procfs reporting** — `/proc/pool/{status,sessions,telemetry,journal}`

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                    User Space                       │
│   poolctl       pool_test       poold               │
│      │              │             │                  │
│      └──────────────┴─────────────┴── /dev/pool      │
└─────────────────────────────────────────────────────┘
                       │ ioctl
┌──────────────────────┴──────────────────────────────┐
│              pool.ko (Kernel Module)                │
│                                                     │
│  ┌────────────┐  ┌──────────────┐  ┌─────────────┐  │
│  │  Crypto    │  │   Session    │  │  Network    │  │
│  │  X25519    │  │  Handshake   │  │  TCP Framing│  │
│  │  HKDF      │  │  RX Thread   │  │  Send/Recv  │  │
│  │  ChaCha20  │  │  Rekey       │  │  Listener   │  │
│  │  HMAC-256  │  │              │  │             │  │
│  └────────────┘  └──────────────┘  └─────────────┘  │
│  ┌────────────┐  ┌──────────────┐  ┌─────────────┐  │
│  │  Data      │  │  Telemetry   │  │  Journal    │  │
│  │  Fragment  │  │  Heartbeat   │  │  SHA256     │  │
│  │  Reassemble│  │  RTT/Jitter  │  │  Audit Log  │  │
│  └────────────┘  └──────────────┘  └─────────────┘  │
│  ┌────────────┐                                     │
│  │  Sysinfo   │                                     │
│  │  /proc/pool│                                     │
│  └────────────┘                                     │
└─────────────────────────────────────────────────────┘
```

A detailed, component-by-component explanation of the protocol and the
diagram above — every box numbered C1–C48, with its layer, its source file and
its responsibility — is in
[`docs/architecture/protocol-architecture.md`](docs/architecture/protocol-architecture.md)
([HTML edition](docs/architecture/protocol-architecture.html)).

## Protocol Specification

See [`spec/PROTOCOL.md`](spec/PROTOCOL.md) for the complete protocol specification including packet format, handshake flow, crypto suite, addressing, telemetry, configuration, and journaling.

## Packet Format

80-byte header (all multi-byte fields big-endian):

| Field | Size | Description |
|-------|------|-------------|
| Version/Type | 1B | Protocol version (4 bits) + packet type (4 bits) |
| Flags | 2B | ENCRYPTED, FRAGMENT, ACK, TELEMETRY, REKEY, JOURNAL |
| Sequence | 8B | Cryptographic sequence number |
| Acknowledgment | 8B | Highest received peer sequence |
| Session ID | 16B | 128-bit session identifier |
| Timestamp | 8B | Nanosecond timestamp |
| Payload Length | 2B | Payload size in bytes |
| Channel | 1B | Multiplexed channel ID |
| Reserved | 1B | — |
| HMAC | 32B | HMAC-SHA256 over header+payload |

## Building

**Requirements:** Linux kernel 6.1+ headers, standard kernel build tools.

```bash
cd linux/

# Build kernel module
make -C /lib/modules/$(uname -r)/build M=$(pwd) modules

# Build userspace tools
make tools

# Install
insmod pool.ko
cp poolctl pool_test poold /usr/sbin/
```

## Usage

### Start a listener
```bash
poolctl listen 9253
```

### Connect to a peer
```bash
poolctl connect <ip> 9253
```

### Send data
```bash
poolctl send 0 "Hello, POOL"     # session 0
```

### POOL on any port
With an identity loaded, POOL clients can also reach any TCP service on the
host on its own port (nginx on 80, ...): the module answers the handshake and
the service reads plain bytes. Plain TCP clients are unaffected. See
[docs/linux-any-port.md](docs/linux-any-port.md).

### Nagle is off
The kernel module turns Nagle's algorithm off (`TCP_NODELAY`) on every TCP
connection that carries POOL: those its listener accepts, those it opens, and
any-port ones. It writes each POOL packet's header and payload as one segment
(`MSG_MORE`), so a small message goes out at once instead of waiting for the
previous segment's ACK (up to the peer's ~40 ms delayed ACK). `pool_bridge`
turns it off on its plain-TCP side as well (the connections it accepts in
`tcp2pool` mode and those it opens in `pool2tcp` mode). Small request/response
exchanges through `pool_bridge` went from 45-130 ms per round trip to 4-20 ms
in a test VM (direct TCP there: 2-3 ms). On Windows both the user-mode engine
in `pool_service.exe` and the kernel driver `pool.sys` set `TCP_NODELAY` on
the connections they accept and open (in `pool.sys` best effort: if the TCP
transport refused it, that connection would keep Nagle on, as before).

### 500 MB benchmark
```bash
# Node 2 (server):
pool_test server 9253

# Node 1 (client):
pool_test bench <node2_ip> 9253
```

### Check status
```bash
cat /proc/pool/status
cat /proc/pool/sessions
cat /proc/pool/telemetry
cat /proc/pool/journal
```

`/proc/pool/sessions` is one line per active session, eight whitespace-separated
columns: `IDX PEER PORT STATE SENT RECV PKTS_SENT REKEYS`
(`linux/pool_sysinfo.c:195-197`), the values being `bytes_sent bytes_recv
packets_sent packets_since_rekey` (`:203-208`). `tools/pool_exporter.py`
parses both proc files **positionally**: `SESSION_COLUMNS` is the single
table of column names for `/proc/pool/sessions`, `TELEMETRY_COLUMNS` the
single table for `/proc/pool/telemetry` (`IDX RTT(us) JITTER(us) LOSS(ppm)
THRU(Mbps) MTU UPTIME(s)`, one row per ESTABLISHED session,
`linux/pool_sysinfo.c:232-234`), and each parser carries an arity check
that names a mismatch on stderr and skips the row instead of mislabelling
it. The exporter no longer publishes a received-packet counter: the kernel
exposes received *bytes* but no received-packet count, so the old
`packets_recv` series — which was a byte counter under a packet name — is
gone, and `pool_session_rtt_microseconds` now carries the real per-session
RTT from the telemetry rows instead of a constant `0`. `python3
tools/pool_exporter.py --self-test` pins both parsers to the kernel's exact
formats without needing a Linux host.

## Handshake Flow

```
Client                              Server
  │                                    │
  │──── INIT (pubkey) ────────────────>│
  │                                    │
  │<─── CHALLENGE (pubkey, puzzle) ────│
  │                                    │
  │  [Both: ECDH → shared_secret]     │
  │  [Both: HKDF → session keys]      │
  │  [Client: solve puzzle]            │
  │                                    │
  │──── RESPONSE (solution, proof) ──>│
  │                                    │
  │<─── ACK ──────────────────────────│
  │                                    │
  │  [Session established]             │
  │  [All further packets encrypted]   │
```

## Adoption Strategy

POOL solves the four problems that killed every previous transport protocol:

### 1. Migration Strategy — `pool_bridge`
TCP↔POOL bidirectional proxy. Deploy at the network edge — legacy TCP apps connect normally, traffic is encrypted over POOL internally. No application changes required.
```bash
pool_bridge tcp2pool 8080 10.4.4.101 9253   # TCP in, POOL out
pool_bridge pool2tcp 9253 127.0.0.1 80      # POOL in, TCP out
```
See [`spec/MIGRATION.md`](spec/MIGRATION.md) for the three-phase migration plan.

### 2. Compatibility Layer — `libpool_shim.so`
LD_PRELOAD shim that intercepts POSIX socket calls. Existing applications (curl, nginx, ssh) work over POOL with zero code changes.
```bash
LD_PRELOAD=/usr/lib/libpool_shim.so curl http://10.4.4.101
LD_PRELOAD=/usr/lib/libpool_shim.so nginx
```

### 3. Killer Application — `pool_vault`
Encrypted distributed file vault that only works over POOL. No accounts, no cloud, no intermediaries. Security guarantees hold because POOL enforces them at transport level.
```bash
pool_vault serve /shared                          # Share a directory
pool_vault push 10.4.4.101 report.pdf /incoming/  # Push a file
pool_vault pull 10.4.4.101 /data/backup.tar.gz ./ # Pull a file
```

### 4. Operator Incentives — `pool_relay`
Relay daemon with bandwidth reciprocity. Operators earn a generosity score (contributed/consumed ratio) → higher score = priority routing. No cryptocurrency, no tokens — just bandwidth for bandwidth, verified by cryptography.
```bash
pool_relay start                    # Start relaying traffic
pool_relay enroll 10.4.4.101        # Peer with another relay
pool_relay status                   # Check reputation score
```
See [`spec/OPERATORS.md`](spec/OPERATORS.md) for the incentive model.

## Security

See [`spec/SECURITY.md`](spec/SECURITY.md) for the vulnerability response playbook covering triage, coordinated disclosure, emergency patching, crypto-specific incident procedures, and version transition guidance.

## Test Results

**Benchmark Environment:**

| Component | Specification |
|-----------|--------------|
| Host OS | Windows 11 Home (Build 26200) |
| Host CPU | AMD Ryzen 5 5500U (6 cores / 12 threads, 2.1 GHz base) |
| Host RAM | 7,577 MB DDR4 |
| Hypervisor | QEMU (2 VMs, default settings) |
| Guest OS | Linux (kernel 6.1+) |
| Network | QEMU user-mode networking (SLiRP) |
| Kernel Module | pool.ko with ChaCha20-Poly1305 + HMAC-SHA256 |

```
=== POOL Data Transfer Complete ===
Total sent:     524288000 bytes (500.0 MB)
Time:           172.82 seconds
Throughput:     24.3 Mbps
Encrypted:      Yes (ChaCha20-Poly1305)
Authenticated:  Yes (HMAC-SHA256)
```

## Files

```
POOL/
├── README.md
├── spec/
│   ├── PROTOCOL.md           # Complete protocol specification
│   ├── SECURITY.md           # Vulnerability response playbook
│   ├── MIGRATION.md          # Three-phase TCP→POOL migration strategy
│   ├── OPERATORS.md          # Network operator incentive structure
│   ├── RUNTIME_INTEGRITY.md  # Runtime binary-modification threat model
│   ├── BEHAVIORAL_NUMBERS.md # Behavioural number analysis
│   └── STALLED_PROTOCOLS.md  # Analysis of 18 failed protocols
├── linux/                    # Kernel module + core tools
│   ├── pool.h                # Public API (packet types, ioctls, structs)
│   ├── pool_internal.h       # Kernel-internal state
│   ├── pool_main.c           # Module init, char device, ioctl dispatch
│   ├── pool_crypto.c         # X25519 KPP, HKDF, ChaCha20-Poly1305, HMAC
│   ├── pool_net.c            # TCP transport, POOL packet framing
│   ├── pool_session.c        # Handshake, session lifecycle, RX thread
│   ├── pool_data.c           # Data send/recv with fragmentation
│   ├── pool_telemetry.c      # Heartbeat, RTT/jitter/throughput tracking
│   ├── pool_sysinfo.c        # /proc/pool/* reporting
│   ├── pool_journal.c        # SHA256-chained audit journal
│   ├── pool_pqc.c            # ML-KEM-768 wrapper (RNG, allocation, wipe)
│   ├── pool_mlkem.c          # FIPS 203 ML-KEM-768 core (pure arithmetic)
│   ├── pool_takeover.c       # POOL on any TCP port a userspace listener owns
│   ├── pool_discover.c       # LAN multicast / peer-exchange discovery
│   ├── pool_tpm.c            # TPM PCR forwarding when available
│   ├── poolctl.c             # CLI control tool
│   ├── pool_test.c           # Benchmark tool (server/client/bench)
│   ├── poold.c               # Daemon (starts listener)
│   ├── Kbuild                # Kernel build config
│   └── Makefile              # Module + tools build
├── shim/                     # Socket compatibility layer
│   ├── pool_shim.c           # LD_PRELOAD socket interceptor
│   └── Makefile
├── bridge/                   # TCP↔POOL migration bridge
│   ├── pool_bridge.c         # Bidirectional TCP↔POOL proxy
│   ├── pool_migrate.c        # Migration status and control tool
│   └── Makefile
├── vault/                    # Killer application
│   ├── pool_vault.c          # Encrypted distributed file vault
│   └── Makefile
├── relay/                    # Operator incentive relay
│   ├── pool_relay.c          # Relay daemon with generosity scoring
│   └── Makefile
├── windows/                  # Windows service + native kernel driver (pool.sys)
│   ├── driver/               #   WDM/WSK/WFP kernel driver sources
│   ├── pool_win_service.c    #   Windows service with named-pipe control
│   └── pool_win_platform.c   #   BCrypt/Winsock2 platform layer
├── macos/                    # macOS/BSD daemon (launchd) + platform layer
├── common/                   # Cross-platform frame code: state machine,
│                             #   identity, handshake key schedule, credit,
│                             #   crypto policy, platform abstraction
├── tools/                    # Prometheus exporter, behavioural-number tool
├── docs/                     # Architecture overview, typed layer model
│   └── architecture/         #   model.toml, traceability matrix, C1-C48 doc
├── scripts/                  # Architecture-drift linter, SBOM, pin stamping
├── tests/                    # BDD suite (godog), C unit tests, kernel stubs
├── debian/                   # DKMS + tools packaging
├── ietf/                     # IETF drafts (draft-davis-pool)
└── .github/                  # CI workflows + project rules
```

The description behind that tree — why the layers are ordered the way they
are, what each one promises, and what the build holds it to — lives in
[`docs/architecture/`](docs/architecture/), written against ISO/IEC/IEEE 42010
(architecture description) and 42020 (architecture description process).
`make check` runs the three gates that keep it true: the include-graph linter,
the model-consistency check and the traceability check. What is claimed, and
where the evidence is, is argued in
[`docs/architecture/conformance.md`](docs/architecture/conformance.md).

## License

Proprietary. All rights reserved.
