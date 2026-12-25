# POOL — Protected Orchestrated Overlay Link

A secure transport protocol implemented as a Linux kernel module. POOL runs directly over IP as protocol 253, or inside TCP connections as the migration path where protocol 253 is not carried, and replaces TCP/IP's trust-by-default model with authentication of both ends, always-on encryption and authenticated headers.

## Status

✅ **Working** — wire version 5. A 500 MB transfer between two QEMU VMs ran at 24.3 Mbps on an earlier wire version, which also carried an HMAC-SHA256 on every packet (see [Test Results](#test-results)); version 5 has not been benchmarked yet.

## Features

- **Authentication of both ends** — every handshake proves the server's POOL address and the client's; a client names the address it expects (or says that any will do), and a listener admits only node identities unless it asks for more. Applications read the proven address back (`pool_session_info.peer_node_addr`)
- **Post-quantum keys on every connection** — X25519 and ML-KEM-768 (FIPS 203) together, always; there is one wire version (5) and nothing to negotiate
- **Always-on encryption** — ChaCha20-Poly1305 AEAD with one key per direction, no plaintext mode
- **Authenticated headers** — the 48-byte header is the AEAD's associated data, so a forged CLOSE (RST injection), a rewritten sequence number or a reflected packet does not open
- **Stateless handshake** — INIT → CHALLENGE (with proof-of-work puzzle) → RESPONSE → ACK; immune to SYN flood attacks
- **Two transports** — IP protocol 253, with its own selective-repeat retransmission and path MTU probing, or TCP as the migration path. A node tries IP 253 first and falls back to TCP when nothing answers
- **Replay protection** — a 64-packet window per receiving key
- **Built-in telemetry** — per-session RTT, jitter, loss, throughput via HEARTBEAT packets
- **Built-in flow control** — per-channel receive credit carried in HEARTBEATs. A sender waits for credit, so a receiver never drops data in silence. A peer that sends past its credit is closed with OVERLOAD.
- **Automatic rekeying** — after 2^28 packets or an hour, sooner if a session's configuration asks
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
│  │  X25519    │  │  Handshake   │  │  TCP, IP 253│  │
│  │  HKDF      │  │  RX Thread   │  │  Send/Recv  │  │
│  │  ChaCha20  │  │  Rekey       │  │  Listener   │  │
│  │  ML-KEM-768│  │              │  │  ARQ (253)  │  │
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

48-byte header (all multi-byte fields big-endian), followed by the
ChaCha20-Poly1305 ciphertext and its 16-byte tag. The header is the AEAD's
associated data, so the one tag authenticates header and payload; there is no
separate HMAC field (version 4's 80-byte header carried one).

| Field | Size | Description |
|-------|------|-------------|
| Version/Type | 1B | Protocol version 5 (4 bits) + packet type (4 bits) |
| Reserved | 1B | Zero |
| Flags | 2B | ENCRYPTED, FRAGMENT, LAST_FRAG, TELEMETRY, RESPONDER, ... ([spec §2.2](spec/PROTOCOL.md)) |
| Sequence | 8B | The AEAD nonce's counter: a random start per key, +1 per packet |
| Acknowledgment | 8B | The last sequence number received from the peer (for RTT) |
| Session ID | 16B | 128-bit session identifier |
| Timestamp | 8B | Nanosecond timestamp |
| Payload Length | 2B | Ciphertext plus the 16-byte tag |
| Channel | 1B | Multiplexed channel ID |
| Reserved | 1B | Zero |

On IP 253 the plaintext starts with a 24-byte transport header (reliable
sequence number, cumulative and selective acknowledgment), sealed with the rest.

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
poolctl listen 9253                # admits node identities; --ephemeral for key-only clients
```

### Connect to a peer
```bash
poolctl connect <ip> 9253 <its-address>   # the address it must prove, or: any
poolctl connect <ip> 9253 <its-address> --raw   # IP protocol 253 only, no TCP
```

### Send data
```bash
poolctl send 0 "Hello, POOL"     # session 0
```

### POOL on any port
With an identity loaded, POOL clients can also reach any TCP service on the
host on its own port (nginx on 80, ...): the module answers the handshake and
the service reads plain bytes. Any-port adds POOL to a port; it does not
require it, so plain TCP clients still connect as before. A service tells the
two apart with `getsockopt(fd, SOL_POOL, POOL_SO_PEER, ...)`, which returns
the POOL address the client proved on a POOL connection and fails
(`ENOPROTOOPT`) on a plain one; a service that must talk only POOL closes the
connections where it fails. See [docs/linux-any-port.md](docs/linux-any-port.md).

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

`/proc/pool/sessions` is one line per active session, eleven whitespace-separated
columns: `IDX PEER PORT STATE SENT RECV PKTS_SENT REKEYS VIA SVC OWNER`
(`pool_proc_sessions_show()` in `linux/pool_sysinfo.c`). `SENT` and `RECV`
are bytes, `REKEYS` the rekeys completed, `VIA` the transport (`tcp` or
`ip253`), `SVC` the service port the session was made for, and `OWNER` who
holds it (`accept`, `uid=N`, `admin`, `node`, `socket` or `-`).
`tools/pool_exporter.py` parses both proc files **positionally**:
`SESSION_COLUMNS` is the single table of column names for
`/proc/pool/sessions`, `TELEMETRY_COLUMNS` the single table for
`/proc/pool/telemetry` (`IDX RTT(us) JITTER(us) LOSS(ppm) THRU(Mbps) MTU
UPTIME(s) VIA RETX BAD-AUTH`, one row per established session; on TCP the
RTT, jitter, loss and MTU are TCP's own figures, and `RETX`/`BAD-AUTH` count
IP 253 resends and datagrams that failed authentication), and each parser
carries an arity check that names a mismatch on stderr and skips the row
instead of mislabelling it. `tests/steps/procinfo_test.go` pins both tables
to the kernel's header rows, so a column added on one side alone fails the
build. The exporter no longer publishes a received-packet counter: the kernel
exposes received *bytes* but no received-packet count, so the old
`packets_recv` series — which was a byte counter under a packet name — is
gone, and `pool_session_rtt_microseconds` now carries the real per-session
RTT from the telemetry rows instead of a constant `0`. `python3
tools/pool_exporter.py --self-test` pins both parsers to the kernel's exact
formats without needing a Linux host.

## Handshake Flow

```
Client                                           Server
  │                                              │
  │──── INIT (E_c, C, addr_C, service) ────────>│
  │<─── CHALLENGE (S, addr_S, certificate,       │
  │      puzzle, sealed seed, ML-KEM key) ───────│  no state kept
  │                                              │
  │  [Client: check addr_S's key event log       │
  │   and certificate, open the seed,            │
  │   solve the puzzle, encapsulate]             │
  │                                              │
  │──── RESPONSE (solution, proof, ML-KEM ct) ─>│  checks, admits,
  │                                              │  allocates the session
  │<─── ACK (E_s, confirmation, session id) ─────│
  │                                              │
  │  [Both: X25519 x4 + ML-KEM-768 → master      │
  │   → one key per direction]                   │
  │  [All further packets sealed]                │
```

The server proves its address before the client spends any work on the
puzzle, and keeps nothing for a client until the RESPONSE checks out
([spec §3](spec/PROTOCOL.md)).

## Adoption Strategy

POOL's answer to the four problems that stalled earlier transport protocols:

### 1. Migration Strategy — `pool_bridge`
TCP↔POOL bidirectional proxy. Deploy at the network edge — legacy TCP apps connect normally, traffic is encrypted over POOL internally. No application changes required.
```bash
pool_bridge tcp2pool 8080 10.4.4.101 9253   # TCP in, POOL out
pool_bridge pool2tcp 9253 127.0.0.1 80      # POOL in, TCP out
```
See [`spec/MIGRATION.md`](spec/MIGRATION.md) for the three-phase migration plan.

### 2. Compatibility Layer — `libpool_shim.so`
LD_PRELOAD shim that moves an unmodified program's TCP connections onto POOL: `connect()` makes a POOL session to the same host and port, `listen()` a POOL listener. The program holds a real socket, so poll, select, epoll, sendfile, splice, dup and fork work unchanged. A client must say whom the server has to prove it is (`POOL_SHIM_PEER`: a POOL address, or `any`). Both ends need POOL: the server runs under the shim too, or on a host with any-port on. Without `POOL_SHIM_FALLBACK=1` nothing falls back to plain TCP. The user needs access to `/dev/pool` (root, or the `pool` group).
```bash
LD_PRELOAD=/usr/lib/libpool_shim.so python3 -m http.server 8080      # server
POOL_SHIM_PEER=<server-address> \
    LD_PRELOAD=/usr/lib/libpool_shim.so curl http://10.4.4.101:8080/  # client
```
The limits (half-close, non-blocking connect, which binds listen through POOL) are listed at the top of `shim/pool_shim.c`.

### 3. File Transfer — `pool_vault`
Push files into, and pull them out of, a directory another node serves, with no accounts and no certificate authority. The server admits only the POOL addresses its rules name, checked against the identity each handshake proved, and a client names the address the server must prove. POOL encrypts every packet in transit; the files themselves are stored as ordinary files.
```bash
pool_vault serve /shared --allow <client-address>      # Share a directory with one node
pool_vault push --peer <server-address> 10.4.4.101 report.pdf /incoming/report.pdf
pool_vault pull --peer <server-address> 10.4.4.101 /data/backup.tar.gz ./backup.tar.gz
```

### 4. Operator Incentives — `pool_relay`
Relay daemon that forwards hop by hop between relays that enrolled with each other. Each relay counts, per peer, what it forwarded for that peer and what that peer delivered to it, and serves first the peers that deliver. The counts are each relay's own observations; what a peer reports about itself decides nothing. Each hop is a POOL session, but a relay decrypts what it forwards, so encrypt end to end if the relays should not read it.
```bash
pool_relay start                                  # Serve this node's relay port (9254)
pool_relay enroll 10.4.4.101 --peer <its-address> # Peer with another relay
pool_relay status                                 # The ledger and the peers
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
| Kernel Module | pool.ko, a wire version before 5: ChaCha20-Poly1305 + HMAC-SHA256 on every packet |

This run predates wire version 5, which drops the per-packet HMAC (the AEAD
tag authenticates the header) and adds ML-KEM-768 to every handshake; it has
not been repeated on version 5, so the 24.3 Mbps figure above is a historical
result for the earlier wire version, not a version-5 number. `pool_test` now
reports `Authenticated:  Yes (Poly1305 tag on every packet)`.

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
│   ├── pool_crypto.c         # X25519 KPP, HKDF, ChaCha20-Poly1305, handshake HMAC
│   ├── pool_net.c            # Packet sealing and framing, TCP transport
│   ├── pool_net_raw.c        # IP protocol 253 transport (IPv4 and IPv6)
│   ├── pool_arq.c            # Reliable, ordered delivery on IP 253
│   ├── pool_mtu.c            # Path MTU probing (IP 253)
│   ├── pool_config.c         # Per-session CONFIG / ROLLBACK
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
├── vault/                    # File transfer between POOL nodes
│   ├── pool_vault.c          # Deny-by-default push/pull of files
│   └── Makefile
├── relay/                    # Operator incentive relay
│   ├── pool_relay.c          # Hop-by-hop relay with a reciprocity ledger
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

## License

Proprietary. All rights reserved.
