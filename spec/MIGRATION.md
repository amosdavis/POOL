# POOL Migration Strategy
## From TCP/IP to POOL — A Practical Transition Path

### The Problem

Every transport protocol that tried to replace TCP/IP failed because it required
a flag-day cutover: both endpoints must support the new protocol simultaneously,
but neither side has incentive to be first. This chicken-and-egg problem killed
CurveCP, MinimaLT, SST, tcpcrypt, HIP, and dozens of others.

### POOL's Answer: Three-Phase Migration, on Either Transport

POOL provides three coexisting mechanisms that allow incremental adoption without
requiring any endpoint to change all at once. Each runs on either of POOL's two
transports (`spec/PROTOCOL.md` §1):

- **IP protocol 253**, POOL's own transport, which needs no TCP at all. 253 is
  an experimental number (RFC 3692), so it works where the network carries it.
- **TCP**, for every network that drops protocol 253 (most NATs and many
  firewalls), and for as long as 253 is the only number POOL has.

A node accepts both, and by default connects over IP 253 first and falls back
to TCP when nothing answers within 1.5 s. The packets, keys and guarantees are
the same on both; on IP 253 POOL also does its own retransmission and path MTU
discovery. So the transport moves on its own track: start on TCP, and move a
path to IP 253 when it carries 253, with nothing above the transport changing.

---

## Phase 1: Bridge Mode (No Application Changes)

**Deploy `pool_bridge` at the network edge.**

```
TCP Client → [pool_bridge tcp2pool] → POOL Network → [pool_bridge pool2tcp] → TCP Server
```

- Legacy TCP applications connect to `pool_bridge` as if it were a normal TCP server
- `pool_bridge` establishes a POOL session to the destination and forwards all traffic
- The internal network path is encrypted and authenticated (ChaCha20-Poly1305,
  keys from X25519 and ML-KEM-768)
- Neither the client nor the server needs any modification
- Network operators get POOL's built-in telemetry on the bridged traffic

**Who deploys this:** Network operators (datacenter, enterprise) who want encrypted
internal transport without touching applications.

**What they get immediately:**
- Per-flow RTT, jitter, loss metrics (POOL built-in telemetry)
- Encrypted east-west traffic with no application changes
- A change journal of every state transition, for audit
- Mutual authentication between bridge endpoints: each bridge has a node
  identity (`poolctl identity load`), and `tcp2pool` names the address the
  far bridge must prove (`--peer`)

---

## Phase 2: Shim Mode (No Recompilation)

**Deploy `libpool_shim.so` via LD_PRELOAD, or let the module take a service's
own port (any-port).**

```bash
LD_PRELOAD=/usr/lib/libpool_shim.so nginx                          # server
POOL_SHIM_PEER=<server-address> \
    LD_PRELOAD=/usr/lib/libpool_shim.so curl http://10.4.4.101/     # client
```

- The shim moves a program's TCP connections onto POOL sessions: `connect()`
  dials POOL at the same host and port, `listen()` serves POOL there
- The program keeps real sockets, so poll, epoll, sendfile, dup and fork work
- A client names the identity each server must prove (`POOL_SHIM_PEER`: an
  address per host, or `any`); without one, a connect fails
- Optional fallback to TCP where POOL cannot be had (`POOL_SHIM_FALLBACK=1`).
  It is off by default: anyone who can block POOL between two hosts could
  otherwise make the connection plain TCP
- Port-selective interception (`POOL_SHIM_PORTS=80,443`)
- On the server side, any-port (`docs/linux-any-port.md`) needs no shim: with
  an identity loaded, the module answers POOL clients on a service's own port
  and the service reads plain bytes. Plain TCP clients still connect too;
  `getsockopt(SOL_POOL, POOL_SO_PEER)` tells the service which connections
  are POOL and who proved what

**Who deploys this:** Application teams who want POOL security without changing code.

**What they get:**
- Transparent encryption for existing applications
- Gradual per-service rollout (just change the systemd unit file)
- Easy rollback (remove LD_PRELOAD)
- Can coexist with non-POOL services on the same host

---

## Phase 3: Native POOL Applications

**Build directly against the POOL ioctl API.**

```c
#include "pool.h"
int fd = open("/dev/pool", O_RDWR);
ioctl(fd, POOL_IOC_CONNECT, &req);       /* expect_addr: who the server must be */
ioctl(fd, POOL_IOC_CHANNEL, &sub_req);  /* to receive on a channel other than 0 */
ioctl(fd, POOL_IOC_SEND, &send_req);    /* waits for the peer's credit (§14) */
ioctl(fd, POOL_IOC_RECV, &recv_req);
```

- Applications use POOL natively, and read the peer's proven identity from
  `pool_session_info.peer_node_addr`
- On a path that carries IP 253 there is no TCP involvement at all
- Access to all POOL features: channels, telemetry, journaling
- Example: `pool_vault` (file transfer between nodes, deny by default)

**Who builds this:** Application developers who need POOL's unique guarantees.

---

## Migration Timeline

```
Day 1:    Load pool.ko on internal servers, load node identities
          Deploy pool_bridge at edge → encrypted internal traffic

Week 1:   Add LD_PRELOAD=libpool_shim.so to key services
          Monitor via /proc/pool/telemetry and pool_migrate status

Month 1:  All internal east-west traffic running over POOL
          TCP bridges at edge for external clients
          Paths that carry protocol 253 run POOL on IP 253

Month 3:  Partner organizations deploy POOL
          pool_relay network forming between organizations

Year 1:   Native POOL applications in production
          TCP bridges still at edge but handling decreasing traffic
```

## Rollback at Every Phase

- **Phase 1:** Stop pool_bridge → traffic reverts to direct TCP
- **Phase 2:** Remove LD_PRELOAD (or set `takeover=0`) → the application uses TCP directly
- **Phase 3:** A native application has no TCP path of its own: keep its TCP
  version, or a `pool_bridge pool2tcp` in front of it, until every client
  speaks POOL
- **Transport:** a path that stops carrying protocol 253 falls back to TCP at
  the next connect

No phase requires burning bridges. TCP continues to work at all times.

## Tools

| Tool | Purpose |
|------|---------|
| `pool_bridge` | TCP↔POOL bidirectional proxy |
| `pool_migrate` | Migration status and connectivity testing |
| `libpool_shim.so` | LD_PRELOAD socket interceptor |
| `poolctl` | Manual POOL session management |
| `pool_vault` | Native POOL file transfer |
| `pool_relay` | Hop-by-hop relay with a reciprocity ledger |

## Commands

```bash
# Check if POOL is working
pool_migrate status

# Test connectivity to a peer, which must prove the address given
pool_migrate test 10.4.4.101 9253 <its-address>
pool_migrate test 10.4.4.101 9253 <its-address> --raw   # over IP 253 only

# Bridge a TCP service
pool_bridge tcp2pool 8080 10.4.4.101 9253 --peer <its-address>

# Run an app over POOL transparently
POOL_SHIM_PEER=<its-address> \
    LD_PRELOAD=/usr/lib/libpool_shim.so curl http://10.4.4.101:8080

# Native POOL file transfer
pool_vault push --peer <its-address> 10.4.4.101 myfile.tar.gz /incoming/myfile.tar.gz
```

---

## IPv6 Deployment

POOL supports full native IPv6 across all phases and on both transports. All
tools accept IPv4 addresses, IPv6 addresses, bracketed IPv6 literals (`[::1]`),
and hostnames.

### Dual-Stack Operation

The POOL kernel listener uses `AF_INET6` with `IPV6_V6ONLY=0`, accepting both
IPv4 and IPv6 connections on a single port. No separate IPv4 listener is needed.
IPv4 clients appear internally as `::ffff:x.x.x.x` (IPv4-mapped IPv6).

### Phase-Specific IPv6 Notes

**Phase 1 (Bridge):** The bridge's TCP listener is dual-stack. Both IPv4 and IPv6
TCP clients are accepted and forwarded over POOL. The `pool_bridge` CLI accepts
IPv6 destinations:

```bash
pool_bridge tcp2pool 8080 ::1 9253 --peer <its-address>
pool_bridge pool2tcp 9253 fd00::1 443
```

**Phase 2 (Shim):** The shim intercepts both `AF_INET` and `AF_INET6` `connect()`
calls. IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) are detected and handled
correctly. Pure IPv6 connections are routed through POOL natively. `getpeername()`
and `accept()` return the correct address family.

**Phase 3 (Native):** All CLI tools use `getaddrinfo()` for address resolution:

```bash
# IPv6 connectivity test
pool_migrate test ::1 9253 any
pool_migrate test fd00::1 9253 <its-address>

# IPv6 vault transfer
pool_vault push --peer <its-address> fd00::1 myfile.tar.gz /incoming/myfile.tar.gz

# IPv6 relay peering
pool_relay enroll fd00::2 --peer <its-address>

# IPv6 direct connection
poolctl connect ::1 9253 <its-address>
```

### IP Protocol 253 over IPv6

IP 253 runs over IPv6 as well as IPv4: the module opens a protocol-253 raw
socket for each family the host has. A host without IPv6 speaks IP 253 over
IPv4, and TCP covers whatever path drops protocol 253.
