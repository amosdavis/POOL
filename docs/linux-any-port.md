# POOL on any TCP port (Linux)

With `pool.ko` loaded and a node identity loaded, a POOL client can reach
**any TCP service on the host, on its own port**: nginx on 80, an API on
8443, anything a userspace program listens on. The module answers the POOL
handshake on that connection itself, and the program keeps reading and
writing plain bytes on its socket while POOL carries them. Plain TCP clients
of the same service still connect as before: any-port adds POOL to a port, it
does not require it. A service that must talk only POOL checks each
connection ("Telling POOL connections apart", below).

The code is `linux/pool_takeover.c`; the handshake, puzzle, keys, limits
and data path are the module's own (the same functions as its listener on
9253), so there is one implementation of the protocol, not two.

## Using it

```bash
insmod pool.ko            # any-port is on by default (takeover=1)
poolctl identity load     # nothing is taken over until an identity is loaded
```

A client connects to the service's port as it would to 9253, for example:

```bash
pool_bridge tcp2pool 9000 203.0.113.7 80   # then: curl http://127.0.0.1:9000/
```

Turn it off (new connections stay plain TCP; connections already carrying
POOL go on until they close):

```bash
echo 0 > /sys/module/pool/parameters/takeover
```

Each connection taken over logs one line, `POOL: session N on TCP port P
(any-port)`, and the session is listed in `/proc/pool/sessions`.

Requirements: kernel 6.6 or later with RCU Tasks (every distribution kernel
that has tracing); older kernels build the module without the feature and
log that POOL is served on its own port only. The build reads from the
kernel headers whether `struct proto`'s `recvmsg` still has its
`addr_len` argument (Ubuntu's 7.0 kernels removed it; upstream 7.0 keeps
it), so one source builds on both.

## How a connection is decided

Connections accepted by **userspace** listeners are watched from the moment
the kernel creates them; kernel listeners (the module's own 9253 among them)
never are. Nothing happens until the application first reads or writes the
socket. Then:

| At the application's first read or write | Result |
|---|---|
| The stream starts with a POOL INIT header the module's listener would answer: `ver_type` 0x50 (version 5, type INIT), an INIT's payload length, a timestamp within +-30 s (P10) | **POOL**: the module runs the handshake |
| The first byte is anything else (HTTP, TLS, SSH clients, ...) | plain TCP |
| A header that does not check out (bad length, stale timestamp) | plain TCP |
| The application writes before a whole INIT header is there (SSH, SMTP and other server-speaks-first services) | plain TCP |
| A non-blocking read finds only part of a header | plain TCP |
| A blocking read finds only part of a header | waits up to 250 ms for the rest, then plain TCP |
| No identity loaded, integrity in doubt (T8), or `takeover=0` | plain TCP |

A plain-TCP decision hands the socket back to the stock TCP code at once;
from then on it costs nothing. POOL clients send the 48-byte header in one
write, so it always arrives whole in the first segment.

## What the application sees

- **Plain bytes**, both ways: channel 0 of the session, as `pool_bridge` and
  the shim use. `read`, `recv`, `recvmsg`, `readv`, `send`, `sendmsg`,
  `sendfile`, `splice`, `poll`, `epoll` (level and edge triggered) and
  `FIONREAD` all work; blocking, non-blocking, `MSG_PEEK`, `MSG_WAITALL`,
  `SO_RCVTIMEO` and `SO_SNDTIMEO` behave as on TCP.
- **The client's address** is the TCP peer address, as before.
- **Nagle is off.** The module sets `TCP_NODELAY` on the connection when it
  takes it over, as on every connection that carries POOL (README, "Nagle is
  off"), so `getsockopt(TCP_NODELAY)` reads 1. An application that turns it
  off again brings Nagle back for its own connection.
- **While the handshake runs**, reads and writes wait (or return `EAGAIN` on
  a non-blocking socket); poll reports the socket readable once data, EOF or
  a failed handshake is there.
- **A failed handshake** reads as end of stream; the connection is closed.
- **Who the client is**: see the next section.
- **The client closing the session** (POOL CLOSE) reads as end of stream,
  even if the TCP connection is reset afterwards. A connection that dies
  without a CLOSE reports its TCP error.
- **Closing the socket** ends the session with a CLOSE and closes the TCP
  connection.
- Not available on a POOL connection: `MSG_OOB`, `TCP_ZEROCOPY_RECEIVE`
  (`EOPNOTSUPP`). `SIOCOUTQ` counts encrypted bytes. `shutdown(SHUT_WR)`
  sends a TCP FIN under the session, which ends it once the peer sees it.

## Telling POOL connections apart

```c
struct pool_peer_info pi;
socklen_t n = sizeof(pi);
if (getsockopt(fd, SOL_POOL, POOL_SO_PEER, &pi, &n) == 0)
    /* POOL: pi.peer_node_addr is the address the client proved */;
```

On a connection a POOL client reached, this returns 0 with the identity the
handshake proved (`peer_node_addr`, whose first byte says node or ephemeral,
and `peer_kel_sn` for a node), after waiting as a first read would
(`SO_RCVTIMEO`; `EAGAIN` when non-blocking) for the stream to show whether
it is POOL. A plain TCP connection fails with `ENOPROTOOPT`; so does a
socket the module never watched, or a kernel without POOL (some IPv4 sockets
answer `EOPNOTSUPP` instead). `ENOTCONN` means the POOL handshake failed or
the session has ended. A service that must only talk POOL closes every
connection where this fails, and one that serves particular nodes compares
`peer_node_addr` with the ones it serves. The structure and constants are in
`linux/pool.h`.

## Operating it

- `/proc/pool/sessions` lists any-port sessions with the others.
- `poolctl close N` ends an any-port session: the peer gets a CLOSE and the
  application reads end of stream. The slot is freed only when the
  application closes its socket, so it can never read another session's
  data. `POOL_IOC_CLOSE_SESS` on one returns `EBUSY`, as the others do,
  rather than reporting success and doing nothing.
- The `/dev/pool` session list (`POOL_IOC_SESSIONS`, `poolctl sessions`)
  leaves any-port sessions out, and `POOL_IOC_SEND`, `POOL_IOC_RECV`,
  `POOL_IOC_CHANNEL` and `POOL_IOC_CLOSE_SESS` on one return `EBUSY`: the
  application's socket owns the stream, and programs that adopt every
  listed session (`pool_bridge pool2tcp`, the relay, the shim, the vault)
  leave them alone.
- `rmmod pool` is refused while any watched or POOL-carrying socket is open
  (each holds a module reference). To drain: set `takeover=0`, let the
  connections close, then unload.
- Handshakes count against the same in-flight limit as the listener's
  (`POOL_HS_MAX_INFLIGHT`), sessions against the same 64 slots.

## Limits

- **Server-speaks-first services** (SSH, SMTP, FTP): the server's banner is
  usually written before a client's INIT arrives, so these stay TCP.
- **sockmap / kTLS**: a watched socket carries a TCP ULP named `pool`, so
  until its first read or write nothing else can attach a ULP to it, and
  sockmap refuses it. kTLS is set up after the TLS handshake has been read,
  by which time the socket is plain TCP again. BPF programs that add sockets
  to a sockmap at connection setup skip watched sockets; set `takeover=0` on
  such hosts if that matters.
- **`SO_RCVLOWAT`** set by the application applies to encrypted bytes; the
  module sets it to 1 when it takes a connection over, and reads at least
  twice a second regardless.

## How it works

- **Watching.** A probe on the `inet_sock_set_state` tracepoint sees each
  child socket a listener clones (LISTEN -> SYN_RECV). For a userspace
  listener's TCP child it attaches a small context as a TCP ULP named
  `pool` and points `sk_prot` at a copy of `tcp_prot` / `tcpv6_prot`
  whose `recvmsg`, `sendmsg`, `close`, `ioctl`, `getsockopt`,
  `splice_eof` and `sock_is_readable` are the module's (the way kTLS
  does). The ULP's `release` runs when the kernel destroys a socket that
  never reached an application.
- **Deciding.** At the first read or write the module looks at the queued
  bytes without consuming them (under the socket lock) and decides as in the
  table above. Plain TCP puts the stock `sk_prot` back and drops the ULP.
- **Handshake.** POOL creates a `struct socket` of the module's own on the
  same connection, whose operations call the stock TCP functions (with the
  module's own receive timeout, never the application's `SO_RCVTIMEO`),
  and hands it to `pool_session_accept` on `pool.wq`: the listener's
  handshake code, unchanged. The session's receive thread reads the
  connection from then on.
- **Data.** The application's reads take channel-0 messages from the
  session's receive queue and return their credit when consumed (spec 14.3);
  its writes go out through `pool_data_send`, one DATA packet per
  path-MTU-sized piece. Its socket's `splice_read` goes through
  `recvmsg`, so splicing reads plaintext too.
- **Unloading.** Every watched or POOL socket holds a module reference;
  calls that loaded the module's function pointers just before a socket was
  handed back are counted, and so is a handshake the module queued, and
  module exit unregisters the probe, then waits for them with RCU Tasks.
  Takeover sessions left open by their application are freed here too:
  nothing else would free them, because the application's socket never
  closes.

## Tested

On Ubuntu 26.04 (kernel 7.0.0-44-generic) in a VM, with nginx, a Python
HTTP server and a Python echo server:

- plain HTTP to nginx and SSH stay TCP
- `pool_bridge` -> nginx on 80: page identical, 8 MB file with matching
  SHA-256; the same through a blocking Python HTTP server; 2 MB echoed both
  ways intact; small messages echoed intact
- IPv6 (`::1`) plain and POOL
- `takeover=0` turns it off (nginx then answers the INIT bytes with 400)
- `rmmod` refused while a POOL socket is open, works once it closes
- `poolctl close`, `EBUSY` on `poolctl send`, a junk INIT, a stream
  starting with `@` (blocking and non-blocking servers), a client hanging
  up mid-transfer, 200 plain connections: no leaked module references
- system binaries and build outputs hashed before and after the tests:
  unchanged

- small messages echoed through `pool_bridge` and an any-port echo server:
  4-20 ms per round trip with Nagle off in the module and the bridge, against
  45-130 ms before (the VM emulates its CPU; direct TCP there takes 2-3 ms)

The module also builds against Ubuntu 24.04's 6.8 kernel headers.

Hosted tests cover the decision table above without a kernel:
`tests/unit/test_tko_verdict.c` includes `linux/pool_takeover.c` and calls
`pool_tko_verdict()` directly, so every row of "How a connection is decided"
is executed by `make -C tests/unit check` rather than only read
(`RT-T01`/`RT-T02` in `spec/RUNTIME_INTEGRITY.md` §2.7). The remaining rows of
that family — the sniff bound, the reference disciplines and the slot
lifecycle — are source assertions in `tests/features/failure_modes.feature`,
because a reference taken in one function and dropped in another is not
reachable from a hosted toolchain.
