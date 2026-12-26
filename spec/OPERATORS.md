# POOL Relay Operators

## What a relay does

`pool_relay` forwards data between POOL nodes, hop by hop, through relays that
have enrolled with each other.

1. A client sends a file to a relay with `pool_relay send`. The file travels as
   FORWARD messages, each naming its destination by POOL address and relay
   port.
2. The relay passes each one on, as a DELIVER, over the session it holds with
   the destination's relay daemon (a *peering*).
3. The DELIVER names its origin: the POOL address the client's session proved
   to the relay.
4. The destination daemon stores the data in its inbox, one file per origin.

Every hop is its own POOL session: encrypted, authenticated, and between
identities the handshake proved. But a relay decrypts what it forwards. It
could read, alter, drop or misattribute what it carries. Encrypt and sign a
file end to end yourself if the relays should not be able to read or change
it.

## The ledger: what each relay observes

Each relay counts, per peer, only what it saw itself:

- **forwarded for it** (`bytes_relayed_for`): payload this relay forwarded on
  behalf of that peer's node.
- **it delivered here** (`bytes_they_relayed`): payload that peer's relay
  delivered to this node and the inbox stored.

No transfer is counted twice, and no relay takes another's word for either
number.

## Priority

A peer's ratio is *it delivered here* divided by *forwarded for it*, as this
relay observed them:

- nothing either way gives 1.00;
- deliveries with nothing forwarded give 10.00;
- the result is clamped to 0..10.

Each pass of the relay's loop serves its sessions in descending order of
ratio, and takes this many messages from each:

| Ratio | Messages per pass |
|-------|-------------------|
| 1.00 or more | 8 |
| 0.50 to 1.00 | 2 |
| below 0.50, or a client whose address is no peer's | 1 |

No session gets 0, so nobody is blocked; peers that carry traffic to this
relay are served first by it. This is each relay's local policy, applied to
what it observed. It is not a network-wide reputation: standing earned at one
relay carries no weight at another.

## What is verified, and what is not

- **Who a peer is**: verified. The POOL handshake proves each peer's address,
  and peers are keyed by that address plus their relay port.
- **What a peer did**: each relay counts traffic itself. A peer can raise the
  ratio a relay computes for it only by actually delivering traffic there.
- **What a peer says about itself**: not trusted. Relays exchange SCORE
  messages carrying their own totals. These are shown by `pool_relay status`
  *as the peer reports it*, kept only if neither counter went backwards, and
  decide nothing.
- **Where the bytes came from**: only as far as the last hop. The origin a
  destination records is the address the relay says the client proved to it.

## Why operators might run one

1. **Reciprocity**: a relay serves first the peers that deliver to it, so an
   operator who carries traffic for others is served first by the relays it
   carries traffic to.
2. **Per-session visibility**: POOL's telemetry gives RTT, jitter, loss and
   throughput per session (`/proc/pool/telemetry`, `pool_exporter`).
3. **An audit trail of sessions**: the module keeps a SHA-256-chained journal of
   sessions and state changes. It publishes the chain head to syslog every
   minute, so a rewritten journal no longer matches a head logged elsewhere.
   The journal records sessions, not the contents of transfers.
4. **Nothing new to deploy**: the relay daemon runs beside the POOL module on
   existing servers.

## Deployment

```bash
# 1. Load the module and this node's identity
insmod pool.ko
poolctl identity load            # after 'poolctl identity new' once

# 2. Start the relay daemon (relay port 9254)
pool_relay start

# 3. Peer with another relay, naming the address it must prove
#    (its operator reads it from 'poolctl identity show')
pool_relay enroll 10.4.4.101 --peer <its POOL address>

# 4. Check the ledger
pool_relay status
```

`pool_relay status` reads the state file and needs no module. It prints:

- this relay's port and state file;
- its generosity score (total relayed / total consumed, for the operator;
  it decides nothing);
- the totals relayed and consumed, the sessions relayed, the peers and the
  inbox;
- the priority rule;
- for each peer: its address, port and host, which side dials, the bytes
  observed both ways with the ratio and budget they give, its last SCORE as
  the peer reports it, and when it was last heard from.

## Limits

- 4096 payload bytes per FORWARD.
- 64 MiB per inbox file; deliveries past that are refused and logged.
- 128 peers.
- The module's 64 sessions, shared with everything else on the node.
- On Windows, `pool_relay start` runs against the user-mode engine
  (`pool_service.exe`), which implements LISTEN_EX, ACCEPT and UNLISTEN
  over its named pipe. IP protocol 253 is not available there, so relay
  connections on Windows are TCP only.

See [pool_relay(8)](../linux/packaging/man/pool_relay.8) for the message format,
the state file and every command.
