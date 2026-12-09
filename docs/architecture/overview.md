# POOL Architecture Overview

> **Screaming Architecture test:** a first-time reader of this document
> should immediately see *what the system does* (a mutually-authenticated,
> always-encrypted transport protocol) before seeing *how it is delivered*
> (kernel module, daemons, shims). This overview is organized by intent,
> not by OS.

## What POOL is

POOL (Protected Orchestrated Overlay Link) is a secure transport protocol
that replaces TCP/IP's trust-by-default model with:

- **Mandatory mutual authentication** — X25519 ECDH on every session.
- **Always-on encryption** — ChaCha20-Poly1305 AEAD, no plaintext path.
- **Cryptographic sequence numbers** — drawn from the CSPRNG per session,
  anti-replay protected by a 64-packet bitmap window.
- **Fixed cipher suite, no negotiation** — fail-hard if a primitive is
  unavailable. Cross-version interop is the bridge's job, never endpoint
  negotiation.

## Layered architecture (Dependency Rule: dependencies point inward)

```
        ┌─────────────────────────────────────────────┐
        │ interface   wire protocol, public headers,  │  outermost
        │              userspace CLI surface           │
        ├─────────────────────────────────────────────┤
        │ container   process / module boundaries:    │
        │              kernel module, daemons         │
        ├─────────────────────────────────────────────┤
        │ component   functional components: crypto,  │
        │              session, journal, net, telemetry│
        ├─────────────────────────────────────────────┤
        │ framework   platform adapters: Linux/macOS/ │
        │              Windows glue, bridge/shim/relay│
        ├─────────────────────────────────────────────┤
        │ frame       foundational primitives: state  │  innermost
        │              machine, crypto policy, proto   │
        └─────────────────────────────────────────────┘
```

The Dependency Rule (Clean Architecture): source-code dependencies may
only point inward. Outer layers depend on inner layers, never the
reverse. Boundaries are crossed via Dependency-Inversion ports declared
in `model.toml`. The linter `scripts/check-architecture.sh` enforces this
in CI (RT-X01): `kernel-build.yml` runs it as an "Architecture layering
check" step, and it exits 2 on linter misconfiguration so an include it
could not resolve fails the job too.

## Where the protocol lives (intent-first map)

| Protocol intent | Where it lives | Layer |
|-----------------|----------------|-------|
| Which ciphers, no-negotiation, fail-hard | `common/pool_crypto_policy.h` | frame (Entity) |
| Session state machine | `common/pool_state.{h,c}` | frame (Entity) |
| Wire format, packet types, error codes | `common/pool_proto.h`, `linux/pool.h` | interface |
| Crypto dispatch (X25519/AEAD/HMAC/HKDF) | `linux/pool_crypto.c` | component (adapter to Entity policy) |
| Packet send/recv, anti-replay | `linux/pool_net.c` | component |
| POOL on any TCP port a userspace listener owns ([docs](../linux-any-port.md)) | `linux/pool_takeover.c` | component |
| Audit journal (Merkle-chained) | `linux/pool_journal.c` | component |
| Module lifecycle | `linux/pool_main.c` | container |
| Userspace CLI | `linux/poolctl.c`, `linux/poold.c` | interface / container |
| procfs observability | `linux/pool_sysinfo.c` | interface adapter (DTO boundary) |
| Cross-version bridging | `bridge/` | framework |
| LD_PRELOAD adoption | `shim/` | framework |
| Relay routing | `relay/` | framework |
| Credential vault | `vault/` | framework |
| Platform glue | `linux/`, `macos/`, `windows/` | framework |

## Why the directories are still OS-named

A pure Clean Architecture restructuring would rename the top-level
directories to `protocol/`, `crypto/`, `transport/`, `adapters/`. POOL
deliberately keeps the OS-named layout (`linux/`, `macos/`, `windows/`,
`bridge/`, `shim/`, `relay/`, `vault/`) because:

1. The kernel build (`linux/Kbuild`), DKMS packaging
   (`debian/pool-dkms.dkms`), and the platform service units all encode
   these paths; renaming would break the build and packaging.
2. The SAMM typed model (`model.toml`) already captures the intent-based
   layering machine-checkably, so the directory names do not need to
   carry that load.

This overview is the human-readable intent layer that the directory names
alone do not communicate.

## References

- `docs/architecture/architecture-description.md` — the architecture
  description itself: scope, the seven element types and where each lives, the
  four correspondence rules, the known gaps
- `docs/architecture/stakeholders.md` — the stakeholder register (S-01…S-12)
  and the concern register (C-01…C-18), each concern naming the viewpoint that
  answers it
- `docs/architecture/conformance.md` — what the description does and does not
  satisfy, clause by clause, with the departures listed as D-n items
- `docs/architecture/viewpoints.md` — the seven viewpoints (V-01…V-07) and the
  register of which view is governed by which
- `docs/architecture/quality.md` — ISO/IEC 25010 quality characteristics mapped
  to POOL's measures, and the numbered quality gaps
- `docs/architecture/protocol-architecture.md` — detailed protocol and
  architecture explanation, with every component numbered (C1–C48) and
  defined; [HTML edition](protocol-architecture.html)
- `docs/architecture/model.toml` — typed layer model (machine-checked)
- `docs/architecture/traceability.md` — tenet/failure-mode → BDD scenario map
- `docs/architecture/iso-references.md` — the citation register: which ISO
  clause was read from which file, and which were not
- `spec/PROTOCOL.md` — complete v1 protocol specification
- `spec/RUNTIME_INTEGRITY.md` — runtime integrity tenets and failure modes
- `scripts/check-architecture.sh` — architecture drift linter (RT-X01)
