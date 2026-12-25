# POOL Common — Cross-Platform Protocol Core

This directory contains platform-independent POOL protocol definitions and logic, shared by the engines (the Linux kernel module and the Windows engine) and by the userspace tools.

## Files

| File | Purpose |
|------|---------|
| `pool_proto.h` | Protocol constants, packet formats, wire structures (wire version 5) |
| `pool_hs2.h`, `pool_hs2.c` | The handshake: message layouts, the X25519 + ML-KEM-768 key schedule, puzzle and proofs |
| `pool_ident.h`, `pool_ident.c` | Node identity: key event logs, addresses, handshake-key certificates |
| `pool_ed25519.h`, `pool_ed25519.c` | Ed25519, the one signature implementation the identities use |
| `pool_credit.h`, `pool_credit.c` | Receive credit (flow control), PROTOCOL.md section 14 |
| `pool_state.h`, `pool_state.c` | Session state machine (transitions, packet validation) |
| `pool_crypto_policy.h` | The fixed cipher suite and the no-negotiation / fail-hard contract |
| `pool_platform.h` | Platform abstraction layer (crypto, networking, memory, threading) |
| `pool_integrity.h` | Userspace self-integrity checks linked into the tools |
| `pool_win_compat.h` | Device IPC and POSIX shims that let the CLI tools build on Windows |

## Design Principles

1. **No platform headers** — Only `<stdint.h>` and `<stddef.h>` are required
2. **No dynamic allocation in headers** — Memory allocation goes through `pool_platform.h`
3. **All crypto is abstracted** — Each platform provides its own crypto backend
4. **Packed structs for wire format** — `#pragma pack` ensures consistent layout

## Porting to a New Platform

To port POOL to a new platform:

1. Include `pool_proto.h` for all protocol definitions
2. Implement all functions declared in `pool_platform.h`
3. Use `pool_state.h` for session state machine logic
4. The protocol logic (handshake, data transfer, fragmentation, MTU discovery) can then be built on top of these abstractions

## Platform Implementations

| Platform | Location | Status |
|----------|----------|--------|
| Linux kernel | `linux/` | ✅ `pool.ko` |
| Windows | `windows/` | ✅ `pool.sys`, and `pool_service.exe`, a user-mode build of the same engine |
| macOS/BSD | `macos/` | ❌ No engine: a platform layer and a daemon, which do not speak POOL |
| Userspace (portable) | — | ❌ Not started |
