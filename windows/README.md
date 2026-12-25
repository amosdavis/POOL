# POOL for Windows

A native kernel-mode driver (`pool.sys`, exposing `\\.\POOL`), a user-mode fallback service (`pool_service.exe`, exposing `\\.\pipe\pool_control`), the TCP <-> POOL network bridge, and the POOL command-line tools built natively for Windows.

The tools use the kernel driver `\\.\POOL` when `POOLDriver` is running and fall back to the `POOLProtocol` service pipe `\\.\pipe\pool_control` when it isn't. Both accept only SYSTEM and Administrators, so run the tools from an elevated prompt.

## Components

| Binary / File | Source | Purpose |
|---------------|--------|---------|
| `driver\pool.sys` | `windows/driver/pool_km_*.c`, `common/pool_{ed25519,ident,hs2,state}.c` | Kernel driver (WDM + WSK + CNG) exposing `\\.\POOL` |
| `driver\pool.inf` | `windows/driver/pool.inf` | Driver INF |
| `pool_service.exe` | `windows/pool_win_service.c` + the driver's session engine (`windows/driver/pool_km_session.c`, `pool_km_crypto.c`, `pool_km_umsock.c`, `common/pool_{ed25519,ident,hs2,state}.c`) | `POOLProtocol` service: the same POOL v5 engine in user mode, behind `\\.\pipe\pool_control` |
| `poolctl.exe` | `linux/poolctl.c` | Node identity (`identity keygen/new/show/rotate/load`) and session control |
| `pool_bridge.exe` | `bridge/pool_bridge.c` | TCP <-> POOL bridge (`tcp2pool`, `pool2tcp`) |
| `pool_migrate.exe` | `bridge/pool_migrate.c` | Migration status and connectivity test (`status`, `test`) |
| `pool_vault.exe` | `vault/pool_vault.c` | Encrypted file transfer over POOL (`serve`, `push`, `pull`, `status`) |
| `pool_relay.exe` | `relay/pool_relay.c` | POOL relay daemon (`start`, `status`, `enroll`) |
| `pool_test.exe` | `linux/pool_test.c` | Throughput and integrity test (`server`, `client`, `bench`) |
| `pool_behavioral_number.exe` | `tools/pool_behavioral_number` | Behavioral number verifier (`hmac`, `aead`, `hkdf`, `ecdh`) |
| `pool_exporter.py` | `tools/pool_exporter.py` | Telemetry and metrics exporter |

## Driver and fallback service

`pool_service.exe` runs the driver's own session engine, compiled for user mode (Winsock in place of WSK, Win32 threads and events in place of kernel ones). Both speak the same POOL v5 as Linux, over TCP only: IP protocol 253 is not available on Windows, so a CONNECT asking for RAW fails rather than pretending:

- **Handshake and identity:** the node's KERI-style identity (`poolctl identity load`) certifies a fresh X25519 + ML-KEM-768 handshake key; the connecting side must require the peer to prove a given POOL address (`poolctl connect <ip> <port> <addr>`, or `any` to accept any proven address).
- **Keys:** per-direction, per-epoch ChaCha20-Poly1305 keys, the whole 48-byte header as associated data, no packet HMAC. Either side renews the session keys (REKEY) after 3600 s or 2^28 packets (per-session config can only lower them). The old key is kept for a short grace so packets in flight under it still open.
- **Liveness:** a HEARTBEAT every 5 s; a peer silent for 90 s is disconnected.
- **Messages:** one SEND carries up to 65535 bytes (larger fails with `EMSGSIZE`, empty with `EINVAL`). Messages over 1304 bytes are split into fragments on the wire and reassembled before delivery. A RECV whose buffer is too small fails with `EMSGSIZE`, reports the size needed and leaves the message queued.
- **Replay and tampering:** duplicate and out-of-window packets are dropped; a packet that fails authentication ends the session.
- **STOP** stops listening only: established sessions stay up and the service keeps running. Stop the service itself with `net stop POOLProtocol`.

### POOL on ordinary connections (`pool.sys` only)

With the kernel driver loaded, TCP connections can carry POOL transparently in both directions whatever program made or accepted them — no proxy, no HTTP bridge, no change to the program (`driver/pool_km_wfp.c`, `driver/pool_km_flow.c`). Two policies work together:

- **Configured POOL ports (`Ports`, fail closed):** Outbound TCP connections to remote ports listed in `HKLM\System\CurrentControlSet\Services\POOLDriver\Parameters\Ports` (`REG_MULTI_SZ`, `9253` by default) are required to speak POOL:
  - The driver runs the POOL handshake on the connection itself, then sends what the program writes as POOL DATA on channel 0 and hands it what the peer sends there. The program's own bytes never reach the network.
  - A program that already speaks POOL (its first bytes are a POOL INIT, as `pool_service.exe` and the driver's own connections do) is left alone.
  - A program that waits for the server to speak first gets the handshake after 250 ms.
  - Fail closed: if the handshake fails (for example the server is not a POOL node), the connection is reset and nothing the program sent goes out. Each such failure is counted and adds an error entry (`intercept: <reason>`) to the driver's journal.
- **Any-port POOL preference (`AnyPort`, fallback to plain TCP):** Controlled by `HKLM\System\CurrentControlSet\Services\POOLDriver\Parameters\AnyPort` (`REG_DWORD`, enabled (`1`) by default):
  - **Outbound:** For connections to non-configured ports (80, 443, 8443, etc.), the driver side-probes unknown `(peer_ip, port)` endpoints over WSK with a v5 INIT (fast-failing on any non-CHALLENGE reply and caching results per `(IP, port)` — 15 min for POOL-capable peers, 5 min for plain-TCP peers). If the peer answers with a valid CHALLENGE, the driver upgrades the connection to POOL; otherwise it drains any buffered bytes in FIFO order and releases the connection as untouched plain TCP.
  - **Inbound:** When a node identity is loaded (`poolctl identity load`), accepted TCP connections on any port other than `pool.sys`'s own listener port are inspected on their first segment (`pool_wfp_inbound_verdict`). A valid POOL v5 INIT is answered via `pool_km_accept_ex` and plain bytes on channel 0 are delivered to the local server application; plain protocols (HTTP, TLS, SSH, server-speaks-first banners) pass straight through unchanged.
- A clean close on either side ends a POOL-carried session with CLOSE and the connection with FIN. POOL has no half-close, so a program's FIN ends the session once its data has gone.
- Limits: the stack cannot hold back a program's sends, so up to 8 MiB not yet sent as POOL are queued per connection (64 MiB across all) and a connection that goes past that is reset. At most 64 intercepted connections at once, sharing the engine's 64 sessions. Any-port sessions are omitted from `IOCTL_POOL_SESSIONS` and reject `SEND`/`RECV`/`CHANNEL`/`CLOSE_SESS` with `EBUSY` (`POOL_WIN_ERR_BUSY`). Pre-existing connections to non-configured ports opened before the driver loads are left untouched.
- The `Ports` value (`REG_MULTI_SZ`) replaces the default list rather than adding to it, as `IOCTL_POOL_INTERCEPT`'s SET does — a host that wants 80 and 9253 fail-closed lists both. What the driver actually read is journalled as `intercept: registry ports = …`, with the tail appended (`(2 dropped)`) when more ports were listed than the 16-slot array holds. A value that holds no port between 1 and 65535 says so in the journal too, and an install that never wrote the value stays quiet. Changing `Ports` or `AnyPort` in the registry needs a reboot or driver reload:

  ```powershell
  # Require POOL (fail closed) on port 80 as well as 9253
  Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\POOLDriver\Parameters' `
                   -Name Ports -Type MultiString -Value @('80','9253')
  ```

- The parse is `pool_wfp_ports_parse` in `driver/pool_wfp_ports.h`, shared with `tests/unit/test_wfp_ports.c`; the inbound verdict, CHALLENGE validation, and peer cache live in `driver/pool_wfp_verdict.h`, shared with `tests/unit/test_wfp_anyport.c`.
- `IOCTL_POOL_INTERCEPT` (`pool_win_ipc.h`) reads the state and counters, turns interception off (`0`), restricts it to configured `Ports` only (`1`), or enables strict `Ports` + bidirectional any-port preference (`2`), and sets up to 16 strict ports until the next load.
- The user-mode service cannot do this: it needs the kernel driver.

## Installation

### MSI Installer (`pool-windows-amd64.msi`)

The setup wizard offers:
- **POOL Windows Service** (required): `pool_service.exe` (`POOLProtocol`), and adds `C:\Program Files\POOL` to `PATH`.
- **POOL Kernel Driver (`pool.sys`)** (selected by default): installs `driver\pool.sys`, `pool.inf`, `pool-test.cer` and `install-driver.ps1`, and registers `POOLDriver` as an auto-start kernel driver, so Windows loads it at every boot.
  - **Trust Test Certificate & Start POOLDriver** (selected by default under the driver feature; uncheckable): imports `pool-test.cer` into `LocalMachine\Root` and `TrustedPublisher`, then starts `POOLDriver`; with Secure Boot on the import is skipped and a driver that fails to start is not fatal — so the `POOLProtocol` service on `\\.\pipe\pool_control` stays available either way.
    Both scripts skip the import and say so when Secure Boot is on, since a test-signed driver cannot load there at all; and `-Uninstall` / `uninstall.ps1` remove the certificate again rather than leaving one release's throwaway CA in the root store forever.
- **POOL CLI Tools** (selected by default): `poolctl.exe`, `pool_migrate.exe`, `pool_vault.exe`, `pool_relay.exe`, `pool_test.exe`, `pool_behavioral_number.exe` and `pool_exporter.py`.
  - **Initialize & Auto-Load Node Identity** (selected by default under CLI Tools; uncheckable): creates `C:\ProgramData\POOL\identity` if absent and sets `AutoLoadIdentity=1` so `POOLProtocol` automatically loads the identity into `POOLProtocol` (and `POOLDriver` if running) on every start.
- **POOL TCP-to-POOL Bridge** (selected by default): `pool_bridge.exe`.

#### Silent `msiexec` options

- **Default install** (`POOLProtocol` + `POOLDriver` + CLI tools + `pool_bridge.exe`):
  ```cmd
  msiexec /i pool-windows-amd64.msi /qn
  ```
- **Service only** (no driver, CLI tools or `pool_bridge.exe`):
  ```cmd
  msiexec /i pool-windows-amd64.msi /qn ADDLOCAL=PoolServiceFeature
  ```
- **Service + CLI tools, without the driver or `pool_bridge.exe`**:
  ```cmd
  msiexec /i pool-windows-amd64.msi /qn ADDLOCAL=PoolServiceFeature,PoolToolsFeature
  ```

### Enabling the Kernel Driver (`POOLDriver` / `\\.\POOL`)

Read this before starting `pool.sys`:

- **How release builds are signed.** The release `pool.sys` is signed with a test certificate created during that CI build (shipped as `driver\pool-test.cer`; each release has its own, and its private key is discarded after signing). It is not signed by Microsoft.
- **What Windows needs to load it.** With Secure Boot on, 64-bit Windows 10 (1607 and later) and Windows 11 load only kernel drivers signed by Microsoft: attestation signing through the Partner Center hardware program (which needs an EV code-signing certificate) or WHQL. `pool.sys` has been through neither. A test-signed driver loads only in **Test Signing mode**, which needs Secure Boot turned off.
- **Status.** `pool.sys` builds with `/kernel`, `/GS` and `/guard:cf`, and its session engine is tested as `pool_service.exe` (the v5 vector test in `windows/test_v5_vectors.c` checks the Windows crypto byte-for-byte against vectors derived from the Linux reference). The driver itself has not yet been loaded on a test machine under the v5 engine: a fault in a kernel driver stops Windows with a blue screen, so use a lab machine.
- **It starts at every boot.** `POOLDriver` is registered as auto-start, so once Windows can load it (Test Signing on and the certificate trusted), it loads at each boot. A fault while it loads would then repeat on every boot: start Windows in Safe Mode, which does not load it, and run `sc.exe config POOLDriver start= disabled`. Where Windows cannot load it, each boot only logs that it did not load.
- **Trust and start are two flags, not one.** `install.ps1` registers and starts `POOLDriver` by default but no longer trusts `pool-test.cer` unless you pass `-InstallTestCert` (or `-StartDriver`, which still does both, as before). Trusting a test certificate is a lab action, and doing it on every install meant every production host carried a one-shot CA in its root of trust for a certificate that could never make `pool.sys` load. Where Secure Boot state cannot be determined the import still happens, because refusing would strand the lab hosts the driver was ever loaded on.

On a lab machine:

```powershell
# Elevated PowerShell, Secure Boot already turned off in the UEFI settings:
bcdedit /set testsigning on
# Reboot, then trust the bundled test certificate and start POOLDriver now
# (from then on it loads at every boot):
cd "C:\Program Files\POOL\driver"
.\install-driver.ps1 -InstallTestCert -Start
```

`-InstallTestCert` adds `pool-test.cer` to the machine's Trusted Root and Trusted Publishers stores. `-Uninstall` removes it again, and `install.ps1` now trusts it only when you ask (see above). On a Secure-Booted host both scripts skip the import and say so, because `pool.sys` is test-signed and Test Signing mode requires Secure Boot off; there it needs a Microsoft countersignature instead. Remove the certificate by hand (`certlm.msc`) and run `bcdedit /set testsigning off` when you finish testing; Test Signing mode lowers the machine's protection and shows a desktop watermark.

While `POOLDriver` is stopped, or on machines where it can't load, the tools use `POOLProtocol` (`\\.\pipe\pool_control`).

### Portable ZIP (`pool-windows-amd64.zip`) & PowerShell Installer

Run `install.ps1` from an elevated (Administrator) PowerShell prompt. Without switches it asks whether to install the **POOL CLI Tools**, the **TCP <-> POOL Bridge** and the **POOL Kernel Driver** (each `[Y/n]`):

```powershell
# Interactive prompts
.\install.ps1

# Silent install with all components (registers POOLDriver and tries starting it,
# initializes/auto-loads identity; does NOT trust the test certificate -- add
# -InstallTestCert for that)
.\install.ps1 -NonInteractive

# Opt out of automatic driver start/cert trust or automatic node identity creation/load
.\install.ps1 -NonInteractive -SkipDriverStart -SkipAutoIdentity

# Silent install without pool_bridge.exe, the CLI tools or the kernel driver
.\install.ps1 -NonInteractive -SkipBridge
.\install.ps1 -NonInteractive -SkipTools -SkipBridge -SkipDriver

# Uninstall
.\uninstall.ps1
```

### Verifying Downloads (Cosign)

Every release binary, MSI/ZIP archive, `sbom-windows.cdx.json`, and `SHA256SUMS-windows.txt` on GitHub Releases is signed with keyless Sigstore Cosign (`.sigstore.json` bundle and `.cyclonedx.sigstore.json` SBOM attestations):

```powershell
cosign verify-blob pool-windows-amd64.msi `
  --bundle pool-windows-amd64.msi.sigstore.json `
  --certificate-identity-regexp "^https://github\.com/amosdavis/POOL/\.github/workflows/.*@refs/(tags/v|heads/master)" `
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"

cosign verify-blob-attestation `
  --type cyclonedx `
  --bundle pool-windows-amd64.msi.cyclonedx.sigstore.json `
  --certificate-identity-regexp "^https://github\.com/amosdavis/POOL/\.github/workflows/.*@refs/(tags/v|heads/master)" `
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" `
  pool-windows-amd64.msi
```

## Usage

Run these from an elevated prompt (the driver and the service accept only Administrators and SYSTEM).

### Node Identity & Connectivity

```cmd
REM Make an offline next key, then this node's identity (C:\ProgramData\POOL\identity)
poolctl.exe identity keygen next.key
poolctl.exe identity new --next-pub next.key
poolctl.exe identity show
REM Load it into the driver or service (needed after every driver or service start)
poolctl.exe identity load
poolctl.exe listen 9253
poolctl.exe connect 10.4.4.101 9253 <peer-address>
poolctl.exe sessions
```

`poolctl` creates the identity folder and key files with a private ACL (you, SYSTEM and Administrators, nothing inherited), the Windows counterpart of the 0600/0700 modes it uses on Linux. Keep `next.key` offline: it is the only way to recover the address if the current key is lost or stolen (`poolctl identity rotate`). Set `POOL_IDENTITY_FILE` to use another path. `install.ps1` is the exception, and it says so when it runs: unattended installs write `next.key` beside the identity, because there is nowhere else to put it, so move it to offline storage afterwards.

### TCP <-> POOL Bridge (`pool_bridge.exe`)

```cmd
REM Accept TCP on port 8080 and forward over POOL to 10.4.4.101:9253
pool_bridge.exe tcp2pool 8080 10.4.4.101 9253

REM Accept POOL on port 9253 and forward to TCP 127.0.0.1:80
pool_bridge.exe pool2tcp 9253 127.0.0.1 80
```

### Service Commands (`POOLProtocol`)

```cmd
pool_service.exe --install
net start POOLProtocol
net stop POOLProtocol
pool_service.exe --uninstall
REM In the foreground, for testing:
pool_service.exe --console
```

## Building

Service and tools, with MinGW-w64:

```sh
# Cross-compile from Linux
make -C windows CC=x86_64-w64-mingw32-gcc
# Or natively, in an MSYS2 MINGW64 shell
make -C windows CC=gcc
```

`make -C windows test-service` builds test-only copies (`pool_service_test.exe`, `poolctl_test.exe`, `pool_test_test.exe`) that use a private pipe, `\\.\pipe\pool_control_test`, which their own (non-elevated) user may open. Never install them as a service.

Kernel driver, with the Visual Studio 2022 C++ build tools (the script downloads the matching WDK and SDK NuGet packages):

```powershell
.\windows\driver\build-driver.ps1            # builds and test-signs windows\driver\pool.sys
.\windows\driver\build-driver.ps1 -SkipSign  # unsigned local build
```

## Control Interface

`\\.\POOL` and `\\.\pipe\pool_control` take the same commands as the Linux `/dev/pool` ioctls (`LISTEN`, `CONNECT`, `SEND`, `RECV`, `SESSIONS`, `CLOSE`, `STOP`, `HSKEY`, `SET_IDENTITY`). Both allow only SYSTEM and Administrators (for the pipe this is W03); the pipe also refuses remote clients and checks every command's declared length against what arrived (W04).

## Crypto Backend

The session engine (driver and service) uses Windows CNG (`ksecdd.sys` in the kernel, `bcrypt.dll` in user mode):

- **ChaCha20-Poly1305**: `BCRYPT_CHACHA20_POLY1305_ALGORITHM` (Windows 10 1903+); no fallback cipher (W01)
- **SHA-256 / HMAC-SHA256**: `BCRYPT_SHA256_ALGORITHM` (with `BCRYPT_ALG_HANDLE_HMAC_FLAG` for HMAC)
- **HKDF-SHA256**: built on CNG HMAC-SHA256
- **RNG**: `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
- **X25519**: POOL's constant-time RFC 7748 implementation (`pool_km_crypto.c`)
- **Ed25519** (identity): `common/pool_ed25519.c`

Known-answer self-tests (RFC 4231, RFC 7748, RFC 8032, RFC 8439) run every time the driver loads or the service starts; if one fails, it doesn't start.

## Minimum Requirements

- Windows 10 version 1903 or later (ChaCha20-Poly1305 in CNG), 64-bit
- Administrator rights to install, and to use the tools (`\\.\POOL` and the service pipe allow only Administrators and SYSTEM)
- For `pool.sys`: Test Signing mode (see above) until the driver is signed by Microsoft
