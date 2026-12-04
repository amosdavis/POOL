# POOL for Windows

Windows userspace implementation of the POOL protocol using the cross-platform
abstraction layer (`common/pool_platform.h`), together with the native POOL v2
TCP-to-POOL bridge (`pool_bridge.exe`).

## Architecture

Unlike the Linux version (which is a kernel module), the Windows implementation
runs as a userspace Windows service communicating via named pipes, paired with an
optional native Go POOL v2 TCP-to-POOL bridge for browserless/extensionless access.

| Component | File | Purpose |
|-----------|------|---------|
| Platform layer | `pool_win_platform.c` | BCrypt crypto, Winsock2 networking, Windows threads |
| Core service | `pool_win_service.c` | Windows service (`POOLProtocol`) with named pipe control interface |
| Native bridge | `tools/pool_bridge/` | Native POOL v2 TCP-to-POOL bridge CLI & optional `POOLBridge` service |

## Installation

### MSI Installer (`pool-windows-amd64.msi`)

Running the MSI wizard interactively displays a feature tree where **POOL Native Bridge (`pool_bridge.exe`)** is selected by default (you can deselect it), followed by a configuration page to optionally install and start **POOL Bridge** as an auto-starting Windows service (`POOLBridge`) with custom local listen port (default `8787`) and target POOL server (`pool.twilightparadox.com:9253`).

#### Silent `msiexec` options

- **Default install** (`POOLProtocol` service + `pool_bridge.exe` CLI):
  ```cmd
  msiexec /i pool-windows-amd64.msi /qn
  ```
- **Skip `pool_bridge.exe`** (`POOLProtocol` service only):
  ```cmd
  msiexec /i pool-windows-amd64.msi /qn ADDLOCAL=PoolServiceFeature
  ```
- **Install with auto-starting `POOLBridge` background service**:
  ```cmd
  msiexec /i pool-windows-amd64.msi /qn INSTALL_BRIDGE_SERVICE=1 BRIDGE_LOCAL_PORT=8787 BRIDGE_POOL_HOST=pool.twilightparadox.com BRIDGE_POOL_PORT=9253
  ```

### Portable ZIP (`pool-windows-amd64.zip`) & PowerShell Installer

Run `install.ps1` from an elevated (Administrator) PowerShell prompt. Without switches, it prompts whether to install `pool_bridge.exe` (default `Y`) and whether to register it as the `POOLBridge` Windows service (default `N`).

```powershell
# Interactive prompts
.\install.ps1

# Silent install with POOLBridge background service
.\install.ps1 -NonInteractive -BridgeService -BridgeLocalPort 8787 -BridgeHost pool.twilightparadox.com -BridgePort 9253

# Silent install skipping pool_bridge.exe
.\install.ps1 -NonInteractive -SkipBridge

# Uninstall both POOLProtocol and POOLBridge
.\uninstall.ps1
```

### Verifying Downloads (Cosign)

Every release binary, MSI/ZIP archive, and `SHA256SUMS-windows.txt` on GitHub Releases is signed with keyless Sigstore Cosign (`.sigstore.json` bundle):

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

## Building

Requires Visual Studio 2019+ or Windows SDK with CL compiler (for `pool_service.exe`) and Go 1.22+ (for `pool_bridge.exe`):

```cmd
cl /O2 /W4 pool_win_service.c pool_win_platform.c ^
   /I..\common ^
   /link bcrypt.lib ws2_32.lib advapi32.lib
```

## Usage

### Native POOL v2 bridge (no browser extension required)
Use `pool_bridge.exe` (installed in `C:\Program Files\POOL\` and added to `PATH`) to browse POOL-backed web apps natively without installing a browser extension or WebSocket gateway:

```powershell
pool_bridge.exe tcp2pool 8787 pool.twilightparadox.com 9253
```

Then open `http://127.0.0.1:8787` in any browser. `pool_bridge.exe` verifies the server's KERI/Ed25519 identity and tunnels local HTTP traffic over POOL v2 (`X25519` + `ChaCha20-Poly1305` + `HMAC-SHA256`) directly to port `9253`. If you enabled the `POOLBridge` Windows service during setup, this tunnel starts automatically on boot (TOFU pins in `C:\ProgramData\POOL\pins.json` and logs in `C:\ProgramData\POOL\bridge.log`).

### Install `POOLProtocol` manually as a Windows service
```cmd
pool_service.exe --install
net start POOLProtocol
```

### Run `POOLProtocol` in console mode (for testing)
```cmd
pool_service.exe --console
```

### Uninstall `POOLProtocol`
```cmd
net stop POOLProtocol
pool_service.exe --uninstall
```

## Control Interface (`POOLProtocol`)

The service exposes a named pipe at `\\.\pipe\pool_control` that accepts
commands mirroring the Linux ioctl interface:

| Command | Code | Description |
|---------|------|-------------|
| CONNECT | 2 | Connect to a POOL peer |
| SESSIONS | 5 | List active sessions |
| CLOSE | 6 | Close a session |
| STOP | 7 | Stop the service |

## Crypto Backend

Uses Windows CNG (Cryptography Next Generation) via BCrypt:

- **X25519**: `BCryptGenerateKeyPair` with `BCRYPT_ECC_CURVE_25519`
- **ChaCha20-Poly1305**: `BCRYPT_CHACHA20_POLY1305_ALGORITHM` (Windows 10 1903+)
- **HMAC-SHA256**: `BCRYPT_SHA256_ALGORITHM` with `BCRYPT_ALG_HANDLE_HMAC_FLAG`
- **HKDF**: Software implementation using HMAC-SHA256
- **RNG**: `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`

## Minimum Requirements

- Windows 10 version 1903 (for ChaCha20-Poly1305 support)
- Visual Studio 2019+ (or MinGW-w64) and Go 1.22+ for building
- Administrator privileges for service installation
