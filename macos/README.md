# POOL for macOS and BSD

Cross-platform userspace implementation of the POOL protocol for macOS,
FreeBSD, OpenBSD, NetBSD, and DragonFly BSD.

## Architecture

Like the Windows version, the macOS/BSD implementation runs as a userspace
daemon communicating via a Unix domain socket at `/var/run/pool.sock`.

| Component | File | Purpose |
|-----------|------|---------|
| Platform layer | `pool_darwin_platform.c` | OpenSSL EVP, BSD sockets, pthreads |
| Daemon | `pool_darwin_daemon.c` | Daemon with Unix socket control interface |
| launchd plist | `com.pool.protocol.plist` | macOS service definition |

## Building

### macOS

```sh
clang -O2 -Wall -Wextra \
    pool_darwin_daemon.c pool_darwin_platform.c \
    -I../common \
    -lcrypto \
    -framework Security -framework CoreFoundation \
    -o poold
```

OpenSSL provides ChaCha20-Poly1305, X25519, HMAC-SHA256 and the RNG on every
platform (D01/D02); there is no libsodium fallback and no placeholder AEAD.
If your OpenSSL is not on the default search path, add `-I`/`-L` for it (see
[Crypto Backend](#crypto-backend) below).

### FreeBSD

```sh
cc -O2 -Wall pool_darwin_daemon.c pool_darwin_platform.c \
    -I../common -lssl -lcrypto -lpthread -o poold
```

### OpenBSD

```sh
cc -O2 pool_darwin_daemon.c pool_darwin_platform.c \
    -I../common -lssl -lcrypto -lpthread -o poold
```

## Usage

### macOS (launchd)

The plist execs `/usr/local/sbin/poold_darwin`, so that is the path and name
both installers must use (`make install` and the `.pkg` do). The job also needs
`/var/pool` (its `WorkingDirectory`) and `/var/log/pool` (its stdout/stderr) to
exist, or launchd retries a job that can never exec forever.

```sh
make install DESTDIR=/                       # sbin/ + LaunchDaemons/ + var dirs
sudo launchctl load /Library/LaunchDaemons/com.pool.protocol.plist
```

Or by hand, creating the runtime directories first:

```sh
sudo install -d /var/pool /var/log/pool
sudo install -m 755 poold_darwin /usr/local/sbin/poold_darwin
sudo install -m 644 com.pool.protocol.plist /Library/LaunchDaemons/
sudo launchctl load /Library/LaunchDaemons/com.pool.protocol.plist
```

### FreeBSD (rc.d)

```sh
sudo cp poold /usr/local/sbin/
sudo sysrc poold_enable=YES
sudo service poold start
```

### Manual

```sh
# Foreground
sudo ./poold --foreground

# Daemon
sudo ./poold --daemon
```

## Control Interface

The daemon listens on `/var/run/pool.sock` (Unix domain socket) and accepts
the same command protocol as the Linux and Windows versions:

| Command | Code | Description |
|---------|------|-------------|
| CONNECT | 2 | Connect to a POOL peer |
| SESSIONS | 5 | List active sessions |
| CLOSE | 6 | Close a session |
| STOP | 7 | Stop the daemon |

## Crypto Backend

POOL has one cipher suite and no negotiation (D01/D02): ChaCha20-Poly1305
and X25519 on every platform, implemented with **OpenSSL's EVP API**.
CommonCrypto is used only where it is sufficient — HMAC-SHA256 and the RNG
on macOS. There is no libsodium dependency and no placeholder AEAD; build
with `-lcrypto` on every target.

### macOS
- **X25519**: OpenSSL EVP (`EVP_PKEY_X25519`)
- **ChaCha20-Poly1305**: OpenSSL EVP (`EVP_chacha20_poly1305`)
- **HMAC-SHA256**: `CCHmac` with `kCCHmacAlgSHA256`
- **HKDF**: software HKDF-SHA256 over HMAC-SHA256 (RFC 5869)
- **RNG**: `CCRandomGenerateBytes`, with the continuous health tests
  (repetition count and adaptive proportion) the engine applies to every
  draw; a rejected draw fails key generation closed

### FreeBSD/OpenBSD/NetBSD/DragonFly
- **X25519**: OpenSSL `EVP_PKEY_X25519`
- **ChaCha20-Poly1305**: OpenSSL `EVP_chacha20_poly1305`
- **HMAC-SHA256**: OpenSSL `HMAC`
- **HKDF**: software HKDF-SHA256 over HMAC-SHA256
- **RNG**: OpenSSL `RAND_bytes`

### Building against OpenSSL

macOS needs OpenSSL (Homebrew's `openssl@3`, or LibreSSL) and links
`-lcrypto`:

```sh
brew install openssl@3
clang -O2 -Wall -Wextra \
    pool_darwin_daemon.c pool_darwin_platform.c \
    -I../common -I/opt/homebrew/include \
    -L/opt/homebrew/lib -lcrypto \
    -framework Security -framework CoreFoundation \
    -o poold
```

## Minimum Requirements

- macOS 10.15 Catalina or later
- FreeBSD 12.0 or later
- OpenBSD 6.6 or later (with LibreSSL)
- Compiler: Clang 11+ or GCC 9+
