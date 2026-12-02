# POOL Browser Extension (MV3)

Routes HTTP `fetch()` traffic over the **POOL** (Protected Orchestrated Overlay Link) secure transport without requiring the `pool.ko` Linux kernel module on the client device.

## Architecture

1. **`page-bridge.js` (`world: "MAIN"`)** injects `window.pool` (`version`, `enabled()`, `gateway()`, `enable()`, `disable()`, `fetch()`, `status()`) and marks `document.documentElement.dataset.poolExtension`. On pages declaring `<meta name="x-pool-gateway" content="ws://...">`, it automatically enables POOL for same-origin `fetch()` calls and fires `pool-extension-ready`.
2. **`content-script.js` (`world: "ISOLATED"`)** relays page messages to the MV3 service worker and syncs popup per-site toggles.
3. **`service-worker.js`** maintains `PoolHttpSession` connections (`src/proxy.js` → `src/pool-client.js` → `src/gateway.js`) over binary WebSockets to a POOL gateway (`pool_bridge pool2tcp`-compatible endpoint), setting `x-pool-transport: 1` on proxied HTTP requests.

## Fixed Crypto Suite

Matches the POOL v1 kernel protocol (`linux/pool_crypto.c`, `linux/pool_session.c`):

- **Key exchange:** X25519 ECDH (`crypto.subtle`)
- **Key derivation:** HKDF-SHA256 (`pool-session-key`, `pool-hmac-key`, `pool-seq-key`)
- **AEAD:** ChaCha20-Poly1305 (RFC 8439) with `hmac_key[0..3] || seq_be64` nonces
- **Authentication & proof-of-work:** HMAC-SHA256 over 80-byte headers + payload, plus SHA-256 challenge puzzle

If any primitive fails or a gateway is unreachable, the extension fails hard without falling back to plaintext TCP.

## Install (Unpacked)

### Chrome / Chromium / Edge
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `extension/`.
3. Open a POOL-enabled site (such as Proofpool). Pages with `<meta name="x-pool-gateway" content="ws://...">` auto-enable POOL and load automatically.

### Firefox
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...** and select `extension/manifest.json`.

## Verification

Run the Node extension harness (all 12 scenarios):

```sh
node tests/extension-test-harness.mjs all
```

Run the Go/Godog BDD feature suite from `tests/`:

```sh
go test -v ./steps -run TestFeatures -godog.tags=@extension
```
