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

## Download Published Extension

[![Browser Extension Build](https://github.com/amosdavis/POOL/actions/workflows/extension-build.yml/badge.svg)](https://github.com/amosdavis/POOL/actions/workflows/extension-build.yml)

The [`Browser Extension Build` workflow](https://github.com/amosdavis/POOL/actions/workflows/extension-build.yml) publishes directly to [GitHub Releases](https://github.com/amosdavis/POOL/releases/latest) (and uploads the **`pool-extension`** workflow artifact):

- [`pool-extension-edge.crx`](https://github.com/amosdavis/POOL/releases/latest/download/pool-extension-edge.crx) — Signed CRX3 package for Microsoft Edge
- [`pool-extension-firefox.xpi`](https://github.com/amosdavis/POOL/releases/latest/download/pool-extension-firefox.xpi) — Gecko MV3 package for Firefox (auto-signed unlisted when AMO secrets are configured)
- [`pool-extension.zip`](https://github.com/amosdavis/POOL/releases/latest/download/pool-extension.zip) — Unpacked Chromium/Edge ZIP bundle
- [`pool-extension-updates.xml`](https://github.com/amosdavis/POOL/releases/latest/download/pool-extension-updates.xml) — Edge/Chromium `gupdate` policy update manifest
- [`SHA256SUMS.txt`](https://github.com/amosdavis/POOL/releases/latest/download/SHA256SUMS.txt) — Checksums for all packages

## Install

### Firefox (`.xpi`)
1. Download [`pool-extension-firefox.xpi`](https://github.com/amosdavis/POOL/releases/latest/download/pool-extension-firefox.xpi) (or extract it from the `pool-extension` workflow artifact).
2. **Release Firefox**: Opening a Mozilla-signed `.xpi` directly in Firefox automatically triggers the **"Add POOL?"** installation prompt. To enable automatic Mozilla AMO unlisted signing in CI, add `AMO_JWT_ISSUER` and `AMO_JWT_SECRET` (from [Mozilla Developer Hub](https://addons.mozilla.org/developers/addon/api/key/)) as repository secrets.
3. **Unsigned builds**: Open in Firefox Developer Edition / Nightly / ESR with `xpinstall.signatures.required = false`, or load via `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on...** and select the `.xpi` (or `extension/manifest.json`).

### Microsoft Edge (`.crx`)
Extension ID: `kehdehinjagkijmgfjakmclgdbfeacea`, the same for every release.

Edge turns off any `.crx` that doesn't come from the Edge Add-ons store ("This extension is not from any known source"). On Windows, trust POOL once on each PC:

1. From a checkout of this repo, run `powershell -ExecutionPolicy Bypass -File scripts\edge-trust-pool.ps1` and approve the administrator prompt. It adds POOL's ID to Edge's `ExtensionInstallAllowlist` policy and this repo's release downloads to `ExtensionInstallSources`, for the current Windows user. Existing entries are kept. `-Scope LocalMachine` covers every user on the PC, and `-Remove` undoes the change.
2. Open `edge://policy` and click **Reload policies**, or restart Edge.
3. On the [latest release page](https://github.com/amosdavis/POOL/releases/latest), click `pool-extension-edge.crx` and choose **Add extension**. You can also drag the file onto `edge://extensions` with **Developer mode** on.
4. Remove any POOL copy installed before v1.0.1. Each of those was signed with its own throwaway key and has a different ID.

Without the policy, the only way to clear the warning is a listing on Microsoft Edge Add-ons. `ExtensionInstallForcelist` with `pool-extension-updates.xml` only installs from GitHub on domain-joined or MDM-enrolled PCs.

**Signing:** CI signs the CRX with the RSA key in the `EDGE_CRX_PRIVATE_KEY` repository secret. Release builds fail if the secret is missing, or if its key gives an ID other than the one in [`scripts/edge-extension-id.txt`](../scripts/edge-extension-id.txt). Pull-request builds sign with a throwaway key and aren't published. Keep an offline backup of the key, because without it no future release can carry this ID. See [`docs/extension-distribution-failure-modes.md`](../docs/extension-distribution-failure-modes.md).

### Chrome / Chromium / Edge (Unpacked `.zip`)
1. Extract `pool-extension.zip` (or use a local `extension/` checkout).
2. Open `edge://extensions` or `chrome://extensions` and enable **Developer mode**.
3. Click **Load unpacked** and select the extracted folder (or `extension/`).
4. Open a POOL-enabled site (such as Proofpool). Pages with `<meta name="x-pool-gateway" content="ws://...">` auto-enable POOL and load automatically.

## Verification

Run the Node extension harness (all 12 scenarios):

```sh
node tests/extension-test-harness.mjs all
```

Run the Go/Godog BDD feature suite from `tests/`:

```sh
go test -v ./steps -run TestFeatures -godog.tags=@extension
```
