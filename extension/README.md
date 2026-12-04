# POOL Browser Extension (MV3)

Routes HTTP `fetch()` traffic over the **POOL** (Protected Orchestrated Overlay Link) secure transport without requiring the `pool.ko` Linux kernel module on the client device.

This version speaks POOL protocol version 4 only: the version 2 handshake, in which every gateway must prove its POOL address before a session exists, plus mandatory flow control (`spec/PROTOCOL.md` section 14). It cannot connect to gateways that speak an older version.

## Architecture

1. **`page-bridge.js` (`world: "MAIN"`)** injects `window.pool` (`version`, `enabled()`, `gateway()`, `enable()`, `disable()`, `fetch()`, `status()`) and marks `document.documentElement.dataset.poolExtension`. On pages declaring `<meta name="x-pool-gateway" content="ws://...">`, it automatically enables POOL for same-origin `fetch()` calls and fires `pool-extension-ready`.
2. **`content-script.js` (`world: "ISOLATED"`)** relays page messages to the MV3 service worker and syncs popup per-site toggles.
3. **`service-worker.js`** maintains `PoolHttpSession` connections (`src/proxy.js` → `src/pool-client.js` → `src/gateway.js`) over binary WebSockets to a POOL gateway (`pool_bridge pool2tcp`-compatible endpoint), setting `x-pool-transport: 1` on proxied HTTP requests. It keeps the gateway pins described below.

## Fixed Crypto Suite

Matches the POOL kernel code for the version 2 handshake, which version 4 keeps unchanged (`common/pool_hs2.c`, `common/pool_ident.c`, `linux/pool_crypto.c`, `linux/pool_session.c`), checked byte for byte against `tests/vectors/hs2-vectors.json`:

- **Key exchange:** X25519 ECDH (`crypto.subtle`), four results per handshake
- **Key derivation:** HKDF-SHA256 (handshake labels `pool-v2-*`; session labels `pool-session-key`, `pool-hmac-key`, `pool-seq-key`)
- **AEAD:** ChaCha20-Poly1305 (RFC 8439) with `hmac_key[0..3] || seq_be64` nonces; the puzzle seed is sealed with the transcript hash as associated data
- **Authentication & proof-of-work:** HMAC-SHA256 over 80-byte headers + payload on every established packet, plus the SHA-256 puzzle (16-24 bits)
- **Gateway identity:** Ed25519 signature verification only (`crypto.subtle`)

The browser needs WebCrypto X25519 and Ed25519. If any primitive is missing or fails its self-test, or a gateway is unreachable, the extension fails hard without falling back to plaintext TCP.

## Flow control

Protocol version 4 makes receive credit mandatory (`spec/PROTOCOL.md` section 14). Each end tells the other in its HEARTBEATs how many messages and bytes it may send on each channel. There are no new packet types, flags or error codes.

- When the session is established, the client subscribes to channel 0 and to its `channel` option (1, HTTP, for `src/proxy.js`). `subscribe(ch)` and `unsubscribe(ch)` add or drop other channels; `channels` lists them. Channel 0 always stays subscribed.
- `send()` waits for the gateway's credit. After `creditWaitMs` (10 s by default) it rejects; it never drops a message.
- DATA beyond the credit the client granted ends the session with CLOSE OVERLOAD (0x09).
- The gateway has to subscribe to channel 1 on each session. Otherwise the extension's requests wait and then fail.

## Gateway identity

A POOL gateway's address is derived from its key event log (KERI-style pre-rotation in POOL's own binary format; see `spec/PROTOCOL.md` section 5.1). Before solving any puzzle the extension checks that:

1. the gateway's key event log verifies and derives the address the gateway claims;
2. that address is the one expected for this gateway (see below);
3. the log's current key signed the gateway's handshake key;
4. the puzzle seed opens with that handshake key.

Which address is expected for a gateway URL:

- **Set by you:** enter the gateway's 64-hex-digit POOL address in the popup (`poolctl identity show` prints it on the gateway). The checksum catches typos.
- **Otherwise, trust on first use:** the first address a gateway URL proves is pinned, and later connections must prove the same one.
- **Pages can narrow it:** `<meta name="x-pool-address" content="...">` names the address the page's gateway must prove. It never replaces a pin.
- **No rollback:** for each identity the extension remembers the highest key event it has seen and refuses older ones, so a key the owner rotated away from cannot be used again.

A gateway that rotated its signing key keeps its address, so nothing changes for you. If a gateway really gets a new identity (a new address), click **Forget pin** in the popup after checking the new address with its operator.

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

Run the Node extension harness (all 23 scenarios; it includes a mock gateway written independently with `node:crypto`):

```sh
node tests/extension-test-harness.mjs all
```

Run the Go/Godog BDD feature suite from `tests/`:

```sh
go test -v ./steps -run TestFeatures -godog.tags=@extension
```
