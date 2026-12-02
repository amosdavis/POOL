# Browser extension distribution: ways to fail

This covers how the POOL browser extension is packaged (`scripts/build-extension.mjs`), published (`.github/workflows/extension-build.yml`) and trusted by browsers (`scripts/edge-trust-pool.ps1`). These are the design tenets for that work. A change that makes one of these failures possible again is rejected.

**D1. The Edge extension ID changes between builds.** Edge derives the ID from the key that signs the CRX. A new key for each build means a new ID for each build, so policy allowlists, installed copies, `pool-extension-updates.xml` and per-extension storage stop matching. v1.0.0 shipped this way: its ID `mnedfijgempmaohiifkiimcclpabmcak` came from a key that was discarded with the CI runner. *Guard:* every build except a pull request sets `EDGE_CRX_REQUIRE_PERSISTENT_KEY=1` and fails if `EDGE_CRX_PRIVATE_KEY` is missing.

**D2. The signing key is swapped or rotated and nobody notices.** A different key in the secret gives a different ID, with no error. *Guard:* the build fails if the persistent key gives any ID other than the one in `scripts/edge-extension-id.txt`. Rotating the key is a deliberate change: the ID file, the docs and every PC's allowlist change together.

**D3. The signing key leaks.** Whoever holds the key can sign a CRX that Edge accepts as POOL, and PCs that allowlist the ID will turn it on. POOL injects scripts into every page (`<all_urls>`, including the page's own JavaScript world), so a leaked key gives control over everything the user browses. *Guard:* the key exists only in the `EDGE_CRX_PRIVATE_KEY` secret and in one offline backup outside any repository. It's never committed (`*.pem` is git-ignored), printed, uploaded as an artifact or passed on a command line.

**D4. The signing key is lost.** Without the key, no later build can carry the same ID, so every install has to be replaced and every allowlist edited. *Guard:* keep the offline backup, ideally with a second copy in a password manager.

**D5. Relying on a policy that Edge ignores.** On Windows PCs that aren't joined to a domain or enrolled in MDM, Edge drops `ExtensionInstallForcelist` entries (and `ExtensionSettings` force or normal installs) whose update URL isn't the Edge Add-ons store. *Guard:* self-hosted installs use `ExtensionInstallAllowlist` plus `ExtensionInstallSources`, and the docs don't present the force list as the way to install.

**D6. Allowlisting more than POOL.** Every ID on `ExtensionInstallAllowlist` skips Edge's "not from any known source" check. *Guard:* the script adds exactly one ID, checked to be 32 letters from `a` to `p`, and never a wildcard.

**D7. Install sources wider than needed.** Any download matching `ExtensionInstallSources` can bring up Edge's install prompt. *Guard:* Edge requires both the `.crx` URL and the referring page to match. The `.crx` patterns cover only this repo's pages and this repo's release-asset path (repository id `1157635190`). The referrer list adds `https://github.com/` in case the referrer is trimmed to the origin. If GitHub moves downloads to another host, click-to-install stops working, but dragging the `.crx` onto `edge://extensions` still does.

**D8. Clobbering or hiding other policy entries.** Edge list policies are registry values named `1`, `2`, `3` and so on, and Edge stops reading at the first missing number. Writing `1` blindly overwrites someone else's entry, and deleting an entry in the middle hides everything after it. *Guard:* the script adds at the first free number, removes only POOL's entries and renumbers what's left with no gaps.

**D9. Writing another user's policy.** If elevation runs as a different administrator account, `HKCU` belongs to that account. *Guard:* before writing `CurrentUser` policy, the elevated copy checks that it is running as the user who started it.

**D10. The policy is written but not yet in effect.** Edge loads policy at startup, when you click **Reload policies**, and periodically. Until then POOL stays off. *Guard:* check that `edge://policy` lists both policies with status OK, then check that the extension has no disable reasons.

**D11. Old builds left installed.** Copies signed with earlier throwaway keys are separate extensions to Edge. They stay disabled and duplicate POOL. *Guard:* remove them after installing a build that carries the pinned ID.

**D12. Rewriting a published release.** Replacing the assets under an existing tag silently invalidates checksums people already have. *Guard:* any change to the shipped package gets a new version, and with it a new tag and release.

**D13. Repository files shipped inside the extension.** Everything in `extension/` except `README.md` goes into the CRX, ZIP and XPI. *Guard:* docs, IDs and scripts live outside `extension/`.

**D14. Treating trust on one PC as universal.** The allowlist only affects PCs that have it. *Guard:* the docs say so. A Microsoft Edge Add-ons listing is the only way to clear the warning on every PC at once.

**D15. Unsigned Firefox builds offered to Release Firefox.** Release Firefox refuses unsigned XPIs. *Guard:* CI signs through AMO when `AMO_JWT_ISSUER` and `AMO_JWT_SECRET` are set, and otherwise posts a notice that the XPI is unsigned.

**D16. Version strings disagree.** `manifest.json` and `page-bridge.js` (`window.pool.version`) both carry the version. *Guard:* the build fails if the two differ.
