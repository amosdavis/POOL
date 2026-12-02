/*
 * content-script.js - Isolated-world relay for the POOL browser extension
 *
 * Relays window.postMessage requests from page-bridge.js (MAIN world) to
 * the extension service worker via chrome.runtime.sendMessage, and pushes
 * per-origin popup enable/disable toggles back to the page.
 */

'use strict';

(function () {
    if (window.__poolContentRelayInstalled)
        return;
    window.__poolContentRelayInstalled = true;

    window.addEventListener('message', (event) => {
        if (event.source !== window || !event.data || !event.data.__pool_ext_req)
            return;
        const { id, type, payload } = event.data;
        const msg = type === 'pool-connect'
            ? { type: 'pool-connect', url: payload && payload.url,
                address: payload && payload.address }
            : type === 'pool-status'
                ? { type: 'pool-status' }
                : { type: 'pool-fetch', request: payload };

        try {
            chrome.runtime.sendMessage(msg, (resp) => {
                if (chrome.runtime.lastError) {
                    window.postMessage({
                        __pool_ext_res: true,
                        id,
                        error: chrome.runtime.lastError.message,
                    }, '*');
                    return;
                }
                window.postMessage({
                    __pool_ext_res: true,
                    id,
                    result: resp,
                }, '*');
            });
        } catch (e) {
            window.postMessage({
                __pool_ext_res: true,
                id,
                error: e && e.message ? e.message : String(e),
            }, '*');
        }
    });

    function publishSiteToggle(sites) {
        const enabled = !!(sites && sites[location.origin]);
        window.postMessage({
            __pool_ext_site_toggle: true,
            enabled,
        }, '*');
    }

    chrome.storage.onChanged.addListener((changes, area) => {
        if (area !== 'local' || !changes.poolSites)
            return;
        publishSiteToggle(changes.poolSites.newValue || {});
    });

    chrome.storage.local.get(['poolSites'], (r) => {
        publishSiteToggle((r && r.poolSites) || {});
    });
})();
