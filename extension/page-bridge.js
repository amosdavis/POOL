/*
 * page-bridge.js - MAIN-world POOL fetch bridge for web applications
 *
 * Runs in the page's MAIN world at document_start so page scripts can
 * inspect `window.pool` / `document.documentElement.dataset.poolExtension`,
 * listen for `pool-extension-ready`, and automatically route same-origin
 * fetch() calls over POOL when <meta name="x-pool-gateway" content="...">
 * is present or the user enables POOL in the extension popup.
 * <meta name="x-pool-address" content="64 hex digits"> names the POOL
 * address the gateway must prove; it can only narrow what the extension
 * accepts (the user's pins always apply).
 */

'use strict';

(function () {
    if (window.__poolPageBridgeInstalled)
        return;
    window.__poolPageBridgeInstalled = true;

    const EXT_VERSION = '2.0.2';
    const origFetch = window.fetch.bind(window);
    const pending = new Map();

    let nextId = 1;
    let isEnabled = false;
    let activeGateway = '';
    let popupEnabled = false;

    if (document.documentElement) {
        document.documentElement.dataset.poolExtension = EXT_VERSION;
    } else {
        document.addEventListener('DOMContentLoaded', () => {
            if (document.documentElement)
                document.documentElement.dataset.poolExtension = EXT_VERSION;
        }, { once: true });
    }

    window.addEventListener('message', (event) => {
        if (event.source !== window || !event.data || typeof event.data !== 'object')
            return;
        if (event.data.__pool_ext_res && pending.has(event.data.id)) {
            const entry = pending.get(event.data.id);
            pending.delete(event.data.id);
            if (event.data.error)
                entry.reject(new Error(event.data.error));
            else
                entry.resolve(event.data.result);
            return;
        }
        if (event.data.__pool_ext_site_toggle) {
            popupEnabled = !!event.data.enabled;
            evaluateOptIn();
        }
    });

    function sendBridge(type, payload) {
        return new Promise((resolve, reject) => {
            const id = nextId++;
            pending.set(id, { resolve, reject });
            window.postMessage({
                __pool_ext_req: true,
                id,
                type,
                payload: payload || {},
            }, '*');
        });
    }

    function readMetaGateway() {
        const meta = document.querySelector('meta[name="x-pool-gateway"]');
        return meta && meta.content ? meta.content.trim() : '';
    }

    function readMetaAddress() {
        const meta = document.querySelector('meta[name="x-pool-address"]');
        return meta && meta.content ? meta.content.trim() : '';
    }

    function dispatchReady() {
        if (document.documentElement)
            document.documentElement.dataset.poolExtension = EXT_VERSION;
        window.dispatchEvent(new CustomEvent('pool-extension-ready', {
            detail: {
                version: EXT_VERSION,
                enabled: isEnabled,
                gateway: activeGateway || readMetaGateway(),
            },
        }));
    }

    async function poolFetch(input, init) {
        const req = input instanceof Request ? input : new Request(input, init);
        let body = null;
        if (req.method !== 'GET' && req.method !== 'HEAD') {
            try {
                body = Array.from(new Uint8Array(await req.clone().arrayBuffer()));
            } catch (_) { /* bodyless */ }
        }
        const gateway = activeGateway || readMetaGateway() || undefined;
        const resp = await sendBridge('pool-fetch', {
            url: req.url,
            method: req.method,
            headers: Array.from(req.headers.entries()),
            body,
            gateway,
            address: readMetaAddress() || undefined,
        });
        if (!resp || resp.error) {
            throw new TypeError('POOL transport: ' +
                (resp ? resp.error : 'service worker unavailable'));
        }
        const bytes = Array.isArray(resp.body)
            ? new Uint8Array(resp.body)
            : (resp.body ? new Uint8Array(resp.body) : new Uint8Array(0));
        return new Response(bytes, {
            status: resp.status,
            statusText: resp.statusText,
            headers: resp.headers,
        });
    }

    function patchedFetch(input, init) {
        const rawUrl = input instanceof Request ? input.url : String(input);
        try {
            const resolved = new URL(rawUrl, location.href);
            if (resolved.origin !== location.origin)
                return origFetch(input, init);
        } catch (_) {
            return origFetch(input, init);
        }
        return poolFetch(input, init);
    }

    function enable(gw) {
        const target = (typeof gw === 'string' && gw.trim())
            ? gw.trim()
            : (readMetaGateway() || activeGateway);
        const changed = !isEnabled || (target && target !== activeGateway);
        if (target)
            activeGateway = target;
        isEnabled = true;
        window.fetch = patchedFetch;
        if (changed)
            dispatchReady();
        return activeGateway;
    }

    function disable() {
        isEnabled = false;
        window.fetch = origFetch;
        dispatchReady();
    }

    function evaluateOptIn() {
        const gw = readMetaGateway();
        if (gw || popupEnabled) {
            enable(gw);
        }
    }

    window.pool = {
        version: EXT_VERSION,
        enabled: () => isEnabled,
        gateway: () => activeGateway || readMetaGateway(),
        enable,
        disable,
        fetch: poolFetch,
        status: () => sendBridge('pool-status', {}),
        connect: (gw) => sendBridge('pool-connect', {
            url: gw || activeGateway || readMetaGateway(),
            address: readMetaAddress() || undefined,
        }),
    };

    evaluateOptIn();
    dispatchReady();

    if (typeof MutationObserver !== 'undefined') {
        const observer = new MutationObserver(() => evaluateOptIn());
        const target = document.documentElement || document;
        observer.observe(target, {
            childList: true,
            subtree: true,
            attributes: true,
            attributeFilter: ['name', 'content'],
        });
    }

    document.addEventListener('DOMContentLoaded', () => {
        evaluateOptIn();
        dispatchReady();
    }, { once: true });
})();
