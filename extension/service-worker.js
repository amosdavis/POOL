/*
 * service-worker.js - POOL browser extension background engine
 *
 * Chrome MV3 service worker. Maintains PoolHttpSession instances per
 * gateway URL, exposes status to the popup, and forwards HTTP fetches
 * from content scripts / pages over encrypted POOL channels.
 */

'use strict';

import { PoolHttpSession } from './src/proxy.js';

const DEFAULT_GATEWAY = 'ws://127.0.0.1:9254';
const STATE_KEY = 'poolGatewayUrl';

const sessions = new Map(); /* gatewayUrl -> PoolHttpSession */
const connecting = new Map(); /* gatewayUrl -> Promise<PoolHttpSession> */
let activeGatewayUrl = DEFAULT_GATEWAY;
let lastError = null;

chrome.runtime.onInstalled.addListener(() => {
    chrome.storage.local.get([STATE_KEY], (r) => {
        if (!r || !r[STATE_KEY])
            chrome.storage.local.set({ [STATE_KEY]: DEFAULT_GATEWAY });
    });
});

async function resolveGateway(explicitUrl) {
    if (explicitUrl && typeof explicitUrl === 'string' && explicitUrl.trim())
        return explicitUrl.trim();
    const r = await chrome.storage.local.get([STATE_KEY]);
    return (r && r[STATE_KEY]) || DEFAULT_GATEWAY;
}

async function getSession(explicitUrl) {
    const gw = await resolveGateway(explicitUrl);
    activeGatewayUrl = gw;

    const existing = sessions.get(gw);
    if (existing && existing.session && existing.session.established)
        return existing;

    if (connecting.has(gw))
        return connecting.get(gw);

    const pending = (async () => {
        const s = new PoolHttpSession({ url: gw });
        await s.connect();
        sessions.set(gw, s);
        lastError = null;
        return s;
    })().catch((e) => {
        lastError = e && e.message ? e.message : String(e);
        sessions.delete(gw);
        throw e;
    }).finally(() => {
        connecting.delete(gw);
    });

    connecting.set(gw, pending);
    return pending;
}

async function closeAllSessions() {
    const current = Array.from(sessions.values());
    sessions.clear();
    connecting.clear();
    for (const s of current) {
        try { await s.close(); } catch (_) {}
    }
}

async function handleFetch(request) {
    try {
        const session = await getSession(request.gateway);
        const headers = new Headers(request.headers || []);
        headers.set('x-pool-transport', '1');
        const body = request.body && request.body.length
            ? new Uint8Array(request.body)
            : null;
        return await session.fetch(request.url, {
            method: request.method || 'GET',
            headers,
            body,
        });
    } catch (e) {
        lastError = e && e.message ? e.message : String(e);
        return new Response(
            JSON.stringify({ error: 'POOL transport failure',
                             detail: lastError }),
            { status: 502, headers: { 'content-type': 'application/json' } });
    }
}

/* Message API: content scripts and popup ask the SW to proxy or inspect POOL */
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || typeof msg !== 'object')
        return false;

    if (msg.type === 'pool-fetch') {
        handleFetch(msg.request || {}).then((resp) => {
            resp.arrayBuffer().then((buf) => {
                sendResponse({
                    status: resp.status,
                    statusText: resp.statusText,
                    headers: Array.from(resp.headers.entries()),
                    body: Array.from(new Uint8Array(buf)),
                });
            }).catch((e) => {
                sendResponse({ error: e.message });
            });
        }).catch((e) => sendResponse({ error: e.message }));
        return true; /* async response */
    }

    if (msg.type === 'pool-connect') {
        getSession(msg.url).then((s) => {
            sendResponse({
                ok: true,
                connected: !!(s && s.session && s.session.established),
                gateway: s.gatewayUrl,
                stats: s.stats,
            });
        }).catch((e) => {
            sendResponse({
                ok: false,
                connected: false,
                error: e && e.message ? e.message : String(e),
            });
        });
        return true;
    }

    if (msg.type === 'pool-status') {
        const s = sessions.get(activeGatewayUrl) ||
                  Array.from(sessions.values())[0] || null;
        const stats = s ? s.stats : null;
        sendResponse({
            connected: !!(s && s.session && s.session.established),
            gateway: s ? s.gatewayUrl : activeGatewayUrl,
            stats,
            lastError,
        });
        return false;
    }

    if (msg.type === 'pool-gateway-set') {
        activeGatewayUrl = msg.url || DEFAULT_GATEWAY;
        closeAllSessions().finally(() => {
            chrome.storage.local.set({ [STATE_KEY]: activeGatewayUrl });
            sendResponse({ ok: true });
        });
        return true;
    }

    if (msg.type === 'pool-reset') {
        lastError = null;
        closeAllSessions().finally(() => {
            sendResponse({ ok: true });
        });
        return true;
    }

    return false;
});
