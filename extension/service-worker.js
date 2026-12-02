/*
 * service-worker.js - POOL browser extension background engine
 *
 * Chrome MV3 service worker. Maintains PoolHttpSession instances per
 * gateway URL, exposes status to the popup, and forwards HTTP fetches
 * from content scripts / pages over encrypted POOL channels.
 *
 * Gateway identity (POOL protocol v2): every gateway proves a POOL address
 * with its key event log before a session exists. Which address is
 * accepted for a gateway URL:
 *   - the address the user set in the popup (a pin marked "user"), else
 *   - the address first proven at that URL (trust on first use pin);
 *   - a page may name an address (<meta name="x-pool-address">); that can
 *     only narrow what is accepted, never replace a pin;
 *   - per identifier (AID), a key event older than one already seen is
 *     refused (no rollback to a rotated-away key).
 */

'use strict';

import { PoolHttpSession } from './src/proxy.js';
import { PinStore, parseAddress } from './src/pool-identity.js';
import { toHex } from './src/pool-proto.js';

const DEFAULT_GATEWAY = 'ws://127.0.0.1:9254';
const STATE_KEY = 'poolGatewayUrl';

const sessions = new Map(); /* gatewayUrl -> PoolHttpSession */
const connecting = new Map(); /* gatewayUrl -> Promise<PoolHttpSession> */
const peerInfo = new Map(); /* gatewayUrl -> { addr, aid, sn, firstUse, user } */
let activeGatewayUrl = DEFAULT_GATEWAY;
let lastError = null;

const pins = new PinStore({
    get: async (key) => {
        const r = await chrome.storage.local.get([key]);
        return (r && r[key]) || {};
    },
    set: (key, value) => chrome.storage.local.set({ [key]: value }),
});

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

/* A page-named address: malformed -> refuse the request, not ignore it */
function pageAddress(text) {
    if (!text)
        return null;
    return parseAddress(text);
}

async function getSession(explicitUrl, pageAddr) {
    const gw = await resolveGateway(explicitUrl);
    const want = pageAddress(pageAddr);
    activeGatewayUrl = gw;

    const existing = sessions.get(gw);
    if (existing) {
        if (existing.established) {
            const peer = existing.peer;
            if (want && !(peer && peer.addrHex === toHex(want)))
                throw new Error('gateway ' + gw + ' proved POOL address ' +
                                (peer ? peer.addrHex : '(none)') +
                                ', not the ' + toHex(want) + ' this page names');
            return existing;
        }
        sessions.delete(gw);
    }

    if (connecting.has(gw))
        return connecting.get(gw).then((s) => getSession(gw, pageAddr));

    const pending = (async () => {
        let verdict = null;
        const s = new PoolHttpSession({
            url: gw,
            keepAlive: true,
            expectAddr: want,
            verifyPeer: async (peer) => {
                verdict = await pins.check(gw, peer, { expectAddr: want });
            },
        });
        await s.connect();
        const rec = await pins.record(gw, s.peer);
        peerInfo.set(gw, {
            addr: s.peer.addrHex, aid: s.peer.aidHex, sn: s.peer.sn,
            firstUse: rec.firstUse, user: !!(verdict && verdict.user),
        });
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
    peerInfo.clear();
    for (const s of current) {
        try { await s.close(); } catch (_) {}
    }
}

async function fetchOnce(request, session) {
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
}

async function handleFetch(request) {
    let gw = null;
    try {
        gw = await resolveGateway(request.gateway);
        const existing = sessions.get(gw);
        const hadExistingSession = Boolean(existing && existing.established);
        let session = await getSession(gw, request.address);
        try {
            return await fetchOnce(request, session);
        } catch (err) {
            if (!hadExistingSession)
                throw err;
            sessions.delete(gw);
            try { await session.close(); } catch (_) {}
            session = await getSession(gw, request.address);
            return await fetchOnce(request, session);
        }
    } catch (e) {
        if (gw) {
            const s = sessions.get(gw);
            if (s && !s.established)
                sessions.delete(gw);
        }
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
        getSession(msg.url, msg.address).then((s) => {
            sendResponse({
                ok: true,
                connected: !!(s && s.established),
                protocolVersion: 2,
                gateway: s.gatewayUrl,
                stats: s.stats,
                identity: peerInfo.get(s.gatewayUrl) || null,
            });
        }).catch((e) => {
            sendResponse({
                ok: false,
                connected: false,
                protocolVersion: 2,
                error: e && e.message ? e.message : String(e),
            });
        });
        return true;
    }

    if (msg.type === 'pool-status') {
        const s = sessions.get(activeGatewayUrl) ||
                  Array.from(sessions.values())[0] || null;
        const stats = s ? s.stats : null;
        const gw = s ? s.gatewayUrl : activeGatewayUrl;
        pins.pinFor(gw).then((pin) => {
            sendResponse({
                connected: !!(s && s.established),
                protocolVersion: 2,
                gateway: gw,
                stats,
                identity: (s && peerInfo.get(gw)) || null,
                pin,
                lastError,
            });
        }).catch(() => sendResponse({
            connected: false,
            protocolVersion: 2,
            gateway: gw,
            lastError,
        }));
        return true;
    }

    if (msg.type === 'pool-gateway-set') {
        const url = (msg.url || DEFAULT_GATEWAY).trim();
        let addr = null;
        if (msg.address && String(msg.address).trim()) {
            try {
                addr = parseAddress(msg.address);
            } catch (e) {
                sendResponse({ ok: false, error: e.message });
                return false;
            }
        }
        activeGatewayUrl = url;
        closeAllSessions()
            .then(() => (addr ? pins.setPin(url, addr) : null))
            .then(() => chrome.storage.local.set({ [STATE_KEY]: url }))
            .then(() => sendResponse({ ok: true }))
            .catch((e) => sendResponse({ ok: false, error: e.message }));
        return true;
    }

    if (msg.type === 'pool-pin-forget') {
        const url = (msg.url || activeGatewayUrl).trim();
        closeAllSessions()
            .then(() => pins.forget(url))
            .then(() => sendResponse({ ok: true }))
            .catch((e) => sendResponse({ ok: false, error: e.message }));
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
