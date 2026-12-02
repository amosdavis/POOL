/*
 * pool-identity.js - POOL v2 gateway identity for the browser extension
 *
 * Mirrors common/pool_ident.c byte for byte (checked against
 * tests/vectors/hs2-vectors.json in the harness):
 *   - key event log (KEL): inception + rotations, KERI-style pre-rotation
 *     in POOL's own fixed binary format, Ed25519-signed events
 *   - the AID is the digest of the inception event and never changes
 *   - the 32-byte POOL address is derived from the AID, so a KEL proves
 *     which address it owns with no CA, DNS, blockchain or witnesses
 *   - the KEL's current key certifies the gateway's RAM-only X25519
 *     handshake key (hscert)
 *
 * PinStore remembers, per gateway URL, the address first proven there
 * (or the one the user set) and, per AID, the highest key event seen, so
 * a gateway cannot later swap identities or roll its KEL back to a key it
 * has rotated away from.
 */

'use strict';

import { sha256, ed25519Verify, ctEqual } from './pool-crypto.js';
import { concatBytes, getBe64, putBe32, putBe64, be64, toHex } from './pool-proto.js';

export const POOL_ADDR_LEN = 32;
export const POOL_ADDR_FORMAT = 0x02;
export const POOL_ADDR_TYPE_NODE = 0x01;
export const POOL_ADDR_TYPE_EPHEMERAL = 0x02;
export const POOL_ADDR_SEC_MAX = 3;

export const POOL_KEL_BODY_LEN = 148;
export const POOL_KEL_SIG_LEN = 64;
export const POOL_KEL_EVENT_LEN = 212;
export const POOL_KEL_MAX_EVENTS = 64;
export const POOL_KEL_MAX_LEN = POOL_KEL_EVENT_LEN * POOL_KEL_MAX_EVENTS;
export const POOL_KEL_KIND_ICP = 1;
export const POOL_KEL_KIND_ROT = 2;
export const POOL_KEL_VERSION = 1;

const enc = (s) => new TextEncoder().encode(s);
const LBL_NEXT = enc('pool-v2-next');
const LBL_EVENT = enc('pool-v2-event');
const LBL_SEC = enc('pool-v2-sec');
const LBL_NODE_ID = enc('pool-v2-node-id');
const LBL_EPH_ID = enc('pool-v2-eph-id');
const LBL_KEL = enc('pool-v2-kel');
const LBL_HSCERT = enc('pool-v2-hscert');

function isZero(p, from, to) {
    let acc = 0;
    for (let i = from; i < to; i++)
        acc |= p[i];
    return acc === 0;
}

function leadingZeroBitsOk(h, bits) {
    const full = bits >> 3;
    for (let i = 0; i < full; i++)
        if (h[i]) return false;
    if (bits & 7)
        return (h[full] & ((0xff << (8 - (bits & 7))) & 0xff)) === 0;
    return true;
}

/* CRC-32 (IEEE, reflected): the address typo check, never security. */
export function crc32(p, n = p.length) {
    let c = 0xffffffff;
    for (let i = 0; i < n; i++) {
        c ^= p[i];
        for (let k = 0; k < 8; k++)
            c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
    return (c ^ 0xffffffff) >>> 0;
}

export function eventDigest(body) {
    return sha256(LBL_EVENT, body);
}

export function nextDigest(pk) {
    return sha256(LBL_NEXT, pk);
}

/* H("pool-v2-sec" || aid) has at least 16*sec leading zero bits */
export function secOk(aid, sec) {
    if (sec > POOL_ADDR_SEC_MAX)
        return false;
    if (sec === 0)
        return true;
    return leadingZeroBitsOk(sha256(LBL_SEC, aid), 16 * sec);
}

function finishAddr(a) {
    putBe32(a, 28, crc32(a, 28));
    return a;
}

export function nodeAddress(aid, sec, org, segment) {
    const a = new Uint8Array(POOL_ADDR_LEN);
    a[0] = POOL_ADDR_TYPE_NODE;
    a[1] = POOL_ADDR_FORMAT;
    a[2] = sec;
    putBe64(a, 4, org);
    putBe64(a, 12, segment);
    a.set(sha256(LBL_NODE_ID, aid).subarray(0, 8), 20);
    return finishAddr(a);
}

export function ephemeralAddress(clientKey) {
    const a = new Uint8Array(POOL_ADDR_LEN);
    a[0] = POOL_ADDR_TYPE_EPHEMERAL;
    a[1] = POOL_ADDR_FORMAT;
    a.set(sha256(LBL_EPH_ID, clientKey).subarray(0, 8), 20);
    return finishAddr(a);
}

/* Format, type, reserved and CRC checks (pool_addr_check). */
export function addrCheck(a) {
    if (!a || a.length !== POOL_ADDR_LEN)
        return false;
    if (a[1] !== POOL_ADDR_FORMAT || a[3] !== 0)
        return false;
    if (((a[28] << 24) | (a[29] << 16) | (a[30] << 8) | a[31]) >>> 0 !==
        crc32(a, 28))
        return false;
    if (a[0] === POOL_ADDR_TYPE_NODE)
        return a[2] <= POOL_ADDR_SEC_MAX;
    if (a[0] === POOL_ADDR_TYPE_EPHEMERAL)
        return a[2] === 0 && isZero(a, 4, 20);
    return false;
}

/**
 * Parse a gateway (node) address typed by a person or named by a page:
 * 64 hex digits, whitespace and ':' ignored. Throws if malformed.
 */
export function parseAddress(text) {
    if (text instanceof Uint8Array) {
        if (!addrCheck(text) || text[0] !== POOL_ADDR_TYPE_NODE)
            throw new Error('not a POOL node address');
        return new Uint8Array(text);
    }
    const s = String(text || '').replace(/[\s:]/g, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(s))
        throw new Error('a POOL address is 64 hex digits');
    const a = new Uint8Array(POOL_ADDR_LEN);
    for (let i = 0; i < POOL_ADDR_LEN; i++)
        a[i] = parseInt(s.substr(i * 2, 2), 16);
    if (!addrCheck(a))
        throw new Error('POOL address checksum does not match (typo?)');
    if (a[0] !== POOL_ADDR_TYPE_NODE)
        throw new Error('not a POOL node address');
    return a;
}

/**
 * Verify a whole key event log (pool_kel_verify). Resolves what it proves:
 *   { aid, addr, key, next, tip, sn, org, segment, sec }
 * or throws with the reason.
 */
export async function verifyKel(kel) {
    if (!kel || kel.length === 0 || kel.length % POOL_KEL_EVENT_LEN)
        throw new Error('key event log length is not whole events');
    const count = kel.length / POOL_KEL_EVENT_LEN;
    if (count > POOL_KEL_MAX_EVENTS)
        throw new Error('key event log is too long');

    const st = { aid: null, addr: null, key: null, next: null, tip: null,
                 sn: 0, org: 0n, segment: 0n, sec: 0 };
    for (let i = 0; i < count; i++) {
        const ev = kel.subarray(i * POOL_KEL_EVENT_LEN,
                                (i + 1) * POOL_KEL_EVENT_LEN);
        if (ev[1] !== POOL_KEL_VERSION || ev[3] !== 0 || !isZero(ev, 140, 148))
            throw new Error('event ' + i + ' is malformed');
        if (getBe64(ev, 4) !== BigInt(i))
            throw new Error('event ' + i + ' has the wrong sequence number');
        if (i === 0) {
            if (ev[0] !== POOL_KEL_KIND_ICP || ev[2] > POOL_ADDR_SEC_MAX ||
                !isZero(ev, 12, 44))
                throw new Error('event 0 is not an inception event');
        } else {
            if (ev[0] !== POOL_KEL_KIND_ROT || ev[2] !== 0 ||
                !isZero(ev, 108, 140))
                throw new Error('event ' + i + ' is not a rotation event');
            if (!ctEqual(ev.subarray(12, 44), st.tip))
                throw new Error('event ' + i + ' is not chained to the event before it');
            if (!ctEqual(nextDigest(ev.subarray(44, 76)), st.next))
                throw new Error('event ' + i + ' key was not pre-committed');
        }
        const body = ev.subarray(0, POOL_KEL_BODY_LEN);
        const ok = await ed25519Verify(ev.subarray(44, 76),
                                       ev.subarray(POOL_KEL_BODY_LEN),
                                       concatBytes(LBL_KEL, body));
        if (!ok)
            throw new Error('event ' + i + ' signature is invalid');
        const d = eventDigest(body);
        if (i === 0) {
            st.aid = d;
            st.sec = ev[2];
            st.org = getBe64(ev, 108);
            st.segment = getBe64(ev, 116);
        }
        st.tip = d;
        st.key = ev.slice(44, 76);
        st.next = ev.slice(76, 108);
        st.sn = i;
    }
    if (!secOk(st.aid, st.sec))
        throw new Error('identifier does not meet its sec level');
    st.addr = nodeAddress(st.aid, st.sec, st.org, st.segment);
    return st;
}

/* "pool-v2-hscert" || AID || sn (u64) || X25519 handshake public key */
export function hscertMsg(aid, sn, hsPub) {
    return concatBytes(LBL_HSCERT, aid, be64(sn), hsPub);
}

/* The KEL's current key signed hsPub, for the KEL's current event. */
export async function verifyHscert(st, sn, hsPub, sig) {
    if (BigInt(sn) !== BigInt(st.sn))
        return false;
    return ed25519Verify(st.key, sig, hscertMsg(st.aid, st.sn, hsPub));
}

/* ---- Pins: trust on first use, rollback floors ----
 *
 * backend: { get(key) -> Promise<object>, set(key, object) -> Promise }
 * (chrome.storage.local in the service worker, a Map in tests).
 */

export const PIN_KEY = 'poolPins';        /* gateway URL -> { addr, user } */
export const FLOOR_KEY = 'poolKelFloors'; /* AID hex -> highest sn seen */
const MAX_TOFU_PINS = 256;
const MAX_FLOORS = 1024;

export class PinStore {
    constructor(backend) {
        if (!backend || typeof backend.get !== 'function' ||
            typeof backend.set !== 'function')
            throw new Error('PinStore needs a storage backend');
        this.backend = backend;
        this._lock = Promise.resolve();
    }

    _locked(fn) {
        const run = this._lock.then(fn, fn);
        this._lock = run.catch(() => {});
        return run;
    }

    async _get(key) {
        const v = await this.backend.get(key);
        return v && typeof v === 'object' ? { ...v } : {};
    }

    async pinFor(gateway) {
        const pins = await this._get(PIN_KEY);
        return pins[gateway] || null;
    }

    /* The user names the address a gateway must prove. */
    setPin(gateway, addr) {
        const hex = toHex(parseAddress(addr));
        return this._locked(async () => {
            const pins = await this._get(PIN_KEY);
            pins[gateway] = { addr: hex, user: true };
            await this.backend.set(PIN_KEY, pins);
            return hex;
        });
    }

    forget(gateway) {
        return this._locked(async () => {
            const pins = await this._get(PIN_KEY);
            delete pins[gateway];
            await this.backend.set(PIN_KEY, pins);
        });
    }

    /**
     * Before any puzzle work: may this verified identity serve gateway?
     * peer = { addr, aid, sn }; opts.expectAddr (page-named address) can
     * only narrow what is accepted, never replace a pin.
     */
    async check(gateway, peer, opts = {}) {
        const addrHex = toHex(peer.addr);
        if (opts.expectAddr && !ctEqual(opts.expectAddr, peer.addr))
            throw new Error('gateway proved POOL address ' + addrHex +
                            ', not the expected ' + toHex(opts.expectAddr));
        const pin = await this.pinFor(gateway);
        if (pin && pin.addr !== addrHex)
            throw new Error('gateway proved POOL address ' + addrHex +
                            ', but ' + gateway + ' is pinned to ' + pin.addr +
                            (pin.user ? ' (set by you)' : ' (first use)') +
                            '; forget the pin only if the gateway really changed identity');
        const floors = await this._get(FLOOR_KEY);
        const seen = floors[toHex(peer.aid)];
        if (typeof seen === 'number' && peer.sn < seen)
            throw new Error('gateway showed key event ' + peer.sn +
                            ' but key event ' + seen +
                            ' was seen before: stale key event log refused');
        return { pinned: !!pin, user: !!(pin && pin.user) };
    }

    /* After a completed handshake: pin on first use, raise the floor. */
    record(gateway, peer) {
        return this._locked(async () => {
            const addrHex = toHex(peer.addr);
            const aidHex = toHex(peer.aid);
            const pins = await this._get(PIN_KEY);
            let firstUse = false;
            if (!pins[gateway]) {
                const tofu = Object.keys(pins).filter((k) => !pins[k].user);
                while (tofu.length >= MAX_TOFU_PINS)
                    delete pins[tofu.shift()];
                pins[gateway] = { addr: addrHex, user: false };
                firstUse = true;
                await this.backend.set(PIN_KEY, pins);
            }
            const floors = await this._get(FLOOR_KEY);
            if (!(typeof floors[aidHex] === 'number' && floors[aidHex] >= peer.sn)) {
                delete floors[aidHex];
                const keys = Object.keys(floors);
                while (keys.length >= MAX_FLOORS)
                    delete floors[keys.shift()];
                floors[aidHex] = peer.sn;
                await this.backend.set(FLOOR_KEY, floors);
            }
            return { firstUse };
        });
    }
}
