/*
 * pool-proto.js - POOL Protocol definitions for the browser extension
 *
 * Mirrors common/pool_proto.h and linux/pool.h exactly.
 * All multi-byte fields are big-endian (network order).
 *
 * POOL (Protected Orchestrated Overlay Link) v1
 * This module has no dependencies and runs in any JS environment
 * (service worker, page, Node for tests).
 */

'use strict';

/* ---- Protocol Constants ---- */

export const POOL_VERSION = 1;
export const POOL_KEY_SIZE = 32;
export const POOL_NONCE_SIZE = 12;
export const POOL_TAG_SIZE = 16;
export const POOL_HMAC_SIZE = 32;
export const POOL_SESSION_ID_SIZE = 16;
export const POOL_ADDR_SIZE = 32;
export const POOL_HEADER_SIZE = 80;
export const POOL_MAX_PAYLOAD = 65535;
export const POOL_DEFAULT_MTU = 1400;
export const POOL_MIN_MTU = 512;
export const POOL_HEARTBEAT_SEC = 5;
export const POOL_REKEY_PACKETS = 1 << 28;
export const POOL_REKEY_SEC = 3600;
export const POOL_MAX_CHANNELS = 256;
export const POOL_LISTEN_PORT = 9253;
export const POOL_PUZZLE_DIFFICULTY = 8;
export const POOL_MAX_FRAGS = 256;
export const POOL_FRAG_TIMEOUT_MS = 5000;
export const POOL_IP_PROTO = 253;

/* ---- Packet Types (4 bits) ---- */

export const POOL_PKT_INIT = 0x0;
export const POOL_PKT_CHALLENGE = 0x1;
export const POOL_PKT_RESPONSE = 0x2;
export const POOL_PKT_DATA = 0x3;
export const POOL_PKT_ACK = 0x4;
export const POOL_PKT_HEARTBEAT = 0x5;
export const POOL_PKT_REKEY = 0x6;
export const POOL_PKT_CLOSE = 0x7;
export const POOL_PKT_CONFIG = 0x8;
export const POOL_PKT_ROLLBACK = 0x9;
export const POOL_PKT_DISCOVER = 0xa;
export const POOL_PKT_JOURNAL = 0xb;
export const POOL_PKT_INTEGRITY = 0xc;

/* ---- Flags (16 bits) ---- */

export const POOL_FLAG_ENCRYPTED = 1 << 0;
export const POOL_FLAG_COMPRESSED = 1 << 1;
export const POOL_FLAG_PRIORITY = 1 << 2;
export const POOL_FLAG_FRAGMENT = 1 << 3;
export const POOL_FLAG_LAST_FRAG = 1 << 4;
export const POOL_FLAG_REQUIRE_ACK = 1 << 5;
export const POOL_FLAG_TELEMETRY = 1 << 6;
export const POOL_FLAG_ROLLBACK_RDY = 1 << 7;
export const POOL_FLAG_CONFIG_LOCK = 1 << 8;
export const POOL_FLAG_JOURNAL_SYNC = 1 << 9;

/* ---- Session States ---- */

export const POOL_STATE_IDLE = 0;
export const POOL_STATE_INIT_SENT = 1;
export const POOL_STATE_CHALLENGED = 2;
export const POOL_STATE_ESTABLISHED = 3;
export const POOL_STATE_REKEYING = 4;
export const POOL_STATE_CLOSING = 5;

/* ---- Error Codes ---- */

export const POOL_ERR_NONE = 0x00;
export const POOL_ERR_AUTH_FAIL = 0x01;
export const POOL_ERR_PROTOCOL = 0x03;
export const POOL_ERR_TIMEOUT = 0x04;

/* ---- Payload sizes (packed structs) ---- */

export const POOL_INIT_PAYLOAD_SIZE = POOL_KEY_SIZE + POOL_ADDR_SIZE;          /* 64 */
export const POOL_CHALLENGE_PAYLOAD_SIZE = POOL_KEY_SIZE + 32 + 2 + POOL_ADDR_SIZE; /* 98 */
export const POOL_RESPONSE_PAYLOAD_SIZE = 32 + POOL_HMAC_SIZE;                 /* 64 */
export const POOL_FRAG_HEADER_SIZE = 8;

/* Telemetry struct (packed, 48 bytes): matches linux/pool.h */
export const POOL_TELEMETRY_SIZE =
    8 + 8 + 4 + 4 + 2 + 2 + 8 + 4 + 4 + 4 + 8;

const textEncoder = new TextEncoder();

/* ---- Reader/Writer (big-endian) ---- */

class Reader {
    constructor(buf) {
        this.buf = buf;
        this.off = 0;
    }
    u8() {
        if (this.off + 1 > this.buf.length)
            throw new RangeError('read past end');
        return this.buf[this.off++];
    }
    u16() {
        if (this.off + 2 > this.buf.length)
            throw new RangeError('read past end');
        const v = (this.buf[this.off] << 8) | this.buf[this.off + 1];
        this.off += 2;
        return v;
    }
    u32() {
        if (this.off + 4 > this.buf.length)
            throw new RangeError('read past end');
        const v = ((this.buf[this.off] << 24) |
                   (this.buf[this.off + 1] << 16) |
                   (this.buf[this.off + 2] << 8) |
                   this.buf[this.off + 3]) >>> 0;
        this.off += 4;
        return v;
    }
    u64() {
        if (this.off + 8 > this.buf.length)
            throw new RangeError('read past end');
        const hi = this.u32();
        const lo = this.u32();
        return hi * 0x100000000 + lo;
    }
    bytes(n) {
        if (this.off + n > this.buf.length)
            throw new RangeError('read past end');
        const v = this.buf.subarray(this.off, this.off + n);
        this.off += n;
        return v;
    }
}

class Writer {
    constructor() {
        this.parts = [];
        this.len = 0;
    }
    u8(v) {
        this.parts.push(new Uint8Array([v & 0xff]));
        this.len += 1;
        return this;
    }
    u16(v) {
        this.parts.push(new Uint8Array([(v >> 8) & 0xff, v & 0xff]));
        this.len += 2;
        return this;
    }
    u32(v) {
        this.parts.push(new Uint8Array([
            (v >>> 24) & 0xff, (v >>> 16) & 0xff,
            (v >>> 8) & 0xff, v & 0xff
        ]));
        this.len += 4;
        return this;
    }
    u64(v) {
        const hi = Math.floor(v / 0x100000000);
        const lo = v % 0x100000000;
        return this.u32(hi).u32(lo);
    }
    bytes(b) {
        const copy = new Uint8Array(b);
        this.parts.push(copy);
        this.len += copy.length;
        return this;
    }
    build() {
        const out = new Uint8Array(this.len);
        let off = 0;
        for (const p of this.parts) {
            out.set(p, off);
            off += p.length;
        }
        return out;
    }
}

/* ---- Packet header (80 bytes, packed) ----
 *
 * struct pool_header {
 *     u8  ver_type;    // upper 4 = version, lower 4 = type
 *     u8  reserved0;
 *     u16 flags;       // big-endian
 *     u64 seq;
 *     u64 ack;
 *     u8  session_id[16];
 *     u64 timestamp;   // nanoseconds
 *     u16 payload_len;
 *     u8  channel;
 *     u8  reserved1;
 *     u8  hmac[32];
 * };
 */

export function makeVerType(version, type) {
    return ((version << 4) | (type & 0x0f)) & 0xff;
}

export function pktVersion(verType) {
    return (verType >> 4) & 0x0f;
}

export function pktType(verType) {
    return verType & 0x0f;
}

/**
 * Serialize a pool_header. hmac may be null (zeros).
 * Returns an 80-byte Uint8Array.
 */
export function encodeHeader(h) {
    const w = new Writer();
    w.u8(makeVerType(h.version, h.type));
    w.u8(0); /* reserved0 */
    w.u16(h.flags >>> 0);
    w.u64(h.seq || 0);
    w.u64(h.ack || 0);
    w.bytes(h.session_id && h.session_id.length ? h.session_id :
            new Uint8Array(POOL_SESSION_ID_SIZE));
    w.u64(h.timestamp || 0);
    w.u16(h.payload_len >>> 0);
    w.u8(h.channel & 0xff);
    w.u8(0); /* reserved1 */
    w.bytes(h.hmac && h.hmac.length === POOL_HMAC_SIZE ? h.hmac :
            new Uint8Array(POOL_HMAC_SIZE));
    if (w.len !== POOL_HEADER_SIZE)
        throw new Error('header size mismatch: ' + w.len);
    return w.build();
}

/**
 * Parse an 80-byte pool_header.
 * Returns { verType, version, type, flags, seq, ack, session_id,
 *           timestamp, payload_len, channel, hmac }.
 */
export function decodeHeader(buf) {
    if (buf.length < POOL_HEADER_SIZE)
        throw new Error('short header: ' + buf.length);
    const r = new Reader(buf);
    const verType = r.u8();
    const hdr = {
        verType,
        version: pktVersion(verType),
        type: pktType(verType),
        reserved0: r.u8(),
        flags: r.u16(),
        seq: r.u64(),
        ack: r.u64(),
        session_id: r.bytes(POOL_SESSION_ID_SIZE),
        timestamp: r.u64(),
        payload_len: r.u16(),
        channel: r.u8(),
        reserved1: r.u8(),
        hmac: r.bytes(POOL_HMAC_SIZE),
    };
    return hdr;
}

/* ---- Handshake payloads ---- */

/**
 * struct pool_init_payload { u8 client_pubkey[32]; u8 client_addr[32]; }
 */
export function encodeInitPayload(clientPubkey, clientAddr) {
    if (clientPubkey.length !== POOL_KEY_SIZE)
        throw new Error('bad pubkey size');
    const w = new Writer();
    w.bytes(clientPubkey);
    w.bytes(clientAddr && clientAddr.length ? clientAddr :
            new Uint8Array(POOL_ADDR_SIZE));
    const out = w.build();
    if (out.length !== POOL_INIT_PAYLOAD_SIZE)
        throw new Error('init size mismatch: ' + out.length);
    return out;
}

export function decodeInitPayload(buf) {
    if (buf.length < POOL_INIT_PAYLOAD_SIZE)
        throw new Error('short INIT payload');
    const r = new Reader(buf);
    return {
        client_pubkey: r.bytes(POOL_KEY_SIZE),
        client_addr: r.bytes(POOL_ADDR_SIZE),
    };
}

/**
 * struct pool_challenge_payload {
 *     u8  server_pubkey[32];
 *     u8  puzzle_seed[32];
 *     u16 puzzle_difficulty;
 *     u8  server_addr[32];
 * }
 */
export function encodeChallengePayload(serverPubkey, puzzleSeed,
                                       difficulty, serverAddr) {
    const w = new Writer();
    w.bytes(serverPubkey);
    w.bytes(puzzleSeed);
    w.u16(difficulty >>> 0);
    w.bytes(serverAddr && serverAddr.length ? serverAddr :
            new Uint8Array(POOL_ADDR_SIZE));
    const out = w.build();
    if (out.length !== POOL_CHALLENGE_PAYLOAD_SIZE)
        throw new Error('challenge size mismatch');
    return out;
}

export function decodeChallengePayload(buf) {
    if (buf.length < POOL_CHALLENGE_PAYLOAD_SIZE)
        throw new Error('short CHALLENGE payload');
    const r = new Reader(buf);
    return {
        server_pubkey: r.bytes(POOL_KEY_SIZE),
        puzzle_seed: r.bytes(32),
        puzzle_difficulty: r.u16(),
        server_addr: r.bytes(POOL_ADDR_SIZE),
    };
}

/**
 * struct pool_response_payload {
 *     u8 puzzle_solution[32];
 *     u8 proof[32];   // HMAC(shared_secret, session_id)
 * }
 */
export function encodeResponsePayload(puzzleSolution, proof) {
    if (puzzleSolution.length !== 32 || proof.length !== POOL_HMAC_SIZE)
        throw new Error('bad response payload sizes');
    const w = new Writer();
    w.bytes(puzzleSolution);
    w.bytes(proof);
    return w.build();
}

export function decodeResponsePayload(buf) {
    if (buf.length < POOL_RESPONSE_PAYLOAD_SIZE)
        throw new Error('short RESPONSE payload');
    const r = new Reader(buf);
    return {
        puzzle_solution: r.bytes(32),
        proof: r.bytes(POOL_HMAC_SIZE),
    };
}

/* ---- Fragment header (8 bytes, prefixed to fragmented DATA) ----
 * struct pool_frag_header { u32 msg_id; u16 frag_offset; u16 total_len; }
 */

export function encodeFragHeader(msgId, fragOffset, totalLen) {
    const w = new Writer();
    w.u32(msgId >>> 0);
    w.u16(fragOffset >>> 0);
    w.u16(totalLen >>> 0);
    return w.build();
}

export function decodeFragHeader(buf) {
    if (buf.length < POOL_FRAG_HEADER_SIZE)
        throw new Error('short frag header');
    const r = new Reader(buf);
    return {
        msg_id: r.u32(),
        frag_offset: r.u16(),
        total_len: r.u16(),
    };
}

/* ---- Telemetry (HEARTBEAT payload) ----
 * struct pool_telemetry {
 *     u64 rtt_ns; u64 jitter_ns; u32 loss_rate_ppm; u32 throughput_bps;
 *     u16 mtu_current; u16 queue_depth; u64 uptime_ns; u32 rekey_count;
 *     u32 config_version; u32 state_digest; u64 journal_head;
 * }
 */

export function encodeTelemetry(t) {
    const w = new Writer();
    w.u64(t.rtt_ns || 0);
    w.u64(t.jitter_ns || 0);
    w.u32(t.loss_rate_ppm || 0);
    w.u32(t.throughput_bps || 0);
    w.u16(t.mtu_current || POOL_DEFAULT_MTU);
    w.u16(t.queue_depth || 0);
    w.u64(t.uptime_ns || 0);
    w.u32(t.rekey_count || 0);
    w.u32(t.config_version || 0);
    w.u32(t.state_digest || 0);
    w.u64(t.journal_head || 0);
    const out = w.build();
    if (out.length !== POOL_TELEMETRY_SIZE)
        throw new Error('telemetry size mismatch: ' + out.length);
    return out;
}

export function decodeTelemetry(buf) {
    if (buf.length < POOL_TELEMETRY_SIZE)
        throw new Error('short telemetry');
    const r = new Reader(buf);
    return {
        rtt_ns: r.u64(),
        jitter_ns: r.u64(),
        loss_rate_ppm: r.u32(),
        throughput_bps: r.u32(),
        mtu_current: r.u16(),
        queue_depth: r.u16(),
        uptime_ns: r.u64(),
        rekey_count: r.u32(),
        config_version: r.u32(),
        state_digest: r.u32(),
        journal_head: r.u64(),
    };
}

/* ---- State machine (mirrors common/pool_state.c) ---- */

export function stateValidPkt(state, pktType) {
    switch (state) {
    case POOL_STATE_IDLE:
        return pktType === POOL_PKT_INIT;
    case POOL_STATE_INIT_SENT:
        return pktType === POOL_PKT_CHALLENGE;
    case POOL_STATE_CHALLENGED:
        return pktType === POOL_PKT_RESPONSE || pktType === POOL_PKT_ACK;
    case POOL_STATE_ESTABLISHED:
        return pktType === POOL_PKT_DATA ||
               pktType === POOL_PKT_ACK ||
               pktType === POOL_PKT_HEARTBEAT ||
               pktType === POOL_PKT_REKEY ||
               pktType === POOL_PKT_CLOSE ||
               pktType === POOL_PKT_CONFIG ||
               pktType === POOL_PKT_ROLLBACK ||
               pktType === POOL_PKT_DISCOVER ||
               pktType === POOL_PKT_JOURNAL ||
               pktType === POOL_PKT_INTEGRITY;
    case POOL_STATE_REKEYING:
        return pktType === POOL_PKT_REKEY ||
               pktType === POOL_PKT_ACK ||
               pktType === POOL_PKT_CLOSE;
    case POOL_STATE_CLOSING:
        return pktType === POOL_PKT_CLOSE || pktType === POOL_PKT_ACK;
    default:
        return false;
    }
}

export function stateTransition(state, pktType) {
    switch (state) {
    case POOL_STATE_IDLE:
        if (pktType === POOL_PKT_INIT)
            return POOL_STATE_INIT_SENT;
        break;
    case POOL_STATE_INIT_SENT:
        if (pktType === POOL_PKT_CHALLENGE)
            return POOL_STATE_CHALLENGED;
        break;
    case POOL_STATE_CHALLENGED:
        if (pktType === POOL_PKT_RESPONSE || pktType === POOL_PKT_ACK)
            return POOL_STATE_ESTABLISHED;
        break;
    case POOL_STATE_ESTABLISHED:
        if (pktType === POOL_PKT_REKEY)
            return POOL_STATE_REKEYING;
        if (pktType === POOL_PKT_CLOSE)
            return POOL_STATE_CLOSING;
        return POOL_STATE_ESTABLISHED;
    case POOL_STATE_REKEYING:
        if (pktType === POOL_PKT_ACK)
            return POOL_STATE_ESTABLISHED;
        if (pktType === POOL_PKT_CLOSE)
            return POOL_STATE_CLOSING;
        break;
    case POOL_STATE_CLOSING:
        break;
    }
    return state;
}

/* ---- Utility ---- */

export function toHex(buf) {
    return Array.prototype.map.call(buf,
        b => b.toString(16).padStart(2, '0')).join('');
}

export function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrays) {
        out.set(a, off);
        off += a.length;
    }
    return out;
}

export function bytesEqual(a, b) {
    if (a === b) return true;
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
        if (a[i] !== b[i]) return false;
    }
    return true;
}

export { textEncoder };
