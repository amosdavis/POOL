/*
 * pool-proto.js - POOL Protocol definitions for the browser extension
 *
 * Mirrors common/pool_proto.h and linux/pool.h exactly.
 * All multi-byte fields are big-endian (network order).
 *
 * POOL (Protected Orchestrated Overlay Link) protocol version 2.
 * Handshake payloads mirror common/pool_hs2.h byte for byte.
 * This module has no dependencies and runs in any JS environment
 * (service worker, page, Node for tests).
 */

'use strict';

/* ---- Protocol Constants ---- */

export const POOL_VERSION = 4;       /* the only version spoken: v2 handshake + receive credit (spec 14) */
export const POOL_VERSION_PQC = 3;   /* reserved (hybrid PQ), not built */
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
export const POOL_PUZZLE_DIFFICULTY = 16;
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
/* Handshake refusals (linux/pool.h): CLOSE with a 1-byte code. The CLOSE is
 * not authenticated, so it is a reason, never proof. */
export const POOL_ERR_OVERLOAD = 0x09;
export const POOL_ERR_VERSION_MISMATCH = 0x0a;

export const POOL_FRAG_HEADER_SIZE = 8;

/* ---- Protocol version 2 handshake (common/pool_hs2.h) ---- */

export const POOL_HS2_DIFF_MIN = 16;        /* spec 13.8 (P11) */
export const POOL_HS2_DIFF_MAX = 24;
export const POOL_HS2_EPOCH_SEC = 300;      /* spec 13.2 (P02) */
export const POOL_HS2_EPOCHS_KEPT = 3;
export const POOL_HS2_TS_WINDOW_SEC = 30;   /* spec 13.8 (P10) */
export const POOL_HS2_INIT_MIN = 224;
export const POOL_HS2_INIT_FIRST = 1200;    /* first INIT: fetches 980 KEL bytes */
export const POOL_HS2_CHAL_FIXED = 220;
export const POOL_HS2_RESP_BASE = 152;
export const POOL_HS2_ACK_LEN = 64;
export const POOL_HS2_SEALED_LEN = 48;

/* Telemetry struct (packed, 56 bytes): matches linux/pool.h */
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
    /* exact 64-bit value as a BigInt (wall-clock ns, nonces) */
    u64n() {
        if (this.off + 8 > this.buf.length)
            throw new RangeError('read past end');
        const v = getBe64(this.buf, this.off);
        this.off += 8;
        return v;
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
        if (typeof v === 'bigint') {
            const b = new Uint8Array(8);
            putBe64(b, 0, v);
            return this.bytes(b);
        }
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
        seq_n: r.u64n(),
        ack_n: r.u64n(),
        session_id: r.bytes(POOL_SESSION_ID_SIZE),
        timestamp_n: r.u64n(),
        payload_len: r.u16(),
        channel: r.u8(),
        reserved1: r.u8(),
        hmac: r.bytes(POOL_HMAC_SIZE),
    };
    /* Number views for display; the kernel's seq starts at a random
     * 64-bit value, so protocol code uses the exact *_n BigInt fields */
    hdr.seq = Number(hdr.seq_n);
    hdr.ack = Number(hdr.ack_n);
    hdr.timestamp = Number(hdr.timestamp_n);
    return hdr;
}

/* ---- Big-endian field helpers (exact, BigInt for 64-bit) ---- */

export function putBe16(p, off, v) {
    p[off] = (v >>> 8) & 0xff;
    p[off + 1] = v & 0xff;
}

export function putBe32(p, off, v) {
    p[off] = (v >>> 24) & 0xff;
    p[off + 1] = (v >>> 16) & 0xff;
    p[off + 2] = (v >>> 8) & 0xff;
    p[off + 3] = v & 0xff;
}

export function putBe64(p, off, v) {
    let x = BigInt.asUintN(64, BigInt(v));
    for (let i = 7; i >= 0; i--) {
        p[off + i] = Number(x & 0xffn);
        x >>= 8n;
    }
}

export function getBe16(p, off) {
    return (p[off] << 8) | p[off + 1];
}

export function getBe32(p, off) {
    return ((p[off] << 24) | (p[off + 1] << 16) |
            (p[off + 2] << 8) | p[off + 3]) >>> 0;
}

export function getBe64(p, off) {
    let v = 0n;
    for (let i = 0; i < 8; i++)
        v = (v << 8n) | BigInt(p[off + i]);
    return v;
}

export function be16(v) { const b = new Uint8Array(2); putBe16(b, 0, v); return b; }
export function be32(v) { const b = new Uint8Array(4); putBe32(b, 0, v); return b; }
export function be64(v) { const b = new Uint8Array(8); putBe64(b, 0, v); return b; }

function isZero(p, from, to) {
    let acc = 0;
    for (let i = from; i < to; i++)
        acc |= p[i];
    return acc === 0;
}

/* ---- Protocol version 2 handshake payloads (common/pool_hs2.c) ----
 *
 * INIT (>= 224 bytes, client pads it to fetch larger KEL chunks):
 *   [0..31] E_c  [32..63] C  [64..95] addr_C  [96..99] kel_offset
 *   [100..] zero (reserved and padding)
 * CHALLENGE (220 + chunk, never longer than its INIT):
 *   [0..31] S  [32..63] addr_S  [64..71] cert_sn  [72..135] cert_sig
 *   [136..137] difficulty  [138..139] zero  [140..143] epoch
 *   [144..159] client_ip  [160..207] sealed(seed)  [208..211] kel_total
 *   [212..215] kel_offset  [216..217] chunk_len  [218..219] zero  [220..] chunk
 * RESPONSE (152 bytes for ephemeral clients such as this extension):
 *   [0..31] E_c  [32..63] C  [64..95] addr_C  [96..103] ts  [104..107] epoch
 *   [108..109] difficulty  [110..111] zero  [112..119] nonce  [120..151] proof
 * ACK (64 bytes): E_s || confirm; the header carries the new session id.
 */

export function encodeInitV2(m, len) {
    if (!Number.isInteger(len) || len < POOL_HS2_INIT_MIN ||
        len > POOL_MAX_PAYLOAD)
        throw new Error('bad INIT length: ' + len);
    const p = new Uint8Array(len);
    p.set(m.e_c, 0);
    p.set(m.c, 32);
    p.set(m.addr_c, 64);
    putBe32(p, 96, m.kel_offset >>> 0);
    return p;
}

export function decodeInitV2(p) {
    if (p.length < POOL_HS2_INIT_MIN)
        throw new Error('short INIT payload');
    if (!isZero(p, 100, p.length))
        throw new Error('INIT reserved bytes and padding must be zero');
    return {
        e_c: p.slice(0, 32),
        c: p.slice(32, 64),
        addr_c: p.slice(64, 96),
        kel_offset: getBe32(p, 96),
    };
}

export function encodeChallengeV2(m) {
    const chunk = m.chunk || new Uint8Array(0);
    const p = new Uint8Array(POOL_HS2_CHAL_FIXED + chunk.length);
    p.set(m.s, 0);
    p.set(m.addr_s, 32);
    putBe64(p, 64, m.cert_sn);
    p.set(m.cert_sig, 72);
    putBe16(p, 136, m.difficulty);
    putBe32(p, 140, m.epoch >>> 0);
    p.set(m.client_ip, 144);
    p.set(m.sealed, 160);
    putBe32(p, 208, m.kel_total >>> 0);
    putBe32(p, 212, m.kel_offset >>> 0);
    putBe16(p, 216, chunk.length);
    p.set(chunk, POOL_HS2_CHAL_FIXED);
    return p;
}

export function decodeChallengeV2(p) {
    if (p.length < POOL_HS2_CHAL_FIXED)
        throw new Error('short CHALLENGE payload');
    if (p[138] || p[139] || p[218] || p[219])
        throw new Error('CHALLENGE reserved bytes must be zero');
    const m = {
        s: p.slice(0, 32),
        addr_s: p.slice(32, 64),
        cert_sn: getBe64(p, 64),
        cert_sig: p.slice(72, 136),
        difficulty: getBe16(p, 136),
        epoch: getBe32(p, 140),
        client_ip: p.slice(144, 160),
        sealed: p.slice(160, 160 + POOL_HS2_SEALED_LEN),
        kel_total: getBe32(p, 208),
        kel_offset: getBe32(p, 212),
        chunk_len: getBe16(p, 216),
    };
    if (m.chunk_len !== p.length - POOL_HS2_CHAL_FIXED)
        throw new Error('CHALLENGE chunk length mismatch');
    if (m.kel_offset + m.chunk_len > m.kel_total)
        throw new Error('CHALLENGE chunk past the end of the KEL');
    m.chunk = p.slice(POOL_HS2_CHAL_FIXED);
    return m;
}

export function encodeResponseV2(m) {
    const p = new Uint8Array(POOL_HS2_RESP_BASE);
    p.set(m.e_c, 0);
    p.set(m.c, 32);
    p.set(m.addr_c, 64);
    putBe64(p, 96, m.ts);
    putBe32(p, 104, m.epoch >>> 0);
    putBe16(p, 108, m.difficulty);
    putBe64(p, 112, m.nonce);
    p.set(m.proof, 120);
    return p;
}

/* Ephemeral-client RESPONSE only (the extension never sends node fields) */
export function decodeResponseV2(p) {
    if (p.length !== POOL_HS2_RESP_BASE)
        throw new Error('RESPONSE must be ' + POOL_HS2_RESP_BASE + ' bytes');
    if (p[110] || p[111])
        throw new Error('RESPONSE reserved bytes must be zero');
    return {
        e_c: p.slice(0, 32),
        c: p.slice(32, 64),
        addr_c: p.slice(64, 96),
        ts: getBe64(p, 96),
        epoch: getBe32(p, 104),
        difficulty: getBe16(p, 108),
        nonce: getBe64(p, 112),
        proof: p.slice(120, 152),
    };
}

export function encodeAckV2(eS, confirm) {
    const p = new Uint8Array(POOL_HS2_ACK_LEN);
    p.set(eS, 0);
    p.set(confirm, 32);
    return p;
}

export function decodeAckV2(p) {
    if (p.length !== POOL_HS2_ACK_LEN)
        throw new Error('ACK must be ' + POOL_HS2_ACK_LEN + ' bytes');
    return { e_s: p.slice(0, 32), confirm: p.slice(32, 64) };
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

/* ---- Receive credit (spec 14; mirrors common/pool_credit.c) ----
 *
 * Per channel and per direction: running totals of the DATA messages and
 * payload bytes sent, and the limits the receiver granted on them. Totals
 * are Numbers (exact below 2^53, far past any browser session); limits a
 * peer sends are 64-bit and only ever compared, so rounding cannot matter.
 */

export const POOL_CREDIT_START_MSGS = 1;      /* 14.2: one message ... */
export const POOL_CREDIT_START_BYTES = 65535; /* ... of up to 65,535 bytes, channel 0 */
export const POOL_CREDIT_FLOOR_MSGS = 1;      /* 14.3: a drained subscribed channel */
export const POOL_CREDIT_FLOOR_BYTES = 65535; /*   always allows one more such message */
export const POOL_CREDIT_MAX_ENTRIES = 64;    /* 14.4 */
export const POOL_CREDIT_ENTRY_LEN = 17;      /* u8 channel, be64 max_msgs, be64 max_bytes */

/* What this end may send, per channel; channel 0 holds the starting credit */
export function creditTxInit() {
    const tx = [];
    for (let i = 0; i < POOL_MAX_CHANNELS; i++)
        tx.push({ sent_msgs: 0, sent_bytes: 0, max_msgs: 0, max_bytes: 0 });
    tx[0].max_msgs = POOL_CREDIT_START_MSGS;
    tx[0].max_bytes = POOL_CREDIT_START_BYTES;
    return tx;
}

/* What this end has granted, per channel; channel 0 is subscribed and has
 * granted (and, by the spec, told) the starting credit */
export function creditRxInit() {
    const rx = [];
    for (let i = 0; i < POOL_MAX_CHANNELS; i++)
        rx.push({ max_msgs: 0, max_bytes: 0, got_msgs: 0, got_bytes: 0,
                  used_msgs: 0, used_bytes: 0, told_msgs: 0, told_bytes: 0,
                  subscribed: false });
    const c = rx[0];
    c.subscribed = true;
    c.max_msgs = c.told_msgs = POOL_CREDIT_START_MSGS;
    c.max_bytes = c.told_bytes = POOL_CREDIT_START_BYTES;
    return rx;
}

export function creditTxFits(c, len) {
    return c.sent_msgs + 1 <= c.max_msgs && c.sent_bytes + len <= c.max_bytes;
}

export function creditTxCharge(c, len) {
    c.sent_msgs += 1;
    c.sent_bytes += len;
}

/* Keeps the higher of each limit (14.1); true if either rose */
export function creditTxRaise(c, maxMsgs, maxBytes) {
    let raised = false;
    if (maxMsgs > c.max_msgs) { c.max_msgs = maxMsgs; raised = true; }
    if (maxBytes > c.max_bytes) { c.max_bytes = maxBytes; raised = true; }
    return raised;
}

/* Counts an arriving message; false (nothing counted) past the limits */
export function creditRxTake(c, len) {
    if (c.got_msgs + 1 > c.max_msgs || c.got_bytes + len > c.max_bytes)
        return false;
    c.got_msgs += 1;
    c.got_bytes += len;
    return true;
}

/* A counted message was delivered to the application or discarded */
export function creditRxUsed(c, len) {
    c.used_msgs += 1;
    c.used_bytes += len;
}

export function creditRxHeldMsgs(c) {
    const out = Math.max(c.max_msgs - c.used_msgs, 0);
    return c.subscribed ? Math.max(out, POOL_CREDIT_FLOOR_MSGS) : out;
}

export function creditRxHeldBytes(c) {
    const out = Math.max(c.max_bytes - c.used_bytes, 0);
    return c.subscribed ? Math.max(out, POOL_CREDIT_FLOOR_BYTES) : out;
}

/* A quarter of the share to start with, then twice what the application
 * has taken, never more than the share nor less than the floor */
export function creditRxWindow(c, shareMsgs, shareBytes) {
    const win = (used, share, floor) =>
        Math.max(Math.min(Math.max(2 * used, Math.floor(share / 4)), share), floor);
    return [win(c.used_msgs, shareMsgs, POOL_CREDIT_FLOOR_MSGS),
            win(c.used_bytes, shareBytes, POOL_CREDIT_FLOOR_BYTES)];
}

/* Raises a subscribed channel's limits toward its window, using at most
 * spare more than it holds now; never lowers a limit */
export function creditRxGrant(c, winMsgs, winBytes, spareMsgs, spareBytes) {
    if (!c.subscribed)
        return;
    let t = Math.min(Math.max(winMsgs, POOL_CREDIT_FLOOR_MSGS),
                     creditRxHeldMsgs(c) + spareMsgs);
    if (c.used_msgs + t > c.max_msgs)
        c.max_msgs = c.used_msgs + t;
    t = Math.min(Math.max(winBytes, POOL_CREDIT_FLOOR_BYTES),
                 creditRxHeldBytes(c) + spareBytes);
    if (c.used_bytes + t > c.max_bytes)
        c.max_bytes = c.used_bytes + t;
}

/* 14.4 rule 2: the limits grew by half a window since last told, or
 * everything has been delivered and the peer is near what it was told */
export function creditRxShouldTell(c, winMsgs, winBytes, drained) {
    const grewM = Math.max(c.max_msgs - c.told_msgs, 0);
    const grewB = Math.max(c.max_bytes - c.told_bytes, 0);
    if (grewM === 0 && grewB === 0)
        return false;
    if (grewM >= Math.max(Math.floor(winMsgs / 2), 1) ||
        grewB >= Math.max(Math.floor(winBytes / 2), 1))
        return true;
    return Boolean(drained) &&
        (Math.max(c.told_msgs - c.got_msgs, 0) <
             Math.max(Math.floor(winMsgs / 2), POOL_CREDIT_FLOOR_MSGS) ||
         Math.max(c.told_bytes - c.got_bytes, 0) <
             Math.max(Math.floor(winBytes / 2), POOL_CREDIT_FLOOR_BYTES));
}

/* The entry to send for channel ch; marks its limits told */
export function creditRxTell(c, ch) {
    c.told_msgs = c.max_msgs;
    c.told_bytes = c.max_bytes;
    return { channel: ch, max_msgs: c.max_msgs, max_bytes: c.max_bytes };
}

/* Credit block (14.4): be16 count, then count x (u8, be64, be64) */
export function encodeCreditBlock(entries) {
    if (entries.length > POOL_CREDIT_MAX_ENTRIES)
        throw new RangeError('more than ' + POOL_CREDIT_MAX_ENTRIES + ' credit entries');
    const out = new Uint8Array(2 + entries.length * POOL_CREDIT_ENTRY_LEN);
    putBe16(out, 0, entries.length);
    let off = 2;
    for (const e of entries) {
        out[off] = e.channel & 0xff;
        putBe64(out, off + 1, e.max_msgs);
        putBe64(out, off + 9, e.max_bytes);
        off += POOL_CREDIT_ENTRY_LEN;
    }
    return out;
}

/* Entries, or null when the block is not exactly 2 + 17 x count bytes */
export function decodeCreditBlock(buf) {
    if (buf.length < 2)
        return null;
    const n = getBe16(buf, 0);
    if (n > POOL_CREDIT_MAX_ENTRIES || buf.length !== 2 + n * POOL_CREDIT_ENTRY_LEN)
        return null;
    const out = [];
    for (let i = 0, off = 2; i < n; i++, off += POOL_CREDIT_ENTRY_LEN)
        out.push({ channel: buf[off],
                   max_msgs: Number(getBe64(buf, off + 1)),
                   max_bytes: Number(getBe64(buf, off + 9)) });
    return out;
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
        /* SESS-04: REKEYING is the window between installing new traffic keys
         * and hearing the peer's, so traffic keeps flowing on the new keys and
         * every packet an established peer may send is valid here. This must
         * match common/pool_state.c POOL_STATE_REKEYING exactly — a narrower
         * matrix here makes the bridge reject a good packet as a state
         * mismatch, which the kernel accepts. */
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
