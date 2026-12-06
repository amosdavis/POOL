/*
 * ext-test.js - Node test harness for the POOL browser extension
 *
 * Runs INSIDE Node (not the browser) to exercise the extension's
 * protocol + crypto + identity + client modules against a kernel-faithful
 * mock POOL gateway (protocol version 4: the v2 handshake, server side of
 * linux/pool_session.c, and receive credit, spec 14; written independently
 * with node:crypto) and the shared vectors in tests/vectors/hs2-vectors.json.
 *
 * Output: JSON result on stdout; human-readable progress on stderr.
 * Exit code 0 = all scenarios passed.
 *
 * Usage:
 *   node tests/extension-test-harness.mjs <scenario-name>
 *   node tests/extension-test-harness.mjs all
 */

'use strict';

import net from 'node:net';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, '..');

const log = (...a) => process.stderr.write(a.join(' ') + '\n');

/* ---- load extension modules ---- */

const proto = await import(pathToFileURL(
    path.join(REPO, 'extension/src/pool-proto.js')));
const cryptoMod = await import(pathToFileURL(
    path.join(REPO, 'extension/src/pool-crypto.js')));
const clientMod = await import(pathToFileURL(
    path.join(REPO, 'extension/src/pool-client.js')));
const proxyMod = await import(pathToFileURL(
    path.join(REPO, 'extension/src/proxy.js')));
const identMod = await import(pathToFileURL(
    path.join(REPO, 'extension/src/pool-identity.js')));
const hs2Mod = await import(pathToFileURL(
    path.join(REPO, 'extension/src/pool-hs2.js')));

const P = proto;
const C = cryptoMod;
const I = identMod;
const H2 = hs2Mod;

/* Minimal RFC6455 server/client frames over a raw socket (test-only). */
class RawWsClient {
    constructor(sock, { isServer = false } = {}) {
        this.sock = sock;
        this.isServer = isServer;
        this.upgraded = !isServer;
        this.rx = [];
        this.waiters = [];
        this.buf = Buffer.alloc(0);
        this.closed = false;
        this.sock.on('data', (d) => this._onData(d));
        this.sock.on('close', () => {
            this.closed = true;
            this._flushWaiters(new Error('socket closed'));
        });
        this.sock.on('error', (e) => {
            this.closed = true;
            this._flushWaiters(e);
        });
    }

    _handleHttpUpgrade() {
        const marker = this.buf.indexOf('\r\n\r\n');
        if (marker === -1)
            return false;
        const head = this.buf.subarray(0, marker).toString('utf8');
        this.buf = this.buf.subarray(marker + 4);
        const m = /^sec-websocket-key:\s*(.+)$/im.exec(head);
        if (!m) {
            this.sock.end('HTTP/1.1 400 Bad Request\r\n\r\n');
            this.closed = true;
            return false;
        }
        const accept = crypto
            .createHash('sha1')
            .update(m[1].trim() + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
            .digest('base64');
        this.sock.write(
            'HTTP/1.1 101 Switching Protocols\r\n' +
            'Upgrade: websocket\r\n' +
            'Connection: Upgrade\r\n' +
            `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
        );
        this.upgraded = true;
        return true;
    }

    _onData(d) {
        this.buf = Buffer.concat([this.buf, d]);
        if (!this.upgraded) {
            if (!this._handleHttpUpgrade())
                return;
        }
        for (;;) {
            const m = this._parseFrame();
            if (!m) break;
            if (m.opcode === 0x9) { /* ping -> pong */
                this._sendFrame(0xA, m.payload);
                continue;
            }
            if (m.opcode === 0x8) { /* close */
                this.closed = true;
                this._flushWaiters(new Error('ws close'));
                return;
            }
            const f = m.opcode === 1
                ? Buffer.from(m.payload.toString(), 'utf8')
                : Buffer.from(m.payload);
            if (this.waiters.length)
                this.waiters.shift().resolve(f);
            else
                this.rx.push(f);
        }
    }

    _parseFrame() {
        if (this.buf.length < 2) return null;
        const b0 = this.buf[0], b1 = this.buf[1];
        const masked = (b1 & 0x80) !== 0;
        const len = b1 & 0x7f;
        let off = 2;
        let payloadLen = len;
        if (len === 126) {
            if (this.buf.length < 4) return null;
            payloadLen = this.buf.readUInt16BE(2);
            off = 4;
        } else if (len === 127) {
            if (this.buf.length < 10) return null;
            payloadLen = Number(this.buf.readBigUInt64BE(2));
            off = 10;
        }
        if (this.buf.length < off + payloadLen + (masked ? 4 : 0))
            return null;
        let payload = this.buf.subarray(off + (masked ? 4 : 0),
                                        off + (masked ? 4 : 0) + payloadLen);
        if (masked) {
            const mask = this.buf.subarray(off, off + 4);
            const un = Buffer.allocUnsafe(payload.length);
            for (let i = 0; i < payload.length; i++)
                un[i] = payload[i] ^ mask[i % 4];
            payload = un;
        }
        const frame = { opcode: b0 & 0x0f, payload };
        this.buf = this.buf.subarray(off + (masked ? 4 : 0) + payloadLen);
        return frame;
    }

    _sendFrame(opcode, payload) {
        if (this.closed || this.sock.destroyed)
            return;
        const len = payload.length;
        const maskBit = this.isServer ? 0 : 0x80;
        let header;
        if (len < 126) {
            header = Buffer.alloc(2);
            header[1] = maskBit | len;
        } else if (len < 65536) {
            header = Buffer.alloc(4);
            header[1] = maskBit | 126;
            header.writeUInt16BE(len, 2);
        } else {
            header = Buffer.alloc(10);
            header[1] = maskBit | 127;
            header.writeBigUInt64BE(BigInt(len), 2);
        }
        header[0] = 0x80 | opcode;
        if (this.isServer) {
            this.sock.write(Buffer.concat([header, payload]));
            return;
        }
        const mask = crypto.randomBytes(4);
        const masked = Buffer.allocUnsafe(payload.length);
        for (let i = 0; i < payload.length; i++)
            masked[i] = payload[i] ^ mask[i % 4];
        this.sock.write(Buffer.concat([header, mask, masked]));
    }

    sendBinary(data) {
        this._sendFrame(0x2, data);
    }

    nextMessage(timeoutMs = 5000) {
        if (this.rx.length)
            return Promise.resolve(this.rx.shift());
        if (this.closed)
            return Promise.reject(new Error('socket closed'));
        return new Promise((resolve, reject) => {
            const entry = {
                resolve: (msg) => { clearTimeout(t); resolve(msg); },
                reject: (err) => { clearTimeout(t); reject(err); },
            };
            const t = setTimeout(() => {
                const i = this.waiters.indexOf(entry);
                if (i >= 0) this.waiters.splice(i, 1);
                reject(new Error('ws message timeout'));
            }, timeoutMs);
            this.waiters.push(entry);
        });
    }

    _flushWaiters(err) {
        for (const w of this.waiters)
            w.reject(err);
        this.waiters = [];
    }

    close() {
        if (this.closed) return;
        this.closed = true;
        try { this._sendFrame(0x8, Buffer.alloc(0)); } catch (_) {}
        try { this.sock.destroy(); } catch (_) {}
    }
}

/*
 * A WHATWG-shaped WebSocket over RawWsClient, installed as the global when the
 * runtime has none of its own.
 *
 * extension/src/gateway.js reads `new WebSocket(url)` off the global. Firefox
 * and Node >= 21 provide it; Node 20.3-20.18 does not (undici is not reachable
 * from a plain script there either). Without a global, PoolClient throws
 * "WebSocket is not defined" and all 23 scenarios that drive a real client fail
 * before the protocol is exercised at all — which is most of what this harness
 * is for. CI pins node 22, so the gap is invisible there and was easy to miss.
 *
 * Only the surface gateway.js uses is implemented: binaryType, onopen,
 * onclose, onerror, onmessage, close(). Frames reuse RawWsClient, so the
 * masking, 7/16/64-bit lengths and ping/pong are the same code paths the
 * mock gateway already runs, not a second implementation.
 */
class NodeWebSocket {
    constructor(url) {
        this.url = url;
        this.binaryType = 'blob';
        this.readyState = NodeWebSocket.CONNECTING;
        this.onopen = null;
        this.onclose = null;
        this.onerror = null;
        this.onmessage = null;

        const u = new URL(url);
        const secure = u.protocol === 'wss:';
        const port = u.port ? Number(u.port) : (secure ? 443 : 80);
        const sock = net.connect({ host: u.hostname, port });

        /* RawWsClient already installs its own 'data' listener in its
         * constructor and owns the handshake + framing, so it must be the only
         * reader of the socket. Adding a second 'data' listener here would make
         * both handlers consume the same buffer and the upgrade response would
         * be torn in half. Instead: send the request, then let RawWsClient
         * parse, and translate its rx queue into messages. */
        /* isServer:false sets upgraded=true, i.e. "this side skips the
         * handshake and speaks frames immediately". Force it back to false so
         * _onData takes the upgrade branch and the request written below is
         * answered. */
        /* isServer:false because this side MASKS its frames (RFC 6455
         * §5.1). It must also be the side that performs the handshake: with
         * isServer:true _sendFrame leaves frames unmasked, and the server would
         * read the mask key as payload. upgraded is then forced back to false
         * because isServer:false pre-sets it, and the handshake has to happen. */
        const raw = new RawWsClient(sock, { isServer: false });
        raw.upgraded = false;
        this.raw = raw;
        /* Named so the constructor's anonymous listener can be found again
         * below and replaced by one that also drains framed messages. */
        const onData = (d) => raw._onData(d);
        raw._dataListener = onData;

        const key = crypto.randomBytes(16).toString('base64');
        this._key = key;
        sock.write(
            `GET ${u.pathname}${u.search} HTTP/1.1\r\n` +
            `Host: ${u.host}\r\n` +
            'Upgrade: websocket\r\n' +
            'Connection: Upgrade\r\n' +
            `Sec-WebSocket-Key: ${key}\r\n` +
            'Sec-WebSocket-Version: 13\r\n\r\n');

        /* Replace the upgrade handler outright rather than wrapping it.
         * RawWsClient._handleHttpUpgrade is written for the SERVER: it replies
         * with its own 101. Delegating to it from the client side would put a
         * second response on the wire, so validate the one the peer sent.
         *
         * It also checks the Key echo but not the Accept value, which is the
         * one field that actually proves the peer spoke RFC 6455. */
        raw._handleHttpUpgrade = () => {
            const marker = raw.buf.indexOf('\r\n\r\n');
            if (marker === -1) return false;
            const head = raw.buf.subarray(0, marker).toString('utf8');
            raw.buf = raw.buf.subarray(marker + 4);
            const want = crypto.createHash('sha1')
                .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
                .digest('base64');
            const m = /^sec-websocket-accept:\s*(\S+)/im.exec(head);
            if (!/^HTTP\/1\.[01] 101\b/i.test(head.split('\r\n')[0]) ||
                !m || m[1] !== want) {
                raw.closed = true;
                raw._flushWaiters(new Error('bad upgrade'));
                this.readyState = NodeWebSocket.CLOSED;
                if (this.onerror) this.onerror({ message: 'bad upgrade' });
                if (this.onclose) this.onclose({ code: 1002 });
                return true;
            }
            /* _onData takes the upgrade branch only while `upgraded` is false,
             * so set it here or every later chunk is treated as another
             * handshake and no frame is ever parsed. */
            raw.upgraded = true;
            this.readyState = NodeWebSocket.OPEN;
            if (this.onopen) this.onopen({});
            return true;
        };

        /* Deliver whatever RawWsClient has framed.
         *
         * The socket listener is re-registered rather than wrapped: the
         * constructor already did sock.on('data', d => this._onData(d)), which
         * captured the ORIGINAL _onData by value. Replacing raw._onData would
         * leave that listener calling the old function, so frames would be
         * parsed into raw.rx and never reach onmessage. removeListener drops it
         * first, so there is exactly one reader again. */
        raw._onMessage = (f) => {
            if (this.onmessage && this.readyState === NodeWebSocket.OPEN) {
                this.onmessage({
                    data: this.binaryType === 'arraybuffer'
                        ? f.buffer.slice(f.byteOffset, f.byteOffset + f.byteLength)
                        : f,
                });
            }
        };
        const parseFrame = raw._parseFrame.bind(raw);
        raw._parseFrame = () => {
            const m = parseFrame();
            if (m && m.opcode !== 0x9 && m.opcode !== 0x8)
                raw._onMessage(m.opcode === 1
                    ? Buffer.from(m.payload.toString(), 'utf8')
                    : Buffer.from(m.payload));
            return m;
        };
        /* The constructor's listener is `(d) => this._onData(d)` and reads
         * this._onData at call time, so the patched _parseFrame is already in
         * effect; no re-attachment is needed. Remove the unused name warning
         * by keeping the reference for symmetry with the close/error paths. */
        void raw._dataListener;
        sock.on('close', () => {
            if (this.readyState !== NodeWebSocket.CLOSED) {
                this.readyState = NodeWebSocket.CLOSED;
                if (this.onclose) this.onclose({ code: 1006 });
            }
        });
        sock.on('error', () => {
            if (this.onerror) this.onerror({ message: 'socket error' });
        });
    }

    send(data) {
        if (this.readyState !== NodeWebSocket.OPEN)
            throw new Error('WebSocket is not open');
        const buf = typeof data === 'string'
            ? Buffer.from(data, 'utf8')
            : Buffer.from(data.buffer ?? data);
        this.raw._sendFrame(typeof data === 'string' ? 0x1 : 0x2, buf);
    }

    close(code = 1000) {
        if (this.readyState >= NodeWebSocket.CLOSING) return;
        this.readyState = NodeWebSocket.CLOSING;
        try { this.raw._sendFrame(0x8, Buffer.alloc(0)); } catch (_) {}
        try { this.raw.sock.destroy(); } catch (_) {}
        this.readyState = NodeWebSocket.CLOSED;
        if (this.onclose) this.onclose({ code });
    }
}
NodeWebSocket.CONNECTING = 0;
NodeWebSocket.OPEN = 1;
NodeWebSocket.CLOSING = 2;
NodeWebSocket.CLOSED = 3;

if (typeof globalThis.WebSocket === 'undefined')
    globalThis.WebSocket = NodeWebSocket;

/* ---- kernel-faithful server crypto (pure Node crypto) ----
 * Independent of the extension's own code: everything the mock gateway
 * computes comes from node:crypto, as in tests/vectors/gen-hs2-vectors.mjs.
 */

const ksha256 = (b) => crypto.createHash('sha256').update(b).digest();
const khmac = (key, data) =>
    crypto.createHmac('sha256', key).update(data).digest();
const kH = (...parts) => crypto.createHash('sha256')
    .update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const kHM = (key, ...parts) => crypto.createHmac('sha256', key)
    .update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const kHKDF = (salt, ikm, info) =>
    Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from(info), 32));
const lat = (s) => Buffer.from(s, 'latin1');
const kbe16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const kbe32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const kbe64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const U64 = (1n << 64n) - 1n;

function kernelHkdf(ikm, info, okmLen) {
    const salt = Buffer.alloc(32);
    const prk = khmac(salt, ikm);
    const t1 = khmac(prk, Buffer.concat([
        info, Buffer.from([1])]));
    if (okmLen <= 32)
        return t1.subarray(0, okmLen);
    const t2 = khmac(prk, Buffer.concat([
        t1, info, Buffer.from([2])]));
    return Buffer.concat([t1, t2]).subarray(0, okmLen);
}

const PKCS8_X25519_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const SPKI_X25519_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function kernelX25519Keypair() {
    const priv = crypto.randomBytes(32);
    priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
    const basepoint = Buffer.alloc(32);
    basepoint[0] = 9;
    const pub = crypto.diffieHellman({
        privateKey: crypto.createPrivateKey({
            key: Buffer.concat([PKCS8_X25519_PREFIX, priv]),
            format: 'der', type: 'pkcs8',
        }),
        publicKey: crypto.createPublicKey({
            key: Buffer.concat([SPKI_X25519_PREFIX, basepoint]),
            format: 'der', type: 'spki',
        }),
    });
    return { priv, pub };
}

function kernelX25519Shared(priv, peerPub) {
    return crypto.diffieHellman({
        privateKey: crypto.createPrivateKey({
            key: Buffer.concat([PKCS8_X25519_PREFIX, priv]),
            format: 'der', type: 'pkcs8',
        }),
        publicKey: crypto.createPublicKey({
            key: Buffer.concat([SPKI_X25519_PREFIX, Buffer.from(peerPub)]),
            format: 'der', type: 'spki',
        }),
    });
}

function kernelAEAD(key, nonce, plaintext, aad) {
    const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce,
                                         { authTagLength: 16 });
    if (aad)
        cipher.setAAD(aad, { plaintextLength: plaintext.length });
    const ct = cipher.update(plaintext);
    cipher.final();
    const tag = cipher.getAuthTag();
    return Buffer.concat([ct, tag]);
}

function kernelAeadOpen(key, nonce, ctAndTag) {
    const tag = ctAndTag.subarray(ctAndTag.length - 16);
    const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
    const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonce,
                                             { authTagLength: 16 });
    decipher.setAuthTag(tag);
    const pt = decipher.update(ct);
    decipher.final();
    return Buffer.from(pt);
}

function kernelAEADNonce(hmacKey, seq) {
    const seqBe = Buffer.alloc(8);
    seqBe.writeBigUInt64BE(BigInt(seq));
    return Buffer.concat([hmacKey.subarray(0, 4), seqBe]);
}

function kcrc32(buf) {
    let c = 0xffffffff;
    for (const x of buf) {
        c ^= x;
        for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
    return (c ^ 0xffffffff) >>> 0;
}

function kLeadingZeros(h, bits) {
    for (let i = 0; i < Math.floor(bits / 8); i++) if (h[i]) return false;
    return bits % 8 === 0 ||
        (h[Math.floor(bits / 8)] & ((0xff << (8 - (bits % 8))) & 0xff)) === 0;
}

function kEdKey(seed) {
    const key = crypto.createPrivateKey({
        key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
        format: 'der', type: 'pkcs8' });
    const pk = Buffer.from(crypto.createPublicKey(key)
        .export({ format: 'der', type: 'spki' }).subarray(-32));
    return { key, pk };
}
const kEdSign = (k, msg) => crypto.sign(null, msg, k.key);
const kNextDigest = (pk) => kH(lat('pool-v2-next'), pk);
const kEventDigest = (body) => kH(lat('pool-v2-event'), body);
const kSecOk = (aid, sec) =>
    sec === 0 || kLeadingZeros(kH(lat('pool-v2-sec'), aid), 16 * sec);

function kNodeAddr(aid, sec, org, seg) {
    const a = Buffer.alloc(32);
    a[0] = 1; a[1] = 2; a[2] = sec;
    kbe64(org).copy(a, 4); kbe64(seg).copy(a, 12);
    kH(lat('pool-v2-node-id'), aid).copy(a, 20, 0, 8);
    a.writeUInt32BE(kcrc32(a.subarray(0, 28)), 28);
    return a;
}

function kEphAddr(c) {
    const a = Buffer.alloc(32);
    a[0] = 2; a[1] = 2;
    kH(lat('pool-v2-eph-id'), c).copy(a, 20, 0, 8);
    a.writeUInt32BE(kcrc32(a.subarray(0, 28)), 28);
    return a;
}

const kSignEvent = (body, k) =>
    Buffer.concat([body, kEdSign(k, Buffer.concat([lat('pool-v2-kel'), body]))]);

/* A gateway identity: inception + (events - 1) rotations. keys[i] signs
 * event i; keys[events] is the committed next key. The modifier is ground
 * on the event digest alone, then the event is signed once. */
function makeIdentity({ events = 1, sec = 1,
                        org = 0x0102030405060708n,
                        seg = 0x1112131415161718n } = {}) {
    const keys = [];
    for (let i = 0; i <= events; i++)
        keys.push(kEdKey(crypto.randomBytes(32)));
    const body0 = Buffer.alloc(148);
    body0[0] = 1; body0[1] = 1; body0[2] = sec;
    keys[0].pk.copy(body0, 44); kNextDigest(keys[1].pk).copy(body0, 76);
    kbe64(org).copy(body0, 108); kbe64(seg).copy(body0, 116);
    for (let mod = 0n; ; mod++) {
        body0.writeBigUInt64BE(mod, 132);
        if (kSecOk(kEventDigest(body0), sec)) break;
    }
    const evs = [kSignEvent(body0, keys[0])];
    const aid = kEventDigest(body0);
    let tip = aid;
    for (let i = 1; i < events; i++) {
        const b = Buffer.alloc(148);
        b[0] = 2; b[1] = 1; kbe64(i).copy(b, 4); tip.copy(b, 12);
        keys[i].pk.copy(b, 44); kNextDigest(keys[i + 1].pk).copy(b, 76);
        evs.push(kSignEvent(b, keys[i]));
        tip = kEventDigest(b);
    }
    return { kel: Buffer.concat(evs), keys, aid, sec, org, seg,
             addr: kNodeAddr(aid, sec, org, seg) };
}

/* POOL 4 = the v2 handshake + receive credit (spec 14) */
const KVER = 4;

/* Plain header, built byte by byte (independent of pool-proto.js) */
function kHeader({ type, flags = 0, seq = 0n, ack = 0n, sid, ts, plen,
                   channel = 0 }) {
    const h = Buffer.alloc(80);
    h[0] = (KVER << 4) | type;
    h.writeUInt16BE(flags, 2);
    h.writeBigUInt64BE(BigInt(seq) & U64, 4);
    h.writeBigUInt64BE(BigInt(ack) & U64, 12);
    if (sid) Buffer.from(sid).copy(h, 20);
    h.writeBigUInt64BE(BigInt(ts) & U64, 36);
    h.writeUInt16BE(plen, 44);
    h[46] = channel;
    return h;
}

const kNowNs = () => BigInt(Date.now()) * 1000000n;
const PKT = { INIT: 0, CHALLENGE: 1, RESPONSE: 2, DATA: 3, ACK: 4,
              HEARTBEAT: 5, CLOSE: 7 };

/* ---- mock kernel gateway (mirrors pool_session.c v2 accept) ----
 *
 * opts.identity  from makeIdentity(); opts.events = how many of its events
 *                to present (a shorter prefix = an older, rolled-back KEL)
 * opts.tamper    'kel' | 'seal' | 'confirm' | 'close'
 * opts.grants    [[channel, max_msgs, max_bytes], ...]: the credit the
 *                mock gives the client when the session is established
 */
class MockPoolServer {
    constructor(opts = {}) {
        this.ident = opts.identity || makeIdentity();
        const count = opts.events || this.ident.kel.length / 212;
        this.kel = this.ident.kel.subarray(0, count * 212);
        this.sn = BigInt(count - 1);
        this.s = kernelX25519Keypair();       /* RAM-only handshake key */
        this.cert = kEdSign(this.ident.keys[count - 1], Buffer.concat([
            lat('pool-v2-hscert'), this.ident.aid, kbe64(this.sn), this.s.pub]));
        this.secret = crypto.randomBytes(32);
        this.difficulty = 16;
        this.tamper = opts.tamper || null;
        this.clientIp = Buffer.from('00000000000000000000ffff7f000001', 'hex');
        this.initLens = [];
        this.chalLens = [];
        this.gotResponse = false;
        this.puzzleOk = false;
        this.proofOk = false;
        this.replaySeen = new Set();
        this.established = false;
        this.sessionId = null;
        this.sessionKey = null;
        this.hmacKey = null;
        this.localSeq = 0n;
        this.remoteSeq = 0n;
        this.expectedRemoteSeq = 0n;

        /* receive credit (spec 14): what the mock grants, what the client
         * granted it (the starting credit until the client says more),
         * and what it has sent against that */
        this.grants = opts.grants || [[0, 1000, 16 << 20], [1, 1000, 16 << 20]];
        this.toClient = new Map([[0, { m: 1, b: 65535 }]]);
        this.sentToClient = new Map();
        this.clientHbs = [];          /* credit entries of each client HEARTBEAT */
        this.badHbs = 0;
        this.inbox = [];              /* client DATA read while waiting for credit */
        this.closes = [];             /* payloads of the client's CLOSEs */
        this.longestWait = 0;
    }

    /* HEARTBEAT: 56 telemetry bytes, then the credit block (spec 14.4) */
    async heartbeat(grants, extra = 0) {
        const block = Buffer.alloc(2 + 17 * grants.length + extra);
        block.writeUInt16BE(grants.length, 0);
        grants.forEach(([ch, m, b], i) => {
            block[2 + 17 * i] = ch;
            block.writeBigUInt64BE(BigInt(m), 3 + 17 * i);
            block.writeBigUInt64BE(BigInt(b), 11 + 17 * i);
        });
        return this.makePacket(PKT.HEARTBEAT, 0x40, 0,
                               Buffer.concat([Buffer.alloc(56), block]));
    }

    /* A client HEARTBEAT must be exactly 56 + 2 + 17 x count bytes. Limits
     * only grow (14.1): keep the highest, whatever order they arrive in. */
    takeHeartbeat(p) {
        const n = p.length >= 58 ? p.readUInt16BE(56) : -1;
        if (n < 0 || n > 64 || p.length !== 58 + 17 * n) {
            this.badHbs++;
            return;
        }
        const entries = [];
        for (let i = 0; i < n; i++) {
            const off = 58 + 17 * i;
            const e = { ch: p[off], m: Number(p.readBigUInt64BE(off + 1)),
                        b: Number(p.readBigUInt64BE(off + 9)) };
            const cur = this.toClient.get(e.ch) || { m: 0, b: 0 };
            this.toClient.set(e.ch, { m: Math.max(cur.m, e.m),
                                      b: Math.max(cur.b, e.b) });
            entries.push(e);
        }
        this.clientHbs.push(entries);
    }

    canSend(ch, len) {
        const lim = this.toClient.get(ch) || { m: 0, b: 0 };
        const s = this.sentToClient.get(ch) || { m: 0, b: 0 };
        return s.m + 1 <= lim.m && s.b + len <= lim.b;
    }

    charge(ch, len) {
        assert(this.canSend(ch, len),
               'mock would send past the client credit on channel ' + ch);
        const s = this.sentToClient.get(ch) || { m: 0, b: 0 };
        this.sentToClient.set(ch, { m: s.m + 1, b: s.b + len });
    }

    plain(type, payload, sid) {
        return Buffer.concat([kHeader({ type, sid, ts: kNowNs(),
                                        plen: payload.length }), payload]);
    }

    epochNow() {
        return Math.floor(Date.now() / 1000 / 300);
    }

    seedFor(ts, eC, c, addrC, difficulty, epoch) {
        return kHM(this.secret, lat('pool-v2-seed'), this.clientIp, kbe64(ts),
                   eC, c, addrC, kbe16(difficulty), kbe32(epoch));
    }

    th0For(ts, eC, c, addrC, difficulty, epoch) {
        return kH(lat('pool-v2-th0'), eC, c, addrC, kbe64(ts), this.s.pub,
                  this.ident.addr, kbe64(this.sn), this.cert, kbe16(difficulty),
                  kbe32(epoch), this.clientIp);
    }

    onInit(pkt) {
        const ts = pkt.readBigUInt64BE(36);
        const now = kNowNs();
        const win = 30n * 1000000000n;
        assert(ts <= now + win && ts + win >= now, 'INIT timestamp outside +-30 s');
        const p = pkt.subarray(80);
        assert(p.length >= 224, 'INIT shorter than 224 bytes');
        assert(p.subarray(100).every((b) => b === 0), 'INIT padding not zero');
        const eC = p.subarray(0, 32), c = p.subarray(32, 64);
        const addrC = p.subarray(64, 96), off = p.readUInt32BE(96);
        assert(addrC.equals(kEphAddr(c)), 'client address does not match its key');
        this.initLens.push(p.length);
        if (this.tamper === 'close')
            return this.plain(PKT.CLOSE, Buffer.from([P.POOL_ERR_OVERLOAD]));

        const d = this.difficulty, epoch = this.epochNow();
        const seed = this.seedFor(ts, eC, c, addrC, d, epoch);
        const th0 = this.th0For(ts, eC, c, addrC, d, epoch);
        const es = kernelX25519Shared(this.s.priv, eC);
        const sealed = kernelAEAD(kHKDF(th0, es, 'pool-v2-seal'),
                                  Buffer.alloc(12), seed, th0);
        if (this.tamper === 'seal') sealed[3] ^= 0x01;
        assert(off <= this.kel.length, 'kel_offset past the KEL');
        const cap = p.length - 220;
        let chunk = Buffer.from(this.kel.subarray(off,
            off + Math.min(cap, this.kel.length - off)));
        if (this.tamper === 'kel' && off === 0) chunk[170] ^= 0x01;
        const chal = Buffer.alloc(220 + chunk.length);
        this.s.pub.copy(chal, 0); this.ident.addr.copy(chal, 32);
        kbe64(this.sn).copy(chal, 64); this.cert.copy(chal, 72);
        chal.writeUInt16BE(d, 136); chal.writeUInt32BE(epoch, 140);
        this.clientIp.copy(chal, 144); sealed.copy(chal, 160);
        chal.writeUInt32BE(this.kel.length, 208); chal.writeUInt32BE(off, 212);
        chal.writeUInt16BE(chunk.length, 216); chunk.copy(chal, 220);
        /* no amplification: a CHALLENGE never exceeds its INIT */
        assert(chal.length <= p.length, 'CHALLENGE larger than its INIT');
        this.chalLens.push(chal.length);
        return this.plain(PKT.CHALLENGE, chal);
    }

    onResponse(pkt) {
        this.gotResponse = true;
        const p = pkt.subarray(80);
        assert(p.length === 152, 'ephemeral RESPONSE must be 152 bytes');
        const eC = p.subarray(0, 32), c = p.subarray(32, 64);
        const addrC = p.subarray(64, 96);
        const ts = p.readBigUInt64BE(96), epoch = p.readUInt32BE(104);
        const d = p.readUInt16BE(108), nonce = p.readBigUInt64BE(112);
        const proof = p.subarray(120, 152);
        const now = kNowNs();
        assert(ts + 90n * 1000000000n >= now && ts <= now + 30n * 1000000000n,
               'RESPONSE timestamp outside the window');
        const nowEpoch = this.epochNow();
        assert(epoch <= nowEpoch && nowEpoch - epoch < 3, 'stale epoch');
        assert(d >= 16 && d <= 24, 'difficulty out of range');
        assert(addrC.equals(kEphAddr(c)), 'client address does not match its key');
        const seed = this.seedFor(ts, eC, c, addrC, d, epoch);
        assert(kLeadingZeros(kH(seed, kbe64(nonce)), d), 'server: puzzle invalid');
        this.puzzleOk = true;
        const th0 = this.th0For(ts, eC, c, addrC, d, epoch);
        const th1 = kH(lat('pool-v2-th1'), th0, seed, kbe64(nonce));
        const tag = th1.subarray(0, 16).toString('hex');
        assert(!this.replaySeen.has(tag), 'server: RESPONSE replayed');
        const es = kernelX25519Shared(this.s.priv, eC);
        const ss = kernelX25519Shared(this.s.priv, c);
        const k1 = kHKDF(th1, Buffer.concat([es, ss]), 'pool-v2-client');
        assert(crypto.timingSafeEqual(kHM(k1, th1), Buffer.from(proof)),
               'server: proof mismatch');
        this.proofOk = true;
        this.replaySeen.add(tag);

        this.sessionId = crypto.randomBytes(16);
        const eS = kernelX25519Keypair();
        const th2 = kH(lat('pool-v2-th2'), th1, proof, eS.pub, this.sessionId);
        const ee = kernelX25519Shared(eS.priv, eC);
        const se = kernelX25519Shared(eS.priv, c);
        const master = kHKDF(th2, Buffer.concat([es, ss, ee, se]), 'pool-v2-master');
        const confirm = kHM(kHKDF(th2, master, 'pool-v2-confirm'), th2);
        if (this.tamper === 'confirm') confirm[0] ^= 0x01;

        /* install: session keys from the master secret, kernel labels */
        this.sessionKey = kernelHkdf(master, Buffer.from('pool-session-key'), 32);
        this.hmacKey = kernelHkdf(master, Buffer.from('pool-hmac-key'), 32);
        /* the kernel seeds local_seq with 64 random bits */
        this.localSeq = crypto.randomBytes(8).readBigUInt64BE() | (1n << 62n);
        this.established = true;
        return this.plain(PKT.ACK, Buffer.concat([eS.pub, confirm]), this.sessionId);
    }

    async makePacket(type, flags, channel, payload) {
        this.localSeq = (this.localSeq + 1n) & U64;
        const seq = this.localSeq;
        let wirePayload = payload ? Buffer.from(payload) : Buffer.alloc(0);
        let fl = flags || 0;
        if (wirePayload.length > 0) {
            wirePayload = kernelAEAD(this.sessionKey,
                kernelAEADNonce(this.hmacKey, seq), wirePayload);
            fl |= P.POOL_FLAG_ENCRYPTED;
        }
        const wire = Buffer.concat([kHeader({
            type, flags: fl, seq, ack: this.remoteSeq, sid: this.sessionId,
            ts: process.hrtime.bigint(), plen: wirePayload.length,
            channel: channel || 0 }), wirePayload]);
        khmac(this.hmacKey, wire).copy(wire, 48);
        return wire;
    }

    /* every established packet is HMAC-checked: no exemptions */
    processClientPacket(pkt) {
        const hz = Buffer.from(pkt.subarray(0, 80));
        hz.fill(0, 48, 80);
        let payload = pkt.length > 80 ? pkt.subarray(80) : Buffer.alloc(0);
        const expect = khmac(this.hmacKey, Buffer.concat([hz, payload]));
        if (!macsEqual(expect, pkt.subarray(48, 80)))
            return { error: 'HMAC verification failed' };
        const hdr = P.decodeHeader(pkt);
        const seq = pkt.readBigUInt64BE(4);
        if (payload.length && (hdr.flags & P.POOL_FLAG_ENCRYPTED)) {
            try {
                payload = kernelAeadOpen(this.sessionKey,
                    kernelAEADNonce(this.hmacKey, seq), payload);
            } catch (e) {
                return { error: 'decryption failed: ' + e.message };
            }
        }
        if (seq >= this.expectedRemoteSeq)
            this.expectedRemoteSeq = seq + 1n;
        this.remoteSeq = seq;
        if (hdr.type === PKT.HEARTBEAT)
            this.takeHeartbeat(payload);
        else if (hdr.type === PKT.CLOSE)
            this.closes.push(Buffer.from(payload));
        return { hdr, payload };
    }
}

function macsEqual(a, b) {
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/* In-memory backend for PinStore */
function memoryPins(initial = {}) {
    const m = new Map(Object.entries(initial));
    return {
        map: m,
        get: async (k) => m.get(k) || {},
        set: async (k, v) => { m.set(k, JSON.parse(JSON.stringify(v))); },
    };
}

const VEC = JSON.parse(fs.readFileSync(
    path.join(REPO, 'tests/vectors/hs2-vectors.json'), 'utf8'));
const hx = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const toh = (b) => Buffer.from(b).toString('hex');

/* ---- Scenarios ---- */

const scenarios = {};

scenarios['manifest'] = async () => {
    const m = JSON.parse(fs.readFileSync(
        path.join(REPO, 'extension/manifest.json'), 'utf8'));
    assert(m.manifest_version === 3, 'manifest_version must be 3');
    assert(m.background && m.background.service_worker,
        'service worker missing');
    assert(m.background.type === 'module', 'service worker must be module');
    assert(m.action && m.action.default_popup, 'popup missing');
    assert(Array.isArray(m.content_scripts) && m.content_scripts.length > 0,
        'content scripts missing');
    return { manifest_version: m.manifest_version };
};

scenarios['fixed-suite'] = async () => {
    const files = ['pool-crypto.js', 'pool-proto.js', 'pool-client.js',
                   'gateway.js', 'proxy.js', 'pool-identity.js', 'pool-hs2.js'];
    const bannedAlgos = /\b(AES[-_]?(GCM|CBC|CTR|KW)|RSA[-_]?(OAEP|PSS)?|ECDSA|SHA[-_]1|MD5|Blowfish|3DES|ChaCha20?[-_]?stream)\b/gi;
    for (const f of files) {
        const src = fs.readFileSync(
            path.join(REPO, 'extension/src', f), 'utf8');
        const codeOnly = src.replace(/\/\*[\s\S]*?\*\//g, '')
                           .replace(/\/\/.*$/gm, '');
        const hit = codeOnly.match(bannedAlgos);
        assert(!hit, `${f} references forbidden algorithm: ` +
            JSON.stringify(hit));
    }
    const src = fs.readFileSync(
        path.join(REPO, 'extension/src/pool-crypto.js'), 'utf8');
    for (const needle of ['X25519', 'ChaCha20-Poly1305', 'HMAC', 'SHA-256',
                          'HKDF', 'Ed25519']) {
        assert(src.includes(needle), 'missing suite primitive: ' + needle);
    }
    return { suite: ['X25519', 'ChaCha20-Poly1305', 'HMAC-SHA256',
                     'HKDF-SHA256', 'Ed25519 (verify)'] };
};

/* The extension carries its own copy of the state machine, so the two
 * matrices can drift: SESS-04 widened common/pool_state.c's REKEYING case to
 * every packet an established peer may send, and pool-proto.js kept three.
 * A narrower JS matrix makes the extension reject a packet the kernel accepts,
 * which reads as a protocol bug rather than a stale copy. Parse both sources
 * and compare the sets rather than trusting either to have been updated. */
scenarios['state-matrix-parity'] = async () => {
    const parseCase = (src, stateMacro) => {
        /* Extract the `case <stateMacro>:` arm's body and the POOL_PKT_*
         * names it accepts, stopping at the arm's closing `;`. */
        const m = src.match(new RegExp(
            'case\\s+' + stateMacro + '\\s*:[\\s\\S]*?return\\s+' +
            '([^;]*);'));
        if (!m)
            throw new Error('no return found for ' + stateMacro);
        const names = m[1].match(/POOL_PKT_[A-Z0-9_]+/g) || [];
        return new Set(names);
    };

    const cSrc = fs.readFileSync(
        path.join(REPO, 'common/pool_state.c'), 'utf8');
    const jsSrc = fs.readFileSync(
        path.join(REPO, 'extension/src/pool-proto.js'), 'utf8');

    const states = [
        ['POOL_STATE_ESTABLISHED', 'POOL_STATE_ESTABLISHED'],
        ['POOL_STATE_REKEYING', 'POOL_STATE_REKEYING'],
        ['POOL_STATE_CLOSING', 'POOL_STATE_CLOSING'],
    ];
    const report = {};
    for (const [stateMacro, label] of states) {
        const cSet = parseCase(cSrc, stateMacro);
        const jsSet = parseCase(jsSrc, stateMacro);
        assert(cSet.size > 0, `${label}: C matrix is empty`);
        assert(jsSet.size > 0, `${label}: JS matrix is empty`);
        const onlyC = [...cSet].filter((n) => !jsSet.has(n));
        const onlyJS = [...jsSet].filter((n) => !cSet.has(n));
        assert(onlyC.length === 0,
            `${label}: accepted by the kernel, rejected by the ` +
            `extension: ${onlyC.join(', ')}`);
        assert(onlyJS.length === 0,
            `${label}: accepted by the extension, rejected by the ` +
            `kernel: ${onlyJS.join(', ')}`);
        report[label] = jsSet.size;
    }
    return { acceptedPerState: report };
};

/* S5: Kbuild computes POOL_STACK_CANARY_LEVEL from the kernel's own
 * CONFIG_STACKPROTECTOR[_STRONG] and passes it as a -D. An earlier pass added
 * the define and stopped there, leaving the Kbuild comment promising
 * /proc/pool/integrity printed it while nothing in the tree read the macro --
 * so "which canary level was compiled in" stayed invisible from outside the
 * build, which is the whole point of recording it. Grepping the Kbuild line
 * alone would pass on that broken state, so this asserts BOTH halves: the
 * build emits the macro, and C code consumes it. */
scenarios['stack-canary-observable'] = async () => {
    const kbuild = fs.readFileSync(
        path.join(REPO, 'linux/Kbuild'), 'utf8');
    const sysinfo = fs.readFileSync(
        path.join(REPO, 'linux/pool_sysinfo.c'), 'utf8');

    /* Half 1: all three levels are emitted, and the value is derived from a
     * config rather than hardcoded. */
    const emit = kbuild.match(
        /ccflags-y\s*\+=\s*-DPOOL_STACK_CANARY_LEVEL=\$\(POOL_STACK_CANARY_LEVEL\)/);
    assert(emit, 'Kbuild must pass -DPOOL_STACK_CANARY_LEVEL=' +
        '$(POOL_STACK_CANARY_LEVEL) (a literal would freeze the level)');
    for (const lvl of ['0', '1', '2']) {
        const assigned = new RegExp(
            'POOL_STACK_CANARY_LEVEL\\s*:=\\s*' + lvl + '\\b').test(kbuild);
        assert(assigned,
            `Kbuild never assigns level ${lvl}; a kernel missing ` +
            `CONFIG_STACKPROTECTOR would leave the macro undefined`);
    }
    const gated = kbuild.includes('CONFIG_STACKPROTECTOR_STRONG') &&
        kbuild.includes('CONFIG_STACKPROTECTOR');
    assert(gated, 'the level must track the kernel\'s own stack-protector ' +
        'config, not a fixed choice');

    /* Half 2: the C side reads it. A comment mentioning the macro does not
     * count, so strip comments before looking for a use. */
    const code = sysinfo.replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/^\s*\/\/.*$/gm, '');
    const reads = /seq_printf\s*\(\s*m,\s*"[^"]*[Cc]anary[^"]*%d/
        .test(code) &&
        /POOL_STACK_CANARY_LEVEL/.test(
            code.replace(/#ifndef[\s\S]*?#endif/g, ''));
    assert(reads,
        'linux/pool_sysinfo.c must print POOL_STACK_CANARY_LEVEL from ' +
        '/proc/pool/integrity -- emitting the macro without reading it ' +
        'leaves the compiled-in canary level unobservable');

    /* The fallback #ifndef must report 0 rather than failing to build, and
     * must not masquerade as "strong" -- a syntax-check build without the
     * define would otherwise claim a hardening it was never given. */
    assert(/#ifndef\s+POOL_STACK_CANARY_LEVEL/.test(sysinfo),
        'a non-Kbuild build needs a #ifndef fallback for the macro');

    return {
        levelsEmitted: ['0', '1', '2'],
        printedBy: 'pool_proc_integrity_show',
    };
};

scenarios['header-wire-format'] = async () => {
    const hdr = {
        version: 2, type: P.POOL_PKT_DATA, flags: 0x0101,
        seq: 0x1122334455, ack: 0x99aabbccddee,
        session_id: Buffer.alloc(16, 0xAB),
        timestamp: 0x123456789a,
        payload_len: 0x1234, channel: 7,
        hmac: Buffer.alloc(32, 0xCD),
    };
    const wire = Buffer.from(P.encodeHeader(hdr));
    assert(wire.length === 80, 'header must be 80 bytes');
    assert(wire[0] === 0x23, 'ver_type byte');
    assert(wire[1] === 0, 'reserved0');
    assert(wire.readUInt16BE(2) === 0x0101, 'flags at offset 2');
    assert(wire.readBigUInt64BE(4) === 0x1122334455n, 'seq at 4');
    assert(wire.readBigUInt64BE(12) === 0x99aabbccddeen, 'ack at 12');
    assert(Buffer.from(wire.subarray(20, 36)).equals(
        Buffer.alloc(16, 0xAB)), 'session_id at 20');
    assert(wire.readBigUInt64BE(36) === 0x123456789an, 'timestamp at 36');
    assert(wire.readUInt16BE(44) === 0x1234, 'payload_len at 44');
    assert(wire[46] === 7, 'channel at 46');
    assert(wire[47] === 0, 'reserved1');
    assert(Buffer.from(wire.subarray(48, 80)).equals(
        Buffer.alloc(32, 0xCD)), 'hmac at 48');
    const rt = P.decodeHeader(wire);
    assert(rt.type === P.POOL_PKT_DATA, 'roundtrip type');
    assert(rt.seq === 0x1122334455, 'roundtrip seq');
    assert(rt.ack === 0x99aabbccddee, 'roundtrip ack');
    /* 64-bit fields are exact: the kernel's seq starts at 64 random bits */
    const big = { ...hdr, seq: 0xfedcba9876543210n, ack: 0x8000000000000001n,
                  timestamp: 1795000000123456789n };
    const w2 = Buffer.from(P.encodeHeader(big));
    assert(w2.readBigUInt64BE(4) === 0xfedcba9876543210n, 'exact seq');
    assert(w2.readBigUInt64BE(12) === 0x8000000000000001n, 'exact ack');
    assert(w2.readBigUInt64BE(36) === 1795000000123456789n, 'exact timestamp');
    const rt2 = P.decodeHeader(w2);
    assert(rt2.seq_n === 0xfedcba9876543210n && rt2.ack_n === 0x8000000000000001n &&
           rt2.timestamp_n === 1795000000123456789n, 'exact roundtrip');
    return { bytes: 80 };
};

scenarios['hkdf-labels'] = async () => {
    const ikm = crypto.randomBytes(32);
    const ext = await C.deriveKeys(ikm);
    const kSession = kernelHkdf(ikm, Buffer.from('pool-session-key'), 32);
    const kHmac = kernelHkdf(ikm, Buffer.from('pool-hmac-key'), 32);
    assert(Buffer.from(ext.session_key).equals(kSession),
        'session_key mismatch');
    assert(Buffer.from(ext.hmac_key).equals(kHmac), 'hmac_key mismatch');
    /* L3-09: the kernel dropped the third expansion; deriveKeys must
     * not return a key the kernel never derived either. */
    assert(ext.seq_key === undefined, 'seq_key must be gone');
    return { labels: ['pool-session-key', 'pool-hmac-key'] };
};

scenarios['aead-nonce'] = async () => {
    const hmacKey = Buffer.from([1, 2, 3, 4, 5, 6]);
    const nonce = C.aeadNonce(hmacKey, 0x0102030405);
    const exp = Buffer.concat([hmacKey.subarray(0, 4),
        Buffer.from([0, 0, 0, 1, 2, 3, 4, 5])]);
    assert(Buffer.from(nonce).equals(exp), 'nonce mismatch');
    const n2 = C.aeadNonce(hmacKey, 0xfedcba9876543210n);
    assert(Buffer.from(n2).subarray(4).equals(
        Buffer.from('fedcba9876543210', 'hex')), 'exact 64-bit nonce');
    return { nonce: Buffer.from(nonce).toString('hex') };
};

/* The extension reproduces the shared v2 vectors byte for byte (the C unit
 * test checks the kernel's frame code against the same file). */
scenarios['hs2-vectors'] = async () => {
    const v = VEC, h = v.handshake, id = v.identity;
    let checks = 0;
    const eq = (a, b, what) => { assert(toh(a) === b, what + ' mismatch'); checks++; };

    for (const len of [0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 1000]) {
        const m = crypto.randomBytes(len);
        eq(C.sha256(m), ksha256(m).toString('hex'), 'sha256 len ' + len);
    }
    const parts = [crypto.randomBytes(7), crypto.randomBytes(70), crypto.randomBytes(1)];
    eq(C.sha256(...parts), ksha256(Buffer.concat(parts)).toString('hex'), 'sha256 parts');

    for (const r of v.ed25519_rfc8032) {
        assert(await C.ed25519Verify(hx(r.pk), hx(r.sig), hx(r.msg)), 'RFC 8032 verify');
        const bad = hx(r.sig); bad[10] ^= 1;
        assert(!(await C.ed25519Verify(hx(r.pk), bad, hx(r.msg))), 'RFC 8032 flipped');
        checks += 2;
    }

    const st = await I.verifyKel(hx(id.kel));
    eq(st.aid, id.aid, 'aid'); eq(st.addr, id.addr, 'node address');
    eq(st.tip, id.tip, 'tip'); eq(st.next, id.next, 'next commitment');
    eq(st.key, id.pks.k2, 'current key');
    assert(st.sn === id.sn && st.sec === id.sec &&
           st.org === BigInt(id.org) && st.segment === BigInt(id.segment), 'kel fields');
    const prefix = await I.verifyKel(hx(id.kel).subarray(0, 424));
    assert(prefix.sn === 1 && toh(prefix.aid) === id.aid, 'KEL prefix');
    for (const off of [0, 1, 3, 5, 13, 50, 80, 110, 125, 141, 160, 212 + 12,
                       212 + 44, 212 + 100, 212 + 200, 424 + 76, 424 + 211]) {
        const k = hx(id.kel); k[off] ^= 0x01;
        let threw = false;
        try { await I.verifyKel(k); } catch (_) { threw = true; }
        assert(threw, 'tampered KEL byte ' + off + ' accepted');
        checks++;
    }

    assert(await I.verifyHscert(st, 2n, hx(v.cert.hs_pub), hx(v.cert.sig)), 'hscert');
    const badSig = hx(v.cert.sig); badSig[0] ^= 1;
    assert(!(await I.verifyHscert(st, 2n, hx(v.cert.hs_pub), badSig)), 'hscert flipped');
    assert(!(await I.verifyHscert(st, 1n, hx(v.cert.hs_pub), hx(v.cert.sig))), 'hscert sn');
    checks += 3;

    eq(I.ephemeralAddress(hx(h.c)), h.addr_c, 'ephemeral address');
    assert(I.addrCheck(hx(id.addr)) && I.addrCheck(hx(h.addr_c)), 'addrCheck');
    eq(I.parseAddress(id.addr), id.addr, 'parseAddress');
    const typo = id.addr.slice(0, 40) + (id.addr[40] === '0' ? '1' : '0') + id.addr.slice(41);
    let typoThrew = false;
    try { I.parseAddress(typo); } catch (_) { typoThrew = true; }
    assert(typoThrew, 'address typo accepted');
    checks += 2;

    const ts = BigInt(h.ts);
    eq(P.encodeInitV2({ e_c: hx(h.e_c), c: hx(h.c), addr_c: hx(h.addr_c),
                        kel_offset: 0 }, 224), h.init, 'INIT payload');
    const ch = P.decodeChallengeV2(hx(h.challenge));
    assert(ch.cert_sn === 2n && ch.difficulty === h.difficulty &&
           ch.epoch === h.epoch && ch.kel_total === hx(id.kel).length &&
           ch.kel_offset === 0 && ch.chunk_len === 424, 'CHALLENGE fields');
    eq(P.encodeChallengeV2(ch), h.challenge, 'CHALLENGE roundtrip');
    eq(P.encodeResponseV2({ e_c: hx(h.e_c), c: hx(h.c), addr_c: hx(h.addr_c),
        ts, epoch: h.epoch, difficulty: h.difficulty, nonce: BigInt(h.nonce),
        proof: hx(h.proof) }), h.response, 'RESPONSE payload');
    const ack = P.decodeAckV2(hx(h.ack));
    eq(ack.e_s, h.e_s, 'ACK E_s'); eq(ack.confirm, h.confirm, 'ACK confirm');

    eq(await H2.hs2Seed(hx(h.secret), hx(h.client_ip), ts, hx(h.e_c), hx(h.c),
                        hx(h.addr_c), h.difficulty, h.epoch), h.seed, 'seed');
    const th0 = H2.hs2Th0(hx(h.e_c), hx(h.c), hx(h.addr_c), ts, hx(v.cert.hs_pub),
                          hx(id.addr), 2n, hx(v.cert.sig), h.difficulty, h.epoch,
                          hx(h.client_ip));
    eq(th0, h.th0, 'th0');
    const kSeal = await H2.hs2SealKey(th0, hx(h.es));
    eq(kSeal, h.k_seal, 'k_seal');
    eq(await C.aeadEncrypt(kSeal, H2.HS2_SEAL_NONCE, hx(h.seed), th0), h.sealed, 'sealed seed');
    eq(await C.aeadDecrypt(kSeal, H2.HS2_SEAL_NONCE, hx(h.sealed), th0), h.seed, 'opened seed');
    let aadThrew = false;
    try { await C.aeadDecrypt(kSeal, H2.HS2_SEAL_NONCE, hx(h.sealed)); } catch (_) { aadThrew = true; }
    assert(aadThrew, 'seal opened without its AAD');

    assert(C.puzzleOk(hx(h.seed), BigInt(h.nonce), h.difficulty), 'puzzleOk');
    assert(BigInt(await C.solvePuzzle(hx(h.seed), h.difficulty)) === BigInt(h.nonce),
           'solvePuzzle finds the first nonce');
    const th1 = H2.hs2Th1(th0, hx(h.seed), BigInt(h.nonce));
    eq(th1, h.th1, 'th1');
    eq(await H2.hs2ClientProof(th1, hx(h.es), hx(h.ss)), h.proof, 'proof');
    const th2 = H2.hs2Th2(th1, hx(h.proof), hx(h.e_s), hx(h.session_id));
    eq(th2, h.th2, 'th2');
    const master = await H2.hs2Master(th2, hx(h.es), hx(h.ss), hx(h.ee), hx(h.se));
    eq(master, h.master, 'master');
    eq(await H2.hs2Confirm(th2, master), h.confirm, 'confirm');
    assert(H2.hs2EpochOf(Number(ts / 1000000000n)) === h.epoch, 'epoch');

    /* the extension's X25519 path (WebCrypto) gives the vector secrets */
    const imp = async (priv) => ({ privateKey: await crypto.webcrypto.subtle.importKey(
        'pkcs8', Buffer.concat([PKCS8_X25519_PREFIX, Buffer.from(priv, 'hex')]),
        { name: 'X25519' }, false, ['deriveBits']) });
    eq(await C.x25519Shared(await imp(h.e_c_priv), hx(v.cert.hs_pub)), h.es, 'es');
    eq(await C.x25519Shared(await imp(h.c_priv), hx(v.cert.hs_pub)), h.ss, 'ss');
    eq(await C.x25519Shared(await imp(h.e_c_priv), hx(h.e_s)), h.ee, 'ee');
    eq(await C.x25519Shared(await imp(h.c_priv), hx(h.e_s)), h.se, 'se');
    return { checks };
};

scenarios['handshake'] = async () => {
    const result = await runFullSession('handshake');
    assert(result.puzzle, 'puzzle must be solved');
    assert(result.proof, 'proof must be verified');
    assert(result.peerAddr === result.serverAddr, 'client must report the proven address');
    return { state: result.state, puzzle: result.puzzle, proof: result.proof,
             address: result.peerAddr };
};

scenarios['expected-address'] = async () => {
    const identity = makeIdentity();
    const result = await runFullSession('handshake', {
        server: { identity },
        client: () => ({ expectAddr: toh(identity.addr) }),
    });
    assert(result.state === P.POOL_STATE_ESTABLISHED, 'not established');
    assert(result.peerAddr === toh(identity.addr), 'wrong address reported');
    return { address: result.peerAddr };
};

scenarios['wrong-address'] = async () => {
    const other = makeIdentity({ sec: 0 });
    const result = await runFullSession('refusal', {
        client: () => ({ expectAddr: other.addr }),
    });
    assert(result.clientError && /expected/.test(result.clientError),
           'client must refuse a gateway with another address: ' + result.clientError);
    assert(!result.gotResponse, 'no puzzle work for the wrong gateway');
    return { refused: result.clientError };
};

scenarios['tampered-kel'] = async () => {
    const result = await runFullSession('refusal', { server: { tamper: 'kel' } });
    assert(result.clientError && /key event log rejected/.test(result.clientError),
           'tampered KEL must be refused: ' + result.clientError);
    assert(!result.gotResponse, 'no RESPONSE after a bad KEL');
    return { refused: result.clientError };
};

scenarios['bad-seal'] = async () => {
    const result = await runFullSession('refusal', { server: { tamper: 'seal' } });
    assert(result.clientError && /seal/.test(result.clientError),
           'bad seal must be refused: ' + result.clientError);
    assert(!result.gotResponse, 'refused before solving the puzzle');
    return { refused: result.clientError };
};

scenarios['bad-confirm'] = async () => {
    const result = await runFullSession('refusal', { server: { tamper: 'confirm' } });
    assert(result.clientError && /confirmation/.test(result.clientError),
           'bad ACK confirmation must be refused: ' + result.clientError);
    assert(result.state !== P.POOL_STATE_ESTABLISHED, 'must not be established');
    return { refused: result.clientError };
};

scenarios['close-reason'] = async () => {
    const result = await runFullSession('refusal', { server: { tamper: 'close' } });
    assert(result.clientError && /busy/.test(result.clientError),
           'CLOSE OVERLOAD must surface as busy: ' + result.clientError);
    return { refused: result.clientError };
};

scenarios['kel-chunking'] = async () => {
    const identity = makeIdentity({ events: 10 });
    const result = await runFullSession('handshake', { server: { identity } });
    assert(result.state === P.POOL_STATE_ESTABLISHED, 'not established');
    assert(result.peerSn === 9, 'expected key event 9, got ' + result.peerSn);
    assert(result.initLens.length >= 2, 'expected more than one INIT round');
    for (let i = 0; i < result.chalLens.length; i++)
        assert(result.chalLens[i] <= result.initLens[i], 'CHALLENGE exceeded its INIT');
    return { rounds: result.initLens.length, kelBytes: identity.kel.length };
};

scenarios['rotation'] = async () => {
    const identity = makeIdentity({ events: 3 });
    const backend = memoryPins({ poolKelFloors: { [toh(identity.aid)]: 0 } });
    const store = new I.PinStore(backend);
    const result = await runFullSession('handshake', {
        server: { identity },
        client: (url) => ({ verifyPeer: (peer) => store.check(url, peer) }),
        after: (url, peer) => store.record(url, peer),
    });
    assert(result.state === P.POOL_STATE_ESTABLISHED, 'rotated KEL must be accepted');
    assert(result.peerAddr === toh(identity.addr), 'address survives rotation');
    assert(backend.map.get('poolKelFloors')[toh(identity.aid)] === 2,
           'floor must rise to key event 2');
    return { sn: result.peerSn, address: result.peerAddr };
};

scenarios['stale-kel'] = async () => {
    const identity = makeIdentity({ events: 3 });
    const backend = memoryPins({ poolKelFloors: { [toh(identity.aid)]: 2 } });
    const store = new I.PinStore(backend);
    const result = await runFullSession('refusal', {
        server: { identity, events: 2 },
        client: (url) => ({ verifyPeer: (peer) => store.check(url, peer) }),
    });
    assert(result.clientError && /stale/.test(result.clientError),
           'rolled-back KEL must be refused: ' + result.clientError);
    assert(!result.gotResponse, 'no RESPONSE to a rolled-back KEL');
    return { refused: result.clientError };
};

scenarios['pin-mismatch'] = async () => {
    const pinned = makeIdentity({ sec: 0 });
    let backend;
    const result = await runFullSession('refusal', {
        client: (url) => {
            backend = memoryPins({ poolPins: { [url]: { addr: toh(pinned.addr), user: false } } });
            const store = new I.PinStore(backend);
            return { verifyPeer: (peer) => store.check(url, peer) };
        },
    });
    assert(result.clientError && /pinned/.test(result.clientError),
           'a gateway with a new identity must be refused: ' + result.clientError);
    assert(!result.gotResponse, 'no RESPONSE to an unpinned identity');
    return { refused: result.clientError };
};

scenarios['data-exchange'] = async () => {
    const result = await runFullSession('data');
    assert(result.serverGot && result.serverGot.equals(Buffer.from(result.sent)),
        'server plaintext mismatch');
    assert(result.clientEcho && result.clientEcho.equals(Buffer.from(result.sent)),
        'client echo plaintext mismatch');
    return { bytes: result.sent.length, hmac: true, encrypted: true };
};

scenarios['tamper'] = async () => {
    const result = await runFullSession('tamper');
    assert(result.clientRejected, 'client must reject tampered packet');
    assert(!result.delivered, 'tampered payload must not be delivered');
    return { rejected: true };
};

scenarios['replay'] = async () => {
    const result = await runFullSession('replay');
    assert(result.replayRejected, 'replayed packet must be rejected');
    assert(result.delivered, 'original packet must be delivered once');
    return { rejected: true };
};

scenarios['fragmentation'] = async () => {
    const result = await runFullSession('frag');
    assert(result.serverGot && result.serverGot.equals(Buffer.from(result.bigMsg)),
        'server reassembled bytes mismatch');
    assert(result.clientDelivered && result.clientDelivered.length ===
        100 * 1024, 'fragmented message length mismatch');
    assert(result.clientDelivered.equals(Buffer.from(result.bigMsg)),
        'fragmented message bytes mismatch');
    return { fragments: result.fragCount, bytes: 100 * 1024 };
};

scenarios['http-proxy'] = async () => {
    const result = await runFullSession('http');
    assert(result.httpStatus === 200, 'HTTP status mismatch');
    assert(result.httpBody === 'POOL proxy works',
        'HTTP body mismatch');
    return { status: result.httpStatus, body: result.httpBody };
};

scenarios['keepalive'] = async () => {
    const result = await runFullSession('keepalive');
    assert(result.keepaliveCount === 3, 'expected 3 keepalive responses');
    return { requests: result.keepaliveCount, serverCloseHandled: true };
};

/* ---- receive credit (spec 14) ---- */

scenarios['credit-block'] = async () => {
    const entries = [{ channel: 0, max_msgs: 1, max_bytes: 65535 },
                     { channel: 255, max_msgs: 2 ** 53 - 1, max_bytes: 7 }];
    const enc = Buffer.from(P.encodeCreditBlock(entries));
    const want = Buffer.alloc(2 + 17 * 2);
    want.writeUInt16BE(2, 0);
    want[2] = 0;
    want.writeBigUInt64BE(1n, 3);
    want.writeBigUInt64BE(65535n, 11);
    want[19] = 255;
    want.writeBigUInt64BE(2n ** 53n - 1n, 20);
    want.writeBigUInt64BE(7n, 28);
    assert(enc.equals(want), 'credit block bytes');
    assert(JSON.stringify(P.decodeCreditBlock(enc)) === JSON.stringify(entries),
           'credit block round trip');
    assert(P.decodeCreditBlock(enc.subarray(0, enc.length - 1)) === null,
           'a block one byte short must be refused');
    assert(P.decodeCreditBlock(Buffer.concat([enc, Buffer.alloc(1)])) === null,
           'a block one byte long must be refused');
    const n65 = Buffer.alloc(2 + 17 * 65);
    n65.writeUInt16BE(65, 0);
    assert(P.decodeCreditBlock(n65) === null, 'more than 64 entries must be refused');
    assert(P.decodeCreditBlock(Buffer.from([0, 0])).length === 0, 'an empty block');
    let threw = false;
    try {
        P.encodeCreditBlock(new Array(65).fill(entries[0]));
    } catch (_) {
        threw = true;
    }
    assert(threw, 'encoding 65 entries must fail');
    return { bytes: enc.length };
};

scenarios['credit-wait'] = async () => {
    const r = await runFullSession('credit-wait',
                                   { server: { grants: [[0, 1000, 1 << 20]] } });
    const first = r.firstHb || [];
    const ch0 = first.find((e) => e.ch === 0);
    const ch1 = first.find((e) => e.ch === 1);
    assert(ch0 && ch1 && first.length === 2,
           'first HEARTBEAT must carry channels 0 and 1: ' + JSON.stringify(first));
    for (const e of [ch0, ch1])
        assert(e.m >= 1 && e.b >= 65535,
               'a grant below one maximum message: ' + JSON.stringify(e));
    assert(r.badHbs === 0, 'client sent a malformed HEARTBEAT');
    assert(r.waitedMs >= 600, 'send did not wait for credit (' + r.waitedMs + ' ms)');
    assert(r.serverGot && r.serverGot.toString() === 'waited-for-credit' &&
           r.gotChannel === 1, 'DATA on channel 1 once granted');
    assert(/channel 0/.test(r.unsub0 || ''), 'channel 0 must refuse unsubscribe');
    assert(JSON.stringify(r.channels) === '[0,1,7]',
           'subscribed channels ' + JSON.stringify(r.channels));
    assert(r.sub7 && r.sub7.m >= 1 && r.sub7.b >= 65535,
           'channel 7 limits must be told at once');
    return { firstHeartbeat: first, waitedMs: r.waitedMs, channel7: r.sub7 };
};

scenarios['credit-timeout'] = async () => {
    const r = await runFullSession('credit-timeout', {
        server: { grants: [[0, 1000, 1 << 20]] },
        client: () => ({ creditWaitMs: 400 }),
    });
    assert(/no credit/.test(r.clientError || ''),
           'send without credit must fail: ' + r.clientError);
    assert(r.stillUp, 'the session must survive a credit timeout');
    assert(r.serverGot && r.serverGot.toString() === 'channel-0-flows' &&
           r.gotChannel === 0, 'channel 0 must flow while channel 1 waits');
    return { error: r.clientError };
};

scenarios['credit-overrun'] = async () => {
    const r = await runFullSession('credit-overrun');
    assert(r.closeCode === 0x09, 'client must close with OVERLOAD, got ' + r.closeCode);
    assert(r.closeWhy === 'credit overrun', 'close reason ' + r.closeWhy);
    assert(r.delivered === 0, 'DATA past credit must not be delivered');
    assert(r.errors.some((e) => /credit/.test(e)), 'the overrun must be reported');
    return { closeCode: r.closeCode };
};

scenarios['credit-peer-overload'] = async () => {
    const r = await runFullSession('credit-peer-overload');
    assert(r.delivered === 20, 'DATA that arrived before the drop must be ' +
           'delivered: ' + r.delivered + ' of 20');
    assert(r.closeWhy === 'peer closed (code 0x09)',
           'a CLOSE right before the connection drops must still be read: ' +
           r.closeWhy + (r.errors.length ? ' [' + r.errors.join('; ') + ']' : ''));
    return { closeWhy: r.closeWhy, delivered: r.delivered };
};

scenarios['credit-malformed'] = async () => {
    const r = await runFullSession('credit-malformed', {
        server: { grants: [[0, 1000, 1 << 20]] },
        client: () => ({ creditWaitMs: 300 }),
    });
    assert(r.errors.some((e) => /malformed HEARTBEAT/.test(e)),
           'a malformed HEARTBEAT must be reported');
    assert(/no credit/.test(r.clientError || ''),
           'the grant in a malformed HEARTBEAT must be ignored');
    assert(r.stillUp, 'a malformed HEARTBEAT does not end the session');
    return { ignored: true };
};

scenarios['credit-flow'] = async () => {
    const r = await runFullSession('credit-flow');
    assert(r.clientDelivered && r.clientDelivered.equals(r.bigMsg),
           '3 MiB must arrive intact');
    assert(r.badHbs === 0, 'client sent a malformed HEARTBEAT');
    assert(r.longestWait < 2500, 'the sender waited ' + r.longestWait +
           ' ms for credit (rule 2 should tell at once)');
    assert(r.clientHbCount >= 3,
           'expected immediate credit HEARTBEATs, got ' + r.clientHbCount);
    assert(!r.errors.length, 'client errors: ' + r.errors.join('; '));
    return { bytes: r.bigMsg.length, ms: r.flowMs, longestWaitMs: r.longestWait,
             heartbeats: r.clientHbCount };
};

scenarios['gateway-fail'] = async () => {
    let failed = false;
    let message = '';
    try {
        const client = new clientMod.PoolClient({
            url: 'ws://127.0.0.1:1/closed',
        });
        await client.connect();
    } catch (e) {
        failed = true;
        message = e.message;
    }
    assert(failed, 'connection to dead gateway must fail');
    return { failed: true, message };
};

/* ---- full session runner (mock gateway + client via loopback WS) ---- */

async function readOnePacket(ws, state, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        if (state.pending.length >= 80) {
            const plen = state.pending.readUInt16BE(44);
            if (state.pending.length >= 80 + plen) {
                const pkt = Buffer.from(state.pending.subarray(0, 80 + plen));
                state.pending = state.pending.subarray(80 + plen);
                return pkt;
            }
        }
        const rem = deadline - Date.now();
        if (rem <= 0)
            throw new Error('timeout waiting for a client packet');
        const m = await ws.nextMessage(rem);
        if (!m || m[0] !== 0x01)
            continue;
        state.pending = Buffer.concat([state.pending, m.subarray(1)]);
    }
}

async function runFullSession(mode, opts = {}) {
    const server = new MockPoolServer(opts.server || {});
    const outcomes = {
        state: null, puzzle: false, proof: false,
        sent: null, serverGot: null, clientEcho: null,
        clientRejected: false, delivered: false,
        replayRejected: false, bigMsg: null, clientDelivered: null,
        fragCount: 0, httpStatus: null, httpBody: null,
        clientError: null, gotResponse: false, peerAddr: null, peerSn: null,
        serverAddr: toh(server.ident.addr), initLens: [], chalLens: [],
    };

    let activeWs = null;
    let serverErr = null;
    let resolveServerDone;
    const serverDone = new Promise((r) => { resolveServerDone = r; });
    const sockets = new Set();

    const { port, tcp } = await new Promise((resolve) => {
        const srv = net.createServer((sock) => {
            sockets.add(sock);
            sock.on('close', () => sockets.delete(sock));
            const ws = new RawWsClient(sock, { isServer: true });
            activeWs = ws;
            const state = { pending: Buffer.alloc(0) };

            const runServer = async () => {
                try {
                    for (let n = 0; n < 24 && !server.established; n++) {
                        const pkt = await readOnePacket(ws, state, 10000);
                        assert(((pkt[0] >> 4) & 0x0f) === KVER, 'expected POOL version ' + KVER);
                        const type = pkt[0] & 0x0f;
                        if (type === PKT.INIT) {
                            sendCtrl(ws, server.onInit(pkt));
                            continue;
                        }
                        assert(type === PKT.RESPONSE, 'unexpected handshake packet ' + type);
                        sendCtrl(ws, server.onResponse(pkt));
                    }
                    outcomes.puzzle = server.puzzleOk;
                    outcomes.proof = server.proofOk;
                    /* spec 14.2: limits as soon as the session is established */
                    if (server.established)
                        sendCtrl(ws, await server.heartbeat(server.grants));
                    await establishedPhase(ws, server, state, mode, outcomes);
                } catch (e) {
                    serverErr = e;
                    if (mode !== 'refusal')
                        log('server error: ' + e.message);
                } finally {
                    resolveServerDone();
                }
            };
            runServer();
        });
        srv.listen(0, '127.0.0.1', () => {
            resolve({ port: srv.address().port, tcp: srv });
        });
    });

    const url = `ws://127.0.0.1:${port}/`;
    const extra = opts.client ? opts.client(url) : {};
    const finish = () => {
        outcomes.gotResponse = server.gotResponse;
        outcomes.initLens = server.initLens;
        outcomes.chalLens = server.chalLens;
    };

    try {
        if (mode === 'refusal') {
            const client = new clientMod.PoolClient({ url, channel: 0, ...extra });
            try {
                await client.connect();
                outcomes.state = client.state;
                await client.close();
            } catch (e) {
                outcomes.clientError = e.message;
                outcomes.state = client.state;
            }
            await Promise.race([serverDone, new Promise((r) => setTimeout(r, 3000))]);
            finish();
            return outcomes;
        }

        if (mode === 'http') {
            const httpSess = new proxyMod.PoolHttpSession({ url, ...extra });
            await httpSess.connect();
            outcomes.state = httpSess.session.state;
            assert(httpSess.session.state === P.POOL_STATE_ESTABLISHED,
                'client not ESTABLISHED');
            assert(httpSess.peer && httpSess.peer.addrHex === outcomes.serverAddr,
                'HTTP session must expose the proven gateway address');
            const resp = await httpSess.fetch('http://pool.test/pool-test');
            outcomes.httpStatus = resp.status;
            outcomes.httpBody = await resp.text();
            await httpSess.close();
            await serverDone;
            if (serverErr) throw serverErr;
            finish();
            return outcomes;
        }

        if (mode === 'keepalive') {
            const httpSess = new proxyMod.PoolHttpSession({
                url, keepAlive: true, ...extra,
            });
            await httpSess.connect();
            assert(httpSess.established, 'keepalive session must be established');

            const r1 = await httpSess.fetch('http://pool.test/chunked');
            assert(r1.status === 200, 'r1 status mismatch');
            assert((await r1.text()) === 'chunk-one-two', 'r1 chunked body mismatch');
            assert(httpSess.established, 'session must stay open after chunked response');

            const [r2, r3] = await Promise.all([
                httpSess.fetch('http://pool.test/k1'),
                httpSess.fetch('http://pool.test/k2'),
            ]);
            assert(r2.status === 200 && (await r2.text()) === 'ok-k1', 'r2 mismatch');
            assert(r3.status === 200 && (await r3.text()) === 'ok-k2', 'r3 mismatch');
            assert(httpSess.established, 'session must stay open after concurrent fetches');

            for (let i = 0; i < 50 && httpSess.established; i++)
                await new Promise((r) => setTimeout(r, 50));
            assert(!httpSess.established, 'peer CLOSE must mark session closed');
            assert(!httpSess.session || !httpSess.session.established,
                'underlying client must not remain established');
            await httpSess.close();
            await serverDone;
            if (serverErr) throw serverErr;
            outcomes.keepaliveCount = 3;
            finish();
            return outcomes;
        }

        const client = new clientMod.PoolClient({ url, channel: 1, ...extra });
        const delivered = [];
        client.onData = (ch, bytes) => delivered.push(Buffer.from(bytes));
        const errors = [];
        const closes = [];
        client.onEvent = (kind, detail) => {
            if (kind === 'error')
                errors.push(String((detail && detail.message) || detail));
            if (kind === 'close')
                closes.push(String(detail));
        };

        await client.connect();
        outcomes.state = client.state;
        assert(client.state === P.POOL_STATE_ESTABLISHED,
            'client not ESTABLISHED');
        outcomes.peerAddr = client.peer && client.peer.addrHex;
        outcomes.peerSn = client.peer && client.peer.sn;
        if (opts.after)
            await opts.after(url, client.peer);

        if (mode === 'handshake') {
            await client.close();
            await serverDone;
            if (serverErr) throw serverErr;
            finish();
            return outcomes;
        }

        if (mode === 'data' || mode === 'frag') {
            const payload = mode === 'data'
                ? crypto.randomBytes(64)
                : crypto.randomBytes(100 * 1024);
            if (mode === 'data') outcomes.sent = payload;
            else outcomes.bigMsg = payload;

            await client.send(payload, 1);
            await waitModeResponse(mode, outcomes, delivered, client);
            await serverDone;
            if (serverErr) throw serverErr;
            finish();
            return outcomes;
        }

        if (mode.startsWith('credit-')) {
            await creditClient(mode, client, outcomes, delivered, errors, closes);
            await serverDone;
            if (client.established)
                await client.close();
            if (serverErr) throw serverErr;
            finish();
            return outcomes;
        }

        if (mode === 'tamper' || mode === 'replay') {
            await client.send(Buffer.from('trigger'), 1);
            const deadline = Date.now() + 5000;
            while (Date.now() < deadline) {
                if (mode === 'tamper' && errors.some((e) => e.includes('HMAC')))
                    break;
                if (mode === 'replay' && errors.some((e) => e.includes('replay')))
                    break;
                await new Promise((r) => setTimeout(r, 50));
            }
            if (mode === 'tamper') {
                outcomes.clientRejected = errors.some((e) =>
                    e.includes('HMAC'));
                outcomes.delivered = delivered.length > 0 &&
                    delivered.some((d) => d.includes('ping-payload'));
            } else {
                outcomes.replayRejected = errors.some((e) =>
                    e.includes('replay'));
                outcomes.delivered = delivered.length === 1 &&
                    delivered[0].toString() === 'ping-payload';
            }
            await client.close();
            await serverDone;
            if (serverErr) throw serverErr;
            finish();
            return outcomes;
        }

        finish();
        return outcomes;
    } finally {
        try { if (activeWs) activeWs.close(); } catch (_) {}
        /* a client that closed first leaves the socket half open */
        for (const s of sockets) {
            try { s.destroy(); } catch (_) {}
        }
        await new Promise((r) => tcp.close(r));
    }
}

function extractPkt(msg, state) {
    assert(msg[0] === 0x01, 'expected DATA control frame');
    const body = msg.subarray(1);
    state.pending = Buffer.concat([state.pending, body]);
    assert(state.pending.length >= 80, 'short packet');
    const plen = (state.pending[44] << 8) | state.pending[45];
    assert(state.pending.length >= 80 + plen, 'short packet payload');
    const pkt = state.pending.subarray(0, 80 + plen);
    state.pending = state.pending.subarray(80 + plen);
    return pkt;
}

function sendCtrl(ws, pkt) {
    ws.sendBinary(Buffer.concat([Buffer.from([0x01]), pkt]));
}

async function readPackets(ws, state, count, timeoutMs = 8000) {
    const pkts = [];
    const deadline = Date.now() + timeoutMs;
    while (pkts.length < count) {
        const rem = deadline - Date.now();
        if (rem <= 0)
            throw new Error('timeout waiting for client packets');
        const m = await ws.nextMessage(rem);
        if (!m || m[0] !== 0x01) continue;
        state.pending = Buffer.concat([state.pending, m.subarray(1)]);
        while (state.pending.length >= 80) {
            const plen = (state.pending[44] << 8) | state.pending[45];
            if (state.pending.length < 80 + plen) break;
            pkts.push(state.pending.subarray(0, 80 + plen));
            state.pending = state.pending.subarray(80 + plen);
        }
    }
    return pkts;
}

/* Next client packet, processed (HEARTBEATs and CLOSEs are recorded) */
async function nextClientPacket(ws, server, state, timeoutMs = 8000) {
    const r = server.processClientPacket(
        await readOnePacket(ws, state, Math.max(1, timeoutMs)));
    if (r.error)
        throw new Error('server rejected client packet: ' + r.error);
    return r;
}

/* Next client DATA; other packets are taken as they come */
async function nextClientData(ws, server, state, timeoutMs = 8000) {
    if (server.inbox.length)
        return server.inbox.shift();
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        const r = await nextClientPacket(ws, server, state,
                                         deadline - Date.now());
        if (r.hdr.type === PKT.DATA)
            return r;
    }
}

/* A sender that keeps to its peer's credit (spec 14.1): reads client
 * packets until ch has room for one more message of len bytes, then
 * counts the message */
async function awaitClientCredit(ws, server, state, ch, len, timeoutMs = 8000) {
    const t0 = Date.now();
    while (!server.canSend(ch, len)) {
        const rem = t0 + timeoutMs - Date.now();
        if (rem <= 0)
            throw new Error('no credit from the client on channel ' + ch);
        const r = await nextClientPacket(ws, server, state, rem);
        if (r.hdr.type === PKT.DATA)
            server.inbox.push(r);
    }
    server.longestWait = Math.max(server.longestWait, Date.now() - t0);
    server.charge(ch, len);
}

async function sendServerData(ws, server, state, ch, payload) {
    await awaitClientCredit(ws, server, state, ch, payload.length);
    sendCtrl(ws, await server.makePacket(P.POOL_PKT_DATA, 0, ch, payload));
}

async function sendServerFragmented(ws, server, state, channel, data) {
    const mtu = P.POOL_DEFAULT_MTU - P.POOL_HEADER_SIZE -
                P.POOL_TAG_SIZE - P.POOL_FRAG_HEADER_SIZE;
    const MAX_FRAG_MSG = 60000;
    let msgId = 1;
    for (let msgOff = 0; msgOff < data.length; msgOff += MAX_FRAG_MSG) {
        const seg = data.subarray(msgOff,
            Math.min(msgOff + MAX_FRAG_MSG, data.length));
        /* the whole message is charged before its first fragment */
        await awaitClientCredit(ws, server, state, channel, seg.length);
        if (seg.length <= mtu) {
            const pkt = await server.makePacket(P.POOL_PKT_DATA, 0,
                channel, seg, true);
            sendCtrl(ws, pkt);
            continue;
        }
        const id = msgId++;
        for (let off = 0; off < seg.length; off += mtu) {
            const chunk = seg.subarray(off, off + mtu);
            const last = off + mtu >= seg.length;
            const fhdr = P.encodeFragHeader(id, off, seg.length);
            const payload = Buffer.concat([Buffer.from(fhdr), chunk]);
            const flags = P.POOL_FLAG_FRAGMENT |
                          (last ? P.POOL_FLAG_LAST_FRAG : 0);
            const pkt = await server.makePacket(P.POOL_PKT_DATA, flags,
                channel, payload, true);
            sendCtrl(ws, pkt);
        }
    }
}

async function establishedPhase(ws, server, state, mode, outcomes) {
    if (mode === 'handshake' || mode === 'refusal')
        return;

    if (mode === 'frag') {
        const targetLen = 100 * 1024;
        const segments = new Map();
        const completed = [];
        let completedLen = 0;
        let count = 0;
        const deadline = Date.now() + 10000;

        while (completedLen < targetLen) {
            const rem = deadline - Date.now();
            if (rem <= 0)
                throw new Error('timeout waiting for fragmented message');
            const m = await ws.nextMessage(rem);
            if (!m || m[0] !== 0x01) continue;
            state.pending = Buffer.concat([state.pending, m.subarray(1)]);
            while (state.pending.length >= 80) {
                const plen = (state.pending[44] << 8) | state.pending[45];
                if (state.pending.length < 80 + plen) break;
                const pkt = state.pending.subarray(0, 80 + plen);
                state.pending = state.pending.subarray(80 + plen);

                const r = server.processClientPacket(pkt);
                if (r.error) throw new Error('server frag reject: ' + r.error);
                if ((r.hdr.flags & P.POOL_FLAG_FRAGMENT) === 0) continue;
                count++;
                const fh = P.decodeFragHeader(r.payload.subarray(0, 8));
                const body = r.payload.subarray(8);
                let entry = segments.get(fh.msg_id);
                if (!entry) {
                    entry = { buf: Buffer.alloc(fh.total_len), received: 0 };
                    segments.set(fh.msg_id, entry);
                }
                body.copy(entry.buf, fh.frag_offset);
                entry.received += body.length;
                if ((r.hdr.flags & P.POOL_FLAG_LAST_FRAG) &&
                    entry.received >= fh.total_len) {
                    completed.push(entry.buf);
                    completedLen += entry.buf.length;
                    segments.delete(fh.msg_id);
                }
            }
        }
        outcomes.fragCount = count;
        outcomes.serverGot = Buffer.concat(completed);
        await sendServerFragmented(ws, server, state, 1, outcomes.serverGot);
        return;
    }

    if (mode.startsWith('credit-'))
        return creditServer(mode, ws, server, state, outcomes);

    if (mode === 'keepalive') {
        const expectedPaths = ['/chunked', '/k1', '/k2'];
        for (const p of expectedPaths) {
            const res = await nextClientData(ws, server, state);
            const reqText = res.payload.toString('utf8');
            assert(reqText.startsWith(`GET ${p} HTTP/1.1\r\n`),
                'bad keepalive request path: ' + reqText.split('\r\n')[0]);
            assert(reqText.includes('connection: keep-alive'),
                'expected keep-alive header');
            let httpResp;
            if (p === '/chunked') {
                httpResp =
                    'HTTP/1.1 200 OK\r\n' +
                    'transfer-encoding: chunked\r\n' +
                    'connection: keep-alive\r\n\r\n' +
                    '6\r\nchunk-\r\n7\r\none-two\r\n0\r\n\r\n';
            } else {
                const body = p === '/k1' ? 'ok-k1' : 'ok-k2';
                httpResp =
                    'HTTP/1.1 200 OK\r\n' +
                    'content-type: text/plain\r\n' +
                    'connection: keep-alive\r\n' +
                    'content-length: ' + body.length + '\r\n\r\n' + body;
            }
            await sendServerData(ws, server, state, 1, Buffer.from(httpResp));
        }
        const closePkt = await server.makePacket(
            P.POOL_PKT_CLOSE, 0, 0, Buffer.alloc(0));
        sendCtrl(ws, closePkt);
        return;
    }

    const result0 = await nextClientData(ws, server, state);

    if (mode === 'data') {
        outcomes.serverGot = Buffer.from(result0.payload);
        await sendServerData(ws, server, state, 1, outcomes.serverGot);
        return;
    }

    if (mode === 'http') {
        const reqText = result0.payload.toString('utf8');
        assert(reqText.startsWith('GET /pool-test HTTP/1.1\r\n'),
            'bad request line: ' + reqText.split('\r\n')[0]);
        assert(reqText.includes('host: pool.test'),
            'missing host header');
        assert(reqText.includes('connection: close'),
            'missing connection close');
        const body = 'POOL proxy works';
        const httpResp = 'HTTP/1.1 200 OK\r\n' +
            'content-type: text/plain\r\n' +
            'content-length: ' + body.length + '\r\n\r\n' + body;
        await sendServerData(ws, server, state, 1, Buffer.from(httpResp));
        return;
    }

    if (mode === 'tamper') {
        await awaitClientCredit(ws, server, state, 1, 12);
        const pkt = await server.makePacket(P.POOL_PKT_DATA, 0, 1,
            Buffer.from('ping-payload'), true);
        const tampered = Buffer.from(pkt);
        tampered[82] ^= 0xff;
        sendCtrl(ws, tampered);
        return;
    }

    if (mode === 'replay') {
        await awaitClientCredit(ws, server, state, 1, 12);
        const pkt = await server.makePacket(P.POOL_PKT_DATA, 0, 1,
            Buffer.from('ping-payload'), true);
        sendCtrl(ws, pkt);
        await new Promise((r) => setTimeout(r, 200));
        sendCtrl(ws, pkt);
    }
}

async function waitModeResponse(mode, outcomes, delivered, client) {
    if (mode === 'data') {
        for (let i = 0; i < 50 && delivered.length === 0; i++)
            await new Promise((r) => setTimeout(r, 100));
        outcomes.clientEcho = delivered[0] || null;
        await client.close();
    } else if (mode === 'frag') {
        let total = 0;
        for (let i = 0; i < 100; i++) {
            total = delivered.reduce((acc, b) => acc + b.length, 0);
            if (total >= 100 * 1024) break;
            await new Promise((r) => setTimeout(r, 100));
        }
        outcomes.clientDelivered = Buffer.concat(delivered);
        await client.close();
    }
}

/* ---- receive credit (spec 14): the mock gateway's side ---- */

async function creditServer(mode, ws, server, state, outcomes) {
    if (mode === 'credit-wait') {
        /* the client's limits arrive as soon as it is established (14.2) */
        while (server.clientHbs.length === 0) {
            const r = await nextClientPacket(ws, server, state);
            if (r.hdr.type === PKT.DATA)
                server.inbox.push(r);
        }
        outcomes.firstHb = server.clientHbs[0];
        /* nothing on channel 1 while the client has no credit there */
        let early = null;
        try {
            early = await nextClientData(ws, server, state, 800);
        } catch (_) { /* nothing came, as it should */ }
        assert(!early, 'client sent DATA on channel ' +
               (early && early.hdr.channel) + ' without credit');
        sendCtrl(ws, await server.heartbeat([[1, 1, 65535]]));
        const d = await nextClientData(ws, server, state, 5000);
        outcomes.serverGot = Buffer.from(d.payload);
        outcomes.gotChannel = d.hdr.channel;
        /* a channel subscribed later is told at once */
        const t0 = Date.now();
        while (!server.clientHbs.some((es) => es.some((e) => e.ch === 7)))
            await nextClientPacket(ws, server, state, t0 + 5000 - Date.now());
        outcomes.sub7 = server.clientHbs.flat().find((e) => e.ch === 7);
        outcomes.badHbs = server.badHbs;
        return;
    }
    if (mode === 'credit-timeout') {
        const d = await nextClientData(ws, server, state, 5000);
        outcomes.serverGot = Buffer.from(d.payload);
        outcomes.gotChannel = d.hdr.channel;
        return;
    }
    if (mode === 'credit-overrun') {
        /* DATA on a channel the client never subscribed: no credit there */
        sendCtrl(ws, await server.makePacket(P.POOL_PKT_DATA, 0, 5,
                                             Buffer.from('uninvited')));
        const t0 = Date.now();
        while (server.closes.length === 0)
            await nextClientPacket(ws, server, state, t0 + 5000 - Date.now());
        outcomes.closeCode = server.closes[0].length ? server.closes[0][0] : null;
        return;
    }
    if (mode === 'credit-peer-overload') {
        /* as an engine does after an overrun (spec 14.5): CLOSE OVERLOAD,
         * and the connection goes right behind it */
        for (let i = 0; i < 20; i++)
            await sendServerData(ws, server, state, 1, Buffer.alloc(1000, i));
        sendCtrl(ws, await server.makePacket(PKT.CLOSE, 0, 0, Buffer.from([0x09])));
        ws.sock.end();      /* no WebSocket close frame: code 1006 */
        return;
    }
    if (mode === 'credit-malformed') {
        /* a grant for channel 1 with a stray byte after the block */
        sendCtrl(ws, await server.heartbeat([[1, 1000, 1 << 20]], 1));
        return;
    }
    if (mode === 'credit-flow') {
        const data = crypto.randomBytes(3 * 1024 * 1024);
        outcomes.bigMsg = data;
        const t0 = Date.now();
        await sendServerFragmented(ws, server, state, 1, data);
        outcomes.flowMs = Date.now() - t0;
        outcomes.longestWait = server.longestWait;
        outcomes.clientHbCount = server.clientHbs.length;
        outcomes.badHbs = server.badHbs;
        return;
    }
    throw new Error('unknown credit mode ' + mode);
}

/* ---- receive credit (spec 14): the extension client's side ---- */

async function creditClient(mode, client, outcomes, delivered, errors, closes) {
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    if (mode === 'credit-wait') {
        const t0 = Date.now();
        await client.send(Buffer.from('waited-for-credit'), 1);
        outcomes.waitedMs = Date.now() - t0;
        try {
            client.unsubscribe(0);
        } catch (e) {
            outcomes.unsub0 = e.message;
        }
        client.subscribe(7);
        outcomes.channels = client.channels;
        return;
    }
    if (mode === 'credit-timeout') {
        try {
            await client.send(Buffer.from('no-credit'), 1);
        } catch (e) {
            outcomes.clientError = e.message;
        }
        outcomes.stillUp = client.established;
        await client.send(Buffer.from('channel-0-flows'), 0);
        return;
    }
    if (mode === 'credit-overrun') {
        for (let i = 0; i < 100 && closes.length === 0; i++)
            await sleep(50);
        outcomes.closeWhy = closes[0] || null;
        outcomes.delivered = delivered.length;
        outcomes.errors = errors.slice();
        return;
    }
    if (mode === 'credit-peer-overload') {
        for (let i = 0; i < 100 && closes.length === 0; i++)
            await sleep(50);
        outcomes.closeWhy = closes[0] || null;
        outcomes.errors = errors.slice();
        outcomes.delivered = delivered.length;
        return;
    }
    if (mode === 'credit-malformed') {
        for (let i = 0; i < 50 &&
             !errors.some((e) => /malformed HEARTBEAT/.test(e)); i++)
            await sleep(50);
        outcomes.errors = errors.slice();
        try {
            await client.send(Buffer.from('x'), 1);
        } catch (e) {
            outcomes.clientError = e.message;
        }
        outcomes.stillUp = client.established;
        return;
    }
    if (mode === 'credit-flow') {
        const want = 3 * 1024 * 1024;
        for (let i = 0; i < 300; i++) {
            if (delivered.reduce((n, b) => n + b.length, 0) >= want)
                break;
            await sleep(50);
        }
        outcomes.clientDelivered = Buffer.concat(delivered);
        outcomes.errors = errors.slice();
        return;
    }
    throw new Error('unknown credit mode ' + mode);
}

/* ---- assert helper ---- */

function assert(cond, msg) {
    if (!cond)
        throw new Error('assertion failed: ' + msg);
}

/* ---- main ---- */

const which = process.argv[2] || 'all';
const names = which === 'all' ? Object.keys(scenarios) : [which];
const results = [];
let failed = 0;

for (const name of names) {
    try {
        const r = await scenarios[name]();
        results.push({ name, ok: true, detail: r });
        log(`  ✔ ${name}`);
    } catch (e) {
        failed++;
        results.push({ name, ok: false, error: e.message });
        log(`  ✘ ${name}: ${e.message}`);
    }
}

process.stdout.write(JSON.stringify({ failed, results }, null, 2));
process.exit(failed ? 1 : 0);
