/*
 * ext-test.js - Node test harness for the POOL browser extension
 *
 * Runs INSIDE Node (not the browser) to exercise the extension's
 * protocol + crypto + client modules against a kernel-faithful mock
 * POOL server (server-side handshake behavior copied from
 * linux/pool_session.c).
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

const P = proto;
const C = cryptoMod;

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

/* ---- kernel-faithful server crypto (pure Node crypto) ---- */

const ksha256 = (b) => crypto.createHash('sha256').update(b).digest();
const khmac = (key, data) =>
    crypto.createHmac('sha256', key).update(data).digest();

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
            key: Buffer.concat([SPKI_X25519_PREFIX, peerPub]),
            format: 'der', type: 'spki',
        }),
    });
}

function kernelAEAD(key, nonce, plaintext) {
    const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce);
    const ct = cipher.update(plaintext);
    cipher.final();
    const tag = cipher.getAuthTag();
    return Buffer.concat([ct, tag]);
}

function kernelAeadOpen(key, nonce, ctAndTag) {
    const tag = ctAndTag.subarray(ctAndTag.length - 16);
    const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
    const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonce);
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

/* ---- mock kernel server session (mirrors pool_session_accept) ---- */

class MockPoolServer {
    constructor() {
        this.sessionId = crypto.randomBytes(16);
        this.kp = kernelX25519Keypair();
        this.shared = null;
        this.sessionKey = null;
        this.hmacKey = null;
        this.seqKey = null;
        this.localSeq = 0n;
        this.remoteSeq = 0n;
        this.expectedRemoteSeq = 0;
    }

    async makePacket(type, flags, channel, payload, established) {
        this.localSeq = this.localSeq + 1n;
        const seq = Number(this.localSeq % 0x10000000000000n);
        let wirePayload = payload || Buffer.alloc(0);
        let fl = flags || 0;
        if (wirePayload.length > 0 && established) {
            const nonce = kernelAEADNonce(this.hmacKey, seq);
            wirePayload = kernelAEAD(this.sessionKey, nonce, wirePayload);
            fl |= P.POOL_FLAG_ENCRYPTED;
        }
        const hdr = {
            version: P.POOL_VERSION, type, flags: fl,
            seq, ack: Number(this.remoteSeq),
            session_id: this.sessionId,
            timestamp: 12345,
            payload_len: wirePayload.length,
            channel: channel || 0,
            hmac: Buffer.alloc(32),
        };
        let wire = Buffer.from(P.encodeHeader(hdr));
        if (wirePayload.length)
            wire = Buffer.concat([wire, wirePayload]);
        if (established) {
            const mac = khmac(this.hmacKey, wire);
            wire.set(mac, P.POOL_HEADER_SIZE - 32);
        }
        return wire;
    }

    processClientPacket(pkt) {
        const hdr = P.decodeHeader(pkt);
        let payload = pkt.length > P.POOL_HEADER_SIZE
            ? pkt.subarray(P.POOL_HEADER_SIZE) : Buffer.alloc(0);

        const established = true;
        if (established && hdr.type !== P.POOL_PKT_RESPONSE &&
            hdr.type !== P.POOL_PKT_ACK) {
            const hzh = P.encodeHeader({ ...hdr, hmac: new Uint8Array(32) });
            const buf = Buffer.concat([Buffer.from(hzh), payload]);
            const expect = khmac(this.hmacKey, buf);
            if (!macsEqual(expect, hdr.hmac)) {
                return { error: 'HMAC verification failed' };
            }
        }
        if (payload.length && (hdr.flags & P.POOL_FLAG_ENCRYPTED)) {
            try {
                payload = kernelAeadOpen(this.sessionKey,
                    kernelAEADNonce(this.hmacKey, hdr.seq), payload);
            } catch (e) {
                return { error: 'decryption failed: ' + e.message };
            }
        }
        if (hdr.seq >= this.expectedRemoteSeq) {
            this.expectedRemoteSeq = hdr.seq + 1;
        }
        this.remoteSeq = BigInt(hdr.seq);
        return { hdr, payload };
    }
}

function macsEqual(a, b) {
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/* ---- Scenarios ---- */

const scenarios = {};

scenarios['manifest'] = async () => {
    const fs = await import('node:fs');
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
    const fs = await import('node:fs');
    const files = ['pool-crypto.js', 'pool-proto.js', 'pool-client.js',
                   'gateway.js', 'proxy.js'];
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
                          'HKDF']) {
        assert(src.includes(needle), 'missing suite primitive: ' + needle);
    }
    return { suite: ['X25519', 'ChaCha20-Poly1305', 'HMAC-SHA256',
                     'HKDF-SHA256'] };
};

scenarios['header-wire-format'] = async () => {
    const hdr = {
        version: 1, type: P.POOL_PKT_DATA, flags: 0x0101,
        seq: 0x1122334455, ack: 0x99aabbccddee,
        session_id: Buffer.alloc(16, 0xAB),
        timestamp: 0x123456789a,
        payload_len: 0x1234, channel: 7,
        hmac: Buffer.alloc(32, 0xCD),
    };
    const wire = Buffer.from(P.encodeHeader(hdr));
    assert(wire.length === 80, 'header must be 80 bytes');
    assert(wire[0] === 0x13, 'ver_type byte');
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
    return { bytes: 80 };
};

scenarios['hkdf-labels'] = async () => {
    const ikm = crypto.randomBytes(32);
    const ext = await C.deriveKeys(ikm);
    const kSession = kernelHkdf(ikm, Buffer.from('pool-session-key'), 32);
    const kHmac = kernelHkdf(ikm, Buffer.from('pool-hmac-key'), 32);
    const kSeq = kernelHkdf(ikm, Buffer.from('pool-seq-key'), 32);
    assert(Buffer.from(ext.session_key).equals(kSession),
        'session_key mismatch');
    assert(Buffer.from(ext.hmac_key).equals(kHmac), 'hmac_key mismatch');
    assert(Buffer.from(ext.seq_key).equals(kSeq), 'seq_key mismatch');
    return { labels: ['pool-session-key', 'pool-hmac-key', 'pool-seq-key'] };
};

scenarios['aead-nonce'] = async () => {
    const hmacKey = Buffer.from([1, 2, 3, 4, 5, 6]);
    const nonce = C.aeadNonce(hmacKey, 0x0102030405);
    const exp = Buffer.concat([hmacKey.subarray(0, 4),
        Buffer.from([0, 0, 0, 1, 2, 3, 4, 5])]);
    assert(Buffer.from(nonce).equals(exp), 'nonce mismatch');
    return { nonce: Buffer.from(nonce).toString('hex') };
};

scenarios['handshake'] = async () => {
    const result = await runFullSession('handshake');
    assert(result.puzzle, 'puzzle must be solved');
    assert(result.proof, 'proof must be verified');
    return { state: result.state, puzzle: result.puzzle, proof: result.proof };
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

/* ---- full session runner (mock server + client via loopback WS) ---- */

async function runFullSession(mode) {
    const server = new MockPoolServer();
    const outcomes = {
        state: null, puzzle: false, proof: false,
        sent: null, serverGot: null, clientEcho: null,
        clientRejected: false, delivered: false,
        replayRejected: false, bigMsg: null, clientDelivered: null,
        fragCount: 0, httpStatus: null, httpBody: null,
    };

    let activeWs = null;
    let serverErr = null;
    let resolveServerDone;
    const serverDone = new Promise((r) => { resolveServerDone = r; });

    const { port, tcp } = await new Promise((resolve) => {
        const srv = net.createServer((sock) => {
            const ws = new RawWsClient(sock, { isServer: true });
            activeWs = ws;
            const state = { pending: Buffer.alloc(0) };

            const runServer = async () => {
                try {
                    const first = await ws.nextMessage(10000);
                    const pkt0 = extractPkt(first, state);
                    const hdr0 = P.decodeHeader(pkt0);
                    assert(hdr0.type === P.POOL_PKT_INIT, 'expected INIT');
                    const initPl = P.decodeInitPayload(pkt0.subarray(80));

                    server.kp = kernelX25519Keypair();
                    server.sessionId = crypto.randomBytes(16);
                    const seed = crypto.randomBytes(32);
                    const chalPl = P.encodeChallengePayload(
                        server.kp.pub, seed, P.POOL_PUZZLE_DIFFICULTY,
                        Buffer.alloc(32));

                    server.shared = kernelX25519Shared(server.kp.priv,
                        initPl.client_pubkey);
                    server.sessionKey = kernelHkdf(server.shared,
                        Buffer.from('pool-session-key'), 32);
                    server.hmacKey = kernelHkdf(server.shared,
                        Buffer.from('pool-hmac-key'), 32);
                    server.seqKey = kernelHkdf(server.shared,
                        Buffer.from('pool-seq-key'), 32);
                    server.localSeq = BigInt(crypto.randomBytes(6).readUIntBE(0, 6));

                    const chalPkt = await server.makePacket(
                        P.POOL_PKT_CHALLENGE, 0, 0, Buffer.from(chalPl),
                        false);
                    sendCtrl(ws, chalPkt);

                    const second = await ws.nextMessage(10000);
                    const pktR = extractPkt(second, state);
                    const resR = server.processClientPacket(pktR);
                    assert(!resR.error,
                        'server RESPONSE decrypt failed: ' + resR.error);
                    assert(resR.hdr.type === P.POOL_PKT_RESPONSE,
                        'expected RESPONSE');
                    const respPl = P.decodeResponsePayload(resR.payload);

                    const hash = ksha256(Buffer.concat([
                        seed, Buffer.from(respPl.puzzle_solution)]));
                    let ok = true;
                    for (let i = 0; i < P.POOL_PUZZLE_DIFFICULTY / 8; i++) {
                        if (hash[i] !== 0) { ok = false; break; }
                    }
                    assert(ok, 'server: puzzle invalid');
                    outcomes.puzzle = true;

                    const expectProof = khmac(server.shared,
                        server.sessionId);
                    assert(crypto.timingSafeEqual(expectProof,
                        Buffer.from(respPl.proof)),
                        'server: proof mismatch');
                    outcomes.proof = true;

                    const ack = await server.makePacket(P.POOL_PKT_ACK,
                        0, 0, null, true);
                    sendCtrl(ws, ack);

                    await establishedPhase(ws, server, state, mode, outcomes);
                } catch (e) {
                    serverErr = e;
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

    try {
        if (mode === 'http') {
            const httpSess = new proxyMod.PoolHttpSession({
                url: `ws://127.0.0.1:${port}/`,
            });
            await httpSess.connect();
            outcomes.state = httpSess.session.state;
            assert(httpSess.session.state === P.POOL_STATE_ESTABLISHED,
                'client not ESTABLISHED');
            const resp = await httpSess.fetch('http://pool.test/pool-test');
            outcomes.httpStatus = resp.status;
            outcomes.httpBody = await resp.text();
            await httpSess.close();
            await serverDone;
            if (serverErr) throw serverErr;
            return outcomes;
        }

        const client = new clientMod.PoolClient({
            url: `ws://127.0.0.1:${port}/`,
            channel: 0,
        });
        const delivered = [];
        client.onData = (ch, bytes) => delivered.push(Buffer.from(bytes));
        const errors = [];
        client.onEvent = (kind, detail) => {
            if (kind === 'error')
                errors.push(String((detail && detail.message) || detail));
        };

        await client.connect();
        outcomes.state = client.state;
        assert(client.state === P.POOL_STATE_ESTABLISHED,
            'client not ESTABLISHED');

        if (mode === 'handshake') {
            await client.close();
            await serverDone;
            if (serverErr) throw serverErr;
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
            return outcomes;
        }

        return outcomes;
    } finally {
        try { if (activeWs) activeWs.close(); } catch (_) {}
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

async function sendServerFragmented(ws, server, channel, data) {
    const mtu = P.POOL_DEFAULT_MTU - P.POOL_HEADER_SIZE -
                P.POOL_TAG_SIZE - P.POOL_FRAG_HEADER_SIZE;
    const MAX_FRAG_MSG = 60000;
    let msgId = 1;
    for (let msgOff = 0; msgOff < data.length; msgOff += MAX_FRAG_MSG) {
        const seg = data.subarray(msgOff,
            Math.min(msgOff + MAX_FRAG_MSG, data.length));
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
    if (mode === 'handshake')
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
        await sendServerFragmented(ws, server, 1, outcomes.serverGot);
        return;
    }

    const pkts = await readPackets(ws, state, 1);
    const result0 = server.processClientPacket(pkts[0]);
    if (result0.error)
        throw new Error('server rejected client packet: ' + result0.error);

    if (mode === 'data') {
        outcomes.serverGot = Buffer.from(result0.payload);
        const echo = await server.makePacket(P.POOL_PKT_DATA, 0, 1,
            outcomes.serverGot, true);
        sendCtrl(ws, echo);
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
        const echo = await server.makePacket(P.POOL_PKT_DATA, 0, 1,
            Buffer.from(httpResp), true);
        sendCtrl(ws, echo);
        return;
    }

    if (mode === 'tamper') {
        const pkt = await server.makePacket(P.POOL_PKT_DATA, 0, 1,
            Buffer.from('ping-payload'), true);
        const tampered = Buffer.from(pkt);
        tampered[82] ^= 0xff;
        sendCtrl(ws, tampered);
        return;
    }

    if (mode === 'replay') {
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
