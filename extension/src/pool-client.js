/*
 * pool-client.js - POOL client engine for the browser extension
 *
 * Implements the full POOL v1 client protocol over a PoolGateway
 * transport: INIT → CHALLENGE → RESPONSE → ACK handshake, then
 * established-session DATA send/recv with per-packet HMAC + AEAD,
 * anti-replay window, heartbeat, rekey handling, and CLOSE teardown.
 *
 * Every byte on the wire matches the kernel implementation
 * (linux/pool_session.c + pool_net.c + pool_crypto.c):
 *   - HMAC over header (zeroed HMAC field) + wire payload, computed
 *     only in ESTABLISHED state
 *   - HMAC verification skipped on RESPONSE/ACK (handshake completion)
 *   - AEAD nonce = hmac_key[0..3] || seq_be64 (C01)
 *   - local_seq: RNG-initialized at key derivation, +1 per packet
 *   - ack field carries the last received peer sequence
 *   - REKEY payload = 32-byte new ephemeral pubkey; receiver re-derives
 *     via ECDH(local_priv, new_pub) — kernel pool_session.c RX path
 */

'use strict';

import * as P from './pool-proto.js';
import { PoolGateway } from './gateway.js';
import {
    deriveKeys, generateX25519KeyPair, x25519Shared,
    aeadEncrypt, aeadDecrypt, aeadNonce,
    hmacSha256, hmacVerify, computeProof, solvePuzzle, zeroize,
} from './pool-crypto.js';

const REPLAY_WINDOW = 64; /* N02: anti-replay window (kernel) */
const HEARTBEAT_INTERVAL_MS = P.POOL_HEARTBEAT_SEC * 1000;
const HANDSHAKE_TIMEOUT_MS = 30000;
const MAX_SAFE_U64 = 0x10000000000000; /* 2^52: keep seq in Number range */

function nowNs() {
    return Math.floor(performance.now() * 1e6);
}

function randomSeq() {
    const rnd = new Uint8Array(8);
    crypto.getRandomValues(rnd);
    let v = 0;
    for (let i = 0; i < 8; i++)
        v = v * 256 + rnd[i];
    v = v % MAX_SAFE_U64;
    return v === 0 ? 1 : v;
}

/**
 * PoolClient — one POOL session to one gateway.
 *
 * Options:
 *   url       gateway WebSocket URL (ws:// or wss://)
 *   channel   POOL channel for application data (default 0)
 *   onEvent   fn(kind, detail) — 'state' | 'data' | 'telemetry' |
 *             'error' | 'close'
 *   onData    fn(channel, bytes) — application data delivery
 */
export class PoolClient {
    constructor(opts) {
        if (!opts || !opts.url)
            throw new Error('gateway url required');
        this.url = opts.url;
        this.channel = opts.channel || 0;
        this.onEvent = opts.onEvent || null;
        this.onData = opts.onData || null;

        /* state machine (common/pool_state.c) */
        this.state = P.POOL_STATE_IDLE;

        /* crypto material */
        this.keyPair = null;        /* { publicKey, keyPair } */
        this.sharedSecret = null;
        this.sessionKey = null;
        this.hmacKey = null;
        this.seqKey = null;

        /* session */
        this.sessionId = new Uint8Array(P.POOL_SESSION_ID_SIZE);
        this.localSeq = 0;
        this.remoteSeq = 0;
        this.expectedRemoteSeq = 0;
        this.packetsSinceRekey = 0;
        this.rekeyCount = 0;

        /* stats */
        this.packetsSent = 0;
        this.packetsRecv = 0;
        this.bytesSent = 0;
        this.bytesRecv = 0;
        this.packetsLost = 0;
        this.rttNs = 0;
        this.lastSendTs = 0;
        this.establishedAt = 0;
        this.errors = 0;

        /* fragmentation & replay tracking */
        this.nextMsgId = 1;
        this.rxReassembly = new Map();
        this.rxSeenSeqs = new Set();

        this._gateway = null;
        this._heartbeatTimer = null;
        this._destroyed = false;
        this._queue = Promise.resolve(); /* serial RX processing */
        this._handshakeDone = null;
    }

    /* ---- lifecycle ---- */

    /**
     * Connect to the gateway and run the POOL handshake.
     * Resolves when ESTABLISHED (RESPONSE sent and ACK received).
     */
    async connect() {
        if (this.state !== P.POOL_STATE_IDLE)
            throw new Error('client not idle');
        this._destroyed = false;

        /* Fixed suite: fail hard if any primitive is unavailable */
        this.keyPair = await generateX25519KeyPair();

        const gateway = new PoolGateway(this.url);
        gateway.onPktBytes = (b) => this._enqueuePkt(b);
        gateway.onClose = (why) => this._onGatewayClosed(why);
        gateway.onError = (e) => this._emit('error', e);
        this._gateway = gateway;
        await gateway.connect(HANDSHAKE_TIMEOUT_MS);

        /* send INIT (plaintext, pre-establishment) */
        this.state = P.stateTransition(this.state, P.POOL_PKT_INIT);
        this._emit('state', this.state);

        const initPl = P.encodeInitPayload(
            this.keyPair.publicKey, new Uint8Array(P.POOL_ADDR_SIZE));
        await this._sendPacket(P.POOL_PKT_INIT, 0, 0, initPl);

        /* await CHALLENGE → RESPONSE → ACK */
        await new Promise((resolve, reject) => {
            this._handshakeDone = { resolve, reject };
            this._handshakeTimer = setTimeout(() => {
                this._failHandshake(new Error('handshake timeout'));
            }, HANDSHAKE_TIMEOUT_MS);
        });
        return this;
    }

    _finishHandshake() {
        if (this._handshakeDone) {
            const done = this._handshakeDone;
            this._handshakeDone = null;
            clearTimeout(this._handshakeTimer);
            done.resolve();
        }
    }

    _failHandshake(err) {
        if (this._handshakeDone) {
            const done = this._handshakeDone;
            this._handshakeDone = null;
            clearTimeout(this._handshakeTimer);
            done.reject(err);
        }
        this._teardown('handshake failed');
    }

    _onGatewayClosed(why) {
        if (this.state === P.POOL_STATE_ESTABLISHED) {
            this._emit('error', new Error('gateway closed: ' + why));
            this._emit('close', why);
        } else if (this._handshakeDone) {
            this._failHandshake(new Error('gateway closed: ' + why));
            return;
        }
        this._teardown('gateway closed');
    }

    /* ---- serial RX queue ---- */

    _enqueuePkt(pkt) {
        this._queue = this._queue
            .then(() => this._processIncoming(pkt))
            .catch((e) => {
                this.errors++;
                this._emit('error', e);
            });
    }

    /* ---- send path (mirrors pool_net_send_packet) ---- */

    async _sendPacket(type, flags, channel, payload) {
        if (this._destroyed)
            throw new Error('client destroyed');

        const seq = ++this.localSeq;
        this.packetsSinceRekey++;

        const established = this.state === P.POOL_STATE_ESTABLISHED;
        let wirePayload = payload || new Uint8Array(0);
        let wireFlags = flags >>> 0;

        if (wirePayload.length > 0 && established) {
            const nonce = aeadNonce(this.hmacKey, seq);
            wirePayload = await aeadEncrypt(this.sessionKey, nonce,
                                            wirePayload);
            wireFlags |= P.POOL_FLAG_ENCRYPTED;
        }

        const hdr = {
            version: P.POOL_VERSION,
            type,
            flags: wireFlags,
            seq,
            ack: this.remoteSeq,
            session_id: this.sessionId,
            timestamp: nowNs(),
            payload_len: wirePayload.length,
            channel: channel || 0,
            hmac: new Uint8Array(P.POOL_HMAC_SIZE),
        };

        let wire = P.encodeHeader(hdr);
        if (wirePayload.length > 0)
            wire = P.concatBytes(wire, wirePayload);

        if (established) {
            const mac = await hmacSha256(this.hmacKey, wire);
            wire.set(mac, P.POOL_HEADER_SIZE - P.POOL_HMAC_SIZE);
        }

        this.lastSendTs = hdr.timestamp;
        this.packetsSent++;
        this.bytesSent += wire.length;
        this._gateway.sendPktBytes(wire);
        return seq;
    }

    /* ---- receive path (mirrors pool_net_recv_packet + RX thread) ---- */

    async _processIncoming(pkt) {
        if (this._destroyed)
            return;
        const hdr = P.decodeHeader(pkt);
        if (hdr.version !== P.POOL_VERSION) {
            this._emit('error', new Error('version mismatch: ' +
                                          hdr.version));
            return;
        }

        /* state-machine validation (RT-S05) */
        if (!P.stateValidPkt(this.state, hdr.type)) {
            this._emit('error', new Error('invalid packet type ' +
                hdr.type + ' in state ' + this.state));
            return;
        }

        let payload = pkt.length > P.POOL_HEADER_SIZE
            ? new Uint8Array(pkt.subarray(P.POOL_HEADER_SIZE))
            : new Uint8Array(0);
        if (hdr.payload_len !== payload.length) {
            this._emit('error', new Error('payload length mismatch'));
            return;
        }

        const established = this.state === P.POOL_STATE_ESTABLISHED;

        /* HMAC check — skip RESPONSE/ACK during handshake completion */
        if (established && hdr.type !== P.POOL_PKT_RESPONSE &&
            hdr.type !== P.POOL_PKT_ACK) {
            const hzh = P.encodeHeader({ ...hdr,
                hmac: new Uint8Array(P.POOL_HMAC_SIZE) });
            const ok = await hmacVerify(this.hmacKey,
                P.concatBytes(hzh, payload), hdr.hmac);
            if (!ok) {
                this.errors++;
                this._emit('error', new Error('HMAC verification failed ' +
                    '(type=' + hdr.type + ')'));
                return;
            }
        }

        /* decrypt */
        if (payload.length > 0 && (hdr.flags & P.POOL_FLAG_ENCRYPTED)) {
            try {
                payload = await aeadDecrypt(
                    this.sessionKey, aeadNonce(this.hmacKey, hdr.seq),
                    payload);
            } catch (e) {
                this.errors++;
                this._emit('error', new Error('decryption failed: ' +
                    (e && e.message)));
                return;
            }
        }

        /* anti-replay + loss accounting (N02) */
        if (established && !this._trackRemoteSeq(hdr.seq))
            return;

        this.packetsRecv++;
        this.bytesRecv += P.POOL_HEADER_SIZE + payload.length;

        switch (hdr.type) {
        case P.POOL_PKT_CHALLENGE:
            return this._handleChallenge(hdr, payload);
        case P.POOL_PKT_ACK:
            return this._handleAck(hdr);
        case P.POOL_PKT_DATA:
            return this._handleData(hdr, payload);
        case P.POOL_PKT_HEARTBEAT:
            return this._handleHeartbeat(hdr, payload);
        case P.POOL_PKT_REKEY:
            return this._handleRekey(hdr, payload);
        case P.POOL_PKT_CLOSE:
            return this._handleClose(hdr);
        default:
            /* CONFIG/ROLLBACK/DISCOVER/JOURNAL/INTEGRITY: the browser
             * client takes no action (kernel logs pr_debug and moves on) */
            break;
        }
    }

    _trackRemoteSeq(seq) {
        if (this.rxSeenSeqs.has(seq) ||
            (seq < this.expectedRemoteSeq &&
             this.expectedRemoteSeq - seq > REPLAY_WINDOW)) {
            this.errors++;
            this._emit('error', new Error('replay-window violation ' +
                '(seq=' + seq + ' expected=' + this.expectedRemoteSeq + ')'));
            return false;
        }
        this.rxSeenSeqs.add(seq);
        if (this.expectedRemoteSeq > 0 && seq > this.expectedRemoteSeq)
            this.packetsLost += seq - this.expectedRemoteSeq;
        if (seq >= this.expectedRemoteSeq)
            this.expectedRemoteSeq = seq + 1;
        this.remoteSeq = seq;
        if (this.rxSeenSeqs.size > REPLAY_WINDOW * 2) {
            const floor = this.expectedRemoteSeq - REPLAY_WINDOW;
            for (const seen of this.rxSeenSeqs) {
                if (seen < floor)
                    this.rxSeenSeqs.delete(seen);
            }
        }
        return true;
    }

    /* ---- handshake handlers ---- */

    async _handleChallenge(hdr, payload) {
        if (this.state !== P.POOL_STATE_INIT_SENT)
            return;
        const chal = P.decodeChallengePayload(payload);

        /* Save session ID from challenge header */
        this.sessionId = new Uint8Array(hdr.session_id);
        this.state = P.stateTransition(this.state, P.POOL_PKT_CHALLENGE);
        this._emit('state', this.state);

        /* ECDH → shared secret */
        this.sharedSecret = await x25519Shared(this.keyPair.keyPair,
                                               chal.server_pubkey);

        /* HKDF → session keys */
        const keys = await deriveKeys(this.sharedSecret);
        this.sessionKey = keys.session_key;
        this.hmacKey = keys.hmac_key;
        this.seqKey = keys.seq_key;

        /* Re-seed local_seq from CSPRNG (kernel derive_keys) */
        this.localSeq = randomSeq();

        /* solve proof-of-work puzzle */
        const solution = await solvePuzzle(chal.puzzle_seed,
                                           chal.puzzle_difficulty);

        /* proof = HMAC(shared_secret, session_id) */
        const proof = await computeProof(this.sharedSecret, this.sessionId);

        /* transition to ESTABLISHED before sending RESPONSE so it is
         * encrypted+HMAC'd (kernel does exactly this) */
        this.state = P.stateTransition(this.state, P.POOL_PKT_RESPONSE);
        this._emit('state', this.state);
        this.establishedAt = Date.now();

        const respPl = P.encodeResponsePayload(solution, proof);
        await this._sendPacket(P.POOL_PKT_RESPONSE,
                               P.POOL_FLAG_ENCRYPTED | P.POOL_FLAG_REQUIRE_ACK,
                               0, respPl);
    }

    _handleAck(hdr) {
        if (this._handshakeDone && this.state === P.POOL_STATE_ESTABLISHED) {
            this._startHeartbeat();
            this._finishHandshake();
        }
        /* RTT from matching ack (kernel pool_net.c) */
        if (this.lastSendTs && hdr.ack === this.localSeq)
            this.rttNs = Math.max(0, nowNs() - this.lastSendTs);
    }

    /* ---- established data ---- */

    /**
     * Send application data with automatic fragmentation above MTU.
     */
    async send(data, channel) {
        if (this.state !== P.POOL_STATE_ESTABLISHED)
            throw new Error('session not established');
        if (!(data instanceof Uint8Array))
            data = new TextEncoder().encode(data);
        const ch = channel === undefined ? this.channel : channel;

        const mtu = P.POOL_DEFAULT_MTU - P.POOL_HEADER_SIZE -
                    P.POOL_TAG_SIZE - P.POOL_FRAG_HEADER_SIZE;
        if (data.length <= mtu) {
            await this._sendPacket(P.POOL_PKT_DATA, 0, ch, data);
            return;
        }

        const MAX_FRAG_MSG = 60000;
        for (let msgOff = 0; msgOff < data.length; msgOff += MAX_FRAG_MSG) {
            const segment = data.subarray(msgOff,
                Math.min(msgOff + MAX_FRAG_MSG, data.length));
            if (segment.length <= mtu) {
                await this._sendPacket(P.POOL_PKT_DATA, 0, ch, segment);
                continue;
            }
            const msgId = this.nextMsgId++;
            let off = 0;
            while (off < segment.length) {
                const chunk = segment.subarray(off, off + mtu);
                const last = off + mtu >= segment.length;
                const fragHeader = P.encodeFragHeader(
                    msgId, off, segment.length);
                const payload = P.concatBytes(fragHeader, chunk);
                const flags = P.POOL_FLAG_FRAGMENT |
                              (last ? P.POOL_FLAG_LAST_FRAG : 0);
                await this._sendPacket(P.POOL_PKT_DATA, flags, ch, payload);
                off += mtu;
            }
        }
    }

    _handleData(hdr, payload) {
        if (hdr.flags & P.POOL_FLAG_FRAGMENT) {
            this._handleFragment(hdr, payload);
        } else {
            if (this.onData)
                this.onData(hdr.channel, payload);
            this._emit('data', { channel: hdr.channel, bytes: payload });
        }
    }

    _handleFragment(hdr, payload) {
        if (payload.length < P.POOL_FRAG_HEADER_SIZE)
            return;
        const fh = P.decodeFragHeader(payload);
        const body = payload.subarray(P.POOL_FRAG_HEADER_SIZE);
        const last = (hdr.flags & P.POOL_FLAG_LAST_FRAG) !== 0;

        let entry = this.rxReassembly.get(fh.msg_id);
        if (!entry) {
            entry = { received: 0, buf: null,
                      deadline: Date.now() + P.POOL_FRAG_TIMEOUT_MS };
            this.rxReassembly.set(fh.msg_id, entry);
        }
        if (entry.buf === null)
            entry.buf = new Uint8Array(fh.total_len || body.length);
        if (fh.frag_offset + body.length > entry.buf.length) {
            const grown = new Uint8Array(fh.frag_offset + body.length);
            grown.set(entry.buf);
            entry.buf = grown;
        }
        entry.buf.set(body, fh.frag_offset);
        entry.received += body.length;

        /* expire stale partial messages */
        if (this.rxReassembly.size > P.POOL_MAX_FRAGS) {
            const now = Date.now();
            for (const [id, e] of this.rxReassembly) {
                if (now > e.deadline) this.rxReassembly.delete(id);
            }
        }

        if (last && entry.received >= entry.buf.length) {
            this.rxReassembly.delete(fh.msg_id);
            if (this.onData)
                this.onData(hdr.channel, entry.buf);
            this._emit('data', { channel: hdr.channel, bytes: entry.buf });
        }
    }

    _handleHeartbeat(hdr, payload) {
        if (payload.length >= P.POOL_TELEMETRY_SIZE)
            this._emit('telemetry', P.decodeTelemetry(payload));
        /* kernel replies to HEARTBEAT with an ACK */
        this._sendPacket(P.POOL_PKT_ACK, 0, 0, null).catch(() => {});
    }

    /* ---- rekey (kernel pool_session.c RX REKEY handler) ---- */

    async _handleRekey(hdr, payload) {
        if (payload.length < P.POOL_KEY_SIZE)
            return;
        const newRemotePub = payload.subarray(0, P.POOL_KEY_SIZE);
        this.sharedSecret = await x25519Shared(this.keyPair.keyPair,
                                               newRemotePub);
        const keys = await deriveKeys(this.sharedSecret);
        this.sessionKey = keys.session_key;
        this.hmacKey = keys.hmac_key;
        this.seqKey = keys.seq_key;
        this.rekeyCount++;
        this.packetsSinceRekey = 0;
        this._emit('state', this.state);
    }

    /* ---- teardown ---- */

    async close() {
        if (this.state === P.POOL_STATE_ESTABLISHED) {
            try {
                await this._sendPacket(P.POOL_PKT_CLOSE, 0, 0, null);
            } catch (_) { /* best effort, like kernel */ }
        }
        this._teardown('local close');
        this._emit('close', 'local close');
    }

    _teardown(why) {
        if (this._destroyed)
            return;
        this._destroyed = true;
        if (this._heartbeatTimer) {
            clearInterval(this._heartbeatTimer);
            this._heartbeatTimer = null;
        }
        if (this._gateway) {
            this._gateway.close();
            this._gateway = null;
        }
        /* zeroize secrets (T6 / RT-C03) */
        zeroize(this.sharedSecret, this.sessionKey, this.hmacKey,
                this.seqKey);
        this.sharedSecret = null;
        this.sessionKey = null;
        this.hmacKey = null;
        this.seqKey = null;
        if (this._handshakeDone)
            this._failHandshake(new Error('session torn down: ' + why));
    }

    _startHeartbeat() {
        if (this._heartbeatTimer)
            return;
        this._heartbeatTimer = setInterval(() => {
            if (this.state !== P.POOL_STATE_ESTABLISHED || this._destroyed)
                return;
            const uptimeNs = (Date.now() - this.establishedAt) * 1e6;
            const tel = P.encodeTelemetry({
                rtt_ns: this.rttNs,
                jitter_ns: 0,
                loss_rate_ppm: Math.floor(
                    this.packetsLost * 1e6 / Math.max(1, this.packetsRecv)),
                throughput_bps: 0,
                mtu_current: P.POOL_DEFAULT_MTU,
                queue_depth: 0,
                uptime_ns: uptimeNs,
                rekey_count: this.rekeyCount,
            });
            this._sendPacket(P.POOL_PKT_HEARTBEAT, P.POOL_FLAG_TELEMETRY, 0,
                             tel).catch((e) => this._emit('error', e));
        }, HEARTBEAT_INTERVAL_MS);
    }

    _emit(kind, detail) {
        if (this.onEvent) {
            try { this.onEvent(kind, detail); } catch (_) {}
        }
    }

    get established() {
        return this.state === P.POOL_STATE_ESTABLISHED;
    }

    get stats() {
        return {
            state: this.state,
            sessionId: P.toHex(this.sessionId),
            packetsSent: this.packetsSent,
            packetsRecv: this.packetsRecv,
            bytesSent: this.bytesSent,
            bytesRecv: this.bytesRecv,
            packetsLost: this.packetsLost,
            rttNs: this.rttNs,
            errors: this.errors,
        };
    }
}
