/*
 * pool-client.js - POOL client engine for the browser extension
 *
 * Implements the POOL protocol version 2 client (common/pool_hs2.h) over a
 * PoolGateway transport: INIT -> CHALLENGE (repeated while the gateway's
 * key event log arrives in chunks) -> RESPONSE -> ACK, then
 * established-session DATA send/recv with per-packet HMAC + AEAD,
 * anti-replay window, heartbeat, rekey handling, and CLOSE teardown.
 *
 * Before any puzzle work the client establishes who it is talking to:
 *   - the gateway's key event log (KEL) verifies and proves addr_S,
 *   - addr_S is the address the caller expects (setting, page or pin),
 *   - the KEL's current key certifies the gateway's handshake key S,
 *   - the sealed puzzle seed opens with es = X25519(e_c, S), so only the
 *     holder of the certified key could have issued the puzzle.
 * The extension is an ephemeral client: its static key C is made per
 * connection and addr_C is derived from it.
 *
 * Every byte on the wire matches the kernel implementation
 * (linux/pool_session.c + pool_net.c + pool_crypto.c):
 *   - handshake packets are plaintext with zero seq/ack/HMAC; INIT carries
 *     the wall-clock time in ns (spec 13.8, P10: +-30 s)
 *   - session keys: HKDF(master) with the kernel labels
 *   - HMAC over header (zeroed HMAC field) + wire payload on every
 *     established packet, with no exemptions
 *   - AEAD nonce = hmac_key[0..3] || seq_be64 (C01)
 *   - local_seq: RNG-initialized at key derivation, +1 per packet
 *   - ack field carries the last received peer sequence
 *   - REKEY payload = 32-byte new ephemeral pubkey; receiver re-derives
 *     via ECDH(local ephemeral e_c, new_pub) — kernel pool_session.c RX path
 */

'use strict';

import * as P from './pool-proto.js';
import { PoolGateway } from './gateway.js';
import {
    deriveKeys, generateX25519KeyPair, x25519Shared,
    aeadEncrypt, aeadDecrypt, aeadNonce,
    hmacSha256, hmacVerify, solvePuzzle, ctEqual, zeroize,
} from './pool-crypto.js';
import {
    verifyKel, verifyHscert, ephemeralAddress, parseAddress,
    POOL_KEL_EVENT_LEN, POOL_KEL_MAX_LEN,
} from './pool-identity.js';
import {
    hs2Th0, hs2SealKey, hs2Th1, hs2ClientProof, hs2Th2, hs2Master,
    hs2Confirm, HS2_SEAL_NONCE,
} from './pool-hs2.js';

const REPLAY_WINDOW = 64; /* N02: anti-replay window (kernel) */
const HEARTBEAT_INTERVAL_MS = P.POOL_HEARTBEAT_SEC * 1000;
const HANDSHAKE_TIMEOUT_MS = 30000;  /* the gateway allows 30 s in total */
const HS_MAX_ROUNDS = 8;             /* INIT rounds to fetch a KEL */
const HS_MAX_QUEUED = 256;
const MAX_SAFE_U64 = 0x10000000000000; /* 2^52: keep seq in Number range */

function nowNs() {
    return Math.floor(performance.now() * 1e6);
}

/* INIT timestamp: Unix time in ns, exact (the gateway checks +-30 s) */
function wallClockNs() {
    return BigInt(Date.now()) * 1000000n;
}

function closeError(payload) {
    const code = payload.length ? payload[0] : -1;
    const why = code === P.POOL_ERR_OVERLOAD
        ? 'gateway is busy, try again later'
        : code === P.POOL_ERR_VERSION_MISMATCH
            ? 'gateway refused protocol version ' + P.POOL_VERSION
            : code === P.POOL_ERR_AUTH_FAIL
                ? 'gateway refused the handshake (authentication failed)'
                : 'gateway reset the handshake';
    /* An unauthenticated CLOSE is a reason, never proof */
    const err = new Error(why);
    err.poolCloseCode = code;
    return err;
}

function sameIdentity(a, b) {
    return ctEqual(a.s, b.s) && ctEqual(a.addr_s, b.addr_s) &&
           a.cert_sn === b.cert_sn && ctEqual(a.cert_sig, b.cert_sig) &&
           a.kel_total === b.kel_total;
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
 *   url        gateway WebSocket URL (ws:// or wss://)
 *   expectAddr POOL address (32 bytes or 64 hex digits) the gateway must
 *              prove; checked before fetching the rest of its KEL
 *   verifyPeer async fn({ addr, aid, sn, addrHex, aidHex }) called once the
 *              KEL and certificate verify and before any puzzle work;
 *              throw to refuse (pins, rollback floors)
 *   channel    POOL channel for application data (default 0)
 *   onEvent    fn(kind, detail) — 'state' | 'data' | 'telemetry' |
 *              'error' | 'close'
 *   onData     fn(channel, bytes) — application data delivery
 */
export class PoolClient {
    constructor(opts) {
        if (!opts || !opts.url)
            throw new Error('gateway url required');
        this.url = opts.url;
        this.expectAddr = opts.expectAddr ? parseAddress(opts.expectAddr) : null;
        this.verifyPeer = opts.verifyPeer || null;
        this.peer = null;           /* verified gateway identity */
        this.channel = opts.channel || 0;
        this.onEvent = opts.onEvent || null;
        this.onData = opts.onData || null;

        /* state machine (common/pool_state.c) */
        this.state = P.POOL_STATE_IDLE;

        /* crypto material */
        this.keyPair = null;        /* e_c: { publicKey, keyPair } */
        this.sharedSecret = null;
        this.sessionKey = null;
        this.hmacKey = null;
        this.seqKey = null;

        /* session */
        this.sessionId = new Uint8Array(P.POOL_SESSION_ID_SIZE);
        this.localSeq = 0;
        this.remoteSeq = 0n;          /* peer seq: exact 64-bit (BigInt) */
        this.expectedRemoteSeq = 0n;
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
        this._hs = null;            /* handshake inbox while connecting */
    }

    /* ---- lifecycle ---- */

    /**
     * Connect to the gateway and run the POOL v2 handshake.
     * Resolves when ESTABLISHED (ACK received and its confirmation checked).
     */
    async connect() {
        if (this.state !== P.POOL_STATE_IDLE)
            throw new Error('client not idle');
        this._destroyed = false;

        /* Fixed suite: fail hard if any primitive is unavailable */
        this.keyPair = await generateX25519KeyPair();       /* e_c */
        const cKey = await generateX25519KeyPair();         /* C */

        const gateway = new PoolGateway(this.url);
        gateway.onPktBytes = (b) => this._enqueuePkt(b);
        gateway.onClose = (why) => this._onGatewayClosed(why);
        gateway.onError = (e) => this._emit('error', e);
        this._gateway = gateway;
        this._hs = { queue: [], waiter: null, failed: null,
                     deadline: Date.now() + HANDSHAKE_TIMEOUT_MS };
        try {
            await gateway.connect(HANDSHAKE_TIMEOUT_MS);
            await this._handshake(cKey);
        } catch (e) {
            this._hsFail(e);
            this._hs = null;
            this._teardown('handshake failed');
            throw e;
        }
        return this;
    }

    /* ---- v2 handshake (mirrors pool_session_connect) ---- */

    async _handshake(cKey) {
        const eC = this.keyPair.publicKey;
        const c = cKey.publicKey;
        const addrC = ephemeralAddress(c);

        this.state = P.stateTransition(this.state, P.POOL_PKT_INIT);
        this._emit('state', this.state);

        /* INIT rounds: the first asks for 980 KEL bytes; later ones are
         * padded to fetch the rest (a CHALLENGE never exceeds its INIT). */
        let first = null, chal = null, kel = null, got = 0, initTs = 0n;
        let initLen = P.POOL_HS2_INIT_FIRST;
        for (let round = 0; ; round++) {
            if (round >= HS_MAX_ROUNDS)
                throw new Error('handshake: too many rounds fetching the key event log');
            initTs = wallClockNs();
            const init = P.encodeInitV2({ e_c: eC, c, addr_c: addrC,
                                          kel_offset: got }, initLen);
            this._sendPlain(P.POOL_PKT_INIT, init, initTs);
            const { payload } = await this._hsRecv(P.POOL_PKT_CHALLENGE);
            chal = P.decodeChallengeV2(payload);
            if (chal.kel_offset !== got)
                throw new Error('handshake: CHALLENGE answers the wrong key event log offset');
            if (!first) {
                if (chal.kel_total === 0 ||
                    chal.kel_total % POOL_KEL_EVENT_LEN ||
                    chal.kel_total > POOL_KEL_MAX_LEN)
                    throw new Error('handshake: bad key event log size ' + chal.kel_total);
                if (this.expectAddr && !ctEqual(this.expectAddr, chal.addr_s))
                    throw new Error('gateway claims POOL address ' +
                                    P.toHex(chal.addr_s) + ', not the expected ' +
                                    P.toHex(this.expectAddr));
                first = chal;
                kel = new Uint8Array(chal.kel_total);
            } else if (!sameIdentity(first, chal)) {
                throw new Error('handshake: gateway changed identity between rounds');
            }
            kel.set(chal.chunk, got);
            got += chal.chunk.length;
            if (got >= chal.kel_total)
                break;
            if (chal.chunk.length === 0)
                throw new Error('handshake: gateway sent no key event log bytes');
            initLen = Math.max(P.POOL_HS2_INIT_MIN,
                               P.POOL_HS2_CHAL_FIXED + (chal.kel_total - got));
        }
        this.state = P.stateTransition(this.state, P.POOL_PKT_CHALLENGE);
        this._emit('state', this.state);

        /* Who is this? The KEL proves the address; its current key
         * certifies the handshake key. All before any puzzle work. */
        let st;
        try {
            st = await verifyKel(kel);
        } catch (e) {
            throw new Error('gateway key event log rejected: ' + e.message);
        }
        if (!ctEqual(st.addr, chal.addr_s))
            throw new Error('gateway key event log does not prove its address');
        if (chal.cert_sn !== BigInt(st.sn))
            throw new Error('gateway certificate is not for its current key event');
        if (!(await verifyHscert(st, chal.cert_sn, chal.s, chal.cert_sig)))
            throw new Error('gateway handshake key is not certified by its identity');
        const peer = {
            addr: st.addr, aid: st.aid, sn: st.sn,
            addrHex: P.toHex(st.addr), aidHex: P.toHex(st.aid),
        };
        if (this.verifyPeer)
            await this.verifyPeer(peer);

        /* Only the holder of S can have sealed the puzzle seed */
        const es = await x25519Shared(this.keyPair.keyPair, chal.s);
        const th0 = hs2Th0(eC, c, addrC, initTs, chal.s, chal.addr_s,
                           chal.cert_sn, chal.cert_sig, chal.difficulty,
                           chal.epoch, chal.client_ip);
        const kSeal = await hs2SealKey(th0, es);
        let seed;
        try {
            seed = await aeadDecrypt(kSeal, HS2_SEAL_NONCE, chal.sealed, th0);
        } catch (_) {
            zeroize(es, kSeal);
            throw new Error('gateway puzzle seal does not open: not the certified handshake key');
        }
        zeroize(kSeal);
        if (chal.difficulty < P.POOL_HS2_DIFF_MIN ||
            chal.difficulty > P.POOL_HS2_DIFF_MAX) {
            zeroize(es, seed);
            throw new Error('gateway puzzle difficulty out of range: ' + chal.difficulty);
        }

        const nonce = await solvePuzzle(seed, chal.difficulty, {
            shouldStop: () => this._destroyed || !this._hs || !!this._hs.failed,
        });
        const ss = await x25519Shared(cKey.keyPair, chal.s);
        const th1 = hs2Th1(th0, seed, nonce);
        const proof = await hs2ClientProof(th1, es, ss);
        zeroize(seed);
        this._sendPlain(P.POOL_PKT_RESPONSE, P.encodeResponseV2({
            e_c: eC, c, addr_c: addrC, ts: initTs, epoch: chal.epoch,
            difficulty: chal.difficulty, nonce, proof,
        }), wallClockNs());

        const { hdr: ackHdr, payload: ackPl } = await this._hsRecv(P.POOL_PKT_ACK);
        const ack = P.decodeAckV2(ackPl);
        const sid = new Uint8Array(ackHdr.session_id);
        const th2 = hs2Th2(th1, proof, ack.e_s, sid);
        const ee = await x25519Shared(this.keyPair.keyPair, ack.e_s);
        const se = await x25519Shared(cKey.keyPair, ack.e_s);
        const master = await hs2Master(th2, es, ss, ee, se);
        zeroize(es, ss, ee, se);
        const confirm = await hs2Confirm(th2, master);
        if (!ctEqual(confirm, ack.confirm)) {
            zeroize(master);
            throw new Error('gateway confirmation failed: handshake was tampered with');
        }

        /* install (pool_hs_install): session keys from the master secret */
        const keys = await deriveKeys(master);
        this.sharedSecret = master;
        this.sessionKey = keys.session_key;
        this.hmacKey = keys.hmac_key;
        this.seqKey = keys.seq_key;
        this.localSeq = randomSeq();
        this.sessionId = sid;
        this.peer = peer;
        this.state = P.stateTransition(this.state, P.POOL_PKT_ACK);
        this.establishedAt = Date.now();

        /* packets that arrived right behind the ACK go through the
         * established path, in order */
        const leftover = this._hs.queue;
        this._hs = null;
        for (const pkt of leftover)
            this._enqueuePkt(pkt);
        this._emit('state', this.state);
        this._startHeartbeat();
    }

    /* Handshake packets are plaintext: zero seq/ack/HMAC (pool_net_send_plain) */
    _sendPlain(type, payload, ts) {
        if (this._destroyed || !this._gateway)
            throw new Error('client destroyed');
        const wire = P.concatBytes(P.encodeHeader({
            version: P.POOL_VERSION, type, flags: 0, seq: 0, ack: 0,
            session_id: new Uint8Array(P.POOL_SESSION_ID_SIZE),
            timestamp: ts, payload_len: payload.length, channel: 0,
            hmac: new Uint8Array(P.POOL_HMAC_SIZE),
        }), payload);
        this.packetsSent++;
        this.bytesSent += wire.length;
        this._gateway.sendPktBytes(wire);
    }

    async _hsRecv(type) {
        const pkt = await this._hsNext();
        const hdr = P.decodeHeader(pkt);
        if (hdr.version !== P.POOL_VERSION)
            throw new Error('gateway speaks POOL version ' + hdr.version +
                            ', this client only ' + P.POOL_VERSION);
        const payload = new Uint8Array(pkt.subarray(P.POOL_HEADER_SIZE));
        if (hdr.payload_len !== payload.length)
            throw new Error('handshake: payload length mismatch');
        if (hdr.type === P.POOL_PKT_CLOSE)
            throw closeError(payload);
        if (hdr.type !== type)
            throw new Error('handshake: expected packet type ' + type +
                            ', got ' + hdr.type);
        this.packetsRecv++;
        this.bytesRecv += pkt.length;
        return { hdr, payload };
    }

    _hsNext() {
        const hs = this._hs;
        if (!hs)
            return Promise.reject(new Error('no handshake in progress'));
        if (hs.failed)
            return Promise.reject(hs.failed);
        if (hs.queue.length)
            return Promise.resolve(hs.queue.shift());
        return new Promise((resolve, reject) => {
            const left = hs.deadline - Date.now();
            if (left <= 0) {
                reject(new Error('handshake timeout'));
                return;
            }
            const timer = setTimeout(() => {
                hs.waiter = null;
                reject(new Error('handshake timeout'));
            }, left);
            hs.waiter = {
                resolve: (p) => { clearTimeout(timer); resolve(p); },
                reject: (e) => { clearTimeout(timer); reject(e); },
            };
        });
    }

    _hsDeliver(pkt) {
        const hs = this._hs;
        if (hs.waiter) {
            const w = hs.waiter;
            hs.waiter = null;
            w.resolve(pkt);
        } else if (hs.queue.length < HS_MAX_QUEUED) {
            hs.queue.push(pkt);
        } else {
            this._hsFail(new Error('handshake: gateway flooded the client'));
        }
    }

    _hsFail(err) {
        const hs = this._hs;
        if (!hs || hs.failed)
            return;
        hs.failed = err;
        if (hs.waiter) {
            const w = hs.waiter;
            hs.waiter = null;
            w.reject(err);
        }
    }

    _onGatewayClosed(why) {
        if (this._hs) {
            /* connect() reports it and tears down */
            this._hsFail(new Error('gateway closed: ' + why));
            return;
        }
        if (this.state === P.POOL_STATE_ESTABLISHED) {
            this._emit('error', new Error('gateway closed: ' + why));
            this._emit('close', why);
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
        /* never an unauthenticated packet once past the handshake */
        if (this.state !== P.POOL_STATE_ESTABLISHED)
            throw new Error('session not established');

        const seq = ++this.localSeq;
        this.packetsSinceRekey++;

        let wirePayload = payload || new Uint8Array(0);
        let wireFlags = flags >>> 0;

        if (wirePayload.length > 0) {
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

        const mac = await hmacSha256(this.hmacKey, wire);
        wire.set(mac, P.POOL_HEADER_SIZE - P.POOL_HMAC_SIZE);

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
        if (this._hs) {
            this._hsDeliver(pkt);
            return;
        }
        if (this.state !== P.POOL_STATE_ESTABLISHED)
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

        /* HMAC check on every established packet: the kernel has no
         * exemptions, so an unauthenticated ACK or RESPONSE is dropped.
         * MAC input = the received header with its HMAC field zeroed. */
        {
            const hzh = new Uint8Array(pkt.subarray(0, P.POOL_HEADER_SIZE));
            hzh.fill(0, P.POOL_HEADER_SIZE - P.POOL_HMAC_SIZE);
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
                    this.sessionKey, aeadNonce(this.hmacKey, hdr.seq_n),
                    payload);
            } catch (e) {
                this.errors++;
                this._emit('error', new Error('decryption failed: ' +
                    (e && e.message)));
                return;
            }
        }

        /* anti-replay + loss accounting (N02) */
        if (!this._trackRemoteSeq(hdr.seq_n))
            return;

        this.packetsRecv++;
        this.bytesRecv += P.POOL_HEADER_SIZE + payload.length;

        switch (hdr.type) {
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
        const win = BigInt(REPLAY_WINDOW);
        if (this.rxSeenSeqs.has(seq) ||
            (seq < this.expectedRemoteSeq &&
             this.expectedRemoteSeq - seq > win)) {
            this.errors++;
            this._emit('error', new Error('replay-window violation ' +
                '(seq=' + seq + ' expected=' + this.expectedRemoteSeq + ')'));
            return false;
        }
        this.rxSeenSeqs.add(seq);
        if (this.expectedRemoteSeq > 0n && seq > this.expectedRemoteSeq) {
            const gap = seq - this.expectedRemoteSeq;
            this.packetsLost += gap > 0xffffffffn ? 0xffffffff : Number(gap);
        }
        if (seq >= this.expectedRemoteSeq)
            this.expectedRemoteSeq = seq + 1n;
        this.remoteSeq = seq;
        if (this.rxSeenSeqs.size > REPLAY_WINDOW * 2) {
            const floor = this.expectedRemoteSeq - win;
            for (const seen of this.rxSeenSeqs) {
                if (seen < floor)
                    this.rxSeenSeqs.delete(seen);
            }
        }
        return true;
    }

    _handleAck(hdr) {
        /* RTT from matching ack (kernel pool_net.c) */
        if (this.lastSendTs && hdr.ack_n === BigInt(this.localSeq))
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

    _handleClose() {
        if (this.state === P.POOL_STATE_CLOSING)
            return;
        this.state = P.POOL_STATE_CLOSING;
        this._emit('close', 'peer closed');
        this._teardown('peer closed');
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
        if (this.state !== P.POOL_STATE_IDLE)
            this.state = P.POOL_STATE_CLOSING;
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
        this._hsFail(new Error('session torn down: ' + why));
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
        return this.state === P.POOL_STATE_ESTABLISHED && !this._destroyed;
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
            peer: this.peer ? {
                addr: this.peer.addrHex,
                aid: this.peer.aidHex,
                sn: this.peer.sn,
            } : null,
        };
    }
}
