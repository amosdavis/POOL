/*
 * pool-client.js - POOL client engine for the browser extension
 *
 * Implements the POOL protocol version 4 client (v2 handshake,
 * common/pool_hs2.h, plus receive credit, spec 14) over a PoolGateway
 * transport: INIT -> CHALLENGE (repeated while the gateway's key event log
 * arrives in chunks) -> RESPONSE -> ACK, then established-session DATA
 * send/recv with per-packet HMAC + AEAD, anti-replay window, per-channel
 * credit carried in HEARTBEAT, rekey handling, and CLOSE teardown.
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
/* Receive budget per session (spec 14.3), the same as the C engines'
 * POOL_RX_QUEUE_MAX and POOL_RX_SESS_MAX_BYTES */
const RX_BUDGET_MSGS = 512;
const RX_BUDGET_BYTES = 4 * 1024 * 1024;
/* send() waits this long for credit, then fails (spec 14.1: the message
 * is not sent; the Windows engine's POOL_KM_CREDIT_WAIT_MS) */
const CREDIT_WAIT_MS = 10000;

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

function checkChannel(ch) {
    if (!Number.isInteger(ch) || ch < 0 || ch >= P.POOL_MAX_CHANNELS)
        throw new RangeError('channel must be 0..' + (P.POOL_MAX_CHANNELS - 1));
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
 *   channel    POOL channel for application data (default 0); the client
 *              subscribes to it, so the gateway gets credit to send on it
 *   creditWaitMs how long send() waits for the gateway's credit (10 s)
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
        checkChannel(this.channel);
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

        /* receive credit (spec 14): channels to subscribe, the per-session
         * bookkeeping once established, senders waiting per channel */
        this.creditWaitMs = opts.creditWaitMs || CREDIT_WAIT_MS;
        this._wantChannels = new Set([0, this.channel]);
        this._credit = null;
        this._txWait = new Map();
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

        /* spec 14.2: starting credit, then this end's limits at once */
        this._creditOpen();
        this._creditHeartbeat();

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
        /* Packets that arrived before the transport closed are processed
         * first: DATA is delivered, and a CLOSE gives its reason (an
         * engine sends CLOSE and drops the connection at once). */
        this._queue = this._queue.then(() => {
            if (this.state === P.POOL_STATE_ESTABLISHED) {
                this._emit('error', new Error('gateway closed: ' + why));
                this._emit('close', why);
            }
            this._teardown('gateway closed');
        }).catch((e) => this._emit('error', e));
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
            return this._handleClose(hdr, payload);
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
     * Send application data with automatic fragmentation above MTU. Each
     * message (up to 60000 bytes of data) waits for the gateway's credit
     * on the channel (spec 14.1) and fails after creditWaitMs without it.
     */
    async send(data, channel) {
        if (this.state !== P.POOL_STATE_ESTABLISHED)
            throw new Error('session not established');
        if (!(data instanceof Uint8Array))
            data = new TextEncoder().encode(data);
        const ch = channel === undefined ? this.channel : channel;
        checkChannel(ch);

        const mtu = P.POOL_DEFAULT_MTU - P.POOL_HEADER_SIZE -
                    P.POOL_TAG_SIZE - P.POOL_FRAG_HEADER_SIZE;
        if (data.length <= mtu) {
            await this._creditCharge(ch, data.length);
            await this._sendPacket(P.POOL_PKT_DATA, 0, ch, data);
            return;
        }

        const MAX_FRAG_MSG = 60000;
        for (let msgOff = 0; msgOff < data.length; msgOff += MAX_FRAG_MSG) {
            const segment = data.subarray(msgOff,
                Math.min(msgOff + MAX_FRAG_MSG, data.length));
            /* the whole message is charged before its first packet */
            await this._creditCharge(ch, segment.length);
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
        if (hdr.flags & P.POOL_FLAG_FRAGMENT)
            return this._handleFragment(hdr, payload);
        if (!this._creditTake(hdr.channel, payload.length))
            return this._creditOverrun(hdr.channel);
        this._deliver(hdr.channel, payload);
    }

    /* Hands a counted message to the application, then returns its credit
     * (spec 14.3), even if the application throws */
    _deliver(ch, bytes) {
        try {
            if (this.onData)
                this.onData(ch, bytes);
            this._emit('data', { channel: ch, bytes });
        } finally {
            this._creditUsed(ch, bytes.length);
        }
    }

    /* Reassembly as in the kernel (pool_data.c): fragments arrive in order;
     * a new message counts in full against credit at its first fragment
     * (spec 14.1), and a message dropped unfinished gives it back. */
    _handleFragment(hdr, payload) {
        if (payload.length <= P.POOL_FRAG_HEADER_SIZE)
            return;
        const fh = P.decodeFragHeader(payload);
        const body = payload.subarray(P.POOL_FRAG_HEADER_SIZE);
        const last = (hdr.flags & P.POOL_FLAG_LAST_FRAG) !== 0;
        const ch = hdr.channel;
        if (fh.total_len === 0 || fh.frag_offset + body.length > fh.total_len)
            return;

        const now = Date.now();
        for (const [id, e] of this.rxReassembly) {
            if (now > e.deadline)
                this._fragDrop(id, e);
        }
        let entry = this.rxReassembly.get(fh.msg_id);
        if (!entry) {
            if (fh.frag_offset !== 0)
                return;
            if (this.rxReassembly.size >= P.POOL_MAX_FRAGS) {
                const [oldId, old] = this.rxReassembly.entries().next().value;
                this._fragDrop(oldId, old);
            }
            if (!this._creditTake(ch, fh.total_len))
                return this._creditOverrun(ch);
            entry = { buf: new Uint8Array(fh.total_len), received: 0,
                      total: fh.total_len, channel: ch,
                      deadline: now + P.POOL_FRAG_TIMEOUT_MS };
            this.rxReassembly.set(fh.msg_id, entry);
        }
        if (entry.total !== fh.total_len || entry.channel !== ch ||
            fh.frag_offset !== entry.received) {
            this._fragDrop(fh.msg_id, entry);
            return;
        }
        entry.buf.set(body, fh.frag_offset);
        entry.received += body.length;

        if (entry.received === entry.total) {
            if (!last) {
                this._fragDrop(fh.msg_id, entry);
                return;
            }
            this.rxReassembly.delete(fh.msg_id);
            this._deliver(ch, entry.buf);
        } else if (last) {
            this._fragDrop(fh.msg_id, entry);
        }
    }

    _fragDrop(id, entry) {
        this.rxReassembly.delete(id);
        this._creditUsed(entry.channel, entry.total);
    }

    /* Telemetry (spec 7) and the peer's credit block (spec 14.4). A payload
     * that is not exactly 56 + 2 + 17 x count bytes is a protocol error
     * and is otherwise ignored. */
    _handleHeartbeat(hdr, payload) {
        const entries = payload.length >= P.POOL_TELEMETRY_SIZE
            ? P.decodeCreditBlock(payload.subarray(P.POOL_TELEMETRY_SIZE))
            : null;
        if (!entries) {
            this.errors++;
            this._emit('error', new Error('malformed HEARTBEAT (' +
                payload.length + ' bytes; spec 14.4)'));
            return;
        }
        this._emit('telemetry', P.decodeTelemetry(payload));
        if (this._credit) {
            let raised = false;
            for (const e of entries) {
                if (P.creditTxRaise(this._credit.tx[e.channel], e.max_msgs,
                                    e.max_bytes))
                    raised = true;
            }
            if (raised) {
                for (const ch of [...this._txWait.keys()])
                    this._creditPump(ch);
            }
        }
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

    _handleClose(hdr, payload) {
        if (this.state === P.POOL_STATE_CLOSING)
            return;
        const why = payload && payload.length
            ? 'peer closed (code 0x' + payload[0].toString(16).padStart(2, '0') + ')'
            : 'peer closed';
        this.state = P.POOL_STATE_CLOSING;
        this._emit('close', why);
        this._teardown(why);
    }

    /* ---- receive credit (spec 14) ---- */

    /**
     * Receive on channel ch: the gateway gets credit to send on it. Before
     * connect() this takes effect when the session is established. Throws
     * when the session's receive budget has no room for the channel.
     */
    subscribe(ch) {
        checkChannel(ch);
        this._wantChannels.add(ch);
        if (!this._credit || this.state !== P.POOL_STATE_ESTABLISHED)
            return;
        this._creditSubscribe(ch);
        const e = this._creditGrant(ch, false);
        if (e)
            this._sendHeartbeat([e]);
    }

    /** Stop granting credit on ch (DATA within credit already granted is
     *  still accepted). Channel 0 stays subscribed. */
    unsubscribe(ch) {
        checkChannel(ch);
        if (ch === 0)
            throw new Error('channel 0 is always subscribed (spec 14.3)');
        this._wantChannels.delete(ch);
        const cr = this._credit;
        if (!cr || !cr.rx[ch].subscribed)
            return;
        const c = cr.rx[ch];
        const hm0 = P.creditRxHeldMsgs(c), hb0 = P.creditRxHeldBytes(c);
        c.subscribed = false;
        cr.subscribed--;
        this._creditReheld(c, hm0, hb0);
    }

    /** Subscribed channels, in order */
    get channels() {
        if (!this._credit)
            return [...this._wantChannels].sort((a, b) => a - b);
        const out = [];
        this._credit.rx.forEach((c, ch) => { if (c.subscribed) out.push(ch); });
        return out;
    }

    _creditOpen() {
        const rx = P.creditRxInit();
        this._credit = {
            tx: P.creditTxInit(), rx, subscribed: 1,
            heldMsgs: P.creditRxHeldMsgs(rx[0]),
            heldBytes: P.creditRxHeldBytes(rx[0]),
        };
        for (const ch of this._wantChannels) {
            if (ch === 0)
                continue;
            try {
                this._creditSubscribe(ch);
            } catch (e) {
                this._emit('error', e);
            }
        }
    }

    /* Sets aside one maximum message for ch, or throws (spec 14.3) */
    _creditSubscribe(ch) {
        const cr = this._credit;
        const c = cr.rx[ch];
        if (c.subscribed)
            return;
        const hm0 = P.creditRxHeldMsgs(c), hb0 = P.creditRxHeldBytes(c);
        const [sm, sb] = this._creditSpare();
        if (P.POOL_CREDIT_FLOOR_MSGS - hm0 > sm ||
            P.POOL_CREDIT_FLOOR_BYTES - hb0 > sb)
            throw new Error('no receive budget left to subscribe channel ' + ch);
        c.subscribed = true;
        cr.subscribed++;
        this._creditReheld(c, hm0, hb0);
    }

    _creditReheld(c, hm0, hb0) {
        this._credit.heldMsgs += P.creditRxHeldMsgs(c) - hm0;
        this._credit.heldBytes += P.creditRxHeldBytes(c) - hb0;
    }

    _creditSpare() {
        const cr = this._credit;
        return [Math.max(RX_BUDGET_MSGS - cr.heldMsgs, 0),
                Math.max(RX_BUDGET_BYTES - cr.heldBytes, 0)];
    }

    /* The budget split over the subscribed channels and one more, so a
     * channel subscribed later still finds room */
    _creditWindow(c) {
        const parts = this._credit.subscribed + 1;
        return P.creditRxWindow(c, Math.floor(RX_BUDGET_MSGS / parts),
                                Math.floor(RX_BUDGET_BYTES / parts));
    }

    /* Grants ch what its window and the budget allow; returns the entry to
     * send when the gateway should hear it: with every, always (spec 14.4
     * rule 1), else when rule 2 says so */
    _creditGrant(ch, every) {
        const c = this._credit.rx[ch];
        if (!c.subscribed)
            return null;
        const [wm, wb] = this._creditWindow(c);
        const [sm, sb] = this._creditSpare();
        const hm0 = P.creditRxHeldMsgs(c), hb0 = P.creditRxHeldBytes(c);
        P.creditRxGrant(c, wm, wb, sm, sb);
        this._creditReheld(c, hm0, hb0);
        if (!every && !P.creditRxShouldTell(c, wm, wb,
                                            c.got_msgs === c.used_msgs))
            return null;
        return P.creditRxTell(c, ch);
    }

    /* Rule 1: every subscribed channel's limits, at most 64 per HEARTBEAT */
    _creditHeartbeat() {
        if (!this._credit)
            return;
        let ch = 0;
        do {
            const entries = [];
            for (; ch < P.POOL_MAX_CHANNELS &&
                   entries.length < P.POOL_CREDIT_MAX_ENTRIES; ch++) {
                const e = this._creditGrant(ch, true);
                if (e)
                    entries.push(e);
            }
            this._sendHeartbeat(entries);
        } while (ch < P.POOL_MAX_CHANNELS);
    }

    _creditTake(ch, len) {
        return Boolean(this._credit) &&
               P.creditRxTake(this._credit.rx[ch], len);
    }

    /* A counted message was delivered or discarded: grant its room again
     * and tell the gateway at once when rule 2 says so */
    _creditUsed(ch, len) {
        const cr = this._credit;
        if (!cr)
            return;
        const c = cr.rx[ch];
        const hm0 = P.creditRxHeldMsgs(c), hb0 = P.creditRxHeldBytes(c);
        P.creditRxUsed(c, len);
        this._creditReheld(c, hm0, hb0);
        const e = this._creditGrant(ch, false);
        if (e)
            this._sendHeartbeat([e]);
    }

    /* Spec 14.5: DATA past its channel's credit is not delivered; the
     * session ends with CLOSE OVERLOAD */
    async _creditOverrun(ch) {
        this.errors++;
        this._emit('error', new Error("DATA past channel " + ch +
                                      "'s credit (spec 14.5)"));
        let sent = null;
        try {
            sent = this._sendPacket(P.POOL_PKT_CLOSE, 0, 0,
                                    new Uint8Array([P.POOL_ERR_OVERLOAD]));
        } catch (_) { /* already closing */ }
        this.state = P.POOL_STATE_CLOSING;
        if (sent)
            await sent.catch(() => {});
        this._emit('close', 'credit overrun');
        this._teardown('credit overrun');
    }

    /* Waits until ch has credit for one more message of len bytes and
     * counts it (spec 14.1). Senders on one channel go in call order. */
    _creditCharge(ch, len) {
        const cr = this._credit;
        if (!cr || this._destroyed)
            return Promise.reject(new Error('session not established'));
        let q = this._txWait.get(ch);
        if (!q && P.creditTxFits(cr.tx[ch], len)) {
            P.creditTxCharge(cr.tx[ch], len);
            return Promise.resolve();
        }
        if (!q) {
            q = [];
            this._txWait.set(ch, q);
        }
        return new Promise((resolve, reject) => {
            const w = { len, resolve, reject, timer: null };
            w.timer = setTimeout(() => {
                const i = q.indexOf(w);
                if (i >= 0)
                    q.splice(i, 1);
                if (q.length === 0 && this._txWait.get(ch) === q)
                    this._txWait.delete(ch);
                reject(new Error('no credit from the gateway on channel ' +
                                 ch + ' in ' + this.creditWaitMs + ' ms'));
                this._creditPump(ch);
            }, this.creditWaitMs);
            q.push(w);
        });
    }

    _creditPump(ch) {
        const q = this._txWait.get(ch);
        const cr = this._credit;
        if (!q || !cr)
            return;
        while (q.length > 0 && P.creditTxFits(cr.tx[ch], q[0].len)) {
            const w = q.shift();
            clearTimeout(w.timer);
            P.creditTxCharge(cr.tx[ch], w.len);
            w.resolve();
        }
        if (q.length === 0)
            this._txWait.delete(ch);
    }

    _creditFailAll(why) {
        for (const q of this._txWait.values()) {
            for (const w of q) {
                clearTimeout(w.timer);
                w.reject(new Error(why));
            }
        }
        this._txWait.clear();
    }

    _telemetry() {
        return P.encodeTelemetry({
            rtt_ns: this.rttNs,
            jitter_ns: 0,
            loss_rate_ppm: Math.floor(
                this.packetsLost * 1e6 / Math.max(1, this.packetsRecv)),
            throughput_bps: 0,
            mtu_current: P.POOL_DEFAULT_MTU,
            queue_depth: 0,
            uptime_ns: (Date.now() - this.establishedAt) * 1e6,
            rekey_count: this.rekeyCount,
        });
    }

    /* HEARTBEAT: telemetry (spec 7), then the credit block (spec 14.4) */
    _sendHeartbeat(entries) {
        const payload = P.concatBytes(this._telemetry(),
                                      P.encodeCreditBlock(entries));
        this._sendPacket(P.POOL_PKT_HEARTBEAT, P.POOL_FLAG_TELEMETRY, 0,
                         payload).catch((e) => this._emit('error', e));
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
        this._creditFailAll('session torn down: ' + why);
        this._credit = null;
        this._hsFail(new Error('session torn down: ' + why));
    }

    _startHeartbeat() {
        if (this._heartbeatTimer)
            return;
        this._heartbeatTimer = setInterval(() => {
            if (this.state !== P.POOL_STATE_ESTABLISHED || this._destroyed)
                return;
            this._creditHeartbeat();    /* spec 14.4 rule 1 */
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
