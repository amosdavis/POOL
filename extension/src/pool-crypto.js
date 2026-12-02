/*
 * pool-crypto.js - POOL crypto suite for the browser extension
 *
 * Implements the POOL v1 FIXED cipher suite:
 *   - Key Exchange: X25519 ECDH (via WebCrypto)
 *   - AEAD: ChaCha20-Poly1305 (RFC 8439)
 *   - Packet Auth: HMAC-SHA256 (via WebCrypto)
 *   - Key Derivation: HKDF-SHA256 (via WebCrypto)
 *
 * Crypto Suite Policy (fixed, no cipher substitution):
 *   If a primitive is unavailable, FAIL HARD — do not substitute.
 *   Zero runtime cipher switching. (spec/RUNTIME_INTEGRITY.md tenets)
 *
 * All routines are async where WebCrypto is used. Byte layouts match
 * linux/pool_crypto.c.
 */

'use strict';

import {
    POOL_KEY_SIZE,
    POOL_NONCE_SIZE,
    POOL_TAG_SIZE,
    POOL_HMAC_SIZE,
    concatBytes,
} from './pool-proto.js';

/* ---- Big-endian u64 into 8 bytes ---- */

export function u64be(value) {
    const out = new Uint8Array(8);
    let v = value;
    for (let i = 7; i >= 0; i--) {
        out[i] = v % 256;
        v = Math.floor(v / 256);
    }
    return out;
}

/* ---- Hex / byte helpers ---- */

function bytesToHex(b) {
    return Array.prototype.map.call(b,
        x => x.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++)
        out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
}

/* ---- HKDF-SHA256 (RFC 5869) ----
 *
 * Kernel: salt=zeros(32), single/multi block expand,
 * labels "pool-session-key" / "pool-hmac-key" / "pool-seq-key".
 * crypto.subtle.deriveBits with HKDF gives the identical RFC 5869 output.
 */

const HKDF_LABEL_SESSION = new TextEncoder().encode('pool-session-key');
const HKDF_LABEL_HMAC    = new TextEncoder().encode('pool-hmac-key');
const HKDF_LABEL_SEQ     = new TextEncoder().encode('pool-seq-key');

export async function hkdf(ikm, salt, info, length) {
    const key = await crypto.subtle.importKey(
        'raw', ikm, 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8);
    return new Uint8Array(bits);
}

/** Derive { session_key, hmac_key, seq_key } from the ECDH shared secret. */
export async function deriveKeys(sharedSecret) {
    if (sharedSecret.length !== POOL_KEY_SIZE)
        throw new Error('bad shared secret size');
    const salt = new Uint8Array(32); /* kernel uses zero salt */
    const session_key = await hkdf(sharedSecret, salt,
                                   HKDF_LABEL_SESSION, POOL_KEY_SIZE);
    const hmac_key = await hkdf(sharedSecret, salt,
                                HKDF_LABEL_HMAC, POOL_KEY_SIZE);
    const seq_key = await hkdf(sharedSecret, salt,
                               HKDF_LABEL_SEQ, POOL_KEY_SIZE);
    return { session_key, hmac_key, seq_key };
}

/* ---- X25519 ----
 *
 * WebCrypto X25519 is available only as an ECDH operation (deriveBits).
 * Chrome >= 137, Firefox >= 129, and Node 18+ support X25519 in WebCrypto.
 * If unavailable -> FAIL HARD (tenet: fixed suite only).
 */

/**
 * Generate an ephemeral X25519 keypair.
 * Returns { publicKey: Uint8Array(32), keyPair: CryptoKeyPair }.
 * keyPair.privateKey is non-extractable, usable only for ECDH deriveBits.
 */
export async function generateX25519KeyPair() {
    if (!crypto.subtle) {
        throw new Error('WebCrypto unavailable — POOL fixed suite requires X25519');
    }
    try {
        const kp = await crypto.subtle.generateKey(
            { name: 'X25519' }, false /* extractable */, ['deriveBits']);
        const raw = await crypto.subtle.exportKey('raw', kp.publicKey);
        const publicKey = new Uint8Array(raw);
        if (publicKey.length !== POOL_KEY_SIZE)
            throw new Error('unexpected X25519 public key length');
        return { publicKey, keyPair: kp };
    } catch (e) {
        /* FAIL HARD: no substitution (Crypto Suite Policy) */
        throw new Error('X25519 unavailable in WebCrypto: ' + (e && e.message));
    }
}

/**
 * X25519 key agreement (deriveBits with the peer's public key).
 * Returns 32-byte shared secret as Uint8Array.
 */
export async function x25519Shared(keyPair, peerPubkey) {
    if (peerPubkey.length !== POOL_KEY_SIZE)
        throw new Error('bad peer pubkey size');
    try {
        const peerKey = await crypto.subtle.importKey(
            'raw', peerPubkey, 'X25519', false, []);
        const bits = await crypto.subtle.deriveBits(
            { name: 'X25519', public: peerKey }, keyPair.privateKey, 256);
        return new Uint8Array(bits);
    } catch (e) {
        throw new Error('X25519 key agreement failed: ' + (e && e.message));
    }
}

/* ---- ChaCha20-Poly1305 AEAD (RFC 8439) ---- */

function readU32LE(buf, off) {
    return (buf[off] |
            (buf[off + 1] << 8) |
            (buf[off + 2] << 16) |
            (buf[off + 3] << 24)) >>> 0;
}

function writeU32LE(buf, off, val) {
    buf[off] = val & 0xff;
    buf[off + 1] = (val >>> 8) & 0xff;
    buf[off + 2] = (val >>> 16) & 0xff;
    buf[off + 3] = (val >>> 24) & 0xff;
}

function writeU64LE(buf, off, val) {
    const lo = val >>> 0;
    const hi = Math.floor(val / 0x100000000) >>> 0;
    writeU32LE(buf, off, lo);
    writeU32LE(buf, off + 4, hi);
}

function rotl32(v, n) {
    return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function quarterRound(x, a, b, c, d) {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
}

function chacha20Block(key, counter, nonce) {
    const state = new Uint32Array(16);
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for (let i = 0; i < 8; i++)
        state[4 + i] = readU32LE(key, i * 4);
    state[12] = counter >>> 0;
    state[13] = readU32LE(nonce, 0);
    state[14] = readU32LE(nonce, 4);
    state[15] = readU32LE(nonce, 8);

    const x = new Uint32Array(state);
    for (let i = 0; i < 10; i++) {
        quarterRound(x, 0, 4, 8, 12);
        quarterRound(x, 1, 5, 9, 13);
        quarterRound(x, 2, 6, 10, 14);
        quarterRound(x, 3, 7, 11, 15);
        quarterRound(x, 0, 5, 10, 15);
        quarterRound(x, 1, 6, 11, 12);
        quarterRound(x, 2, 7, 8, 13);
        quarterRound(x, 3, 4, 9, 14);
    }

    const out = new Uint8Array(64);
    for (let i = 0; i < 16; i++)
        writeU32LE(out, i * 4, (x[i] + state[i]) >>> 0);
    return out;
}

function chacha20Xor(key, counter, nonce, input) {
    const out = new Uint8Array(input.length);
    for (let off = 0, blk = counter; off < input.length; off += 64, blk++) {
        const ks = chacha20Block(key, blk >>> 0, nonce);
        const take = Math.min(64, input.length - off);
        for (let i = 0; i < take; i++)
            out[off + i] = input[off + i] ^ ks[i];
    }
    return out;
}

const POLY1305_P = (1n << 130n) - 5n;
const POLY1305_MASK128 = (1n << 128n) - 1n;

function leBytesToBigInt(bytes) {
    let v = 0n;
    for (let i = bytes.length - 1; i >= 0; i--)
        v = (v << 8n) | BigInt(bytes[i]);
    return v;
}

function poly1305Mac(msg, key32) {
    const rBytes = new Uint8Array(key32.subarray(0, 16));
    rBytes[3] &= 15;
    rBytes[7] &= 15;
    rBytes[11] &= 15;
    rBytes[15] &= 15;
    rBytes[4] &= 252;
    rBytes[8] &= 252;
    rBytes[12] &= 252;
    const r = leBytesToBigInt(rBytes);
    const s = leBytesToBigInt(key32.subarray(16, 32));

    let acc = 0n;
    for (let off = 0; off < msg.length; off += 16) {
        const block = msg.subarray(off, Math.min(off + 16, msg.length));
        const n = leBytesToBigInt(block) + (1n << (8n * BigInt(block.length)));
        acc = ((acc + n) * r) % POLY1305_P;
    }
    const finalVal = (acc + s) & POLY1305_MASK128;

    const tag = new Uint8Array(16);
    let tmp = finalVal;
    for (let i = 0; i < 16; i++) {
        tag[i] = Number(tmp & 0xffn);
        tmp >>= 8n;
    }
    return tag;
}

function buildAeadMacData(ciphertext) {
    const padLen = (16 - (ciphertext.length % 16)) % 16;
    const macData = new Uint8Array(ciphertext.length + padLen + 16);
    macData.set(ciphertext, 0);
    /* aad_len = 0 (already zeroed), ciphertext_len at +8 */
    writeU64LE(macData, ciphertext.length + padLen + 8, ciphertext.length);
    return macData;
}

/**
 * Encrypt with ChaCha20-Poly1305 (RFC 8439, zero AAD).
 * Returns ciphertext||tag (plain_len + 16 bytes) — matches kernel layout
 * where pool_crypto_encrypt returns combined buffer.
 */
export async function aeadEncrypt(key, nonce, plaintext) {
    if (key.length !== POOL_KEY_SIZE)
        throw new Error('bad AEAD key size');
    if (nonce.length !== POOL_NONCE_SIZE)
        throw new Error('bad nonce size');
    const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
    const ct = chacha20Xor(key, 1, nonce, plaintext);
    const tag = poly1305Mac(buildAeadMacData(ct), otk);
    return concatBytes(ct, tag);
}

/**
 * Decrypt ciphertext||tag (RFC 8439, zero AAD).
 * Throws on constant-time tag mismatch (Poly1305 verify).
 */
export async function aeadDecrypt(key, nonce, cipherAndTag) {
    if (key.length !== POOL_KEY_SIZE)
        throw new Error('bad AEAD key size');
    if (nonce.length !== POOL_NONCE_SIZE)
        throw new Error('bad nonce size');
    if (cipherAndTag.length < POOL_TAG_SIZE)
        throw new Error('ciphertext shorter than tag');
    const ct = cipherAndTag.subarray(0, cipherAndTag.length - POOL_TAG_SIZE);
    const gotTag = cipherAndTag.subarray(cipherAndTag.length - POOL_TAG_SIZE);
    const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
    const expectTag = poly1305Mac(buildAeadMacData(ct), otk);

    let diff = 0;
    for (let i = 0; i < POOL_TAG_SIZE; i++)
        diff |= expectTag[i] ^ gotTag[i];
    if (diff !== 0)
        throw new Error('Poly1305 tag verification failed');

    return chacha20Xor(key, 1, nonce, ct);
}

/**
 * C01 nonce construction (matches linux/pool_crypto.c):
 *   nonce = hmac_key[0..3] || seq_be64
 */
export function aeadNonce(hmacKey, seq) {
    if (hmacKey.length < 4)
        throw new Error('bad hmac key for nonce');
    return concatBytes(hmacKey.subarray(0, 4), u64be(seq));
}

/* ---- HMAC-SHA256 ---- */

/**
 * Compute HMAC-SHA256(key, data). Returns 32 bytes.
 */
export async function hmacSha256(key, data) {
    const k = await crypto.subtle.importKey(
        'raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = await crypto.subtle.sign('HMAC', k, data);
    return new Uint8Array(sig);
}

/**
 * Constant-time HMAC verification (kernel uses crypto_memneq).
 * Uses crypto.subtle.verify which is constant-time in implementations.
 */
export async function hmacVerify(key, data, expectedMac) {
    if (expectedMac.length !== POOL_HMAC_SIZE)
        return false;
    const k = await crypto.subtle.importKey(
        'raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    return crypto.subtle.verify('HMAC', k, expectedMac, data);
}

/* ---- Puzzle: SHA256(seed || solution) leading zero bits ----
 * Kernel: solution = 8-byte attempt counter (LE, memcpy) in a 32-byte
 * zeroed buffer; hash SHA256(seed[32] || solution[32]).
 */

export async function solvePuzzle(seed, difficulty) {
    if (seed.length !== 32)
        throw new Error('bad puzzle seed size');
    const solution = new Uint8Array(32);
    for (let attempt = 0; attempt < 1000000; attempt++) {
        /* memcpy(&attempt, solution, 8) — little-endian host in kernel;
         * replicate exactly */
        solution[0] = attempt & 0xff;
        solution[1] = (attempt >>> 8) & 0xff;
        solution[2] = (attempt >>> 16) & 0xff;
        solution[3] = (attempt >>> 24) & 0xff;
        solution[4] = 0; solution[5] = 0;
        solution[6] = 0; solution[7] = 0;
        const hash = new Uint8Array(await crypto.subtle.digest(
            'SHA-256', concatBytes(seed, solution)));
        if (hasLeadingZeroBits(hash, difficulty))
            return solution;
    }
    throw new Error('puzzle unsolved within 1000000 attempts');
}

export function hasLeadingZeroBits(hash, difficulty) {
    const full = difficulty >> 3;
    for (let i = 0; i < full; i++) {
        if (hash[i] !== 0) return false;
    }
    if (difficulty % 8) {
        const mask = 0xff << (8 - (difficulty % 8));
        if ((hash[full] & mask) !== 0) return false;
    }
    return true;
}

/* ---- Proof: HMAC(shared_secret, session_id) ---- */

export async function computeProof(sharedSecret, sessionId) {
    if (sessionId.length !== 16)
        throw new Error('bad session id size');
    return hmacSha256(sharedSecret, sessionId);
}

/* ---- Secure zeroize (best-effort in JS) ---- */

export function zeroize(...bufs) {
    for (const b of bufs) {
        if (b) b.fill(0);
    }
}

export { bytesToHex, hexToBytes };
