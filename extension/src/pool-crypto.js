/*
 * pool-crypto.js - POOL crypto suite for the browser extension
 *
 * Implements the POOL protocol version 2 FIXED cipher suite:
 *   - Key Exchange: X25519 ECDH (via WebCrypto)
 *   - AEAD: ChaCha20-Poly1305 (RFC 8439)
 *   - Packet Auth: HMAC-SHA256 (via WebCrypto)
 *   - Key Derivation: HKDF-SHA256 (via WebCrypto)
 *   - Hash: SHA-256 (FIPS 180-4, synchronous, for the puzzle and the
 *     identity digests)
 *   - Identity: Ed25519 signature VERIFY only (via WebCrypto), for the
 *     gateway's key event log and handshake-key certificate
 *     (common/pool_crypto_policy.h POOL_POLICY_SIG_ALG)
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
    let v = BigInt.asUintN(64, BigInt(value));
    for (let i = 7; i >= 0; i--) {
        out[i] = Number(v & 0xffn);
        v >>= 8n;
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
 * labels "pool-session-key" / "pool-hmac-key".
 * crypto.subtle.deriveBits with HKDF gives the identical RFC 5869 output.
 */

const HKDF_LABEL_SESSION = new TextEncoder().encode('pool-session-key');
const HKDF_LABEL_HMAC    = new TextEncoder().encode('pool-hmac-key');

export async function hkdf(ikm, salt, info, length) {
    const key = await crypto.subtle.importKey(
        'raw', ikm, 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8);
    return new Uint8Array(bits);
}

/** Derive { session_key, hmac_key } from the ECDH shared secret.
 *
 * L3-09: no third expansion. The kernel dropped 'pool-seq-key' because
 * 32 bytes of live secret per session protected nothing — the sequence
 * number comes from the CSPRNG (spec 4.5), not from a key — and the
 * extension and the Windows driver have to agree with it. */
export async function deriveKeys(sharedSecret) {
    if (sharedSecret.length !== POOL_KEY_SIZE)
        throw new Error('bad shared secret size');
    const salt = new Uint8Array(32); /* kernel uses zero salt */
    const session_key = await hkdf(sharedSecret, salt,
                                   HKDF_LABEL_SESSION, POOL_KEY_SIZE);
    const hmac_key = await hkdf(sharedSecret, salt,
                                HKDF_LABEL_HMAC, POOL_KEY_SIZE);
    return { session_key, hmac_key };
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
    let out;
    try {
        const peerKey = await crypto.subtle.importKey(
            'raw', peerPubkey, 'X25519', false, []);
        const bits = await crypto.subtle.deriveBits(
            { name: 'X25519', public: peerKey }, keyPair.privateKey, 256);
        out = new Uint8Array(bits);
    } catch (e) {
        throw new Error('X25519 key agreement failed: ' + (e && e.message));
    }
    /* A low-order peer key gives an all-zero secret: refuse it, as the
     * kernel does (pool_hs_dh, -EKEYREJECTED). */
    let acc = 0;
    for (let i = 0; i < out.length; i++)
        acc |= out[i];
    if (acc === 0)
        throw new Error('X25519 key agreement failed: low-order peer key');
    return out;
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

const NO_AAD = new Uint8Array(0);

function buildAeadMacData(aad, ciphertext) {
    const aadPad = (16 - (aad.length % 16)) % 16;
    const ctPad = (16 - (ciphertext.length % 16)) % 16;
    const macData = new Uint8Array(aad.length + aadPad +
                                   ciphertext.length + ctPad + 16);
    macData.set(aad, 0);
    macData.set(ciphertext, aad.length + aadPad);
    writeU64LE(macData, macData.length - 16, aad.length);
    writeU64LE(macData, macData.length - 8, ciphertext.length);
    return macData;
}

/**
 * Encrypt with ChaCha20-Poly1305 (RFC 8439). Data packets use no AAD;
 * the v2 sealed puzzle seed uses the transcript hash th0 as AAD.
 * Returns ciphertext||tag (plain_len + 16 bytes) — matches kernel layout
 * where pool_crypto_encrypt returns combined buffer.
 */
export async function aeadEncrypt(key, nonce, plaintext, aad = NO_AAD) {
    if (key.length !== POOL_KEY_SIZE)
        throw new Error('bad AEAD key size');
    if (nonce.length !== POOL_NONCE_SIZE)
        throw new Error('bad nonce size');
    const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
    const ct = chacha20Xor(key, 1, nonce, plaintext);
    const tag = poly1305Mac(buildAeadMacData(aad, ct), otk);
    return concatBytes(ct, tag);
}

/**
 * Decrypt ciphertext||tag (RFC 8439, optional AAD).
 * Throws on constant-time tag mismatch (Poly1305 verify).
 */
export async function aeadDecrypt(key, nonce, cipherAndTag, aad = NO_AAD) {
    if (key.length !== POOL_KEY_SIZE)
        throw new Error('bad AEAD key size');
    if (nonce.length !== POOL_NONCE_SIZE)
        throw new Error('bad nonce size');
    if (cipherAndTag.length < POOL_TAG_SIZE)
        throw new Error('ciphertext shorter than tag');
    const ct = cipherAndTag.subarray(0, cipherAndTag.length - POOL_TAG_SIZE);
    const gotTag = cipherAndTag.subarray(cipherAndTag.length - POOL_TAG_SIZE);
    const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
    const expectTag = poly1305Mac(buildAeadMacData(aad, ct), otk);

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

/* ---- SHA-256 (FIPS 180-4), synchronous ----
 *
 * WebCrypto digest() is async per call, far too slow for the puzzle's
 * 2^16..2^24 attempts, so the puzzle and the identity digests use this
 * one implementation. Checked against node:crypto vectors in the harness.
 */

const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const SHA256_IV = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

/* One compression; w[0..15] hold the block, w[16..63] are scratch. */
function sha256Compress(h, w) {
    for (let i = 16; i < 64; i++) {
        const x = w[i - 15], y = w[i - 2];
        const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3];
    let e = h[4], f = h[5], g = h[6], k = h[7];
    for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^
                   ((e >>> 25) | (e << 7));
        const t1 = (k + S1 + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^
                   ((a >>> 22) | (a << 10));
        const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        k = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0;
    h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0;
    h[6] = (h[6] + g) | 0; h[7] = (h[7] + k) | 0;
}

/** SHA-256 of the concatenation of the given byte arrays (32 bytes). */
export function sha256(...parts) {
    let len = 0;
    for (const p of parts)
        len += p.length;
    const total = ((len + 9 + 63) >>> 6) << 6;
    const m = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
        m.set(p, off);
        off += p.length;
    }
    m[len] = 0x80;
    const bits = len * 8;
    const hi = Math.floor(bits / 0x100000000) >>> 0;
    const lo = bits >>> 0;
    m[total - 8] = hi >>> 24; m[total - 7] = (hi >>> 16) & 0xff;
    m[total - 6] = (hi >>> 8) & 0xff; m[total - 5] = hi & 0xff;
    m[total - 4] = lo >>> 24; m[total - 3] = (lo >>> 16) & 0xff;
    m[total - 2] = (lo >>> 8) & 0xff; m[total - 1] = lo & 0xff;

    const h = new Uint32Array(SHA256_IV);
    const w = new Uint32Array(64);
    for (let b = 0; b < total; b += 64) {
        for (let i = 0; i < 16; i++) {
            const j = b + i * 4;
            w[i] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3];
        }
        sha256Compress(h, w);
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
        out[i * 4] = h[i] >>> 24;
        out[i * 4 + 1] = (h[i] >>> 16) & 0xff;
        out[i * 4 + 2] = (h[i] >>> 8) & 0xff;
        out[i * 4 + 3] = h[i] & 0xff;
    }
    return out;
}

export function hasLeadingZeroBits(hash, difficulty) {
    const full = difficulty >> 3;
    for (let i = 0; i < full; i++) {
        if (hash[i] !== 0) return false;
    }
    if (difficulty % 8) {
        const mask = (0xff << (8 - (difficulty % 8))) & 0xff;
        if ((hash[full] & mask) !== 0) return false;
    }
    return true;
}

/* ---- Puzzle (protocol v2, common/pool_hs2.c pool_hs2_puzzle_ok) ----
 * SHA-256(seed || nonce_be64) must have >= difficulty leading zero bits.
 * The seed reaches the client sealed under es = X25519(e_c, S), so only
 * the holder of the certified handshake key could have issued it.
 */

export function puzzleOk(seed, nonce, difficulty) {
    const n = new Uint8Array(8);
    let x = BigInt.asUintN(64, BigInt(nonce));
    for (let i = 7; i >= 0; i--) {
        n[i] = Number(x & 0xffn);
        x >>= 8n;
    }
    return hasLeadingZeroBits(sha256(seed, n), difficulty);
}

const PUZZLE_YIELD_EVERY = 0x10000;

/**
 * Find a nonce (BigInt) for the puzzle. Yields to the event loop every
 * 65536 tries so the gateway stays serviced, and stops when
 * opts.shouldStop() returns true (session torn down).
 */
export async function solvePuzzle(seed, difficulty, opts = {}) {
    if (!seed || seed.length !== 32)
        throw new Error('bad puzzle seed size');
    if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 32)
        throw new Error('bad puzzle difficulty: ' + difficulty);
    const maxTries = opts.maxTries || 0x40000000;
    const seedWords = new Uint32Array(8);
    for (let i = 0; i < 8; i++)
        seedWords[i] = (seed[i * 4] << 24) | (seed[i * 4 + 1] << 16) |
                       (seed[i * 4 + 2] << 8) | seed[i * 4 + 3];
    const shift = 32 - difficulty;
    const h = new Uint32Array(8);
    const w = new Uint32Array(64);
    for (let n = 0; n < maxTries; n++) {
        /* one block: seed(32) | nonce_be64(8) | 0x80 | zeros | bitlen 320 */
        w.set(seedWords, 0);
        w[8] = Math.floor(n / 0x100000000);
        w[9] = n >>> 0;
        w[10] = 0x80000000;
        w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0;
        w[15] = 320;
        h.set(SHA256_IV);
        sha256Compress(h, w);
        if ((h[0] >>> shift) === 0 || (shift === 0 && h[0] === 0))
            return BigInt(n);
        if ((n & (PUZZLE_YIELD_EVERY - 1)) === PUZZLE_YIELD_EVERY - 1) {
            if (opts.shouldStop && opts.shouldStop())
                throw new Error('puzzle cancelled');
            await new Promise((r) => setTimeout(r, 0));
        }
    }
    throw new Error('puzzle unsolved within ' + maxTries + ' attempts');
}

/* ---- Ed25519 signature verification (WebCrypto) ----
 *
 * Only gateways sign (key events, handshake-key certificates); the
 * extension only verifies. If WebCrypto lacks Ed25519 -> FAIL HARD, no
 * substitute (fixed suite). The first use runs RFC 8032 section 7.1
 * test 1, as the kernel does at module load.
 */

const RFC8032_T1_PK = hexToBytes(
    'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
const RFC8032_T1_SIG = hexToBytes(
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155' +
    '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');

let ed25519Ready = null;

async function ed25519Raw(pk, sig, msg) {
    const key = await crypto.subtle.importKey(
        'raw', pk, { name: 'Ed25519' }, false, ['verify']);
    return crypto.subtle.verify({ name: 'Ed25519' }, key, sig, msg);
}

function ed25519SelfTest() {
    if (!ed25519Ready) {
        ed25519Ready = (async () => {
            if (!globalThis.crypto || !crypto.subtle)
                throw new Error('WebCrypto unavailable — POOL fixed suite requires Ed25519');
            let ok = false, bad = true;
            try {
                ok = await ed25519Raw(RFC8032_T1_PK, RFC8032_T1_SIG,
                                      new Uint8Array(0));
                const flipped = new Uint8Array(RFC8032_T1_SIG);
                flipped[0] ^= 1;
                bad = await ed25519Raw(RFC8032_T1_PK, flipped,
                                       new Uint8Array(0));
            } catch (e) {
                throw new Error('Ed25519 unavailable in WebCrypto: ' +
                                (e && e.message));
            }
            if (!ok || bad)
                throw new Error('Ed25519 self-test failed (RFC 8032 test 1)');
        })();
        ed25519Ready.catch(() => { ed25519Ready = null; });
    }
    return ed25519Ready;
}

/** true if sig is pk's Ed25519 signature over msg. */
export async function ed25519Verify(pk, sig, msg) {
    await ed25519SelfTest();
    if (!pk || pk.length !== 32 || !sig || sig.length !== 64)
        return false;
    try {
        return await ed25519Raw(pk, sig, msg);
    } catch (_) {
        return false;   /* malformed key or signature */
    }
}

/* ---- Constant-time equality (kernel: crypto_memneq / pool_ct_eq) ---- */

export function ctEqual(a, b) {
    if (!a || !b || a.length !== b.length)
        return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++)
        diff |= a[i] ^ b[i];
    return diff === 0;
}

/* ---- Secure zeroize (best-effort in JS) ---- */

export function zeroize(...bufs) {
    for (const b of bufs) {
        if (b) b.fill(0);
    }
}

export { bytesToHex, hexToBytes };
