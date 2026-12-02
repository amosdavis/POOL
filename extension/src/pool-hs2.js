/*
 * pool-hs2.js - POOL protocol version 2 transcript and key schedule
 *
 * Mirrors common/pool_hs2.c (checked against tests/vectors/hs2-vectors.json
 * in the harness). Labels are ASCII with no terminator.
 *
 *   seed   = HMAC(secret[epoch], "pool-v2-seed" | client_ip | ts | E_c | C |
 *                 addr_C | difficulty | epoch)            (gateway only)
 *   th0    = H("pool-v2-th0" | E_c | C | addr_C | ts | S | addr_S | cert_sn |
 *              cert_sig | difficulty | epoch | client_ip)
 *   k_seal = HKDF(salt th0, es, "pool-v2-seal"); sealed = AEAD(k_seal,
 *            zero nonce, aad th0, seed)
 *   th1    = H("pool-v2-th1" | th0 | seed | nonce)
 *   proof  = HMAC(HKDF(salt th1, es | ss, "pool-v2-client"), th1)
 *   th2    = H("pool-v2-th2" | th1 | proof | E_s | session_id)
 *   master = HKDF(salt th2, es | ss | ee | se, "pool-v2-master")
 *   confirm= HMAC(HKDF(salt th2, master, "pool-v2-confirm"), th2)
 */

'use strict';

import { sha256, hmacSha256, hkdf } from './pool-crypto.js';
import {
    concatBytes, be16, be32, be64,
    POOL_HS2_EPOCH_SEC, POOL_HS2_EPOCHS_KEPT,
} from './pool-proto.js';

const enc = (s) => new TextEncoder().encode(s);
const LBL_SEED = enc('pool-v2-seed');
const LBL_TH0 = enc('pool-v2-th0');
const LBL_SEAL = enc('pool-v2-seal');
const LBL_TH1 = enc('pool-v2-th1');
const LBL_CLIENT = enc('pool-v2-client');
const LBL_TH2 = enc('pool-v2-th2');
const LBL_MASTER = enc('pool-v2-master');
const LBL_CONFIRM = enc('pool-v2-confirm');

export const HS2_SEAL_NONCE = new Uint8Array(12);

export function hs2Seed(secret, clientIp, ts, eC, c, addrC, difficulty, epoch) {
    return hmacSha256(secret, concatBytes(LBL_SEED, clientIp, be64(ts), eC, c,
                                          addrC, be16(difficulty), be32(epoch)));
}

export function hs2Th0(eC, c, addrC, ts, s, addrS, certSn, certSig,
                       difficulty, epoch, clientIp) {
    return sha256(LBL_TH0, eC, c, addrC, be64(ts), s, addrS, be64(certSn),
                  certSig, be16(difficulty), be32(epoch), clientIp);
}

export function hs2SealKey(th0, es) {
    return hkdf(es, th0, LBL_SEAL, 32);
}

export function hs2Th1(th0, seed, nonce) {
    return sha256(LBL_TH1, th0, seed, be64(nonce));
}

export async function hs2ClientProof(th1, es, ss) {
    const k = await hkdf(concatBytes(es, ss), th1, LBL_CLIENT, 32);
    try {
        return await hmacSha256(k, th1);
    } finally {
        k.fill(0);
    }
}

export function hs2Th2(th1, proof, eS, sessionId) {
    return sha256(LBL_TH2, th1, proof, eS, sessionId);
}

export function hs2Master(th2, es, ss, ee, se) {
    return hkdf(concatBytes(es, ss, ee, se), th2, LBL_MASTER, 32);
}

export async function hs2Confirm(th2, master) {
    const k = await hkdf(master, th2, LBL_CONFIRM, 32);
    try {
        return await hmacSha256(k, th2);
    } finally {
        k.fill(0);
    }
}

export function hs2EpochOf(unixSec) {
    return Math.floor(unixSec / POOL_HS2_EPOCH_SEC) >>> 0;
}

/* current epoch or within the 600 s grace (spec 13.2, P02) */
export function hs2EpochOk(claimed, nowSec) {
    const now = hs2EpochOf(nowSec);
    return claimed <= now && now - claimed < POOL_HS2_EPOCHS_KEPT;
}
