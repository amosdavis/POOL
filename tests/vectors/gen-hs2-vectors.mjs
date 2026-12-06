#!/usr/bin/env node
// Generates the POOL v2 identity + handshake test vectors from node:crypto.
// The C unit test (tests/unit) checks its implementation against these bytes,
// so the kernel agrees on every hash, signature and payload layout.
//
//   node tests/vectors/gen-hs2-vectors.mjs   (rewrites hs2-vectors.json and .h)
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const hex = (b) => Buffer.from(b).toString('hex');
const H = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts.map(Buffer.from))).digest();
const hmac = (k, ...parts) => crypto.createHmac('sha256', k).update(Buffer.concat(parts.map(Buffer.from))).digest();
const hkdf = (salt, ikm, info) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from(info), 32));
const be16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const be32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const be64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const L = (s) => Buffer.from(s, 'latin1');
const fill = (byte) => Buffer.alloc(32, byte);

function crc32(buf) {
  let c = 0xffffffff;
  for (const x of buf) { c ^= x; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1)); }
  return (c ^ 0xffffffff) >>> 0;
}

function edKey(seed) {
  const key = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const pk = crypto.createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32);
  return { key, pk: Buffer.from(pk), seed };
}
const edSign = (k, msg) => crypto.sign(null, msg, k.key);

function xKey(priv) {
  const key = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), priv]), format: 'der', type: 'pkcs8' });
  const pub = crypto.createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32);
  return { key, pub: Buffer.from(pub), priv };
}
function xPub(pub) {
  return crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), pub]), format: 'der', type: 'spki' });
}
const dh = (mine, theirPub) => crypto.diffieHellman({ privateKey: mine.key, publicKey: xPub(theirPub) });

const nextDigest = (pk) => H(L('pool-v2-next'), pk);
const eventDigest = (body) => H(L('pool-v2-event'), body);
function leadingZeros(h, bits) {
  for (let i = 0; i < Math.floor(bits / 8); i++) if (h[i]) return false;
  return bits % 8 === 0 || (h[Math.floor(bits / 8)] & (0xff << (8 - (bits % 8)) & 0xff)) === 0;
}
const secOk = (aid, sec) => sec === 0 || leadingZeros(H(L('pool-v2-sec'), aid), 16 * sec);

function nodeAddr(aid, sec, org, seg) {
  const a = Buffer.alloc(32);
  a[0] = 1; a[1] = 2; a[2] = sec;
  be64(org).copy(a, 4); be64(seg).copy(a, 12);
  H(L('pool-v2-node-id'), aid).copy(a, 20, 0, 8);
  a.writeUInt32BE(crc32(a.subarray(0, 28)), 28);
  return a;
}
function ephAddr(c) {
  const a = Buffer.alloc(32);
  a[0] = 2; a[1] = 2;
  H(L('pool-v2-eph-id'), c).copy(a, 20, 0, 8);
  a.writeUInt32BE(crc32(a.subarray(0, 28)), 28);
  return a;
}

function signEvent(body, k) { return Buffer.concat([body, edSign(k, Buffer.concat([L('pool-v2-kel'), body]))]); }
function icp(k, nextPk, sec, org, seg, modifier) {
  const b = Buffer.alloc(148);
  b[0] = 1; b[1] = 1; b[2] = sec;
  k.pk.copy(b, 44); nextDigest(nextPk).copy(b, 76);
  be64(org).copy(b, 108); be64(seg).copy(b, 116); modifier.copy(b, 124);
  return signEvent(b, k);
}
function rot(sn, prior, k, nextPk) {
  const b = Buffer.alloc(148);
  b[0] = 2; b[1] = 1; be64(sn).copy(b, 4); prior.copy(b, 12);
  k.pk.copy(b, 44); nextDigest(nextPk).copy(b, 76);
  return signEvent(b, k);
}

// ---- RFC 8032 section 7.1, test 1 (empty message) and test 2 ----
const rfc = [
  { seed: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', msg: '' },
  { seed: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb', msg: '72' },
].map(({ seed, msg }) => { const k = edKey(Buffer.from(seed, 'hex')); return { seed, pk: hex(k.pk), msg, sig: hex(edSign(k, Buffer.from(msg, 'hex'))) }; });

// ---- identity: inception + two rotations ----
const k0 = edKey(fill(0x11)), k1 = edKey(fill(0x22)), k2 = edKey(fill(0x33)), k3 = edKey(fill(0x44));
const sec = 1, org = 0x0102030405060708n, seg = 0x1112131415161718n;
let mod = 0n, ev0;
for (;;) {
  const m = Buffer.alloc(16); m.writeBigUInt64BE(mod, 8);
  ev0 = icp(k0, k1.pk, sec, org, seg, m);
  if (secOk(eventDigest(ev0.subarray(0, 148)), sec)) break;
  mod++;
}
const aid = eventDigest(ev0.subarray(0, 148));
const ev1 = rot(1, aid, k1, k2.pk);
const ev2 = rot(2, eventDigest(ev1.subarray(0, 148)), k2, k3.pk);
const kel = Buffer.concat([ev0, ev1, ev2]);
const addrS = nodeAddr(aid, sec, org, seg);

// ---- handshake ----
const s = xKey(fill(0x55)), e_c = xKey(fill(0x66)), c = xKey(fill(0x77)), e_s = xKey(fill(0x88));
const certMsg = Buffer.concat([L('pool-v2-hscert'), aid, be64(2), s.pub]);
const certSig = edSign(k2, certMsg);
const addrC = ephAddr(c.pub);
const clientIp = Buffer.from('00000000000000000000ffff7f000001', 'hex');
const ts = 1795000000123456789n;            // header timestamp, Unix ns
const epoch = Number((ts / 1000000000n) / 300n);
const difficulty = 16;
const secret = fill(0x99);
const sessionId = Buffer.from('a0a1a2a3a4a5a6a7a8a9aaabacadaeaf', 'hex');

const initPayload = Buffer.alloc(224);
e_c.pub.copy(initPayload, 0); c.pub.copy(initPayload, 32); addrC.copy(initPayload, 64);
initPayload.writeUInt32BE(0, 96);

const seed = hmac(secret, L('pool-v2-seed'), clientIp, be64(ts), e_c.pub, c.pub, addrC, be16(difficulty), be32(epoch));
const th0 = H(L('pool-v2-th0'), e_c.pub, c.pub, addrC, be64(ts), s.pub, addrS, be64(2), certSig, be16(difficulty), be32(epoch), clientIp);
const es = dh(e_c, s.pub);
const esServer = dh(s, e_c.pub);
if (!es.equals(esServer)) throw new Error('es mismatch');
const kSeal = hkdf(th0, es, 'pool-v2-seal');
const ciph = crypto.createCipheriv('chacha20-poly1305', kSeal, Buffer.alloc(12), { authTagLength: 16 });
ciph.setAAD(th0, { plaintextLength: 32 });
const sealed = Buffer.concat([ciph.update(seed), ciph.final(), ciph.getAuthTag()]);

let nonce = 0n;
while (!leadingZeros(H(seed, be64(nonce)), difficulty)) nonce++;
const th1 = H(L('pool-v2-th1'), th0, seed, be64(nonce));
const ss = dh(c, s.pub);
const k1c = hkdf(th1, Buffer.concat([es, ss]), 'pool-v2-client');
const proof = hmac(k1c, th1);
const ee = dh(e_s, e_c.pub);
const se = dh(e_s, c.pub);
if (!ee.equals(dh(e_c, e_s.pub)) || !se.equals(dh(c, e_s.pub))) throw new Error('dh mismatch');
const th2 = H(L('pool-v2-th2'), th1, proof, e_s.pub, sessionId);
const master = hkdf(th2, Buffer.concat([es, ss, ee, se]), 'pool-v2-master');
const kConfirm = hkdf(th2, master, 'pool-v2-confirm');
const confirm = hmac(kConfirm, th2);

// CHALLENGE carrying the first 424 bytes (two events) of the KEL
const chunk = kel.subarray(0, 424);
const chal = Buffer.alloc(220 + chunk.length);
s.pub.copy(chal, 0); addrS.copy(chal, 32); be64(2).copy(chal, 64); certSig.copy(chal, 72);
chal.writeUInt16BE(difficulty, 136); chal.writeUInt32BE(epoch, 140); clientIp.copy(chal, 144);
sealed.copy(chal, 160); chal.writeUInt32BE(kel.length, 208); chal.writeUInt32BE(0, 212);
chal.writeUInt16BE(chunk.length, 216); chunk.copy(chal, 220);

const resp = Buffer.alloc(152);
e_c.pub.copy(resp, 0); c.pub.copy(resp, 32); addrC.copy(resp, 64); be64(ts).copy(resp, 96);
resp.writeUInt32BE(epoch, 104); resp.writeUInt16BE(difficulty, 108); be64(nonce).copy(resp, 112); proof.copy(resp, 120);
const ack = Buffer.concat([e_s.pub, confirm]);

// v3: the CHALLENGE and RESPONSE carry ML-KEM-768 material and the KEM
// secret joins the master derivation. node:crypto has no KEM, so the key,
// the ciphertext and the secret are derived from the vectors above instead
// of encapsulated -- what is pinned here is the wire layout and the key
// schedule, not the lattice, and the lattice has its own FIPS 203 vectors
// in tests/unit/mlkem768_golden.h. 1184 and 1088 are both multiples of 32.
const expand = (label, bytes) => {
  const out = [];
  for (let i = 0; out.length * 32 < bytes; i++)
    out.push(H(L(label), be32(i)));
  return Buffer.concat(out).subarray(0, bytes);
};
const kemPk = expand('pool-v3-kem-pk', 1184);
const kemCt = expand('pool-v3-kem-ct', 1088);
const kemSs = H(L('pool-v3-kem-ss'), es, ss, ee, se);

const th0V3 = H(L('pool-v2-th0'), e_c.pub, c.pub, addrC, be64(ts), s.pub, addrS,
                be64(2), certSig, be16(difficulty), be32(epoch), clientIp, kemPk);
const masterV3 = hkdf(th2, Buffer.concat([es, ss, ee, se, kemSs]), 'pool-v2-master');

const chalV3 = Buffer.alloc(220 + 1184 + chunk.length);
s.pub.copy(chalV3, 0); addrS.copy(chalV3, 32); be64(2).copy(chalV3, 64); certSig.copy(chalV3, 72);
chalV3.writeUInt16BE(difficulty, 136); chalV3.writeUInt32BE(epoch, 140); clientIp.copy(chalV3, 144);
sealed.copy(chalV3, 160); chalV3.writeUInt32BE(kel.length, 208); chalV3.writeUInt32BE(0, 212);
chalV3.writeUInt16BE(chunk.length, 216); kemPk.copy(chalV3, 220); chunk.copy(chalV3, 220 + 1184);

const respV3 = Buffer.alloc(152 + 1088);
e_c.pub.copy(respV3, 0); c.pub.copy(respV3, 32); addrC.copy(respV3, 64); be64(ts).copy(respV3, 96);
respV3.writeUInt32BE(epoch, 104); respV3.writeUInt16BE(difficulty, 108); be64(nonce).copy(respV3, 112);
proof.copy(respV3, 120); kemCt.copy(respV3, 152);

const v = {
  note: 'Generated by tests/vectors/gen-hs2-vectors.mjs from node:crypto. Do not edit by hand.',
  ed25519_rfc8032: rfc,
  identity: {
    seeds: { k0: hex(k0.seed), k1: hex(k1.seed), k2: hex(k2.seed), k3: hex(k3.seed) },
    pks: { k0: hex(k0.pk), k1: hex(k1.pk), k2: hex(k2.pk), k3: hex(k3.pk) },
    sec, org: org.toString(), segment: seg.toString(), modifier: hex(ev0.subarray(124, 140)),
    kel: hex(kel), aid: hex(aid), addr: hex(addrS), sn: 2,
    tip: hex(eventDigest(ev2.subarray(0, 148))), next: hex(nextDigest(k3.pk)),
  },
  cert: { hs_priv: hex(s.priv), hs_pub: hex(s.pub), sn: 2, sig: hex(certSig) },
  handshake: {
    e_c_priv: hex(e_c.priv), e_c: hex(e_c.pub), c_priv: hex(c.priv), c: hex(c.pub), addr_c: hex(addrC),
    e_s_priv: hex(e_s.priv), e_s: hex(e_s.pub), secret: hex(secret), client_ip: hex(clientIp),
    ts: ts.toString(), epoch, difficulty, session_id: hex(sessionId),
    init: hex(initPayload), seed: hex(seed), th0: hex(th0), es: hex(es), k_seal: hex(kSeal), sealed: hex(sealed),
    nonce: nonce.toString(), th1: hex(th1), ss: hex(ss), proof: hex(proof), ee: hex(ee), se: hex(se),
    th2: hex(th2), master: hex(master), confirm: hex(confirm),
    challenge: hex(chal), response: hex(resp), ack: hex(ack),
    /* v3: the same handshake with an ML-KEM-768 key in the CHALLENGE, a
     * ciphertext in the RESPONSE and the KEM secret in the master HKDF. */
    kem_pk: hex(kemPk), kem_ct: hex(kemCt), kem_ss: hex(kemSs),
    th0_v3: hex(th0V3), master_v3: hex(masterV3),
    challenge_v3: hex(chalV3), response_v3: hex(respV3),
  },
};
fs.writeFileSync(path.join(here, 'hs2-vectors.json'), JSON.stringify(v, null, 2) + '\n');

// C header: one #define per value, all hex strings.
const lines = ['/* Generated by tests/vectors/gen-hs2-vectors.mjs. Do not edit by hand. */', '#ifndef POOL_HS2_VECTORS_H', '#define POOL_HS2_VECTORS_H'];
const def = (name, val) => lines.push(`#define ${name} "${val}"`);
rfc.forEach((r, i) => { def(`V_RFC${i}_SEED`, r.seed); def(`V_RFC${i}_PK`, r.pk); def(`V_RFC${i}_MSG`, r.msg); def(`V_RFC${i}_SIG`, r.sig); });
for (const [k, val] of Object.entries(v.identity.seeds)) def(`V_SEED_${k.toUpperCase()}`, val);
for (const [k, val] of Object.entries(v.identity.pks)) def(`V_PK_${k.toUpperCase()}`, val);
lines.push(`#define V_SEC ${sec}`, `#define V_ORG ${org}ULL`, `#define V_SEGMENT ${seg}ULL`);
for (const k of ['modifier', 'kel', 'aid', 'addr', 'tip', 'next']) def(`V_${k.toUpperCase()}`, v.identity[k]);
def('V_HS_PUB', v.cert.hs_pub); def('V_CERT_SIG', v.cert.sig);
for (const [k, val] of Object.entries(v.handshake)) {
  if (typeof val === 'number') lines.push(`#define V_HS_${k.toUpperCase()} ${val}`);
  else if (k === 'ts' || k === 'nonce') lines.push(`#define V_HS_${k.toUpperCase()} ${val}ULL`);
  else def(`V_HS_${k.toUpperCase()}`, val);
}
lines.push('#endif');
fs.writeFileSync(path.join(here, 'hs2_vectors.h'), lines.join('\n') + '\n');
console.log('wrote hs2-vectors.json and hs2_vectors.h; modifier', mod.toString(), 'nonce', nonce.toString());
