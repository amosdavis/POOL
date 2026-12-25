#!/usr/bin/env node
// Generates the POOL v5 traffic-key test vectors from node:crypto, deriving
// ONLY from linux/pool_crypto.c (the reference implementation):
//
//   okm = HKDF-SHA256(salt = 32 zero bytes, ikm = epoch secret,
//                     info = "pool v5 i2r" | "pool v5 r2i", L = 36)
//   key = okm[0:32], nonce prefix = okm[32:36]
//   nonce = prefix || be64(seq); the whole 48-byte header is the AEAD's
//   associated data; ChaCha20-Poly1305, tag after the ciphertext.
//
//   next_secret = HKDF-SHA256(salt = this epoch's secret, ikm = rekey
//                 X25519 result, info = "pool v5 rekey", L = 32)
//
// The Windows crypto test (windows/test_v5_vectors.c) checks
// pool_km_epoch_keys / pool_km_seal_packet / pool_km_open_packet against
// these bytes, so the two engines agree on every key and packet.
//
//   node tests/vectors/gen-v5-vectors.mjs   (rewrites v5-vectors.json and .h)
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const hex = (b) => Buffer.from(b).toString('hex');
const be16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const be64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const hkdf36 = (salt, ikm, info) =>
  Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from(info, 'latin1'), 36));
const hkdf32 = (salt, ikm, info) =>
  Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from(info, 'latin1'), 32));
const zero32 = Buffer.alloc(32);

const POOL_VERSION = 5;
const SID = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
const SECRET0 = Buffer.from('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20', 'hex');
const DH = Buffer.from('f0e1d2c3b4a5968778695a4b3c2d1e0f0e1d2c3b4a5968778695a4b3c2d1e0f0', 'hex');

const FLAG_ENCRYPTED = 1 << 0;
const FLAG_FRAGMENT = 1 << 3;
const FLAG_LAST_FRAG = 1 << 4;
const FLAG_REQUIRE_ACK = 1 << 5;
const FLAG_RESPONDER = 1 << 12;

// The 48-byte struct pool_header, packed (common/pool_proto.h):
//   ver_type u8 | reserved0 u8 | flags u16 BE | seq u64 BE | ack u64 BE |
//   session_id 16 | timestamp u64 BE | payload_len u16 BE | channel u8 |
//   reserved1 u8
function header(type, flags, seq, ack, channel, payloadLen, ts) {
  const h = Buffer.alloc(48);
  h[0] = ((POOL_VERSION << 4) | (type & 0x0f)) & 0xff;
  h[2] = (flags >> 8) & 0xff;
  h[3] = flags & 0xff;
  be64(seq).copy(h, 4);
  be64(ack).copy(h, 12);
  SID.copy(h, 20);
  be64(ts).copy(h, 36);
  h[44] = (payloadLen >> 8) & 0xff;
  h[45] = payloadLen & 0xff;
  h[46] = channel & 0xff;
  return h;
}

function dirKey(secret, label) {
  const info = label.startsWith('pool v5 ') ? label : `pool v5 ${label}`;
  const okm = hkdf36(zero32, secret, info);
  return { key: okm.subarray(0, 32), prefix: okm.subarray(32, 36) };
}

function seal(k, hdr, plaintext) {
  const nonce = Buffer.concat([k.prefix, be64(hdr.readBigUInt64BE(4))]);
  const c = crypto.createCipheriv('chacha20-poly1305', k.key, nonce, { authTagLength: 16 });
  c.setAAD(hdr);
  const ct = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
  return ct;
}

function packet(label, type, flags, seq, ack, channel, plaintext, ts) {
  const hdr = header(type, flags, seq, ack, channel, plaintext.length + 16, ts);
  const ct = seal(dirKey(SECRET0, label), hdr, plaintext);
  return { label, type, flags, seq, ack, channel, plaintext: hex(plaintext),
           timestamp: String(ts), header: hex(hdr), ciphertext: hex(ct),
           packet: hex(Buffer.concat([hdr, ct])) };
}

const INIT_TS = 1795000000123456789n;

const out = {
  secret0: hex(SECRET0),
  dh: hex(DH),
  session_id: hex(SID),
  // Per-direction key + prefix for the fixed epoch secret, both roles.
  keys: {
    i2r: { key: hex(dirKey(SECRET0, 'pool v5 i2r').key), prefix: hex(dirKey(SECRET0, 'pool v5 i2r').prefix) },
    r2i: { key: hex(dirKey(SECRET0, 'pool v5 r2i').key), prefix: hex(dirKey(SECRET0, 'pool v5 r2i').prefix) },
  },
  // The next epoch after a rekey, and its per-direction keys.
  next_secret: hex(hkdf32(SECRET0, DH, 'pool v5 rekey')),
};
out.nextKeys = {
  i2r: { key: hex(dirKey(Buffer.from(out.next_secret, 'hex'), 'pool v5 i2r').key),
         prefix: hex(dirKey(Buffer.from(out.next_secret, 'hex'), 'pool v5 i2r').prefix) },
  r2i: { key: hex(dirKey(Buffer.from(out.next_secret, 'hex'), 'pool v5 r2i').key),
         prefix: hex(dirKey(Buffer.from(out.next_secret, 'hex'), 'pool v5 r2i').prefix) },
};

// Sealed packets for several seq / flags / channel / payload cases, both
// directions: DATA (0x3), ACK (0x4), HEARTBEAT (0x5), REKEY (0x6),
// CONFIG (0x8), empty plaintext, a fragment flag, and a RESPONDER flag.
const cases = [
  { id: 'data_i2r_0', dir: 'i2r', type: 3, flags: FLAG_ENCRYPTED | FLAG_REQUIRE_ACK, seq: 42, ack: 0, channel: 0, plaintext: Buffer.from('hello, POOL v5', 'latin1'), ts: INIT_TS },
  { id: 'data_i2r_empty', dir: 'i2r', type: 3, flags: FLAG_ENCRYPTED, seq: 43, ack: 0, channel: 0, plaintext: Buffer.alloc(0), ts: INIT_TS },
  { id: 'data_i2r_channel', dir: 'i2r', type: 3, flags: FLAG_ENCRYPTED | FLAG_REQUIRE_ACK, seq: 1_000_000_000, ack: 7, channel: 3, plaintext: Buffer.from('channel three', 'latin1'), ts: INIT_TS + 1n },
  { id: 'data_i2r_fragment', dir: 'i2r', type: 3, flags: FLAG_ENCRYPTED | FLAG_FRAGMENT | FLAG_LAST_FRAG | FLAG_REQUIRE_ACK, seq: 44, ack: 0, channel: 0, plaintext: Buffer.from('fragmented piece', 'latin1'), ts: INIT_TS },
  { id: 'data_r2i_responder', dir: 'r2i', type: 3, flags: FLAG_ENCRYPTED | FLAG_RESPONDER | FLAG_REQUIRE_ACK, seq: 99, ack: 42, channel: 0, plaintext: Buffer.from('reply from responder', 'latin1'), ts: INIT_TS + 2n },
  { id: 'ack_r2i', dir: 'r2i', type: 4, flags: FLAG_ENCRYPTED | FLAG_RESPONDER, seq: 100, ack: 42, channel: 0, plaintext: Buffer.alloc(0), ts: INIT_TS + 3n },
  { id: 'heartbeat_i2r', dir: 'i2r', type: 5, flags: FLAG_ENCRYPTED, seq: 55, ack: 0, channel: 0, plaintext: Buffer.from('heartbeat payload', 'latin1'), ts: INIT_TS + 4n },
  { id: 'rekey_r2i', dir: 'r2i', type: 6, flags: FLAG_ENCRYPTED | FLAG_RESPONDER, seq: 101, ack: 0, channel: 0, plaintext: Buffer.from('rekey request body', 'latin1'), ts: INIT_TS + 5n },
  { id: 'config_i2r', dir: 'i2r', type: 8, flags: FLAG_ENCRYPTED, seq: 56, ack: 0, channel: 0, plaintext: Buffer.from('config proposal', 'latin1'), ts: INIT_TS + 6n },
  { id: 'data_r2i_large', dir: 'r2i', type: 3, flags: FLAG_ENCRYPTED | FLAG_RESPONDER | FLAG_REQUIRE_ACK, seq: 1_000_000_001, ack: 0, channel: 255, plaintext: Buffer.alloc(1024, 0xa5), ts: INIT_TS + 7n },
];
out.packets = cases.map((c) => ({ id: c.id, ...packet(c.dir, c.type, c.flags, c.seq, c.ack, c.channel, c.plaintext, c.ts) }));

fs.writeFileSync(path.join(here, 'v5-vectors.json'), JSON.stringify(out, null, 2) + '\n');

// C header, same shape as hs2_vectors.h: hex strings, one #define per field.
const lines = ['/* Generated by tests/vectors/gen-v5-vectors.mjs. Do not edit by hand. */',
               '#ifndef POOL_V5_VECTORS_H', '#define POOL_V5_VECTORS_H'];
const def = (name, value) => lines.push(`#define ${name} "${value}"`);
def('V5_SECRET0', out.secret0);
def('V5_DH', out.dh);
def('V5_SESSION_ID', out.session_id);
def('V5_I2R_KEY', out.keys.i2r.key);
def('V5_I2R_PREFIX', out.keys.i2r.prefix);
def('V5_R2I_KEY', out.keys.r2i.key);
def('V5_R2I_PREFIX', out.keys.r2i.prefix);
def('V5_NEXT_SECRET', out.next_secret);
def('V5_NEXT_I2R_KEY', out.nextKeys.i2r.key);
def('V5_NEXT_I2R_PREFIX', out.nextKeys.i2r.prefix);
def('V5_NEXT_R2I_KEY', out.nextKeys.r2i.key);
def('V5_NEXT_R2I_PREFIX', out.nextKeys.r2i.prefix);
for (const p of out.packets) {
  const tag = p.id.toUpperCase();
  def(`V5_${tag}_HEADER`, p.header);
  def(`V5_${tag}_CIPHER`, p.ciphertext);
  def(`V5_${tag}_PACKET`, p.packet);
  def(`V5_${tag}_PLAINTEXT`, p.plaintext);
}
lines.push('#endif /* POOL_V5_VECTORS_H */', '');
fs.writeFileSync(path.join(here, 'v5_vectors.h'), lines.join('\n'));
console.log(`wrote v5-vectors.json and v5_vectors.h (${out.packets.length} packets)`);
