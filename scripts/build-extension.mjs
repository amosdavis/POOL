#!/usr/bin/env node
/**
 * Build Chromium/Edge ZIP, Edge CRX3, and Firefox XPI packages for the POOL
 * MV3 browser extension using only Node.js built-in modules.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const EXT_DIR = path.join(REPO_ROOT, 'extension');
const DIST_DIR = path.join(REPO_ROOT, 'dist');
const FIREFOX_ADDON_ID = 'pool-extension@amosdavis.github.io';
// Every published Edge CRX must carry the extension ID in this file. Edge
// derives the ID from the CRX signing key (EDGE_CRX_PRIVATE_KEY); policy
// allowlists and installed copies are keyed to it, so a release with any other
// ID breaks them (docs/extension-distribution-failure-modes.md, D1 and D2).
const PINNED_EDGE_ID_FILE = path.join(__dirname, 'edge-extension-id.txt');

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function u16le(n) {
  const b = Buffer.allocUnsafe(2);
  b.writeUInt16LE(n, 0);
  return b;
}

function u32le(n) {
  const b = Buffer.allocUnsafe(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}

function encodeVarint(n) {
  const bytes = [];
  let v = BigInt(n);
  do {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v > 0n) byte |= 0x80;
    bytes.push(byte);
  } while (v > 0n);
  return Buffer.from(bytes);
}

function encodeLengthDelimited(fieldNumber, payload) {
  const tag = encodeVarint((fieldNumber << 3) | 2);
  const len = encodeVarint(payload.length);
  return Buffer.concat([tag, len, payload]);
}

function walkFilesSorted(rootDir, currentDir = rootDir) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name, 'en'));
  const files = [];
  for (const entry of entries) {
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkFilesSorted(rootDir, full));
    } else if (entry.isFile()) {
      const rel = path.relative(rootDir, full).split(path.sep).join('/');
      files.push({ rel, full });
    }
  }
  return files;
}

function createZipBuffer(rootDir) {
  const files = walkFilesSorted(rootDir);
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  // Deterministic DOS timestamp (2026-01-01 00:00:00)
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  for (const { rel, full } of files) {
    const data = fs.readFileSync(full);
    const compressed = zlib.deflateRawSync(data, { level: 9 });
    const useDeflate = compressed.length < data.length;
    const method = useDeflate ? 8 : 0;
    const payload = useDeflate ? compressed : data;
    const crc = crc32(data);
    const nameBuf = Buffer.from(rel, 'utf8');

    const localHeader = Buffer.concat([
      u32le(0x04034b50),
      u16le(20),
      u16le(0x0800), // UTF-8 flag
      u16le(method),
      u16le(dosTime),
      u16le(dosDate),
      u32le(crc),
      u32le(payload.length),
      u32le(data.length),
      u16le(nameBuf.length),
      u16le(0),
      nameBuf,
    ]);
    localParts.push(localHeader, payload);

    const centralHeader = Buffer.concat([
      u32le(0x02014b50),
      u16le((3 << 8) | 20), // UNIX made-by
      u16le(20),
      u16le(0x0800),
      u16le(method),
      u16le(dosTime),
      u16le(dosDate),
      u32le(crc),
      u32le(payload.length),
      u32le(data.length),
      u16le(nameBuf.length),
      u16le(0),
      u16le(0),
      u16le(0),
      u16le(0),
      u32le((0o100644 << 16) >>> 0),
      u32le(offset),
      nameBuf,
    ]);
    centralParts.push(centralHeader);
    offset += localHeader.length + payload.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.concat([
    u32le(0x06054b50),
    u16le(0),
    u16le(0),
    u16le(files.length),
    u16le(files.length),
    u32le(centralDir.length),
    u32le(offset),
    u16le(0),
  ]);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

function validateManifest(manifestPath) {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest.manifest_version !== 3) {
    throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
  }
  if (!manifest.version || typeof manifest.version !== 'string') {
    throw new Error('Missing or invalid extension version in manifest.json');
  }

  const referenced = [
    manifest.background?.service_worker,
    manifest.action?.default_popup,
    ...Object.values(manifest.icons || {}),
    ...(manifest.content_scripts || []).flatMap((cs) => cs.js || []),
  ].filter(Boolean);

  for (const rel of referenced) {
    const target = path.join(EXT_DIR, rel);
    if (!fs.existsSync(target)) {
      throw new Error(`Missing file referenced in manifest.json: ${rel}`);
    }
  }

  // page-bridge.js reports the version to pages (window.pool.version); it must
  // match the manifest (docs/extension-distribution-failure-modes.md, D16).
  const bridge = fs.readFileSync(path.join(EXT_DIR, 'page-bridge.js'), 'utf8');
  const bridgeVersion = bridge.match(/const EXT_VERSION = '([^']*)'/)?.[1];
  if (bridgeVersion !== manifest.version) {
    throw new Error(
      `page-bridge.js EXT_VERSION is ${bridgeVersion ?? 'missing'}, manifest.json version is ${manifest.version}`,
    );
  }
  return manifest;
}

function copyFilteredDir(srcDir, dstDir) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.name === 'README.md') continue;
    const src = path.join(srcDir, entry.name);
    const dst = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyFilteredDir(src, dst);
    } else if (entry.isFile()) {
      fs.copyFileSync(src, dst);
    }
  }
}

function buildFirefoxManifest(baseManifest) {
  const ffManifest = structuredClone(baseManifest);
  const sw = ffManifest.background?.service_worker || 'service-worker.js';
  const bg = { scripts: [sw] };
  if (ffManifest.background?.type) {
    bg.type = ffManifest.background.type;
  }
  ffManifest.background = bg;
  ffManifest.host_permissions = ['http://*/*', 'https://*/*'];
  ffManifest.browser_specific_settings = {
    gecko: {
      id: FIREFOX_ADDON_ID,
      strict_min_version: '128.0',
      data_collection_permissions: {
        required: ['none'],
      },
    },
  };
  return ffManifest;
}

function crxIdToExtensionId(crxId) {
  const chars = [];
  for (const byte of crxId) {
    chars.push(String.fromCharCode(97 + ((byte >> 4) & 0x0f)));
    chars.push(String.fromCharCode(97 + (byte & 0x0f)));
  }
  return chars.join('');
}

function readPinnedEdgeExtensionId() {
  const id = fs.readFileSync(PINNED_EDGE_ID_FILE, 'utf8').trim();
  if (!/^[a-p]{32}$/.test(id)) {
    throw new Error(`scripts/edge-extension-id.txt must hold one 32-letter (a-p) extension ID, got "${id}"`);
  }
  return id;
}

function loadOrGenerateRsaKeypair() {
  const pem = (process.env.EDGE_CRX_PRIVATE_KEY || '').trim();
  if (pem) {
    const privateKey = crypto.createPrivateKey(pem);
    const publicKey = crypto.createPublicKey(privateKey);
    return { privateKey, publicKey, mode: 'persistent-secret' };
  }
  if (process.env.EDGE_CRX_REQUIRE_PERSISTENT_KEY === '1') {
    throw new Error(
      'EDGE_CRX_PRIVATE_KEY is not set. Release builds must be signed with the persistent key; ' +
        'a throwaway key gives the CRX a new extension ID (docs/extension-distribution-failure-modes.md, D1).',
    );
  }
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  return { privateKey, publicKey, mode: 'ephemeral' };
}

function buildCrx3(zipBuf) {
  const { privateKey, publicKey, mode } = loadOrGenerateRsaKeypair();
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const crxId = crypto.createHash('sha256').update(spki).digest().subarray(0, 16);
  const edgeExtensionId = crxIdToExtensionId(crxId);

  const signedHeaderData = encodeLengthDelimited(1, crxId);
  const signPrefix = Buffer.from('CRX3 SignedData\x00', 'ascii');
  const toSign = Buffer.concat([
    signPrefix,
    u32le(signedHeaderData.length),
    signedHeaderData,
    zipBuf,
  ]);
  const signature = crypto.sign('sha256', toSign, privateKey);

  const asymmetricKeyProof = Buffer.concat([
    encodeLengthDelimited(1, spki),
    encodeLengthDelimited(2, signature),
  ]);
  const crxFileHeader = Buffer.concat([
    encodeLengthDelimited(2, asymmetricKeyProof),
    encodeLengthDelimited(10000, signedHeaderData),
  ]);

  const crxBuf = Buffer.concat([
    Buffer.from('Cr24', 'ascii'),
    u32le(3),
    u32le(crxFileHeader.length),
    crxFileHeader,
    zipBuf,
  ]);

  // Self-verify CRX3 layout, RSA signature, and embedded ZIP magic
  if (crxBuf.subarray(0, 4).toString('ascii') !== 'Cr24' || crxBuf.readUInt32LE(4) !== 3) {
    throw new Error('CRX3 self-verification failed: invalid magic or version');
  }
  const hdrLen = crxBuf.readUInt32LE(8);
  const embeddedZipStart = 12 + hdrLen;
  if (crxBuf.readUInt32LE(embeddedZipStart) !== 0x04034b50) {
    throw new Error('CRX3 self-verification failed: embedded ZIP header missing');
  }
  if (!crypto.verify('sha256', toSign, publicKey, signature)) {
    throw new Error('CRX3 self-verification failed: RSA signature check failed');
  }

  return { crxBuf, edgeExtensionId, crxSigningMode: mode };
}

function escapeXml(s) {
  return String(s)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function main() {
  const baseManifest = validateManifest(path.join(EXT_DIR, 'manifest.json'));
  const version = baseManifest.version;
  const repo = process.env.GITHUB_REPOSITORY || 'amosdavis/POOL';

  fs.rmSync(DIST_DIR, { recursive: true, force: true });
  const chromiumStage = path.join(DIST_DIR, 'stage', 'chromium');
  const firefoxStage = path.join(DIST_DIR, 'stage', 'firefox');

  copyFilteredDir(EXT_DIR, chromiumStage);
  copyFilteredDir(EXT_DIR, firefoxStage);

  const ffManifest = buildFirefoxManifest(baseManifest);
  fs.writeFileSync(
    path.join(firefoxStage, 'manifest.json'),
    JSON.stringify(ffManifest, null, 2) + '\n',
    'utf8',
  );

  const zipName = `pool-extension-${version}.zip`;
  const xpiName = `pool-extension-${version}-firefox.xpi`;
  const crxName = `pool-extension-${version}-edge.crx`;
  const stableZipName = 'pool-extension.zip';
  const stableXpiName = 'pool-extension-firefox.xpi';
  const stableCrxName = 'pool-extension-edge.crx';
  const updatesXmlName = 'pool-extension-updates.xml';

  const chromiumZip = createZipBuffer(chromiumStage);
  fs.writeFileSync(path.join(DIST_DIR, zipName), chromiumZip);
  fs.writeFileSync(path.join(DIST_DIR, stableZipName), chromiumZip);

  const firefoxXpi = createZipBuffer(firefoxStage);
  fs.writeFileSync(path.join(DIST_DIR, xpiName), firefoxXpi);
  fs.writeFileSync(path.join(DIST_DIR, stableXpiName), firefoxXpi);

  const { crxBuf, edgeExtensionId, crxSigningMode } = buildCrx3(chromiumZip);
  const pinnedEdgeId = readPinnedEdgeExtensionId();
  if (crxSigningMode === 'persistent-secret' && edgeExtensionId !== pinnedEdgeId) {
    throw new Error(
      `EDGE_CRX_PRIVATE_KEY gives extension ID ${edgeExtensionId}, but releases carry ${pinnedEdgeId} ` +
        '(scripts/edge-extension-id.txt). Use the original key; change the ID only as a deliberate key rotation (D2).',
    );
  }
  fs.writeFileSync(path.join(DIST_DIR, crxName), crxBuf);
  fs.writeFileSync(path.join(DIST_DIR, stableCrxName), crxBuf);

  const codebase = `https://github.com/${repo}/releases/latest/download/${stableCrxName}`;
  const updatesXml = `<?xml version='1.0' encoding='UTF-8'?>
<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>
  <app appid='${escapeXml(edgeExtensionId)}'>
    <updatecheck codebase='${escapeXml(codebase)}' version='${escapeXml(version)}' />
  </app>
</gupdate>
`;
  fs.writeFileSync(path.join(DIST_DIR, updatesXmlName), updatesXml, 'utf8');

  const shaLines = [
    crxName,
    xpiName,
    zipName,
    stableCrxName,
    stableXpiName,
    stableZipName,
    updatesXmlName,
  ].map((name) => {
    const hash = crypto
      .createHash('sha256')
      .update(fs.readFileSync(path.join(DIST_DIR, name)))
      .digest('hex');
    return `${hash}  ${name}`;
  });
  fs.writeFileSync(path.join(DIST_DIR, 'SHA256SUMS.txt'), shaLines.join('\n') + '\n', 'utf8');

  const meta = {
    version,
    edgeExtensionId,
    crxSigningMode,
    firefoxAddonId: FIREFOX_ADDON_ID,
  };
  fs.writeFileSync(path.join(DIST_DIR, 'build-meta.json'), JSON.stringify(meta, null, 2) + '\n', 'utf8');

  console.log(JSON.stringify(meta, null, 2));
}

main();
