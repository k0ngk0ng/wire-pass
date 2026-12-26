import esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = path.join(ROOT, 'src');
const PUBLIC = path.join(ROOT, 'public');
const DIST = path.join(ROOT, 'dist');
const STORE_DIR = path.join(DIST, 'store-packages');
const TARGETS = [
  { name: 'chrome', manifest: 'manifest.chrome.json' },
  { name: 'edge', manifest: 'manifest.chrome.json' },
  { name: 'firefox', manifest: 'manifest.firefox.json' },
  { name: 'safari', manifest: 'manifest.safari.json' }
];

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function createZipArchive(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const raw = entry.data;
    const compressed = zlib.deflateRawSync(raw, { level: 9 });
    const checksum = crc32(raw);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, nameBuf, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, nameBuf);

    offset += local.length + nameBuf.length + compressed.length;
  }

  const centralSize = centralParts.reduce((acc, b) => acc + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

function collectStoreEntries(dir, stripManifestKey) {
  const files = fs.readdirSync(dir).sort();
  const entries = [];
  for (const name of files) {
    const full = path.join(dir, name);
    if (!fs.statSync(full).isFile()) {
      continue;
    }
    let data = fs.readFileSync(full);
    if (name === 'manifest.json' && stripManifestKey) {
      const parsed = JSON.parse(data.toString('utf8'));
      delete parsed.key;
      data = Buffer.from(`${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
    }
    entries.push({ name, data });
  }
  return entries;
}

fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(path.join(DIST, 'lib'), { recursive: true });
fs.mkdirSync(STORE_DIR, { recursive: true });

await esbuild.build({
  entryPoints: [path.join(SRC, 'core.ts')],
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  target: 'es2022',
  outfile: path.join(DIST, 'lib', 'core.js')
});

for (const target of TARGETS) {
  const outDir = path.join(DIST, target.name);
  fs.mkdirSync(outDir, { recursive: true });

  await esbuild.build({
    entryPoints: [path.join(SRC, 'background.ts'), path.join(SRC, 'popup.ts')],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    outdir: outDir
  });

  await esbuild.build({
    entryPoints: [path.join(SRC, 'content.ts')],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    outfile: path.join(outDir, 'content.js')
  });

  fs.copyFileSync(
    path.join(ROOT, 'manifests', target.manifest),
    path.join(outDir, 'manifest.json')
  );
  for (const asset of fs.readdirSync(PUBLIC)) {
    fs.copyFileSync(path.join(PUBLIC, asset), path.join(outDir, asset));
  }
}

const chromeStoreEntries = collectStoreEntries(path.join(DIST, 'chrome'), true);
const edgeStoreEntries = collectStoreEntries(path.join(DIST, 'edge'), true);
const firefoxStoreEntries = collectStoreEntries(path.join(DIST, 'firefox'), false);

fs.writeFileSync(
  path.join(STORE_DIR, 'wirepass-chrome-web-store.zip'),
  createZipArchive(chromeStoreEntries)
);
fs.writeFileSync(
  path.join(STORE_DIR, 'wirepass-edge-addons.zip'),
  createZipArchive(edgeStoreEntries)
);
fs.writeFileSync(
  path.join(STORE_DIR, 'wirepass-firefox-amo.xpi'),
  createZipArchive(firefoxStoreEntries)
);

const storeChromeManifest = chromeStoreEntries.find((e) => e.name === 'manifest.json')?.data;
if (storeChromeManifest) {
  fs.writeFileSync(path.join(STORE_DIR, 'chrome-manifest.store.json'), storeChromeManifest);
}

process.stdout.write(
  'Built browser extensions and store packages for chrome, edge, firefox, safari\n'
);
