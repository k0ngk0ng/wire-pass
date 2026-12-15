import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ICONS_DIR = path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'icons');
fs.mkdirSync(ICONS_DIR, { recursive: true });

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i];
    for (let k = 0; k < 8; k += 1) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function renderIconRgba(size) {
  const buf = Buffer.alloc(size * size * 4);
  const half = size / 2;
  const corner = size * 0.22;
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const idx = (y * size + x) * 4;
      const dx = Math.max(Math.abs(x + 0.5 - half) - (half - corner), 0);
      const dy = Math.max(Math.abs(y + 0.5 - half) - (half - corner), 0);
      const dist = Math.hypot(dx, dy);
      if (dist > corner) {
        buf[idx + 3] = 0;
        continue;
      }
      const nx = x / size;
      const ny = y / size;
      let r = Math.round(18 + nx * 24 + ny * 18);
      let g = Math.round(28 + nx * 52 + ny * 26);
      let b = Math.round(68 + nx * 130 + ny * 90);

      const cx = (x + 0.5) / size;
      const cy = (y + 0.5) / size;
      const ringDist = Math.hypot(cx - 0.5, cy - 0.38);
      const inShackle = ringDist >= 0.13 && ringDist <= 0.2 && cy <= 0.44;
      const inBody = cx >= 0.27 && cx <= 0.73 && cy >= 0.42 && cy <= 0.78;
      const keyHoleCircle = Math.hypot(cx - 0.5, cy - 0.57) <= 0.055;
      const keyHoleStem = Math.abs(cx - 0.5) <= 0.025 && cy >= 0.58 && cy <= 0.69;

      if (inShackle || inBody) {
        r = 236;
        g = 244;
        b = 255;
      }
      if (keyHoleCircle || keyHoleStem) {
        r = 22;
        g = 38;
        b = 88;
      }

      buf[idx] = r;
      buf[idx + 1] = g;
      buf[idx + 2] = b;
      buf[idx + 3] = 255;
    }
  }
  return buf;
}

function encodePng(size) {
  const rgba = renderIconRgba(size);
  const stride = size * 4 + 1;
  const raw = Buffer.alloc(stride * size);
  for (let y = 0; y < size; y += 1) {
    raw[y * stride] = 0;
    rgba.copy(raw, y * stride + 1, y * size * 4, (y + 1) * size * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', compressed),
    pngChunk('IEND', Buffer.alloc(0))
  ]);
}

function encodeIco(pngBuffers) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(pngBuffers.length, 4);

  const dirEntries = [];
  let offset = 6 + pngBuffers.length * 16;
  for (const { size, data } of pngBuffers) {
    const entry = Buffer.alloc(16);
    entry[0] = size >= 256 ? 0 : size;
    entry[1] = size >= 256 ? 0 : size;
    entry[2] = 0;
    entry[3] = 0;
    entry.writeUInt16LE(1, 4);
    entry.writeUInt16LE(32, 6);
    entry.writeUInt32LE(data.length, 8);
    entry.writeUInt32LE(offset, 12);
    dirEntries.push(entry);
    offset += data.length;
  }
  return Buffer.concat([header, ...dirEntries, ...pngBuffers.map((p) => p.data)]);
}

function encodeIcns(entries) {
  const chunks = [];
  for (const { type, data } of entries) {
    const hdr = Buffer.alloc(8);
    hdr.write(type, 0, 4, 'ascii');
    hdr.writeUInt32BE(data.length + 8, 4);
    chunks.push(hdr, data);
  }
  const body = Buffer.concat(chunks);
  const fileHdr = Buffer.alloc(8);
  fileHdr.write('icns', 0, 4, 'ascii');
  fileHdr.writeUInt32BE(body.length + 8, 4);
  return Buffer.concat([fileHdr, body]);
}

const png32 = encodePng(32);
const png128 = encodePng(128);
const png256 = encodePng(256);
const png512 = encodePng(512);
const png1024 = encodePng(1024);

fs.writeFileSync(path.join(ICONS_DIR, '32x32.png'), png32);
fs.writeFileSync(path.join(ICONS_DIR, '128x128.png'), png128);
fs.writeFileSync(path.join(ICONS_DIR, '128x128@2x.png'), png256);
fs.writeFileSync(path.join(ICONS_DIR, 'icon.png'), png512);
fs.writeFileSync(
  path.join(ICONS_DIR, 'icon.ico'),
  encodeIco([
    { size: 32, data: png32 },
    { size: 128, data: png128 },
    { size: 256, data: png256 }
  ])
);
fs.writeFileSync(
  path.join(ICONS_DIR, 'icon.icns'),
  encodeIcns([
    { type: 'ic07', data: png128 },
    { type: 'ic08', data: png256 },
    { type: 'ic09', data: png512 },
    { type: 'ic10', data: png1024 }
  ])
);
fs.rmSync(path.join(ICONS_DIR, 'wire-pass.iconset'), { recursive: true, force: true });

process.stdout.write('Generated wire-pass desktop icons\n');
