// Generates the PWA PNG icons (no dependencies; run: node tools/generate-icons.mjs).
// Draws a simple spectacles glyph: two lens rings and a bridge on a dark tile.
import { deflateSync } from "node:zlib";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const outDir = join(dirname(fileURLToPath(import.meta.url)), "..", "icons");

function crc32(buffer) {
  let table = crc32.table;
  if (!table) {
    table = crc32.table = Array.from({ length: 256 }, (_, n) => {
      let c = n;
      for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      return c >>> 0;
    });
  }
  let crc = 0xffffffff;
  for (const byte of buffer) crc = table[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([length, body, crc]);
}

function encodePng(size, pixelAt) {
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y += 1) {
    const rowStart = y * (size * 4 + 1);
    raw[rowStart] = 0; // filter: none
    for (let x = 0; x < size; x += 1) {
      const [r, g, b, a] = pixelAt(x / size, y / size);
      const offset = rowStart + 1 + x * 4;
      raw[offset] = r;
      raw[offset + 1] = g;
      raw[offset + 2] = b;
      raw[offset + 3] = a;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

// maskable=true keeps the glyph inside the central safe zone on a full-bleed tile.
function pixelFactory(maskable) {
  const scale = maskable ? 0.72 : 0.92;
  return (u, v) => {
    // Background tile with a subtle vertical gradient.
    const bg = [11 + Math.round(10 * v), 16 + Math.round(14 * v), 32 + Math.round(26 * v), 255];
    const x = (u - 0.5) / scale + 0.5;
    const y = (v - 0.5) / scale + 0.5;
    const lens = (cx) => Math.abs(Math.hypot(x - cx, (y - 0.52) * 1.15) - 0.155);
    const ring = Math.min(lens(0.3), lens(0.7)) < 0.028;
    const bridge = y > 0.44 && y < 0.485 && x > 0.43 && x < 0.57;
    const templeLeft = y > 0.44 && y < 0.485 && x > 0.06 && x < 0.17;
    const templeRight = y > 0.44 && y < 0.485 && x > 0.83 && x < 0.94;
    const pupil = Math.hypot(x - 0.3, y - 0.52) < 0.035 || Math.hypot(x - 0.7, y - 0.52) < 0.035;
    if (pupil) return [125, 240, 220, 255];
    if (ring || bridge || templeLeft || templeRight) return [124, 140, 255, 255];
    return bg;
  };
}

import { mkdirSync } from "node:fs";
mkdirSync(outDir, { recursive: true });
for (const [name, size, maskable] of [
  ["icon-192.png", 192, false],
  ["icon-512.png", 512, false],
  ["icon-maskable-512.png", 512, true],
  ["apple-touch-icon.png", 180, true],
]) {
  writeFileSync(join(outDir, name), encodePng(size, pixelFactory(maskable)));
  console.log("wrote", name);
}
