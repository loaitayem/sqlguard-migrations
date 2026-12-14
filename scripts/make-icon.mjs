#!/usr/bin/env node
/**
 * Deterministic zero-dependency icon generator: writes icon.png (128x128 RGBA).
 * Usage: node scripts/make-icon.mjs [outFile]   (default: ../icon.png)
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SIZE = 128;

function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}

function distSeg(px, py, ax, ay, bx, by) {
  const dx = bx - ax;
  const dy = by - ay;
  const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

const inEllipse = (x, y, cx, cy, rx, ry) => ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 <= 1;
// A three-tier database cylinder (amber) with a green check badge: SQL migration safety.

function cylinder(x, y) {
  const cx = 62;
  const rx = 30;
  const ry = 9;
  const top = 34;
  const bottom = 94;
  if (inEllipse(x, y, cx, top, rx, ry)) return [253, 224, 140];
  if (x >= cx - rx && x <= cx + rx && y > top && y <= bottom) {
    for (const ly of [58, 82]) {
      if (inEllipse(x, y, cx, ly, rx, ry) && !inEllipse(x, y, cx, ly, rx - 3, ry - 3) && y >= ly) return [120, 70, 10];
    }
    return [245, 158, 11];
  }
  if (inEllipse(x, y, cx, bottom, rx, ry) && y > bottom) return [217, 119, 6];
  return null;
}

function shade(x, y) {
  const rr = 22;
  const cx = Math.min(Math.max(x, rr), SIZE - rr);
  const cy = Math.min(Math.max(y, rr), SIZE - rr);
  if (Math.hypot(x - cx, y - cy) > rr) return null;
  if (Math.hypot(x - 94, y - 94) <= 24) {
    if (distSeg(x, y, 83, 95, 91, 103) < 4.5 || distSeg(x, y, 91, 103, 106, 84) < 4.5) return [255, 255, 255];
    return [22, 163, 74];
  }
  const c = cylinder(x, y);
  if (c) return c;
  const t = (x + y) / (2 * SIZE);
  return [Math.round(15 + 12 * t), Math.round(42 + 20 * t), Math.round(63 + 25 * t)];
}

const raw = Buffer.alloc(SIZE * (SIZE * 4 + 1));
for (let y = 0; y < SIZE; y++) {
  const row = y * (SIZE * 4 + 1);
  raw[row] = 0;
  for (let x = 0; x < SIZE; x++) {
    let r = 0;
    let g = 0;
    let b = 0;
    let a = 0;
    for (let sy = 0; sy < 2; sy++) {
      for (let sx = 0; sx < 2; sx++) {
        const c = shade(x + 0.25 + sx * 0.5, y + 0.25 + sy * 0.5);
        if (c) {
          r += c[0];
          g += c[1];
          b += c[2];
          a += 1;
        }
      }
    }
    const o = row + 1 + x * 4;
    if (a > 0) {
      raw[o] = Math.round(r / a);
      raw[o + 1] = Math.round(g / a);
      raw[o + 2] = Math.round(b / a);
      raw[o + 3] = Math.round((a / 4) * 255);
    }
  }
}

const ihdr = Buffer.alloc(13);
ihdr.writeUInt32BE(SIZE, 0);
ihdr.writeUInt32BE(SIZE, 4);
ihdr[8] = 8; // bit depth
ihdr[9] = 6; // RGBA
const png = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  chunk('IHDR', ihdr),
  chunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
  chunk('IEND', Buffer.alloc(0)),
]);
const out = process.argv[2] ? path.resolve(process.argv[2]) : path.join(ROOT, 'icon.png');
fs.writeFileSync(out, png);
console.log(`Wrote ${out} (${png.length} bytes)`);
