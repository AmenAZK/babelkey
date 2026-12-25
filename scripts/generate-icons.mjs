import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

// Precompute CRC32 table for PNG chunks
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const body = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(body), 0);
  return Buffer.concat([lenBuf, body, crcBuf]);
}

function encodePng(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const raw = Buffer.alloc(height * (1 + width * 4));
  for (let y = 0; y < height; y++) {
    raw[y * (1 + width * 4)] = 0; // filter None
    rgba.copy(raw, y * (1 + width * 4) + 1, y * width * 4, (y + 1) * width * 4);
  }

  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', compressed),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function clamp(v, lo, hi) {
  return Math.max(lo, Math.min(hi, v));
}

function lerp(a, b, t) {
  return a + (b - a) * t;
}

function smoothstep(edge0, edge1, x) {
  const t = clamp((x - edge0) / (edge1 - edge0), 0, 1);
  return t * t * (3 - 2 * t);
}

/**
 * Signed distance field for rounded box centered at (0,0) with half-size b and corner radius r.
 */
function sdRoundedBox(x, y, bx, by, r) {
  const qx = Math.abs(x) - bx + r;
  const qy = Math.abs(y) - by + r;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r;
}

/**
 * Render a crisp anti-aliased BabelKey icon:
 * Obsidian rounded tile + cyan/violet orbital globe ring + luminous keyhole core.
 */
function renderIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const aa = 1.6 / size;

  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      const nx = ((px + 0.5) / size) * 2 - 1;
      const ny = ((py + 0.5) / size) * 2 - 1;

      const dBox = sdRoundedBox(nx, ny, 0.92, 0.92, 0.42);
      const alphaBg = 1 - smoothstep(-aa, aa, dBox);

      if (alphaBg <= 0.001) continue;

      // Deep space gradient background
      const gradT = clamp((nx + ny + 2) / 4, 0, 1);
      let r = lerp(15, 23, gradT);
      let g = lerp(23, 21, gradT);
      let b = lerp(42, 58, gradT);

      // Subtle inner border glow
      const borderMask = smoothstep(-0.08, -0.02, dBox) * (1 - smoothstep(-0.02, 0.02, dBox));
      r = lerp(r, 99, borderMask * 0.45);
      g = lerp(g, 179, borderMask * 0.45);
      b = lerp(b, 237, borderMask * 0.45);

      // Outer polyglot orbital ring
      const distCenter = Math.hypot(nx, ny);
      const dRing = Math.abs(distCenter - 0.56) - 0.065;
      const ringAlpha = 1 - smoothstep(-aa, aa, dRing);

      // Horizontal latitude arc & vertical meridian arc (globe motif)
      const dHoriz = Math.abs(ny) - 0.032;
      const dVert = Math.abs(nx) - 0.032;
      const insideGlobe = 1 - smoothstep(-aa, aa, distCenter - 0.56);
      const dEllipseV = Math.abs(Math.hypot(nx * 1.9, ny) - 0.56) - 0.04;
      const meridianAlpha = (1 - smoothstep(-aa, aa, dEllipseV)) * insideGlobe * 0.55;
      const equatorAlpha = (1 - smoothstep(-aa, aa, dHoriz)) * insideGlobe * 0.35;
      const axisAlpha = (1 - smoothstep(-aa, aa, dVert)) * insideGlobe * 0.2;

      const ringColorT = clamp((nx - ny + 1.4) / 2.8, 0, 1);
      const rr = lerp(56, 168, ringColorT);   // cyan -> violet
      const rg = lerp(189, 85, ringColorT);
      const rb = lerp(248, 247, ringColorT);

      const globeLayer = clamp(Math.max(ringAlpha, meridianAlpha, equatorAlpha, axisAlpha), 0, 1);
      r = lerp(r, rr, globeLayer);
      g = lerp(g, rg, globeLayer);
      b = lerp(b, rb, globeLayer);

      // Central luminous keyhole (circle + stem)
      const dKeyHead = Math.hypot(nx, ny + 0.07) - 0.175;
      const dKeyStem = sdRoundedBox(nx, ny - 0.16, 0.075, 0.16, 0.03);
      const dKey = Math.min(dKeyHead, dKeyStem);
      const keyAlpha = 1 - smoothstep(-aa, aa, dKey);

      // Soft halo around keyhole
      const halo = Math.exp(-Math.max(dKey, 0) * 7.5) * 0.45;
      r = lerp(r, 56, halo);
      g = lerp(g, 224, halo);
      b = lerp(b, 248, halo);

      // Crisp white-cyan keyhole fill
      r = lerp(r, 240, keyAlpha);
      g = lerp(g, 249, keyAlpha);
      b = lerp(b, 255, keyAlpha);

      const idx = (py * size + px) * 4;
      rgba[idx] = Math.round(clamp(r, 0, 255));
      rgba[idx + 1] = Math.round(clamp(g, 0, 255));
      rgba[idx + 2] = Math.round(clamp(b, 0, 255));
      rgba[idx + 3] = Math.round(clamp(alphaBg * 255, 0, 255));
    }
  }

  return encodePng(size, size, rgba);
}

const iconDir = path.join(root, 'extension', 'icons');
fs.mkdirSync(iconDir, { recursive: true });

for (const size of [16, 32, 48, 128]) {
  const png = renderIcon(size);
  const outPath = path.join(iconDir, `icon-${size}.png`);
  fs.writeFileSync(outPath, png);
  console.log(`Generated ${path.relative(root, outPath)} (${png.length} bytes)`);
}

// Also write a crisp SVG icon for the web app & README
const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#1e1b4b"/>
    </linearGradient>
    <linearGradient id="ring" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#c084fc"/>
    </linearGradient>
  </defs>
  <rect x="6" y="6" width="116" height="116" rx="28" fill="url(#bg)" stroke="#38bdf8" stroke-opacity="0.35" stroke-width="2.5"/>
  <circle cx="64" cy="64" r="36" fill="none" stroke="url(#ring)" stroke-width="5"/>
  <ellipse cx="64" cy="64" rx="19" ry="36" fill="none" stroke="url(#ring)" stroke-width="2.5" stroke-opacity="0.6"/>
  <line x1="28" y1="64" x2="100" y2="64" stroke="url(#ring)" stroke-width="2.5" stroke-opacity="0.45"/>
  <circle cx="64" cy="59" r="11" fill="#f0f9ff"/>
  <rect x="59" y="65" width="10" height="19" rx="4" fill="#f0f9ff"/>
</svg>
`;

const webAssetDir = path.join(root, 'web', 'assets');
fs.mkdirSync(webAssetDir, { recursive: true });
fs.writeFileSync(path.join(webAssetDir, 'logo.svg'), svg, 'utf8');
console.log('Generated web/assets/logo.svg');

for (const size of [192, 512]) {
  const png = renderIcon(size);
  const outPath = path.join(webAssetDir, `icon-${size}.png`);
  fs.writeFileSync(outPath, png);
  console.log(`Generated ${path.relative(root, outPath)} (${png.length} bytes)`);
}
