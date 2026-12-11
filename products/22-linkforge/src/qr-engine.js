// Zero-Dependency ISO/IEC 18004 QR Code Generator & Branded SVG Studio
// Supports Byte Mode, ALL 4 Error Correction Levels (L, M, Q, H), Versions 1..15,
// custom module styles (square/dots/rounded), finder styles, center monogram badge & CTA frame.

import crypto from 'node:crypto';
import { escapeXml, isValidHexColor } from './security.js';

// ISO/IEC 18004 Table 9 parameters for Versions 1..15 across EC Levels L, M, Q, H
// [totalCodewords, ecCodewordsPerBlock, group1Blocks, group1DataCW, group2Blocks, group2DataCW]
const VERSION_TABLES = {
  L: {
    1:  [26,   7, 1,  19, 0,  0],
    2:  [44,  10, 1,  34, 0,  0],
    3:  [70,  15, 1,  55, 0,  0],
    4:  [100, 20, 1,  80, 0,  0],
    5:  [134, 26, 1, 108, 0,  0],
    6:  [172, 18, 2,  68, 0,  0],
    7:  [196, 20, 2,  78, 0,  0],
    8:  [242, 24, 2,  97, 0,  0],
    9:  [292, 30, 2, 116, 0,  0],
    10: [346, 18, 2,  68, 2, 69],
    11: [404, 20, 4,  81, 0,  0],
    12: [466, 24, 2,  92, 2, 93],
    13: [532, 26, 4, 107, 0,  0],
    14: [581, 30, 3, 115, 1, 116],
    15: [655, 22, 5,  87, 1, 88]
  },
  M: {
    1:  [26,  10, 1, 16, 0,  0],
    2:  [44,  16, 1, 28, 0,  0],
    3:  [70,  26, 1, 44, 0,  0],
    4:  [100, 18, 2, 32, 0,  0],
    5:  [134, 24, 2, 43, 0,  0],
    6:  [172, 16, 4, 27, 0,  0],
    7:  [196, 18, 4, 31, 0,  0],
    8:  [242, 22, 2, 38, 2, 39],
    9:  [292, 22, 3, 36, 2, 37],
    10: [346, 26, 4, 43, 1, 44],
    11: [404, 30, 1, 50, 4, 51],
    12: [466, 22, 6, 36, 2, 37],
    13: [532, 22, 8, 37, 1, 38],
    14: [581, 24, 4, 40, 5, 41],
    15: [655, 24, 5, 41, 5, 42]
  },
  Q: {
    1:  [26,  13, 1, 13, 0,  0],
    2:  [44,  22, 1, 22, 0,  0],
    3:  [70,  18, 2, 17, 0,  0],
    4:  [100, 26, 2, 24, 0,  0],
    5:  [134, 18, 2, 15, 2, 16],
    6:  [172, 24, 4, 19, 0,  0],
    7:  [196, 18, 2, 14, 4, 15],
    8:  [242, 22, 4, 18, 2, 19],
    9:  [292, 20, 4, 16, 4, 17],
    10: [346, 24, 6, 19, 2, 20],
    11: [404, 28, 4, 22, 4, 23],
    12: [466, 26, 4, 20, 6, 21],
    13: [532, 24, 8, 20, 4, 21],
    14: [581, 20, 11, 16, 5, 17],
    15: [655, 30, 5, 24, 7, 25]
  },
  H: {
    1:  [26,  17, 1,  9, 0,  0],
    2:  [44,  28, 1, 16, 0,  0],
    3:  [70,  22, 2, 13, 0,  0],
    4:  [100, 16, 4,  9, 0,  0],
    5:  [134, 22, 2, 11, 2, 12],
    6:  [172, 28, 4, 15, 0,  0],
    7:  [196, 26, 4, 13, 1, 14],
    8:  [242, 26, 4, 14, 2, 15],
    9:  [292, 24, 4, 12, 4, 13],
    10: [346, 28, 6, 15, 2, 16],
    11: [404, 24, 3, 12, 8, 13],
    12: [466, 28, 7, 14, 4, 15],
    13: [532, 22, 12, 11, 4, 12],
    14: [581, 24, 11, 12, 5, 13],
    15: [655, 24, 11, 12, 7, 13]
  }
};

// ISO/IEC 18004 Format info EC Level 2-bit indicators
const EC_FORMAT_BITS = {
  L: 0b01,
  M: 0b00,
  Q: 0b11,
  H: 0b10
};

const ALIGNMENT_CENTERS = {
  1:  [],
  2:  [6, 18],
  3:  [6, 22],
  4:  [6, 26],
  5:  [6, 30],
  6:  [6, 34],
  7:  [6, 22, 38],
  8:  [6, 24, 42],
  9:  [6, 26, 46],
  10: [6, 28, 50],
  11: [6, 30, 54],
  12: [6, 32, 58],
  13: [6, 34, 62],
  14: [6, 26, 46, 66],
  15: [6, 26, 48, 70]
};

// GF(256) exp/log tables with primitive polynomial 0x11D
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

export function rsComputeRemainder(data, ecLen) {
  const gen = rsGeneratorPoly(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecLen - 1; j++) {
      rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
    }
    rem[ecLen - 1] = gfMul(gen[ecLen], factor);
  }
  return rem;
}

function normalizeEcLevel(level) {
  const up = String(level || 'M').toUpperCase();
  return VERSION_TABLES[up] ? up : 'M';
}

function selectVersion(byteLength, ecLevel) {
  const table = VERSION_TABLES[ecLevel];
  for (let v = 1; v <= 15; v++) {
    const [, , g1b, g1d, g2b, g2d] = table[v];
    const totalDataCodewords = g1b * g1d + g2b * g2d;
    const countBits = v <= 9 ? 8 : 16;
    const headerBits = 4 + countBits;
    const capacityBytes = Math.floor((totalDataCodewords * 8 - headerBits) / 8);
    if (byteLength <= capacityBytes) {
      return { version: v, totalDataCodewords, countBits };
    }
  }
  throw new Error(`Payload too long (${byteLength} bytes) for QR Versions 1-15 at EC Level ${ecLevel}.`);
}

function encodeDataCodewords(bytes, totalDataCodewords, countBits) {
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, countBits);
  for (const b of bytes) pushBits(b, 8);

  const maxBits = totalDataCodewords * 8;
  pushBits(0, Math.min(4, maxBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let b = 0; b < 8; b++) byte = (byte << 1) | bits[i + b];
    codewords.push(byte);
  }

  let padToggle = true;
  while (codewords.length < totalDataCodewords) {
    codewords.push(padToggle ? 0xec : 0x11);
    padToggle = !padToggle;
  }
  return new Uint8Array(codewords);
}

function interleaveBlocks(dataCodewords, version, ecLevel) {
  const [, ecPerBlock, g1b, g1d, g2b, g2d] = VERSION_TABLES[ecLevel][version];
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;

  for (let i = 0; i < g1b; i++) {
    const block = dataCodewords.slice(offset, offset + g1d);
    offset += g1d;
    dataBlocks.push(block);
    ecBlocks.push(rsComputeRemainder(block, ecPerBlock));
  }
  for (let i = 0; i < g2b; i++) {
    const block = dataCodewords.slice(offset, offset + g2d);
    offset += g2d;
    dataBlocks.push(block);
    ecBlocks.push(rsComputeRemainder(block, ecPerBlock));
  }

  const result = [];
  const maxDataLen = Math.max(g1d, g2d);
  for (let i = 0; i < maxDataLen; i++) {
    for (const block of dataBlocks) {
      if (i < block.length) result.push(block[i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const ec of ecBlocks) result.push(ec[i]);
  }
  return new Uint8Array(result);
}

export function computeFormatBits(ecLevel, maskPattern) {
  const ecBits = EC_FORMAT_BITS[normalizeEcLevel(ecLevel)];
  const data = (ecBits << 3) | (maskPattern & 0x07);
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if (rem & (1 << (i + 10))) rem ^= 0x537 << i;
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version) {
  let rem = version << 12;
  for (let i = 5; i >= 0; i--) {
    if (rem & (1 << (i + 12))) rem ^= 0x1f25 << i;
  }
  return (version << 12) | rem;
}

function buildBaseMatrix(version) {
  const size = 21 + 4 * (version - 1);
  const modules = Array.from({ length: size }, () => new Uint8Array(size));
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

  const setFunc = (r, c, dark) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      modules[r][c] = dark ? 1 : 0;
      isFunc[r][c] = 1;
    }
  };

  const drawFinder = (top, left) => {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const r = top + dy;
        const c = left + dx;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const dist = Math.max(Math.abs(dy - 3), Math.abs(dx - 3));
        setFunc(r, c, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  for (const cy of ALIGNMENT_CENTERS[version]) {
    for (const cx of ALIGNMENT_CENTERS[version]) {
      if (isFunc[cy][cx]) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          const dist = Math.max(Math.abs(dy), Math.abs(dx));
          setFunc(cy + dy, cx + dx, dist !== 1);
        }
      }
    }
  }

  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = size - 8; i < size; i++) {
    setFunc(8, i, false);
    setFunc(i, 8, false);
  }
  setFunc(size - 8, 8, true);

  if (version >= 7) {
    const vBits = computeVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = Boolean((vBits >>> i) & 1);
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(b, a, bit);
      setFunc(a, b, bit);
    }
  }

  return { size, modules, isFunc };
}

function writeFormatBits(modules, size, ecLevel, maskPattern) {
  const bits = computeFormatBits(ecLevel, maskPattern);
  for (let i = 0; i <= 5; i++) modules[8][i] = (bits >>> i) & 1;
  modules[8][7] = (bits >>> 6) & 1;
  modules[8][8] = (bits >>> 7) & 1;
  modules[7][8] = (bits >>> 8) & 1;
  for (let i = 9; i < 15; i++) modules[14 - i][8] = (bits >>> i) & 1;

  for (let i = 0; i < 8; i++) modules[size - 1 - i][8] = (bits >>> i) & 1;
  for (let i = 8; i < 15; i++) modules[8][size - 15 + i] = (bits >>> i) & 1;
  modules[size - 8][8] = 1;
}

function placeDataBits(modules, isFunc, size, codewords) {
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const row = upward ? size - 1 - step : step;
      for (let colOffset = 0; colOffset < 2; colOffset++) {
        const col = right - colOffset;
        if (!isFunc[row][col]) {
          let bit = 0;
          if (bitIdx < totalBits) {
            bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
            bitIdx++;
          }
          modules[row][col] = bit;
        }
      }
    }
    upward = !upward;
  }
}

const MASK_FNS = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (_, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
];

function evaluatePenalty(modules, size) {
  let penalty = 0;
  for (let r = 0; r < size; r++) {
    let runColor = modules[r][0];
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      if (modules[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c++) {
    let runColor = modules[0][c];
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      if (modules[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const color = modules[r][c];
      if (
        color === modules[r][c + 1] &&
        color === modules[r + 1][c] &&
        color === modules[r + 1][c + 1]
      ) {
        penalty += 3;
      }
    }
  }

  let darkCount = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) darkCount += modules[r][c];
  }
  const ratio = (darkCount * 100) / (size * size);
  penalty += Math.floor(Math.abs(ratio - 50) / 5) * 10;

  return penalty;
}

export function encodeQrMatrix(text, ecLevelInput = 'M') {
  if (typeof text !== 'string' || text.length === 0) {
    throw new Error('QR payload text must be a non-empty string.');
  }
  const ecLevel = normalizeEcLevel(ecLevelInput);
  const bytes = Buffer.from(text, 'utf8');
  const { version, totalDataCodewords, countBits } = selectVersion(bytes.length, ecLevel);
  const dataCW = encodeDataCodewords(bytes, totalDataCodewords, countBits);
  const finalCW = interleaveBlocks(dataCW, version, ecLevel);

  const { size, modules: baseModules, isFunc } = buildBaseMatrix(version);
  placeDataBits(baseModules, isFunc, size, finalCW);

  let bestMask = 0;
  let bestPenalty = Infinity;
  let bestModules = null;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = baseModules.map((row) => Uint8Array.from(row));
    const fn = MASK_FNS[mask];
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r][c] && fn(r, c)) candidate[r][c] ^= 1;
      }
    }
    writeFormatBits(candidate, size, ecLevel, mask);
    const penalty = evaluatePenalty(candidate, size);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMask = mask;
      bestModules = candidate;
    }
  }

  return { version, size, mask: bestMask, ecLevel, modules: bestModules };
}

function isFinderCell(r, c, size) {
  return (r < 7 && c < 7) || (r < 7 && c >= size - 7) || (r >= size - 7 && c < 7);
}

/**
 * Render a branded ISO/IEC 18004 QR code as a standalone SVG string.
 */
export function renderBrandedQrSvg(text, options = {}) {
  const badgeText = options.badgeText ? String(options.badgeText).trim().slice(0, 4).toUpperCase() : '';
  const requestedEc = normalizeEcLevel(options.ecLevel || (badgeText ? 'H' : 'M'));
  const effectiveEc = badgeText && (requestedEc === 'L' || requestedEc === 'M') ? 'H' : requestedEc;

  const margin = Math.max(1, Math.min(10, Number(options.margin ?? 4) || 4));
  const sizePx = Math.max(120, Math.min(2048, Number(options.sizePx ?? 280) || 280));
  const darkColor = isValidHexColor(options.darkColor) ? options.darkColor : '#0f172a';
  const lightColor = isValidHexColor(options.lightColor) ? options.lightColor : '#ffffff';
  const accentColor = isValidHexColor(options.accentColor) ? options.accentColor : darkColor;
  const moduleStyle = ['square', 'dots', 'rounded'].includes(options.moduleStyle) ? options.moduleStyle : 'square';
  const frameLabel = options.frameLabel ? String(options.frameLabel).trim().slice(0, 28) : '';
  const title = escapeXml(options.title || 'LinkForge Dynamic QR Code');

  const qr = encodeQrMatrix(text, effectiveEc);
  const viewW = qr.size + margin * 2;
  const labelBand = frameLabel ? Math.max(5, Math.round(qr.size * 0.22)) : 0;
  const viewH = viewW + labelBand;
  const heightPx = Math.round((sizePx * viewH) / viewW);

  // Center badge safe-clear radius (only when badgeText is set & EC is Q/H)
  const center = qr.size / 2;
  const badgeHalf = badgeText ? Math.max(2.6, qr.size * 0.12) : 0;

  const elements = [];
  if (moduleStyle === 'square') {
    const paths = [];
    for (let r = 0; r < qr.size; r++) {
      for (let c = 0; c < qr.size; c++) {
        if (!qr.modules[r][c]) continue;
        if (badgeHalf && !isFinderCell(r, c, qr.size) && Math.abs(r + 0.5 - center) < badgeHalf && Math.abs(c + 0.5 - center) < badgeHalf) {
          continue;
        }
        paths.push(`M${c + margin},${r + margin}h1v1h-1z`);
      }
    }
    elements.push(`<path d="${paths.join('')}" fill="${darkColor}"/>`);
  } else {
    const finderPaths = [];
    const shapes = [];
    for (let r = 0; r < qr.size; r++) {
      for (let c = 0; c < qr.size; c++) {
        if (!qr.modules[r][c]) continue;
        const x = c + margin;
        const y = r + margin;
        if (isFinderCell(r, c, qr.size)) {
          finderPaths.push(`M${x},${y}h1v1h-1z`);
          continue;
        }
        if (badgeHalf && Math.abs(r + 0.5 - center) < badgeHalf && Math.abs(c + 0.5 - center) < badgeHalf) {
          continue;
        }
        if (moduleStyle === 'dots') {
          shapes.push(`<circle cx="${(x + 0.5).toFixed(2)}" cy="${(y + 0.5).toFixed(2)}" r="0.43" fill="${darkColor}"/>`);
        } else {
          shapes.push(`<rect x="${(x + 0.06).toFixed(2)}" y="${(y + 0.06).toFixed(2)}" width="0.88" height="0.88" rx="0.28" fill="${darkColor}"/>`);
        }
      }
    }
    elements.push(`<path d="${finderPaths.join('')}" fill="${accentColor}"/>`);
    elements.push(shapes.join(''));
  }

  if (badgeText) {
    const bw = badgeHalf * 2;
    const bx = margin + center - badgeHalf;
    const by = margin + center - badgeHalf;
    const fontSize = Math.max(1.8, bw * 0.42).toFixed(2);
    elements.push(
      `<rect x="${bx.toFixed(2)}" y="${by.toFixed(2)}" width="${bw.toFixed(2)}" height="${bw.toFixed(2)}" rx="${(bw * 0.24).toFixed(2)}" fill="${lightColor}" stroke="${accentColor}" stroke-width="0.38"/>` +
      `<text x="${(margin + center).toFixed(2)}" y="${(margin + center + Number(fontSize) * 0.35).toFixed(2)}" text-anchor="middle" font-family="system-ui,-apple-system,sans-serif" font-weight="800" font-size="${fontSize}" fill="${accentColor}">${escapeXml(badgeText)}</text>`
    );
  }

  if (frameLabel) {
    const safeLabel = escapeXml(frameLabel);
    const pillY = viewW - 0.8;
    const pillH = labelBand - 0.6;
    const fontSize = Math.max(2.1, Math.min(3.4, (viewW * 0.82) / Math.max(8, frameLabel.length))).toFixed(2);
    elements.push(
      `<rect x="${margin}" y="${pillY.toFixed(2)}" width="${qr.size}" height="${pillH.toFixed(2)}" rx="1.4" fill="${accentColor}"/>` +
      `<text x="${(viewW / 2).toFixed(2)}" y="${(pillY + pillH * 0.68).toFixed(2)}" text-anchor="middle" font-family="system-ui,-apple-system,sans-serif" font-weight="700" font-size="${fontSize}" fill="${lightColor}">${safeLabel}</text>`
    );
  }

  const shapeAttr = moduleStyle === 'square' && !badgeText && !frameLabel ? ' shape-rendering="crispEdges"' : '';
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${viewW} ${viewH}" width="${sizePx}" height="${heightPx}"${shapeAttr} role="img" aria-label="${title}">` +
    `<title>${title}</title>` +
    `<rect width="100%" height="100%" fill="${lightColor}"/>` +
    elements.join('') +
    `</svg>`;

  const etag = `"qr-${crypto.createHash('sha256').update(svg).digest('hex').slice(0, 16)}"`;
  return {
    svg,
    etag,
    version: qr.version,
    matrixSize: qr.size,
    mask: qr.mask,
    ecLevel: qr.ecLevel
  };
}
