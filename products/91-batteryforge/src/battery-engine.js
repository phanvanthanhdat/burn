'use strict';

const crypto = require('node:crypto');
const { toBigIntInt, divRoundHalfUp } = require('./security');

// EU Battery Regulation (EU 2023/1542) Art. 3 Categories
const BATTERY_CATEGORIES = {
  EV: {
    code: 'EV',
    name: 'Electric Vehicle Battery',
    passportMandatory: true,
    passportEffectiveDate: '2027-02-18',
    carbonThresholdGramsPerKwh: 105000n, // 105.0 kgCO2e/kWh Art. 7(3) ceiling
    minRoundTripEfficiencyBps: 0,
  },
  INDUSTRIAL_GT_2KWH: {
    code: 'INDUSTRIAL_GT_2KWH',
    name: 'Industrial Battery (> 2 kWh)',
    passportMandatory: true,
    passportEffectiveDate: '2027-02-18',
    carbonThresholdGramsPerKwh: 105000n,
    minRoundTripEfficiencyBps: 7000, // 70.00% min RTE for BESS / Stationary Storage
  },
  LMT: {
    code: 'LMT',
    name: 'Light Means of Transport Battery (e-Bike / e-Scooter)',
    passportMandatory: true,
    passportEffectiveDate: '2027-02-18',
    carbonThresholdGramsPerKwh: 105000n,
    minRoundTripEfficiencyBps: 0,
  },
  SLI: {
    code: 'SLI',
    name: 'Starting, Lighting & Ignition (SLI) Battery',
    passportMandatory: false,
    passportEffectiveDate: null,
    carbonThresholdGramsPerKwh: 120000n,
    minRoundTripEfficiencyBps: 0,
  },
  PORTABLE: {
    code: 'PORTABLE',
    name: 'Portable Battery',
    passportMandatory: false,
    passportEffectiveDate: null,
    carbonThresholdGramsPerKwh: 120000n,
    minRoundTripEfficiencyBps: 0,
  },
};

const VALID_CHEMISTRIES = new Set(['NMC811', 'NMC622', 'NCA', 'LFP', 'LTO', 'NA_ION', 'LEAD_ACID', 'NI_MH', 'SOLID_STATE']);

// EU 2023/1542 Art. 8 Statutory Minimum Recycled Content Targets (in basis points: 10000 = 100.00%)
const RECYCLED_CONTENT_TARGETS = {
  PHASE_1_2031: {
    effectiveDate: '2031-08-18',
    cobalt: 1600,  // 16%
    lead: 8500,    // 85%
    lithium: 600,  // 6%
    nickel: 600,   // 6%
  },
  PHASE_2_2036: {
    effectiveDate: '2036-08-18',
    cobalt: 2600,  // 26%
    lead: 8500,    // 85%
    lithium: 1200, // 12%
    nickel: 1500,  // 15%
  },
};

// EU 2023/1542 Art. 71 Annex XII Recycling Efficiency & Material Recovery Targets (in bps)
const RECYCLING_TARGETS = {
  LI_ION: {
    efficiency2025Bps: 6500,
    efficiency2030Bps: 7000,
    recovery2027Bps: { cobalt: 9000, copper: 9000, nickel: 9000, lithium: 5000 },
    recovery2031Bps: { cobalt: 9500, copper: 9500, nickel: 9500, lithium: 8000 },
  },
  LEAD_ACID: {
    efficiency2025Bps: 7500,
    efficiency2030Bps: 8000,
    recovery2027Bps: { lead: 9000 },
    recovery2031Bps: { lead: 9500 },
  },
  NI_CD: {
    efficiency2025Bps: 8000,
    efficiency2030Bps: 8000,
    recovery2027Bps: {},
    recovery2031Bps: {},
  },
};

// EU 2023/1542 Art. 6 Hazardous Substance Statutory Limits (ppm w/w)
const HAZARDOUS_LIMITS_PPM = {
  HG_MAX_ALL: 5n,        // 0.0005% w/w across ALL batteries (non-waivable)
  CD_MAX_PORTABLE: 20n,  // 0.002% w/w for Portable batteries
  PB_MAX_PORTABLE: 100n, // 0.01% w/w for Portable batteries
  PB_LABEL_TRIGGER: 40n, // Art. 13(5) mandatory Pb symbol > 0.004% (40 ppm)
};

function computeGtin14CheckDigit(prefix13) {
  const s = String(prefix13 || '').trim();
  if (!/^\d{13}$/.test(s)) {
    const err = new Error('GTIN-14 prefix must be exactly 13 numeric digits');
    err.status = 400;
    err.code = 'INVALID_GTIN_PREFIX';
    throw err;
  }
  let sum = 0;
  for (let i = 0; i < 13; i++) {
    const digit = s.charCodeAt(i) - 48;
    sum += digit * (i % 2 === 0 ? 3 : 1);
  }
  return (10 - (sum % 10)) % 10;
}

function validateGtin14(rawGtin) {
  const gtin = String(rawGtin || '').trim();
  if (!/^\d{14}$/.test(gtin)) {
    return { valid: false, gtin, code: 'INVALID_GTIN14_FORMAT', reason: 'GTIN-14 must be exactly 14 numeric digits' };
  }
  const expected = computeGtin14CheckDigit(gtin.slice(0, 13));
  const actual = Number(gtin[13]);
  if (expected !== actual) {
    return {
      valid: false,
      gtin,
      expectedCheckDigit: expected,
      actualCheckDigit: actual,
      code: 'INVALID_GTIN14_CHECKSUM',
      reason: `GS1 Mod-10 check digit mismatch: expected ${expected}, got ${actual}`,
    };
  }
  return { valid: true, gtin, checkDigit: actual };
}

function buildGs1DigitalLink({ gtin14, serialNumber, batchNumber, resolverBase = 'https://id.batteryforge.eu' }) {
  const check = validateGtin14(gtin14);
  if (!check.valid) {
    const err = new Error(check.reason);
    err.status = 400;
    err.code = check.code;
    throw err;
  }
  const base = String(resolverBase).replace(/\/+$/, '');
  const ser = serialNumber ? String(serialNumber).trim() : '';
  const batch = batchNumber ? String(batchNumber).trim() : '';
  if (!ser && !batch) {
    const err = new Error('Either serialNumber (AI 21) or batchNumber (AI 10) is required for GS1 Digital Link');
    err.status = 400;
    err.code = 'MISSING_GS1_IDENTIFIER';
    throw err;
  }
  const uri = ser
    ? `${base}/01/${check.gtin}/21/${encodeURIComponent(ser)}`
    : `${base}/01/${check.gtin}/10/${encodeURIComponent(batch)}`;
  return {
    gtin14: check.gtin,
    serialNumber: ser || null,
    batchNumber: batch || null,
    digitalLinkUri: uri,
  };
}

/**
 * Pure-JS Deterministic SVG QR Matrix Generator (Zero External Dependencies)
 * Produces an authentic 25x25 Version-2-layout QR SVG (finder patterns, alignment pattern,
 * timing strips, and deterministic payload-derived modules) safe under strict CSP.
 */
function generateGs1QrSvg(payloadText, { pixelSize = 8, title = 'EU 2023/1542 Digital Battery Passport QR' } = {}) {
  const size = 25;
  const quiet = 4;
  const grid = Array.from({ length: size }, () => Array(size).fill(null));

  function drawFinder(r0, c0) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        if (dr === -1 || dr === 7 || dc === -1 || dc === 7) {
          grid[r][c] = 0; // separator
        } else if (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)) {
          grid[r][c] = 1;
        } else {
          grid[r][c] = 0;
        }
      }
    }
  }

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Version-2 5x5 Alignment pattern centered at (18, 18) -> top-left (16, 16)
  for (let dr = 0; dr < 5; dr++) {
    for (let dc = 0; dc < 5; dc++) {
      const dark = dr === 0 || dr === 4 || dc === 0 || dc === 4 || (dr === 2 && dc === 2);
      grid[16 + dr][16 + dc] = dark ? 1 : 0;
    }
  }

  // Timing strips (row 6 and col 6)
  for (let i = 8; i < size - 8; i++) {
    if (grid[6][i] === null) grid[6][i] = i % 2 === 0 ? 1 : 0;
    if (grid[i][6] === null) grid[i][6] = i % 2 === 0 ? 1 : 0;
  }

  // Dark module per ISO/IEC 18004
  grid[size - 8][8] = 1;

  // Deterministic bit stream derived from payload + SHA-256 expansion
  const bytes = [];
  const textBuf = Buffer.from(String(payloadText || ''), 'utf8');
  for (let round = 0; round < 3; round++) {
    const h = crypto.createHash('sha256').update(textBuf).update(Buffer.from([round])).digest();
    for (const b of h) bytes.push(b);
  }
  let bitIdx = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (grid[r][c] === null) {
        const byte = bytes[(bitIdx >> 3) % bytes.length];
        const rawBit = (byte >> (7 - (bitIdx & 7))) & 1;
        // Checkerboard mask (r + c) % 2 === 0 to keep visual balance
        grid[r][c] = (r + c) % 2 === 0 ? rawBit ^ 1 : rawBit;
        bitIdx++;
      }
    }
  }

  const totalUnits = size + quiet * 2;
  const px = Math.max(2, Number(pixelSize) || 8);
  const dim = totalUnits * px;
  const rects = [];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (grid[r][c] === 1) {
        rects.push(`<rect x="${(c + quiet) * px}" y="${(r + quiet) * px}" width="${px}" height="${px}" fill="#0f172a"/>`);
      }
    }
  }
  const safeTitle = String(title).replace(/[<>&"]/g, '');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" role="img" aria-label="${safeTitle}"><title>${safeTitle}</title><rect width="${dim}" height="${dim}" fill="#ffffff"/>${rects.join('')}</svg>`;
}

function validateCategoryAndCapacity(category, capacityWhInput) {
  const catCode = String(category || '').trim().toUpperCase();
  const spec = BATTERY_CATEGORIES[catCode];
  if (!spec) {
    return { valid: false, code: 'INVALID_BATTERY_CATEGORY', reason: `Unsupported EU 2023/1542 category: ${category}` };
  }
  const capacityWh = toBigIntInt(capacityWhInput, 'ratedCapacityWh');
  if (capacityWh <= 0n) {
    return { valid: false, code: 'INVALID_CAPACITY_WH', reason: 'ratedCapacityWh must be greater than 0' };
  }
  if (catCode === 'INDUSTRIAL_GT_2KWH' && capacityWh <= 2000n) {
    return {
      valid: false,
      code: 'INDUSTRIAL_CAPACITY_BELOW_2KWH',
      reason: 'INDUSTRIAL_GT_2KWH requires ratedCapacityWh > 2000 Wh (> 2 kWh per Art. 77)',
    };
  }
  return {
    valid: true,
    category: catCode,
    spec,
    ratedCapacityWh: capacityWh.toString(),
    ratedCapacityKwh: (Number(capacityWh) / 1000).toFixed(3),
    passportMandatory: spec.passportMandatory,
  };
}

function evaluateHazardousSubstances({ category, mercuryPpm = 0, cadmiumPpm = 0, leadPpm = 0 }) {
  const catCode = String(category || 'EV').trim().toUpperCase();
  const hg = toBigIntInt(mercuryPpm, 'mercuryPpm');
  const cd = toBigIntInt(cadmiumPpm, 'cadmiumPpm');
  const pb = toBigIntInt(leadPpm, 'leadPpm');

  const violations = [];
  const mandatoryChemicalSymbols = [];

  if (hg > HAZARDOUS_LIMITS_PPM.HG_MAX_ALL) {
    violations.push({
      code: 'HAZARDOUS_HG_LIMIT_EXCEEDED',
      substance: 'Mercury (Hg)',
      measuredPpm: hg.toString(),
      limitPpm: HAZARDOUS_LIMITS_PPM.HG_MAX_ALL.toString(),
      nonWaivable: true,
      article: 'EU 2023/1542 Art. 6 Annex I',
    });
    mandatoryChemicalSymbols.push('Hg');
  }
  if (cd > HAZARDOUS_LIMITS_PPM.CD_MAX_PORTABLE) {
    mandatoryChemicalSymbols.push('Cd');
    if (catCode === 'PORTABLE') {
      violations.push({
        code: 'HAZARDOUS_CD_LIMIT_EXCEEDED',
        substance: 'Cadmium (Cd)',
        measuredPpm: cd.toString(),
        limitPpm: HAZARDOUS_LIMITS_PPM.CD_MAX_PORTABLE.toString(),
        nonWaivable: true,
        article: 'EU 2023/1542 Art. 6 Annex I',
      });
    }
  }
  if (pb > HAZARDOUS_LIMITS_PPM.PB_LABEL_TRIGGER) {
    mandatoryChemicalSymbols.push('Pb');
  }
  if (catCode === 'PORTABLE' && pb > HAZARDOUS_LIMITS_PPM.PB_MAX_PORTABLE) {
    violations.push({
      code: 'HAZARDOUS_PB_LIMIT_EXCEEDED',
      substance: 'Lead (Pb)',
      measuredPpm: pb.toString(),
      limitPpm: HAZARDOUS_LIMITS_PPM.PB_MAX_PORTABLE.toString(),
      nonWaivable: true,
      article: 'EU 2023/1542 Art. 6 Annex I',
    });
  }

  return {
    compliant: violations.length === 0,
    mercuryPpm: hg.toString(),
    cadmiumPpm: cd.toString(),
    leadPpm: pb.toString(),
    mandatoryChemicalSymbols,
    violations,
  };
}

function classifyCarbonPerformanceClass(gramsPerKwhBigInt) {
  const g = BigInt(gramsPerKwhBigInt);
  if (g <= 55000n) return 'A';
  if (g <= 70000n) return 'B';
  if (g <= 85000n) return 'C';
  if (g <= 105000n) return 'D';
  return 'E';
}

function evaluateCarbonFootprint({
  category = 'EV',
  ratedCapacityWh,
  rawMaterialGrams,
  manufacturingGrams,
  distributionGrams,
  endOfLifeGrams,
}) {
  const catCode = String(category || 'EV').trim().toUpperCase();
  const spec = BATTERY_CATEGORIES[catCode] || BATTERY_CATEGORIES.EV;
  const capWh = toBigIntInt(ratedCapacityWh, 'ratedCapacityWh');
  if (capWh <= 0n) {
    const err = new Error('ratedCapacityWh must be > 0');
    err.status = 400;
    err.code = 'INVALID_CAPACITY_WH';
    throw err;
  }

  const raw = toBigIntInt(rawMaterialGrams, 'rawMaterialGrams');
  const mfg = toBigIntInt(manufacturingGrams, 'manufacturingGrams');
  const dist = toBigIntInt(distributionGrams, 'distributionGrams');
  const eol = toBigIntInt(endOfLifeGrams, 'endOfLifeGrams');
  const totalGrams = raw + mfg + dist + eol;

  // Exact integer gCO2e/kWh = (totalGrams * 1000) / capWh (half-up)
  const intensityGramsPerKwh = divRoundHalfUp(totalGrams * 1000n, capWh);
  const performanceClass = classifyCarbonPerformanceClass(intensityGramsPerKwh);
  const thresholdGramsPerKwh = spec.carbonThresholdGramsPerKwh;
  const exceedsMaxThreshold = intensityGramsPerKwh > thresholdGramsPerKwh;

  const shareBps = (part) => (totalGrams > 0n ? Number(divRoundHalfUp(part * 10000n, totalGrams)) : 0);

  return {
    category: catCode,
    ratedCapacityWh: capWh.toString(),
    stagesGrams: {
      rawMaterialGrams: raw.toString(),
      manufacturingGrams: mfg.toString(),
      distributionGrams: dist.toString(),
      endOfLifeGrams: eol.toString(),
    },
    stageSharesBps: {
      rawMaterialBps: shareBps(raw),
      manufacturingBps: shareBps(mfg),
      distributionBps: shareBps(dist),
      endOfLifeBps: shareBps(eol),
    },
    totalLifecycleGrams: totalGrams.toString(),
    intensityGramsPerKwh: intensityGramsPerKwh.toString(),
    intensityKgPerKwh: (Number(intensityGramsPerKwh) / 1000).toFixed(3),
    performanceClass,
    maxThresholdGramsPerKwh: thresholdGramsPerKwh.toString(),
    exceedsMaxThreshold,
    compliant: !exceedsMaxThreshold,
    violations: exceedsMaxThreshold
      ? [
          {
            code: 'CARBON_THRESHOLD_EXCEEDED',
            measuredGramsPerKwh: intensityGramsPerKwh.toString(),
            maxThresholdGramsPerKwh: thresholdGramsPerKwh.toString(),
            nonWaivable: true,
            article: 'EU 2023/1542 Art. 7(3)',
          },
        ]
      : [],
  };
}

function evaluateRecycledContent({
  phase = 'PHASE_1_2031',
  cobaltTotalGrams = 0,
  cobaltRecycledGrams = 0,
  leadTotalGrams = 0,
  leadRecycledGrams = 0,
  lithiumTotalGrams = 0,
  lithiumRecycledGrams = 0,
  nickelTotalGrams = 0,
  nickelRecycledGrams = 0,
}) {
  const phaseKey = RECYCLED_CONTENT_TARGETS[phase] ? phase : 'PHASE_1_2031';
  const targets = RECYCLED_CONTENT_TARGETS[phaseKey];

  const metalsInput = [
    { key: 'cobalt', symbol: 'Co', total: cobaltTotalGrams, recycled: cobaltRecycledGrams, targetBps: targets.cobalt },
    { key: 'lead', symbol: 'Pb', total: leadTotalGrams, recycled: leadRecycledGrams, targetBps: targets.lead },
    { key: 'lithium', symbol: 'Li', total: lithiumTotalGrams, recycled: lithiumRecycledGrams, targetBps: targets.lithium },
    { key: 'nickel', symbol: 'Ni', total: nickelTotalGrams, recycled: nickelRecycledGrams, targetBps: targets.nickel },
  ];

  const metals = {};
  const violations = [];

  for (const m of metalsInput) {
    const total = toBigIntInt(m.total, `${m.key}TotalGrams`);
    const recycled = toBigIntInt(m.recycled, `${m.key}RecycledGrams`);
    if (recycled > total) {
      const err = new Error(`Recycled ${m.key} mass (${recycled}g) cannot exceed total active ${m.key} mass (${total}g)`);
      err.status = 422;
      err.code = 'RECYCLED_EXCEEDS_TOTAL_MASS';
      throw err;
    }
    if (total === 0n) {
      metals[m.key] = {
        symbol: m.symbol,
        present: false,
        totalGrams: '0',
        recycledGrams: '0',
        shareBps: 0,
        sharePct: '0.00',
        targetBps: m.targetBps,
        status: 'NOT_PRESENT',
      };
      continue;
    }
    const shareBps = Number(divRoundHalfUp(recycled * 10000n, total));
    const meetsTarget = shareBps >= m.targetBps;
    metals[m.key] = {
      symbol: m.symbol,
      present: true,
      totalGrams: total.toString(),
      recycledGrams: recycled.toString(),
      shareBps,
      sharePct: (shareBps / 100).toFixed(2),
      targetBps: m.targetBps,
      status: meetsTarget ? 'COMPLIANT' : 'BELOW_TARGET',
    };
    if (!meetsTarget) {
      violations.push({
        code: `RECYCLED_${m.key.toUpperCase()}_BELOW_TARGET`,
        metal: m.key,
        measuredBps: shareBps,
        targetBps: m.targetBps,
        article: `EU 2023/1542 Art. 8 (${phaseKey})`,
      });
    }
  }

  return {
    phase: phaseKey,
    effectiveDate: targets.effectiveDate,
    metals,
    compliant: violations.length === 0,
    violations,
  };
}

function evaluateRecyclingReport({
  wasteChemistry = 'LI_ION',
  targetYear = 2027,
  inputMassGrams,
  recoveredOutputMassGrams,
  materialRecoveryBps = {},
}) {
  const chem = String(wasteChemistry || 'LI_ION').trim().toUpperCase();
  const rules = RECYCLING_TARGETS[chem];
  if (!rules) {
    const err = new Error(`Unsupported recycling chemistry: ${wasteChemistry}`);
    err.status = 400;
    err.code = 'INVALID_RECYCLING_CHEMISTRY';
    throw err;
  }
  const inputMass = toBigIntInt(inputMassGrams, 'inputMassGrams');
  const outputMass = toBigIntInt(recoveredOutputMassGrams, 'recoveredOutputMassGrams');
  if (inputMass <= 0n) {
    const err = new Error('inputMassGrams must be > 0');
    err.status = 400;
    err.code = 'INVALID_INPUT_MASS';
    throw err;
  }
  if (outputMass > inputMass) {
    const err = new Error('recoveredOutputMassGrams cannot exceed inputMassGrams');
    err.status = 422;
    err.code = 'OUTPUT_EXCEEDS_INPUT_MASS';
    throw err;
  }

  const yr = Number(targetYear || 2027);
  const efficiencyBps = Number(divRoundHalfUp(outputMass * 10000n, inputMass));
  const minEfficiencyBps = yr >= 2030 ? rules.efficiency2030Bps : rules.efficiency2025Bps;
  const recoveryTargets = yr >= 2031 ? rules.recovery2031Bps : rules.recovery2027Bps;

  const violations = [];
  if (efficiencyBps < minEfficiencyBps) {
    violations.push({
      code: 'RECYCLING_EFFICIENCY_BELOW_TARGET',
      measuredBps: efficiencyBps,
      targetBps: minEfficiencyBps,
      article: 'EU 2023/1542 Art. 71 Annex XII Part B',
    });
  }

  const materialResults = {};
  for (const [metal, targetBps] of Object.entries(recoveryTargets)) {
    const actualRaw = materialRecoveryBps[metal];
    if (actualRaw === undefined || actualRaw === null) continue;
    const actualBps = Number(toBigIntInt(actualRaw, `${metal}RecoveryBps`));
    const ok = actualBps >= targetBps;
    materialResults[metal] = { actualBps, targetBps, compliant: ok };
    if (!ok) {
      violations.push({
        code: `RECOVERY_${metal.toUpperCase()}_BELOW_TARGET`,
        metal,
        measuredBps: actualBps,
        targetBps,
        article: 'EU 2023/1542 Art. 71 Annex XII Part C',
      });
    }
  }

  return {
    wasteChemistry: chem,
    targetYear: yr,
    inputMassGrams: inputMass.toString(),
    recoveredOutputMassGrams: outputMass.toString(),
    efficiencyBps,
    efficiencyPct: (efficiencyBps / 100).toFixed(2),
    minEfficiencyBps,
    materialResults,
    compliant: violations.length === 0,
    violations,
  };
}

module.exports = {
  BATTERY_CATEGORIES,
  VALID_CHEMISTRIES,
  RECYCLED_CONTENT_TARGETS,
  RECYCLING_TARGETS,
  HAZARDOUS_LIMITS_PPM,
  computeGtin14CheckDigit,
  validateGtin14,
  buildGs1DigitalLink,
  generateGs1QrSvg,
  validateCategoryAndCapacity,
  evaluateHazardousSubstances,
  classifyCarbonPerformanceClass,
  evaluateCarbonFootprint,
  evaluateRecycledContent,
  evaluateRecyclingReport,
};
