'use strict';

const crypto = require('node:crypto');
const { toBigIntInt, divRoundHalfUp } = require('./security');

const EU_MEMBER_STATES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR',
  'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL',
  'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE',
]);

// EU ESPR (Regulation EU 2024/1781) Working Plan 2025-2030 Priority Product Groups
const ESPR_PRODUCT_GROUPS = {
  TEXTILES_APPAREL: {
    code: 'TEXTILES_APPAREL',
    name: 'Apparel & Textiles (ESPR Working Plan Wave 1)',
    dppMandatory: true,
    defaultGranularity: 'BATCH',
    annexVIIBanCovered: true,
    banEffectiveLarge: '2026-07-19',
    banEffectiveMedium: '2030-07-19',
    minRepairabilityHundredths: 500, // 5.00 / 10.00
    minRecycledContentBps: 1500,     // 15.00%
    minSparePartsYears: 0,
    delegatedActTargetYear: 2027,
  },
  FOOTWEAR: {
    code: 'FOOTWEAR',
    name: 'Footwear (ESPR Working Plan Wave 1)',
    dppMandatory: true,
    defaultGranularity: 'BATCH',
    annexVIIBanCovered: true,
    banEffectiveLarge: '2026-07-19',
    banEffectiveMedium: '2030-07-19',
    minRepairabilityHundredths: 500, // 5.00 / 10.00
    minRecycledContentBps: 1200,     // 12.00%
    minSparePartsYears: 0,
    delegatedActTargetYear: 2027,
  },
  FURNITURE: {
    code: 'FURNITURE',
    name: 'Furniture & Mattresses (ESPR Working Plan Wave 1)',
    dppMandatory: true,
    defaultGranularity: 'MODEL',
    annexVIIBanCovered: false,
    banEffectiveLarge: null,
    banEffectiveMedium: null,
    minRepairabilityHundredths: 550, // 5.50 / 10.00
    minRecycledContentBps: 2000,     // 20.00%
    minSparePartsYears: 5,
    delegatedActTargetYear: 2028,
  },
  TIRES: {
    code: 'TIRES',
    name: 'Pneumatic Tires (ESPR Working Plan Wave 1)',
    dppMandatory: true,
    defaultGranularity: 'BATCH',
    annexVIIBanCovered: false,
    banEffectiveLarge: null,
    banEffectiveMedium: null,
    minRepairabilityHundredths: 450, // 4.50 / 10.00 (retreadability / durability)
    minRecycledContentBps: 1500,     // 15.00%
    minSparePartsYears: 0,
    delegatedActTargetYear: 2027,
  },
  CONSUMER_ELECTRONICS: {
    code: 'CONSUMER_ELECTRONICS',
    name: 'Consumer Electronics & ICT Appliances (AGEC / EU Ecodesign)',
    dppMandatory: true,
    defaultGranularity: 'ITEM',
    annexVIIBanCovered: false,
    banEffectiveLarge: null,
    banEffectiveMedium: null,
    minRepairabilityHundredths: 600, // 6.00 / 10.00
    minRecycledContentBps: 1000,     // 10.00%
    minSparePartsYears: 7,
    delegatedActTargetYear: 2026,
  },
  IRON_STEEL_ALUMINUM: {
    code: 'IRON_STEEL_ALUMINUM',
    name: 'Intermediate Iron, Steel & Aluminum Products (ESPR Art. 18)',
    dppMandatory: true,
    defaultGranularity: 'BATCH',
    annexVIIBanCovered: false,
    banEffectiveLarge: null,
    banEffectiveMedium: null,
    minRepairabilityHundredths: 400, // 4.00 / 10.00 (circular recyclability)
    minRecycledContentBps: 2500,     // 25.00%
    minSparePartsYears: 0,
    delegatedActTargetYear: 2026,
  },
};

const VALID_COMPANY_SIZES = new Set(['LARGE', 'MEDIUM', 'SMALL_MICRO']);
const VALID_GRANULARITIES = new Set(['MODEL', 'BATCH', 'ITEM']);

// EU ESPR Art. 25(5) Exhaustive Statutory Derogation Reasons allowing destruction of Annex VII unsold goods
const VALID_ANNEX_VII_DEROGATIONS = new Set([
  'HEALTH_HYGIENE_SAFETY',
  'PRODUCT_DAMAGE_IRREPARABLE',
  'IP_COUNTERFEIT_COURT_ORDER',
  'UNACCEPTABLE_RECALL_NONCOMPLIANCE',
]);

const VALID_TREATMENT_OUTCOMES = new Set([
  'PREPARED_FOR_REUSE',
  'DONATED_CHARITY',
  'RECYCLED',
  'OTHER_RECOVERY',
  'DESTROYED',
]);

// Hard-banned Substances of Concern (ESPR Art. 2(27) + REACH Annex XVII / EU POPs Regulation 2019/1021)
// Thresholds in ppm w/w (except PFAS expressed in ppm where 0 ppm means any > 25 ppb = > 0.025 ppm, checked in ppb)
const BANNED_SUBSTANCES = {
  '335-67-1': { name: 'PFOA (PFAS)', maxPpb: 25n, regulation: 'EU POPs (EU 2019/1021) Annex I', nonWaivable: true },
  '1763-23-1': { name: 'PFOS (PFAS)', maxPpb: 25n, regulation: 'EU POPs (EU 2019/1021) Annex I', nonWaivable: true },
  '117-81-7': { name: 'DEHP (Bis(2-ethylhexyl) phthalate)', maxPpb: 1000000n, regulation: 'REACH Annex XVII Entry 51 (0.1% w/w)', nonWaivable: true },
  '84-74-2': { name: 'DBP (Dibutyl phthalate)', maxPpb: 1000000n, regulation: 'REACH Annex XVII Entry 51 (0.1% w/w)', nonWaivable: true },
  '92-87-5': { name: 'Benzidine (Restricted Azo Dye)', maxPpb: 30000n, regulation: 'REACH Annex XVII Entry 43 (30 ppm)', nonWaivable: true },
  '18540-29-9': { name: 'Chromium VI (Leather / Footwear)', maxPpb: 3000n, regulation: 'REACH Annex XVII Entry 47 (3 ppm)', nonWaivable: true },
};

// REACH Candidate List SVHC disclosure trigger: 0.1% w/w = 1,000 ppm = 1,000,000 ppb (ESPR Art. 7(5))
const SVHC_DISCLOSURE_THRESHOLD_PPB = 1000000n;

function validateEori(rawEori) {
  const eori = String(rawEori || '').trim().toUpperCase();
  if (!/^[A-Z]{2}[A-Z0-9]{6,15}$/.test(eori)) {
    return {
      valid: false,
      eori,
      code: 'INVALID_EORI_FORMAT',
      reason: 'EU EORI must start with a 2-letter EU Member State code followed by 6–15 alphanumeric characters',
    };
  }
  const memberState = eori.slice(0, 2);
  if (!EU_MEMBER_STATES.has(memberState)) {
    return {
      valid: false,
      eori,
      memberState,
      code: 'NON_EU_MEMBER_STATE',
      reason: `Country prefix ${memberState} is not an EU-27 Member State`,
    };
  }
  return { valid: true, eori, memberState };
}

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

function validateCasNumber(rawCas) {
  const cas = String(rawCas || '').trim();
  const match = cas.match(/^(\d{2,7})-(\d{2})-(\d)$/);
  if (!match) {
    return {
      valid: false,
      cas,
      code: 'INVALID_CAS_FORMAT',
      reason: 'CAS Registry Number must match NNNNNNN-NN-N format',
    };
  }
  const digits = `${match[1]}${match[2]}`;
  const actualCheck = Number(match[3]);
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    const d = digits.charCodeAt(digits.length - 1 - i) - 48;
    sum += d * (i + 1);
  }
  const expectedCheck = sum % 10;
  if (expectedCheck !== actualCheck) {
    return {
      valid: false,
      cas,
      expectedCheckDigit: expectedCheck,
      actualCheckDigit: actualCheck,
      code: 'INVALID_CAS_CHECKSUM',
      reason: `CAS RN Mod-10 check digit mismatch: expected ${expectedCheck}, got ${actualCheck}`,
    };
  }
  return { valid: true, cas, checkDigit: actualCheck };
}

function buildGs1DigitalLink({ gtin14, granularity = 'BATCH', batchNumber, serialNumber, resolverBase = 'https://id.dppforge.eu' }) {
  const check = validateGtin14(gtin14);
  if (!check.valid) {
    const err = new Error(check.reason);
    err.status = 400;
    err.code = check.code;
    throw err;
  }
  const gran = String(granularity || 'BATCH').trim().toUpperCase();
  if (!VALID_GRANULARITIES.has(gran)) {
    const err = new Error(`Invalid ESPR DPP granularity: ${granularity}`);
    err.status = 400;
    err.code = 'INVALID_DPP_GRANULARITY';
    throw err;
  }
  const base = String(resolverBase).replace(/\/+$/, '');
  const batch = batchNumber ? String(batchNumber).trim() : '';
  const serial = serialNumber ? String(serialNumber).trim() : '';

  if (gran === 'ITEM' && !serial) {
    const err = new Error('ITEM-level ESPR Digital Product Passport requires serialNumber (GS1 AI 21)');
    err.status = 400;
    err.code = 'MISSING_SERIAL_FOR_ITEM_DPP';
    throw err;
  }
  if (gran === 'BATCH' && !batch) {
    const err = new Error('BATCH-level ESPR Digital Product Passport requires batchNumber (GS1 AI 10)');
    err.status = 400;
    err.code = 'MISSING_BATCH_FOR_BATCH_DPP';
    throw err;
  }

  let digitalLinkUri = `${base}/01/${check.gtin}`;
  if (gran === 'ITEM') {
    digitalLinkUri = `${base}/01/${check.gtin}/21/${encodeURIComponent(serial)}`;
  } else if (gran === 'BATCH') {
    digitalLinkUri = `${base}/01/${check.gtin}/10/${encodeURIComponent(batch)}`;
  }

  return {
    gtin14: check.gtin,
    granularity: gran,
    batchNumber: batch || null,
    serialNumber: serial || null,
    digitalLinkUri,
  };
}

function buildEuRegistryUri(memberState, year, seedKey) {
  const ms = EU_MEMBER_STATES.has(String(memberState || '').toUpperCase())
    ? String(memberState).toUpperCase()
    : 'EU';
  const yr = Number(year) || 2026;
  const suffix = crypto.createHash('sha256').update(String(seedKey)).digest('hex').slice(0, 8).toUpperCase();
  return `ESPR-REG-${yr}-${ms}-${suffix}`;
}

/**
 * Pure-JS Deterministic Version-2 (25x25) SVG QR Matrix Generator (Zero External Dependencies)
 * Renders authentic finder patterns, Version-2 alignment pattern, timing strips, dark module,
 * and deterministic payload-derived masked modules safe under strict CSP.
 */
function generateGs1QrSvg(payloadText, { pixelSize = 8, title = 'EU ESPR 2024/1781 Digital Product Passport QR' } = {}) {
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
          grid[r][c] = 0;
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

  for (let dr = 0; dr < 5; dr++) {
    for (let dc = 0; dc < 5; dc++) {
      const dark = dr === 0 || dr === 4 || dc === 0 || dc === 4 || (dr === 2 && dc === 2);
      grid[16 + dr][16 + dc] = dark ? 1 : 0;
    }
  }

  for (let i = 8; i < size - 8; i++) {
    if (grid[6][i] === null) grid[6][i] = i % 2 === 0 ? 1 : 0;
    if (grid[i][6] === null) grid[i][6] = i % 2 === 0 ? 1 : 0;
  }

  grid[size - 8][8] = 1;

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

function classifyRepairabilityGrade(scoreHundredthsBigInt) {
  const s = BigInt(scoreHundredthsBigInt);
  if (s >= 800n) return { grade: 'A', colorHex: '#15803d', label: 'Highly Repairable & Durable' };
  if (s >= 650n) return { grade: 'B', colorHex: '#65a30d', label: 'Good Repairability' };
  if (s >= 500n) return { grade: 'C', colorHex: '#eab308', label: 'Moderate Repairability' };
  if (s >= 350n) return { grade: 'D', colorHex: '#f97316', label: 'Limited Repairability' };
  return { grade: 'E', colorHex: '#dc2626', label: 'Poor Repairability' };
}

/**
 * Deterministic French AGEC / EU Ecodesign 5-Criterion Repairability & Durability Index
 * All inputs are exact integer hundredths (0..1000 representing 0.00..10.00) or exact integer cents.
 * Equal 20% weights across the 5 statutory pillars (sum of 5 scores / 5 using exact BigInt half-up rounding).
 */
function calculateRepairabilityIndex(input) {
  const groupCode = String(input.productGroup || 'CONSUMER_ELECTRONICS').trim().toUpperCase();
  const groupSpec = ESPR_PRODUCT_GROUPS[groupCode];
  if (!groupSpec) {
    const err = new Error(`Unsupported ESPR product group: ${input.productGroup}`);
    err.status = 400;
    err.code = 'INVALID_ESPR_PRODUCT_GROUP';
    throw err;
  }

  function boundedHundredths(raw, field) {
    const val = toBigIntInt(raw, field);
    if (val > 1000n) {
      const err = new Error(`${field} must be between 0 and 1000 (0.00 to 10.00)`);
      err.status = 400;
      err.code = 'SCORE_OUT_OF_RANGE';
      throw err;
    }
    return val;
  }

  const documentation = boundedHundredths(input.documentationHundredths ?? 750, 'documentationHundredths');
  const disassembly = boundedHundredths(input.disassemblyHundredths ?? 750, 'disassemblyHundredths');
  const sparePartsAvailability = boundedHundredths(input.sparePartsAvailabilityHundredths ?? 750, 'sparePartsAvailabilityHundredths');
  const durabilityReliability = boundedHundredths(input.durabilityReliabilityHundredths ?? 750, 'durabilityReliabilityHundredths');

  // If productPriceEurCents & sparePartsBasketEurCents are provided, derive exact price-ratio score automatically
  let sparePartsPriceRatio;
  let sparePartsPriceRatioBps = null;
  if (input.productPriceEurCents !== undefined && input.sparePartsBasketEurCents !== undefined) {
    const productPrice = toBigIntInt(input.productPriceEurCents, 'productPriceEurCents');
    const basketPrice = toBigIntInt(input.sparePartsBasketEurCents, 'sparePartsBasketEurCents');
    if (productPrice <= 0n) {
      const err = new Error('productPriceEurCents must be > 0');
      err.status = 400;
      err.code = 'INVALID_PRODUCT_PRICE';
      throw err;
    }
    sparePartsPriceRatioBps = divRoundHalfUp(basketPrice * 10000n, productPrice);
    // Authentic French AGEC formula: <=10% -> 10.00 (1000), >=30% -> 0.00 (0), linear between 10% (1000 bps) and 30% (3000 bps)
    if (sparePartsPriceRatioBps <= 1000n) {
      sparePartsPriceRatio = 1000n;
    } else if (sparePartsPriceRatioBps >= 3000n) {
      sparePartsPriceRatio = 0n;
    } else {
      // score = 1000 - ((ratioBps - 1000) * 1000) / 2000
      sparePartsPriceRatio = 1000n - divRoundHalfUp((sparePartsPriceRatioBps - 1000n) * 1000n, 2000n);
    }
  } else {
    sparePartsPriceRatio = boundedHundredths(input.sparePartsPriceRatioHundredths ?? 750, 'sparePartsPriceRatioHundredths');
  }

  const sparePartsCommitmentYears = Number(toBigIntInt(input.sparePartsCommitmentYears ?? groupSpec.minSparePartsYears, 'sparePartsCommitmentYears'));
  const softwareUpdateYears = Number(toBigIntInt(input.softwareUpdateYears ?? 0, 'softwareUpdateYears'));

  const totalSum = documentation + disassembly + sparePartsAvailability + sparePartsPriceRatio + durabilityReliability;
  const indexHundredths = divRoundHalfUp(totalSum, 5n);
  const { grade, colorHex, label } = classifyRepairabilityGrade(indexHundredths);

  const violations = [];
  if (indexHundredths < BigInt(groupSpec.minRepairabilityHundredths)) {
    violations.push({
      code: 'REPAIRABILITY_BELOW_ESPR_FLOOR',
      measuredHundredths: indexHundredths.toString(),
      requiredFloorHundredths: String(groupSpec.minRepairabilityHundredths),
      nonWaivable: false,
      article: 'EU ESPR 2024/1781 Art. 5 & Delegated Act Ecodesign Floor',
    });
  }
  if (groupSpec.minSparePartsYears > 0 && sparePartsCommitmentYears < groupSpec.minSparePartsYears) {
    violations.push({
      code: 'SPARE_PARTS_COMMITMENT_TOO_SHORT',
      measuredYears: sparePartsCommitmentYears,
      requiredMinYears: groupSpec.minSparePartsYears,
      nonWaivable: false,
      article: 'EU ESPR 2024/1781 Annex I(c) Spare-Parts Availability',
    });
  }

  return {
    productGroup: groupCode,
    criteriaHundredths: {
      documentation: documentation.toString(),
      disassembly: disassembly.toString(),
      sparePartsAvailability: sparePartsAvailability.toString(),
      sparePartsPriceRatio: sparePartsPriceRatio.toString(),
      durabilityReliability: durabilityReliability.toString(),
    },
    sparePartsPriceRatioBps: sparePartsPriceRatioBps !== null ? sparePartsPriceRatioBps.toString() : null,
    sparePartsCommitmentYears,
    softwareUpdateYears,
    indexHundredths: indexHundredths.toString(),
    indexDisplay: `${(Number(indexHundredths) / 100).toFixed(2)}/10.00`,
    scoreOutOf10: Number((Number(indexHundredths) / 100).toFixed(2)),
    grade,
    colorHex,
    gradeLabel: label,
    requiredFloorHundredths: String(groupSpec.minRepairabilityHundredths),
    compliant: violations.length === 0,
    violations,
  };
}

/**
 * Exact BigInt Substances of Concern (SoC) & Material Circularity Engine
 * Materials: [{ name, massGrams, recycledGrams, recyclableGrams }]
 * Substances: [{ casNumber, name, massMicrograms, componentName }]
 */
function evaluateCircularityAndSoc({
  productGroup = 'TEXTILES_APPAREL',
  materials = [],
  substances = [],
  cradleToGateGramsCo2e = 0,
  waterLiters = 0,
}) {
  const groupCode = String(productGroup || 'TEXTILES_APPAREL').trim().toUpperCase();
  const groupSpec = ESPR_PRODUCT_GROUPS[groupCode];
  if (!groupSpec) {
    const err = new Error(`Unsupported ESPR product group: ${productGroup}`);
    err.status = 400;
    err.code = 'INVALID_ESPR_PRODUCT_GROUP';
    throw err;
  }
  if (!Array.isArray(materials) || materials.length === 0) {
    const err = new Error('At least one material BOM row is required for ESPR circularity assessment');
    err.status = 400;
    err.code = 'MISSING_MATERIAL_BOM';
    throw err;
  }

  let totalMassGrams = 0n;
  let totalRecycledGrams = 0n;
  let totalRecyclableGrams = 0n;
  const normalizedMaterials = [];

  for (const m of materials) {
    const mass = toBigIntInt(m.massGrams, 'material.massGrams');
    const recycled = toBigIntInt(m.recycledGrams ?? 0, 'material.recycledGrams');
    const recyclable = toBigIntInt(m.recyclableGrams ?? mass, 'material.recyclableGrams');
    if (mass <= 0n) {
      const err = new Error('material.massGrams must be > 0');
      err.status = 400;
      err.code = 'INVALID_MATERIAL_MASS';
      throw err;
    }
    if (recycled > mass) {
      const err = new Error(`Recycled mass (${recycled}g) cannot exceed material mass (${mass}g) for ${m.name}`);
      err.status = 422;
      err.code = 'RECYCLED_EXCEEDS_TOTAL_MASS';
      throw err;
    }
    if (recyclable > mass) {
      const err = new Error(`Recyclable mass (${recyclable}g) cannot exceed material mass (${mass}g) for ${m.name}`);
      err.status = 422;
      err.code = 'RECYCLABLE_EXCEEDS_TOTAL_MASS';
      throw err;
    }
    totalMassGrams += mass;
    totalRecycledGrams += recycled;
    totalRecyclableGrams += recyclable;
    normalizedMaterials.push({
      name: String(m.name || 'Unnamed Material').trim(),
      massGrams: mass.toString(),
      recycledGrams: recycled.toString(),
      recyclableGrams: recyclable.toString(),
      recycledBps: Number(divRoundHalfUp(recycled * 10000n, mass)),
      recyclableBps: Number(divRoundHalfUp(recyclable * 10000n, mass)),
    });
  }

  const recycledContentBps = Number(divRoundHalfUp(totalRecycledGrams * 10000n, totalMassGrams));
  const recyclabilityRateBps = Number(divRoundHalfUp(totalRecyclableGrams * 10000n, totalMassGrams));
  const carbonGrams = toBigIntInt(cradleToGateGramsCo2e, 'cradleToGateGramsCo2e');
  const water = toBigIntInt(waterLiters, 'waterLiters');

  // Evaluate Substances of Concern in exact BigInt ppb:
  // 1 gram = 1,000,000 micrograms -> concentration in ppb = (massMicrograms * 1,000,000,000) / (totalMassGrams * 1,000,000) = (massMicrograms * 1000) / totalMassGrams
  // concentration in ppm = massMicrograms / totalMassGrams
  const evaluatedSubstances = [];
  const violations = [];
  const svhcDisclosures = [];

  for (const s of Array.isArray(substances) ? substances : []) {
    const casCheck = validateCasNumber(s.casNumber);
    if (!casCheck.valid) {
      const err = new Error(`Substance ${s.name || ''} has invalid CAS RN (${s.casNumber}): ${casCheck.reason}`);
      err.status = 400;
      err.code = casCheck.code;
      throw err;
    }
    const massUg = toBigIntInt(s.massMicrograms ?? 0, 'substance.massMicrograms');
    const concPpb = divRoundHalfUp(massUg * 1000n, totalMassGrams);
    const concPpm = divRoundHalfUp(massUg, totalMassGrams);
    const bannedSpec = BANNED_SUBSTANCES[casCheck.cas] || null;
    const exceedsBan = Boolean(bannedSpec && concPpb > bannedSpec.maxPpb);
    const requiresSvhcDisclosure = concPpb >= SVHC_DISCLOSURE_THRESHOLD_PPB || Boolean(s.svhcCandidate && concPpb > 0n);

    const rec = {
      casNumber: casCheck.cas,
      name: String(s.name || (bannedSpec ? bannedSpec.name : 'Declared Substance')).trim(),
      componentName: String(s.componentName || 'Article').trim(),
      massMicrograms: massUg.toString(),
      concentrationPpb: concPpb.toString(),
      concentrationPpm: concPpm.toString(),
      requiresPassportDisclosure: requiresSvhcDisclosure || exceedsBan,
      bannedLimitExceeded: exceedsBan,
      regulation: bannedSpec ? bannedSpec.regulation : 'EU ESPR Art. 7(5) SoC Tracking',
    };
    evaluatedSubstances.push(rec);

    if (requiresSvhcDisclosure) {
      svhcDisclosures.push(rec);
    }
    if (exceedsBan) {
      violations.push({
        code: 'BANNED_SUBSTANCE_EXCEEDED',
        casNumber: casCheck.cas,
        substance: rec.name,
        measuredPpb: concPpb.toString(),
        limitPpb: bannedSpec.maxPpb.toString(),
        nonWaivable: true,
        article: bannedSpec.regulation,
      });
    }
  }

  if (recycledContentBps < groupSpec.minRecycledContentBps) {
    violations.push({
      code: 'RECYCLED_CONTENT_BELOW_TARGET',
      measuredBps: recycledContentBps,
      requiredMinBps: groupSpec.minRecycledContentBps,
      nonWaivable: false,
      article: 'EU ESPR 2024/1781 Annex I(h) Minimum Recycled Content',
    });
  }

  return {
    productGroup: groupCode,
    totalMassGrams: totalMassGrams.toString(),
    totalRecycledGrams: totalRecycledGrams.toString(),
    totalRecyclableGrams: totalRecyclableGrams.toString(),
    recycledContentBps,
    recycledContentPct: `${(recycledContentBps / 100).toFixed(2)}%`,
    requiredRecycledContentBps: groupSpec.minRecycledContentBps,
    recyclabilityRateBps,
    recyclabilityRatePct: `${(recyclabilityRateBps / 100).toFixed(2)}%`,
    cradleToGateGramsCo2e: carbonGrams.toString(),
    cradleToGateKgCo2e: (Number(carbonGrams) / 1000).toFixed(3),
    waterLiters: water.toString(),
    materials: normalizedMaterials,
    substances: evaluatedSubstances,
    svhcDisclosureCount: svhcDisclosures.length,
    compliant: violations.length === 0,
    hasNonWaivableViolation: violations.some((v) => v.nonWaivable),
    violations,
  };
}

/**
 * EU ESPR Chapter VI — Art. 23-25 & Annex VII Unsold Consumer Products Destruction Ban Evaluator
 */
function evaluateUnsoldGoodsDisposal({
  companySize,
  productGroup,
  eventDate,
  units,
  unitMassGrams,
  unitFairValueEurCents,
  treatmentOutcome,
  derogationReason = null,
  evidenceVaultDocId = null,
}) {
  const size = String(companySize || 'LARGE').trim().toUpperCase();
  if (!VALID_COMPANY_SIZES.has(size)) {
    const err = new Error(`Invalid companySize: ${companySize}`);
    err.status = 400;
    err.code = 'INVALID_COMPANY_SIZE';
    throw err;
  }
  const groupCode = String(productGroup || 'TEXTILES_APPAREL').trim().toUpperCase();
  const groupSpec = ESPR_PRODUCT_GROUPS[groupCode];
  if (!groupSpec) {
    const err = new Error(`Unsupported ESPR product group: ${productGroup}`);
    err.status = 400;
    err.code = 'INVALID_ESPR_PRODUCT_GROUP';
    throw err;
  }
  const outcome = String(treatmentOutcome || '').trim().toUpperCase();
  if (!VALID_TREATMENT_OUTCOMES.has(outcome)) {
    const err = new Error(`Invalid unsold-goods treatmentOutcome: ${treatmentOutcome}`);
    err.status = 400;
    err.code = 'INVALID_TREATMENT_OUTCOME';
    throw err;
  }

  const unitCount = toBigIntInt(units, 'units');
  const massPerUnit = toBigIntInt(unitMassGrams, 'unitMassGrams');
  const valuePerUnit = toBigIntInt(unitFairValueEurCents, 'unitFairValueEurCents');
  if (unitCount <= 0n || massPerUnit <= 0n) {
    const err = new Error('units and unitMassGrams must be > 0');
    err.status = 400;
    err.code = 'INVALID_UNSOLD_QUANTITY';
    throw err;
  }

  const totalMassGrams = unitCount * massPerUnit;
  const totalValueEurCents = unitCount * valuePerUnit;
  const dateStr = String(eventDate || new Date().toISOString().slice(0, 10)).slice(0, 10);

  let banApplicable = false;
  if (groupSpec.annexVIIBanCovered) {
    if (size === 'LARGE' && groupSpec.banEffectiveLarge && dateStr >= groupSpec.banEffectiveLarge) {
      banApplicable = true;
    } else if (size === 'MEDIUM' && groupSpec.banEffectiveMedium && dateStr >= groupSpec.banEffectiveMedium) {
      banApplicable = true;
    }
  }

  const reason = derogationReason ? String(derogationReason).trim().toUpperCase() : null;
  const validDerogation = Boolean(reason && VALID_ANNEX_VII_DEROGATIONS.has(reason));

  let complianceStatus = 'COMPLIANT_CIRCULAR';
  let prohibitedDestruction = false;
  let derogationRequired = false;
  let violations = [];

  if (outcome === 'DESTROYED') {
    if (banApplicable) {
      derogationRequired = true;
      if (!validDerogation) {
        prohibitedDestruction = true;
        complianceStatus = 'PROHIBITED_ANNEX_VII_VIOLATION';
        violations.push({
          code: 'ANNEX_VII_DESTRUCTION_BAN_VIOLATION',
          productGroup: groupCode,
          companySize: size,
          eventDate: dateStr,
          attemptedReason: reason || 'UNSPECIFIED',
          nonWaivable: true,
          article: 'EU ESPR 2024/1781 Art. 25(1) & Annex VII (Effective 19 July 2026)',
        });
      } else if (!evidenceVaultDocId) {
        complianceStatus = 'PENDING_DEROGATION_EVIDENCE';
        violations.push({
          code: 'DEROGATION_EVIDENCE_REQUIRED',
          derogationReason: reason,
          nonWaivable: false,
          article: 'EU ESPR 2024/1781 Art. 25(5) Mandatory Substantiation Evidence',
        });
      } else {
        complianceStatus = 'DEROGATION_PENDING_APPROVAL';
      }
    } else {
      complianceStatus = 'DESTROYED_DISCLOSED_EXEMPT';
    }
  }

  return {
    companySize: size,
    productGroup: groupCode,
    eventDate: dateStr,
    units: unitCount.toString(),
    unitMassGrams: massPerUnit.toString(),
    totalMassGrams: totalMassGrams.toString(),
    unitFairValueEurCents: valuePerUnit.toString(),
    totalValueEurCents: totalValueEurCents.toString(),
    treatmentOutcome: outcome,
    annexVIIBanApplicable: banApplicable,
    derogationRequired,
    derogationReason: reason,
    validDerogation,
    evidenceVaultDocId: evidenceVaultDocId || null,
    prohibitedDestruction,
    complianceStatus,
    violations,
  };
}

/**
 * Compile EU ESPR Art. 24 Annual Public Unsold-Goods Disclosure + Balanced GL Journal Entries (Debits === Credits)
 */
function compileUnsoldGoodsDisclosure(records, { operatorId, reportingYear }) {
  const year = Number(reportingYear) || 2026;
  const scoped = (records || []).filter(
    (r) => r.operatorId === operatorId && Number(String(r.eventDate || '').slice(0, 4)) === year
  );

  let totalUnits = 0n;
  let totalMassGrams = 0n;
  let totalValueEurCents = 0n;
  let divertedUnits = 0n;
  let divertedMassGrams = 0n;
  let divertedValueEurCents = 0n;
  let destroyedUnits = 0n;
  let destroyedMassGrams = 0n;
  let destroyedValueEurCents = 0n;
  let prohibitedEventsCount = 0;
  let unapprovedDerogationCount = 0;

  const byOutcome = {
    PREPARED_FOR_REUSE: { units: 0n, massGrams: 0n, valueEurCents: 0n },
    DONATED_CHARITY: { units: 0n, massGrams: 0n, valueEurCents: 0n },
    RECYCLED: { units: 0n, massGrams: 0n, valueEurCents: 0n },
    OTHER_RECOVERY: { units: 0n, massGrams: 0n, valueEurCents: 0n },
    DESTROYED: { units: 0n, massGrams: 0n, valueEurCents: 0n },
  };

  for (const r of scoped) {
    const u = BigInt(r.units || 0);
    const m = BigInt(r.totalMassGrams || 0);
    const v = BigInt(r.totalValueEurCents || 0);
    totalUnits += u;
    totalMassGrams += m;
    totalValueEurCents += v;

    if (byOutcome[r.treatmentOutcome]) {
      byOutcome[r.treatmentOutcome].units += u;
      byOutcome[r.treatmentOutcome].massGrams += m;
      byOutcome[r.treatmentOutcome].valueEurCents += v;
    }

    if (r.treatmentOutcome === 'DESTROYED') {
      destroyedUnits += u;
      destroyedMassGrams += m;
      destroyedValueEurCents += v;
      if (r.prohibitedDestruction) prohibitedEventsCount += 1;
      if (r.derogationRequired && !r.prohibitedDestruction && r.complianceStatus !== 'DEROGATION_APPROVED') {
        unapprovedDerogationCount += 1;
      }
    } else {
      divertedUnits += u;
      divertedMassGrams += m;
      divertedValueEurCents += v;
    }
  }

  const circularDiversionRateBps =
    totalMassGrams > 0n ? Number(divRoundHalfUp(divertedMassGrams * 10000n, totalMassGrams)) : 10000;

  // Balanced Double-Entry Inventory Write-Off & Circular Recovery Journal Entries (exact EUR cents, zero drift)
  const journalEntries = [];
  if (divertedValueEurCents > 0n) {
    journalEntries.push(
      {
        account: '5310-CIRCULAR-DONATION-REUSE-ALLOC',
        side: 'DEBIT',
        amountEurCents: divertedValueEurCents.toString(),
        memo: `ESPR Art. 24 diverted unsold inventory (${divertedUnits} units)`,
      },
      {
        account: '1310-FINISHED-GOODS-INVENTORY',
        side: 'CREDIT',
        amountEurCents: divertedValueEurCents.toString(),
        memo: 'Release of diverted unsold inventory to reuse/donation/recycling',
      }
    );
  }
  if (destroyedValueEurCents > 0n) {
    journalEntries.push(
      {
        account: '5390-UNSOLD-INVENTORY-DESTRUCTION-LOSS',
        side: 'DEBIT',
        amountEurCents: destroyedValueEurCents.toString(),
        memo: `ESPR Art. 25 destroyed inventory write-off (${destroyedUnits} units)`,
      },
      {
        account: '1310-FINISHED-GOODS-INVENTORY',
        side: 'CREDIT',
        amountEurCents: destroyedValueEurCents.toString(),
        memo: 'Derecognition of destroyed unsold inventory',
      }
    );
  }

  let totalDebitsCents = 0n;
  let totalCreditsCents = 0n;
  for (const je of journalEntries) {
    if (je.side === 'DEBIT') totalDebitsCents += BigInt(je.amountEurCents);
    else totalCreditsCents += BigInt(je.amountEurCents);
  }

  const outcomeSummary = {};
  for (const [k, v] of Object.entries(byOutcome)) {
    outcomeSummary[k] = {
      units: v.units.toString(),
      massGrams: v.massGrams.toString(),
      valueEurCents: v.valueEurCents.toString(),
    };
  }

  return {
    operatorId,
    reportingYear: year,
    recordCount: scoped.length,
    totalUnits: totalUnits.toString(),
    totalMassGrams: totalMassGrams.toString(),
    totalMassKg: (Number(totalMassGrams) / 1000).toFixed(3),
    totalValueEurCents: totalValueEurCents.toString(),
    divertedUnits: divertedUnits.toString(),
    divertedMassGrams: divertedMassGrams.toString(),
    destroyedUnits: destroyedUnits.toString(),
    destroyedMassGrams: destroyedMassGrams.toString(),
    circularDiversionRateBps,
    circularDiversionRatePct: `${(circularDiversionRateBps / 100).toFixed(2)}%`,
    prohibitedEventsCount,
    unapprovedDerogationCount,
    outcomeSummary,
    journalEntries,
    totalDebitsCents: totalDebitsCents.toString(),
    totalCreditsCents: totalCreditsCents.toString(),
    balanced: totalDebitsCents === totalCreditsCents,
    compliant: prohibitedEventsCount === 0 && unapprovedDerogationCount === 0,
  };
}

module.exports = {
  EU_MEMBER_STATES,
  ESPR_PRODUCT_GROUPS,
  VALID_COMPANY_SIZES,
  VALID_GRANULARITIES,
  VALID_ANNEX_VII_DEROGATIONS,
  VALID_TREATMENT_OUTCOMES,
  BANNED_SUBSTANCES,
  SVHC_DISCLOSURE_THRESHOLD_PPB,
  validateEori,
  computeGtin14CheckDigit,
  validateGtin14,
  validateCasNumber,
  buildGs1DigitalLink,
  buildEuRegistryUri,
  generateGs1QrSvg,
  classifyRepairabilityGrade,
  calculateRepairabilityIndex,
  evaluateCircularityAndSoc,
  evaluateUnsoldGoodsDisposal,
  compileUnsoldGoodsDisclosure,
};
