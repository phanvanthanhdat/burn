'use strict';

const crypto = require('node:crypto');
const { appendAudit, actorLabel } = require('./security');

const HS_CATALOG = [
  {
    hsCode: '8517.62.00',
    chapter: '85',
    heading: '8517',
    subheading: '851762',
    description: 'Machines for the reception, conversion and transmission or regeneration of voice, images or other data (IoT gateways, routers, switches)',
    keywords: ['iot', 'gateway', 'router', 'switch', 'modem', 'wireless', 'wifi', 'bluetooth', 'lora', 'telemetry', 'ethernet', 'network', 'transceiver', 'pcba'],
    materials: ['pcb', 'silicon', 'plastic', 'copper', 'electronics'],
    mfnDutyBps: 0,
    usSection301Bps: 2500,
    usSection301List: 'LIST_3',
    usSection232Bps: 0,
    adCvdRisk: false,
    cbamScope: false,
    pgaFlags: ['FCC'],
    griNote: 'GRI 1 & Note 2(a) to Section XVI: data transmission apparatus classified under 8517.62.',
  },
  {
    hsCode: '8507.60.00',
    chapter: '85',
    heading: '8507',
    subheading: '850760',
    description: 'Lithium-ion electric accumulators and rechargeable battery packs',
    keywords: ['battery', 'lithium', 'li-ion', 'lfp', 'nmc', 'accumulator', 'cell', 'energy storage', 'power pack', 'bms'],
    materials: ['lithium', 'cobalt', 'nickel', 'graphite', 'aluminum'],
    mfnDutyBps: 340,
    usSection301Bps: 2500,
    usSection301List: 'LIST_4A_2024_HIKE',
    usSection232Bps: 0,
    adCvdRisk: false,
    cbamScope: false,
    pgaFlags: ['DOT_PHMSA', 'EPA_TSCA'],
    griNote: 'GRI 1: rechargeable lithium-ion battery packs classified in 8507.60 regardless of end-device integration.',
  },
  {
    hsCode: '7616.99.51',
    chapter: '76',
    heading: '7616',
    subheading: '761699',
    description: 'Other articles of aluminum — precision CNC machined enclosures, housings, heatsinks and extrusions',
    keywords: ['aluminum', 'aluminium', 'cnc', 'enclosure', 'chassis', 'housing', 'heatsink', 'extrusion', 'bracket', '6061', '7075'],
    materials: ['aluminum', 'aluminium', 'alloy'],
    mfnDutyBps: 250,
    usSection301Bps: 2500,
    usSection301List: 'LIST_3',
    usSection232Bps: 2500,
    adCvdRisk: true,
    cbamScope: true,
    pgaFlags: [],
    griNote: 'GRI 1 & Note 1 to Chapter 76: machined aluminum articles not elsewhere specified fall under 7616.99; subject to Section 232 & EU CBAM.',
  },
  {
    hsCode: '7318.15.80',
    chapter: '73',
    heading: '7318',
    subheading: '731815',
    description: 'Threaded fasteners, screws and bolts of stainless or alloy steel',
    keywords: ['steel', 'stainless', 'fastener', 'bolt', 'screw', 'stud', 'hex', 'threaded', 'm6', 'm8', '304', '316'],
    materials: ['steel', 'stainless', 'iron'],
    mfnDutyBps: 850,
    usSection301Bps: 2500,
    usSection301List: 'LIST_3',
    usSection232Bps: 2500,
    adCvdRisk: true,
    cbamScope: true,
    pgaFlags: [],
    griNote: 'GRI 1 & Note 2 to Section XV: parts of general use (threaded steel fasteners) always classify in 7318; subject to Section 232, AD/CVD & EU CBAM.',
  },
  {
    hsCode: '8504.40.95',
    chapter: '85',
    heading: '8504',
    subheading: '850440',
    description: 'Static converters, EV fast-charger power modules, AC/DC inverters and rectifiers',
    keywords: ['inverter', 'converter', 'charger', 'evse', 'power supply', 'rectifier', 'ac/dc', 'dc/dc', 'ups', 'adapter'],
    materials: ['pcb', 'copper', 'silicon', 'aluminum', 'plastic'],
    mfnDutyBps: 150,
    usSection301Bps: 2500,
    usSection301List: 'LIST_3',
    usSection232Bps: 0,
    adCvdRisk: false,
    cbamScope: false,
    pgaFlags: ['FCC', 'DOE'],
    griNote: 'GRI 1: static power converters and EV charger modules classify under 8504.40.',
  },
  {
    hsCode: '8479.50.00',
    chapter: '84',
    heading: '8479',
    subheading: '847950',
    description: 'Industrial robots, robotic arms and automated assembly manipulators',
    keywords: ['robot', 'robotic', 'cobot', 'arm', 'actuator', 'manipulator', 'automation', 'amr', 'agv', 'servo'],
    materials: ['steel', 'aluminum', 'electronics', 'copper'],
    mfnDutyBps: 250,
    usSection301Bps: 2500,
    usSection301List: 'LIST_1',
    usSection232Bps: 0,
    adCvdRisk: false,
    cbamScope: false,
    pgaFlags: ['FCC'],
    griNote: 'GRI 1 & Note 7 to Chapter 84: multifunctional industrial robots classify in 8479.50.',
  },
  {
    hsCode: '8541.43.00',
    chapter: '85',
    heading: '8541',
    subheading: '854143',
    description: 'Photovoltaic cells assembled in modules or made up into solar panels',
    keywords: ['solar', 'photovoltaic', 'pv', 'panel', 'module', 'monocrystalline', 'bifacial', 'silicon wafer'],
    materials: ['silicon', 'glass', 'aluminum', 'eva'],
    mfnDutyBps: 0,
    usSection301Bps: 5000,
    usSection301List: 'LIST_1_SOLAR_2024',
    usSection232Bps: 0,
    adCvdRisk: true,
    cbamScope: false,
    pgaFlags: ['EPA_TSCA'],
    griNote: 'GRI 1: assembled photovoltaic modules classify in 8541.43; high Section 301 & SE-Asia AD/CVD circumvention scrutiny.',
  },
  {
    hsCode: '9018.90.80',
    chapter: '90',
    heading: '9018',
    subheading: '901890',
    description: 'Electro-medical diagnostic instruments, patient monitoring sensors and surgical appliances',
    keywords: ['medical', 'diagnostic', 'patient', 'ecg', 'spo2', 'oximeter', 'clinical', 'surgical', 'biometric', 'wearable sensor'],
    materials: ['plastic', 'silicone', 'pcb', 'stainless'],
    mfnDutyBps: 0,
    usSection301Bps: 2500,
    usSection301List: 'LIST_1',
    usSection232Bps: 0,
    adCvdRisk: false,
    cbamScope: false,
    pgaFlags: ['FDA', 'FCC'],
    griNote: 'GRI 1: medical diagnostic instruments fall under 9018.90 and mandate FDA 510(k)/establishment registration PGA clearance.',
  },
  {
    hsCode: '9013.80.90',
    chapter: '90',
    heading: '9013',
    subheading: '901380',
    description: 'Optical devices, solid-state LiDAR modules and laser rangefinder assemblies',
    keywords: ['lidar', 'laser', 'optical', 'lens', 'photonics', 'rangefinder', 'prism', 'sensor'],
    materials: ['glass', 'silicon', 'aluminum', 'pcb'],
    mfnDutyBps: 450,
    usSection301Bps: 2500,
    usSection301List: 'LIST_2',
    usSection232Bps: 0,
    adCvdRisk: false,
    cbamScope: false,
    pgaFlags: ['FDA_RADIATION', 'FCC'],
    griNote: 'GRI 1: optical/laser sensing assemblies not specified elsewhere classify under 9013.80.',
  },
  {
    hsCode: '6109.10.00',
    chapter: '61',
    heading: '6109',
    subheading: '610910',
    description: 'Knitted or crocheted T-shirts, singlets and tank tops of cotton',
    keywords: ['t-shirt', 'tshirt', 'shirt', 'cotton', 'knit', 'apparel', 'garment', 'clothing', 'textile'],
    materials: ['cotton', 'fabric', 'textile', 'elastane'],
    mfnDutyBps: 1650,
    usSection301Bps: 750,
    usSection301List: 'LIST_4A',
    usSection232Bps: 0,
    adCvdRisk: false,
    cbamScope: false,
    pgaFlags: ['CPSC', 'FTC_TEXTILE'],
    griNote: 'GRI 1 & Chapter 61 Note 1: knitted cotton apparel classifies under 6109.10; subject to yarn-forward FTA rules.',
  },
  {
    hsCode: '6404.11.90',
    chapter: '64',
    heading: '6404',
    subheading: '640411',
    description: 'Sports footwear, athletic shoes with rubber/plastic outer soles and textile uppers',
    keywords: ['shoe', 'footwear', 'sneaker', 'athletic', 'running', 'sole', 'mesh upper'],
    materials: ['rubber', 'eva', 'textile', 'mesh'],
    mfnDutyBps: 2000,
    usSection301Bps: 750,
    usSection301List: 'LIST_4A',
    usSection232Bps: 0,
    adCvdRisk: false,
    cbamScope: false,
    pgaFlags: ['CPSC'],
    griNote: 'GRI 1 & Chapter 64 Note 4: constituent material of outer sole & upper determines 6404.11 classification.',
  },
  {
    hsCode: '0901.21.00',
    chapter: '09',
    heading: '0901',
    subheading: '090121',
    description: 'Roasted coffee, not decaffeinated (whole bean or ground specialty coffee)',
    keywords: ['coffee', 'arabica', 'robusta', 'roasted', 'bean', 'espresso', 'specialty'],
    materials: ['coffee', 'agricultural', 'organic'],
    mfnDutyBps: 0,
    usSection301Bps: 0,
    usSection301List: null,
    usSection232Bps: 0,
    adCvdRisk: false,
    cbamScope: false,
    pgaFlags: ['FDA_PRIOR_NOTICE', 'USDA_APHIS'],
    griNote: 'GRI 1: roasted non-decaffeinated coffee classifies under 0901.21; requires FDA Prior Notice.',
  },
];

function normalizeHsDigits(hsCode) {
  return String(hsCode || '').replace(/[^0-9]/g, '');
}

function formatHsCode(hsCode) {
  const digits = normalizeHsDigits(hsCode);
  if (digits.length === 6) return `${digits.slice(0, 4)}.${digits.slice(4, 6)}`;
  if (digits.length === 8) return `${digits.slice(0, 4)}.${digits.slice(4, 6)}.${digits.slice(6, 8)}`;
  if (digits.length === 10) return `${digits.slice(0, 4)}.${digits.slice(4, 6)}.${digits.slice(6, 10)}`;
  return String(hsCode || '').trim();
}

function lookupHsSchedule(hsCode) {
  const digits = normalizeHsDigits(hsCode);
  if (digits.length < 4) return null;
  const exact = HS_CATALOG.find((item) => normalizeHsDigits(item.hsCode) === digits);
  if (exact) return exact;
  const sub = HS_CATALOG.find((item) => item.subheading === digits.slice(0, 6));
  if (sub) return sub;
  const head = HS_CATALOG.find((item) => item.heading === digits.slice(0, 4));
  return head || null;
}

function classifyProduct(input = {}) {
  const name = String(input.productName || input.name || '').toLowerCase();
  const desc = String(input.description || '').toLowerCase();
  const materials = Array.isArray(input.materials)
    ? input.materials.map((m) => String(typeof m === 'string' ? m : m.name || '').toLowerCase())
    : String(input.materials || '')
        .toLowerCase()
        .split(/[,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
  const corpus = `${name} ${desc} ${materials.join(' ')}`;

  const scored = HS_CATALOG.map((entry) => {
    let score = 0;
    const matchedKeywords = [];
    const matchedMaterials = [];

    for (const kw of entry.keywords) {
      if (corpus.includes(kw)) {
        score += name.includes(kw) ? 2800 : 1700;
        matchedKeywords.push(kw);
      }
    }
    for (const mat of entry.materials) {
      if (materials.some((m) => m.includes(mat)) || corpus.includes(mat)) {
        score += 1100;
        matchedMaterials.push(mat);
      }
    }
    if (input.hintHsCode && normalizeHsDigits(input.hintHsCode).startsWith(entry.heading)) {
      score += 2000;
    }

    const confidenceBps = Math.min(9850, score > 0 ? Math.min(9850, 3500 + score) : 1200);
    return {
      hsCode: entry.hsCode,
      chapter: entry.chapter,
      heading: entry.heading,
      description: entry.description,
      confidenceBps,
      mfnDutyBps: entry.mfnDutyBps,
      usSection301Bps: entry.usSection301Bps,
      usSection301List: entry.usSection301List,
      usSection232Bps: entry.usSection232Bps,
      adCvdRisk: entry.adCvdRisk,
      cbamScope: entry.cbamScope,
      pgaFlags: entry.pgaFlags,
      griNote: entry.griNote,
      matchedKeywords,
      matchedMaterials,
    };
  })
    .filter((c) => c.matchedKeywords.length > 0 || c.matchedMaterials.length > 0 || c.confidenceBps >= 3500)
    .sort((a, b) => b.confidenceBps - a.confidenceBps);

  const candidates = scored.length > 0 ? scored.slice(0, 5) : HS_CATALOG.slice(0, 3).map((e) => ({
    hsCode: e.hsCode,
    chapter: e.chapter,
    heading: e.heading,
    description: e.description,
    confidenceBps: 1500,
    mfnDutyBps: e.mfnDutyBps,
    usSection301Bps: e.usSection301Bps,
    usSection301List: e.usSection301List,
    usSection232Bps: e.usSection232Bps,
    adCvdRisk: e.adCvdRisk,
    cbamScope: e.cbamScope,
    pgaFlags: e.pgaFlags,
    griNote: e.griNote,
    matchedKeywords: [],
    matchedMaterials: [],
  }));

  const top = candidates[0];
  return {
    recommendedHsCode: top.hsCode,
    confidenceBps: top.confidenceBps,
    needsBindingRulingReview: top.adCvdRisk || top.usSection232Bps > 0 || top.confidenceBps < 6500,
    candidates,
  };
}

function lintSkuClassification(input = {}) {
  const errors = [];
  const warnings = [];

  const skuCode = String(input.skuCode || '').trim();
  if (!skuCode || skuCode.length < 2) {
    errors.push({ code: 'MISSING_SKU_CODE', message: 'skuCode is required (min 2 chars)' });
  }

  const digits = normalizeHsDigits(input.hsCode);
  if (![6, 8, 10].includes(digits.length)) {
    errors.push({
      code: 'INVALID_HS_FORMAT',
      message: 'hsCode must contain 6 (WCO HS), 8 (CN/HTS-8), or 10 (HTS-10/Schedule B) digits',
    });
  }

  const griJustification = String(input.griJustification || '').trim();
  if (griJustification.length < 15 || !/gri\s*[1-6]|general rule|note\s+\d/i.test(griJustification)) {
    errors.push({
      code: 'MISSING_GRI_JUSTIFICATION',
      message: 'griJustification must cite GRI 1-6 or Section/Chapter Legal Notes (>= 15 chars)',
    });
  }

  const originCountry = String(input.originCountry || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(originCountry)) {
    errors.push({ code: 'INVALID_ORIGIN_COUNTRY', message: 'originCountry must be ISO-3166 alpha-2 (e.g. US, VN, MX, CN, DE)' });
  }

  const materials = Array.isArray(input.materialComposition) ? input.materialComposition : [];
  if (materials.length > 0) {
    const sumBps = materials.reduce((acc, m) => acc + Math.round(Number(m.shareBps || 0)), 0);
    if (sumBps !== 10000) {
      errors.push({
        code: 'MATERIAL_COMPOSITION_SUM_INVALID',
        message: `materialComposition shareBps must equal 10000 bps (100.00%); got ${sumBps} bps`,
      });
    }
  } else {
    warnings.push({ code: 'NO_MATERIAL_COMPOSITION', message: 'Material breakdown recommended for GRI 3(b) essential character defense' });
  }

  const classifiedBy = String(input.classifiedBy || '').trim().toLowerCase();
  const reviewerEmail = String(input.reviewerEmail || '').trim().toLowerCase();
  if (classifiedBy && reviewerEmail && classifiedBy === reviewerEmail) {
    errors.push({
      code: 'SOD_VIOLATION_SELF_REVIEW',
      message: 'Separation of Duties violation: classifiedBy and reviewerEmail cannot be the same person',
    });
  }

  const catalogHit = lookupHsSchedule(digits);
  const pgaFlags = Array.isArray(input.pgaFlags) && input.pgaFlags.length > 0
    ? input.pgaFlags
    : catalogHit
      ? catalogHit.pgaFlags
      : [];
  const pgaClearances = Array.isArray(input.pgaClearances) ? input.pgaClearances : [];

  if (pgaFlags.length > 0 && pgaClearances.length === 0 && input.enforcePgaAtClassification) {
    errors.push({
      code: 'PGA_DECLARATION_MISSING',
      message: `Required Partner Government Agency (PGA) clearances missing: ${pgaFlags.join(', ')}`,
    });
  }

  if (catalogHit && catalogHit.adCvdRisk && !input.bindingRulingRef && !input.adCvdScopeChecked) {
    warnings.push({
      code: 'AD_CVD_BINDING_RULING_RECOMMENDED',
      message: `HS ${catalogHit.hsCode} carries AD/CVD scope risk; attach a CBP CROSS binding ruling or scope memo`,
    });
  }

  if (catalogHit && catalogHit.cbamScope && !(Number(input.embeddedCo2eKgPerUnit || 0) > 0)) {
    warnings.push({
      code: 'CBAM_EMBEDDED_EMISSIONS_MISSING',
      message: `HS ${catalogHit.hsCode} is within EU CBAM scope; declare embeddedCo2eKgPerUnit to avoid default-value penalties`,
    });
  }

  return {
    valid: errors.length === 0,
    formattedHsCode: formatHsCode(digits),
    catalogMatch: catalogHit ? catalogHit.hsCode : null,
    detectedPgaFlags: pgaFlags,
    cbamScope: Boolean(input.cbamScope || (catalogHit && catalogHit.cbamScope)),
    adCvdRisk: Boolean(input.adCvdRisk || (catalogHit && catalogHit.adCvdRisk)),
    errors,
    warnings,
  };
}

function createSkuClassification(state, input, actor = 'system') {
  const lint = lintSkuClassification({
    ...input,
    classifiedBy: input.classifiedBy || actorLabel(actor),
  });
  if (!lint.valid) {
    const err = new Error(`HS classification static lint failed: ${lint.errors.map((e) => e.code).join(', ')}`);
    err.status = 409;
    err.code = 'CLASSIFICATION_LINT_FAILED';
    err.details = lint;
    throw err;
  }

  const importerId = String(input.importerId || '').trim();
  const importer = (state.importers || []).find((i) => i.id === importerId);
  if (!importer) {
    const err = new Error(`Importer entity not found: ${importerId}`);
    err.status = 404;
    err.code = 'IMPORTER_NOT_FOUND';
    throw err;
  }

  if (!Array.isArray(state.skus)) state.skus = [];
  const existing = state.skus.find((s) => s.skuCode === input.skuCode && s.importerId === importerId);
  if (existing) {
    const err = new Error(`SKU ${input.skuCode} already exists for importer ${importerId}`);
    err.status = 409;
    err.code = 'SKU_ALREADY_EXISTS';
    throw err;
  }

  const catalog = lookupHsSchedule(input.hsCode);
  const hsFormatted = formatHsCode(input.hsCode);
  const digits = normalizeHsDigits(input.hsCode);

  const sku = {
    id: input.id || `sku_${crypto.randomBytes(5).toString('hex')}`,
    importerId,
    skuCode: String(input.skuCode).trim(),
    productName: String(input.productName || input.name || input.skuCode).trim(),
    description: String(input.description || '').trim(),
    hsCode: hsFormatted,
    hsDigits: digits,
    chapter: digits.slice(0, 2),
    heading: digits.slice(0, 4),
    subheading: digits.slice(0, 6),
    originCountry: String(input.originCountry).trim().toUpperCase(),
    griJustification: String(input.griJustification).trim(),
    materialComposition: Array.isArray(input.materialComposition) ? input.materialComposition : [],
    mfnDutyBps: input.mfnDutyBps !== undefined ? Math.round(Number(input.mfnDutyBps)) : (catalog ? catalog.mfnDutyBps : 500),
    usSection301Bps: input.usSection301Bps !== undefined ? Math.round(Number(input.usSection301Bps)) : (catalog ? catalog.usSection301Bps : 0),
    usSection301List: input.usSection301List !== undefined ? input.usSection301List : (catalog ? catalog.usSection301List : null),
    usSection232Bps: input.usSection232Bps !== undefined ? Math.round(Number(input.usSection232Bps)) : (catalog ? catalog.usSection232Bps : 0),
    adCvdBps: Math.round(Number(input.adCvdBps || 0)),
    adCvdRisk: Boolean(input.adCvdRisk !== undefined ? input.adCvdRisk : (catalog && catalog.adCvdRisk)),
    cbamScope: Boolean(input.cbamScope !== undefined ? input.cbamScope : (catalog && catalog.cbamScope)),
    embeddedCo2eKgPerUnit: Number(input.embeddedCo2eKgPerUnit || 0),
    pgaFlags: lint.detectedPgaFlags,
    pgaClearances: Array.isArray(input.pgaClearances) ? input.pgaClearances : [],
    bindingRulingRef: input.bindingRulingRef ? String(input.bindingRulingRef).trim() : null,
    unitValueCents: Math.round(Number(input.unitValueCents || 10000)),
    status: 'PENDING_REVIEW',
    classifiedBy: input.classifiedBy || actorLabel(actor),
    reviewerEmail: input.reviewerEmail || null,
    approvedBy: null,
    approvedAt: null,
    lintWarnings: lint.warnings,
    createdAt: new Date().toISOString(),
  };

  state.skus.push(sku);
  appendAudit(state, {
    action: 'sku.classified',
    actor,
    importerId,
    targetId: sku.id,
    details: {
      skuCode: sku.skuCode,
      hsCode: sku.hsCode,
      originCountry: sku.originCountry,
      mfnDutyBps: sku.mfnDutyBps,
      usSection301Bps: sku.usSection301Bps,
      cbamScope: sku.cbamScope,
    },
  });

  return sku;
}

function approveSkuClassification(state, skuId, input = {}, actor = 'system') {
  const sku = (state.skus || []).find((s) => s.id === skuId || s.skuCode === skuId);
  if (!sku) {
    const err = new Error(`SKU classification not found: ${skuId}`);
    err.status = 404;
    err.code = 'SKU_NOT_FOUND';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver.toLowerCase() === String(sku.classifiedBy || '').toLowerCase()) {
    const err = new Error('Dual-control SoD violation: classifier cannot self-approve HS classification');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (Array.isArray(input.pgaClearances) && input.pgaClearances.length > 0) {
    sku.pgaClearances = input.pgaClearances;
  }
  if (input.bindingRulingRef) {
    sku.bindingRulingRef = String(input.bindingRulingRef).trim();
  }
  sku.status = 'APPROVED';
  sku.approvedBy = approver;
  sku.approvedAt = new Date().toISOString();
  sku.reviewNotes = String(input.notes || '').trim();

  appendAudit(state, {
    action: 'sku.approved',
    actor,
    importerId: sku.importerId,
    targetId: sku.id,
    details: {
      skuCode: sku.skuCode,
      hsCode: sku.hsCode,
      classifiedBy: sku.classifiedBy,
      approvedBy: approver,
    },
  });

  return sku;
}

module.exports = {
  HS_CATALOG,
  normalizeHsDigits,
  formatHsCode,
  lookupHsSchedule,
  classifyProduct,
  lintSkuClassification,
  createSkuClassification,
  approveSkuClassification,
};
