'use strict';

// Official FDA FSMA Section 204 (21 CFR Part 1, Subpart S) — 16 Food Traceability List (FTL) Categories
const FTL_CATEGORIES = Object.freeze({
  SOFT_CHEESE: { label: 'Cheeses (other than hard cheeses)', riskTier: 'HIGH', coldChainMaxC: 4.4, killStepEligible: true },
  SHELL_EGGS: { label: 'Shell eggs', riskTier: 'HIGH', coldChainMaxC: 7.2, killStepEligible: true },
  NUT_BUTTER: { label: 'Nut butters', riskTier: 'HIGH', coldChainMaxC: 25.0, killStepEligible: true },
  CUCUMBERS: { label: 'Cucumbers (fresh)', riskTier: 'MEDIUM', coldChainMaxC: 12.0, killStepEligible: true },
  FRESH_HERBS: { label: 'Herbs (fresh)', riskTier: 'HIGH', coldChainMaxC: 4.4, killStepEligible: true },
  LEAFY_GREENS: { label: 'Leafy greens (fresh)', riskTier: 'CRITICAL', coldChainMaxC: 4.4, killStepEligible: true },
  LEAFY_GREENS_FRESH_CUT: { label: 'Leafy greens (fresh-cut)', riskTier: 'CRITICAL', coldChainMaxC: 4.4, killStepEligible: true },
  MELONS: { label: 'Melons (fresh)', riskTier: 'HIGH', coldChainMaxC: 7.2, killStepEligible: true },
  PEPPERS: { label: 'Peppers (fresh)', riskTier: 'MEDIUM', coldChainMaxC: 10.0, killStepEligible: true },
  SPROUTS: { label: 'Sprouts (fresh)', riskTier: 'CRITICAL', coldChainMaxC: 4.4, killStepEligible: true },
  TOMATOES: { label: 'Tomatoes (fresh)', riskTier: 'HIGH', coldChainMaxC: 12.8, killStepEligible: true },
  TROPICAL_TREE_FRUITS: { label: 'Tropical tree fruits (fresh)', riskTier: 'MEDIUM', coldChainMaxC: 12.0, killStepEligible: true },
  FRUITS_FRESH_CUT: { label: 'Fruits (fresh-cut)', riskTier: 'HIGH', coldChainMaxC: 4.4, killStepEligible: true },
  VEGETABLES_FRESH_CUT: { label: 'Vegetables other than leafy greens (fresh-cut)', riskTier: 'HIGH', coldChainMaxC: 4.4, killStepEligible: true },
  FINFISH_CRUSTACEANS_MOLLUSCS: { label: 'Finfish, Smoked Finfish, Crustaceans & Molluscan Shellfish', riskTier: 'CRITICAL', coldChainMaxC: 3.3, killStepEligible: true },
  READY_TO_EAT_DELI_SALADS: { label: 'Ready-to-eat deli salads', riskTier: 'CRITICAL', coldChainMaxC: 4.4, killStepEligible: false },
  NON_FTL: { label: 'Non-FTL Food (EU Reg. 178/2002 Art. 18 & 21 CFR 117 Only)', riskTier: 'STANDARD', coldChainMaxC: 25.0, killStepEligible: true },
});

const BIG_9_ALLERGENS = Object.freeze([
  'MILK',
  'EGGS',
  'FISH',
  'CRUSTACEAN_SHELLFISH',
  'TREE_NUTS',
  'PEANUTS',
  'WHEAT',
  'SOYBEANS',
  'SESAME', // Added by US FASTER Act of 2021 (effective Jan 1, 2023)
]);

const ALLERGEN_SYNONYMS = Object.freeze({
  MILK: ['milk', 'whey', 'casein', 'caseinate', 'lactose', 'butter', 'cream', 'cheese', 'yogurt'],
  EGGS: ['egg', 'eggs', 'albumin', 'lysozyme', 'mayonnaise', 'ovalbumin'],
  FISH: ['fish', 'salmon', 'cod', 'tuna', 'anchovy', 'halibut', 'tilapia', 'pollock', 'bass', 'trout'],
  CRUSTACEAN_SHELLFISH: ['shrimp', 'crab', 'lobster', 'prawn', 'crawfish', 'krill', 'langoustine'],
  TREE_NUTS: ['almond', 'walnut', 'cashew', 'pecan', 'pistachio', 'hazelnut', 'macadamia', 'brazil nut', 'pine nut'],
  PEANUTS: ['peanut', 'peanuts', 'arachis', 'groundnut'],
  WHEAT: ['wheat', 'semolina', 'spelt', 'durum', 'farro', 'gluten', 'bulgur'],
  SOYBEANS: ['soy', 'soya', 'soybean', 'tofu', 'edamame', 'tamari', 'miso', 'soy lecithin'],
  SESAME: ['sesame', 'tahini', 'benne', 'gingelly', 'sesamol'],
});

const VALID_CTE_TYPES = new Set([
  'HARVESTING',
  'COOLING',
  'INITIAL_PACKING',
  'FIRST_LAND_BASED_RECEIVING',
  'SHIPPING',
  'RECEIVING',
  'TRANSFORMATION',
]);

const CTE_REQUIRED_KDES = Object.freeze({
  HARVESTING: ['locationGln', 'eventDate', 'commodity', 'quantity', 'unit', 'farmOrFieldId', 'recipientLocationGln'],
  COOLING: ['locationGln', 'eventDate', 'commodity', 'quantity', 'unit', 'coolingMethod'],
  INITIAL_PACKING: ['tlc', 'tlcSourceGln', 'locationGln', 'eventDate', 'productDescription', 'quantity', 'unit', 'sourceHarvestRef'],
  FIRST_LAND_BASED_RECEIVING: ['tlc', 'tlcSourceGln', 'locationGln', 'eventDate', 'vesselName', 'harvestDateRange', 'productDescription', 'quantity', 'unit'],
  SHIPPING: ['tlc', 'tlcSourceGln', 'shipFromGln', 'shipToGln', 'eventDate', 'quantity', 'unit', 'referenceDocType', 'referenceDocNumber'],
  RECEIVING: ['tlc', 'tlcSourceGln', 'receivedFromGln', 'receivedAtGln', 'eventDate', 'quantity', 'unit', 'referenceDocType', 'referenceDocNumber'],
  TRANSFORMATION: ['tlc', 'tlcSourceGln', 'locationGln', 'eventDate', 'productDescription', 'quantity', 'unit', 'inputTlcs'],
});

function computeGs1CheckDigit(bodyDigits) {
  const digits = String(bodyDigits || '').replace(/\D/g, '');
  let sum = 0;
  let weight = 3;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    sum += Number(digits[i]) * weight;
    weight = weight === 3 ? 1 : 3;
  }
  return (10 - (sum % 10)) % 10;
}

function validateGs1Mod10(raw, exactLength, label) {
  const cleaned = String(raw || '').trim();
  if (!new RegExp(`^\\d{${exactLength}}$`).test(cleaned)) {
    return { valid: false, value: cleaned, reason: `${label} must be exactly ${exactLength} numeric digits` };
  }
  if (/^0+$/.test(cleaned)) {
    return { valid: false, value: cleaned, reason: `${label} cannot be all zeros` };
  }
  const expected = computeGs1CheckDigit(cleaned.slice(0, exactLength - 1));
  const actual = Number(cleaned[exactLength - 1]);
  if (expected !== actual) {
    return {
      valid: false,
      value: cleaned,
      expectedCheckDigit: expected,
      actualCheckDigit: actual,
      reason: `Invalid GS1 Mod-10 check digit for ${label} (expected ${expected}, got ${actual})`,
    };
  }
  return { valid: true, value: cleaned, checkDigit: actual };
}

function validateGtin14(raw) {
  return validateGs1Mod10(raw, 14, 'GS1 GTIN-14');
}

function validateSscc18(raw) {
  return validateGs1Mod10(raw, 18, 'GS1 SSCC-18');
}

function validateGln13(raw) {
  return validateGs1Mod10(raw, 13, 'GS1 GLN-13');
}

function validateFdaFfrn(raw) {
  const cleaned = String(raw || '').replace(/[\s-]/g, '').trim();
  if (!/^\d{11}$/.test(cleaned)) {
    return { valid: false, value: cleaned, reason: 'FDA Food Facility Registration Number (FFRN) must be exactly 11 digits' };
  }
  if (/^(\d)\1{10}$/.test(cleaned)) {
    return { valid: false, value: cleaned, reason: 'FDA FFRN cannot consist of a single repeating digit' };
  }
  return { valid: true, value: cleaned };
}

function validateDunsNumber(raw) {
  const cleaned = String(raw || '').replace(/[\s-]/g, '').trim();
  if (!/^\d{9}$/.test(cleaned)) {
    return { valid: false, value: cleaned, reason: 'FSVP DUNS Unique Facility Identifier (21 CFR §1.509) must be exactly 9 digits' };
  }
  if (/^0+$/.test(cleaned)) {
    return { valid: false, value: cleaned, reason: 'DUNS number cannot be all zeros' };
  }
  return {
    valid: true,
    value: cleaned,
    formatted: `${cleaned.slice(0, 2)}-${cleaned.slice(2, 5)}-${cleaned.slice(5)}`,
  };
}

function validateTlc(raw) {
  const cleaned = String(raw || '').trim();
  if (!/^[A-Z0-9][A-Z0-9._-]{3,47}$/i.test(cleaned)) {
    return {
      valid: false,
      value: cleaned,
      reason: 'Traceability Lot Code (TLC) must be 4-48 alphanumeric/._- characters starting with alphanumeric',
    };
  }
  return { valid: true, value: cleaned.toUpperCase() };
}

function classifyFoodProduct(input = {}) {
  const categoryKey = String(input.ftlCategory || 'NON_FTL').trim().toUpperCase();
  const cat = FTL_CATEGORIES[categoryKey] || FTL_CATEGORIES.NON_FTL;
  const isFtlRaw = categoryKey !== 'NON_FTL' && Boolean(FTL_CATEGORIES[categoryKey]);
  const containsFtlIngredient = Boolean(input.containsFtlIngredient);
  const killStepValidated = Boolean(input.killStepValidated);
  const smallFarmExempt = Boolean(input.smallFarmExempt);
  const isImportedToUs = Boolean(input.isImportedToUs);
  const exportedToEu = Boolean(input.exportedToEu);
  const isInfantOrHighRiskCanned = Boolean(input.isInfantOrHighRiskCanned);

  let fsma204Scope = 'NOT_ON_FTL';
  let fsma204Mandatory = false;
  let rationale = 'Product is not on the FDA Food Traceability List; EU Reg. 178/2002 Art. 18 & 21 CFR 117 still apply.';

  if (isFtlRaw || containsFtlIngredient) {
    if (smallFarmExempt) {
      fsma204Scope = 'EXEMPT_SMALL_PRODUCER';
      fsma204Mandatory = false;
      rationale = 'Exempt under 21 CFR §1.1305(a) small producer sales threshold; basic lot records recommended.';
    } else if (killStepValidated && cat.killStepEligible) {
      fsma204Scope = 'KILL_STEP_EXEMPT_DOWNSTREAM';
      fsma204Mandatory = false;
      rationale = 'Validated kill-step under 21 CFR §1.1305(d)(3) exempts downstream lots, but kill-step documentation must be retained 24 months.';
    } else {
      fsma204Scope = 'FULL_FSMA_204_FTL';
      fsma204Mandatory = true;
      rationale = `Subject to full FDA FSMA Section 204 (21 CFR Part 1, Subpart S) — 24-hour electronic sortable spreadsheet & full CTE/KDE tracking required for ${cat.label}.`;
    }
  }

  const requiredCtes = fsma204Mandatory
    ? categoryKey === 'FINFISH_CRUSTACEANS_MOLLUSCS'
      ? ['FIRST_LAND_BASED_RECEIVING', 'TRANSFORMATION', 'SHIPPING', 'RECEIVING']
      : ['HARVESTING', 'COOLING', 'INITIAL_PACKING', 'TRANSFORMATION', 'SHIPPING', 'RECEIVING']
    : ['RECEIVING', 'SHIPPING'];

  const retentionMonths = isInfantOrHighRiskCanned || exportedToEu ? 36 : 24;

  return {
    ftlCategory: FTL_CATEGORIES[categoryKey] ? categoryKey : 'NON_FTL',
    ftlLabel: cat.label,
    riskTier: cat.riskTier,
    coldChainMaxC: cat.coldChainMaxC,
    fsma204Scope,
    fsma204Mandatory,
    eu178Mandatory: exportedToEu || true,
    fsvpRequired: isImportedToUs,
    sortableSpreadsheetWindowHours: 24,
    retentionMonths,
    retentionYears: Math.ceil(retentionMonths / 12),
    requiredCtes,
    rationale,
  };
}

function validateCteKdeEvent(event = {}) {
  const cteType = String(event.cteType || '').trim().toUpperCase();
  if (!VALID_CTE_TYPES.has(cteType)) {
    return { valid: false, errors: [`Unsupported CTE type "${cteType}"`], warnings: [], coldChainExcursion: false, massBalanceAnomaly: false };
  }

  const errors = [];
  const warnings = [];
  const required = CTE_REQUIRED_KDES[cteType] || [];
  for (const field of required) {
    const val = event[field];
    if (val === undefined || val === null || val === '' || (Array.isArray(val) && val.length === 0)) {
      errors.push(`Missing mandatory 21 CFR Subpart S KDE "${field}" for CTE ${cteType}`);
    }
  }

  // Validate TLC format whenever required or supplied
  if (event.tlc) {
    const tlcCheck = validateTlc(event.tlc);
    if (!tlcCheck.valid) errors.push(tlcCheck.reason);
  }

  // Validate GLN-13 fields if provided
  const glnFields = ['locationGln', 'tlcSourceGln', 'recipientLocationGln', 'shipFromGln', 'shipToGln', 'receivedFromGln', 'receivedAtGln'];
  for (const f of glnFields) {
    if (event[f]) {
      const check = validateGln13(event[f]);
      if (!check.valid) errors.push(`${f}: ${check.reason}`);
    }
  }

  // Validate optional SSCC-18 pallet/case barcode if supplied
  if (event.sscc18) {
    const ssccCheck = validateSscc18(event.sscc18);
    if (!ssccCheck.valid) errors.push(ssccCheck.reason);
  }

  // Quantity positive validation
  const qty = Number(event.quantity);
  if (!Number.isFinite(qty) || qty <= 0) {
    errors.push('Quantity must be a positive finite number');
  }

  // Transformation-specific checks: input TLCs, self-loop guard, and mass-balance yield guard
  let massBalanceAnomaly = false;
  if (cteType === 'TRANSFORMATION' && Array.isArray(event.inputTlcs)) {
    const outTlc = String(event.tlc || '').trim().toUpperCase();
    let totalInputMass = 0;
    let sameUnitCount = 0;
    const outUnit = String(event.unit || '').trim().toUpperCase();
    for (const inp of event.inputTlcs) {
      const inTlc = String((inp && inp.tlc) || '').trim().toUpperCase();
      const inCheck = validateTlc(inTlc);
      if (!inCheck.valid) {
        errors.push(`Invalid input TLC "${inTlc}": ${inCheck.reason}`);
      }
      if (outTlc && inTlc === outTlc) {
        errors.push(`Circular transformation self-loop detected: output TLC "${outTlc}" cannot equal input TLC`);
      }
      const inQty = Number(inp && inp.quantity);
      if (!Number.isFinite(inQty) || inQty <= 0) {
        errors.push(`Input TLC "${inTlc}" must have a positive quantity`);
      } else if (String((inp && inp.unit) || outUnit).trim().toUpperCase() === outUnit) {
        totalInputMass += inQty;
        sameUnitCount += 1;
      }
    }
    if (sameUnitCount === event.inputTlcs.length && totalInputMass > 0 && Number.isFinite(qty)) {
      const yieldRatio = qty / totalInputMass;
      const addedWaterOrIngredients = Boolean(event.addedWaterOrNonFtlIngredients);
      if (!addedWaterOrIngredients && yieldRatio > 1.05) {
        massBalanceAnomaly = true;
        errors.push(
          `Mass-balance violation: output quantity (${qty} ${outUnit}) exceeds input total (${totalInputMass} ${outUnit}) by ${Math.round((yieldRatio - 1) * 100)}% without declared non-FTL/water additions`
        );
      } else if (yieldRatio < 0.2) {
        warnings.push(`Low transformation yield (${Math.round(yieldRatio * 100)}%) — verify trim/waste disposition records`);
      }
    }
  }

  // Cold-chain temperature check
  let coldChainExcursion = false;
  if (event.recordedTempC !== undefined && event.recordedTempC !== null && event.recordedTempC !== '') {
    const temp = Number(event.recordedTempC);
    const maxAllowed = Number.isFinite(Number(event.maxAllowedTempC)) ? Number(event.maxAllowedTempC) : 4.4;
    if (Number.isFinite(temp) && temp > maxAllowed) {
      coldChainExcursion = true;
      warnings.push(`Cold-chain temperature excursion: recorded ${temp}°C exceeds limit ${maxAllowed}°C`);
    }
  }

  return {
    valid: errors.length === 0,
    cteType,
    errors,
    warnings,
    coldChainExcursion,
    massBalanceAnomaly,
  };
}

function traceLotGenealogy(cteEvents, targetTlc) {
  const root = String(targetTlc || '').trim().toUpperCase();
  const events = Array.isArray(cteEvents) ? cteEvents : [];

  // Build adjacency maps for Transformation (inputTlc <-> outputTlc)
  const parentsOf = new Map();
  const childrenOf = new Map();
  const eventsByTlc = new Map();

  for (const ev of events) {
    const tlc = ev.tlc ? String(ev.tlc).trim().toUpperCase() : null;
    if (tlc) {
      if (!eventsByTlc.has(tlc)) eventsByTlc.set(tlc, []);
      eventsByTlc.get(tlc).push(ev);
    }
    if (ev.cteType === 'TRANSFORMATION' && tlc && Array.isArray(ev.inputTlcs)) {
      for (const inp of ev.inputTlcs) {
        const inTlc = String((inp && inp.tlc) || '').trim().toUpperCase();
        if (!inTlc) continue;
        if (!parentsOf.has(tlc)) parentsOf.set(tlc, new Set());
        parentsOf.get(tlc).add(inTlc);
        if (!childrenOf.has(inTlc)) childrenOf.set(inTlc, new Set());
        childrenOf.get(inTlc).add(tlc);
      }
    }
  }

  // Cycle-safe BFS Backward (One-Step-Back -> Origin)
  const upstreamTlcs = [];
  const visitedUp = new Set([root]);
  const queueUp = [{ tlc: root, depth: 0 }];
  let cycleDetected = false;

  while (queueUp.length > 0) {
    const { tlc, depth } = queueUp.shift();
    const parents = parentsOf.get(tlc);
    if (!parents) continue;
    for (const p of parents) {
      if (visitedUp.has(p)) {
        if (p === root) cycleDetected = true;
        continue;
      }
      visitedUp.add(p);
      upstreamTlcs.push({ tlc: p, hopsBack: depth + 1 });
      queueUp.push({ tlc: p, depth: depth + 1 });
    }
  }

  // Cycle-safe BFS Forward (One-Step-Forward -> Downstream Customers)
  const downstreamTlcs = [];
  const visitedDown = new Set([root]);
  const queueDown = [{ tlc: root, depth: 0 }];

  while (queueDown.length > 0) {
    const { tlc, depth } = queueDown.shift();
    const children = childrenOf.get(tlc);
    if (!children) continue;
    for (const c of children) {
      if (visitedDown.has(c)) {
        if (c === root) cycleDetected = true;
        continue;
      }
      visitedDown.add(c);
      downstreamTlcs.push({ tlc: c, hopsForward: depth + 1 });
      queueDown.push({ tlc: c, depth: depth + 1 });
    }
  }

  const allGraphTlcs = new Set([root, ...upstreamTlcs.map((x) => x.tlc), ...downstreamTlcs.map((x) => x.tlc)]);
  const relatedEvents = [];
  const shippedToGlns = new Set();
  const referenceDocs = new Set();
  const originFacilities = new Set();
  let totalAffectedUnits = 0n;
  let coldChainExcursions = 0;

  for (const tlc of allGraphTlcs) {
    const list = eventsByTlc.get(tlc) || [];
    for (const ev of list) {
      relatedEvents.push(ev);
      if (ev.coldChainExcursion) coldChainExcursions += 1;
      if (ev.cteType === 'SHIPPING' && ev.shipToGln) {
        shippedToGlns.add(ev.shipToGln);
        if (ev.referenceDocNumber) referenceDocs.add(`${ev.referenceDocType || 'DOC'}:${ev.referenceDocNumber}`);
        totalAffectedUnits += BigInt(Math.round(Number(ev.quantity || 0)));
      }
      if (
        ev.cteType === 'INITIAL_PACKING' ||
        ev.cteType === 'FIRST_LAND_BASED_RECEIVING' ||
        ev.cteType === 'HARVESTING'
      ) {
        originFacilities.add(ev.tlcSourceGln || ev.locationGln || 'UNKNOWN');
      }
    }
  }

  relatedEvents.sort((a, b) => String(a.eventDate || '').localeCompare(String(b.eventDate || '')));

  return {
    targetTlc: root,
    found: (eventsByTlc.get(root) || []).length > 0 || upstreamTlcs.length > 0 || downstreamTlcs.length > 0,
    cycleDetected,
    upstreamTlcs,
    downstreamTlcs,
    totalRelatedTlcs: allGraphTlcs.size,
    totalRelatedEvents: relatedEvents.length,
    originFacilities: [...originFacilities],
    affectedCustomerGlns: [...shippedToGlns],
    affectedReferenceDocs: [...referenceDocs],
    totalShippedQuantity: Number(totalAffectedUnits),
    coldChainExcursions,
    fda24hTraceReady: relatedEvents.length > 0 && originFacilities.size > 0 && !cycleDetected,
    timeline: relatedEvents,
  };
}

function scanLabelForUndeclaredAllergens(ingredientText, declaredAllergens = []) {
  const lower = String(ingredientText || '').toLowerCase();
  const declaredSet = new Set(
    (Array.isArray(declaredAllergens) ? declaredAllergens : []).map((a) => String(a).trim().toUpperCase())
  );
  const detected = [];
  const undeclared = [];

  for (const allergen of BIG_9_ALLERGENS) {
    const terms = ALLERGEN_SYNONYMS[allergen] || [];
    const matchedTerms = terms.filter((t) => new RegExp(`\\b${t.replace(/\s+/g, '\\s+')}\\b`, 'i').test(lower));
    if (matchedTerms.length > 0) {
      detected.push({ allergen, matchedTerms });
      if (!declaredSet.has(allergen)) {
        undeclared.push({
          allergen,
          matchedTerms,
          recallClass: 'CLASS_I',
          regulation: allergen === 'SESAME' ? 'US FASTER Act 2021 / FD&C Act §403(w)' : 'FALCPA / FD&C Act §403(w) / EU FIC Reg. 1169/2011',
        });
      }
    }
  }

  return {
    clean: undeclared.length === 0,
    detected,
    undeclared,
    requiresClassIRecallHold: undeclared.length > 0,
  };
}

function evaluateHaccpCcp(input = {}) {
  const ccpType = String(input.ccpType || 'COLD_CHAIN_CHILL').trim().toUpperCase();
  const measured = Number(input.measuredValue);
  let status = 'IN_SPEC';
  let criticalLimitText = '';
  let deviationReason = null;

  if (ccpType === 'COLD_CHAIN_CHILL') {
    const maxC = Number.isFinite(Number(input.criticalLimitMax)) ? Number(input.criticalLimitMax) : 4.4;
    criticalLimitText = `<= ${maxC}°C`;
    if (!Number.isFinite(measured) || measured > maxC) {
      status = 'DEVIATION_CRITICAL';
      deviationReason = `Chilled temperature ${measured}°C exceeds critical limit ${maxC}°C`;
    }
  } else if (ccpType === 'COOK_KILL_STEP') {
    const minC = Number.isFinite(Number(input.criticalLimitMin)) ? Number(input.criticalLimitMin) : 74.0;
    const minSec = Number.isFinite(Number(input.minHoldSeconds)) ? Number(input.minHoldSeconds) : 15;
    const holdSec = Number.isFinite(Number(input.holdSeconds)) ? Number(input.holdSeconds) : minSec;
    criticalLimitText = `>= ${minC}°C for >= ${minSec}s`;
    if (!Number.isFinite(measured) || measured < minC || holdSec < minSec) {
      status = 'DEVIATION_CRITICAL';
      deviationReason = `Thermal kill-step (${measured}°C / ${holdSec}s) failed critical limit (${minC}°C / ${minSec}s)`;
    }
  } else if (ccpType === 'ACIDIFICATION_PH') {
    const maxPh = Number.isFinite(Number(input.criticalLimitMax)) ? Number(input.criticalLimitMax) : 4.6;
    criticalLimitText = `pH <= ${maxPh}`;
    if (!Number.isFinite(measured) || measured > maxPh) {
      status = 'DEVIATION_CRITICAL';
      deviationReason = `Acidified food pH ${measured} exceeds C. botulinum critical limit pH ${maxPh}`;
    }
  } else if (ccpType === 'WATER_ACTIVITY_AW') {
    const maxAw = Number.isFinite(Number(input.criticalLimitMax)) ? Number(input.criticalLimitMax) : 0.85;
    criticalLimitText = `Aw <= ${maxAw}`;
    if (!Number.isFinite(measured) || measured > maxAw) {
      status = 'DEVIATION_CRITICAL';
      deviationReason = `Water activity Aw ${measured} exceeds critical limit ${maxAw}`;
    }
  } else if (ccpType === 'ALLERGEN_CHANGEOVER') {
    const allergenScan = scanLabelForUndeclaredAllergens(input.ingredientStatement || '', input.declaredAllergens || []);
    criticalLimitText = '0 Undeclared Big-9 Allergens + Swab Negative';
    if (!allergenScan.clean || input.swabResult === 'POSITIVE') {
      status = 'DEVIATION_CRITICAL';
      deviationReason = !allergenScan.clean
        ? `Undeclared Big-9 allergen(s): ${allergenScan.undeclared.map((u) => u.allergen).join(', ')}`
        : 'Allergen changeover ELISA swab tested POSITIVE';
    }
  } else if (ccpType === 'METAL_DETECTION') {
    criticalLimitText = 'Ferrous/Non-Ferrous/SS Calibration Test Piece Rejected = TRUE';
    if (input.testPieceRejected === false || input.metalDetected === true) {
      status = 'DEVIATION_CRITICAL';
      deviationReason = 'Metal detection CCP failure or foreign-body detection';
    }
  } else {
    status = 'DEVIATION_CRITICAL';
    deviationReason = `Unknown HACCP CCP type "${ccpType}"`;
  }

  return {
    ccpType,
    measuredValue: Number.isFinite(measured) ? measured : null,
    criticalLimitText,
    status,
    blocksLotRelease: status !== 'IN_SPEC',
    quarantineRequired: status !== 'IN_SPEC',
    deviationReason,
  };
}

function evaluateRecallClock(input = {}, nowMs = Date.now()) {
  const recallClass = String(input.recallClass || 'CLASS_I').trim().toUpperCase();
  const detectedAtMs = input.detectedAt ? new Date(input.detectedAt).getTime() : nowMs;
  const fdaRequestedAtMs = input.fdaRequestedAt ? new Date(input.fdaRequestedAt).getTime() : detectedAtMs;

  // 21 CFR §1.1455(c)(3): 24 hours for FDA sortable spreadsheet
  const sortableDeadlineMs = fdaRequestedAtMs + 24 * 3600 * 1000;
  // FD&C Act §417 Reportable Food Registry (RFR): 24 hours for Class I serious adverse health hazard
  const rfrHours = recallClass === 'CLASS_I' ? 24 : recallClass === 'CLASS_II' ? 72 : 168;
  const rfrDeadlineMs = detectedAtMs + rfrHours * 3600 * 1000;
  // EU Reg. 178/2002 Art. 19 RASFF immediate alert: 24 hours for Class I/II
  const euRasffHours = recallClass === 'CLASS_III' ? 72 : 24;
  const euRasffDeadlineMs = detectedAtMs + euRasffHours * 3600 * 1000;

  const rfrSubmitted = Boolean(input.rfrSubmittedAt);
  const sortableSubmitted = Boolean(input.sortableSpreadsheetSubmittedAt);
  const euSubmitted = Boolean(input.euRasffSubmittedAt);

  const overdueSortable = !sortableSubmitted && nowMs > sortableDeadlineMs;
  const overdueRfr = !rfrSubmitted && recallClass === 'CLASS_I' && nowMs > rfrDeadlineMs;
  const overdueEuRasff = !euSubmitted && Boolean(input.euExportAffected) && nowMs > euRasffDeadlineMs;

  return {
    recallClass,
    fdaSortableDeadlineAt: new Date(sortableDeadlineMs).toISOString(),
    rfrDeadlineAt: new Date(rfrDeadlineMs).toISOString(),
    euRasffDeadlineAt: new Date(euRasffDeadlineMs).toISOString(),
    hoursRemainingSortable: Math.round(((sortableDeadlineMs - nowMs) / 3600000) * 10) / 10,
    hoursRemainingRfr: Math.round(((rfrDeadlineMs - nowMs) / 3600000) * 10) / 10,
    overdueSortable,
    overdueRfr,
    overdueEuRasff,
    overdueAny: overdueSortable || overdueRfr || overdueEuRasff,
  };
}

function computeRecallExposure(input = {}) {
  const openCcpDeviations = BigInt(Math.max(0, Math.floor(Number(input.openCcpDeviations || 0))));
  const unverifiedFsvpSuppliers = BigInt(Math.max(0, Math.floor(Number(input.unverifiedFsvpSuppliers || 0))));
  const overdue24hClocks = BigInt(Math.max(0, Math.floor(Number(input.overdue24hClocks || 0))));
  const missingMandatoryControls = BigInt(Math.max(0, Math.floor(Number(input.missingMandatoryControls || 0))));
  const affectedUnits = BigInt(Math.max(0, Math.floor(Number(input.affectedUnits || 0))));
  const coldChainHoldDays = BigInt(Math.max(0, Math.floor(Number(input.coldChainHoldDays || 0))));
  const isClassI = Boolean(input.isClassI);

  // Exact integer cents calculation (zero floating-point drift)
  const ccpPenaltyCents = openCcpDeviations * 4500000n; // $45,000 per open CCP deviation / FDA Form 483 warning
  const fsvpImportAlertCents = unverifiedFsvpSuppliers * 3500000n; // $35,000 per FSVP Import Alert #99-41 detention risk
  const overdue24hPenaltyCents = overdue24hClocks * 7500000n; // $75,000 per missed 24h FDA §204 / RFR window
  const controlGapCents = missingMandatoryControls * 1200000n; // $12,000 per missing Subpart S / 21 CFR 117 control
  const unitCostCents = isClassI ? 1850n : 650n; // $18.50/unit Class I recall logistics vs $6.50/unit Class II/III
  const recallUnitsCents = affectedUnits * unitCostCents;
  const demurrageCents = coldChainHoldDays * 850000n; // $8,500/day cold-chain container demurrage & spoilage

  const totalCents =
    ccpPenaltyCents +
    fsvpImportAlertCents +
    overdue24hPenaltyCents +
    controlGapCents +
    recallUnitsCents +
    demurrageCents;

  const formatUsd = (cents) => {
    const dollars = cents / 100n;
    const rem = cents % 100n;
    return `$${dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')}.${rem.toString().padStart(2, '0')}`;
  };

  return {
    totalExposureCents: totalCents.toString(),
    totalExposureUsd: formatUsd(totalCents),
    breakdown: {
      ccpDeviationUsd: formatUsd(ccpPenaltyCents),
      fsvpImportAlertUsd: formatUsd(fsvpImportAlertCents),
      overdue24hClockUsd: formatUsd(overdue24hPenaltyCents),
      controlGapUsd: formatUsd(controlGapCents),
      recallLogisticsUsd: formatUsd(recallUnitsCents),
      coldChainDemurrageUsd: formatUsd(demurrageCents),
    },
  };
}

function scanFoodTextForPii(text) {
  const src = String(text || '');
  const findings = [];
  const patterns = [
    { type: 'US_SSN', regex: /\b\d{3}-\d{2}-\d{4}\b/g },
    { type: 'CREDIT_CARD', regex: /\b(?:\d[ -]*?){13,16}\b/g },
    { type: 'PERSONAL_EMAIL', regex: /\b[A-Z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook|icloud)\.com\b/gi },
    { type: 'DIRECT_PHONE', regex: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g },
  ];
  for (const p of patterns) {
    const matches = src.match(p.regex);
    if (matches && matches.length > 0) {
      findings.push({ type: p.type, count: matches.length });
    }
  }
  return {
    clean: findings.length === 0,
    findings,
  };
}

module.exports = {
  FTL_CATEGORIES,
  BIG_9_ALLERGENS,
  VALID_CTE_TYPES,
  CTE_REQUIRED_KDES,
  computeGs1CheckDigit,
  validateGtin14,
  validateSscc18,
  validateGln13,
  validateFdaFfrn,
  validateDunsNumber,
  validateTlc,
  classifyFoodProduct,
  validateCteKdeEvent,
  traceLotGenealogy,
  scanLabelForUndeclaredAllergens,
  evaluateHaccpCcp,
  evaluateRecallClock,
  computeRecallExposure,
  scanFoodTextForPii,
};
