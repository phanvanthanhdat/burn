'use strict';

const {
  randomId,
  toBigIntInt,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  sha256Hex,
  canonicalJson,
} = require('./security');
const {
  getRegimeOrThrow,
  getMaterialOrThrow,
  validateProUinFormat,
  calculateEcoModulatedFee,
  lintPackagingBom,
  VALID_LAYERS,
} = require('./regime-engine');

function registerProRegistration(state, actor, input) {
  if (!Array.isArray(state.registrations)) state.registrations = [];
  const regime = getRegimeOrThrow(input.jurisdictionCode);
  const uinCheck = validateProUinFormat(regime.code, input.uin);
  if (!uinCheck.valid) {
    const err = new Error(
      `Invalid ${regime.code} PRO UIN format: "${input.uin}". Expected pattern ${regime.uinPattern} (e.g. ${regime.uinExample})`
    );
    err.status = 422;
    err.code = 'INVALID_PRO_UIN_FORMAT';
    err.details = uinCheck;
    throw err;
  }

  const stream = String(input.stream || (regime.code === 'EU_BATT' ? 'BATTERY_WEEE' : 'PACKAGING')).trim().toUpperCase();
  const duplicate = state.registrations.find(
    (r) => r.jurisdictionCode === regime.code && r.stream === stream && r.status === 'ACTIVE'
  );
  if (duplicate) {
    const err = new Error(`Active PRO registration already exists for ${regime.code} (${stream}): ${duplicate.uin}`);
    err.status = 409;
    err.code = 'DUPLICATE_PRO_REGISTRATION';
    throw err;
  }

  const reg = {
    id: input.id || randomId('pro'),
    jurisdictionCode: regime.code,
    regimeName: regime.name,
    proAuthority: String(input.proAuthority || regime.proAuthority).trim(),
    stream,
    uin: uinCheck.uin,
    entityLegalName: String(input.entityLegalName || 'Acme Consumer Goods GmbH / Inc.').trim(),
    annualRevenueCents: Number(toBigIntInt(input.annualRevenueCents ?? 2500000000, 'annualRevenueCents')), // $25M default
    validFrom: String(input.validFrom || '2026-01-01'),
    validUntil: String(input.validUntil || '2026-12-31'),
    status: String(input.status || 'ACTIVE').toUpperCase(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.registrations.push(reg);
  appendAudit(state, {
    action: 'pro_registration.created',
    actor,
    jurisdictionCode: regime.code,
    targetId: reg.id,
    details: { uin: reg.uin, stream, proAuthority: reg.proAuthority },
  });
  return reg;
}

function createSkuBom(state, actor, input) {
  if (!Array.isArray(state.boms)) state.boms = [];
  const skuCode = String(input.skuCode || '').trim().toUpperCase();
  const productName = String(input.productName || '').trim();
  if (!skuCode || !productName) {
    const err = new Error('skuCode and productName are required');
    err.status = 400;
    err.code = 'INVALID_SKU_BOM';
    throw err;
  }

  const existing = state.boms.find((b) => b.skuCode === skuCode);
  if (existing) {
    const err = new Error(`SKU BOM already registered: ${skuCode}`);
    err.status = 409;
    err.code = 'DUPLICATE_SKU_CODE';
    throw err;
  }

  const targetJurisdictions = Array.isArray(input.targetJurisdictions) && input.targetJurisdictions.length > 0
    ? [...new Set(input.targetJurisdictions.map((j) => getRegimeOrThrow(j).code))]
    : ['DE'];

  const rawComponents = Array.isArray(input.components) ? input.components : [];
  if (rawComponents.length === 0) {
    const err = new Error('At least one packaging, WEEE, or battery component is required');
    err.status = 400;
    err.code = 'EMPTY_PACKAGING_BOM';
    throw err;
  }

  const components = rawComponents.map((c, idx) => {
    const layer = String(c.layer || 'PRIMARY').trim().toUpperCase();
    if (!VALID_LAYERS.has(layer)) {
      const err = new Error(`Invalid packaging layer at index ${idx}: ${c.layer}`);
      err.status = 400;
      err.code = 'INVALID_PACKAGING_LAYER';
      throw err;
    }
    const mat = getMaterialOrThrow(c.materialCode);
    const grams = toBigIntInt(c.weightGrams, `components[${idx}].weightGrams`);
    if (grams <= 0n) {
      const err = new Error(`Component ${idx} weightGrams must be positive`);
      err.status = 400;
      err.code = 'INVALID_WEIGHT_GRAMS';
      throw err;
    }
    const pcrPercent = Number(toBigIntInt(c.pcrPercent ?? 0, `components[${idx}].pcrPercent`));
    if (pcrPercent > 100) {
      const err = new Error(`Component ${idx} pcrPercent cannot exceed 100`);
      err.status = 400;
      err.code = 'INVALID_PCR_PERCENT';
      throw err;
    }
    return {
      id: c.id || randomId('cmp'),
      layer,
      componentName: String(c.componentName || `${layer} ${mat.name}`).trim(),
      materialCode: mat.code,
      category: mat.category,
      weightGrams: Number(grams),
      pcrPercent,
      pcrCertRef: c.pcrCertRef ? String(c.pcrCertRef).trim() : null,
      hasCarbonBlack: Boolean(c.hasCarbonBlack),
      hasPvcSleeve: Boolean(c.hasPvcSleeve),
      isRecyclableDesign: c.isRecyclableDesign !== false,
    };
  });

  const layerTotalsGrams = { PRIMARY: 0n, SECONDARY: 0n, TERTIARY: 0n, WEEE: 0n, BATTERY: 0n };
  let totalWeightGrams = 0n;
  let greenGrams = 0n;
  for (const c of components) {
    const g = BigInt(c.weightGrams);
    totalWeightGrams += g;
    layerTotalsGrams[c.layer] += g;
    const sim = calculateEcoModulatedFee({
      jurisdictionCode: targetJurisdictions[0],
      materialCode: c.materialCode,
      weightGrams: c.weightGrams,
      pcrPercent: c.pcrPercent,
      hasCarbonBlack: c.hasCarbonBlack,
      hasPvcSleeve: c.hasPvcSleeve,
      isRecyclableDesign: c.isRecyclableDesign,
    });
    if (sim.effectiveRamGrade === 'GREEN') greenGrams += g;
  }

  const recyclabilityBps = totalWeightGrams > 0n ? Number((greenGrams * 10000n) / totalWeightGrams) : 0;
  let recyclabilityGrade = 'E';
  if (recyclabilityBps >= 9500) recyclabilityGrade = 'A';
  else if (recyclabilityBps >= 8000) recyclabilityGrade = 'B';
  else if (recyclabilityBps >= 6000) recyclabilityGrade = 'C';
  else if (recyclabilityBps >= 4000) recyclabilityGrade = 'D';

  const hasTrimanLabel = input.hasTrimanLabel !== false;
  const hasWheeledBinMark = input.hasWheeledBinMark !== false;
  const lint = lintPackagingBom({
    skuCode,
    targetJurisdictions,
    components,
    hasTrimanLabel,
    hasWheeledBinMark,
  });

  const bom = {
    id: input.id || randomId('bom'),
    skuCode,
    productName,
    supplierId: String(input.supplierId || 'sup_default').trim(),
    primaryJurisdiction: targetJurisdictions[0],
    targetJurisdictions,
    hasTrimanLabel,
    hasWheeledBinMark,
    components,
    totalWeightGrams: Number(totalWeightGrams),
    layerTotalsGrams: {
      PRIMARY: Number(layerTotalsGrams.PRIMARY),
      SECONDARY: Number(layerTotalsGrams.SECONDARY),
      TERTIARY: Number(layerTotalsGrams.TERTIARY),
      WEEE: Number(layerTotalsGrams.WEEE),
      BATTERY: Number(layerTotalsGrams.BATTERY),
    },
    recyclabilityBps,
    recyclabilityGrade,
    lint,
    status: 'DRAFT',
    bomDigestSha256: sha256Hex(canonicalJson({ skuCode, targetJurisdictions, components, hasTrimanLabel, hasWheeledBinMark })),
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    supplierAttestations: [],
  };

  state.boms.push(bom);
  appendAudit(state, {
    action: 'bom.created',
    actor,
    jurisdictionCode: bom.primaryJurisdiction,
    targetId: bom.id,
    details: {
      skuCode,
      totalWeightGrams: bom.totalWeightGrams,
      recyclabilityGrade,
      lintPassed: lint.passed,
      criticalIssues: lint.criticalCount,
    },
  });
  return bom;
}

function certifySkuBom(state, actor, bomId) {
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global EPR Audit Freeze is active; BOM certifications are locked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const bom = (state.boms || []).find((b) => b.id === bomId);
  if (!bom) {
    const err = new Error('SKU BOM not found');
    err.status = 404;
    err.code = 'BOM_NOT_FOUND';
    throw err;
  }
  if (!bom.lint || !bom.lint.passed) {
    const err = new Error('Cannot certify SKU BOM with unresolved CRITICAL statutory lint violations');
    err.status = 409;
    err.code = 'BOM_LINT_BLOCKED';
    err.details = bom.lint;
    throw err;
  }
  if (actorIdentity(actor) === bom.createdById) {
    const err = new Error('Strict SoD violation: BOM creator cannot self-certify their own SKU packaging BOM');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'EPRB1', {
    bomId: bom.id,
    skuCode: bom.skuCode,
    targetJurisdictions: bom.targetJurisdictions,
    totalWeightGrams: bom.totalWeightGrams,
    recyclabilityGrade: bom.recyclabilityGrade,
    bomDigestSha256: bom.bomDigestSha256,
    certifiedBy: actorLabel(actor),
  });

  bom.status = 'CERTIFIED';
  bom.certifiedBy = actorLabel(actor);
  bom.certifiedById = actorIdentity(actor);
  bom.certifiedAt = cert.issuedAt;
  bom.certificate = cert;

  appendAudit(state, {
    action: 'bom.certified',
    actor,
    jurisdictionCode: bom.primaryJurisdiction,
    targetId: bom.id,
    details: { skuCode: bom.skuCode, certKid: cert.kid, recyclabilityGrade: bom.recyclabilityGrade },
  });
  return bom;
}

function ingestSalesVolume(state, actor, input) {
  if (!Array.isArray(state.salesVolumes)) state.salesVolumes = [];
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global EPR Audit Freeze is active; sales ingestion is locked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const regime = getRegimeOrThrow(input.jurisdictionCode);
  const reportingPeriod = String(input.reportingPeriod || '2026-Q4').trim().toUpperCase();
  if (!/^\d{4}-(Q[1-4]|H[1-2]|FY)$/.test(reportingPeriod)) {
    const err = new Error('reportingPeriod must match YYYY-Q[1-4], YYYY-H[1-2], or YYYY-FY');
    err.status = 400;
    err.code = 'INVALID_REPORTING_PERIOD';
    throw err;
  }

  // Block ingestion into already locked/certified declaration periods
  const lockedDecl = (state.declarations || []).find(
    (d) => d.jurisdictionCode === regime.code && d.reportingPeriod === reportingPeriod && d.status === 'CERTIFIED'
  );
  if (lockedDecl) {
    const err = new Error(`Reporting period ${regime.code} ${reportingPeriod} is already certified & locked (${lockedDecl.id})`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const bom = (state.boms || []).find((b) => b.id === input.bomId || b.skuCode === String(input.skuCode || '').trim().toUpperCase());
  if (!bom) {
    const err = new Error('Referenced SKU BOM not found');
    err.status = 404;
    err.code = 'BOM_NOT_FOUND';
    throw err;
  }

  const unitsSold = toBigIntInt(input.unitsSold, 'unitsSold');
  if (unitsSold <= 0n) {
    const err = new Error('unitsSold must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_UNITS_SOLD';
    throw err;
  }

  const idempotencyKey = input.idempotencyKey ? String(input.idempotencyKey).trim() : null;
  if (idempotencyKey) {
    const dup = state.salesVolumes.find((s) => s.idempotencyKey === idempotencyKey);
    if (dup) {
      const err = new Error(`Duplicate sales volume batch idempotencyKey: ${idempotencyKey}`);
      err.status = 409;
      err.code = 'DUPLICATE_SALES_BATCH';
      throw err;
    }
  }

  const lineBreakdown = [];
  let totalPlacedGrams = 0n;
  let totalBaseFeeCents = 0n;
  let totalBonusCents = 0n;
  let totalMalusCents = 0n;
  let totalNetFeeCents = 0n;

  for (const c of bom.components) {
    const placedGrams = unitsSold * BigInt(c.weightGrams);
    const fee = calculateEcoModulatedFee({
      jurisdictionCode: regime.code,
      materialCode: c.materialCode,
      weightGrams: placedGrams,
      pcrPercent: c.pcrPercent,
      hasCarbonBlack: c.hasCarbonBlack,
      hasPvcSleeve: c.hasPvcSleeve,
      isRecyclableDesign: c.isRecyclableDesign,
    });
    totalPlacedGrams += placedGrams;
    totalBaseFeeCents += BigInt(fee.baseFeeCents);
    totalBonusCents += BigInt(fee.bonusCents);
    totalMalusCents += BigInt(fee.malusCents);
    totalNetFeeCents += BigInt(fee.netFeeCents);
    lineBreakdown.push({
      layer: c.layer,
      materialCode: c.materialCode,
      category: c.category,
      unitWeightGrams: c.weightGrams,
      placedGrams: Number(placedGrams),
      baseFeeCents: fee.baseFeeCents,
      bonusCents: fee.bonusCents,
      malusCents: fee.malusCents,
      netFeeCents: fee.netFeeCents,
      effectiveRamGrade: fee.effectiveRamGrade,
      prohibitedInJurisdiction: fee.prohibitedInJurisdiction,
    });
  }

  const batch = {
    id: input.id || randomId('sls'),
    idempotencyKey,
    jurisdictionCode: regime.code,
    currency: regime.currency,
    reportingPeriod,
    channel: String(input.channel || 'AMAZON_FBA').trim().toUpperCase(),
    bomId: bom.id,
    skuCode: bom.skuCode,
    productName: bom.productName,
    unitsSold: Number(unitsSold),
    totalPlacedGrams: Number(totalPlacedGrams),
    totalBaseFeeCents: Number(totalBaseFeeCents),
    totalBonusCents: Number(totalBonusCents),
    totalMalusCents: Number(totalMalusCents),
    totalNetFeeCents: Number(totalNetFeeCents),
    lineBreakdown,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.salesVolumes.push(batch);
  appendAudit(state, {
    action: 'sales.ingested',
    actor,
    jurisdictionCode: regime.code,
    targetId: batch.id,
    details: {
      skuCode: bom.skuCode,
      reportingPeriod,
      unitsSold: batch.unitsSold,
      totalPlacedGrams: batch.totalPlacedGrams,
      totalNetFeeCents: batch.totalNetFeeCents,
    },
  });
  return batch;
}

module.exports = {
  registerProRegistration,
  createSkuBom,
  certifySkuBom,
  ingestSalesVolume,
};
