'use strict';

const {
  randomId,
  toBigIntCents,
  divRoundHalfUp,
  resolveRegionForCountry,
  appendAudit,
  actorLabel,
} = require('./security');

const VALID_ACCOUNTING_TYPES = new Set(['STANDARD_ASSURANCE', 'EXTENDED_SERVICE']);
const VALID_SERIAL_STATUSES = new Set(['ACTIVE', 'STOLEN', 'SCRAPPED', 'RECALLED', 'REPLACED']);

const TIE_IN_PATTERNS = [
  /void\s+if\s+(?:opened|tampered|third[-\s]?party|non[-\s]?oem|unauthorized\s+repair)/i,
  /warranty\s+void\s+if\s+(?:seal|sticker)\s+(?:is\s+)?(?:broken|removed)/i,
  /must\s+use\s+only\s+oem\s+(?:parts|accessories|consumables)/i,
];

function addMonthsIso(isoDate, months) {
  const d = new Date(isoDate);
  if (Number.isNaN(d.getTime())) return null;
  const copy = new Date(d.getTime());
  copy.setUTCMonth(copy.getUTCMonth() + Number(months || 0));
  return copy.toISOString();
}

function daysBetween(startIso, endIso) {
  const a = Date.parse(startIso);
  const b = Date.parse(endIso);
  if (Number.isNaN(a) || Number.isNaN(b)) return null;
  return Math.floor((b - a) / (24 * 60 * 60 * 1000));
}

function lintPolicy(policy) {
  const findings = [];
  const accountingType = String(policy.accountingType || 'STANDARD_ASSURANCE').toUpperCase();
  if (!VALID_ACCOUNTING_TYPES.has(accountingType)) {
    findings.push({
      severity: 'BLOCKER',
      code: 'INVALID_ACCOUNTING_TYPE',
      message: `Accounting type ${accountingType} must be STANDARD_ASSURANCE (ASC 460) or EXTENDED_SERVICE (ASC 606).`,
    });
  }
  const durationMonths = Number(policy.durationMonths);
  if (!Number.isInteger(durationMonths) || durationMonths < 1 || durationMonths > 240) {
    findings.push({
      severity: 'BLOCKER',
      code: 'INVALID_DURATION_MONTHS',
      message: 'Coverage durationMonths must be an integer between 1 and 240.',
    });
  }

  const regions = Array.isArray(policy.coveredRegions) ? policy.coveredRegions.map((r) => String(r).toUpperCase()) : ['GLOBAL'];
  const isConsumer = Boolean(policy.consumerProduct);
  if (accountingType === 'STANDARD_ASSURANCE' && isConsumer && (regions.includes('EMEA') || regions.includes('EU') || regions.includes('GLOBAL')) && durationMonths < 24) {
    findings.push({
      severity: 'BLOCKER',
      code: 'EU_DIRECTIVE_2019_771_FLOOR',
      message: `EU Directive 2019/771 mandates >=24 months legal guarantee for EMEA consumer products (got ${durationMonths} months).`,
    });
  }

  const termsText = String(policy.termsText || '');
  for (const rx of TIE_IN_PATTERNS) {
    if (rx.test(termsText)) {
      findings.push({
        severity: 'BLOCKER',
        code: 'MAGNUSON_MOSS_TIE_IN_RISK',
        message: 'Magnuson-Moss Warranty Act (15 U.S.C. §2302(c)) prohibits illegal tie-in or "warranty void if seal broken / third-party repair" clauses.',
      });
      break;
    }
  }

  const failureBps = Number(policy.expectedFailureRateBps ?? 0);
  if (!Number.isInteger(failureBps) || failureBps < 0 || failureBps > 5000) {
    findings.push({
      severity: 'BLOCKER',
      code: 'INVALID_FAILURE_RATE_BPS',
      message: 'expectedFailureRateBps must be an integer between 0 and 5000 (0%-50%).',
    });
  }

  const recoveryBps = Number(policy.supplierRecoveryBps ?? 0);
  if (!Number.isInteger(recoveryBps) || recoveryBps < 0 || recoveryBps > 10000) {
    findings.push({
      severity: 'BLOCKER',
      code: 'INVALID_SUPPLIER_RECOVERY_BPS',
      message: 'supplierRecoveryBps must be an integer between 0 and 10000 (0%-100%).',
    });
  }

  const maxClaims = Number(policy.maxClaimsPerSerial ?? 1);
  if (!Number.isInteger(maxClaims) || maxClaims < 1 || maxClaims > 20) {
    findings.push({
      severity: 'BLOCKER',
      code: 'INVALID_MAX_CLAIMS',
      message: 'maxClaimsPerSerial must be an integer between 1 and 20.',
    });
  }

  const claimCost = Number(policy.expectedClaimCostCents ?? 0);
  if (!Number.isInteger(claimCost) || claimCost < 0) {
    findings.push({
      severity: 'BLOCKER',
      code: 'INVALID_EXPECTED_CLAIM_COST',
      message: 'expectedClaimCostCents must be a non-negative integer.',
    });
  }

  if (policy.prorated && durationMonths < 12) {
    findings.push({
      severity: 'WARNING',
      code: 'SHORT_PRORATED_TERM',
      message: 'Prorated schedules under 12 months may trigger state consumer disclosure friction.',
    });
  }

  const blockers = findings.filter((f) => f.severity === 'BLOCKER');
  const warnings = findings.filter((f) => f.severity === 'WARNING');
  return {
    passed: blockers.length === 0,
    blockerCount: blockers.length,
    warningCount: warnings.length,
    findings,
  };
}

function createPolicy(state, actor, input) {
  if (!Array.isArray(state.policies)) state.policies = [];
  const skuPrefix = String(input.skuPrefix || '').trim().toUpperCase();
  const name = String(input.name || '').trim();
  if (!skuPrefix || !name) {
    const err = new Error('skuPrefix and name are required');
    err.status = 400;
    err.code = 'INVALID_POLICY_INPUT';
    throw err;
  }

  const policy = {
    id: input.id || randomId('pol'),
    name,
    skuPrefix,
    accountingType: String(input.accountingType || 'STANDARD_ASSURANCE').toUpperCase(),
    consumerProduct: Boolean(input.consumerProduct),
    durationMonths: Number(input.durationMonths ?? 24),
    graceDays: Number(input.graceDays ?? 14),
    coveredRegions: Array.isArray(input.coveredRegions) && input.coveredRegions.length > 0
      ? input.coveredRegions.map((r) => String(r).toUpperCase())
      : ['GLOBAL'],
    transferable: input.transferable !== false,
    prorated: Boolean(input.prorated),
    deductibleCents: Number(toBigIntCents(input.deductibleCents ?? 0, 'deductibleCents')),
    maxClaimsPerSerial: Number(input.maxClaimsPerSerial ?? 3),
    highValueThresholdCents: Number(toBigIntCents(input.highValueThresholdCents ?? 50000, 'highValueThresholdCents')),
    expectedFailureRateBps: Number(input.expectedFailureRateBps ?? 350),
    expectedClaimCostCents: Number(toBigIntCents(input.expectedClaimCostCents ?? 25000, 'expectedClaimCostCents')),
    supplierRecoveryBps: Number(input.supplierRecoveryBps ?? 0),
    ntfFeeCents: Number(toBigIntCents(input.ntfFeeCents ?? 7500, 'ntfFeeCents')),
    epidemicThresholdBps: Number(input.epidemicThresholdBps ?? 800),
    termsText: String(input.termsText || 'Covers manufacturing and material defects under normal commercial operation.').trim(),
    status: 'DRAFT',
    createdBy: actorLabel(actor),
    createdAt: input.createdAt || new Date().toISOString(),
  };

  policy.lint = lintPolicy(policy);
  if (input.publishImmediately) {
    if (!policy.lint.passed) {
      const err = new Error(`Policy failed static compliance lint: ${policy.lint.findings.map((f) => f.code).join(', ')}`);
      err.status = 409;
      err.code = 'POLICY_LINT_BLOCKED';
      err.details = policy.lint;
      throw err;
    }
    policy.status = 'ACTIVE';
    policy.publishedAt = new Date().toISOString();
    policy.publishedBy = actorLabel(actor);
  }

  state.policies.push(policy);
  appendAudit(state, {
    action: 'policy.created',
    actor,
    targetId: policy.id,
    details: { skuPrefix: policy.skuPrefix, accountingType: policy.accountingType, status: policy.status, lintPassed: policy.lint.passed },
  });
  return policy;
}

function publishPolicy(state, actor, policyId) {
  const policy = (state.policies || []).find((p) => p.id === policyId);
  if (!policy) {
    const err = new Error('Warranty policy not found');
    err.status = 404;
    err.code = 'POLICY_NOT_FOUND';
    throw err;
  }
  const lint = lintPolicy(policy);
  policy.lint = lint;
  if (!lint.passed) {
    const err = new Error(`Policy cannot be published while lint blockers remain: ${lint.findings.filter((f) => f.severity === 'BLOCKER').map((f) => f.code).join(', ')}`);
    err.status = 409;
    err.code = 'POLICY_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }
  policy.status = 'ACTIVE';
  policy.publishedAt = new Date().toISOString();
  policy.publishedBy = actorLabel(actor);
  appendAudit(state, {
    action: 'policy.published',
    actor,
    targetId: policy.id,
    details: { skuPrefix: policy.skuPrefix, accountingType: policy.accountingType },
  });
  return policy;
}

function registerSerial(state, actor, input) {
  if (!Array.isArray(state.serials)) state.serials = [];
  const serialNumber = String(input.serialNumber || '').trim().toUpperCase();
  if (!serialNumber || serialNumber.length < 4) {
    const err = new Error('Valid serialNumber (>=4 chars) is required');
    err.status = 400;
    err.code = 'INVALID_SERIAL_NUMBER';
    throw err;
  }
  if (state.serials.some((s) => s.serialNumber === serialNumber)) {
    const err = new Error(`Serial number ${serialNumber} is already registered`);
    err.status = 409;
    err.code = 'DUPLICATE_SERIAL';
    throw err;
  }
  const policy = (state.policies || []).find((p) => p.id === input.policyId);
  if (!policy) {
    const err = new Error('Referenced warranty policy not found');
    err.status = 404;
    err.code = 'POLICY_NOT_FOUND';
    throw err;
  }
  const customer = (state.customers || []).find((c) => c.id === input.customerId);
  if (!customer) {
    const err = new Error('Referenced customer account not found');
    err.status = 404;
    err.code = 'CUSTOMER_NOT_FOUND';
    throw err;
  }

  const shippedAt = input.shippedAt || new Date().toISOString();
  const purchasedAt = input.purchasedAt || shippedAt;
  if (Date.parse(purchasedAt) < Date.parse(shippedAt) - 30 * 24 * 60 * 60 * 1000) {
    const err = new Error('purchasedAt cannot precede shippedAt by more than 30 days');
    err.status = 422;
    err.code = 'INVALID_PURCHASE_DATE';
    throw err;
  }

  const salePriceCents = Number(toBigIntCents(input.salePriceCents ?? 150000, 'salePriceCents'));
  const extendedPriceCents = Number(toBigIntCents(input.extendedPriceCents ?? 0, 'extendedPriceCents'));
  const extendedPolicyId = input.extendedPolicyId || null;
  let extendedExpiryAt = null;
  if (extendedPolicyId) {
    const extPol = (state.policies || []).find((p) => p.id === extendedPolicyId && p.accountingType === 'EXTENDED_SERVICE');
    if (!extPol) {
      const err = new Error('Extended service policy not found or not EXTENDED_SERVICE');
      err.status = 404;
      err.code = 'EXTENDED_POLICY_NOT_FOUND';
      throw err;
    }
    const baseExpiry = addMonthsIso(purchasedAt, policy.durationMonths);
    extendedExpiryAt = addMonthsIso(baseExpiry, extPol.durationMonths);
  }

  const country = String(input.country || customer.country || 'US').toUpperCase();
  const region = String(input.region || customer.region || resolveRegionForCountry(country)).toUpperCase();
  const status = String(input.status || 'ACTIVE').toUpperCase();
  if (!VALID_SERIAL_STATUSES.has(status)) {
    const err = new Error(`Invalid serial status: ${status}`);
    err.status = 400;
    err.code = 'INVALID_SERIAL_STATUS';
    throw err;
  }

  const unit = {
    id: input.id || randomId('ser'),
    serialNumber,
    sku: String(input.sku || `${policy.skuPrefix}-001`).trim().toUpperCase(),
    productName: String(input.productName || policy.name).trim(),
    lotCode: String(input.lotCode || 'LOT-2026-GEN').trim().toUpperCase(),
    supplierId: String(input.supplierId || 'sup_default').trim(),
    supplierName: String(input.supplierName || 'Primary Contract Manufacturer').trim(),
    policyId: policy.id,
    extendedPolicyId,
    extendedPriceCents,
    extendedExpiryAt,
    customerId: customer.id,
    originalCustomerId: customer.id,
    transferred: false,
    country,
    region,
    salePriceCents,
    shippedAt,
    purchasedAt,
    periodKey: String(input.periodKey || derivePeriodKey(shippedAt)),
    warrantyExpiryAt: addMonthsIso(purchasedAt, policy.durationMonths),
    status,
    registeredBy: actorLabel(actor),
    registeredAt: new Date().toISOString(),
  };

  state.serials.push(unit);
  appendAudit(state, {
    action: 'serial.registered',
    actor,
    customerId: customer.id,
    targetId: unit.serialNumber,
    details: { sku: unit.sku, lotCode: unit.lotCode, policyId: policy.id, region: unit.region, periodKey: unit.periodKey },
  });
  return unit;
}

function transferSerialOwnership(state, actor, serialNumber, newCustomerId) {
  const sn = String(serialNumber || '').trim().toUpperCase();
  const unit = (state.serials || []).find((s) => s.serialNumber === sn);
  if (!unit) {
    const err = new Error('Serial number not found');
    err.status = 404;
    err.code = 'SERIAL_NOT_FOUND';
    throw err;
  }
  const newCustomer = (state.customers || []).find((c) => c.id === newCustomerId);
  if (!newCustomer) {
    const err = new Error('Target customer not found');
    err.status = 404;
    err.code = 'CUSTOMER_NOT_FOUND';
    throw err;
  }
  const prevCustomerId = unit.customerId;
  unit.customerId = newCustomer.id;
  unit.transferred = true;
  unit.transferredAt = new Date().toISOString();
  appendAudit(state, {
    action: 'serial.transferred',
    actor,
    customerId: newCustomer.id,
    targetId: unit.serialNumber,
    details: { fromCustomerId: prevCustomerId, toCustomerId: newCustomer.id },
  });
  return unit;
}

function updateSerialStatus(state, actor, serialNumber, status, reason = '') {
  const sn = String(serialNumber || '').trim().toUpperCase();
  const next = String(status || '').toUpperCase();
  if (!VALID_SERIAL_STATUSES.has(next)) {
    const err = new Error(`Invalid serial status: ${next}`);
    err.status = 400;
    err.code = 'INVALID_SERIAL_STATUS';
    throw err;
  }
  const unit = (state.serials || []).find((s) => s.serialNumber === sn);
  if (!unit) {
    const err = new Error('Serial number not found');
    err.status = 404;
    err.code = 'SERIAL_NOT_FOUND';
    throw err;
  }
  const prev = unit.status;
  unit.status = next;
  unit.statusReason = String(reason || '').trim();
  appendAudit(state, {
    action: 'serial.status_updated',
    actor,
    customerId: unit.customerId,
    targetId: unit.serialNumber,
    details: { previousStatus: prev, status: next, reason: unit.statusReason },
  });
  return unit;
}

function derivePeriodKey(isoDate) {
  const d = new Date(isoDate || Date.now());
  const yr = d.getUTCFullYear();
  const q = Math.floor(d.getUTCMonth() / 3) + 1;
  return `${yr}-Q${q}`;
}

function evaluateEntitlement(state, serialNumber, options = {}) {
  const sn = String(serialNumber || '').trim().toUpperCase();
  const unit = (state.serials || []).find((s) => s.serialNumber === sn);
  if (!unit) {
    return {
      serialNumber: sn,
      found: false,
      eligible: false,
      coverageTier: 'UNREGISTERED',
      coverageBps: 0,
      reasons: ['SERIAL_NOT_FOUND'],
    };
  }
  const policy = (state.policies || []).find((p) => p.id === unit.policyId);
  if (!policy) {
    return {
      serialNumber: sn,
      found: true,
      eligible: false,
      coverageTier: 'NO_POLICY',
      coverageBps: 0,
      reasons: ['POLICY_NOT_FOUND'],
    };
  }

  const claimDateIso = options.claimDate || new Date().toISOString();
  const claimCountry = String(options.claimCountry || unit.country || 'US').toUpperCase();
  const claimRegion = String(options.claimRegion || resolveRegionForCountry(claimCountry)).toUpperCase();
  const reasons = [];

  if (unit.status === 'STOLEN') {
    reasons.push('SERIAL_BLACKLISTED_STOLEN');
  } else if (unit.status === 'SCRAPPED') {
    reasons.push('SERIAL_SCRAPPED_VOID');
  }

  if (unit.transferred && !policy.transferable) {
    reasons.push('UNAUTHORIZED_TRANSFER');
  }

  const daysSinceShip = daysBetween(unit.shippedAt, claimDateIso);
  if (daysSinceShip !== null && daysSinceShip < 0) {
    reasons.push('BACKDATED_CLAIM_BEFORE_SHIPMENT');
  }

  const allowedRegions = Array.isArray(policy.coveredRegions) ? policy.coveredRegions : ['GLOBAL'];
  const regionAllowed = allowedRegions.includes('GLOBAL') || allowedRegions.includes(claimRegion) || allowedRegions.includes(claimCountry);
  const greyMarketMismatch = claimRegion !== unit.region && !allowedRegions.includes('GLOBAL');
  if (!regionAllowed || greyMarketMismatch) {
    reasons.push('GREY_MARKET_REGION_MISMATCH');
  }

  const priorClaims = (state.claims || []).filter(
    (c) => c.serialNumber === sn && c.status !== 'DENIED' && c.status !== 'CANCELLED'
  );
  if (priorClaims.length >= policy.maxClaimsPerSerial) {
    reasons.push('MAX_CLAIMS_EXCEEDED');
  }

  const graceMs = Number(policy.graceDays || 0) * 24 * 60 * 60 * 1000;
  const claimTs = Date.parse(claimDateIso);
  const baseExpiryTs = Date.parse(unit.warrantyExpiryAt);
  const extExpiryTs = unit.extendedExpiryAt ? Date.parse(unit.extendedExpiryAt) : 0;

  let coverageTier = 'OUT_OF_WARRANTY';
  let coverageBps = 0;
  let activePolicy = policy;
  let daysRemaining = Math.floor((baseExpiryTs - claimTs) / (24 * 60 * 60 * 1000));

  if (claimTs <= baseExpiryTs + graceMs) {
    coverageTier = claimTs <= baseExpiryTs ? 'STANDARD_ASSURANCE' : 'GRACE_WINDOW';
    if (policy.prorated) {
      const totalDays = Math.max(1, daysBetween(unit.purchasedAt, unit.warrantyExpiryAt) || 365);
      const elapsedDays = Math.max(0, daysBetween(unit.purchasedAt, claimDateIso) || 0);
      const remainingDays = Math.max(0, totalDays - elapsedDays);
      coverageBps = Number(divRoundHalfUp(BigInt(remainingDays) * 10000n, BigInt(totalDays)));
      if (coverageBps < 1000 && coverageTier === 'GRACE_WINDOW') coverageBps = 1000;
    } else {
      coverageBps = 10000;
    }
  } else if (extExpiryTs && claimTs <= extExpiryTs + graceMs) {
    coverageTier = 'EXTENDED_SERVICE';
    coverageBps = 10000;
    daysRemaining = Math.floor((extExpiryTs - claimTs) / (24 * 60 * 60 * 1000));
    const extPol = (state.policies || []).find((p) => p.id === unit.extendedPolicyId);
    if (extPol) activePolicy = extPol;
  } else {
    reasons.push('WARRANTY_EXPIRED');
  }

  const eligible = reasons.length === 0 && coverageBps > 0;
  return {
    serialNumber: unit.serialNumber,
    found: true,
    eligible,
    coverageTier,
    accountingType: activePolicy.accountingType,
    coverageBps,
    deductibleCents: activePolicy.deductibleCents,
    highValueThresholdCents: activePolicy.highValueThresholdCents,
    supplierRecoveryBps: policy.supplierRecoveryBps,
    daysRemaining,
    warrantyExpiryAt: unit.warrantyExpiryAt,
    extendedExpiryAt: unit.extendedExpiryAt,
    priorClaimCount: priorClaims.length,
    maxClaimsPerSerial: policy.maxClaimsPerSerial,
    authorizedRegion: unit.region,
    claimRegion,
    lotCode: unit.lotCode,
    supplierId: unit.supplierId,
    customerId: unit.customerId,
    policyId: activePolicy.id,
    reasons,
  };
}

function computeLotHealth(state, options = {}) {
  const maxPeriodKey = options && options.maxPeriodKey ? String(options.maxPeriodKey).trim() : null;
  const lots = new Map();
  for (const unit of state.serials || []) {
    if (maxPeriodKey && unit.periodKey && String(unit.periodKey) > maxPeriodKey) continue;
    const code = unit.lotCode || 'UNASSIGNED';
    if (!lots.has(code)) {
      const pol = (state.policies || []).find((p) => p.id === unit.policyId);
      lots.set(code, {
        lotCode: code,
        sku: unit.sku,
        supplierId: unit.supplierId,
        supplierName: unit.supplierName,
        shippedUnits: 0,
        failedUnits: new Set(),
        ntfCount: 0,
        failureCodes: {},
        epidemicThresholdBps: pol ? Number(pol.epidemicThresholdBps || 800) : 800,
      });
    }
    lots.get(code).shippedUnits++;
  }

  for (const claim of state.claims || []) {
    if (maxPeriodKey && claim.periodKey && String(claim.periodKey) > maxPeriodKey) continue;
    const unit = (state.serials || []).find((s) => s.serialNumber === claim.serialNumber);
    if (!unit) continue;
    const lot = lots.get(unit.lotCode || 'UNASSIGNED');
    if (!lot) continue;
    if (claim.status === 'DENIED') continue;
    if (claim.inspection && claim.inspection.ntfFound) {
      lot.ntfCount++;
      continue;
    }
    lot.failedUnits.add(claim.serialNumber);
    const fcode = claim.failureCode || 'UNSPECIFIED';
    lot.failureCodes[fcode] = (lot.failureCodes[fcode] || 0) + 1;
  }

  const results = [];
  for (const lot of lots.values()) {
    const failedCount = lot.failedUnits.size;
    const failureRateBps = lot.shippedUnits > 0
      ? Number(divRoundHalfUp(BigInt(failedCount) * 10000n, BigInt(lot.shippedUnits)))
      : 0;
    const dominantFailure = Object.entries(lot.failureCodes).sort((a, b) => b[1] - a[1])[0] || null;
    const epidemicAlert = failedCount >= 2 && lot.shippedUnits >= 3 && failureRateBps >= lot.epidemicThresholdBps;
    results.push({
      lotCode: lot.lotCode,
      sku: lot.sku,
      supplierId: lot.supplierId,
      supplierName: lot.supplierName,
      shippedUnits: lot.shippedUnits,
      failedUnits: failedCount,
      ntfCount: lot.ntfCount,
      failureRateBps,
      epidemicThresholdBps: lot.epidemicThresholdBps,
      dominantFailureCode: dominantFailure ? dominantFailure[0] : null,
      dominantFailureCount: dominantFailure ? dominantFailure[1] : 0,
      epidemicAlert,
      severity: epidemicAlert ? 'CRITICAL_EPIDEMIC' : (failureRateBps >= Math.floor(lot.epidemicThresholdBps / 2) ? 'WATCH' : 'HEALTHY'),
    });
  }
  return results.sort((a, b) => b.failureRateBps - a.failureRateBps);
}

module.exports = {
  VALID_ACCOUNTING_TYPES,
  VALID_SERIAL_STATUSES,
  addMonthsIso,
  daysBetween,
  derivePeriodKey,
  lintPolicy,
  createPolicy,
  publishPolicy,
  registerSerial,
  transferSerialOwnership,
  updateSerialStatus,
  evaluateEntitlement,
  computeLotHealth,
};
