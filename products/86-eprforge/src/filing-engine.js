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
const { getRegimeOrThrow, evaluateDeMinimis } = require('./regime-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function prepareDeclaration(state, actor, input) {
  if (!Array.isArray(state.declarations)) state.declarations = [];
  if (!Array.isArray(state.journalEntries)) state.journalEntries = [];
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global EPR Audit Freeze is active; cannot prepare PRO declarations');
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

  const existingCertified = state.declarations.find(
    (d) => d.jurisdictionCode === regime.code && d.reportingPeriod === reportingPeriod && d.status === 'CERTIFIED'
  );
  if (existingCertified) {
    const err = new Error(`PRO declaration for ${regime.code} ${reportingPeriod} is already certified & locked`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const batches = (state.salesVolumes || []).filter(
    (s) => s.jurisdictionCode === regime.code && s.reportingPeriod === reportingPeriod
  );
  if (batches.length === 0) {
    const err = new Error(`No placed-on-market sales batches found for ${regime.code} ${reportingPeriod}`);
    err.status = 400;
    err.code = 'NO_SALES_DATA_FOR_PERIOD';
    throw err;
  }

  const registration = (state.registrations || []).find(
    (r) => r.jurisdictionCode === regime.code && r.status === 'ACTIVE'
  );

  const materialMap = new Map();
  let totalUnits = 0n;
  let totalGrams = 0n;
  let totalBaseFeeCents = 0n;
  let totalBonusCents = 0n;
  let totalMalusCents = 0n;
  let totalNetFeeCents = 0n;
  const uncertifiedSkus = new Set();
  const prohibitedSkus = new Set();

  for (const b of batches) {
    totalUnits += BigInt(b.unitsSold);
    const bom = (state.boms || []).find((x) => x.id === b.bomId);
    if (!bom || bom.status !== 'CERTIFIED') {
      uncertifiedSkus.add(b.skuCode);
    }
    for (const line of b.lineBreakdown) {
      if (line.prohibitedInJurisdiction) prohibitedSkus.add(b.skuCode);
      totalGrams += BigInt(line.placedGrams);
      totalBaseFeeCents += BigInt(line.baseFeeCents);
      totalBonusCents += BigInt(line.bonusCents);
      totalMalusCents += BigInt(line.malusCents);
      totalNetFeeCents += BigInt(line.netFeeCents);

      const prev = materialMap.get(line.materialCode) || {
        materialCode: line.materialCode,
        category: line.category,
        placedGrams: 0n,
        baseFeeCents: 0n,
        bonusCents: 0n,
        malusCents: 0n,
        netFeeCents: 0n,
      };
      prev.placedGrams += BigInt(line.placedGrams);
      prev.baseFeeCents += BigInt(line.baseFeeCents);
      prev.bonusCents += BigInt(line.bonusCents);
      prev.malusCents += BigInt(line.malusCents);
      prev.netFeeCents += BigInt(line.netFeeCents);
      materialMap.set(line.materialCode, prev);
    }
  }

  const annualRevenueCents =
    input.annualRevenueCents !== undefined
      ? Number(toBigIntInt(input.annualRevenueCents, 'annualRevenueCents'))
      : registration?.annualRevenueCents ?? 2500000000;

  const deMinimis = evaluateDeMinimis({
    jurisdictionCode: regime.code,
    annualRevenueCents,
    annualPlacedGrams: totalGrams,
  });

  const effectivePayableCents = deMinimis.exempt || deMinimis.status === 'SMALL_PRODUCER_REPORTING_ONLY' ? 0n : totalNetFeeCents;
  const effectiveMalusReserveCents =
    deMinimis.exempt || deMinimis.status === 'SMALL_PRODUCER_REPORTING_ONLY'
      ? 0n
      : totalMalusCents <= effectivePayableCents
        ? totalMalusCents
        : effectivePayableCents;
  const effectiveBasePayableCents = effectivePayableCents - effectiveMalusReserveCents;

  const materialSummary = Array.from(materialMap.values()).map((m) => ({
    materialCode: m.materialCode,
    category: m.category,
    placedGrams: Number(m.placedGrams),
    placedKg: Number((Number(m.placedGrams) / 1000).toFixed(3)),
    baseFeeCents: Number(m.baseFeeCents),
    bonusCents: Number(m.bonusCents),
    malusCents: Number(m.malusCents),
    netFeeCents: Number(m.netFeeCents),
  }));

  const declId = input.id || randomId('decl');
  const filingDigestSha256 = sha256Hex(
    canonicalJson({
      jurisdictionCode: regime.code,
      reportingPeriod,
      uin: registration?.uin || null,
      totalUnits: Number(totalUnits),
      totalGrams: Number(totalGrams),
      effectivePayableCents: Number(effectivePayableCents),
      materialSummary,
    })
  );

  // Strictly balanced Double-Entry Environmental Accrual GAAP Journal Entry
  const jeLines = [];
  if (effectivePayableCents > 0n) {
    jeLines.push({
      accountCode: '6420',
      accountName: `EPR Environmental Compliance Expense (${regime.code})`,
      debitCents: Number(effectivePayableCents),
      creditCents: 0,
    });
    if (effectiveBasePayableCents > 0n) {
      jeLines.push({
        accountCode: '2180',
        accountName: `Accrued PRO Fees Payable - ${regime.proAuthority}`,
        debitCents: 0,
        creditCents: Number(effectiveBasePayableCents),
      });
    }
    if (effectiveMalusReserveCents > 0n) {
      jeLines.push({
        accountCode: '2185',
        accountName: `Eco-Modulation Malus Penalty Reserve (${regime.code})`,
        debitCents: 0,
        creditCents: Number(effectiveMalusReserveCents),
      });
    }
  }
  const totalDebitsCents = jeLines.reduce((acc, l) => acc + l.debitCents, 0);
  const totalCreditsCents = jeLines.reduce((acc, l) => acc + l.creditCents, 0);

  const je = {
    id: randomId('je'),
    declarationId: declId,
    jurisdictionCode: regime.code,
    reportingPeriod,
    currency: regime.currency,
    balanced: totalDebitsCents === totalCreditsCents,
    totalDebitsCents,
    totalCreditsCents,
    lines: jeLines,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  const declaration = {
    id: declId,
    declarationNumber: String(input.declarationNumber || `PRO-${regime.code}-${reportingPeriod}`).toUpperCase(),
    jurisdictionCode: regime.code,
    regimeName: regime.name,
    proAuthority: registration?.proAuthority || regime.proAuthority,
    proUin: registration?.uin || null,
    currency: regime.currency,
    reportingPeriod,
    deMinimis,
    batchCount: batches.length,
    totalUnits: Number(totalUnits),
    totalPlacedGrams: Number(totalGrams),
    totalPlacedKg: Number((Number(totalGrams) / 1000).toFixed(3)),
    totalBaseFeeCents: Number(totalBaseFeeCents),
    totalBonusCents: Number(totalBonusCents),
    totalMalusCents: Number(totalMalusCents),
    totalNetFeeCents: Number(totalNetFeeCents),
    effectivePayableCents: Number(effectivePayableCents),
    uncertifiedSkus: Array.from(uncertifiedSkus),
    prohibitedSkus: Array.from(prohibitedSkus),
    materialSummary,
    journalEntryId: je.id,
    filingDigestSha256,
    status: 'PREPARED',
    preparedBy: actorLabel(actor),
    preparedById: actorIdentity(actor),
    preparedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  // Replace prior PREPARED draft for same jurisdiction+period if exists
  state.declarations = state.declarations.filter(
    (d) => !(d.jurisdictionCode === regime.code && d.reportingPeriod === reportingPeriod && d.status === 'PREPARED')
  );
  state.declarations.push(declaration);
  state.journalEntries.push(je);

  appendAudit(state, {
    action: 'declaration.prepared',
    actor,
    jurisdictionCode: regime.code,
    targetId: declaration.id,
    details: {
      reportingPeriod,
      proUin: declaration.proUin,
      totalPlacedGrams: declaration.totalPlacedGrams,
      effectivePayableCents: declaration.effectivePayableCents,
      balancedJe: je.balanced,
    },
  });
  return { declaration, journalEntry: je };
}

function certifyDeclaration(state, actor, declarationId) {
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global EPR Audit Freeze is active; PRO declaration certification is locked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const decl = (state.declarations || []).find((d) => d.id === declarationId);
  if (!decl) {
    const err = new Error('PRO declaration not found');
    err.status = 404;
    err.code = 'DECLARATION_NOT_FOUND';
    throw err;
  }
  if (decl.status === 'CERTIFIED') {
    const err = new Error('PRO declaration is already certified and period-locked');
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
  if (!decl.proUin && !decl.deMinimis?.exempt) {
    const err = new Error(`Missing active PRO UIN registration for ${decl.jurisdictionCode}`);
    err.status = 409;
    err.code = 'MISSING_PRO_UIN';
    throw err;
  }
  if (decl.prohibitedSkus && decl.prohibitedSkus.length > 0) {
    const err = new Error(`Declaration contains statutorily prohibited materials in ${decl.jurisdictionCode}: ${decl.prohibitedSkus.join(', ')}`);
    err.status = 409;
    err.code = 'PROHIBITED_MATERIAL_IN_DECLARATION';
    throw err;
  }
  if (decl.uncertifiedSkus && decl.uncertifiedSkus.length > 0) {
    const err = new Error(`All SKUs in declaration must have certified EPRB1 BOMs first: ${decl.uncertifiedSkus.join(', ')}`);
    err.status = 409;
    err.code = 'UNCERTIFIED_SKU_BOM';
    throw err;
  }
  if (actorIdentity(actor) === decl.preparedById) {
    const err = new Error('Strict SoD violation: declaration preparer cannot self-certify PRO filing');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'EPRD1', {
    declarationId: decl.id,
    declarationNumber: decl.declarationNumber,
    jurisdictionCode: decl.jurisdictionCode,
    reportingPeriod: decl.reportingPeriod,
    proUin: decl.proUin,
    totalPlacedGrams: decl.totalPlacedGrams,
    effectivePayableCents: decl.effectivePayableCents,
    currency: decl.currency,
    filingDigestSha256: decl.filingDigestSha256,
    certifiedBy: actorLabel(actor),
  });

  decl.status = 'CERTIFIED';
  decl.certifiedBy = actorLabel(actor);
  decl.certifiedById = actorIdentity(actor);
  decl.certifiedAt = cert.issuedAt;
  decl.certificate = cert;

  appendAudit(state, {
    action: 'declaration.certified',
    actor,
    jurisdictionCode: decl.jurisdictionCode,
    targetId: decl.id,
    details: {
      declarationNumber: decl.declarationNumber,
      reportingPeriod: decl.reportingPeriod,
      effectivePayableCents: decl.effectivePayableCents,
      certKid: cert.kid,
    },
  });
  return decl;
}

function createExceptionWaiver(state, actor, input) {
  if (!Array.isArray(state.exceptions)) state.exceptions = [];
  const jurisdictionCode = getRegimeOrThrow(input.jurisdictionCode).code;
  const waiverType = String(input.waiverType || 'TEMPORARY_BOM_GRACE').trim().toUpperCase();
  if (waiverType === 'STATUTORY_BAN_BYPASS' || waiverType === 'PROHIBITED_MATERIAL_BYPASS') {
    const err = new Error('Statutory material prohibitions (e.g. CA SB 54 EPS ban) cannot be waived');
    err.status = 409;
    err.code = 'STATUTORY_WAIVER_FORBIDDEN';
    throw err;
  }

  const waiver = {
    id: input.id || randomId('waiv'),
    jurisdictionCode,
    skuCode: input.skuCode ? String(input.skuCode).trim().toUpperCase() : null,
    waiverType,
    justification: String(input.justification || 'Temporary marketplace compliance grace period pending lab re-test').trim(),
    expiresAt: String(input.expiresAt || '2026-12-31T23:59:59Z'),
    status: 'PENDING',
    requestedBy: actorLabel(actor),
    requestedById: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    revokedAt: null,
    certificate: null,
  };

  state.exceptions.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    jurisdictionCode,
    targetId: waiver.id,
    details: { skuCode: waiver.skuCode, waiverType },
  });
  return waiver;
}

function approveExceptionWaiver(state, actor, waiverId) {
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global EPR Audit Freeze is active; waivers cannot be approved');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const w = (state.exceptions || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Exception waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (actorIdentity(actor) === w.requestedById) {
    const err = new Error('Strict SoD violation: waiver requester cannot self-approve exception');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'EPRW1', {
    waiverId: w.id,
    jurisdictionCode: w.jurisdictionCode,
    skuCode: w.skuCode,
    waiverType: w.waiverType,
    expiresAt: w.expiresAt,
    approvedBy: actorLabel(actor),
  });

  w.status = 'APPROVED';
  w.approvedBy = actorLabel(actor);
  w.approvedAt = cert.issuedAt;
  w.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    jurisdictionCode: w.jurisdictionCode,
    targetId: w.id,
    details: { skuCode: w.skuCode, waiverType: w.waiverType, certKid: cert.kid },
  });
  return w;
}

function revokeExceptionWaiver(state, actor, waiverId, reason) {
  const w = (state.exceptions || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Exception waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  w.status = 'REVOKED';
  w.revokedBy = actorLabel(actor);
  w.revokedAt = new Date().toISOString();
  w.revokeReason = String(reason || 'Compliance waiver revoked by governance').trim();
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    jurisdictionCode: w.jurisdictionCode,
    targetId: w.id,
    details: { skuCode: w.skuCode, reason: w.revokeReason },
  });
  return w;
}

function setGlobalAuditFreeze(state, actor, enabled, reason) {
  if (!state.governance) state.governance = {};
  state.governance.globalAuditFreeze = Boolean(enabled);
  state.governance.freezeReason = enabled ? String(reason || 'Regulatory PRO/ZSVR/CAA Audit Freeze Active') : null;
  state.governance.freezeUpdatedBy = actorLabel(actor);
  state.governance.freezeUpdatedAt = new Date().toISOString();
  appendAudit(state, {
    action: enabled ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_released',
    actor,
    details: { reason: state.governance.freezeReason },
  });
  return state.governance;
}

function evaluateMarketplaceGate(state, { skuCode, jurisdictionCode, reportingPeriod = null }) {
  const regime = getRegimeOrThrow(jurisdictionCode);
  const cleanSku = String(skuCode || '').trim().toUpperCase();
  const bom = (state.boms || []).find((b) => b.skuCode === cleanSku);
  const blockers = [];

  if (state.governance?.globalAuditFreeze) {
    blockers.push({ code: 'GLOBAL_AUDIT_FREEZE', message: state.governance.freezeReason || 'Global EPR Audit Freeze active' });
  }

  const activeReg = (state.registrations || []).find(
    (r) => r.jurisdictionCode === regime.code && r.status === 'ACTIVE'
  );
  if (!activeReg) {
    blockers.push({
      code: 'MISSING_PRO_UIN',
      message: `No active ${regime.code} PRO registration UIN on file — Amazon/EU marketplace delisting risk`,
    });
  }

  const activeWaiver = (state.exceptions || []).find(
    (w) =>
      w.status === 'APPROVED' &&
      w.jurisdictionCode === regime.code &&
      (!w.skuCode || w.skuCode === cleanSku) &&
      Date.parse(w.expiresAt) > Date.now()
  );

  if (!bom) {
    blockers.push({ code: 'SKU_BOM_NOT_FOUND', message: `SKU ${cleanSku} has no registered packaging BOM` });
  } else {
    // Statutory material bans can NEVER be waived
    const hasProhibited = bom.components.some((c) => regime.prohibitedMaterials.includes(c.materialCode));
    if (hasProhibited) {
      blockers.push({
        code: 'PROHIBITED_MATERIAL_IN_JURISDICTION',
        message: `SKU ${cleanSku} contains statutorily prohibited packaging material in ${regime.code}`,
      });
    }
    if (bom.status !== 'CERTIFIED' && !activeWaiver) {
      blockers.push({
        code: 'SKU_BOM_UNCERTIFIED',
        message: `SKU ${cleanSku} packaging BOM is ${bom.status}; Dual-Control EPRB1 certification required`,
      });
    }
    if (regime.requiresTrimanLabel && !bom.hasTrimanLabel && !activeWaiver) {
      blockers.push({
        code: 'FR_MISSING_TRIMAN_INFOTRI',
        message: `SKU ${cleanSku} missing mandatory France AGEC Triman/Info-Tri marking`,
      });
    }
  }

  if (reportingPeriod) {
    const period = String(reportingPeriod).trim().toUpperCase();
    const certifiedDecl = (state.declarations || []).find(
      (d) => d.jurisdictionCode === regime.code && d.reportingPeriod === period && d.status === 'CERTIFIED'
    );
    if (!certifiedDecl && !activeWaiver) {
      blockers.push({
        code: 'DECLARATION_NOT_CERTIFIED',
        message: `No certified EPRD1 PRO declaration found for ${regime.code} ${period}`,
      });
    }
  }

  return {
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    skuCode: cleanSku,
    jurisdictionCode: regime.code,
    proUin: activeReg?.uin || null,
    bomStatus: bom?.status || 'MISSING',
    waiverApplied: activeWaiver ? activeWaiver.id : null,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function runComplianceRadar(state, actor, { asOfDate = '2026-12-06', force = false } = {}) {
  if (!state.radar) state.radar = {};
  if (state.radar.lastRunAt && !force) {
    const elapsed = Date.now() - Date.parse(state.radar.lastRunAt);
    if (elapsed < RADAR_COOLDOWN_MS) {
      const err = new Error('Compliance Posture Radar is within 24-hour cooldown window (use force=true as ADMIN to override)');
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      throw err;
    }
  }

  const boms = state.boms || [];
  const declarations = state.declarations || [];
  const registrations = state.registrations || [];
  const sales = state.salesVolumes || [];

  const totalPlacedGrams = sales.reduce((acc, s) => acc + s.totalPlacedGrams, 0);
  const totalMalusExposureCents = sales.reduce((acc, s) => acc + s.totalMalusCents, 0);
  const totalBonusSavedCents = sales.reduce((acc, s) => acc + s.totalBonusCents, 0);
  const totalNetFeeCents = sales.reduce((acc, s) => acc + s.totalNetFeeCents, 0);
  const certifiedBoms = boms.filter((b) => b.status === 'CERTIFIED').length;
  const uncertifiedBoms = boms.length - certifiedBoms;
  const certifiedDeclarations = declarations.filter((d) => d.status === 'CERTIFIED').length;
  const pendingDeclarations = declarations.filter((d) => d.status !== 'CERTIFIED').length;

  const alerts = [];
  if (uncertifiedBoms > 0) {
    alerts.push({ severity: 'HIGH', code: 'UNCERTIFIED_BOMS_PRESENT', message: `${uncertifiedBoms} SKU BOM(s) pending EPRB1 certification` });
  }
  if (totalMalusExposureCents > 0) {
    alerts.push({ severity: 'MEDIUM', code: 'ECO_MALUS_EXPOSURE', message: `Active PVC/Carbon-Black/Composite malus penalties totaling ${totalMalusExposureCents} cents` });
  }
  if (pendingDeclarations > 0) {
    alerts.push({ severity: 'HIGH', code: 'PENDING_PRO_FILINGS', message: `${pendingDeclarations} prepared PRO declaration(s) awaiting CFO Dual-Control certification` });
  }

  const metrics = {
    asOfDate,
    activeRegistrations: registrations.filter((r) => r.status === 'ACTIVE').length,
    totalBoms: boms.length,
    certifiedBoms,
    uncertifiedBoms,
    certifiedDeclarations,
    pendingDeclarations,
    totalPlacedGrams,
    totalNetFeeCents,
    totalBonusSavedCents,
    totalMalusExposureCents,
    alertCount: alerts.length,
  };

  const cert = signCertificate(state, 'EPRS1', {
    ...metrics,
    evaluatedBy: actorLabel(actor),
  });

  state.radar = {
    lastRunAt: cert.issuedAt,
    asOfDate,
    metrics,
    alerts,
    certificate: cert,
  };

  appendAudit(state, {
    action: 'radar.executed',
    actor,
    details: { ...metrics, certKid: cert.kid },
  });
  return state.radar;
}

module.exports = {
  prepareDeclaration,
  certifyDeclaration,
  createExceptionWaiver,
  approveExceptionWaiver,
  revokeExceptionWaiver,
  setGlobalAuditFreeze,
  evaluateMarketplaceGate,
  runComplianceRadar,
};
