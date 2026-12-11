'use strict';

const {
  randomId,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  toBigIntInt,
  canAccessRegion,
} = require('./security');
const { calculateBomMineralRollup } = require('./smelter-engine');
const { assertNotAuditFrozen, assertYearNotLocked } = require('./cmrt-engine');

const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;
const FORBIDDEN_WAIVER_TYPES = new Set(['UFLPA_FORCED_LABOR', 'SANCTIONED_SMELTER']);

function getLatestSupplierDeclaration(state, supplierId, reportingYear, templateType = null) {
  const yr = Number(reportingYear);
  const matches = (state.declarations || []).filter(
    (d) =>
      d.supplierId === supplierId &&
      Number(d.reportingYear) === yr &&
      (!templateType || d.templateType === templateType)
  );
  if (matches.length === 0) return null;
  matches.sort((a, b) => {
    if (a.status === 'CERTIFIED' && b.status !== 'CERTIFIED') return -1;
    if (b.status === 'CERTIFIED' && a.status !== 'CERTIFIED') return 1;
    return Number(b.revision || 0) - Number(a.revision || 0);
  });
  return matches[0];
}

function getActiveWaiver(state, { productId = null, supplierId = null, waiverType = null }) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.status === 'APPROVED' &&
      (!w.expiresAt || Date.parse(w.expiresAt) > now) &&
      (!productId || !w.productId || w.productId === productId) &&
      (!supplierId || !w.supplierId || w.supplierId === supplierId) &&
      (!waiverType || w.waiverType === waiverType)
  );
}

function evaluateProductCompliance(state, product, reportingYear = 2026) {
  const yr = Number(reportingYear);
  const smelterByCid = new Map((state.smelters || []).map((s) => [s.cid, s]));
  const bom = Array.isArray(product.bomComponents) ? product.bomComponents : [];

  const rollupLines = [];
  const missingSuppliers = [];
  const uncertifiedSuppliers = [];
  const highRiskSmelters = [];
  const nonConformantWithoutCap = [];
  const overdueCaps = [];
  const todayIso = new Date().toISOString().slice(0, 10);

  for (const comp of bom) {
    const decl = getLatestSupplierDeclaration(state, comp.supplierId, yr);
    const sup = (state.suppliers || []).find((s) => s.id === comp.supplierId);
    const supLabel = sup ? sup.supplierCode : comp.supplierId;

    if (!decl) {
      if (!missingSuppliers.includes(supLabel)) missingSuppliers.push(supLabel);
      rollupLines.push({
        partNumber: comp.partNumber,
        supplierId: comp.supplierId,
        mineral: comp.mineral,
        componentMassGrams: comp.componentMassGrams,
        mineralMassGrams: comp.mineralMassGrams,
        declarationCertified: false,
        recycledBps: 0,
        smelterStatuses: [],
        coveredCountryExposed: false,
        uflpaRisk: false,
      });
      continue;
    }

    if (decl.status !== 'CERTIFIED') {
      if (!uncertifiedSuppliers.includes(supLabel)) uncertifiedSuppliers.push(supLabel);
    }

    const statuses = [];
    for (const cid of decl.smelterCids || []) {
      const sm = smelterByCid.get(cid);
      if (!sm) {
        statuses.push('OUTREACH_REQUIRED');
        continue;
      }
      statuses.push(sm.rmapStatus);

      if (sm.rmapStatus === 'UFLPA_ENTITY_LIST' || sm.uflpaPresumption) {
        highRiskSmelters.push({ cid: sm.cid, name: sm.name, reason: 'UFLPA_ENTITY_LIST', supplierCode: supLabel });
      } else if (sm.rmapStatus === 'HIGH_RISK_SANCTIONED') {
        highRiskSmelters.push({ cid: sm.cid, name: sm.name, reason: 'HIGH_RISK_SANCTIONED', supplierCode: supLabel });
      } else if (sm.rmapStatus === 'NON_CONFORMANT') {
        const cap = (state.caps || []).find(
          (c) => c.supplierId === comp.supplierId && c.smelterCid === cid
        );
        if (!cap) {
          nonConformantWithoutCap.push({ cid: sm.cid, name: sm.name, supplierCode: supLabel });
        } else if (cap.status !== 'VERIFIED_CLOSED' && cap.dueDate && cap.dueDate < todayIso) {
          overdueCaps.push({ capId: cap.id, cid: sm.cid, supplierCode: supLabel, dueDate: cap.dueDate });
        }
      }
    }

    rollupLines.push({
      partNumber: comp.partNumber,
      supplierId: comp.supplierId,
      mineral: comp.mineral,
      componentMassGrams: comp.componentMassGrams,
      mineralMassGrams: comp.mineralMassGrams,
      declarationCertified: decl.status === 'CERTIFIED',
      recycledBps: decl.recycledBps || 0,
      smelterStatuses: statuses,
      coveredCountryExposed: Boolean(decl.drcCoveredCountrySourcing),
      uflpaRisk: Boolean(decl.uflpaRiskDetected),
    });
  }

  const rollup = calculateBomMineralRollup({ lines: rollupLines });
  const blockers = [];

  if (state.governance?.auditFreeze?.active) {
    blockers.push({ code: 'AUDIT_FREEZE_ACTIVE', message: 'Global SEC/CBP Audit Freeze is active' });
  }
  if (rollup.uflpaRiskDetected || highRiskSmelters.some((h) => h.reason === 'UFLPA_ENTITY_LIST')) {
    blockers.push({
      code: 'UFLPA_ENTITY_LIST_HIT',
      message: 'UFLPA Forced-Labor / Xinjiang presumption hit detected in supply chain (zero tolerance)',
      details: highRiskSmelters.filter((h) => h.reason === 'UFLPA_ENTITY_LIST'),
    });
  }
  if (rollup.sanctionedSmelterLinks > 0 || highRiskSmelters.some((h) => h.reason === 'HIGH_RISK_SANCTIONED')) {
    blockers.push({
      code: 'SANCTIONED_SMELTER_DETECTED',
      message: 'OFAC/EU sanctioned smelter detected in product supply chain (zero tolerance)',
      details: highRiskSmelters.filter((h) => h.reason === 'HIGH_RISK_SANCTIONED'),
    });
  }

  const transitionWaiver = getActiveWaiver(state, { productId: product.id, waiverType: 'SMELTER_TRANSITION_90D' });
  const rcoiWaiver = getActiveWaiver(state, { productId: product.id, waiverType: 'RCOI_IN_PROGRESS' });

  if (nonConformantWithoutCap.length > 0 && !transitionWaiver) {
    blockers.push({
      code: 'NON_CONFORMANT_SMELTER_NO_CAP',
      message: 'Non-conformant smelter present without active 90-day transition CAP',
      details: nonConformantWithoutCap,
    });
  }
  if (overdueCaps.length > 0) {
    blockers.push({
      code: 'OVERDUE_SMELTER_CAP',
      message: '90-day smelter removal Corrective Action Plan is overdue',
      details: overdueCaps,
    });
  }
  if (missingSuppliers.length > 0 && !rcoiWaiver) {
    blockers.push({
      code: 'MISSING_SUPPLIER_DECLARATION',
      message: `Missing CMRT/EMRT declarations for suppliers: ${missingSuppliers.join(', ')}`,
      details: missingSuppliers,
    });
  }
  if (uncertifiedSuppliers.length > 0 && !rcoiWaiver) {
    blockers.push({
      code: 'UNCERTIFIED_SUPPLIER_DECLARATION',
      message: `Uncertified supplier declarations pending Dual-Control review: ${uncertifiedSuppliers.join(', ')}`,
      details: uncertifiedSuppliers,
    });
  }
  const minCov = Number(product.minCoverageBps ?? 9000);
  if (bom.length > 0 && rollup.coverageBps < minCov && !rcoiWaiver) {
    blockers.push({
      code: 'COVERAGE_BELOW_THRESHOLD',
      message: `BOM mineral coverage ${rollup.coverageBps} bps is below threshold ${minCov} bps`,
    });
  }

  return {
    productId: product.id,
    sku: product.sku,
    name: product.name,
    regionCode: product.regionCode,
    regime: product.regime,
    uflpaSector: product.uflpaSector,
    reportingYear: yr,
    gateStatus: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    blockers,
    activeWaiverIds: [transitionWaiver?.id, rcoiWaiver?.id].filter(Boolean),
    rollup,
  };
}

function evaluateSupplyChainGate(state, { productSku, reportingYear = 2026 }) {
  const sku = String(productSku || '').trim().toUpperCase();
  const product = (state.products || []).find((p) => p.sku === sku || p.id === productSku);
  if (!product) {
    const err = new Error(`Product not found: ${productSku}`);
    err.status = 404;
    err.code = 'PRODUCT_NOT_FOUND';
    throw err;
  }
  return evaluateProductCompliance(state, product, reportingYear);
}

function computeOecd5StepScore(state, reportingYear = 2026, actor = null) {
  const yr = Number(reportingYear);
  const products = (state.products || []).filter((p) => !actor || canAccessRegion(actor, p.regionCode));
  const evaluations = products.map((p) => evaluateProductCompliance(state, p, yr));
  const yrDecls = (state.declarations || []).filter(
    (d) => Number(d.reportingYear) === yr && (!actor || canAccessRegion(actor, d.regionCode))
  );
  const certifiedDecls = yrDecls.filter((d) => d.status === 'CERTIFIED');
  const yrCaps = (state.caps || []).filter((c) => !actor || canAccessRegion(actor, c.regionCode));
  const verifiedSmelters = (state.smelters || []).filter((s) => s.status === 'VERIFIED');
  const filing = (state.formSdFilings || []).find((f) => Number(f.reportingYear) === yr);

  const step1 = (state.suppliers || []).length > 0 && products.length > 0;
  const step2 = yrDecls.length > 0;
  const step3 = evaluations.every(
    (e) => !e.blockers.some((b) => b.code === 'UFLPA_ENTITY_LIST_HIT' || b.code === 'SANCTIONED_SMELTER_DETECTED')
  );
  const step4 = verifiedSmelters.length > 0 && certifiedDecls.length > 0;
  const step5 = Boolean(filing && filing.status === 'CERTIFIED_LOCKED');

  const steps = {
    STEP_1_MANAGEMENT_SYSTEMS: step1 ? 'COMPLIANT' : 'GAP',
    STEP_2_RISK_IDENTIFICATION: step2 ? 'COMPLIANT' : 'GAP',
    STEP_3_RISK_MITIGATION_CAP: step3 ? 'COMPLIANT' : 'AT_RISK',
    STEP_4_INDEPENDENT_THIRD_PARTY_AUDIT: step4 ? 'COMPLIANT' : 'GAP',
    STEP_5_ANNUAL_PUBLIC_REPORTING: step5 ? 'FILED_LOCKED' : 'OPEN',
  };
  const passedCount = [step1, step2, step3, step4, step5].filter(Boolean).length;

  return {
    reportingYear: yr,
    scorePct: Math.round((passedCount / 5) * 100),
    steps,
    productsEvaluated: evaluations.length,
    productsPassingGate: evaluations.filter((e) => e.gateStatus === 'PASS').length,
    productsBlockedGate: evaluations.filter((e) => e.gateStatus === 'BLOCKED').length,
    declarationsTotal: yrDecls.length,
    declarationsCertified: certifiedDecls.length,
    openCaps: yrCaps.filter((c) => c.status !== 'VERIFIED_CLOSED').length,
    filingStatus: filing ? filing.status : 'NOT_FILED',
    evaluations,
  };
}

function submitFormSdFiling(state, actor, input) {
  assertNotAuditFrozen(state);
  if (!Array.isArray(state.formSdFilings)) state.formSdFilings = [];

  const reportingYear = Number(input.reportingYear || 2026);
  assertYearNotLocked(state, reportingYear);

  const existing = state.formSdFilings.find((f) => Number(f.reportingYear) === reportingYear);
  if (existing && existing.status === 'DRAFT') {
    const err = new Error(`Draft SEC Form SD filing already exists for ${reportingYear}`);
    err.status = 409;
    err.code = 'DUPLICATE_FORM_SD_FILING';
    throw err;
  }

  const auditFeeCents = toBigIntInt(input.ipsaAuditFeeCents ?? 2500000, 'ipsaAuditFeeCents');
  const remediationReserveCents = toBigIntInt(input.remediationReserveCents ?? 500000, 'remediationReserveCents');
  const scorecard = computeOecd5StepScore(state, reportingYear);

  const filing = {
    id: input.id || randomId('fsd'),
    reportingYear,
    cik: String(input.cik || '0001849201').trim(),
    issuerName: String(input.issuerName || 'ConflictForge Manufacturing Corp.').trim(),
    regime: String(input.regime || 'SEC_FORM_SD').toUpperCase(),
    ipsaAuditorName: String(input.ipsaAuditorName || 'Independent RMAP Assurance LLP').trim(),
    ipsaAuditFeeCents: auditFeeCents.toString(),
    remediationReserveCents: remediationReserveCents.toString(),
    productsPassing: scorecard.productsPassingGate,
    productsBlocked: scorecard.productsBlockedGate,
    declarationsCertified: scorecard.declarationsCertified,
    status: 'DRAFT',
    journalEntries: [],
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  state.formSdFilings.push(filing);
  appendAudit(state, {
    action: 'formsd.draft_created',
    actor,
    targetId: filing.id,
    details: { reportingYear, cik: filing.cik, productsPassing: filing.productsPassing, productsBlocked: filing.productsBlocked },
  });
  return filing;
}

function certifyFormSdFiling(state, actor, filingId, input = {}) {
  assertNotAuditFrozen(state);
  const filing = (state.formSdFilings || []).find((f) => f.id === filingId);
  if (!filing) {
    const err = new Error('SEC Form SD filing not found');
    err.status = 404;
    err.code = 'FORM_SD_NOT_FOUND';
    throw err;
  }
  if (filing.status === 'CERTIFIED_LOCKED') {
    const err = new Error(`SEC Form SD filing for ${filing.reportingYear} is already certified and locked`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
  if (filing.createdById && filing.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: Form SD preparer cannot self-certify executive filing');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const scorecard = computeOecd5StepScore(state, filing.reportingYear);
  const criticalBlocks = [];
  for (const ev of scorecard.evaluations) {
    for (const b of ev.blockers) {
      if (b.code === 'UFLPA_ENTITY_LIST_HIT' || b.code === 'SANCTIONED_SMELTER_DETECTED') {
        criticalBlocks.push({ sku: ev.sku, ...b });
      }
    }
  }
  if (criticalBlocks.length > 0 && !input.discloseNotConflictFree) {
    const err = new Error('Cannot lock Form SD filing while unresolved UFLPA or Sanctioned smelter hits exist');
    err.status = 409;
    err.code = 'FORM_SD_BLOCKERS_ACTIVE';
    err.details = criticalBlocks;
    throw err;
  }

  const auditFee = BigInt(filing.ipsaAuditFeeCents || '0');
  const remReserve = BigInt(filing.remediationReserveCents || '0');
  const totalLiability = auditFee + remReserve;
  const entryDate = new Date().toISOString().slice(0, 10);

  // Strictly Balanced Double-Entry GAAP Journal Entries (Debits === Credits)
  const jeBatch = [
    {
      jeId: randomId('je'),
      date: entryDate,
      reportingYear: filing.reportingYear,
      accountCode: '6410',
      accountName: 'SEC Form SD & IPSA Compliance Audit Expense',
      debitCents: auditFee.toString(),
      creditCents: '0',
      memo: `FY${filing.reportingYear} Independent Private Sector Audit (${filing.ipsaAuditorName})`,
    },
    {
      jeId: randomId('je'),
      date: entryDate,
      reportingYear: filing.reportingYear,
      accountCode: '6420',
      accountName: 'Supply-Chain Smelter Remediation Reserve Expense',
      debitCents: remReserve.toString(),
      creditCents: '0',
      memo: `FY${filing.reportingYear} OECD Step 3 Transition Reserve`,
    },
    {
      jeId: randomId('je'),
      date: entryDate,
      reportingYear: filing.reportingYear,
      accountCode: '2185',
      accountName: 'Accrued Regulatory Compliance & IPSA Liability',
      debitCents: '0',
      creditCents: totalLiability.toString(),
      memo: `FY${filing.reportingYear} Balanced Accrual for ${filing.id}`,
    },
  ];

  filing.journalEntries = jeBatch;
  if (!Array.isArray(state.journalEntries)) state.journalEntries = [];
  state.journalEntries.push(...jeBatch);

  filing.productsPassing = scorecard.productsPassingGate;
  filing.productsBlocked = scorecard.productsBlockedGate;
  filing.declarationsCertified = scorecard.declarationsCertified;
  filing.status = 'CERTIFIED_LOCKED';
  filing.certifiedBy = actorLabel(actor);
  filing.certifiedAt = new Date().toISOString();
  filing.certificate = signCertificate(state, 'CFSD1', {
    filingId: filing.id,
    reportingYear: filing.reportingYear,
    cik: filing.cik,
    issuerName: filing.issuerName,
    productsPassing: filing.productsPassing,
    productsBlocked: filing.productsBlocked,
    declarationsCertified: filing.declarationsCertified,
    totalAccrualCents: totalLiability.toString(),
    certifiedBy: filing.certifiedBy,
  });

  appendAudit(state, {
    action: 'formsd.certified_locked',
    actor,
    targetId: filing.id,
    details: { reportingYear: filing.reportingYear, certPrefix: 'CFSD1', totalAccrualCents: totalLiability.toString() },
  });
  return filing;
}

function requestWaiver(state, actor, input) {
  assertNotAuditFrozen(state);
  if (!Array.isArray(state.waivers)) state.waivers = [];

  const waiverType = String(input.waiverType || 'SMELTER_TRANSITION_90D').trim().toUpperCase();
  if (FORBIDDEN_WAIVER_TYPES.has(waiverType)) {
    const err = new Error(`Statutory prohibition: ${waiverType} cannot be waived under US UFLPA / OFAC law`);
    err.status = 409;
    err.code = 'STATUTORY_WAIVER_FORBIDDEN';
    throw err;
  }

  const product = input.productId
    ? (state.products || []).find((p) => p.id === input.productId || p.sku === String(input.productId).toUpperCase())
    : null;
  const regionCode = product ? product.regionCode : String(input.regionCode || 'US').toUpperCase();

  const days = Math.min(90, Math.max(1, Number(input.durationDays || 30)));
  const waiver = {
    id: randomId('waiv'),
    productId: product ? product.id : null,
    productSku: product ? product.sku : null,
    supplierId: input.supplierId || null,
    regionCode,
    waiverType,
    justification: String(input.justification || 'Temporary transition grace while supplier completes RMAP onboarding').trim(),
    expiresAt: new Date(Date.now() + days * 86400000).toISOString(),
    status: 'PENDING_APPROVAL',
    approvedBy: null,
    approvedAt: null,
    revokedBy: null,
    revokedAt: null,
    certificate: null,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    regionCode,
    targetId: waiver.id,
    details: { waiverType, productSku: waiver.productSku, expiresAt: waiver.expiresAt },
  });
  return waiver;
}

function approveWaiver(state, actor, waiverId) {
  assertNotAuditFrozen(state);
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (w.createdById && w.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  w.status = 'APPROVED';
  w.approvedBy = actorLabel(actor);
  w.approvedAt = new Date().toISOString();
  w.certificate = signCertificate(state, 'CFWA1', {
    waiverId: w.id,
    waiverType: w.waiverType,
    productSku: w.productSku,
    expiresAt: w.expiresAt,
    approvedBy: w.approvedBy,
  });

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    regionCode: w.regionCode,
    targetId: w.id,
    details: { waiverType: w.waiverType, certPrefix: 'CFWA1' },
  });
  return w;
}

function revokeWaiver(state, actor, waiverId, reason = 'Revoked by compliance') {
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  w.status = 'REVOKED';
  w.revokedBy = actorLabel(actor);
  w.revokedAt = new Date().toISOString();
  w.revokeReason = String(reason);
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    regionCode: w.regionCode,
    targetId: w.id,
    details: { reason: w.revokeReason },
  });
  return w;
}

function setAuditFreeze(state, actor, active, reason) {
  if (!state.governance) state.governance = {};
  state.governance.auditFreeze = {
    active: Boolean(active),
    reason: active ? String(reason || 'SEC Form SD / CBP UFLPA Regulatory Inquiry Hold') : null,
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: active ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_released',
    actor,
    targetId: 'global_audit_freeze',
    details: state.governance.auditFreeze,
  });
  return state.governance.auditFreeze;
}

function runPostureRadar(state, actor, input = {}) {
  if (!state.governance) state.governance = {};
  if (!Array.isArray(state.radarRuns)) state.radarRuns = [];
  const force = Boolean(input.force);
  const lastRunAt = state.governance.lastRadarRunAt ? Date.parse(state.governance.lastRadarRunAt) : 0;

  if (lastRunAt && Date.now() - lastRunAt < TWENTY_FOUR_HOURS_MS && !(force && actor?.role === 'ADMIN')) {
    const err = new Error('Compliance Posture Radar is in 24-hour cooldown window');
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const reportingYear = Number(input.reportingYear || 2026);
  const scorecard = computeOecd5StepScore(state, reportingYear);
  const sm = state.smelters || [];
  const summary = {
    id: randomId('rad'),
    reportingYear,
    oecdScorePct: scorecard.scorePct,
    productsTotal: scorecard.productsEvaluated,
    productsPassing: scorecard.productsPassingGate,
    productsBlocked: scorecard.productsBlockedGate,
    rmapConformantSmelters: sm.filter((s) => s.rmapStatus === 'RMAP_CONFORMANT').length,
    nonConformantSmelters: sm.filter((s) => s.rmapStatus === 'NON_CONFORMANT').length,
    uflpaFlaggedSmelters: sm.filter((s) => s.rmapStatus === 'UFLPA_ENTITY_LIST' || s.uflpaPresumption).length,
    sanctionedSmelters: sm.filter((s) => s.rmapStatus === 'HIGH_RISK_SANCTIONED').length,
    openCaps: scorecard.openCaps,
    runBy: actorLabel(actor),
    runAt: new Date().toISOString(),
  };

  summary.certificate = signCertificate(state, 'CFPS1', {
    radarId: summary.id,
    reportingYear: summary.reportingYear,
    oecdScorePct: summary.oecdScorePct,
    productsPassing: summary.productsPassing,
    productsBlocked: summary.productsBlocked,
    uflpaFlaggedSmelters: summary.uflpaFlaggedSmelters,
  });

  state.governance.lastRadarRunAt = summary.runAt;
  state.radarRuns.push(summary);
  appendAudit(state, {
    action: 'radar.posture_sweep_completed',
    actor,
    targetId: summary.id,
    details: {
      reportingYear,
      oecdScorePct: summary.oecdScorePct,
      productsBlocked: summary.productsBlocked,
      certPrefix: 'CFPS1',
    },
  });
  return summary;
}

module.exports = {
  evaluateProductCompliance,
  evaluateSupplyChainGate,
  computeOecd5StepScore,
  submitFormSdFiling,
  certifyFormSdFiling,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setAuditFreeze,
  runPostureRadar,
};
