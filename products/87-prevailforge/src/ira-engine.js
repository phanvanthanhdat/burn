'use strict';

const {
  randomId,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  toBigIntInt,
} = require('./security');
const {
  getRegime,
  calculateIraApprenticeshipPenalty,
} = require('./wage-engine');
const { assertNotFrozen } = require('./payroll-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;
const GFE_VALIDITY_DAYS = 365;

function recordRapGfeRequest(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.rapRequests)) state.rapRequests = [];
  const project = (state.projects || []).find((p) => p.id === input.projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }
  const subcontractorId = String(input.subcontractorId || '').trim();
  const sub = (state.subcontractors || []).find((s) => s.id === subcontractorId && s.projectId === project.id);
  if (!sub) {
    const err = new Error('Subcontractor not found on this project');
    err.status = 404;
    err.code = 'SUBCONTRACTOR_NOT_FOUND';
    throw err;
  }

  const rapName = String(input.rapName || '').trim();
  const craftCode = String(input.craftCode || 'ELECTRICIAN_JW').trim().toUpperCase();
  const requestDate = String(input.requestDate || new Date().toISOString().slice(0, 10));
  const responseStatus = String(input.responseStatus || 'DENIED').toUpperCase();
  if (!['DENIED', 'UNANSWERED_5_BDAYS', 'APPROVED_DISPATCHED'].includes(responseStatus)) {
    const err = new Error('responseStatus must be DENIED, UNANSWERED_5_BDAYS, or APPROVED_DISPATCHED');
    err.status = 400;
    err.code = 'INVALID_RAP_RESPONSE_STATUS';
    throw err;
  }
  const businessDaysWaited = Number(input.businessDaysWaited ?? 5);
  const gfeQualified =
    responseStatus === 'DENIED' ||
    (responseStatus === 'UNANSWERED_5_BDAYS' && businessDaysWaited >= 5);

  const reqMs = Date.parse(`${requestDate}T00:00:00Z`) || Date.now();
  const expiresAt = new Date(reqMs + GFE_VALIDITY_DAYS * 24 * 60 * 60 * 1000).toISOString();

  const record = {
    id: input.id || randomId('rap'),
    projectId: project.id,
    projectCode: project.projectCode,
    subcontractorId: sub.id,
    stateCode: project.stateCode,
    rapName: rapName || 'IBEW Local JATC Registered Apprenticeship Program',
    rapProgramId: String(input.rapProgramId || 'DOL-RAP-2026-001').trim(),
    craftCode,
    apprenticesRequested: Number(input.apprenticesRequested ?? 2),
    requestDate,
    responseStatus,
    businessDaysWaited,
    gfeQualified,
    expiresAt,
    evidenceVaultDocId: input.evidenceVaultDocId || null,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.rapRequests.push(record);
  appendAudit(state, {
    action: 'ira.rap_gfe_recorded',
    actor,
    stateCode: project.stateCode,
    targetId: record.id,
    details: { projectCode: project.projectCode, subcontractorId: sub.id, responseStatus, gfeQualified },
  });
  return record;
}

function evaluateProjectIraPwa(state, projectId, options = {}) {
  const project = (state.projects || []).find((p) => p.id === projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }

  const payrolls = (state.payrolls || []).filter((p) => p.projectId === project.id);
  const subs = (state.subcontractors || []).filter((s) => s.projectId === project.id);
  const raps = (state.rapRequests || []).filter((r) => r.projectId === project.id);

  let totalHoursH = 0n;
  let apprenticeHoursH = 0n;
  let uncuredShortfallCents = 0n;
  let uncuredPayrollCount = 0;

  const subWorkerMap = new Map();
  const subApprenticeMap = new Map();

  for (const p of payrolls) {
    totalHoursH += BigInt(p.totals?.totalHoursH || '0');
    apprenticeHoursH += BigInt(p.totals?.apprenticeHoursH || '0');
    if (BigInt(p.totals?.totalUnderpaymentCents || '0') > 0n && !p.restitution?.cured) {
      uncuredShortfallCents += BigInt(p.totals.totalUnderpaymentCents);
      uncuredPayrollCount += 1;
    }
    if (!subWorkerMap.has(p.subcontractorId)) subWorkerMap.set(p.subcontractorId, new Set());
    if (!subApprenticeMap.has(p.subcontractorId)) subApprenticeMap.set(p.subcontractorId, new Set());
    for (const l of p.lines || []) {
      subWorkerMap.get(p.subcontractorId).add(l.workerId || l.workerName);
      if (l.qualifiedApprentice) {
        subApprenticeMap.get(p.subcontractorId).add(l.workerId || l.workerName);
      }
    }
  }

  const now = Date.now();
  const activeGfeRecords = raps.filter((r) => r.gfeQualified && Date.parse(r.expiresAt) > now);
  const projectHasValidGfe = activeGfeRecords.length > 0;

  // IRC §45(b)(8)(C) Participation Requirement:
  // Each contractor/subcontractor employing >= 4 individuals must employ >= 1 qualified apprentice (unless covered by GFE)
  const participationViolations = [];
  for (const sub of subs) {
    const workers = subWorkerMap.get(sub.id)?.size || 0;
    const apprentices = subApprenticeMap.get(sub.id)?.size || 0;
    const subHasGfe = activeGfeRecords.some((r) => r.subcontractorId === sub.id);
    if (workers >= 4 && apprentices < 1 && !subHasGfe) {
      participationViolations.push({
        subcontractorId: sub.id,
        subcontractorName: sub.legalName,
        workerCount: workers,
        apprenticeCount: apprentices,
        reason: 'IRA_4_WORKER_PARTICIPATION_SHORTFALL',
      });
    }
  }

  const appMetrics = calculateIraApprenticeshipPenalty({
    totalHoursH: totalHoursH.toString(),
    apprenticeHoursH: apprenticeHoursH.toString(),
    constructionStartYear: project.constructionStartYear,
    gfeApproved: projectHasValidGfe,
    intentionalDisregard: Boolean(options.intentionalDisregard),
  });

  const existingAttestation = (state.iraAttestations || []).find((a) => a.projectId === project.id) || null;
  const penaltyPaidCents = BigInt(existingAttestation?.penaltyPaidCents || '0');
  const penaltySatisfied = BigInt(appMetrics.effectivePenaltyCents) === 0n || penaltyPaidCents >= BigInt(appMetrics.effectivePenaltyCents);

  const ratioCompliant = appMetrics.compliant || penaltySatisfied;
  const participationCompliant = participationViolations.length === 0;
  const wagesCompliant = uncuredShortfallCents === 0n;

  return {
    projectId: project.id,
    projectCode: project.projectCode,
    projectName: project.name,
    stateCode: project.stateCode,
    regimeCode: project.regimeCode,
    taxCreditValueCents: project.taxCreditValueCents,
    payrollsCount: payrolls.length,
    certifiedPayrollsCount: payrolls.filter((p) => p.status === 'CERTIFIED').length,
    ...appMetrics,
    activeGfeCount: activeGfeRecords.length,
    projectHasValidGfe,
    participationViolations,
    participationCompliant,
    uncuredShortfallCents: uncuredShortfallCents.toString(),
    uncuredPayrollCount,
    wagesCompliant,
    penaltyPaidCents: penaltyPaidCents.toString(),
    penaltySatisfied,
    overallIraCompliant: ratioCompliant && participationCompliant && wagesCompliant,
    attestation: existingAttestation,
  };
}

function certifyIraPwaAttestation(state, actor, projectId, input = {}) {
  assertNotFrozen(state);
  if (!Array.isArray(state.iraAttestations)) state.iraAttestations = [];
  const summary = evaluateProjectIraPwa(state, projectId);
  const project = state.projects.find((p) => p.id === projectId);

  if (input.preparedById && input.preparedById === actorIdentity(actor)) {
    const err = new Error('Strict SoD Violation: IRA PWA preparer cannot self-certify IRS Form 8835/3468 attestation');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (!summary.wagesCompliant) {
    const err = new Error(`Uncured prevailing wage shortfalls (${summary.uncuredShortfallCents} cents) block IRA PWA attestation`);
    err.status = 409;
    err.code = 'UNCURED_WAGE_SHORTFALL';
    throw err;
  }
  if (!summary.participationCompliant) {
    const err = new Error('Subcontractor 4-worker apprenticeship participation requirement unmet without valid GFE');
    err.status = 409;
    err.code = 'IRA_PARTICIPATION_UNMET';
    throw err;
  }

  const penaltyPaidCents = toBigIntInt(input.penaltyPaidCents ?? 0, 'penaltyPaidCents');
  const requiredPenalty = BigInt(summary.effectivePenaltyCents || '0');
  if (!summary.compliant && penaltyPaidCents < requiredPenalty) {
    const err = new Error(
      `Apprenticeship ratio (${summary.actualRatioBps} bps < ${summary.targetRatioBps} bps) requires valid GFE or IRS §45(b)(8) penalty payment of ${requiredPenalty.toString()} cents`
    );
    err.status = 409;
    err.code = 'IRA_APPRENTICESHIP_SHORTFALL_UNCURED';
    throw err;
  }

  const cert = signCertificate(state, 'PFAP1', {
    projectId: project.id,
    projectCode: project.projectCode,
    stateCode: project.stateCode,
    totalHoursH: summary.totalHoursH,
    apprenticeHoursH: summary.apprenticeHoursH,
    actualRatioBps: summary.actualRatioBps,
    targetRatioBps: summary.targetRatioBps,
    projectHasValidGfe: summary.projectHasValidGfe,
    penaltyPaidCents: penaltyPaidCents.toString(),
    taxCreditValueCents: project.taxCreditValueCents,
    certifiedBy: actorLabel(actor),
  });

  const record = {
    id: randomId('ira_att'),
    projectId: project.id,
    projectCode: project.projectCode,
    stateCode: project.stateCode,
    actualRatioBps: summary.actualRatioBps,
    targetRatioBps: summary.targetRatioBps,
    penaltyPaidCents: penaltyPaidCents.toString(),
    penaltyPaymentRef: input.penaltyPaymentRef ? String(input.penaltyPaymentRef).trim() : null,
    certifiedBy: actorLabel(actor),
    certifiedById: actorIdentity(actor),
    certifiedAt: cert.issuedAt,
    certificate: cert,
  };

  state.iraAttestations = state.iraAttestations.filter((a) => a.projectId !== project.id);
  state.iraAttestations.push(record);

  appendAudit(state, {
    action: 'ira.pwa_attested',
    actor,
    stateCode: project.stateCode,
    targetId: record.id,
    details: {
      projectCode: project.projectCode,
      actualRatioBps: summary.actualRatioBps,
      penaltyPaidCents: penaltyPaidCents.toString(),
      kid: cert.kid,
    },
  });
  return record;
}

function createComplianceWaiver(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const project = (state.projects || []).find((p) => p.id === input.projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }
  const waiverType = String(input.waiverType || 'PENDING_WH347_GRACE').trim().toUpperCase();
  if (['BYPASS_BACK_PAY_RESTITUTION', 'BYPASS_COPELAND_KICKBACK', 'BYPASS_STATUTORY_WAGE_FLOOR'].includes(waiverType)) {
    const err = new Error(
      `Statutory Prohibition: Waiver type ${waiverType} is strictly forbidden under 29 CFR Part 5 & Copeland Anti-Kickback Act`
    );
    err.status = 409;
    err.code = 'STATUTORY_RESTITUTION_WAIVER_FORBIDDEN';
    throw err;
  }
  if (!['PENDING_WH347_GRACE', 'IRA_GFE_VERIFICATION_GRACE', 'CONFORMANCE_SF1444_PENDING'].includes(waiverType)) {
    const err = new Error(`Unsupported waiverType: ${waiverType}`);
    err.status = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }

  const expiresDays = Number(input.expiresDays ?? 14);
  if (!Number.isInteger(expiresDays) || expiresDays < 1 || expiresDays > 60) {
    const err = new Error('expiresDays must be an integer between 1 and 60');
    err.status = 400;
    err.code = 'INVALID_WAIVER_EXPIRY';
    throw err;
  }

  const waiver = {
    id: randomId('waiv'),
    projectId: project.id,
    projectCode: project.projectCode,
    subcontractorId: input.subcontractorId || null,
    stateCode: project.stateCode,
    waiverType,
    justification: String(input.justification || 'Temporary draw-release grace while certified documentation clears').trim(),
    expiresAt: new Date(Date.now() + expiresDays * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedById: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    revokedAt: null,
    certificate: null,
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    stateCode: project.stateCode,
    targetId: waiver.id,
    details: { projectCode: project.projectCode, waiverType, expiresAt: waiver.expiresAt },
  });
  return waiver;
}

function approveComplianceWaiver(state, actor, waiverId) {
  assertNotFrozen(state);
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver is in state ${waiver.status} and cannot be approved`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  if (waiver.requestedById === actorIdentity(actor)) {
    const err = new Error('Strict SoD Violation: Waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'PFWA1', {
    waiverId: waiver.id,
    projectId: waiver.projectId,
    projectCode: waiver.projectCode,
    subcontractorId: waiver.subcontractorId,
    stateCode: waiver.stateCode,
    waiverType: waiver.waiverType,
    expiresAt: waiver.expiresAt,
    approvedBy: actorLabel(actor),
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedById = actorIdentity(actor);
  waiver.approvedAt = cert.issuedAt;
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    stateCode: waiver.stateCode,
    targetId: waiver.id,
    details: { waiverType: waiver.waiverType, kid: cert.kid },
  });
  return waiver;
}

function revokeComplianceWaiver(state, actor, waiverId, reason) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokedBy = actorLabel(actor);
  waiver.revocationReason = String(reason || 'Revoked by compliance officer').trim();
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    stateCode: waiver.stateCode,
    targetId: waiver.id,
    details: { reason: waiver.revocationReason },
  });
  return waiver;
}

function evaluateComplianceGate(state, query) {
  const projectCode = query.projectCode ? String(query.projectCode).trim().toUpperCase() : null;
  const projectId = query.projectId ? String(query.projectId).trim() : null;
  const subcontractorId = query.subcontractorId ? String(query.subcontractorId).trim() : null;

  const project = (state.projects || []).find(
    (p) => (projectId && p.id === projectId) || (projectCode && p.projectCode === projectCode)
  );
  if (!project) {
    const err = new Error('Project not found for compliance gate check');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.projectId === project.id &&
      w.status === 'APPROVED' &&
      Date.parse(w.expiresAt) > Date.now() &&
      (!w.subcontractorId || !subcontractorId || w.subcontractorId === subcontractorId)
  );

  if (state.governance?.auditFreezeActive) {
    blockers.push({
      code: 'AUDIT_FREEZE_ACTIVE',
      message: state.governance.auditFreezeReason || 'Global DOL/IRS Audit Freeze is active',
    });
  }

  const certifiedWd = (state.wageDeterminations || []).find(
    (w) => w.projectId === project.id && w.status === 'CERTIFIED'
  );
  if (!certifiedWd) {
    blockers.push({
      code: 'UNCERTIFIED_WAGE_DETERMINATION',
      message: `Project ${project.projectCode} lacks a Dual-Control certified Wage Determination (PFWG1)`,
    });
  }

  const scopedPayrolls = (state.payrolls || []).filter(
    (p) => p.projectId === project.id && (!subcontractorId || p.subcontractorId === subcontractorId)
  );

  const hasPendingGrace = activeWaivers.some((w) => w.waiverType === 'PENDING_WH347_GRACE');
  const hasIraGrace = activeWaivers.some((w) => w.waiverType === 'IRA_GFE_VERIFICATION_GRACE');

  for (const p of scopedPayrolls) {
    const hasKickback = (p.lint?.findings || []).some((f) => f.code === 'KICKBACK_DEDUCTION_VIOLATION');
    if (hasKickback) {
      blockers.push({
        code: 'COPELAND_KICKBACK_VIOLATION',
        payrollId: p.id,
        message: `Payroll ${p.id} (${p.weekEndingDate}) has an active Copeland Anti-Kickback unauthorized deduction violation`,
      });
    }
    if (BigInt(p.totals?.totalUnderpaymentCents || '0') > 0n && !p.restitution?.cured) {
      blockers.push({
        code: 'UNCURED_WAGE_SHORTFALL',
        payrollId: p.id,
        amountCents: p.totals.totalUnderpaymentCents,
        message: `Payroll ${p.id} (${p.weekEndingDate}) has ${p.totals.totalUnderpaymentCents} cents uncured prevailing wage shortfall`,
      });
    } else if (p.status !== 'CERTIFIED' && !hasPendingGrace) {
      blockers.push({
        code: 'UNCERTIFIED_PAYROLL_PENDING',
        payrollId: p.id,
        message: `Payroll ${p.id} (${p.weekEndingDate}) is ${p.status} and awaiting Dual-Control PFPR1 certification`,
      });
    }
  }

  if (scopedPayrolls.length === 0 && !hasPendingGrace) {
    blockers.push({
      code: 'NO_CERTIFIED_PAYROLLS_ON_FILE',
      message: `No weekly WH-347 certified payrolls filed for ${project.projectCode}`,
    });
  }

  const regime = getRegime(project.regimeCode);
  const requireIraPwa =
    query.requireIraPwa === true ||
    query.requireIraPwa === 'true' ||
    regime.iraApprenticeshipRequired;
  let iraSummary = null;
  if (requireIraPwa) {
    iraSummary = evaluateProjectIraPwa(state, project.id);
    if (!iraSummary.compliant && !iraSummary.penaltySatisfied && !hasIraGrace) {
      blockers.push({
        code: 'IRA_APPRENTICESHIP_RATIO_SHORTFALL',
        actualRatioBps: iraSummary.actualRatioBps,
        targetRatioBps: iraSummary.targetRatioBps,
        message: `IRA apprenticeship ratio ${iraSummary.actualRatioBps} bps is below statutory ${iraSummary.targetRatioBps} bps without valid GFE or paid penalty`,
      });
    }
    if (!iraSummary.participationCompliant && !hasIraGrace) {
      blockers.push({
        code: 'IRA_PARTICIPATION_REQUIREMENT_UNMET',
        violations: iraSummary.participationViolations,
        message: 'One or more subcontractors with >=4 workers lack a qualified apprentice and valid GFE',
      });
    }
  }

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    decision,
    httpStatus: decision === 'PASS' ? 200 : 451,
    projectId: project.id,
    projectCode: project.projectCode,
    stateCode: project.stateCode,
    regimeCode: project.regimeCode,
    subcontractorId: subcontractorId || null,
    certifiedWdId: certifiedWd?.id || null,
    payrollsEvaluated: scopedPayrolls.length,
    activeWaiverIds: activeWaivers.map((w) => w.id),
    iraSummary: iraSummary
      ? {
          actualRatioBps: iraSummary.actualRatioBps,
          targetRatioBps: iraSummary.targetRatioBps,
          compliant: iraSummary.overallIraCompliant,
          projectHasValidGfe: iraSummary.projectHasValidGfe,
        }
      : null,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function runComplianceRadarSweep(state, actor, options = {}) {
  if (!state.radar) state.radar = { lastSweepAt: null, history: [] };
  const force = Boolean(options.force);
  if (state.radar.lastSweepAt && !force) {
    const elapsed = Date.now() - Date.parse(state.radar.lastSweepAt);
    if (elapsed < RADAR_COOLDOWN_MS) {
      const err = new Error('Compliance posture radar sweep is in 24h cooldown (pass force=true as ADMIN to override)');
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      throw err;
    }
  }

  const alerts = [];
  let projectsEvaluated = 0;
  let totalUncuredShortfallCents = 0n;
  let iraAtRiskCount = 0;

  for (const project of state.projects || []) {
    projectsEvaluated += 1;
    const gate = evaluateComplianceGate(state, { projectId: project.id });
    if (gate.decision === 'BLOCKED') {
      for (const b of gate.blockers) {
        alerts.push({
          projectId: project.id,
          projectCode: project.projectCode,
          stateCode: project.stateCode,
          severity: ['COPELAND_KICKBACK_VIOLATION', 'UNCURED_WAGE_SHORTFALL', 'AUDIT_FREEZE_ACTIVE'].includes(b.code)
            ? 'CRITICAL'
            : 'HIGH',
          code: b.code,
          message: b.message,
        });
      }
    }
    if (project.regimeCode === 'IRA_PWA') {
      const ira = evaluateProjectIraPwa(state, project.id);
      totalUncuredShortfallCents += BigInt(ira.uncuredShortfallCents || '0');
      if (!ira.overallIraCompliant) iraAtRiskCount += 1;
    } else {
      for (const p of (state.payrolls || []).filter((x) => x.projectId === project.id)) {
        if (BigInt(p.totals?.totalUnderpaymentCents || '0') > 0n && !p.restitution?.cured) {
          totalUncuredShortfallCents += BigInt(p.totals.totalUnderpaymentCents);
        }
      }
    }
  }

  const cert = signCertificate(state, 'PFPS1', {
    projectsEvaluated,
    alertCount: alerts.length,
    iraAtRiskCount,
    totalUncuredShortfallCents: totalUncuredShortfallCents.toString(),
    auditFreezeActive: Boolean(state.governance?.auditFreezeActive),
    sweptBy: actorLabel(actor),
  });

  const record = {
    id: randomId('rad'),
    sweptAt: cert.issuedAt,
    sweptBy: actorLabel(actor),
    projectsEvaluated,
    alertCount: alerts.length,
    iraAtRiskCount,
    totalUncuredShortfallCents: totalUncuredShortfallCents.toString(),
    alerts,
    certificate: cert,
  };

  state.radar.lastSweepAt = record.sweptAt;
  state.radar.history.unshift(record);
  state.radar.history = state.radar.history.slice(0, 25);

  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    targetId: record.id,
    details: { projectsEvaluated, alertCount: alerts.length, iraAtRiskCount, kid: cert.kid },
  });
  return record;
}

module.exports = {
  recordRapGfeRequest,
  evaluateProjectIraPwa,
  certifyIraPwaAttestation,
  createComplianceWaiver,
  approveComplianceWaiver,
  revokeComplianceWaiver,
  evaluateComplianceGate,
  runComplianceRadarSweep,
};
