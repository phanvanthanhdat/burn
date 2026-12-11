'use strict';

const {
  randomId,
  toBigIntInt,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
} = require('./security');
const { calculateStatutoryDeadlines } = require('./statute-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function hasActiveExceptionWaiver(state, projectId, drawNumber, exceptionType) {
  const nowMs = Date.now();
  return (state.exceptions || []).some(
    (ex) =>
      ex.status === 'APPROVED' &&
      !ex.revoked &&
      ex.projectId === projectId &&
      (ex.drawNumber === null || ex.drawNumber === drawNumber) &&
      ex.exceptionType === exceptionType &&
      (!ex.expiresAt || Date.parse(ex.expiresAt) > nowMs)
  );
}

function buildDrawJournalEntries(project, drawNumber, totals) {
  const gross = BigInt(totals.grossBilledCents);
  const ret = BigInt(totals.retainageWithheldCents);
  const net = BigInt(totals.netDisbursementCents);
  const lines = [];

  if (gross > 0n) {
    lines.push({
      accountCode: '1510',
      accountName: 'Construction in Progress (CIP)',
      debitCents: gross.toString(),
      creditCents: '0',
      memo: `${project.projectCode} Draw #${drawNumber} Gross Earned Work & Stored Materials`,
    });
  }
  if (ret > 0n) {
    lines.push({
      accountCode: '2120',
      accountName: 'Retainage Payable (Statutory Holdback)',
      debitCents: '0',
      creditCents: ret.toString(),
      memo: `${project.projectCode} Draw #${drawNumber} Retainage Withheld`,
    });
  } else if (ret < 0n) {
    lines.push({
      accountCode: '2120',
      accountName: 'Retainage Payable (Release)',
      debitCents: (-ret).toString(),
      creditCents: '0',
      memo: `${project.projectCode} Draw #${drawNumber} Final Retainage Release`,
    });
  }
  if (net > 0n) {
    lines.push({
      accountCode: '2010',
      accountName: 'Subcontractor Accounts Payable / Lender Draw',
      debitCents: '0',
      creditCents: net.toString(),
      memo: `${project.projectCode} Draw #${drawNumber} Net Disbursement Payable`,
    });
  }

  let totalDebits = 0n;
  let totalCredits = 0n;
  for (const l of lines) {
    totalDebits += BigInt(l.debitCents);
    totalCredits += BigInt(l.creditCents);
  }

  return {
    balanced: totalDebits === totalCredits,
    totalDebitsCents: totalDebits.toString(),
    totalCreditsCents: totalCredits.toString(),
    lines,
  };
}

function evaluateDrawReadiness(state, projectId, drawNumber) {
  const project = (state.projects || []).find((p) => p.id === projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  if (state.governance?.auditFreezeActive) {
    blockers.push({
      code: 'AUDIT_FREEZE_ACTIVE',
      message: `Global lender/title audit freeze active: ${state.governance.freezeReason || 'Freeze enabled'}`,
    });
  }

  const payApps = (state.payApps || []).filter((pa) => pa.projectId === project.id && pa.drawNumber === drawNumber);
  if (payApps.length === 0) {
    blockers.push({
      code: 'NO_PAY_APPLICATIONS',
      message: `No AIA G702 pay applications submitted for ${project.projectCode} Draw #${drawNumber}`,
    });
  }

  const approvedWaivers = (state.waivers || []).filter(
    (w) => w.projectId === project.id && w.drawNumber === drawNumber && w.status === 'APPROVED'
  );
  const approvedSubIds = new Set(approvedWaivers.map((w) => w.subcontractId));

  // Verify every primary (Tier-1 / direct) pay app in this draw has an approved statutory waiver
  const missingPrimarySubs = [];
  for (const pa of payApps) {
    if (!pa.parentSubcontractId && !approvedSubIds.has(pa.subcontractId)) {
      missingPrimarySubs.push({
        subcontractId: pa.subcontractId,
        vendorName: pa.vendorName,
        payAppId: pa.id,
      });
    }
  }
  if (missingPrimarySubs.length > 0) {
    blockers.push({
      code: 'PRIMARY_WAIVER_MISSING',
      message: `Missing approved statutory lien waivers for ${missingPrimarySubs.length} pay application(s).`,
      items: missingPrimarySubs,
    });
  }

  // Lower-Tier Sub-Sub & Supplier Cascade Check (both lower-tier payApps and active lower-tier subs under a billing Tier-1)
  const billingSubIds = new Set(payApps.map((pa) => pa.subcontractId));
  const activeLowerTiers = (state.subcontracts || []).filter(
    (s) =>
      s.projectId === project.id &&
      s.status === 'ACTIVE' &&
      (s.role === 'TIER2_SUB' || s.role === 'SUPPLIER') &&
      s.parentSubcontractId &&
      (billingSubIds.has(s.parentSubcontractId) || billingSubIds.has(s.id))
  );
  const missingLowerTiers = [];
  for (const lt of activeLowerTiers) {
    if (!approvedSubIds.has(lt.id)) {
      missingLowerTiers.push({
        subcontractId: lt.id,
        vendorName: lt.vendorName,
        role: lt.role,
        parentSubcontractId: lt.parentSubcontractId,
      });
    }
  }
  const hasJointCheckException = hasActiveExceptionWaiver(state, project.id, drawNumber, 'JOINT_CHECK_LOWER_TIER');
  if (missingLowerTiers.length > 0 && !hasJointCheckException) {
    blockers.push({
      code: 'LOWER_TIER_WAIVER_MISSING',
      message: `Lower-tier sub-sub/supplier waiver cascade incomplete (${missingLowerTiers.length} missing).`,
      items: missingLowerTiers,
    });
  }

  // Active Mechanics Lien Claims or Stop Notices
  const activeLiens = (state.lienClaims || []).filter(
    (lc) => lc.projectId === project.id && lc.status === 'ACTIVE_RECORDED'
  );
  const hasBondOffException = hasActiveExceptionWaiver(state, project.id, drawNumber, 'SURETY_BOND_OFF');
  if (activeLiens.length > 0 && !hasBondOffException) {
    blockers.push({
      code: 'ACTIVE_LIEN_CLAIM_BLOCK',
      message: `${activeLiens.length} active recorded mechanics lien(s)/stop notice(s) encumber title on ${project.projectCode}.`,
      items: activeLiens.map((l) => ({ id: l.id, claimantName: l.claimantName, claimAmountCents: l.claimAmountCents })),
    });
  }

  let grossBilled = 0n;
  let retainageWithheld = 0n;
  let netDisbursement = 0n;
  for (const pa of payApps) {
    const periodGross = BigInt(pa.workCompletedThisPeriodCents) + BigInt(pa.storedMaterialsCents);
    grossBilled += periodGross;
    retainageWithheld += BigInt(pa.retainageThisPeriodCents);
    netDisbursement += BigInt(pa.currentPaymentDueCents);
  }

  const totals = {
    payAppCount: payApps.length,
    approvedWaiverCount: approvedWaivers.length,
    grossBilledCents: grossBilled.toString(),
    retainageWithheldCents: retainageWithheld.toString(),
    netDisbursementCents: netDisbursement.toString(),
  };

  return {
    projectId: project.id,
    projectCode: project.projectCode,
    stateCode: project.stateCode,
    drawNumber,
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    blockers,
    totals,
    journalEntries: buildDrawJournalEntries(project, drawNumber, totals),
  };
}

function prepareDrawPackage(state, actor, input) {
  if (!Array.isArray(state.draws)) state.draws = [];
  const drawNumber = Number(input.drawNumber);
  if (!Number.isInteger(drawNumber) || drawNumber < 1) {
    const err = new Error('drawNumber must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_DRAW_NUMBER';
    throw err;
  }

  const evalRes = evaluateDrawReadiness(state, input.projectId, drawNumber);
  const existing = state.draws.find((d) => d.projectId === evalRes.projectId && d.drawNumber === drawNumber);
  if (existing && existing.status === 'CERTIFIED_LOCKED') {
    const err = new Error(`Draw #${drawNumber} is already certified and locked`);
    err.status = 423;
    err.code = 'DRAW_LOCKED';
    throw err;
  }

  const draw = existing || {
    id: input.id || randomId('drw'),
    projectId: evalRes.projectId,
    projectCode: evalRes.projectCode,
    stateCode: evalRes.stateCode,
    drawNumber,
    createdAt: new Date().toISOString(),
  };

  draw.status = 'DRAFT_PREPARED';
  draw.readinessDecision = evalRes.decision;
  draw.blockers = evalRes.blockers;
  draw.totals = evalRes.totals;
  draw.journalEntries = evalRes.journalEntries;
  draw.preparedBy = actorLabel(actor);
  draw.preparedById = actorIdentity(actor);
  draw.preparedAt = new Date().toISOString();
  draw.certifiedBy = null;
  draw.certifiedAt = null;
  draw.certificate = null;

  if (!existing) state.draws.push(draw);
  appendAudit(state, {
    action: 'draw.prepared',
    actor,
    stateCode: draw.stateCode,
    targetId: draw.id,
    details: {
      projectCode: draw.projectCode,
      drawNumber,
      readinessDecision: draw.readinessDecision,
      netDisbursementCents: draw.totals.netDisbursementCents,
    },
  });
  return draw;
}

function certifyDrawPackage(state, actor, drawId) {
  if (state.governance?.auditFreezeActive) {
    const err = new Error(`Cannot certify lender draw while Global Audit Freeze is active: ${state.governance.freezeReason}`);
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const draw = (state.draws || []).find((d) => d.id === drawId);
  if (!draw) {
    const err = new Error('Draw package not found');
    err.status = 404;
    err.code = 'DRAW_NOT_FOUND';
    throw err;
  }
  if (draw.status === 'CERTIFIED_LOCKED') {
    const err = new Error('Draw package is already certified and locked');
    err.status = 423;
    err.code = 'DRAW_LOCKED';
    throw err;
  }
  if (draw.preparedById && draw.preparedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: draw preparer cannot self-certify lender draw package');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const evalRes = evaluateDrawReadiness(state, draw.projectId, draw.drawNumber);
  draw.readinessDecision = evalRes.decision;
  draw.blockers = evalRes.blockers;
  draw.totals = evalRes.totals;
  draw.journalEntries = evalRes.journalEntries;

  if (evalRes.blockers.length > 0) {
    const primary = evalRes.blockers[0];
    const err = new Error(`Draw certification blocked: ${primary.message}`);
    err.status = primary.code === 'AUDIT_FREEZE_ACTIVE' ? 423 : 409;
    err.code = primary.code;
    err.details = { blockers: evalRes.blockers };
    throw err;
  }

  const cert = signCertificate(state, 'LFDR1', {
    drawId: draw.id,
    projectId: draw.projectId,
    projectCode: draw.projectCode,
    stateCode: draw.stateCode,
    drawNumber: draw.drawNumber,
    grossBilledCents: draw.totals.grossBilledCents,
    retainageWithheldCents: draw.totals.retainageWithheldCents,
    netDisbursementCents: draw.totals.netDisbursementCents,
    jeBalanced: draw.journalEntries.balanced,
    certifiedBy: actorLabel(actor),
  });

  draw.status = 'CERTIFIED_LOCKED';
  draw.certifiedBy = actorLabel(actor);
  draw.certifiedAt = new Date().toISOString();
  draw.certificate = cert;

  appendAudit(state, {
    action: 'draw.certified',
    actor,
    stateCode: draw.stateCode,
    targetId: draw.id,
    details: { kid: cert.kid, projectCode: draw.projectCode, drawNumber: draw.drawNumber },
  });
  return draw;
}

function recordLienClaim(state, actor, input) {
  if (!Array.isArray(state.lienClaims)) state.lienClaims = [];
  const project = (state.projects || []).find((p) => p.id === input.projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }
  const claimAmountCents = toBigIntInt(input.claimAmountCents, 'claimAmountCents');
  const claim = {
    id: input.id || randomId('lnc'),
    projectId: project.id,
    projectCode: project.projectCode,
    stateCode: project.stateCode,
    subcontractId: input.subcontractId || null,
    claimantName: String(input.claimantName || 'Unpaid Subcontractor/Supplier').trim(),
    instrumentNumber: String(input.instrumentNumber || `REC-${randomId('DOC').toUpperCase()}`).trim(),
    claimType: String(input.claimType || 'MECHANICS_LIEN').trim().toUpperCase(),
    claimAmountCents: claimAmountCents.toString(),
    recordedDate: input.recordedDate || new Date().toISOString().slice(0, 10),
    status: 'ACTIVE_RECORDED',
    resolutionMethod: null,
    resolutionRef: null,
    resolvedBy: null,
    resolvedAt: null,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.lienClaims.push(claim);
  appendAudit(state, {
    action: 'lien_claim.recorded',
    actor,
    stateCode: claim.stateCode,
    targetId: claim.id,
    details: { claimantName: claim.claimantName, claimAmountCents: claim.claimAmountCents, instrumentNumber: claim.instrumentNumber },
  });
  return claim;
}

function resolveLienClaim(state, actor, claimId, input) {
  const claim = (state.lienClaims || []).find((c) => c.id === claimId);
  if (!claim) {
    const err = new Error('Lien claim not found');
    err.status = 404;
    err.code = 'LIEN_CLAIM_NOT_FOUND';
    throw err;
  }
  const method = String(input.resolutionMethod || 'SURETY_BOND_OFF').trim().toUpperCase();
  const ref = String(input.resolutionRef || '').trim();
  if (!ref) {
    const err = new Error('resolutionRef (surety bond # or recorded release instrument #) is required');
    err.status = 400;
    err.code = 'MISSING_RESOLUTION_REF';
    throw err;
  }
  claim.status = method === 'SURETY_BOND_OFF' ? 'BONDED_OFF' : 'RELEASED';
  claim.resolutionMethod = method;
  claim.resolutionRef = ref;
  claim.resolvedBy = actorLabel(actor);
  claim.resolvedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'lien_claim.resolved',
    actor,
    stateCode: claim.stateCode,
    targetId: claim.id,
    details: { status: claim.status, method, ref },
  });
  return claim;
}

function createExceptionWaiver(state, actor, input) {
  if (!Array.isArray(state.exceptions)) state.exceptions = [];
  const project = (state.projects || []).find((p) => p.id === input.projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }
  const exceptionType = String(input.exceptionType || 'JOINT_CHECK_LOWER_TIER').trim().toUpperCase();
  if (exceptionType === 'UNCONDITIONAL_BEFORE_PAYMENT' || exceptionType === 'BYPASS_STATUTORY_FORM') {
    const err = new Error(`Statutory violation exception (${exceptionType}) is strictly forbidden by state mechanics lien law.`);
    err.status = 409;
    err.code = 'STATUTORY_VIOLATION_WAIVER_FORBIDDEN';
    throw err;
  }

  const ex = {
    id: input.id || randomId('exw'),
    projectId: project.id,
    projectCode: project.projectCode,
    stateCode: project.stateCode,
    drawNumber: input.drawNumber ? Number(input.drawNumber) : null,
    exceptionType,
    justification: String(input.justification || 'Escrow joint-check agreement or surety release bond').trim(),
    backingRef: String(input.backingRef || '').trim(),
    expiresAt: input.expiresAt || new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    revoked: false,
    requestedBy: actorLabel(actor),
    requestedById: actorIdentity(actor),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };

  state.exceptions.push(ex);
  appendAudit(state, {
    action: 'exception.created',
    actor,
    stateCode: ex.stateCode,
    targetId: ex.id,
    details: { projectCode: ex.projectCode, drawNumber: ex.drawNumber, exceptionType },
  });
  return ex;
}

function approveExceptionWaiver(state, actor, exId) {
  const ex = (state.exceptions || []).find((e) => e.id === exId);
  if (!ex) {
    const err = new Error('Exception waiver not found');
    err.status = 404;
    err.code = 'EXCEPTION_NOT_FOUND';
    throw err;
  }
  if (ex.requestedById && ex.requestedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: requester cannot self-approve draw exception waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const cert = signCertificate(state, 'LFWA1', {
    exceptionId: ex.id,
    projectId: ex.projectId,
    projectCode: ex.projectCode,
    stateCode: ex.stateCode,
    drawNumber: ex.drawNumber,
    exceptionType: ex.exceptionType,
    backingRef: ex.backingRef,
    expiresAt: ex.expiresAt,
    approvedBy: actorLabel(actor),
  });
  ex.status = 'APPROVED';
  ex.approvedBy = actorLabel(actor);
  ex.approvedAt = new Date().toISOString();
  ex.certificate = cert;

  appendAudit(state, {
    action: 'exception.approved',
    actor,
    stateCode: ex.stateCode,
    targetId: ex.id,
    details: { kid: cert.kid, exceptionType: ex.exceptionType },
  });
  return ex;
}

function revokeExceptionWaiver(state, actor, exId, reason) {
  const ex = (state.exceptions || []).find((e) => e.id === exId);
  if (!ex) {
    const err = new Error('Exception waiver not found');
    err.status = 404;
    err.code = 'EXCEPTION_NOT_FOUND';
    throw err;
  }
  ex.revoked = true;
  ex.status = 'REVOKED';
  ex.revokedBy = actorLabel(actor);
  ex.revokedAt = new Date().toISOString();
  ex.revokeReason = String(reason || 'Exception revoked by Compliance/CFO').trim();
  appendAudit(state, {
    action: 'exception.revoked',
    actor,
    stateCode: ex.stateCode,
    targetId: ex.id,
    details: { reason: ex.revokeReason },
  });
  return ex;
}

function setGlobalAuditFreeze(state, actor, active, reason) {
  if (!state.governance) state.governance = {};
  state.governance.auditFreezeActive = Boolean(active);
  state.governance.freezeReason = active ? String(reason || 'Title Insurance / Lender Construction Audit Freeze').trim() : null;
  state.governance.freezeUpdatedBy = actorLabel(actor);
  state.governance.freezeUpdatedAt = new Date().toISOString();
  appendAudit(state, {
    action: active ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_lifted',
    actor,
    targetId: 'global_freeze',
    details: { active: state.governance.auditFreezeActive, reason: state.governance.freezeReason },
  });
  return state.governance;
}

function evaluateDrawGate(state, { projectId, projectCode, drawNumber }) {
  let project = null;
  if (projectId) project = (state.projects || []).find((p) => p.id === projectId);
  else if (projectCode) project = (state.projects || []).find((p) => p.projectCode === String(projectCode).toUpperCase());

  if (!project) {
    return {
      decision: 'BLOCKED',
      projectId: projectId || null,
      projectCode: projectCode || null,
      drawNumber: Number(drawNumber || 0),
      blockers: [{ code: 'PROJECT_NOT_FOUND', message: 'Project not found in LienForge registry' }],
    };
  }
  const dn = Number(drawNumber || 1);
  const evalRes = evaluateDrawReadiness(state, project.id, dn);
  const draw = (state.draws || []).find((d) => d.projectId === project.id && d.drawNumber === dn);
  const blockers = [...evalRes.blockers];
  if (!draw || draw.status !== 'CERTIFIED_LOCKED') {
    blockers.push({
      code: 'DRAW_NOT_CERTIFIED',
      message: `Lender draw #${dn} on ${project.projectCode} does not have a certified LFDR1 lock.`,
    });
  }

  return {
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    projectId: project.id,
    projectCode: project.projectCode,
    stateCode: project.stateCode,
    drawNumber: dn,
    drawStatus: draw ? draw.status : 'UNPREPARED',
    drawCertificateKid: draw?.certificate?.kid || null,
    totals: evalRes.totals,
    blockers,
  };
}

function runComplianceRadar(state, actor, { force = false } = {}) {
  if (!state.governance) state.governance = {};
  const lastRunMs = state.governance.lastRadarRunAt ? Date.parse(state.governance.lastRadarRunAt) : 0;
  if (!force && lastRunMs && Date.now() - lastRunMs < RADAR_COOLDOWN_MS) {
    const err = new Error('Compliance posture radar 24-hour cooldown is active (pass force=true as ADMIN/CFO to override)');
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const alerts = [];
  for (const sub of state.subcontracts || []) {
    const project = (state.projects || []).find((p) => p.id === sub.projectId);
    const dl = calculateStatutoryDeadlines({
      stateCode: sub.stateCode,
      role: sub.role,
      firstFurnishingDate: sub.firstFurnishingDate,
      lastFurnishingDate: sub.lastFurnishingDate,
      noticeOfCompletionDate: project?.noticeOfCompletionDate || null,
    });
    const hasNotice = (state.notices || []).some((n) => n.subcontractId === sub.id && n.status === 'CERTIFIED');
    if (dl.ntoRequired && !hasNotice && (dl.ntoStatus === 'OVERDUE' || dl.ntoStatus === 'DUE_SOON')) {
      alerts.push({
        type: 'NTO_DEADLINE_RISK',
        severity: dl.ntoStatus === 'OVERDUE' ? 'CRITICAL' : 'HIGH',
        stateCode: sub.stateCode,
        projectId: sub.projectId,
        subcontractId: sub.id,
        vendorName: sub.vendorName,
        ntoDueDate: dl.ntoDueDate,
        daysUntilNtoDue: dl.daysUntilNtoDue,
      });
    }
  }

  for (const lc of (state.lienClaims || []).filter((c) => c.status === 'ACTIVE_RECORDED')) {
    alerts.push({
      type: 'ACTIVE_MECHANICS_LIEN',
      severity: 'CRITICAL',
      stateCode: lc.stateCode,
      projectId: lc.projectId,
      claimId: lc.id,
      claimantName: lc.claimantName,
      claimAmountCents: lc.claimAmountCents,
    });
  }

  const criticalCount = alerts.filter((a) => a.severity === 'CRITICAL').length;
  const highCount = alerts.filter((a) => a.severity === 'HIGH').length;
  const score = Math.max(0, 100 - criticalCount * 20 - highCount * 8);

  const cert = signCertificate(state, 'LFPS1', {
    postureScore: score,
    projectCount: (state.projects || []).length,
    subcontractCount: (state.subcontracts || []).length,
    certifiedDraws: (state.draws || []).filter((d) => d.status === 'CERTIFIED_LOCKED').length,
    activeLienClaims: (state.lienClaims || []).filter((c) => c.status === 'ACTIVE_RECORDED').length,
    alertCount: alerts.length,
    auditFreezeActive: Boolean(state.governance.auditFreezeActive),
    scannedBy: actorLabel(actor),
  });

  const sweep = {
    id: randomId('rad'),
    postureScore: score,
    alertCount: alerts.length,
    alerts,
    certificate: cert,
    scannedBy: actorLabel(actor),
    scannedAt: new Date().toISOString(),
  };

  state.governance.lastRadarRunAt = sweep.scannedAt;
  state.governance.lastRadarSweep = sweep;
  if (!Array.isArray(state.radarHistory)) state.radarHistory = [];
  state.radarHistory.unshift(sweep);
  state.radarHistory = state.radarHistory.slice(0, 50);

  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    targetId: sweep.id,
    details: { postureScore: score, alertCount: alerts.length, kid: cert.kid },
  });
  return sweep;
}

module.exports = {
  RADAR_COOLDOWN_MS,
  buildDrawJournalEntries,
  evaluateDrawReadiness,
  prepareDrawPackage,
  certifyDrawPackage,
  recordLienClaim,
  resolveLienClaim,
  createExceptionWaiver,
  approveExceptionWaiver,
  revokeExceptionWaiver,
  setGlobalAuditFreeze,
  evaluateDrawGate,
  runComplianceRadar,
};
