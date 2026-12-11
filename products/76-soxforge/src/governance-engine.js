'use strict';

const crypto = require('node:crypto');
const {
  appendAudit,
  signCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  ensureSigningKeys,
  actorLabel,
} = require('./security');
const { getPeriodMateriality } = require('./scoping-engine');
const { areItgcDependenciesEffective } = require('./testing-engine');
const { computeDeficiencyAggregation } = require('./deficiency-engine');

function assertNotFrozenOrLocked(state, period = null) {
  if (state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error('SEC/PCAOB Global Audit Freeze is active — mutations are locked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  if (period && state.governance && Array.isArray(state.governance.lockedPeriods) && state.governance.lockedPeriods.includes(period)) {
    const err = new Error(`Fiscal period ${period} is SOX §302/§404 certified and locked`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
}

function getActiveWaiverForControl(state, controlId, period) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.controlId === controlId &&
      w.period === period &&
      w.status === 'APPROVED' &&
      !w.revokedAt &&
      Date.parse(w.expiresAt) > now
  );
}

function computePortfolioSummary(state, period = '2026-FY', entityScope = null) {
  const materiality = getPeriodMateriality(state, period);
  const entities = (state.entities || []).filter((e) => !entityScope || entityScope.includes(e.id));
  const accounts = (state.accounts || []).filter(
    (a) => (!a.period || a.period === period) && (!entityScope || entityScope.includes(a.entityId))
  );
  const controls = (state.controls || []).filter(
    (c) => (!c.period || c.period === period) && (!entityScope || entityScope.includes(c.entityId))
  );
  const keyControls = controls.filter((c) => c.isKey);

  let walkthroughCertified = 0;
  let toeCertifiedEffective = 0;
  let toeIneffective = 0;
  let itgcAtRiskCount = 0;
  let waivedCount = 0;

  for (const ctl of keyControls) {
    const wts = (state.walkthroughs || []).filter(
      (w) => w.controlId === ctl.id && w.period === period && w.status === 'CERTIFIED' && w.designConclusion === 'EFFECTIVE'
    );
    if (wts.length > 0) walkthroughCertified++;

    const toes = (state.testRuns || []).filter((t) => t.controlId === ctl.id && t.period === period && t.status === 'CERTIFIED');
    const latestToe = toes[toes.length - 1];
    if (latestToe && latestToe.conclusion === 'EFFECTIVE') {
      toeCertifiedEffective++;
    } else if (latestToe && latestToe.conclusion === 'INEFFECTIVE') {
      toeIneffective++;
    } else if (getActiveWaiverForControl(state, ctl.id, period)) {
      waivedCount++;
    }

    if (ctl.controlType === 'AUTOMATED' || ctl.controlType === 'IT_DEPENDENT_MANUAL') {
      const itgc = areItgcDependenciesEffective(state, ctl, period);
      if (!itgc.effective) itgcAtRiskCount++;
    }
  }

  const aggregation = computeDeficiencyAggregation(state, period, entityScope);
  const keyTotal = keyControls.length || 1;
  const walkthroughPct = Math.round((walkthroughCertified / keyTotal) * 100);
  const toeEffectivePct = Math.round(((toeCertifiedEffective + waivedCount) / keyTotal) * 100);

  let score = Math.round(walkthroughPct * 0.3 + toeEffectivePct * 0.7);
  if (aggregation.totalEffectiveMaterialWeaknesses > 0) {
    score = Math.min(score, 45);
  } else if (aggregation.openSignificantDeficiencies > 0) {
    score = Math.max(0, score - aggregation.openSignificantDeficiencies * 8);
  }
  if (itgcAtRiskCount > 0) {
    score = Math.max(0, score - itgcAtRiskCount * 5);
  }

  const lockedPeriods = (state.governance && state.governance.lockedPeriods) || [];
  const subCert = (state.subCertifications || []).find((s) => s.period === period && s.status === 'CERTIFIED') || null;

  return {
    period,
    materiality,
    entitiesCount: entities.length,
    inScopeAccountsCount: accounts.filter((a) => a.inScope).length,
    totalAccountsCount: accounts.length,
    totalControlsCount: controls.length,
    keyControlsCount: keyControls.length,
    walkthroughCertifiedCount: walkthroughCertified,
    walkthroughCoveragePct: walkthroughPct,
    toeCertifiedEffectiveCount: toeCertifiedEffective,
    toeIneffectiveCount: toeIneffective,
    waivedKeyControlsCount: waivedCount,
    toeEffectivePct,
    itgcAtRiskCount,
    deficiencies: aggregation,
    icfrReadinessScore: Math.max(0, Math.min(100, score)),
    periodLocked: lockedPeriods.includes(period),
    subCertificationId: subCert ? subCert.id : null,
    auditFreezeActive: Boolean(state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active),
  };
}

/**
 * SOX 404 Filing / 10-K / ERP Period Close Gate.
 */
function evaluateFilingGate(state, period = '2026-FY', options = {}) {
  const summary = computePortfolioSummary(state, period);
  const reasons = [];

  if (summary.auditFreezeActive) {
    reasons.push({ code: 'AUDIT_FREEZE_ACTIVE', message: 'Global SEC/PCAOB Audit Freeze is engaged' });
  }
  if (summary.deficiencies.totalEffectiveMaterialWeaknesses > 0) {
    reasons.push({
      code: 'OPEN_MATERIAL_WEAKNESS',
      message: `${summary.deficiencies.totalEffectiveMaterialWeaknesses} open/aggregated Material Weakness(es) prevent unqualified SOX 404 ICFR assertion`,
    });
  }
  const untestedKeyControls = summary.keyControlsCount - summary.toeCertifiedEffectiveCount - summary.waivedKeyControlsCount;
  if (untestedKeyControls > 0) {
    reasons.push({
      code: 'KEY_CONTROLS_NOT_EFFECTIVE',
      message: `${untestedKeyControls} key control(s) lack certified EFFECTIVE TOE or approved compensating waiver`,
    });
  }
  if (summary.itgcAtRiskCount > 0) {
    reasons.push({
      code: 'ITGC_DEPENDENCY_INEFFECTIVE',
      message: `${summary.itgcAtRiskCount} automated/IT-dependent control(s) rely on untested or ineffective ITGCs`,
    });
  }
  if (options.requireSubCertification && !summary.subCertificationId) {
    reasons.push({
      code: 'MISSING_SOX_302_404_SUBCERT',
      message: `Period ${period} has not been dual-control certified under SOX §302/§404`,
    });
  }

  const allowed = reasons.length === 0;
  return {
    period,
    decision: allowed ? 'ALLOW' : 'BLOCK',
    code: allowed ? 'SOX_404_COMPLIANT' : reasons[0].code,
    icfrReadinessScore: summary.icfrReadinessScore,
    icfrOpinion: summary.deficiencies.icfrOpinion,
    reasons,
    evaluatedAt: new Date().toISOString(),
  };
}

function initiateSubCertification(state, input, actor = 'system') {
  const period = String(input.period || '2026-FY').trim();
  assertNotFrozenOrLocked(state, period);
  const summary = computePortfolioSummary(state, period);
  const assertionType = String(input.assertionType || 'UNQUALIFIED_EFFECTIVE').toUpperCase();
  if (!['UNQUALIFIED_EFFECTIVE', 'ADVERSE_DISCLOSED'].includes(assertionType)) {
    const err = new Error(`Invalid assertionType: ${assertionType}`);
    err.status = 400;
    err.code = 'INVALID_ASSERTION_TYPE';
    throw err;
  }
  if (assertionType === 'UNQUALIFIED_EFFECTIVE' && summary.deficiencies.totalEffectiveMaterialWeaknesses > 0) {
    const err = new Error('Cannot assert UNQUALIFIED_EFFECTIVE ICFR while open/aggregated Material Weaknesses exist');
    err.status = 409;
    err.code = 'MATERIAL_WEAKNESS_BLOCKS_UNQUALIFIED';
    throw err;
  }

  const subCert = {
    id: `subc_${crypto.randomBytes(5).toString('hex')}`,
    period,
    section: String(input.section || 'SOX_404_AND_302').toUpperCase(),
    assertionType,
    icfrReadinessScore: summary.icfrReadinessScore,
    openMaterialWeaknesses: summary.deficiencies.totalEffectiveMaterialWeaknesses,
    openSignificantDeficiencies: summary.deficiencies.openSignificantDeficiencies,
    notes: String(input.notes || 'Management assessment of ICFR effectiveness under COSO 2013 completed.').trim(),
    status: 'PENDING_CFO_APPROVAL',
    preparedBy: actorLabel(actor),
    preparedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  };
  if (!Array.isArray(state.subCertifications)) state.subCertifications = [];
  state.subCertifications.push(subCert);

  appendAudit(state, {
    action: 'subcert.initiated',
    actor,
    targetId: subCert.id,
    details: { period, section: subCert.section, assertionType },
  });
  return subCert;
}

function approveSubCertification(state, subCertId, input, actor = 'system') {
  const subCert = (state.subCertifications || []).find((s) => s.id === subCertId);
  if (!subCert) {
    const err = new Error(`Sub-certification not found: ${subCertId}`);
    err.status = 404;
    err.code = 'SUBCERT_NOT_FOUND';
    throw err;
  }
  if (subCert.status === 'CERTIFIED') {
    const err = new Error('Sub-certification is already finalized');
    err.status = 409;
    err.code = 'SUBCERT_ALREADY_FINALIZED';
    throw err;
  }
  assertNotFrozenOrLocked(state, subCert.period);
  const approver = actorLabel(actor);
  if (approver.toLowerCase() === String(subCert.preparedBy || '').toLowerCase()) {
    const err = new Error('Dual-Control SoD violation: sub-certification preparer cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  subCert.approvedBy = approver;
  subCert.approvedAt = new Date().toISOString();
  subCert.approvalNotes = String(input.notes || 'CFO/CEO §302 & §404 certification signed').trim();
  subCert.status = 'CERTIFIED';
  subCert.certificate = signCertificate(state, 'SXSC1', {
    subCertificationId: subCert.id,
    period: subCert.period,
    section: subCert.section,
    assertionType: subCert.assertionType,
    icfrReadinessScore: subCert.icfrReadinessScore,
    openMaterialWeaknesses: subCert.openMaterialWeaknesses,
    preparedBy: subCert.preparedBy,
    approvedBy: subCert.approvedBy,
  });

  if (!state.governance) state.governance = { lockedPeriods: [], auditFreeze: { active: false } };
  if (!Array.isArray(state.governance.lockedPeriods)) state.governance.lockedPeriods = [];
  if (!state.governance.lockedPeriods.includes(subCert.period)) {
    state.governance.lockedPeriods.push(subCert.period);
  }

  appendAudit(state, {
    action: 'subcert.certified_and_period_locked',
    actor,
    targetId: subCert.id,
    details: { period: subCert.period, assertionType: subCert.assertionType, kid: subCert.certificate.kid },
  });
  return subCert;
}

function setAuditFreeze(state, active, reason, actor = 'system') {
  if (!state.governance) state.governance = { lockedPeriods: [], auditFreeze: { active: false } };
  state.governance.auditFreeze = {
    active: Boolean(active),
    reason: String(reason || (active ? 'PCAOB / External Audit Inspection Freeze' : 'Freeze lifted')).trim(),
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: active ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_lifted',
    actor,
    targetId: 'global_audit_freeze',
    details: { active: state.governance.auditFreeze.active, reason: state.governance.auditFreeze.reason },
  });
  return state.governance.auditFreeze;
}

function requestWaiver(state, input, actor = 'system') {
  const control = (state.controls || []).find((c) => c.id === input.controlId);
  if (!control) {
    const err = new Error(`Control not found: ${input.controlId}`);
    err.status = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  const period = String(input.period || control.period || '2026-FY').trim();
  assertNotFrozenOrLocked(state, period);
  const ttlDays = Math.max(1, Math.min(90, Math.trunc(Number(input.ttlDays || 30))));
  const waiver = {
    id: `wvr_${crypto.randomBytes(5).toString('hex')}`,
    controlId: control.id,
    entityId: control.entityId,
    period,
    reason: String(input.reason || 'Temporary compensating control / roll-forward timing extension').trim(),
    compensatingMitigation: String(input.compensatingMitigation || 'Daily CFO manual ledger sign-off').trim(),
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt: new Date(Date.now() + ttlDays * 86400 * 1000).toISOString(),
    revokedAt: null,
    certificate: null,
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    entityId: waiver.entityId,
    targetId: waiver.id,
    details: { controlId: waiver.controlId, period, ttlDays },
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor = 'system') {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver cannot be approved in status ${waiver.status}`);
    err.status = 409;
    err.code = 'WAIVER_INVALID_STATE';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver.toLowerCase() === String(waiver.requestedBy || '').toLowerCase()) {
    const err = new Error('Dual-Control SoD violation: waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  waiver.status = 'APPROVED';
  waiver.approvedBy = approver;
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = signCertificate(state, 'SXWA1', {
    waiverId: waiver.id,
    controlId: waiver.controlId,
    entityId: waiver.entityId,
    period: waiver.period,
    expiresAt: waiver.expiresAt,
    requestedBy: waiver.requestedBy,
    approvedBy: waiver.approvedBy,
  });
  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    entityId: waiver.entityId,
    targetId: waiver.id,
    details: { controlId: waiver.controlId, kid: waiver.certificate.kid },
  });
  return waiver;
}

function revokeWaiver(state, waiverId, reason, actor = 'system') {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokedBy = actorLabel(actor);
  waiver.revocationReason = String(reason || 'Manual revocation').trim();
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    entityId: waiver.entityId,
    targetId: waiver.id,
    details: { controlId: waiver.controlId, reason: waiver.revocationReason },
  });
  return waiver;
}

function runPostureSweep(state, input = {}, actor = 'system') {
  const period = String(input.period || '2026-FY').trim();
  const force = Boolean(input.force);
  if (!state.radar) state.radar = { lastRunAt: null, sweeps: [] };

  const cooldownMs = 24 * 3600 * 1000;
  if (!force && state.radar.lastRunAt) {
    const elapsed = Date.now() - Date.parse(state.radar.lastRunAt);
    if (elapsed < cooldownMs) {
      const err = new Error('ICFR Posture Radar 24-hour cooldown active');
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      err.retryAfterSeconds = Math.ceil((cooldownMs - elapsed) / 1000);
      throw err;
    }
  }

  const summary = computePortfolioSummary(state, period);
  const gate = evaluateFilingGate(state, period);
  const alerts = [];
  if (summary.deficiencies.totalEffectiveMaterialWeaknesses > 0) {
    alerts.push({ severity: 'CRITICAL', code: 'OPEN_MW', message: `${summary.deficiencies.totalEffectiveMaterialWeaknesses} Material Weakness(es) open` });
  }
  if (summary.itgcAtRiskCount > 0) {
    alerts.push({ severity: 'HIGH', code: 'ITGC_CASCADE_RISK', message: `${summary.itgcAtRiskCount} automated controls face ITGC reliance escalation` });
  }
  const overdueRemediation = (state.deficiencies || []).filter(
    (d) => d.period === period && d.status !== 'REMEDIATED_VERIFIED' && Date.parse(d.targetRemediationDate) < Date.now()
  );
  if (overdueRemediation.length > 0) {
    alerts.push({ severity: 'MEDIUM', code: 'OVERDUE_REMEDIATION', message: `${overdueRemediation.length} deficiency remediation plan(s) past target date` });
  }

  const sweep = {
    id: `rad_${crypto.randomBytes(5).toString('hex')}`,
    period,
    icfrReadinessScore: summary.icfrReadinessScore,
    icfrOpinion: summary.deficiencies.icfrOpinion,
    gateDecision: gate.decision,
    alerts,
    runBy: actorLabel(actor),
    runAt: new Date().toISOString(),
    certificate: signCertificate(state, 'SXPS1', {
      period,
      icfrReadinessScore: summary.icfrReadinessScore,
      icfrOpinion: summary.deficiencies.icfrOpinion,
      gateDecision: gate.decision,
      keyControlsCount: summary.keyControlsCount,
      toeCertifiedEffectiveCount: summary.toeCertifiedEffectiveCount,
      openMaterialWeaknesses: summary.deficiencies.totalEffectiveMaterialWeaknesses,
    }),
  };

  state.radar.lastRunAt = sweep.runAt;
  state.radar.sweeps.unshift(sweep);
  if (state.radar.sweeps.length > 50) state.radar.sweeps = state.radar.sweeps.slice(0, 50);

  appendAudit(state, {
    action: 'radar.posture_sweep_executed',
    actor,
    targetId: sweep.id,
    details: { period, score: sweep.icfrReadinessScore, gateDecision: sweep.gateDecision, alertCount: alerts.length },
  });
  return sweep;
}

// === Zero-Leakage External Big-4 Auditor Portal (SXAP1) & PBC Requests ===

function createAuditorPortalInvite(state, input, actor = 'system') {
  const firmName = String(input.firmName || 'External PCAOB Auditor').trim();
  const auditorEmail = String(input.auditorEmail || 'partner@big4-audit.example').trim().toLowerCase();
  const period = String(input.period || '2026-FY').trim();
  const entityIds = Array.isArray(input.entityIds) && input.entityIds.length > 0 ? [...input.entityIds] : (state.entities || []).map((e) => e.id);
  const pin = String(input.pin || String(Math.floor(100000 + crypto.randomInt(0, 900000)))).trim();
  if (pin.length < 6) {
    const err = new Error('Auditor portal PIN must be at least 6 characters');
    err.status = 400;
    err.code = 'WEAK_PORTAL_PIN';
    throw err;
  }
  const invite = {
    id: input.id || `audinv_${crypto.randomBytes(5).toString('hex')}`,
    firmName,
    auditorEmail,
    period,
    entityIds,
    pinHash: hashPin(pin),
    active: true,
    issuedJtis: [],
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);

  appendAudit(state, {
    action: 'portal.invite_created',
    actor,
    targetId: invite.id,
    details: { firmName, auditorEmail, period, entityCount: entityIds.length },
  });

  return {
    id: invite.id,
    firmName: invite.firmName,
    auditorEmail: invite.auditorEmail,
    period: invite.period,
    entityIds: invite.entityIds,
    pin, // returned once upon creation
    createdAt: invite.createdAt,
  };
}

function loginAuditorPortal(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || !invite.active) {
    const err = new Error('Auditor portal invite not found or revoked');
    err.status = 401;
    err.code = 'PORTAL_INVITE_INVALID';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid auditor portal PIN');
    err.status = 401;
    err.code = 'PORTAL_PIN_INVALID';
    throw err;
  }
  const issued = issuePortalToken(
    state,
    {
      inviteId: invite.id,
      firmName: invite.firmName,
      auditorEmail: invite.auditorEmail,
      period: invite.period,
      entityIds: invite.entityIds,
    },
    3600
  );
  invite.issuedJtis.push(issued.jti);
  appendAudit(state, {
    action: 'portal.auditor_authenticated',
    actor: invite.auditorEmail,
    targetId: invite.id,
    details: { firmName: invite.firmName, jti: issued.jti },
  });
  return {
    token: issued.token,
    jti: issued.jti,
    expiresAt: issued.expiresAt,
    firmName: invite.firmName,
    period: invite.period,
    entityIds: invite.entityIds,
  };
}

function revokeAuditorPortalSession(state, inviteId, jti = null, actor = 'system') {
  const sec = ensureSigningKeys(state);
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) {
    const err = new Error(`Portal invite not found: ${inviteId}`);
    err.status = 404;
    err.code = 'PORTAL_INVITE_NOT_FOUND';
    throw err;
  }
  if (jti) {
    if (!sec.revokedPortalJtis.includes(jti)) sec.revokedPortalJtis.push(jti);
  } else {
    invite.active = false;
    for (const tokenJti of invite.issuedJtis || []) {
      if (!sec.revokedPortalJtis.includes(tokenJti)) sec.revokedPortalJtis.push(tokenJti);
    }
  }
  appendAudit(state, {
    action: 'portal.session_revoked',
    actor,
    targetId: invite.id,
    details: { jti: jti || 'ALL_INVITE_SESSIONS' },
  });
  return { inviteId: invite.id, active: invite.active, revokedCount: jti ? 1 : (invite.issuedJtis || []).length };
}

function getSanitizedPortalSnapshot(state, token) {
  const check = verifyPortalToken(state, token);
  if (!check.valid) {
    const err = new Error(`Portal authentication failed: ${check.code}`);
    err.status = 401;
    err.code = check.code;
    throw err;
  }
  const { period, entityIds, firmName, auditorEmail, inviteId } = check.payload;
  const summary = computePortfolioSummary(state, period, entityIds);
  const controls = (state.controls || [])
    .filter((c) => entityIds.includes(c.entityId))
    .map((c) => ({
      id: c.id,
      code: c.code,
      title: c.title,
      entityId: c.entityId,
      processArea: c.processArea,
      cosoComponent: c.cosoComponent,
      controlType: c.controlType,
      frequency: c.frequency,
      riskRating: c.riskRating,
      isKey: c.isKey,
      assertions: c.assertions,
    }));
  const walkthroughCerts = (state.walkthroughs || [])
    .filter((w) => w.period === period && entityIds.includes(w.entityId) && w.certificate)
    .map((w) => ({
      id: w.id,
      controlId: w.controlId,
      designConclusion: w.designConclusion,
      reviewedBy: w.reviewedBy,
      token: w.certificate.token,
    }));
  const testCerts = (state.testRuns || [])
    .filter((t) => t.period === period && entityIds.includes(t.entityId) && t.certificate)
    .map((t) => ({
      id: t.id,
      controlId: t.controlId,
      phase: t.phase,
      testedSampleCount: t.testedSampleCount,
      requiredSampleSize: t.sampling.totalRequiredSampleSize,
      exceptionsCount: t.exceptionsCount,
      conclusion: t.conclusion,
      token: t.certificate.token,
    }));
  const subCerts = (state.subCertifications || [])
    .filter((s) => s.period === period && s.certificate)
    .map((s) => ({
      id: s.id,
      section: s.section,
      assertionType: s.assertionType,
      approvedBy: s.approvedBy,
      token: s.certificate.token,
    }));
  const pbcRequests = (state.pbcRequests || [])
    .filter((p) => p.period === period && (!p.entityId || entityIds.includes(p.entityId)))
    .map((p) => ({
      id: p.id,
      controlId: p.controlId,
      entityId: p.entityId,
      subject: p.subject,
      question: p.question,
      status: p.status,
      askedBy: p.askedBy,
      askedAt: p.askedAt,
      response: p.response,
      respondedBy: p.respondedBy,
      respondedAt: p.respondedAt,
    }));

  // Zero-leakage: NEVER returns apiKeys, vault KEKs/ciphertexts, webhook secrets, or out-of-scope entities
  return {
    auditorContext: { inviteId, firmName, auditorEmail, period, scopedEntityIds: entityIds },
    summary,
    controls,
    walkthroughCerts,
    testCerts,
    subCerts,
    pbcRequests,
  };
}

function submitPortalPbcRequest(state, token, input) {
  const check = verifyPortalToken(state, token);
  if (!check.valid) {
    const err = new Error(`Portal authentication failed: ${check.code}`);
    err.status = 401;
    err.code = check.code;
    throw err;
  }
  const { period, entityIds, auditorEmail, firmName } = check.payload;
  const controlId = input.controlId ? String(input.controlId).trim() : null;
  let entityId = input.entityId ? String(input.entityId).trim() : entityIds[0] || null;
  if (controlId) {
    const ctl = (state.controls || []).find((c) => c.id === controlId);
    if (!ctl || !entityIds.includes(ctl.entityId)) {
      const err = new Error('Control is out of auditor portal scope');
      err.status = 403;
      err.code = 'PORTAL_SCOPE_FORBIDDEN';
      throw err;
    }
    entityId = ctl.entityId;
  } else if (entityId && !entityIds.includes(entityId)) {
    const err = new Error('Entity is out of auditor portal scope');
    err.status = 403;
    err.code = 'PORTAL_SCOPE_FORBIDDEN';
    throw err;
  }
  const subject = String(input.subject || '').trim();
  const question = String(input.question || '').trim();
  if (!subject || !question) {
    const err = new Error('PBC subject and question are required');
    err.status = 400;
    err.code = 'INVALID_PBC_INPUT';
    throw err;
  }
  const pbc = {
    id: `pbc_${crypto.randomBytes(5).toString('hex')}`,
    period,
    entityId,
    controlId,
    subject,
    question,
    status: 'OPEN',
    askedBy: `${firmName} (${auditorEmail})`,
    askedAt: new Date().toISOString(),
    response: null,
    respondedBy: null,
    respondedAt: null,
  };
  if (!Array.isArray(state.pbcRequests)) state.pbcRequests = [];
  state.pbcRequests.push(pbc);
  appendAudit(state, {
    action: 'pbc.request_submitted',
    actor: auditorEmail,
    entityId,
    targetId: pbc.id,
    details: { controlId, subject },
  });
  return pbc;
}

function respondPbcRequest(state, pbcId, responseText, actor = 'system') {
  const pbc = (state.pbcRequests || []).find((p) => p.id === pbcId);
  if (!pbc) {
    const err = new Error(`PBC request not found: ${pbcId}`);
    err.status = 404;
    err.code = 'PBC_NOT_FOUND';
    throw err;
  }
  const text = String(responseText || '').trim();
  if (!text) {
    const err = new Error('PBC response cannot be empty');
    err.status = 400;
    err.code = 'EMPTY_PBC_RESPONSE';
    throw err;
  }
  pbc.response = text;
  pbc.status = 'ANSWERED';
  pbc.respondedBy = actorLabel(actor);
  pbc.respondedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'pbc.request_answered',
    actor,
    entityId: pbc.entityId,
    targetId: pbc.id,
    details: { controlId: pbc.controlId },
  });
  return pbc;
}

module.exports = {
  assertNotFrozenOrLocked,
  getActiveWaiverForControl,
  computePortfolioSummary,
  evaluateFilingGate,
  initiateSubCertification,
  approveSubCertification,
  setAuditFreeze,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  runPostureSweep,
  createAuditorPortalInvite,
  loginAuditorPortal,
  revokeAuditorPortalSession,
  getSanitizedPortalSnapshot,
  submitPortalPbcRequest,
  respondPbcRequest,
};
