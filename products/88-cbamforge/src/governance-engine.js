'use strict';

const {
  randomId,
  signEd25519Token,
  hashPin,
  verifyPin,
  signPortalToken,
  appendAudit,
  canAccessMemberState,
} = require('./security');
const { evaluateDeMinimis, evaluateCertificateHolding } = require('./cbam-engine');
const { assertNotAuditFrozen } = require('./declaration-engine');

const PROHIBITED_WAIVER_TYPES = new Set([
  'BYPASS_UNAUTHORIZED_DECLARANT',
  'BYPASS_EMISSIONS_FALSIFICATION',
  'BYPASS_STATUTORY_SURRENDER',
]);

function evaluateCustomsGate(state, query) {
  const importer = state.importers.find(
    (i) => i.id === query.importerId || i.eori === String(query.eori || '').trim().toUpperCase()
  );
  if (!importer) {
    const err = new Error('Importer not found for CBAM customs gate evaluation');
    err.code = 'IMPORTER_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  const reportingYear = Number(query.reportingYear || importer.reportingYear || 2026);
  const shipments = state.shipments.filter((s) => s.importerId === importer.id && s.reportingYear === reportingYear);
  const deMinimis = evaluateDeMinimis(shipments, importer.regime);
  const ytdRequiredCertificates = deMinimis.exempt
    ? 0
    : shipments.reduce((acc, s) => acc + (s.netCertificatesRequired || 0), 0);

  const holding = evaluateCertificateHolding({
    regime: importer.regime,
    ytdRequiredCertificates,
    certificatesHeld: importer.certificatesHeld,
    certificatesPurchasedInYear: importer.certificatesPurchasedYtd,
    euEtsPriceEurCentsPerTonne: state.marketConfig.weeklyEuEtsPriceEurCents,
    priorNonComplianceCount: importer.priorNonComplianceCount,
  });

  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.importerId === importer.id &&
      w.status === 'APPROVED' &&
      !w.revokedAt &&
      Date.parse(w.expiresAt) > Date.now()
  );
  const waivedCodes = new Set(activeWaivers.map((w) => w.waiverType));

  const blockers = [];
  if (state.governance && state.governance.auditFreezeActive) {
    blockers.push({ code: 'AUDIT_FREEZE_ACTIVE', message: 'Global EU/UK CBAM Customs Audit Freeze is active.' });
  }
  if (!deMinimis.exempt && importer.authorizedDeclarantStatus !== 'ACTIVE') {
    blockers.push({
      code: 'UNAUTHORIZED_DECLARANT',
      message: `Importer ${importer.eori} status is ${importer.authorizedDeclarantStatus}; Authorized CBAM Declarant status required above 50t.`,
    });
  }
  if (!deMinimis.exempt && !holding.quarterly80PctCompliant) {
    blockers.push({
      code: 'QUARTERLY_80PCT_HOLDING_SHORTFALL',
      message: `Art. 22(2) 80% holding shortfall: need ${holding.required80PctCertificates} certificates, currently holding ${holding.certificatesHeld}.`,
    });
  }
  const unverifiedShipments = shipments.filter((s) => s.reportingMethod === 'ACTUAL_UNVERIFIED');
  if (unverifiedShipments.length > 0 && !waivedCodes.has('PENDING_SUPPLIER_VERIFICATION')) {
    blockers.push({
      code: 'UNVERIFIED_ACTUAL_EMISSIONS',
      message: `${unverifiedShipments.length} shipment(s) claim unverified actual emissions without Accredited Verifier attestation (CBIN1).`,
    });
  }

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    decision,
    importerId: importer.id,
    eori: importer.eori,
    legalName: importer.legalName,
    memberState: importer.memberState,
    regime: importer.regime,
    reportingYear,
    authorizedDeclarantStatus: importer.authorizedDeclarantStatus,
    deMinimis,
    holding,
    activeWaiverIds: activeWaivers.map((w) => w.id),
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function createWaiver(state, input, actor) {
  assertNotAuditFrozen(state);
  const waiverType = String(input.waiverType || '').trim().toUpperCase();
  if (PROHIBITED_WAIVER_TYPES.has(waiverType)) {
    const err = new Error(`Statutory Prohibition: "${waiverType}" cannot be waived under EU Regulation (EU) 2023/956`);
    err.code = 'STATUTORY_PROHIBITION';
    err.statusCode = 409;
    throw err;
  }
  const allowedTypes = new Set(['PENDING_SUPPLIER_VERIFICATION', 'TEMPORARY_DEFAULT_FALLBACK', 'CUSTOMS_GRACE_EXTENSION']);
  if (!allowedTypes.has(waiverType)) {
    const err = new Error(`Unsupported waiverType "${waiverType}"`);
    err.code = 'INVALID_WAIVER_TYPE';
    err.statusCode = 400;
    throw err;
  }
  const importer = state.importers.find((i) => i.id === input.importerId || i.eori === String(input.eori || '').toUpperCase());
  if (!importer) {
    const err = new Error('Importer not found');
    err.code = 'IMPORTER_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  const ttlDays = Number.isInteger(input.ttlDays) && input.ttlDays > 0 && input.ttlDays <= 90 ? input.ttlDays : 30;
  const waiver = {
    id: randomId('wvr'),
    importerId: importer.id,
    importerEori: importer.eori,
    memberState: importer.memberState,
    waiverType,
    justification: String(input.justification || '').trim(),
    status: 'PENDING_APPROVAL',
    requestedBy: actor.id,
    approvedBy: null,
    approvedAt: null,
    revokedBy: null,
    revokedAt: null,
    expiresAt: new Date(Date.now() + ttlDays * 24 * 3600 * 1000).toISOString(),
    waiverCert: null,
    createdAt: new Date().toISOString(),
  };
  if (!waiver.justification) {
    const err = new Error('Waiver justification is required');
    err.code = 'MISSING_JUSTIFICATION';
    err.statusCode = 400;
    throw err;
  }
  state.waivers.push(waiver);
  appendAudit(state, actor, 'WAIVER_REQUESTED', 'WAIVER', waiver.id, { eori: importer.eori, waiverType });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  assertNotAuditFrozen(state);
  const wvr = state.waivers.find((w) => w.id === waiverId);
  if (!wvr) {
    const err = new Error('Waiver not found');
    err.code = 'WAIVER_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  if (wvr.requestedBy === actor.id) {
    const err = new Error('Strict Separation of Duties: requester cannot self-approve CBAM waiver');
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    err.statusCode = 409;
    throw err;
  }
  wvr.status = 'APPROVED';
  wvr.approvedBy = actor.id;
  wvr.approvedAt = new Date().toISOString();
  wvr.waiverCert = signEd25519Token(state, 'CBWA1', {
    waiverId: wvr.id,
    importerEori: wvr.importerEori,
    waiverType: wvr.waiverType,
    expiresAt: wvr.expiresAt,
    approvedBy: actor.id,
    approvedAt: wvr.approvedAt,
  });
  appendAudit(state, actor, 'WAIVER_APPROVED', 'WAIVER', wvr.id, {
    eori: wvr.importerEori,
    waiverType: wvr.waiverType,
    kid: wvr.waiverCert.kid,
  });
  return wvr;
}

function revokeWaiver(state, waiverId, actor) {
  const wvr = state.waivers.find((w) => w.id === waiverId);
  if (!wvr) {
    const err = new Error('Waiver not found');
    err.code = 'WAIVER_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  wvr.status = 'REVOKED';
  wvr.revokedBy = actor.id;
  wvr.revokedAt = new Date().toISOString();
  appendAudit(state, actor, 'WAIVER_REVOKED', 'WAIVER', wvr.id, { eori: wvr.importerEori });
  return wvr;
}

function setAuditFreeze(state, active, reason, actor) {
  state.governance.auditFreezeActive = Boolean(active);
  state.governance.auditFreezeReason = active ? String(reason || 'EU Customs Competent Authority Audit Freeze') : null;
  state.governance.auditFreezeUpdatedAt = new Date().toISOString();
  state.governance.auditFreezeUpdatedBy = actor.id;
  appendAudit(state, actor, active ? 'AUDIT_FREEZE_ENABLED' : 'AUDIT_FREEZE_RELEASED', 'GOVERNANCE', 'global', {
    reason: state.governance.auditFreezeReason,
  });
  return state.governance;
}

function runPostureRadar(state, input, actor) {
  const force = Boolean(input?.force);
  const lastRun = state.radarRuns && state.radarRuns.length > 0 ? state.radarRuns[state.radarRuns.length - 1] : null;
  if (lastRun && !force) {
    const elapsedMs = Date.now() - Date.parse(lastRun.ranAt);
    if (elapsedMs < 24 * 3600 * 1000) {
      const err = new Error('CBAM Posture Radar 24-hour cooldown is active; pass force=true as ADMIN to override');
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      err.statusCode = 429;
      throw err;
    }
  }
  if (force && actor.role !== 'ADMIN') {
    const err = new Error('Only ADMIN may force-override 24h Posture Radar cooldown');
    err.code = 'FORBIDDEN_FORCE_RADAR';
    err.statusCode = 403;
    throw err;
  }

  const assessments = state.importers.map((imp) => evaluateCustomsGate(state, { importerId: imp.id }));
  const totalBlocked = assessments.filter((a) => a.decision === 'BLOCKED').length;
  const totalQuarterlyShortfall = assessments.reduce((acc, a) => acc + a.holding.quarterlyShortfallCertificates, 0);
  const totalJuly1RiskEurCents = assessments.reduce((acc, a) => acc + a.holding.july1CancellationRiskEurCents, 0);
  const totalPenaltyExposureEurCents = assessments.reduce((acc, a) => acc + a.holding.totalNonComplianceExposureEurCents, 0);

  const run = {
    id: randomId('rdr'),
    ranAt: new Date().toISOString(),
    ranBy: actor.id,
    forced: force,
    importersEvaluated: assessments.length,
    importersPassed: assessments.length - totalBlocked,
    importersBlocked: totalBlocked,
    totalQuarterlyShortfallCertificates: totalQuarterlyShortfall,
    totalJuly1CancellationRiskEurCents: totalJuly1RiskEurCents,
    totalPenaltyExposureEurCents,
    assessments: assessments.map((a) => ({
      eori: a.eori,
      memberState: a.memberState,
      decision: a.decision,
      quarterlyShortfall: a.holding.quarterlyShortfallCertificates,
      july1RiskEurCents: a.holding.july1CancellationRiskEurCents,
      blockerCodes: a.blockers.map((b) => b.code),
    })),
  };
  run.radarCert = signEd25519Token(state, 'CBPS1', {
    radarId: run.id,
    ranAt: run.ranAt,
    importersEvaluated: run.importersEvaluated,
    importersBlocked: run.importersBlocked,
    totalQuarterlyShortfallCertificates: run.totalQuarterlyShortfallCertificates,
    totalJuly1CancellationRiskEurCents: run.totalJuly1CancellationRiskEurCents,
  });
  state.radarRuns.push(run);
  appendAudit(state, actor, 'POSTURE_RADAR_EXECUTED', 'RADAR', run.id, {
    importersBlocked: totalBlocked,
    totalQuarterlyShortfall,
    kid: run.radarCert.kid,
  });
  return run;
}

function createPortalInvite(state, input, actor) {
  const installation = state.installations.find((x) => x.id === input.installationId);
  if (!installation) {
    const err = new Error('Installation not found for supplier portal invite');
    err.code = 'INSTALLATION_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  const pin = String(input.pin || Math.floor(100000 + Math.random() * 899999));
  if (!/^\d{6,12}$/.test(pin)) {
    const err = new Error('Portal PIN must be 6-12 digits');
    err.code = 'INVALID_PIN_FORMAT';
    err.statusCode = 400;
    throw err;
  }
  const invite = {
    id: input.id || randomId('inv'),
    installationId: installation.id,
    operatorCode: installation.operatorCode,
    installationName: installation.name,
    country: installation.country,
    memberStateScope: installation.memberStateScope,
    contactEmail: String(input.contactEmail || 'emissions@supplier.example'),
    pinHash: hashPin(pin),
    active: true,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  state.portalInvites.push(invite);
  appendAudit(state, actor, 'PORTAL_INVITE_CREATED', 'PORTAL_INVITE', invite.id, {
    installationId: installation.id,
    operatorCode: installation.operatorCode,
  });
  return {
    id: invite.id,
    installationId: invite.installationId,
    operatorCode: invite.operatorCode,
    installationName: invite.installationName,
    country: invite.country,
    contactEmail: invite.contactEmail,
    pin,
    active: invite.active,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = state.portalInvites.find((inv) => inv.id === inviteId && inv.active);
  if (!invite || !verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid supplier portal invite ID or PIN');
    err.code = 'PORTAL_AUTH_FAILED';
    err.statusCode = 401;
    throw err;
  }
  const signed = signPortalToken(state.portalSecret, {
    inviteId: invite.id,
    installationId: invite.installationId,
    operatorCode: invite.operatorCode,
    country: invite.country,
  });
  return {
    token: signed.token,
    jti: signed.jti,
    expiresAt: new Date(signed.exp).toISOString(),
    installationId: invite.installationId,
    operatorCode: invite.operatorCode,
    installationName: invite.installationName,
  };
}

function revokePortalJti(state, jti, actor) {
  if (!jti) {
    const err = new Error('jti is required to revoke portal token');
    err.code = 'MISSING_JTI';
    err.statusCode = 400;
    throw err;
  }
  if (!state.revokedPortalJtis.includes(jti)) {
    state.revokedPortalJtis.push(jti);
  }
  appendAudit(state, actor, 'PORTAL_TOKEN_REVOKED', 'PORTAL', jti, {});
  return { jti, revoked: true };
}

function submitPortalInstallationEmissions(state, portalPayload, input) {
  assertNotAuditFrozen(state);
  const targetInstId = input.installationId || portalPayload.installationId;
  if (targetInstId !== portalPayload.installationId) {
    const err = new Error('Portal isolation violation: supplier token is strictly bound to its own installation');
    err.code = 'PORTAL_INSTALLATION_ISOLATION';
    err.statusCode = 403;
    throw err;
  }
  const inst = state.installations.find((x) => x.id === portalPayload.installationId);
  if (!inst) {
    const err = new Error('Installation not found');
    err.code = 'INSTALLATION_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  const directSeeGPerKg = Number(input.directSeeGPerKg);
  const indirectSeeGPerKg = Number(input.indirectSeeGPerKg ?? 0);
  if (!Number.isInteger(directSeeGPerKg) || directSeeGPerKg < 0 || !Number.isInteger(indirectSeeGPerKg) || indirectSeeGPerKg < 0) {
    const err = new Error('directSeeGPerKg and indirectSeeGPerKg must be non-negative integers');
    err.code = 'INVALID_SEE_VALUE';
    err.statusCode = 400;
    throw err;
  }
  inst.directSeeGPerKg = directSeeGPerKg;
  inst.indirectSeeGPerKg = indirectSeeGPerKg;
  if (Array.isArray(input.precursors)) {
    inst.precursors = input.precursors;
  }
  inst.verificationStatus = 'PENDING_VERIFICATION';
  inst.verifiedBy = null;
  inst.verifiedAt = null;
  inst.verificationCert = null;
  inst.submittedBy = `portal:${portalPayload.inviteId}`;
  inst.lastPortalSubmissionAt = new Date().toISOString();

  appendAudit(
    state,
    { id: `portal:${portalPayload.inviteId}`, role: 'SUPPLIER_PORTAL', name: inst.name },
    'PORTAL_EMISSIONS_SUBMITTED',
    'INSTALLATION',
    inst.id,
    { directSeeGPerKg, indirectSeeGPerKg, precursorCount: inst.precursors.length }
  );

  return {
    installationId: inst.id,
    operatorCode: inst.operatorCode,
    name: inst.name,
    country: inst.country,
    primaryCnCode: inst.primaryCnCode,
    directSeeGPerKg: inst.directSeeGPerKg,
    indirectSeeGPerKg: inst.indirectSeeGPerKg,
    precursors: inst.precursors,
    verificationStatus: inst.verificationStatus,
    lastPortalSubmissionAt: inst.lastPortalSubmissionAt,
  };
}

function buildOverview(state, actor) {
  const scopedImporters = state.importers.filter((i) => canAccessMemberState(actor, i.memberState));
  const scopedIds = new Set(scopedImporters.map((i) => i.id));
  const scopedShipments = state.shipments.filter((s) => scopedIds.has(s.importerId));
  const scopedInstallations = state.installations.filter((inst) => canAccessMemberState(actor, inst.memberStateScope));
  const scopedDeclarations = state.declarations.filter((d) => scopedIds.has(d.importerId));

  const gateResults = scopedImporters.map((i) => evaluateCustomsGate(state, { importerId: i.id }));
  const totalChargeableEmissionsGrams = scopedShipments.reduce((acc, s) => acc + (s.chargeableEmissionsGrams || 0), 0);
  const totalRequiredCertificates = gateResults.reduce((acc, g) => acc + g.holding.ytdRequiredCertificates, 0);
  const totalCertificatesHeld = scopedImporters.reduce((acc, i) => acc + (i.certificatesHeld || 0), 0);
  const totalQuarterlyShortfall = gateResults.reduce((acc, g) => acc + g.holding.quarterlyShortfallCertificates, 0);
  const totalJuly1RiskEurCents = gateResults.reduce((acc, g) => acc + g.holding.july1CancellationRiskEurCents, 0);

  return {
    product: 'CBAMForge',
    version: '1.0.0',
    weeklyEuEtsPriceEurCents: state.marketConfig.weeklyEuEtsPriceEurCents,
    auditFreezeActive: Boolean(state.governance.auditFreezeActive),
    kpis: {
      importerCount: scopedImporters.length,
      installationCount: scopedInstallations.length,
      verifiedInstallationCount: scopedInstallations.filter((x) => x.verificationStatus === 'VERIFIED').length,
      shipmentCount: scopedShipments.length,
      declarationCount: scopedDeclarations.length,
      totalChargeableEmissionsGrams,
      totalChargeableTonnesCo2e: Number((totalChargeableEmissionsGrams / 1000000).toFixed(3)),
      totalRequiredCertificates,
      totalCertificatesHeld,
      totalQuarterlyShortfallCertificates: totalQuarterlyShortfall,
      totalJuly1CancellationRiskEurCents: totalJuly1RiskEurCents,
      importersPassingGate: gateResults.filter((g) => g.decision === 'PASS').length,
      importersBlockedGate: gateResults.filter((g) => g.decision === 'BLOCKED').length,
    },
    gateSummaries: gateResults,
  };
}

function buildPublicPosture(state) {
  const gateResults = state.importers.map((i) => evaluateCustomsGate(state, { importerId: i.id }));
  const verifiedInsts = state.installations.filter((x) => x.verificationStatus === 'VERIFIED').length;
  const totalInsts = state.installations.length;
  const passing = gateResults.filter((g) => g.decision === 'PASS').length;
  const blocked = gateResults.filter((g) => g.decision === 'BLOCKED').length;
  return {
    product: 'CBAMForge',
    regime: 'EU_CBAM_2023_956_AND_UK_CBAM',
    status: blocked === 0 && !state.governance.auditFreezeActive ? 'COMPLIANT' : 'ATTENTION_REQUIRED',
    verifiedInstallationsPct: totalInsts > 0 ? Math.round((verifiedInsts * 100) / totalInsts) : 100,
    declarantsPassingCount: passing,
    declarantsBlockedCount: blocked,
    auditFreezeActive: Boolean(state.governance.auditFreezeActive),
    updatedAt: new Date().toISOString(),
  };
}

module.exports = {
  PROHIBITED_WAIVER_TYPES,
  evaluateCustomsGate,
  createWaiver,
  approveWaiver,
  revokeWaiver,
  setAuditFreeze,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalJti,
  submitPortalInstallationEmissions,
  buildOverview,
  buildPublicPosture,
};
