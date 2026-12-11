'use strict';

const {
  genId,
  nowIso,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  revokePortalJti,
  signCertificate,
  scrubSecretsInText,
  appendAudit
} = require('./security');
const { lintProgram } = require('./bounty-engine');

const ALLOWED_WAIVER_TYPES = new Set([
  'embargo_extension',
  'out_of_band_bounty',
  'duplicate_goodwill_bonus',
  'out_of_scope_exception'
]);

function requestWaiver(state, input, actor) {
  const report = state.reports.find((r) => r.id === input.reportId);
  if (!report) throw Object.assign(new Error('Report not found'), { statusCode: 404, code: 'REPORT_NOT_FOUND' });
  const waiverType = String(input.waiverType || '').trim();
  if (!ALLOWED_WAIVER_TYPES.has(waiverType)) {
    throw Object.assign(new Error(`Unsupported waiverType: ${waiverType}`), { statusCode: 400, code: 'INVALID_WAIVER_TYPE' });
  }
  const justification = String(input.justification || '').trim();
  if (justification.length < 8) {
    throw Object.assign(new Error('Waiver justification must be >= 8 characters'), { statusCode: 400, code: 'JUSTIFICATION_REQUIRED' });
  }
  const extensionDays = waiverType === 'embargo_extension' ? Math.min(45, Math.max(1, Number(input.extensionDays || 30))) : 0;
  const waiver = {
    id: genId('wav'),
    reportId: report.id,
    programId: report.programId,
    waiverType,
    extensionDays,
    justification: justification.slice(0, 600),
    status: 'pending_approval',
    requestedBy: actor && actor.email ? actor.email.toLowerCase() : 'system',
    requestedAt: nowIso(),
    approvedBy: null,
    approvedAt: null,
    certId: null,
    certToken: null
  };
  state.embargoWaivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { reportId: report.id, waiverType, extensionDays }
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  const waiver = state.embargoWaivers.find((w) => w.id === waiverId);
  if (!waiver) throw Object.assign(new Error('Waiver not found'), { statusCode: 404, code: 'WAIVER_NOT_FOUND' });
  if (waiver.status !== 'pending_approval') {
    throw Object.assign(new Error(`Waiver is already ${waiver.status}`), { statusCode: 409, code: 'INVALID_WAIVER_STATE' });
  }
  const approverEmail = actor && actor.email ? actor.email.toLowerCase() : 'system';
  if (approverEmail === String(waiver.requestedBy || '').toLowerCase()) {
    throw Object.assign(new Error('Strict Segregation of Duties: waiver requester cannot self-approve'), {
      statusCode: 409,
      code: 'SELF_APPROVAL_FORBIDDEN'
    });
  }

  const now = nowIso();
  waiver.status = 'approved';
  waiver.approvedBy = approverEmail;
  waiver.approvedAt = now;

  const report = state.reports.find((r) => r.id === waiver.reportId);
  if (report && waiver.waiverType === 'embargo_extension' && waiver.extensionDays > 0) {
    const baseMs = report.disclosureDueAt ? Date.parse(report.disclosureDueAt) : Date.now();
    report.disclosureDueAt = new Date(baseMs + waiver.extensionDays * 86400 * 1000).toISOString();
  }

  const cert = signCertificate(state, 'BFWA1', {
    organization: state.workspace.organizationName,
    waiverId: waiver.id,
    reportId: waiver.reportId,
    waiverType: waiver.waiverType,
    extensionDays: waiver.extensionDays,
    newDisclosureDueAt: report ? report.disclosureDueAt : null,
    requestedBy: waiver.requestedBy,
    approvedBy: waiver.approvedBy,
    approvedAt: now
  });
  waiver.certId = cert.certId;
  waiver.certToken = cert.token;
  state.certificates.push(cert);

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { reportId: waiver.reportId, waiverType: waiver.waiverType, certId: cert.certId }
  });
  return { waiver, certificate: cert, report };
}

function setGlobalFreeze(state, enabled, reason, actor) {
  state.workspace.globalFreeze = Boolean(enabled);
  state.workspace.globalFreezeReason = state.workspace.globalFreeze
    ? String(reason || 'Security Program Governance Freeze').slice(0, 240)
    : null;
  appendAudit(state, {
    action: state.workspace.globalFreeze ? 'governance.freeze_enabled' : 'governance.freeze_released',
    actor,
    resourceType: 'workspace',
    resourceId: 'global',
    details: { globalFreeze: state.workspace.globalFreeze, reason: state.workspace.globalFreezeReason }
  });
  return {
    globalFreeze: state.workspace.globalFreeze,
    globalFreezeReason: state.workspace.globalFreezeReason
  };
}

function evaluateVdpGate(state, { programId = null, issueCertificate = false } = {}, actor = null) {
  const nowMs = Date.now();
  const blockers = [];
  const warnings = [];

  if (state.workspace.globalFreeze) {
    blockers.push({
      code: 'GLOBAL_VDP_FREEZE',
      message: `Workspace VDP freeze active: ${state.workspace.globalFreezeReason || 'Administrative hold'}`
    });
  }

  const programs = programId
    ? state.programs.filter((p) => p.id === programId)
    : state.programs;

  if (programId && programs.length === 0) {
    throw Object.assign(new Error('Program not found'), { statusCode: 404, code: 'PROGRAM_NOT_FOUND' });
  }

  for (const prog of programs) {
    const lint = lintProgram(prog, nowMs);
    for (const err of lint.errors) {
      blockers.push({ code: 'PROGRAM_LINT_FAILURE', programId: prog.id, message: `${prog.name}: ${err}` });
    }
    for (const warn of lint.warnings) {
      warnings.push({ code: 'PROGRAM_LINT_WARNING', programId: prog.id, message: `${prog.name}: ${warn}` });
    }
  }

  const reports = programId
    ? state.reports.filter((r) => r.programId === programId)
    : state.reports;

  let openCritical = 0;
  let overdueRemediation = 0;
  let overdueEmbargo = 0;

  for (const rep of reports) {
    const isActive = ['new', 'triaging', 'triaged', 'remediating', 'needs_more_info'].includes(rep.status);
    if (isActive && rep.severity === 'critical') openCritical++;

    if (isActive && rep.remediationDueAt && Date.parse(rep.remediationDueAt) < nowMs) {
      if (rep.severity === 'critical' || rep.severity === 'high') {
        overdueRemediation++;
        blockers.push({
          code: 'REMEDIATION_SLA_BREACHED',
          reportId: rep.id,
          severity: rep.severity,
          message: `Report ${rep.id} (${rep.severity}) breached remediation SLA (${rep.remediationDueAt})`
        });
      } else {
        warnings.push({
          code: 'REMEDIATION_SLA_OVERDUE',
          reportId: rep.id,
          severity: rep.severity,
          message: `Report ${rep.id} (${rep.severity}) overdue remediation`
        });
      }
    }

    if (isActive && rep.disclosureDueAt && Date.parse(rep.disclosureDueAt) < nowMs) {
      overdueEmbargo++;
      blockers.push({
        code: 'CVD_EMBARGO_EXPIRED_UNPATCHED',
        reportId: rep.id,
        message: `Report ${rep.id} exceeded 90-day Coordinated Vulnerability Disclosure embargo without resolution or BFWA1 extension`
      });
    }
  }

  const passed = blockers.length === 0;
  const score = Math.max(0, 100 - blockers.length * 25 - warnings.length * 5);

  let certificate = null;
  if (issueCertificate) {
    certificate = signCertificate(state, 'BFPS1', {
      organization: state.workspace.organizationName,
      programId: programId || 'workspace',
      status: passed ? 'PASS' : 'FAIL',
      complianceScore: score,
      totalPrograms: programs.length,
      totalReports: reports.length,
      openCritical,
      overdueRemediation,
      overdueEmbargo,
      blockerCount: blockers.length,
      evaluatedAt: nowIso()
    });
    state.certificates.push(certificate);
    appendAudit(state, {
      action: 'governance.posture_certified',
      actor,
      resourceType: 'vdp_gate',
      resourceId: programId || 'workspace',
      details: { status: passed ? 'PASS' : 'FAIL', complianceScore: score, certId: certificate.certId }
    });
  }

  return {
    status: passed ? 'PASS' : 'FAIL',
    passed,
    complianceScore: score,
    metrics: {
      totalPrograms: programs.length,
      totalReports: reports.length,
      openCritical,
      overdueRemediation,
      overdueEmbargo,
      totalSettledPayoutCents: state.bountyPayouts
        .filter((p) => p.status === 'settled' && (!programId || p.programId === programId))
        .reduce((acc, p) => acc + p.amountCents, 0)
    },
    blockers,
    warnings,
    certificate
  };
}

function createResearcherPortal(state, input, actor) {
  const researcher = state.researchers.find((r) => r.id === input.researcherId);
  if (!researcher) throw Object.assign(new Error('Researcher not found'), { statusCode: 404, code: 'RESEARCHER_NOT_FOUND' });
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    throw Object.assign(new Error('Portal PIN must be at least 6 characters'), { statusCode: 400, code: 'WEAK_PIN' });
  }
  const slug = String(input.slug || `res-${researcher.handle}-${genId('p').slice(2, 8)}`).toLowerCase().replace(/[^a-z0-9-]/g, '');
  if (state.researcherPortals.some((p) => p.slug === slug)) {
    throw Object.assign(new Error(`Portal slug "${slug}" already exists`), { statusCode: 409, code: 'PORTAL_SLUG_EXISTS' });
  }
  const portal = {
    id: genId('prt'),
    slug,
    researcherId: researcher.id,
    researcherHandle: researcher.handle,
    pinHash: hashPin(pin),
    active: true,
    issuedJtis: [],
    createdBy: actor && actor.email ? actor.email : 'system',
    createdAt: nowIso()
  };
  state.researcherPortals.push(portal);
  appendAudit(state, {
    action: 'portal.created',
    actor,
    resourceType: 'researcher_portal',
    resourceId: portal.id,
    details: { slug: portal.slug, researcherId: researcher.id }
  });
  return {
    id: portal.id,
    slug: portal.slug,
    researcherId: portal.researcherId,
    researcherHandle: portal.researcherHandle,
    active: portal.active,
    portalPath: `/portal.html?slug=${encodeURIComponent(portal.slug)}`,
    createdAt: portal.createdAt
  };
}

function authResearcherPortal(state, slug, pin) {
  const portal = state.researcherPortals.find((p) => p.slug === slug && p.active);
  if (!portal) throw Object.assign(new Error('Researcher portal not found or revoked'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
  if (!verifyPin(pin, portal.pinHash)) {
    throw Object.assign(new Error('Invalid portal PIN'), { statusCode: 401, code: 'INVALID_PIN' });
  }
  const issued = issuePortalToken(state, portal.slug, portal.researcherId, 3600);
  portal.issuedJtis.push(issued.jti);
  appendAudit(state, {
    action: 'portal.authenticated',
    actor: `researcher:${portal.researcherHandle}`,
    resourceType: 'researcher_portal',
    resourceId: portal.id,
    details: { slug: portal.slug, jti: issued.jti }
  });
  return {
    token: issued.token,
    expiresAt: issued.expiresAt,
    slug: portal.slug,
    researcherHandle: portal.researcherHandle
  };
}

function getResearcherPortalView(state, slug, token) {
  const verified = verifyPortalToken(state, token, slug);
  if (!verified.valid) {
    throw Object.assign(new Error(`Portal authentication failed: ${verified.code}`), {
      statusCode: 401,
      code: verified.code
    });
  }
  const portal = state.researcherPortals.find((p) => p.slug === slug && p.active);
  if (!portal) throw Object.assign(new Error('Portal revoked or inactive'), { statusCode: 401, code: 'PORTAL_REVOKED' });

  const researcher = state.researchers.find((r) => r.id === verified.payload.researcherId);
  if (!researcher) throw Object.assign(new Error('Researcher not found'), { statusCode: 404, code: 'RESEARCHER_NOT_FOUND' });

  // STRICT ZERO-LEAKAGE: only this researcher's reports, comments, safe-harbor certs & payouts — NEVER internalNotes, other researchers, or budget pools
  const ownReports = state.reports
    .filter((r) => r.researcherId === researcher.id)
    .map((r) => ({
      id: r.id,
      programId: r.programId,
      title: r.title,
      targetAsset: r.targetAsset,
      cweId: r.cweId,
      cveId: r.cveId,
      status: r.status,
      severity: r.severity,
      cvssScore: r.cvss ? r.cvss.baseScore : null,
      cvssVector: r.cvss ? r.cvss.vector : null,
      inScope: r.scopeEvaluation.inScope,
      safeHarborCertId: r.safeHarborCertId,
      safeHarborCertToken: r.safeHarborCertToken,
      remediationCertId: r.remediationCertId,
      remediationCertToken: r.remediationCertToken,
      submittedAt: r.submittedAt,
      disclosureDueAt: r.disclosureDueAt,
      resolvedAt: r.resolvedAt,
      comments: r.comments
    }));

  const ownPayouts = state.bountyPayouts
    .filter((p) => p.researcherId === researcher.id)
    .map((p) => ({
      id: p.id,
      reportId: p.reportId,
      amountCents: p.amountCents,
      currency: p.currency,
      status: p.status,
      settledAt: p.settledAt,
      certId: p.certId,
      certToken: p.certToken
    }));

  return {
    organization: state.workspace.organizationName,
    researcher: {
      id: researcher.id,
      handle: researcher.handle,
      displayName: researcher.displayName,
      reputationPoints: researcher.reputationPoints,
      validReportsCount: researcher.validReportsCount,
      totalPaidCents: researcher.totalPaidCents,
      taxFormType: researcher.taxFormType,
      taxFormVerified: researcher.taxFormVerified
    },
    reports: ownReports,
    payouts: ownPayouts
  };
}

function postResearcherPortalComment(state, slug, token, reportId, body) {
  const verified = verifyPortalToken(state, token, slug);
  if (!verified.valid) {
    throw Object.assign(new Error(`Portal authentication failed: ${verified.code}`), {
      statusCode: 401,
      code: verified.code
    });
  }
  const report = state.reports.find((r) => r.id === reportId && r.researcherId === verified.payload.researcherId);
  if (!report) {
    throw Object.assign(new Error('Report not found in your researcher scope'), { statusCode: 404, code: 'REPORT_NOT_FOUND' });
  }
  const text = String(body || '').trim();
  if (!text) throw Object.assign(new Error('Comment body is required'), { statusCode: 400, code: 'COMMENT_REQUIRED' });
  const researcher = state.researchers.find((r) => r.id === verified.payload.researcherId);
  const entry = {
    id: genId('cmt'),
    author: researcher ? researcher.handle : 'researcher',
    authorRole: 'researcher',
    body: scrubSecretsInText(text.slice(0, 2000)),
    createdAt: nowIso()
  };
  report.comments.push(entry);
  appendAudit(state, {
    action: 'portal.researcher_comment',
    actor: `researcher:${entry.author}`,
    resourceType: 'report',
    resourceId: report.id,
    details: { commentId: entry.id }
  });
  return entry;
}

function revokeResearcherPortal(state, portalId, actor) {
  const portal = state.researcherPortals.find((p) => p.id === portalId || p.slug === portalId);
  if (!portal) throw Object.assign(new Error('Portal not found'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
  portal.active = false;
  for (const jti of portal.issuedJtis || []) {
    revokePortalJti(state, jti);
  }
  appendAudit(state, {
    action: 'portal.revoked',
    actor,
    resourceType: 'researcher_portal',
    resourceId: portal.id,
    details: { slug: portal.slug, revokedJtisCount: (portal.issuedJtis || []).length }
  });
  return { id: portal.id, slug: portal.slug, active: false, revokedJtisCount: (portal.issuedJtis || []).length };
}

module.exports = {
  ALLOWED_WAIVER_TYPES,
  requestWaiver,
  approveWaiver,
  setGlobalFreeze,
  evaluateVdpGate,
  createResearcherPortal,
  authResearcherPortal,
  getResearcherPortalView,
  postResearcherPortalComment,
  revokeResearcherPortal
};
