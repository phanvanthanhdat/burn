'use strict';

const {
  randomId,
  actorLabel,
  hashPin,
  verifyPin,
  signPortalToken,
  signCertificate,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const { evaluateCaseSla } = require('./jurisdiction-engine');

function requestGovernanceWaiver(state, input, actor) {
  const title = String(input.title || '').trim();
  const reason = String(input.reason || '').trim();
  const caseId = input.caseId ? String(input.caseId).trim() : null;
  const expiresDays = Number(input.expiresDays) > 0 ? Math.min(Number(input.expiresDays), 90) : 30;
  if (title.length < 5 || reason.length < 15) {
    const err = new Error('Governance waiver requires title (min 5 chars) and reason (min 15 chars).');
    err.status = 400;
    err.code = 'WAIVER_INVALID_INPUT';
    throw err;
  }

  const waiver = {
    id: randomId('wav', 5),
    title,
    reason,
    caseId,
    status: 'pending_approval',
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt: new Date(Date.now() + expiresDays * 86400 * 1000).toISOString(),
    certificateId: null,
  };
  state.waivers.push(waiver);

  appendAudit(state, {
    actor,
    action: 'GOVERNANCE_WAIVER_REQUESTED',
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { title, caseId, expiresAt: waiver.expiresAt },
  });

  return waiver;
}

function approveGovernanceWaiver(state, waiverId, actor) {
  const waiver = state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'pending_approval') {
    const err = new Error(`Waiver is already ${waiver.status}.`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approver = actorLabel(actor);
  if (waiver.requestedBy === approver) {
    const err = new Error('Strict Separation of Duties (SoD): requester cannot self-approve a governance waiver.');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  waiver.status = 'approved';
  waiver.approvedBy = approver;
  waiver.approvedAt = new Date().toISOString();

  const cert = signCertificate(state, 'WFWA1', {
    waiverId: waiver.id,
    title: waiver.title,
    caseId: waiver.caseId,
    requestedBy: waiver.requestedBy,
    approvedBy: approver,
    expiresAt: waiver.expiresAt,
  });
  state.certificates.push(cert);
  waiver.certificateId = cert.certId;

  appendAudit(state, {
    actor,
    action: 'GOVERNANCE_WAIVER_APPROVED',
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { requestedBy: waiver.requestedBy, approvedBy: approver, certId: cert.certId },
  });

  return { waiver, certificate: cert };
}

function createBoardPortalLink(state, input, actor) {
  const label = String(input.label || 'Board Audit Committee Briefing').trim();
  const pin = String(input.pin || '').trim();
  const ttlHours = Number(input.ttlHours) > 0 ? Math.min(Number(input.ttlHours), 720) : 168;
  if (pin.length < 4) {
    const err = new Error('Board Audit Portal link requires a PIN (min 4 characters).');
    err.status = 400;
    err.code = 'PORTAL_PIN_REQUIRED';
    throw err;
  }

  const linkId = randomId('bpl', 5);
  const signed = signPortalToken(
    state,
    {
      linkId,
      scope: 'board_audit_committee',
      label,
    },
    ttlHours * 3600
  );

  const rec = {
    id: linkId,
    label,
    jti: signed.jti,
    pinHash: hashPin(pin),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
    expiresAt: signed.expiresAt,
    revoked: false,
    revokedAt: null,
  };
  state.portalLinks.push(rec);

  appendAudit(state, {
    actor,
    action: 'BOARD_PORTAL_LINK_CREATED',
    resourceType: 'portal_link',
    resourceId: linkId,
    details: { label, jti: signed.jti, expiresAt: signed.expiresAt },
  });

  return {
    id: rec.id,
    label: rec.label,
    jti: rec.jti,
    token: signed.token,
    portalPath: `/portal?token=${encodeURIComponent(signed.token)}`,
    expiresAt: rec.expiresAt,
    revoked: false,
  };
}

function revokeBoardPortalLink(state, linkId, actor) {
  const rec = state.portalLinks.find((l) => l.id === linkId);
  if (!rec) {
    const err = new Error(`Portal link not found: ${linkId}`);
    err.status = 404;
    err.code = 'PORTAL_LINK_NOT_FOUND';
    throw err;
  }
  rec.revoked = true;
  rec.revokedAt = new Date().toISOString();
  if (!state.revokedJtis) state.revokedJtis = {};
  state.revokedJtis[rec.jti] = rec.revokedAt;

  appendAudit(state, {
    actor,
    action: 'BOARD_PORTAL_LINK_REVOKED',
    resourceType: 'portal_link',
    resourceId: rec.id,
    details: { jti: rec.jti },
  });

  return { id: rec.id, jti: rec.jti, revoked: true, revokedAt: rec.revokedAt };
}

function verifyBoardPortalPin(state, linkId, pin) {
  const rec = state.portalLinks.find((l) => l.id === linkId);
  if (!rec || rec.revoked) return false;
  return verifyPin(pin, rec.pinHash);
}

function evaluateComplianceGate(state, opts = {}) {
  const nowMs = Date.now();
  const cases = opts.jurisdiction
    ? state.cases.filter((c) => c.jurisdiction === String(opts.jurisdiction).toUpperCase())
    : state.cases;

  const blockers = [];
  let ackOverdueCount = 0;
  let feedbackOverdueCount = 0;
  let unassignedCriticalCount = 0;

  for (const c of cases) {
    const sla = evaluateCaseSla(c, nowMs);
    const hasActiveWaiver = state.waivers.some(
      (w) => w.status === 'approved' && w.caseId === c.id && new Date(w.expiresAt).getTime() > nowMs
    );

    if (sla.ackOverdue && !hasActiveWaiver) {
      ackOverdueCount += 1;
      blockers.push({
        code: 'STATUTORY_ACK_7D_OVERDUE',
        caseCode: c.caseCode,
        jurisdiction: c.jurisdiction,
        message: `Case ${c.caseCode} breached mandatory 7-day statutory acknowledgement SLA.`,
      });
    }
    if (sla.feedbackOverdue && !hasActiveWaiver) {
      feedbackOverdueCount += 1;
      blockers.push({
        code: 'STATUTORY_FEEDBACK_SLA_OVERDUE',
        caseCode: c.caseCode,
        jurisdiction: c.jurisdiction,
        message: `Case ${c.caseCode} breached statutory feedback SLA (${c.feedbackDueAt}).`,
      });
    }
    if (c.status !== 'closed' && c.boardAuditEscalated && !c.assignedInvestigatorId) {
      unassignedCriticalCount += 1;
      blockers.push({
        code: 'UNASSIGNED_BOARD_ESCALATION',
        caseCode: c.caseCode,
        message: `Board/SOX escalated case ${c.caseCode} has no independent non-recused handler assigned.`,
      });
    }
  }

  const openRetaliation = (state.retaliationIncidents || []).filter((r) => r.status === 'open_escalated');
  for (const r of openRetaliation) {
    blockers.push({
      code: 'UNMITIGATED_RETALIATION_INCIDENT',
      caseCode: r.caseCode,
      incidentId: r.id,
      message: `Active unmitigated retaliation alert (${r.actionType}) on case ${r.caseCode}.`,
    });
  }

  const activeHandlers = (state.investigators || []).filter((i) => i.active);
  if (activeHandlers.length === 0) {
    blockers.push({
      code: 'NO_ACTIVE_HANDLER_CONFIGURED',
      message: 'EU Directive Art. 9 requires at least one impartial designated handler.',
    });
  }

  const auditStatus = verifyAuditChain(state);
  if (!auditStatus.valid) {
    blockers.push({
      code: 'AUDIT_CHAIN_TAMPERED',
      message: `SHA-256 audit chain integrity failure at seq ${auditStatus.brokenAtSeq}.`,
    });
  }

  const decision = blockers.length === 0 ? 'ALLOW' : 'BLOCK';
  return {
    decision,
    evaluatedAt: new Date(nowMs).toISOString(),
    scopeJurisdiction: opts.jurisdiction || 'ALL',
    totalCasesEvaluated: cases.length,
    ackOverdueCount,
    feedbackOverdueCount,
    unassignedCriticalCount,
    openRetaliationCount: openRetaliation.length,
    auditChainValid: auditStatus.valid,
    blockers,
  };
}

function issuePostureCertificate(state, actor) {
  const gate = evaluateComplianceGate(state);
  const audit = verifyAuditChain(state);
  const cert = signCertificate(state, 'WFPS1', {
    workspaceName: state.workspace.name,
    defaultJurisdiction: state.workspace.defaultJurisdiction,
    decision: gate.decision,
    totalCases: state.cases.length,
    openCases: state.cases.filter((c) => c.status !== 'closed').length,
    closedCases: state.cases.filter((c) => c.status === 'closed').length,
    totalRecusalsEnforced: state.cases.reduce((acc, c) => acc + (c.recusals ? c.recusals.length : 0), 0),
    zeroIpPolicyActive: true,
    auditChainValid: audit.valid,
    auditHeadHash: audit.headHash,
    issuedBy: actorLabel(actor),
  });
  state.certificates.push(cert);
  appendAudit(state, {
    actor,
    action: 'POSTURE_CERTIFICATE_ISSUED',
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { decision: gate.decision, totalCases: state.cases.length },
  });
  return cert;
}

function buildBoardPortalSnapshot(state, linkMeta) {
  const gate = evaluateComplianceGate(state);
  const audit = verifyAuditChain(state);
  const anonymizedCases = state.cases.map((c) => ({
    caseCode: c.caseCode,
    category: c.category,
    categoryLabel: c.categoryLabel,
    jurisdiction: c.jurisdiction,
    severity: c.severity,
    status: c.status,
    boardAuditEscalated: c.boardAuditEscalated,
    recusalCount: c.recusals.length,
    recusedTitles: c.recusals.map((r) => r.title),
    submittedAt: c.submittedAt,
    acknowledgedAt: c.acknowledgedAt,
    closedAt: c.closedAt,
    outcome: c.outcome,
    hrFreezeActive: c.hrFreezeActive,
    sla: evaluateCaseSla(c),
  }));

  return {
    portalLabel: linkMeta.label,
    workspaceName: state.workspace.name,
    zeroKnowledgeGuarantee: 'No reporter IP, User-Agent, identity, or decrypted case narrative is exposed in Board Portal telemetry.',
    generatedAt: new Date().toISOString(),
    complianceGate: gate,
    auditChain: audit,
    summary: {
      totalCases: state.cases.length,
      openCases: state.cases.filter((c) => c.status !== 'closed').length,
      boardEscalatedCases: state.cases.filter((c) => c.boardAuditEscalated).length,
      substantiatedCases: state.cases.filter((c) => c.outcome === 'substantiated').length,
      totalRecusalsEnforced: state.cases.reduce((sum, c) => sum + c.recusals.length, 0),
      openRetaliationAlerts: state.retaliationIncidents.filter((r) => r.status === 'open_escalated').length,
    },
    cases: anonymizedCases,
    certificates: state.certificates.slice(-15).map((c) => ({
      certId: c.certId,
      version: c.version,
      kid: c.kid,
      issuedAt: c.issuedAt,
      payloadSha256: c.payloadSha256,
    })),
  };
}

module.exports = {
  requestGovernanceWaiver,
  approveGovernanceWaiver,
  createBoardPortalLink,
  revokeBoardPortalLink,
  verifyBoardPortalPin,
  evaluateComplianceGate,
  issuePostureCertificate,
  buildBoardPortalSnapshot,
};
