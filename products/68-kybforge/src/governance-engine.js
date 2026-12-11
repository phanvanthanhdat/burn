'use strict';

const crypto = require('node:crypto');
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
const { assessApplication, findActiveWaiverForApp } = require('./application-engine');

function requestRiskWaiver(state, input, actor) {
  const applicationId = String(input.applicationId || '').trim();
  const justification = String(input.justification || '').trim();
  const compensatingControls = String(input.compensatingControls || '').trim();
  const ttlDays = Number(input.ttlDays) > 0 ? Math.min(180, Number(input.ttlDays)) : 30;
  const monthlyVolumeCapCents = Number.isFinite(Number(input.monthlyVolumeCapCents))
    ? Math.max(0, Math.round(Number(input.monthlyVolumeCapCents)))
    : 5000000;

  if (!applicationId || justification.length < 10 || compensatingControls.length < 10) {
    const err = new Error('Risk waiver requires applicationId, justification (min 10 chars), and compensatingControls (min 10 chars).');
    err.status = 400;
    err.code = 'WAIVER_INVALID_INPUT';
    throw err;
  }

  const app = state.applications.find((a) => a.id === applicationId);
  if (!app) {
    const err = new Error(`KYB application not found: ${applicationId}`);
    err.status = 404;
    err.code = 'APPLICATION_NOT_FOUND';
    throw err;
  }

  const assessment = assessApplication(state, app.id, actor);
  if (assessment.risk.hasStatutoryBlockers) {
    const err = new Error(
      `Statutory prohibitions (${assessment.risk.statutoryBlockers.join(', ')}) cannot be waived under BSA/OFAC law.`
    );
    err.status = 409;
    err.code = 'STATUTORY_WAIVER_FORBIDDEN';
    err.blockers = assessment.risk.statutoryBlockers;
    throw err;
  }

  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlDays * 86400 * 1000).toISOString();
  const waiver = {
    id: randomId('wvr', 5),
    applicationId: app.id,
    legalName: app.legalName,
    justification,
    compensatingControls,
    monthlyVolumeCapCents,
    ttlDays,
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedAt: now.toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt,
    certificateId: null,
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    actor,
    action: 'KYB_WAIVER_REQUESTED',
    resourceType: 'kyb_waiver',
    resourceId: waiver.id,
    details: { applicationId: app.id, ttlDays, monthlyVolumeCapCents },
  });

  return waiver;
}

function approveRiskWaiver(state, waiverId, input, actor) {
  const waiver = state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Risk waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver is already in terminal state: ${waiver.status}`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approverId = actorLabel(actor);
  if (waiver.requestedBy === approverId) {
    const err = new Error('Strict Dual-Control SoD: waiver requester cannot approve their own risk exception.');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const now = new Date().toISOString();
  const cert = signCertificate(state, 'KYBW1', {
    waiverId: waiver.id,
    applicationId: waiver.applicationId,
    legalName: waiver.legalName,
    justification: waiver.justification,
    compensatingControls: waiver.compensatingControls,
    monthlyVolumeCapCents: waiver.monthlyVolumeCapCents,
    requestedBy: waiver.requestedBy,
    approvedBy: approverId,
    approvedAt: now,
    expiresAt: waiver.expiresAt,
    decisionNotes: input && input.notes ? String(input.notes).trim() : 'Approved under MLRO dual-control.',
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = approverId;
  waiver.approvedAt = now;
  waiver.certificateId = cert.certId;

  appendAudit(state, {
    actor,
    action: 'KYB_WAIVER_APPROVED',
    resourceType: 'kyb_waiver',
    resourceId: waiver.id,
    details: { certId: cert.certId, applicationId: waiver.applicationId, expiresAt: waiver.expiresAt },
  });

  return { waiver, certificate: cert };
}

function evaluateKybGate(state, opts = {}) {
  const nowMs = Date.now();
  const applicationId = opts && opts.applicationId ? String(opts.applicationId).trim() : null;

  if (applicationId) {
    const app = state.applications.find((a) => a.id === applicationId);
    if (!app) {
      return {
        decision: 'BLOCK',
        scope: 'application',
        applicationId,
        blockers: [{ code: 'APPLICATION_NOT_FOUND', message: `Application ${applicationId} not found.` }],
        evaluatedAt: new Date().toISOString(),
      };
    }

    const assessment = app.lastAssessment || assessApplication(state, app.id, 'gate_evaluator');
    const blockers = [];

    if (assessment.risk.hasStatutoryBlockers) {
      blockers.push({
        code: 'STATUTORY_PROHIBITION',
        message: `Statutory BSA/OFAC blocker: ${assessment.risk.statutoryBlockers.join(', ')}`,
      });
    }
    if (app.status !== 'APPROVED') {
      blockers.push({
        code: 'APPLICATION_NOT_APPROVED',
        message: `Application status is ${app.status} (must be APPROVED).`,
      });
    }
    if (app.periodicReviewDueAt && Date.parse(app.periodicReviewDueAt) < nowMs) {
      blockers.push({
        code: 'PERIODIC_REVIEW_OVERDUE',
        message: `Periodic KYB review expired on ${app.periodicReviewDueAt}.`,
      });
    }
    const openTriggers = (app.pkycTriggers || []).filter((t) => !t.resolved);
    if (openTriggers.length > 0) {
      blockers.push({
        code: 'OPEN_PKYC_TRIGGER',
        message: `${openTriggers.length} unresolved perpetual-KYC material change trigger(s).`,
      });
    }
    if (!app.approvalCertificateId) {
      blockers.push({
        code: 'MISSING_KYBA1_CERTIFICATE',
        message: 'Application lacks a signed Ed25519 KYBA1 approval certificate.',
      });
    }

    const activeWaiver = findActiveWaiverForApp(state, app.id);
    return {
      decision: blockers.length === 0 ? 'ALLOW' : 'BLOCK',
      scope: 'application',
      applicationId: app.id,
      legalName: app.legalName,
      status: app.status,
      riskTier: assessment.risk.riskTier,
      riskScore: assessment.risk.score,
      periodicReviewDueAt: app.periodicReviewDueAt,
      approvalCertificateId: app.approvalCertificateId,
      activeWaiverId: activeWaiver ? activeWaiver.id : null,
      blockers,
      evaluatedAt: new Date().toISOString(),
    };
  }

  // Workspace-wide compliance posture gate
  const blockers = [];
  const overdueApps = state.applications.filter(
    (a) => a.status === 'APPROVED' && a.periodicReviewDueAt && Date.parse(a.periodicReviewDueAt) < nowMs
  );
  const prohibitedUnrejected = state.applications.filter(
    (a) => a.status !== 'REJECTED' && a.lastAssessment && a.lastAssessment.risk.riskTier === 'PROHIBITED'
  );
  const audit = verifyAuditChain(state);
  if (!audit.valid) {
    blockers.push({ code: 'AUDIT_CHAIN_BROKEN', message: `Audit chain broken at seq ${audit.brokenAtSeq}.` });
  }
  if (overdueApps.length > 0) {
    blockers.push({
      code: 'OVERDUE_PERIODIC_REVIEWS',
      message: `${overdueApps.length} approved business(es) have overdue periodic KYB reviews.`,
      applicationIds: overdueApps.map((a) => a.id),
    });
  }
  if (prohibitedUnrejected.length > 0) {
    blockers.push({
      code: 'UNACTIONED_PROHIBITED_APPLICATIONS',
      message: `${prohibitedUnrejected.length} prohibited application(s) require formal adverse rejection.`,
      applicationIds: prohibitedUnrejected.map((a) => a.id),
    });
  }

  return {
    decision: blockers.length === 0 ? 'ALLOW' : 'BLOCK',
    scope: 'workspace',
    totalApplications: state.applications.length,
    approvedCount: state.applications.filter((a) => a.status === 'APPROVED').length,
    overdueReviewCount: overdueApps.length,
    prohibitedOpenCount: prohibitedUnrejected.length,
    auditChainValid: audit.valid,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function createPortalInvite(state, input, actor) {
  const applicationId = String(input.applicationId || '').trim();
  const app = state.applications.find((a) => a.id === applicationId);
  if (!app) {
    const err = new Error(`KYB application not found: ${applicationId}`);
    err.status = 404;
    err.code = 'APPLICATION_NOT_FOUND';
    throw err;
  }

  const rawPin = input.pin ? String(input.pin).trim() : String(crypto.randomInt(100000, 999999));
  if (rawPin.length < 6) {
    const err = new Error('Portal PIN must be at least 6 characters.');
    err.status = 400;
    err.code = 'PORTAL_PIN_TOO_SHORT';
    throw err;
  }

  const ttlHours = Number(input.ttlHours) > 0 ? Math.min(720, Number(input.ttlHours)) : 72;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlHours * 3600 * 1000).toISOString();

  const invite = {
    id: randomId('pinv', 5),
    applicationId: app.id,
    contactName: String(input.contactName || 'Authorized Officer').trim(),
    contactEmail: String(input.contactEmail || '').trim(),
    pinHash: hashPin(rawPin),
    revoked: false,
    expiresAt,
    createdAt: now.toISOString(),
    createdBy: actorLabel(actor),
    lastUnlockedAt: null,
  };

  state.portalInvites.push(invite);
  appendAudit(state, {
    actor,
    action: 'PORTAL_INVITE_CREATED',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    details: { applicationId: app.id, contactName: invite.contactName, expiresAt },
  });

  // One-time plaintext PIN returned ONLY at creation time
  return {
    invite: sanitizePortalInvite(invite),
    oneTimePin: rawPin,
  };
}

function sanitizePortalInvite(inv) {
  return {
    id: inv.id,
    applicationId: inv.applicationId,
    contactName: inv.contactName,
    contactEmail: inv.contactEmail,
    revoked: inv.revoked,
    expiresAt: inv.expiresAt,
    createdAt: inv.createdAt,
    createdBy: inv.createdBy,
    lastUnlockedAt: inv.lastUnlockedAt,
  };
}

function unlockPortalInvite(state, inviteId, pin) {
  const invite = state.portalInvites.find((i) => i.id === inviteId);
  if (!invite || invite.revoked) {
    const err = new Error('Portal invite not found or revoked.');
    err.status = 401;
    err.code = 'PORTAL_INVITE_INVALID';
    throw err;
  }
  if (Date.parse(invite.expiresAt) <= Date.now()) {
    const err = new Error('Portal invite has expired.');
    err.status = 401;
    err.code = 'PORTAL_INVITE_EXPIRED';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid portal PIN.');
    err.status = 401;
    err.code = 'PORTAL_PIN_INVALID';
    throw err;
  }
  invite.lastUnlockedAt = new Date().toISOString();
  const signed = signPortalToken(
    state,
    {
      inviteId: invite.id,
      applicationId: invite.applicationId,
      contactName: invite.contactName,
      scope: 'counterparty_portal',
    },
    3600
  );
  appendAudit(state, {
    actor: `portal:${invite.contactName}`,
    action: 'PORTAL_UNLOCKED',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    details: { applicationId: invite.applicationId, jti: signed.jti },
  });
  return {
    token: signed.token,
    jti: signed.jti,
    expiresAt: signed.expiresAt,
    applicationId: invite.applicationId,
  };
}

function revokePortalJti(state, jti, actor) {
  const clean = String(jti || '').trim();
  if (!clean) {
    const err = new Error('jti is required to revoke portal token.');
    err.status = 400;
    err.code = 'JTI_REQUIRED';
    throw err;
  }
  if (!state.revokedJtis) state.revokedJtis = {};
  state.revokedJtis[clean] = {
    revokedAt: new Date().toISOString(),
    revokedBy: actorLabel(actor),
  };
  appendAudit(state, {
    actor,
    action: 'PORTAL_TOKEN_REVOKED',
    resourceType: 'portal_token',
    resourceId: clean,
    details: { jti: clean },
  });
  return { jti: clean, revoked: true };
}

/**
 * Zero-Leakage Counterparty View:
 * Strictly exposes ONLY the counterparty's own legal name, onboarding status label,
 * required document checklist, and already-uploaded filenames/statuses.
 * NEVER leaks internal AML risk score, SAR flags, analyst notes, other applications, or vault KEKs.
 */
function buildCounterpartyPortalView(state, applicationId) {
  const app = state.applications.find((a) => a.id === applicationId);
  if (!app) {
    const err = new Error('Application not found for portal session.');
    err.status = 404;
    err.code = 'APPLICATION_NOT_FOUND';
    throw err;
  }
  const assessment = app.lastAssessment || assessApplication(state, app.id, 'portal_view');
  const publicStatus =
    app.status === 'APPROVED'
      ? 'VERIFIED'
      : app.status === 'REJECTED'
        ? 'CLOSED'
        : 'DOCUMENTATION_IN_PROGRESS';

  return {
    applicationId: app.id,
    legalName: app.legalName,
    incorporationCountry: app.incorporationCountry,
    taxIdType: app.taxIdType,
    onboardingStatus: publicStatus,
    requiredDocuments: assessment.risk.requiredDocuments.map((req) => {
      const match = app.documents.find((d) => d.docType === req.docType);
      return {
        docType: req.docType,
        label: req.label,
        mandatory: req.mandatory,
        status: match ? match.status : 'MISSING',
        uploadedAt: match ? match.uploadedAt : null,
      };
    }),
    submittedDocuments: app.documents.map((d) => ({
      id: d.id,
      docType: d.docType,
      title: d.title,
      status: d.status,
      uploadedAt: d.uploadedAt,
    })),
    uboComplianceChecklist: {
      controlPersonDesignated: assessment.ubo.controlPersons.length > 0,
      beneficialOwnersDeclared: assessment.ubo.ubos.length,
      allUboIdsVerified: !assessment.ubo.gaps.some((g) => g.code === 'UBO_ID_UNVERIFIED'),
    },
    approvalCertificateId: app.status === 'APPROVED' ? app.approvalCertificateId : null,
  };
}

function issuePostureCertificate(state, actor) {
  const audit = verifyAuditChain(state);
  const gate = evaluateKybGate(state, {});
  const byTier = { LOW: 0, MEDIUM: 0, HIGH: 0, PROHIBITED: 0 };
  for (const app of state.applications) {
    const t = app.lastAssessment && app.lastAssessment.risk ? app.lastAssessment.risk.riskTier : 'MEDIUM';
    if (byTier[t] !== undefined) byTier[t] += 1;
  }

  const cert = signCertificate(state, 'KYPS1', {
    workspace: 'KYBForge Compliance Studio',
    totalApplications: state.applications.length,
    approvedCount: state.applications.filter((a) => a.status === 'APPROVED').length,
    inReviewCount: state.applications.filter((a) => a.status === 'IN_REVIEW' || a.status === 'EDD_REQUIRED').length,
    rejectedCount: state.applications.filter((a) => a.status === 'REJECTED').length,
    riskDistribution: byTier,
    overdueReviewCount: gate.overdueReviewCount,
    activeWaiversCount: state.waivers.filter((w) => w.status === 'APPROVED' && Date.parse(w.expiresAt) > Date.now()).length,
    auditChainValid: audit.valid,
    auditHeadHash: audit.headHash,
    issuedBy: actorLabel(actor),
  });

  appendAudit(state, {
    actor,
    action: 'KYB_POSTURE_CERT_ISSUED',
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { totalApplications: state.applications.length, approvedCount: gate.approvedCount },
  });

  return cert;
}

module.exports = {
  requestRiskWaiver,
  approveRiskWaiver,
  evaluateKybGate,
  createPortalInvite,
  sanitizePortalInvite,
  unlockPortalInvite,
  revokePortalJti,
  buildCounterpartyPortalView,
  issuePostureCertificate,
};
