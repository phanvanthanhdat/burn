'use strict';

const {
  randomId,
  actorLabel,
  signCertificate,
  hashPin,
  verifyPin,
  signPortalToken,
  appendAudit,
  verifyAuditChain,
} = require('./security');
const { listAllNexusStatuses, evaluateJurisdictionNexus } = require('./nexus-engine');
const { listReturns, hasActiveWaiverFor } = require('./filing-engine');
const { listExemptions } = require('./exemption-engine');

const ALLOWED_WAIVER_SCOPES = new Set(['NEXUS_GRACE_PERIOD', 'FILING_VARIANCE', 'EXEMPTION_GRACE']);

function requestWaiver(state, { scopeType, targetId, justification, expiresInDays = 30 }, actor) {
  const scope = String(scopeType || '').toUpperCase();
  if (!ALLOWED_WAIVER_SCOPES.has(scope)) {
    const err = new Error(`Unsupported waiver scopeType: ${scope}`);
    err.status = 400;
    err.code = 'INVALID_WAIVER_SCOPE';
    throw err;
  }
  if (!targetId || !justification || String(justification).trim().length < 10) {
    const err = new Error('Waiver requires targetId and justification (>= 10 chars).');
    err.status = 400;
    err.code = 'INVALID_WAIVER_INPUT';
    throw err;
  }
  const days = Math.min(90, Math.max(1, Math.round(Number(expiresInDays || 30))));
  const nowIso = new Date().toISOString();
  const waiver = {
    id: randomId('wvr', 6),
    scopeType: scope,
    targetId: String(targetId).trim(),
    justification: String(justification).trim(),
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedAt: nowIso,
    approvedBy: null,
    approvedAt: null,
    expiresAt: new Date(Date.now() + days * 86400 * 1000).toISOString(),
    certId: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, {
    actor,
    action: 'TAX_WAIVER_REQUESTED',
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { scopeType: waiver.scopeType, targetId: waiver.targetId, requestedBy: waiver.requestedBy },
  });
  return waiver;
}

function approveWaiver(state, waiverId, { notes = '' } = {}, actor) {
  const waiver = state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver ${waiverId} is already ${waiver.status}.`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approverId = actorLabel(actor);
  if (approverId === waiver.requestedBy) {
    const err = new Error('Dual-Control Separation of Duties: waiver requester cannot self-approve.');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  waiver.status = 'APPROVED';
  waiver.approvedBy = approverId;
  waiver.approvedAt = new Date().toISOString();
  waiver.approvalNotes = String(notes || '');

  const cert = signCertificate(state, 'TXWA1', {
    waiverId: waiver.id,
    scopeType: waiver.scopeType,
    targetId: waiver.targetId,
    justification: waiver.justification,
    requestedBy: waiver.requestedBy,
    approvedBy: waiver.approvedBy,
    expiresAt: waiver.expiresAt,
  });
  waiver.certId = cert.certId;

  appendAudit(state, {
    actor,
    action: 'TAX_WAIVER_APPROVED',
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { certId: cert.certId, approvedBy: approverId, scopeType: waiver.scopeType, targetId: waiver.targetId },
  });

  return { waiver, certificate: cert };
}

function evaluateComplianceGate(state, { jurisdictionCode } = {}) {
  const blockers = [];
  const warnings = [];

  const jurisdictions = jurisdictionCode
    ? [evaluateJurisdictionNexus(state, jurisdictionCode)]
    : listAllNexusStatuses(state);

  for (const j of jurisdictions) {
    if (j.status === 'THRESHOLD_EXCEEDED_UNREGISTERED' && j.saasTaxable) {
      if (hasActiveWaiverFor(state, 'NEXUS_GRACE_PERIOD', j.code)) {
        warnings.push({
          code: 'NEXUS_EXCEEDED_WAIVED',
          jurisdictionCode: j.code,
          message: `${j.code} exceeded nexus threshold but has active Dual-Control NEXUS_GRACE_PERIOD waiver.`,
        });
      } else {
        blockers.push({
          code: 'UNREGISTERED_NEXUS_EXCEEDED',
          jurisdictionCode: j.code,
          exposureCents: j.totalExposureCents,
          message: `${j.code} (${j.name}) crossed economic/physical nexus threshold without active registration.`,
        });
      }
    } else if (j.status === 'APPROACHING_80' && j.saasTaxable) {
      warnings.push({
        code: 'NEXUS_APPROACHING_80',
        jurisdictionCode: j.code,
        effectivePctBps: j.effectivePctBps,
        message: `${j.code} is at ${(j.effectivePctBps / 100).toFixed(1)}% of statutory nexus threshold.`,
      });
    }
  }

  const allReturns = listReturns(state).filter(
    (r) => !jurisdictionCode || r.jurisdictionCode === String(jurisdictionCode).toUpperCase()
  );
  for (const r of allReturns) {
    if (r.effectiveStatus === 'OVERDUE') {
      blockers.push({
        code: 'FILING_RETURN_OVERDUE',
        jurisdictionCode: r.jurisdictionCode,
        returnId: r.id,
        periodKey: r.periodKey,
        message: `Tax return ${r.id} (${r.jurisdictionCode} ${r.periodKey}) is OVERDUE past ${r.dueDate}.`,
      });
    }
  }

  const allExemptions = listExemptions(state).filter(
    (e) => !jurisdictionCode || e.jurisdictionCode === String(jurisdictionCode).toUpperCase()
  );
  for (const e of allExemptions) {
    if (e.effectiveStatus === 'EXPIRED') {
      warnings.push({
        code: 'EXEMPTION_CERT_EXPIRED',
        jurisdictionCode: e.jurisdictionCode,
        exemptionId: e.id,
        customerName: e.customerName,
        message: `Exemption certificate ${e.id} (${e.customerName}) has expired.`,
      });
    } else if (e.effectiveStatus === 'EXPIRING_30D') {
      warnings.push({
        code: 'EXEMPTION_CERT_EXPIRING_SOON',
        jurisdictionCode: e.jurisdictionCode,
        exemptionId: e.id,
        customerName: e.customerName,
        message: `Exemption certificate ${e.id} (${e.customerName}) expires within 30 days.`,
      });
    }
  }

  const decision = blockers.length === 0 ? 'ALLOW' : 'BLOCK';
  return {
    decision,
    jurisdictionScope: jurisdictionCode ? String(jurisdictionCode).toUpperCase() : 'ALL',
    evaluatedAt: new Date().toISOString(),
    blockerCount: blockers.length,
    warningCount: warnings.length,
    blockers,
    warnings,
  };
}

function issuePostureCertificate(state, actor) {
  const nexusList = listAllNexusStatuses(state);
  const returns = listReturns(state);
  const exemptions = listExemptions(state);
  const gate = evaluateComplianceGate(state);
  const audit = verifyAuditChain(state);

  const payload = {
    workspaceName: state.workspace.name,
    homeCountry: state.workspace.homeCountry,
    gateDecision: gate.decision,
    blockerCount: gate.blockerCount,
    warningCount: gate.warningCount,
    registeredJurisdictions: nexusList.filter((n) => n.isRegistered).length,
    unregisteredExceededCount: nexusList.filter((n) => n.status === 'THRESHOLD_EXCEEDED_UNREGISTERED').length,
    approaching80Count: nexusList.filter((n) => n.status === 'APPROACHING_80').length,
    totalExposureCents: nexusList.reduce((acc, n) => acc + n.totalExposureCents, 0),
    filedOrRemittedReturns: returns.filter((r) => r.status === 'LOCKED_FILED' || r.status === 'REMITTED').length,
    verifiedExemptions: exemptions.filter((e) => e.effectiveStatus === 'VERIFIED' || e.effectiveStatus === 'EXPIRING_30D').length,
    auditChainValid: audit.valid,
    auditHeadHash: audit.headHash,
  };

  const cert = signCertificate(state, 'TXPS1', payload);
  appendAudit(state, {
    actor,
    action: 'POSTURE_CERTIFICATE_ISSUED',
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { gateDecision: gate.decision, blockerCount: gate.blockerCount },
  });
  return cert;
}

function createCpaPortalInvite(state, { cpaFirmName, contactEmail, pin, ttlHours = 168 }, actor) {
  if (!cpaFirmName || !contactEmail) {
    const err = new Error('CPA portal invite requires cpaFirmName and contactEmail.');
    err.status = 400;
    err.code = 'INVALID_PORTAL_INVITE';
    throw err;
  }
  const resolvedPin = String(pin || Math.floor(100000 + Math.random() * 900000));
  if (!/^\d{6,12}$/.test(resolvedPin)) {
    const err = new Error('Portal PIN must be 6-12 numeric digits.');
    err.status = 400;
    err.code = 'INVALID_PORTAL_PIN';
    throw err;
  }
  const nowIso = new Date().toISOString();
  const invite = {
    id: randomId('cpa', 6),
    cpaFirmName: String(cpaFirmName).trim(),
    contactEmail: String(contactEmail).trim(),
    pinHash: hashPin(resolvedPin),
    active: true,
    expiresAt: new Date(Date.now() + Math.max(1, Number(ttlHours || 168)) * 3600 * 1000).toISOString(),
    createdAt: nowIso,
    createdBy: actorLabel(actor),
    lastLoginAt: null,
  };
  state.portalInvites.push(invite);
  appendAudit(state, {
    actor,
    action: 'CPA_PORTAL_INVITE_CREATED',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    details: { cpaFirmName: invite.cpaFirmName, contactEmail: invite.contactEmail },
  });
  return {
    invite: sanitizeInvite(invite),
    oneTimePin: resolvedPin,
  };
}

function sanitizeInvite(inv) {
  return {
    id: inv.id,
    cpaFirmName: inv.cpaFirmName,
    contactEmail: inv.contactEmail,
    active: inv.active,
    expiresAt: inv.expiresAt,
    createdAt: inv.createdAt,
    createdBy: inv.createdBy,
    lastLoginAt: inv.lastLoginAt,
  };
}

function exchangeCpaPortalPin(state, { inviteId, pin }) {
  if (!pin) {
    const err = new Error('PIN required for CPA portal authentication.');
    err.status = 401;
    err.code = 'PIN_REQUIRED';
    throw err;
  }
  let invite = null;
  if (inviteId) {
    invite = state.portalInvites.find((i) => i.id === inviteId && i.active);
  } else {
    invite = state.portalInvites.find((i) => i.active && verifyPin(pin, i.pinHash));
  }
  if (!invite || !verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid CPA portal invite or PIN.');
    err.status = 401;
    err.code = 'INVALID_PORTAL_CREDENTIALS';
    throw err;
  }
  if (Date.parse(invite.expiresAt) <= Date.now()) {
    const err = new Error('CPA portal invite has expired.');
    err.status = 401;
    err.code = 'INVITE_EXPIRED';
    throw err;
  }
  invite.lastLoginAt = new Date().toISOString();
  const signed = signPortalToken(
    state,
    {
      inviteId: invite.id,
      cpaFirmName: invite.cpaFirmName,
      contactEmail: invite.contactEmail,
      scope: 'cpa_readonly_filing',
    },
    3600
  );
  appendAudit(state, {
    actor: `cpa:${invite.contactEmail}`,
    action: 'CPA_PORTAL_LOGIN',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    details: { jti: signed.jti },
  });
  return {
    token: signed.token,
    jti: signed.jti,
    expiresAt: signed.expiresAt,
    invite: sanitizeInvite(invite),
  };
}

function revokePortalJti(state, jti, actor) {
  if (!jti || typeof jti !== 'string') {
    const err = new Error('jti required to revoke portal token.');
    err.status = 400;
    err.code = 'JTI_REQUIRED';
    throw err;
  }
  if (!state.revokedJtis) state.revokedJtis = {};
  state.revokedJtis[jti] = { revokedAt: new Date().toISOString(), revokedBy: actorLabel(actor) };
  appendAudit(state, {
    actor,
    action: 'PORTAL_TOKEN_REVOKED',
    resourceType: 'portal_token',
    resourceId: jti,
    details: { jti },
  });
  return { jti, revoked: true };
}

module.exports = {
  ALLOWED_WAIVER_SCOPES,
  requestWaiver,
  approveWaiver,
  evaluateComplianceGate,
  issuePostureCertificate,
  createCpaPortalInvite,
  sanitizeInvite,
  exchangeCpaPortalPin,
  revokePortalJti,
};
