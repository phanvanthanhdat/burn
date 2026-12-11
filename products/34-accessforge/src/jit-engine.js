'use strict';

const {
  randomId,
  signEd25519Certificate,
  appendAudit
} = require('./security');
const {
  findIdentity,
  findApplication,
  isIdentityOrphaned,
  checkSodForCandidateGrant,
  detectOrphansAndDormant
} = require('./sod-engine');

function normalizeEmail(v) {
  return String(v || '').trim().toLowerCase();
}

function requestJitElevation(state, params, actorEmail, actorRole = 'reviewer') {
  const identity = findIdentity(state, params.identityId || params.requesterEmail || actorEmail);
  if (!identity) {
    const err = new Error('Requester identity not found in HRIS directory');
    err.statusCode = 404;
    err.code = 'IDENTITY_NOT_FOUND';
    throw err;
  }
  if (isIdentityOrphaned(identity)) {
    const err = new Error(`Identity ${identity.email} is ${identity.status} and cannot request JIT elevation`);
    err.statusCode = 409;
    err.code = 'IDENTITY_INACTIVE';
    throw err;
  }

  const app = findApplication(state, params.appId);
  if (!app) {
    const err = new Error(`Application not found: ${params.appId}`);
    err.statusCode = 404;
    err.code = 'APP_NOT_FOUND';
    throw err;
  }

  const role = String(params.role || '').trim();
  const privilegeLevel = String(params.privilegeLevel || 'admin').trim();
  const justification = String(params.justification || '').trim();
  const ticketRef = String(params.ticketRef || '').trim();

  if (!role) {
    const err = new Error('Target role is required');
    err.statusCode = 400;
    err.code = 'ROLE_REQUIRED';
    throw err;
  }
  if (justification.length < 10) {
    const err = new Error('JIT justification must be at least 10 characters');
    err.statusCode = 400;
    err.code = 'JUSTIFICATION_REQUIRED';
    throw err;
  }

  const maxTtl = Number(app.maxJitTtlMinutes) || 240;
  const requestedTtl = Number(params.ttlMinutes) || 60;
  if (requestedTtl < 5 || requestedTtl > maxTtl) {
    const err = new Error(`Requested TTL (${requestedTtl}m) exceeds policy bounds (5m to ${maxTtl}m) for ${app.name}`);
    err.statusCode = 400;
    err.code = 'TTL_OUT_OF_BOUNDS';
    throw err;
  }

  // SoD Pre-flight Toxic Combo Check
  const sodCheck = checkSodForCandidateGrant(state, identity.id, app.id, role, privilegeLevel);
  const allowBreakGlassWaiver = Boolean(params.sodWaiverApproved) && (actorRole === 'admin' || actorRole === 'security_lead');
  if (sodCheck.blocked && !allowBreakGlassWaiver) {
    const err = new Error(
      `SoD Toxic Combination Blocked: granting ${app.name} (${role}) violates ${sodCheck.hardBlocks.map((b) => b.code).join(', ')}`
    );
    err.statusCode = 409;
    err.code = 'SOD_TOXIC_COMBO_BLOCKED';
    err.details = sodCheck.hardBlocks;
    throw err;
  }

  const nowIso = params.nowIso || new Date().toISOString();
  const requiredApprovals = app.requireDualControl ? 2 : 1;

  const grant = {
    id: randomId('jit'),
    identityId: identity.id,
    requesterName: identity.name,
    requesterEmail: normalizeEmail(identity.email),
    department: identity.department,
    appId: app.id,
    appName: app.name,
    appCriticality: app.criticality,
    role,
    privilegeLevel,
    ttlMinutes: requestedTtl,
    justification,
    ticketRef,
    requiredApprovals,
    approvals: [],
    status: 'pending_approval', // pending_approval | active | denied | expired | revoked
    sodCheck: {
      hasConflicts: sodCheck.hasConflicts,
      waiverApplied: allowBreakGlassWaiver,
      violations: sodCheck.violations
    },
    requestedAt: nowIso,
    activatedAt: null,
    expiresAt: null,
    revokedAt: null,
    revokedBy: null,
    revokeReason: null,
    temporaryEntitlementId: null,
    certificate: null
  };

  state.jitGrants.push(grant);
  appendAudit(state, 'jit.requested', identity.email, 'jit_grant', grant.id, {
    appName: app.name,
    role,
    ttlMinutes: requestedTtl,
    requiredApprovals,
    sodWaiverApplied: allowBreakGlassWaiver
  });

  return grant;
}

function activateJitGrant(state, grant, nowIso) {
  const nowMs = Date.parse(nowIso);
  const expiresAt = new Date(nowMs + grant.ttlMinutes * 60000).toISOString();

  // Create temporary entitlement so SoD & access views reflect active JIT access
  const tempEnt = {
    id: randomId('ent'),
    identityId: grant.identityId,
    userEmail: grant.requesterEmail,
    appId: grant.appId,
    role: grant.role,
    privilegeLevel: grant.privilegeLevel,
    status: 'active',
    isJit: true,
    jitGrantId: grant.id,
    mfaEnabled: true,
    grantedAt: nowIso,
    expiresAt,
    lastUsedAt: nowIso
  };
  state.entitlements.push(tempEnt);

  const activeKey = (state.signingKeys || []).find((k) => k.kid === state.activeSigningKid) || state.signingKeys[0];
  const certPayload = {
    iss: state.workspace?.name || 'AccessForge',
    sub: grant.requesterEmail,
    grantId: grant.id,
    identityId: grant.identityId,
    appId: grant.appId,
    appName: grant.appName,
    role: grant.role,
    privilegeLevel: grant.privilegeLevel,
    approvers: grant.approvals.map((a) => a.approverEmail),
    iat: Math.floor(nowMs / 1000),
    exp: Math.floor(Date.parse(expiresAt) / 1000),
    activatedAt: nowIso,
    expiresAt
  };
  const signed = signEd25519Certificate(certPayload, activeKey, 'AFJG1');

  grant.status = 'active';
  grant.activatedAt = nowIso;
  grant.expiresAt = expiresAt;
  grant.temporaryEntitlementId = tempEnt.id;
  grant.certificate = {
    ...signed,
    issuedAt: nowIso,
    payload: certPayload
  };

  appendAudit(state, 'jit.activated', 'system', 'jit_grant', grant.id, {
    requesterEmail: grant.requesterEmail,
    appName: grant.appName,
    role: grant.role,
    expiresAt,
    kid: signed.kid,
    fingerprint: signed.fingerprint
  });

  return grant;
}

function decideJitGrant(state, grantId, payload, actorEmail, actorLabel) {
  const grant = (state.jitGrants || []).find((g) => g.id === grantId);
  if (!grant) {
    const err = new Error(`JIT grant not found: ${grantId}`);
    err.statusCode = 404;
    err.code = 'JIT_NOT_FOUND';
    throw err;
  }
  if (grant.status !== 'pending_approval') {
    const err = new Error(`JIT grant is in state "${grant.status}" and cannot be decided`);
    err.statusCode = 409;
    err.code = 'JIT_NOT_PENDING';
    throw err;
  }

  const decision = String(payload.decision || '').trim().toLowerCase();
  if (!['approve', 'deny'].includes(decision)) {
    const err = new Error('Decision must be approve or deny');
    err.statusCode = 400;
    err.code = 'INVALID_DECISION';
    throw err;
  }

  const approverEmail = normalizeEmail(payload.approverEmail || actorEmail || actorLabel);
  if (!approverEmail) {
    const err = new Error('Approver identity email is required');
    err.statusCode = 400;
    err.code = 'APPROVER_REQUIRED';
    throw err;
  }

  // Strict Segregation of Duties: Requester cannot approve their own JIT request
  if (approverEmail === normalizeEmail(grant.requesterEmail)) {
    const err = new Error(`SOC2 CC6.2 Violation: ${approverEmail} cannot self-approve their own JIT elevation request`);
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowIso = payload.nowIso || new Date().toISOString();

  if (decision === 'deny') {
    grant.status = 'denied';
    grant.revokedAt = nowIso;
    grant.revokedBy = approverEmail;
    grant.revokeReason = String(payload.comment || 'Denied by approver').trim();
    appendAudit(state, 'jit.denied', approverEmail, 'jit_grant', grant.id, {
      requesterEmail: grant.requesterEmail,
      appName: grant.appName,
      reason: grant.revokeReason
    });
    return { grant, activated: false };
  }

  // Prevent duplicate approval by same approver in dual-control quorum
  if (grant.approvals.some((a) => normalizeEmail(a.approverEmail) === approverEmail)) {
    const err = new Error(`Approver ${approverEmail} has already signed off on this dual-control JIT request`);
    err.statusCode = 409;
    err.code = 'DUPLICATE_APPROVER';
    throw err;
  }

  grant.approvals.push({
    approverEmail,
    approverName: String(payload.approverName || actorLabel || approverEmail),
    comment: String(payload.comment || 'Approved').trim(),
    approvedAt: nowIso
  });

  appendAudit(state, 'jit.approved_step', approverEmail, 'jit_grant', grant.id, {
    approvalsCount: grant.approvals.length,
    requiredApprovals: grant.requiredApprovals
  });

  let activated = false;
  if (grant.approvals.length >= grant.requiredApprovals) {
    activateJitGrant(state, grant, nowIso);
    activated = true;
  }

  return { grant, activated };
}

function revokeJitGrant(state, grantId, payload = {}, actor = 'security_lead') {
  const grant = (state.jitGrants || []).find((g) => g.id === grantId);
  if (!grant) {
    const err = new Error(`JIT grant not found: ${grantId}`);
    err.statusCode = 404;
    err.code = 'JIT_NOT_FOUND';
    throw err;
  }
  if (grant.status !== 'active' && grant.status !== 'pending_approval') {
    return { grant, alreadyEnded: true };
  }

  const nowIso = payload.nowIso || new Date().toISOString();
  const reason = String(payload.reason || 'Revoked early by security/admin').trim();

  grant.status = 'revoked';
  grant.revokedAt = nowIso;
  grant.revokedBy = actor;
  grant.revokeReason = reason;

  if (grant.temporaryEntitlementId) {
    const ent = (state.entitlements || []).find((e) => e.id === grant.temporaryEntitlementId);
    if (ent && ent.status === 'active') {
      ent.status = 'revoked';
      ent.revokedAt = nowIso;
      ent.revokedBy = actor;
    }
  }

  appendAudit(state, 'jit.revoked', actor, 'jit_grant', grant.id, {
    requesterEmail: grant.requesterEmail,
    appName: grant.appName,
    role: grant.role,
    reason
  });

  return { grant, alreadyEnded: false };
}

function reapExpiredJitGrants(state, nowIso = null) {
  const effectiveIso = nowIso || new Date().toISOString();
  const nowMs = Date.parse(effectiveIso);
  const expiredGrants = [];

  for (const grant of (state.jitGrants || [])) {
    if (grant.status !== 'active' || !grant.expiresAt) continue;
    if (Date.parse(grant.expiresAt) <= nowMs) {
      grant.status = 'expired';
      grant.revokedAt = effectiveIso;
      grant.revokedBy = 'auto_ttl_reaper';
      grant.revokeReason = 'TTL expired automatically';
      if (grant.temporaryEntitlementId) {
        const ent = (state.entitlements || []).find((e) => e.id === grant.temporaryEntitlementId);
        if (ent && ent.status === 'active') {
          ent.status = 'expired';
          ent.revokedAt = effectiveIso;
          ent.revokedBy = 'auto_ttl_reaper';
        }
      }
      appendAudit(state, 'jit.expired', 'auto_ttl_reaper', 'jit_grant', grant.id, {
        requesterEmail: grant.requesterEmail,
        appName: grant.appName,
        role: grant.role,
        expiresAt: grant.expiresAt
      });
      expiredGrants.push(grant);
    }
  }
  return expiredGrants;
}

function runGovernanceSweep(state, nowIso = null) {
  const effectiveIso = nowIso || new Date().toISOString();
  const nowMs = Date.parse(effectiveIso);
  const cooldownMs = 24 * 3600000;
  if (!state.sweepCooldowns || typeof state.sweepCooldowns !== 'object') {
    state.sweepCooldowns = {};
  }

  const shouldEmit = (alertKey) => {
    const last = state.sweepCooldowns[alertKey];
    if (last && nowMs - Date.parse(last) < cooldownMs) return false;
    state.sweepCooldowns[alertKey] = effectiveIso;
    return true;
  };

  // 1. Auto-Reap expired JIT grants
  const expiredJit = reapExpiredJitGrants(state, effectiveIso);

  // 2. Detect overdue UAR campaigns
  const overdueCampaigns = [];
  for (const camp of (state.campaigns || [])) {
    if (camp.status === 'active' && camp.dueAt && Date.parse(camp.dueAt) < nowMs) {
      const pendingCount = (camp.items || []).filter((i) => i.decision === 'pending').length;
      if (pendingCount > 0 && shouldEmit(`uar_overdue:${camp.id}`)) {
        overdueCampaigns.push({ campaignId: camp.id, name: camp.name, dueAt: camp.dueAt, pendingCount });
      }
    }
  }

  // 3. Detect overdue Revocation SLA tickets
  const overdueRevocations = [];
  for (const rev of (state.revocations || [])) {
    if (rev.status !== 'completed' && rev.slaDueAt && Date.parse(rev.slaDueAt) < nowMs) {
      if (shouldEmit(`rev_overdue:${rev.id}`)) {
        overdueRevocations.push({
          revocationId: rev.id,
          userEmail: rev.userEmail,
          appName: rev.appName,
          priority: rev.priority,
          slaDueAt: rev.slaDueAt
        });
      }
    }
  }

  // 4. Detect Orphaned & Dormant entitlements
  const { orphaned, dormant } = detectOrphansAndDormant(state, effectiveIso);
  const newOrphanAlerts = [];
  for (const ent of orphaned) {
    if (shouldEmit(`orphan:${ent.id}`)) {
      newOrphanAlerts.push({
        entitlementId: ent.id,
        userEmail: ent.userEmail,
        appName: ent.appName,
        role: ent.role
      });
    }
  }

  const newDormantAlerts = [];
  for (const ent of dormant) {
    if (shouldEmit(`dormant:${ent.id}`)) {
      newDormantAlerts.push({
        entitlementId: ent.id,
        userEmail: ent.userEmail,
        appName: ent.appName,
        role: ent.role,
        daysSinceUse: ent.analysis.daysSinceUse
      });
    }
  }

  const alertsEmitted =
    expiredJit.length +
    overdueCampaigns.length +
    overdueRevocations.length +
    newOrphanAlerts.length +
    newDormantAlerts.length;

  appendAudit(state, 'governance.sweep', 'system', 'workspace', state.workspace?.id || 'ws', {
    effectiveIso,
    expiredJitCount: expiredJit.length,
    overdueCampaignsCount: overdueCampaigns.length,
    overdueRevocationsCount: overdueRevocations.length,
    newOrphanAlertsCount: newOrphanAlerts.length,
    newDormantAlertsCount: newDormantAlerts.length
  });

  return {
    sweptAt: effectiveIso,
    expiredJit,
    overdueCampaigns,
    overdueRevocations,
    newOrphanAlerts,
    newDormantAlerts,
    alertsEmitted
  };
}

module.exports = {
  requestJitElevation,
  decideJitGrant,
  revokeJitGrant,
  reapExpiredJitGrants,
  runGovernanceSweep
};
