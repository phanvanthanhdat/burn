'use strict';

const {
  randomId,
  signEd25519Certificate,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  findIdentity,
  findApplication,
  scoreEntitlement,
  evaluateSodForIdentity
} = require('./sod-engine');

function normalizeEmail(v) {
  return String(v || '').trim().toLowerCase();
}

function resolveReviewerForEntitlement(state, ent, fallbackReviewerEmail) {
  const user = findIdentity(state, ent.identityId);
  const app = findApplication(state, ent.appId);
  const userEmail = normalizeEmail(user ? user.email : ent.userEmail);

  // Prefer user's manager if manager is active and NOT the user themselves
  if (user && user.managerEmail && normalizeEmail(user.managerEmail) !== userEmail) {
    const mgr = findIdentity(state, user.managerEmail);
    if (!mgr || mgr.status === 'active') {
      return {
        reviewerEmail: normalizeEmail(user.managerEmail),
        reviewerName: mgr ? mgr.name : user.managerEmail
      };
    }
  }
  // Fallback to app owner if not the user themselves
  if (app && app.ownerEmail && normalizeEmail(app.ownerEmail) !== userEmail) {
    const owner = findIdentity(state, app.ownerEmail);
    return {
      reviewerEmail: normalizeEmail(app.ownerEmail),
      reviewerName: owner ? owner.name : app.ownerEmail
    };
  }
  const fb = normalizeEmail(fallbackReviewerEmail || state.workspace?.securityLeadEmail || 'security@acmefincloud.io');
  if (fb && fb !== userEmail) {
    const fbUser = findIdentity(state, fb);
    return {
      reviewerEmail: fb,
      reviewerName: fbUser ? fbUser.name : fb
    };
  }
  // SOC2 CC6.2 Executive Peer Fallback: if user is the CISO/fallback themselves, assign an active peer/executive reviewer
  const peer = (state.identities || []).find(
    (u) => u.status === 'active' && normalizeEmail(u.email) !== userEmail
  );
  if (peer) {
    return {
      reviewerEmail: normalizeEmail(peer.email),
      reviewerName: peer.name
    };
  }
  const independent = `audit-committee@${state.workspace?.domain || 'local'}`;
  return {
    reviewerEmail: independent,
    reviewerName: 'Independent Audit Committee'
  };
}

function createUarCampaign(state, params, actor = 'admin') {
  const name = String(params.name || '').trim();
  if (!name) {
    const err = new Error('Campaign name is required');
    err.statusCode = 400;
    err.code = 'INVALID_CAMPAIGN';
    throw err;
  }

  const scopeAppIds = Array.isArray(params.appIds) && params.appIds.length > 0 ? new Set(params.appIds) : null;
  const scopeCriticalities = Array.isArray(params.criticalities) && params.criticalities.length > 0
    ? new Set(params.criticalities)
    : null;
  const privilegedOnly = Boolean(params.privilegedOnly);
  const dueDays = Math.max(1, Math.min(90, Number(params.dueDays) || 14));
  const nowIso = params.nowIso || new Date().toISOString();
  const nowMs = Date.parse(nowIso);
  const dueAt = params.dueAt || new Date(nowMs + dueDays * 86400000).toISOString();

  const matchingEntitlements = (state.entitlements || []).filter((ent) => {
    if (ent.status !== 'active') return false;
    const app = findApplication(state, ent.appId);
    if (scopeAppIds && !scopeAppIds.has(ent.appId)) return false;
    if (scopeCriticalities && (!app || !scopeCriticalities.has(app.criticality))) return false;
    const analysis = scoreEntitlement(ent, state, nowIso);
    if (privilegedOnly && !analysis.isPrivileged && !analysis.orphaned) return false;
    return true;
  });

  if (matchingEntitlements.length === 0) {
    const err = new Error('No active entitlements matched the requested campaign scope');
    err.statusCode = 400;
    err.code = 'EMPTY_CAMPAIGN_SCOPE';
    throw err;
  }

  const campaignId = randomId('uar');
  const items = matchingEntitlements.map((ent) => {
    const user = findIdentity(state, ent.identityId);
    const app = findApplication(state, ent.appId);
    const analysis = scoreEntitlement(ent, state, nowIso);
    const sodViolations = evaluateSodForIdentity(ent.identityId, state.entitlements, state.sodRules, state)
      .filter((v) => v.entitlementA.id === ent.id || v.entitlementB.id === ent.id);
    const reviewer = resolveReviewerForEntitlement(state, ent, params.defaultReviewerEmail);

    return {
      id: randomId('uri'),
      campaignId,
      entitlementId: ent.id,
      identityId: ent.identityId,
      userName: user ? user.name : ent.userEmail || 'Unknown',
      userEmail: normalizeEmail(user ? user.email : ent.userEmail),
      userDepartment: user ? user.department : 'Unknown',
      identityStatus: analysis.identityStatus,
      appId: ent.appId,
      appName: app ? app.name : ent.appId,
      appCriticality: analysis.appCriticality,
      role: ent.role,
      privilegeLevel: ent.privilegeLevel,
      riskScore: analysis.score,
      riskTier: analysis.riskTier,
      orphaned: analysis.orphaned,
      dormant: analysis.dormant,
      mfaGap: analysis.mfaGap,
      flags: analysis.flags,
      sodConflicts: sodViolations.map((v) => ({
        ruleId: v.ruleId,
        code: v.code,
        name: v.name,
        severity: v.severity
      })),
      reviewerEmail: reviewer.reviewerEmail,
      reviewerName: reviewer.reviewerName,
      decision: 'pending', // pending | keep | revoke | downgrade
      downgradeToRole: null,
      justification: '',
      decidedAt: null,
      decidedBy: null,
      rubberStampFlagged: false,
      revocationTicketId: null
    };
  });

  const campaign = {
    id: campaignId,
    name,
    framework: String(params.framework || 'SOC2 CC6.2 / ISO 27001 A.5.18'),
    quarter: String(params.quarter || 'Q4-2026'),
    status: 'active', // active | certified | cancelled
    createdAt: nowIso,
    createdBy: actor,
    dueAt,
    completedAt: null,
    scope: {
      appIds: scopeAppIds ? Array.from(scopeAppIds) : ['*'],
      criticalities: scopeCriticalities ? Array.from(scopeCriticalities) : ['*'],
      privilegedOnly
    },
    items,
    rubberStampEvents: [],
    certificate: null
  };

  state.campaigns.push(campaign);
  appendAudit(state, 'uar.campaign_created', actor, 'campaign', campaign.id, {
    name: campaign.name,
    itemCount: items.length,
    orphanedCount: items.filter((i) => i.orphaned).length,
    sodConflictCount: items.filter((i) => i.sodConflicts.length > 0).length
  });

  return campaign;
}

function summarizeCampaign(campaign, state) {
  const items = campaign.items || [];
  const total = items.length;
  const decided = items.filter((i) => i.decision !== 'pending').length;
  const pending = total - decided;
  const kept = items.filter((i) => i.decision === 'keep').length;
  const revoked = items.filter((i) => i.decision === 'revoke').length;
  const downgraded = items.filter((i) => i.decision === 'downgrade').length;
  const orphanedTotal = items.filter((i) => i.orphaned).length;
  const orphanedRevoked = items.filter((i) => i.orphaned && i.decision === 'revoke').length;
  const sodTotal = items.filter((i) => (i.sodConflicts || []).length > 0).length;
  const rubberStamped = items.filter((i) => i.rubberStampFlagged).length;

  const relatedTickets = (state.revocations || []).filter((r) => r.campaignId === campaign.id);
  const openTickets = relatedTickets.filter((r) => r.status !== 'completed');
  const openCriticalOrphanTickets = openTickets.filter((r) => r.priority === 'critical' || r.reasonType === 'orphaned');

  const completionPct = total === 0 ? 100 : Math.round((decided / total) * 100);
  const integrityScore = Math.max(0, Math.min(100, 100 - rubberStamped * 15 - (orphanedTotal - orphanedRevoked) * 20));

  return {
    total,
    decided,
    pending,
    kept,
    revoked,
    downgraded,
    orphanedTotal,
    orphanedRevoked,
    sodTotal,
    rubberStamped,
    completionPct,
    integrityScore,
    revocationTicketsTotal: relatedTickets.length,
    revocationTicketsOpen: openTickets.length,
    openCriticalOrphanTickets: openCriticalOrphanTickets.length,
    readyToCertify: pending === 0 && openCriticalOrphanTickets.length === 0
  };
}

function decideReviewItem(state, campaignId, itemId, payload, actorEmail, actorLabel) {
  const campaign = (state.campaigns || []).find((c) => c.id === campaignId);
  if (!campaign) {
    const err = new Error(`Campaign not found: ${campaignId}`);
    err.statusCode = 404;
    err.code = 'CAMPAIGN_NOT_FOUND';
    throw err;
  }
  if (campaign.status !== 'active') {
    const err = new Error(`Campaign "${campaign.name}" is already ${campaign.status}`);
    err.statusCode = 409;
    err.code = 'CAMPAIGN_CLOSED';
    throw err;
  }

  const item = (campaign.items || []).find((i) => i.id === itemId);
  if (!item) {
    const err = new Error(`Review item not found: ${itemId}`);
    err.statusCode = 404;
    err.code = 'ITEM_NOT_FOUND';
    throw err;
  }

  const decision = String(payload.decision || '').trim().toLowerCase();
  if (!['keep', 'revoke', 'downgrade'].includes(decision)) {
    const err = new Error('Decision must be one of: keep, revoke, downgrade');
    err.statusCode = 400;
    err.code = 'INVALID_DECISION';
    throw err;
  }

  const reviewerEmailNorm = normalizeEmail(actorEmail || payload.reviewerEmail || '');
  const justification = String(payload.justification || '').trim();
  const downgradeToRole = decision === 'downgrade' ? String(payload.downgradeToRole || 'read_only').trim() : null;

  // 1. Strict SOC2 CC6.2 Self-Review Prohibition
  if (reviewerEmailNorm && reviewerEmailNorm === normalizeEmail(item.userEmail)) {
    const err = new Error(`SOC2 CC6.2 Violation: ${reviewerEmailNorm} cannot certify their own access entitlement`);
    err.statusCode = 409;
    err.code = 'SELF_REVIEW_FORBIDDEN';
    throw err;
  }

  // 2. Hard-block certifying "keep" for terminated / orphaned accounts
  if (item.orphaned && decision === 'keep') {
    const err = new Error(`Orphaned/terminated account (${item.userEmail}) cannot be certified KEEP; must be REVOKE`);
    err.statusCode = 409;
    err.code = 'ORPHANED_ACCOUNT_MUST_REVOKE';
    throw err;
  }

  // 3. Mandatory business justification for keeping critical, high-risk, or SoD-conflicted entitlements
  const requiresJustification =
    decision === 'keep' &&
    (item.riskTier === 'critical' || item.riskTier === 'high' || (item.sodConflicts && item.sodConflicts.length > 0));
  if (requiresJustification && justification.length < 15) {
    const err = new Error(
      'Business justification (>= 15 characters) is mandatory when keeping high/critical or SoD-conflicted access'
    );
    err.statusCode = 400;
    err.code = 'JUSTIFICATION_REQUIRED';
    throw err;
  }

  const nowIso = payload.nowIso || new Date().toISOString();
  const nowMs = Date.parse(nowIso);

  // 4. Anti-Rubber-Stamp Velocity Detector
  // If same reviewer approves >= 3 items as 'keep' within 10 seconds with short/empty justifications, flag rubber-stamping
  const rubberWindowMs = Number(state.workspace?.rubberStampWindowMs) || 10000;
  const rubberMinCount = Number(state.workspace?.rubberStampMinCount) || 3;
  let rubberStampFlagged = false;
  if (decision === 'keep') {
    const recentKeepsByActor = campaign.items.filter(
      (other) =>
        other.id !== item.id &&
        other.decision === 'keep' &&
        normalizeEmail(other.decidedBy) === normalizeEmail(actorLabel || reviewerEmailNorm) &&
        other.decidedAt &&
        nowMs - Date.parse(other.decidedAt) <= rubberWindowMs &&
        String(other.justification || '').length < 20
    );
    if (recentKeepsByActor.length >= rubberMinCount - 1 && justification.length < 20) {
      rubberStampFlagged = true;
      for (const prev of recentKeepsByActor) {
        prev.rubberStampFlagged = true;
      }
      campaign.rubberStampEvents.push({
        id: randomId('rst'),
        reviewer: actorLabel || reviewerEmailNorm,
        detectedAt: nowIso,
        itemIds: [...recentKeepsByActor.map((x) => x.id), item.id],
        reason: `Rapid bulk KEEP velocity (${recentKeepsByActor.length + 1} approvals within ${Math.round(rubberWindowMs / 1000)}s without substantive rationale)`
      });
    }
  }

  item.decision = decision;
  item.downgradeToRole = downgradeToRole;
  item.justification = justification;
  item.decidedAt = nowIso;
  item.decidedBy = actorLabel || reviewerEmailNorm || 'reviewer';
  item.rubberStampFlagged = rubberStampFlagged;

  // 5. Auto-generate Revocation/Downgrade Ticket if decision is revoke or downgrade
  let createdTicket = null;
  if (decision === 'revoke' || decision === 'downgrade') {
    const existing = (state.revocations || []).find(
      (r) => r.reviewItemId === item.id && r.status !== 'completed'
    );
    if (!existing) {
      const slaHours = item.orphaned || item.riskTier === 'critical' ? 24 : 72;
      createdTicket = {
        id: randomId('rev'),
        campaignId: campaign.id,
        reviewItemId: item.id,
        entitlementId: item.entitlementId,
        identityId: item.identityId,
        userName: item.userName,
        userEmail: item.userEmail,
        appId: item.appId,
        appName: item.appName,
        currentRole: item.role,
        action: decision, // revoke | downgrade
        targetRole: downgradeToRole,
        reasonType: item.orphaned ? 'orphaned' : (item.sodConflicts.length > 0 ? 'sod_conflict' : 'uar_decision'),
        priority: item.orphaned || item.riskTier === 'critical' ? 'critical' : 'standard',
        status: 'open', // open | in_progress | completed
        requestedBy: item.decidedBy,
        requestedAt: nowIso,
        slaDueAt: new Date(nowMs + slaHours * 3600000).toISOString(),
        completedAt: null,
        completedBy: null,
        executionProof: ''
      };
      state.revocations.push(createdTicket);
      item.revocationTicketId = createdTicket.id;
    } else {
      createdTicket = existing;
    }
  }

  appendAudit(state, 'uar.item_decided', item.decidedBy, 'review_item', item.id, {
    campaignId: campaign.id,
    userEmail: item.userEmail,
    appName: item.appName,
    role: item.role,
    decision,
    rubberStampFlagged,
    revocationTicketId: createdTicket ? createdTicket.id : null
  });

  return {
    item,
    revocationTicket: createdTicket,
    summary: summarizeCampaign(campaign, state)
  };
}

function executeRevocationTicket(state, ticketId, payload, actor = 'it_operator') {
  const ticket = (state.revocations || []).find((r) => r.id === ticketId);
  if (!ticket) {
    const err = new Error(`Revocation ticket not found: ${ticketId}`);
    err.statusCode = 404;
    err.code = 'REVOCATION_NOT_FOUND';
    throw err;
  }
  if (ticket.status === 'completed') {
    return { ticket, entitlement: null, alreadyCompleted: true };
  }

  const nowIso = payload.nowIso || new Date().toISOString();
  const executionProof = String(payload.executionProof || payload.proof || 'Revoked in IdP/App console').trim();

  ticket.status = 'completed';
  ticket.completedAt = nowIso;
  ticket.completedBy = actor;
  ticket.executionProof = executionProof;

  const ent = (state.entitlements || []).find((e) => e.id === ticket.entitlementId);
  if (ent) {
    if (ticket.action === 'revoke') {
      ent.status = 'revoked';
      ent.revokedAt = nowIso;
      ent.revokedBy = actor;
    } else if (ticket.action === 'downgrade') {
      ent.role = ticket.targetRole || 'read_only';
      ent.privilegeLevel = 'read';
      ent.downgradedAt = nowIso;
    }
  }

  appendAudit(state, 'revocation.completed', actor, 'revocation', ticket.id, {
    entitlementId: ticket.entitlementId,
    userEmail: ticket.userEmail,
    appName: ticket.appName,
    action: ticket.action,
    targetRole: ticket.targetRole,
    executionProof
  });

  return { ticket, entitlement: ent || null, alreadyCompleted: false };
}

function certifyCampaign(state, campaignId, payload = {}, actor = 'security_lead') {
  const campaign = (state.campaigns || []).find((c) => c.id === campaignId);
  if (!campaign) {
    const err = new Error(`Campaign not found: ${campaignId}`);
    err.statusCode = 404;
    err.code = 'CAMPAIGN_NOT_FOUND';
    throw err;
  }
  if (campaign.status === 'certified') {
    return { campaign, certificate: campaign.certificate, alreadyCertified: true };
  }

  const summary = summarizeCampaign(campaign, state);
  if (summary.pending > 0) {
    const err = new Error(`Cannot certify campaign: ${summary.pending} review item(s) still pending`);
    err.statusCode = 409;
    err.code = 'CAMPAIGN_INCOMPLETE';
    throw err;
  }
  if (summary.openCriticalOrphanTickets > 0 && !payload.allowOpenOrphanOverride) {
    const err = new Error(
      `Cannot certify campaign: ${summary.openCriticalOrphanTickets} critical/orphaned revocation ticket(s) still open`
    );
    err.statusCode = 409;
    err.code = 'ORPHAN_REVOCATIONS_OPEN';
    throw err;
  }

  const activeKey = (state.signingKeys || []).find((k) => k.kid === state.activeSigningKid) || state.signingKeys[0];
  const nowIso = payload.nowIso || new Date().toISOString();
  const chainStatus = verifyAuditChain(state.auditLog);
  const reviewers = Array.from(new Set(campaign.items.map((i) => i.decidedBy).filter(Boolean)));

  const certPayload = {
    iss: state.workspace?.name || 'AccessForge',
    sub: campaign.id,
    campaignName: campaign.name,
    framework: campaign.framework,
    quarter: campaign.quarter,
    certifiedAt: nowIso,
    certifiedBy: actor,
    summary: {
      totalItems: summary.total,
      kept: summary.kept,
      revoked: summary.revoked,
      downgraded: summary.downgraded,
      orphanedRemediated: summary.orphanedRevoked,
      sodConflictsReviewed: summary.sodTotal,
      rubberStampFlagged: summary.rubberStamped,
      integrityScore: summary.integrityScore
    },
    reviewers,
    auditHeadHash: chainStatus.headHash,
    auditSeqCount: chainStatus.checked
  };

  const signed = signEd25519Certificate(certPayload, activeKey, 'AFUR1');
  campaign.status = 'certified';
  campaign.completedAt = nowIso;
  campaign.certifiedBy = actor;
  campaign.certificate = {
    ...signed,
    issuedAt: nowIso,
    payload: certPayload
  };

  appendAudit(state, 'uar.campaign_certified', actor, 'campaign', campaign.id, {
    campaignName: campaign.name,
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    totalItems: summary.total,
    revoked: summary.revoked,
    orphanedRemediated: summary.orphanedRevoked
  });

  return { campaign, certificate: campaign.certificate, alreadyCertified: false };
}

module.exports = {
  resolveReviewerForEntitlement,
  createUarCampaign,
  summarizeCampaign,
  decideReviewItem,
  executeRevocationTicket,
  certifyCampaign
};
