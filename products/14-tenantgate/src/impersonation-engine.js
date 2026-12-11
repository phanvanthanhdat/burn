import { randomId, signJwt, verifyJwt } from './security.js';

export const MAX_IMPERSONATION_TTL_MINUTES = 60;

export function requestImpersonation(state, {
  tenantId,
  targetUserId,
  actorEmail,
  ticketRef,
  reason,
  ttlMinutes = 15,
  readOnly = true,
  signingKey,
  issuer,
  nowMs = Date.now()
}) {
  const tenant = state.tenants.find((t) => t.id === tenantId);
  if (!tenant) {
    return { ok: false, status: 404, code: 'TENANT_NOT_FOUND', message: 'Tenant not found' };
  }

  const policy = tenant.impersonationPolicy || 'approval_required';
  if (policy === 'disabled') {
    return {
      ok: false,
      status: 403,
      code: 'IMPERSONATION_DISABLED',
      message: `Tenant ${tenant.name} has disabled support impersonation`
    };
  }

  if (!ticketRef || String(ticketRef).trim().length < 3) {
    return {
      ok: false,
      status: 400,
      code: 'TICKET_REF_REQUIRED',
      message: 'A valid support ticket reference (e.g. ZD-4821) is mandatory for audited impersonation'
    };
  }
  if (!reason || String(reason).trim().length < 8) {
    return {
      ok: false,
      status: 400,
      code: 'REASON_REQUIRED',
      message: 'A detailed business justification (min 8 chars) is mandatory'
    };
  }

  const targetUser = state.users.find(
    (u) => u.tenantId === tenant.id && (u.id === targetUserId || u.email.toLowerCase() === String(targetUserId).toLowerCase())
  );
  if (!targetUser) {
    return { ok: false, status: 404, code: 'TARGET_USER_NOT_FOUND', message: 'Target user not found in tenant' };
  }
  if (targetUser.active === false) {
    return { ok: false, status: 409, code: 'TARGET_USER_INACTIVE', message: 'Cannot impersonate a deactivated user' };
  }

  const boundedTtlMin = Math.min(
    tenant.maxImpersonationMinutes || MAX_IMPERSONATION_TTL_MINUTES,
    Math.max(1, Number(ttlMinutes) || 15)
  );
  const ts = new Date(nowMs).toISOString();
  const autoApprove = policy === 'ticket_only';

  const record = {
    id: randomId('imp'),
    tenantId: tenant.id,
    tenantName: tenant.name,
    targetUserId: targetUser.id,
    targetEmail: targetUser.email,
    actorEmail: String(actorEmail || 'support@saas.local').trim().toLowerCase(),
    ticketRef: String(ticketRef).trim(),
    reason: String(reason).trim(),
    readOnly: Boolean(readOnly),
    ttlMinutes: boundedTtlMin,
    status: autoApprove ? 'active' : 'pending',
    requestedAt: ts,
    approvedAt: autoApprove ? ts : null,
    approvedBy: autoApprove ? 'policy:ticket_only' : null,
    expiresAt: autoApprove ? new Date(nowMs + boundedTtlMin * 60_000).toISOString() : null,
    revokedAt: null,
    revokedBy: null,
    revokedReason: null,
    actions: []
  };

  let token = null;
  if (autoApprove) {
    token = mintImpersonationJwt({ record, targetUser, tenant, signingKey, issuer, nowMs });
  }

  state.impersonations.unshift(record);
  return { ok: true, status: 201, record, token };
}

export function approveImpersonation(state, {
  impersonationId,
  approverEmail,
  signingKey,
  issuer,
  tenantId = null,
  nowMs = Date.now()
}) {
  const record = state.impersonations.find((i) => i.id === impersonationId && (!tenantId || i.tenantId === tenantId));
  if (!record) {
    return { ok: false, status: 404, code: 'IMPERSONATION_NOT_FOUND', message: 'Impersonation request not found' };
  }
  if (record.status !== 'pending') {
    return { ok: false, status: 409, code: 'INVALID_STATE', message: `Impersonation is already ${record.status}` };
  }
  const normalizedApprover = String(approverEmail || '').trim().toLowerCase();
  if (!normalizedApprover) {
    return { ok: false, status: 400, code: 'APPROVER_REQUIRED', message: 'Approver identity is required' };
  }
  // Dual-control separation of duties: requester cannot self-approve
  if (normalizedApprover === record.actorEmail) {
    return {
      ok: false,
      status: 403,
      code: 'SELF_APPROVAL_FORBIDDEN',
      message: 'Dual-control policy prohibits the support requester from self-approving impersonation'
    };
  }

  const tenant = state.tenants.find((t) => t.id === record.tenantId);
  const targetUser = state.users.find((u) => u.id === record.targetUserId && u.tenantId === record.tenantId);
  if (!tenant || !targetUser || targetUser.active === false) {
    return { ok: false, status: 409, code: 'TARGET_UNAVAILABLE', message: 'Tenant or target user is no longer active' };
  }

  record.status = 'active';
  record.approvedAt = new Date(nowMs).toISOString();
  record.approvedBy = normalizedApprover;
  record.expiresAt = new Date(nowMs + record.ttlMinutes * 60_000).toISOString();

  const token = mintImpersonationJwt({ record, targetUser, tenant, signingKey, issuer, nowMs });
  return { ok: true, status: 200, record, token };
}

export function revokeImpersonation(state, { impersonationId, revokedBy, reason = 'Manual revocation', tenantId = null, nowMs = Date.now() }) {
  const record = state.impersonations.find((i) => i.id === impersonationId && (!tenantId || i.tenantId === tenantId));
  if (!record) {
    return { ok: false, status: 404, code: 'IMPERSONATION_NOT_FOUND', message: 'Impersonation session not found' };
  }
  if (record.status === 'revoked' || record.status === 'denied') {
    return { ok: true, status: 200, record };
  }
  record.status = record.status === 'pending' ? 'denied' : 'revoked';
  record.revokedAt = new Date(nowMs).toISOString();
  record.revokedBy = revokedBy || 'admin';
  record.revokedReason = reason;
  return { ok: true, status: 200, record };
}

export function mintImpersonationJwt({ record, targetUser, tenant, signingKey, issuer, nowMs = Date.now() }) {
  const ttlSec = Math.max(1, Math.floor((Date.parse(record.expiresAt) - nowMs) / 1000));
  return signJwt(
    {
      sub: targetUser.id,
      jti: record.id,
      tid: tenant.id,
      tenantSlug: tenant.slug,
      email: targetUser.email,
      roles: targetUser.roles || ['member'],
      amr: ['impersonation'],
      act: {
        sub: record.actorEmail,
        ticketRef: record.ticketRef,
        impersonationId: record.id,
        readOnly: record.readOnly,
        approvedBy: record.approvedBy
      }
    },
    signingKey,
    {
      issuer,
      audience: tenant.slug,
      expiresInSec: ttlSec,
      nowMs
    }
  );
}

export function introspectImpersonationToken(state, token, keyResolver, { issuer, nowMs = Date.now() } = {}) {
  const verified = verifyJwt(token, keyResolver, { allowedAlgs: ['EdDSA', 'RS256'], issuer, nowMs });
  if (!verified.valid) {
    return { active: false, code: verified.error, message: verified.message };
  }
  const act = verified.payload.act;
  if (!act || !act.impersonationId) {
    return { active: false, code: 'NOT_IMPERSONATION_TOKEN', message: 'Token does not carry RFC 8693 act impersonation claims' };
  }
  const record = state.impersonations.find((i) => i.id === act.impersonationId);
  if (!record) {
    return { active: false, code: 'IMPERSONATION_NOT_FOUND', message: 'Impersonation record not found' };
  }
  if (record.status === 'revoked' || record.status === 'denied') {
    return { active: false, code: 'IMPERSONATION_REVOKED', message: `Impersonation was ${record.status}: ${record.revokedReason || ''}` };
  }
  if (record.expiresAt && nowMs > Date.parse(record.expiresAt)) {
    record.status = 'expired';
    return { active: false, code: 'IMPERSONATION_EXPIRED', message: 'Impersonation session has expired' };
  }
  return {
    active: true,
    claims: verified.payload,
    impersonation: record
  };
}
