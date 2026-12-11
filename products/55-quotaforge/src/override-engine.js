'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  parseIsoTimestampMs,
  signCertificate,
} = require('./security');
const { normalizeActor } = require('./store');
const { OVERAGE_MODES } = require('./catalog-engine');

function createError(message, statusCode = 400, code = 'BAD_REQUEST', details = null) {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  if (details) err.details = details;
  return err;
}

function requestOverride(store, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const tenantId = String(clean.tenantId || '').trim().toLowerCase();
  const customer = store.state.customers.find((c) => c.tenantId === tenantId);
  if (!customer) throw createError(`Customer "${tenantId}" not found`, 404, 'CUSTOMER_NOT_FOUND');

  const contractRef = String(clean.contractRef || '').trim();
  if (!contractRef) {
    throw createError('contractRef (e.g., SFDC-OPP-12345 or Order Form ID) is required', 400, 'MISSING_CONTRACT_REF');
  }
  const justification = String(clean.justification || '').trim();
  if (justification.length < 8) {
    throw createError('Business justification (min 8 chars) is required for custom overrides', 400, 'MISSING_JUSTIFICATION');
  }

  const featureOverridesInput = clean.featureOverrides;
  if (!featureOverridesInput || typeof featureOverridesInput !== 'object' || Object.keys(featureOverridesInput).length === 0) {
    throw createError('At least one feature override must be specified', 400, 'EMPTY_FEATURE_OVERRIDES');
  }

  const featureByKey = new Map(store.state.features.map((f) => [f.key, f]));
  const featureOverrides = {};

  for (const [fKey, cfg] of Object.entries(featureOverridesInput)) {
    const feat = featureByKey.get(fKey);
    if (!feat) {
      throw createError(`Unknown feature "${fKey}" in override`, 400, 'UNKNOWN_FEATURE_KEY');
    }
    if (!cfg || typeof cfg !== 'object') {
      throw createError(`Override config for "${fKey}" must be an object`, 400, 'INVALID_OVERRIDE_CONFIG');
    }
    const entry = {};
    if (typeof cfg.enabled === 'boolean') entry.enabled = cfg.enabled;
    if (feat.type !== 'boolean') {
      if (typeof cfg.unlimited === 'boolean') entry.unlimited = cfg.unlimited;
      if (cfg.limit !== undefined && cfg.limit !== null) {
        const lim = Number(cfg.limit);
        if (!Number.isInteger(lim) || lim < 0) {
          throw createError(`Override limit for "${fKey}" must be a non-negative integer`, 400, 'INVALID_OVERRIDE_LIMIT');
        }
        entry.limit = lim;
      }
      if (cfg.overageMode !== undefined) {
        if (!OVERAGE_MODES.includes(cfg.overageMode)) {
          throw createError(`Invalid overageMode "${cfg.overageMode}"`, 400, 'INVALID_OVERAGE_MODE');
        }
        entry.overageMode = cfg.overageMode;
      }
      if (cfg.graceBufferPct !== undefined) {
        const pct = Number(cfg.graceBufferPct);
        if (!Number.isFinite(pct) || pct < 0 || pct > 100) {
          throw createError('graceBufferPct must be 0..100', 400, 'INVALID_GRACE_PCT');
        }
        entry.graceBufferPct = pct;
      }
      if (cfg.overageUnitCents !== undefined) {
        const cents = Number(cfg.overageUnitCents);
        if (!Number.isInteger(cents) || cents < 0) {
          throw createError('overageUnitCents must be a non-negative integer', 400, 'INVALID_CENTS');
        }
        entry.overageUnitCents = cents;
      }
    }
    featureOverrides[fKey] = entry;
  }

  const nowMs = Date.now();
  const startsAt = clean.startsAt ? new Date(parseIsoTimestampMs(clean.startsAt) || nowMs).toISOString() : new Date(nowMs).toISOString();
  const expiresMs = parseIsoTimestampMs(clean.expiresAt);
  if (!expiresMs) {
    throw createError('Valid ISO expiresAt timestamp is required for time-boxed overrides', 400, 'MISSING_EXPIRES_AT');
  }
  const maxDays = store.state.workspace.maxOverrideDays || 365;
  const durationDays = (expiresMs - nowMs) / (86400 * 1000);
  if (durationDays > maxDays) {
    throw createError(`Override duration exceeds workspace maximum of ${maxDays} days`, 400, 'OVERRIDE_DURATION_EXCEEDED');
  }

  const requester = normalizeActor(actor);
  const overridePayloadSha256 = sha256Hex(canonicalJson({
    tenantId,
    contractRef,
    featureOverrides,
    startsAt,
    expiresAt: new Date(expiresMs).toISOString(),
  }));

  const override = {
    id: randomId('ov_', 8),
    tenantId,
    contractRef,
    title: String(clean.title || `Custom Contract Override — ${contractRef}`).trim(),
    justification,
    overrideType: ['enterprise_contract', 'trial_extension', 'grace_waiver', 'beta_access'].includes(clean.overrideType)
      ? clean.overrideType
      : 'enterprise_contract',
    featureOverrides,
    overridePayloadSha256,
    startsAt,
    expiresAt: new Date(expiresMs).toISOString(),
    status: 'requested',
    requestedBy: requester,
    requestedAt: new Date(nowMs).toISOString(),
    approvedBy: null,
    approvedAt: null,
    approvalNotes: null,
    rejectedBy: null,
    rejectedAt: null,
    rejectionReason: null,
    revokedBy: null,
    revokedAt: null,
    revocationReason: null,
    expiredAt: null,
    certificateId: null,
  };

  store.state.overrides.push(override);
  store.appendAudit('override.requested', actor, {
    overrideId: override.id,
    tenantId,
    contractRef,
    overridePayloadSha256,
  });
  store.save();
  return override;
}

function approveOverride(store, overrideId, input, actor = 'system') {
  const ov = store.state.overrides.find((o) => o.id === overrideId);
  if (!ov) throw createError(`Override "${overrideId}" not found`, 404, 'OVERRIDE_NOT_FOUND');
  if (ov.status !== 'requested') {
    throw createError(`Override "${overrideId}" is already "${ov.status}"`, 409, 'OVERRIDE_NOT_PENDING');
  }

  const approver = normalizeActor(actor);
  if (approver.toLowerCase() === String(ov.requestedBy || '').toLowerCase()) {
    throw createError(
      'Separation of Duties violation: requester cannot approve their own custom-contract override',
      409,
      'SELF_APPROVAL_FORBIDDEN'
    );
  }

  const clean = sanitizeObject(input || {});
  const nowIso = new Date().toISOString();
  ov.status = 'approved';
  ov.approvedBy = approver;
  ov.approvedAt = nowIso;
  ov.approvalNotes = String(clean.notes || 'Approved under dual-control contract review').trim();

  const cert = signCertificate(
    'QFOV1',
    {
      workspaceId: store.state.workspace.id,
      overrideId: ov.id,
      tenantId: ov.tenantId,
      contractRef: ov.contractRef,
      overrideType: ov.overrideType,
      overridePayloadSha256: ov.overridePayloadSha256,
      featureOverrides: ov.featureOverrides,
      startsAt: ov.startsAt,
      expiresAt: ov.expiresAt,
      requestedBy: ov.requestedBy,
      approvedBy: ov.approvedBy,
      approvedAt: ov.approvedAt,
    },
    store.getActiveSigningKey()
  );
  ov.certificateId = cert.certId;
  store.storeCertificate(cert);
  store.appendAudit('override.approved', actor, {
    overrideId: ov.id,
    tenantId: ov.tenantId,
    contractRef: ov.contractRef,
    certId: cert.certId,
  });
  store.save();
  return { override: ov, certificate: cert };
}

function rejectOverride(store, overrideId, input, actor = 'system') {
  const ov = store.state.overrides.find((o) => o.id === overrideId);
  if (!ov) throw createError(`Override "${overrideId}" not found`, 404, 'OVERRIDE_NOT_FOUND');
  if (ov.status !== 'requested') {
    throw createError(`Override "${overrideId}" is already "${ov.status}"`, 409, 'OVERRIDE_NOT_PENDING');
  }
  const clean = sanitizeObject(input || {});
  ov.status = 'rejected';
  ov.rejectedBy = normalizeActor(actor);
  ov.rejectedAt = new Date().toISOString();
  ov.rejectionReason = String(clean.reason || 'Rejected by finance/admin review').trim();
  store.appendAudit('override.rejected', actor, {
    overrideId: ov.id,
    tenantId: ov.tenantId,
    reason: ov.rejectionReason,
  });
  store.save();
  return ov;
}

function revokeOverride(store, overrideId, input, actor = 'system') {
  const ov = store.state.overrides.find((o) => o.id === overrideId);
  if (!ov) throw createError(`Override "${overrideId}" not found`, 404, 'OVERRIDE_NOT_FOUND');
  if (ov.status !== 'approved') {
    throw createError(`Only approved overrides can be revoked (current: "${ov.status}")`, 409, 'OVERRIDE_NOT_ACTIVE');
  }
  const clean = sanitizeObject(input || {});
  ov.status = 'revoked';
  ov.revokedBy = normalizeActor(actor);
  ov.revokedAt = new Date().toISOString();
  ov.revocationReason = String(clean.reason || 'Contract superseded or terminated').trim();
  store.appendAudit('override.revoked', actor, {
    overrideId: ov.id,
    tenantId: ov.tenantId,
    reason: ov.revocationReason,
  });
  store.save();
  return ov;
}

module.exports = {
  requestOverride,
  approveOverride,
  rejectOverride,
  revokeOverride,
};
