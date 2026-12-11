'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  fingerprintSecret,
  redactSecretHint,
  signCertificate,
} = require('./security');
const { normalizeActor } = require('./store');
const { evaluateCandidateSecret } = require('./scanner-engine');
const { enrichIdentity } = require('./nhi-engine');

function initiateRotation(store, identityId, input = {}, actor = 'system') {
  const nhi = store.state.identities.find((i) => i.id === identityId);
  if (!nhi) {
    const err = new Error('NHI not found');
    err.statusCode = 404;
    err.code = 'NHI_NOT_FOUND';
    throw err;
  }
  if (nhi.status === 'revoked') {
    const err = new Error('Cannot rotate a revoked NHI');
    err.statusCode = 409;
    err.code = 'NHI_REVOKED';
    throw err;
  }
  if (store.state.workspace.globalKillSwitchActive && !input.emergencyOverride) {
    const err = new Error('Global NHI Kill-Switch is active; pass emergencyOverride or release kill-switch');
    err.statusCode = 423;
    err.code = 'GLOBAL_KILL_SWITCH_ACTIVE';
    throw err;
  }

  const existingActive = store.state.rotations.find(
    (r) => r.identityId === nhi.id && (r.stage === 'dual_active' || r.stage === 'pending_cutover')
  );
  if (existingActive) {
    const err = new Error(`Active rotation ${existingActive.id} already in progress for ${nhi.name}`);
    err.statusCode = 409;
    err.code = 'ROTATION_ALREADY_IN_PROGRESS';
    throw err;
  }

  let newFingerprint = input.newSecretFingerprint ? String(input.newSecretFingerprint).trim() : null;
  let newPrefixHint = input.newPrefixHint ? String(input.newPrefixHint).trim() : null;
  let newEntropyBits = typeof input.newEntropyBits === 'number' ? input.newEntropyBits : 144;
  let newEntropyGrade = 'strong';

  if (input.newSecret) {
    const evaluated = evaluateCandidateSecret(store, input.newSecret);
    if (evaluated.entropy.grade === 'weak' || evaluated.entropy.totalBits < Number(store.state.workspace.minEntropyBits || 80)) {
      const err = new Error(`Replacement secret failed entropy policy: ${evaluated.issues.join('; ')}`);
      err.statusCode = 422;
      err.code = 'WEAK_SECRET_ENTROPY';
      err.details = evaluated;
      throw err;
    }
    newFingerprint = evaluated.fingerprint;
    newPrefixHint = newPrefixHint || evaluated.prefixHint;
    newEntropyBits = evaluated.entropy.totalBits;
    newEntropyGrade = evaluated.entropy.grade;
  } else if (!newFingerprint) {
    const generated = `kf_rot_${randomId('', 20)}`;
    newFingerprint = fingerprintSecret(generated, store.state.workspace.fingerprintPepper);
    newPrefixHint = newPrefixHint || redactSecretHint(generated);
  } else {
    newPrefixHint = newPrefixHint || 'rot_••••new';
  }

  // Anti-Reuse Guard: block reusing active or any historical fingerprint on this NHI
  if (
    newFingerprint === nhi.secretFingerprint ||
    (Array.isArray(nhi.previousFingerprints) && nhi.previousFingerprints.includes(newFingerprint))
  ) {
    const err = new Error('Replacement credential fingerprint matches current or previously retired secret on this NHI');
    err.statusCode = 409;
    err.code = 'SECRET_REUSE_FORBIDDEN';
    throw err;
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const graceWindowHours = Math.max(
    1,
    Math.min(720, Number(input.graceWindowHours || nhi.graceWindowHours || 24))
  );
  const graceEndsAt = new Date(nowMs + graceWindowHours * 3600 * 1000).toISOString();

  const rotation = {
    id: randomId('rot_', 8),
    identityId: nhi.id,
    identityName: nhi.name,
    environment: nhi.environment,
    stage: 'dual_active',
    reason: String(input.reason || 'scheduled_sla_rotation'),
    initiatedBy: normalizeActor(actor),
    initiatedVia: input.initiatedVia || 'studio_api',
    initiatedAt: nowIso,
    graceWindowHours,
    graceEndsAt,
    oldFingerprint: nhi.secretFingerprint,
    oldPrefixHint: nhi.prefixHint,
    newFingerprint,
    newPrefixHint,
    newEntropyBits,
    newEntropyGrade,
    consumerChecks: (nhi.dependentServices || []).map((svc) => ({
      service: svc,
      cutoverVerified: false,
      verifiedAt: null,
      verifiedBy: null,
    })),
    completedAt: null,
    completedBy: null,
    abortedAt: null,
    abortReason: null,
    certificateId: null,
  };

  nhi.status = 'rotating';
  nhi.updatedAt = nowIso;
  store.state.rotations.unshift(rotation);

  store.appendAudit('rotation.initiated', actor, {
    rotationId: rotation.id,
    identityId: nhi.id,
    graceWindowHours,
    graceEndsAt,
    initiatedVia: rotation.initiatedVia,
  });
  store.save();

  return {
    rotation,
    identity: enrichIdentity(store, nhi),
  };
}

function verifyRotationCutover(store, rotationId, { services = [], zeroOldTrafficConfirmed = true, actor = 'system' } = {}) {
  const rotation = store.state.rotations.find((r) => r.id === rotationId);
  if (!rotation) {
    const err = new Error('Rotation not found');
    err.statusCode = 404;
    err.code = 'ROTATION_NOT_FOUND';
    throw err;
  }
  if (rotation.stage !== 'dual_active' && rotation.stage !== 'pending_cutover') {
    const err = new Error(`Rotation is in terminal stage: ${rotation.stage}`);
    err.statusCode = 409;
    err.code = 'ROTATION_NOT_ACTIVE';
    throw err;
  }
  const nowIso = new Date().toISOString();
  const actorName = normalizeActor(actor);
  const serviceSet = Array.isArray(services) && services.length > 0 ? new Set(services) : null;

  for (const chk of rotation.consumerChecks) {
    if (!serviceSet || serviceSet.has(chk.service)) {
      chk.cutoverVerified = true;
      chk.verifiedAt = nowIso;
      chk.verifiedBy = actorName;
    }
  }
  rotation.zeroOldTrafficConfirmed = Boolean(zeroOldTrafficConfirmed);
  if (rotation.consumerChecks.every((c) => c.cutoverVerified)) {
    rotation.stage = 'pending_cutover';
  }

  store.appendAudit('rotation.cutover_verified', actor, {
    rotationId: rotation.id,
    identityId: rotation.identityId,
    verifiedServices: rotation.consumerChecks.filter((c) => c.cutoverVerified).map((c) => c.service),
    zeroOldTrafficConfirmed: rotation.zeroOldTrafficConfirmed,
  });
  store.save();
  return rotation;
}

function completeRotation(store, rotationId, { forceCutover = false, actor = 'system' } = {}) {
  const rotation = store.state.rotations.find((r) => r.id === rotationId);
  if (!rotation) {
    const err = new Error('Rotation not found');
    err.statusCode = 404;
    err.code = 'ROTATION_NOT_FOUND';
    throw err;
  }
  if (rotation.stage !== 'dual_active' && rotation.stage !== 'pending_cutover') {
    const err = new Error(`Rotation cannot be completed from stage: ${rotation.stage}`);
    err.statusCode = 409;
    err.code = 'ROTATION_NOT_ACTIVE';
    throw err;
  }

  const unverified = (rotation.consumerChecks || []).filter((c) => !c.cutoverVerified);
  if (unverified.length > 0 && !forceCutover) {
    const err = new Error(
      `Cannot retire old credential while consumers are unverified: ${unverified.map((u) => u.service).join(', ')}`
    );
    err.statusCode = 409;
    err.code = 'CUTOVER_VERIFICATION_REQUIRED';
    err.unverifiedServices = unverified.map((u) => u.service);
    throw err;
  }

  const nhi = store.state.identities.find((i) => i.id === rotation.identityId);
  if (!nhi) {
    const err = new Error('Linked NHI not found');
    err.statusCode = 404;
    err.code = 'NHI_NOT_FOUND';
    throw err;
  }

  const nowIso = new Date().toISOString();
  if (rotation.oldFingerprint && !nhi.previousFingerprints.includes(rotation.oldFingerprint)) {
    nhi.previousFingerprints.push(rotation.oldFingerprint);
  }
  nhi.secretFingerprint = rotation.newFingerprint;
  nhi.prefixHint = rotation.newPrefixHint;
  nhi.entropyBits = rotation.newEntropyBits;
  nhi.entropyGrade = rotation.newEntropyGrade;
  nhi.lastRotatedAt = nowIso;
  nhi.lastUsedAt = nowIso;
  nhi.status = 'active';
  nhi.updatedAt = nowIso;

  rotation.stage = 'completed';
  rotation.completedAt = nowIso;
  rotation.completedBy = normalizeActor(actor);

  // Resolve overdue/entropy/grace findings for this identity
  for (const f of store.state.findings) {
    if (
      f.identityId === nhi.id &&
      f.status === 'open' &&
      ['rotation_overdue', 'low_entropy', 'grace_window_expired', 'secret_leak'].includes(f.category)
    ) {
      f.status = 'resolved';
      f.resolvedAt = nowIso;
    }
  }

  const signingKey = store.getActiveSigningKey();
  const certificate = signCertificate(
    'KFRO1',
    {
      workspaceId: store.state.workspace.id,
      organizationName: store.state.workspace.organizationName,
      rotationId: rotation.id,
      identityId: nhi.id,
      identityName: nhi.name,
      provider: nhi.provider,
      environment: nhi.environment,
      retiredFingerprint: rotation.oldFingerprint,
      activeFingerprint: rotation.newFingerprint,
      newEntropyBits: rotation.newEntropyBits,
      consumersVerified: rotation.consumerChecks.map((c) => c.service),
      initiatedBy: rotation.initiatedBy,
      completedBy: rotation.completedBy,
      completedAt: nowIso,
      nextRotationDueAt: new Date(Date.now() + nhi.rotationSlaDays * 86400 * 1000).toISOString(),
    },
    signingKey
  );

  rotation.certificateId = certificate.certId;
  store.state.certificates.unshift(certificate);

  store.appendAudit('rotation.completed', actor, {
    rotationId: rotation.id,
    identityId: nhi.id,
    certId: certificate.certId,
    forceCutover: Boolean(forceCutover),
  });
  store.save();

  return {
    rotation,
    identity: enrichIdentity(store, nhi),
    certificate,
  };
}

function abortRotation(store, rotationId, { reason = 'rollback_requested', actor = 'system' } = {}) {
  const rotation = store.state.rotations.find((r) => r.id === rotationId);
  if (!rotation) {
    const err = new Error('Rotation not found');
    err.statusCode = 404;
    err.code = 'ROTATION_NOT_FOUND';
    throw err;
  }
  if (rotation.stage !== 'dual_active' && rotation.stage !== 'pending_cutover') {
    const err = new Error(`Rotation is already ${rotation.stage}`);
    err.statusCode = 409;
    err.code = 'ROTATION_NOT_ACTIVE';
    throw err;
  }
  const nowIso = new Date().toISOString();
  rotation.stage = 'aborted';
  rotation.abortedAt = nowIso;
  rotation.abortReason = String(reason || 'rollback_requested');

  const nhi = store.state.identities.find((i) => i.id === rotation.identityId);
  if (nhi && nhi.status === 'rotating') {
    nhi.status = 'active';
    nhi.updatedAt = nowIso;
  }

  store.appendAudit('rotation.aborted', actor, {
    rotationId: rotation.id,
    identityId: rotation.identityId,
    reason: rotation.abortReason,
  });
  store.save();
  return { rotation, identity: nhi ? enrichIdentity(store, nhi) : null };
}

function requestWaiver(store, input, actor = 'system') {
  const nhi = store.state.identities.find((i) => i.id === input.identityId);
  if (!nhi) {
    const err = new Error('NHI not found');
    err.statusCode = 404;
    err.code = 'NHI_NOT_FOUND';
    throw err;
  }
  const reason = String(input.reason || '').trim();
  const compensatingControls = String(input.compensatingControls || '').trim();
  if (!reason || !compensatingControls) {
    const err = new Error('Both reason and compensatingControls are required for a rotation exception waiver');
    err.statusCode = 400;
    err.code = 'INVALID_WAIVER_REQUEST';
    throw err;
  }
  const maxAllowed = Number(store.state.workspace.maxWaiverDays || 90);
  const durationDays = Math.max(1, Math.min(maxAllowed, Number(input.durationDays) || 30));
  const requestedBy = normalizeActor(input.requestedBy || actor);
  const nowIso = new Date().toISOString();

  const policyBinding = {
    identityId: nhi.id,
    environment: nhi.environment,
    secretFingerprint: nhi.secretFingerprint,
    reason,
    compensatingControls,
    durationDays,
  };
  const policySha256 = sha256Hex(canonicalJson(policyBinding));

  const waiver = {
    id: randomId('wav_', 8),
    identityId: nhi.id,
    identityName: nhi.name,
    environment: nhi.environment,
    status: 'pending',
    reason,
    compensatingControls,
    durationDays,
    policySha256,
    requestedBy,
    requestedAt: nowIso,
    approvedBy: null,
    approvedAt: null,
    rejectedBy: null,
    rejectedAt: null,
    decisionNotes: null,
    expiresAt: null,
    certificateId: null,
  };

  store.state.waivers.unshift(waiver);
  store.appendAudit('waiver.requested', actor, {
    waiverId: waiver.id,
    identityId: nhi.id,
    durationDays,
    policySha256,
  });
  store.save();
  return waiver;
}

function approveWaiver(store, waiverId, { notes = '', actor = 'system' } = {}) {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'pending') {
    const err = new Error(`Waiver is already ${waiver.status}`);
    err.statusCode = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approver = normalizeActor(actor);
  if (
    store.state.workspace.requireDualControlWaiver &&
    approver.toLowerCase() === String(waiver.requestedBy || '').toLowerCase()
  ) {
    const err = new Error('Segregation of Duties violation: requester cannot self-approve their own NHI waiver');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  waiver.status = 'approved';
  waiver.approvedBy = approver;
  waiver.approvedAt = nowIso;
  waiver.decisionNotes = String(notes || 'Approved with compensating controls');
  waiver.expiresAt = new Date(nowMs + waiver.durationDays * 86400 * 1000).toISOString();

  const signingKey = store.getActiveSigningKey();
  const certificate = signCertificate(
    'KFEX1',
    {
      workspaceId: store.state.workspace.id,
      organizationName: store.state.workspace.organizationName,
      waiverId: waiver.id,
      identityId: waiver.identityId,
      identityName: waiver.identityName,
      environment: waiver.environment,
      policySha256: waiver.policySha256,
      compensatingControls: waiver.compensatingControls,
      requestedBy: waiver.requestedBy,
      approvedBy: waiver.approvedBy,
      approvedAt: nowIso,
      expiresAt: waiver.expiresAt,
    },
    signingKey
  );

  waiver.certificateId = certificate.certId;
  store.state.certificates.unshift(certificate);

  store.appendAudit('waiver.approved', actor, {
    waiverId: waiver.id,
    identityId: waiver.identityId,
    approvedBy: approver,
    expiresAt: waiver.expiresAt,
    certId: certificate.certId,
  });
  store.save();

  return { waiver, certificate };
}

function rejectWaiver(store, waiverId, { notes = '', actor = 'system' } = {}) {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'pending') {
    const err = new Error(`Waiver is already ${waiver.status}`);
    err.statusCode = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const nowIso = new Date().toISOString();
  waiver.status = 'rejected';
  waiver.rejectedBy = normalizeActor(actor);
  waiver.rejectedAt = nowIso;
  waiver.decisionNotes = String(notes || 'Rejected by security review');
  store.appendAudit('waiver.rejected', actor, {
    waiverId: waiver.id,
    identityId: waiver.identityId,
    rejectedBy: waiver.rejectedBy,
  });
  store.save();
  return waiver;
}

module.exports = {
  initiateRotation,
  verifyRotationCutover,
  completeRotation,
  abortRotation,
  requestWaiver,
  approveWaiver,
  rejectWaiver,
};
