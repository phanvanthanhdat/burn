'use strict';

const {
  randomId,
  fingerprintSecret,
  redactSecretHint,
  parseIsoTimestampMs,
  signCertificate,
} = require('./security');
const { normalizeActor } = require('./store');
const { computeShannonEntropy, evaluateCandidateSecret } = require('./scanner-engine');

const VALID_NHI_TYPES = new Set([
  'api_key',
  'service_account',
  'oauth_client',
  'ci_pat',
  'webhook_secret',
  'db_credential',
  'ssh_deploy_key',
  'partner_token',
]);

const VALID_ENVIRONMENTS = new Set(['production', 'staging', 'development', 'sandbox']);

const PRIVILEGED_SCOPES = new Set([
  '*',
  'admin',
  'root',
  'billing',
  'pii_access',
  'deploy_prod',
  'kms_sign',
  'db_write',
  'secret_admin',
]);

function msPerDay() {
  return 86400 * 1000;
}

function getOwnerById(store, ownerId) {
  return store.state.owners.find((o) => o.id === ownerId) || null;
}

function getActiveWaiverForIdentity(store, identityId, nowMs = Date.now()) {
  return (
    store.state.waivers.find(
      (w) =>
        w.identityId === identityId &&
        w.status === 'approved' &&
        parseIsoTimestampMs(w.expiresAt) > nowMs
    ) || null
  );
}

function defaultSlaDaysFor(store, environment, scopes = []) {
  const env = String(environment || 'production').toLowerCase();
  const hasPrivileged = (scopes || []).some((s) => PRIVILEGED_SCOPES.has(String(s).toLowerCase()));
  if (env === 'production') {
    return hasPrivileged
      ? Number(store.state.workspace.defaultProdAdminSlaDays || 30)
      : Number(store.state.workspace.defaultProdStandardSlaDays || 90);
  }
  return Number(store.state.workspace.defaultNonProdSlaDays || 180);
}

function computeIdentityRisk(store, nhi, nowMs = Date.now()) {
  const owner = getOwnerById(store, nhi.ownerId);
  const activeWaiver = getActiveWaiverForIdentity(store, nhi.id, nowMs);
  const drivers = [];
  let score = 0;

  const scopes = Array.isArray(nhi.scopes) ? nhi.scopes.map((s) => String(s).toLowerCase()) : [];
  const privilegedScopes = scopes.filter((s) => PRIVILEGED_SCOPES.has(s));

  if (nhi.status === 'revoked') {
    return {
      riskScore: 0,
      riskTier: 'revoked',
      blastRadiusScore: 0,
      isOrphaned: false,
      isOverdue: false,
      daysUntilRotationDue: null,
      dormantDays: 0,
      isDormant: false,
      isReused: false,
      hasActiveWaiver: false,
      openCriticalFindings: 0,
      drivers: ['Credential revoked and neutralized'],
    };
  }

  // 1. Environment & Privilege Scope Blast Radius
  const depCount = Array.isArray(nhi.dependentServices) ? nhi.dependentServices.length : 0;
  let blastRadiusScore = 10 + Math.min(40, depCount * 12);
  if (nhi.environment === 'production') {
    score += 15;
    blastRadiusScore += 25;
  } else if (nhi.environment === 'staging') {
    score += 6;
    blastRadiusScore += 10;
  }

  if (privilegedScopes.includes('*') || privilegedScopes.includes('admin') || privilegedScopes.includes('root')) {
    score += 22;
    blastRadiusScore += 25;
    drivers.push(`Wildcard/Admin scope (${privilegedScopes.join(', ')})`);
  } else if (privilegedScopes.length > 0) {
    score += 12;
    blastRadiusScore += 15;
    drivers.push(`Privileged scope (${privilegedScopes.join(', ')})`);
  }
  blastRadiusScore = Math.min(100, blastRadiusScore);

  // 2. Orphaned Owner Check
  const isOrphaned = !owner || owner.status === 'offboarded';
  if (isOrphaned) {
    score += 32;
    drivers.push(owner ? `Orphaned owner (${owner.name} offboarded)` : 'Missing human owner');
  }

  // 3. Rotation SLA Check
  const lastRotMs = parseIsoTimestampMs(nhi.lastRotatedAt) || parseIsoTimestampMs(nhi.createdAt) || nowMs;
  const slaDays = Number(nhi.rotationSlaDays || 90);
  const dueMs = lastRotMs + slaDays * msPerDay();
  const daysUntilRotationDue = Math.floor((dueMs - nowMs) / msPerDay());
  const isOverdue = daysUntilRotationDue < 0;

  if (isOverdue) {
    if (activeWaiver) {
      score += 8;
      drivers.push(`Rotation SLA overdue by ${Math.abs(daysUntilRotationDue)}d (waived until ${activeWaiver.expiresAt.slice(0, 10)})`);
    } else {
      score += Math.min(30, 18 + Math.floor(Math.abs(daysUntilRotationDue) / 10) * 3);
      drivers.push(`Rotation SLA overdue by ${Math.abs(daysUntilRotationDue)}d (unwaived)`);
    }
  } else if (daysUntilRotationDue <= 14) {
    score += 8;
    drivers.push(`Rotation due in ${daysUntilRotationDue}d`);
  }

  // 4. Dormancy / Stale Unused Token Check
  const lastUsedMs = parseIsoTimestampMs(nhi.lastUsedAt);
  const dormantThreshold = Number(store.state.workspace.dormantThresholdDays || 60);
  const dormantDays = lastUsedMs ? Math.max(0, Math.floor((nowMs - lastUsedMs) / msPerDay())) : 0;
  const isDormant = lastUsedMs !== null && dormantDays >= dormantThreshold;
  if (isDormant) {
    score += 14;
    drivers.push(`Dormant credential (unused for ${dormantDays}d)`);
  }

  // 5. Entropy Weakness
  const minBits = Number(store.state.workspace.minEntropyBits || 80);
  if (typeof nhi.entropyBits === 'number' && nhi.entropyBits < minBits) {
    score += 20;
    drivers.push(`Low secret entropy (${nhi.entropyBits} bits < ${minBits} floor)`);
  }

  // 6. Cross-Identity Secret Reuse
  const reusedWith = store.state.identities.filter(
    (other) =>
      other.id !== nhi.id &&
      other.status !== 'revoked' &&
      other.secretFingerprint &&
      other.secretFingerprint === nhi.secretFingerprint
  );
  const isReused = reusedWith.length > 0;
  if (isReused) {
    score += 25;
    drivers.push(`Secret reused across ${reusedWith.length + 1} NHIs`);
  }

  // 7. Open Findings
  const openCriticalFindings = store.state.findings.filter(
    (f) => f.identityId === nhi.id && f.status === 'open' && (f.severity === 'critical' || f.severity === 'high')
  ).length;
  if (openCriticalFindings > 0) {
    score += Math.min(25, openCriticalFindings * 15);
    drivers.push(`${openCriticalFindings} open high/critical security finding(s)`);
  }

  score = Math.min(100, Math.max(0, score));
  let riskTier = 'low';
  if (score >= 75) riskTier = 'critical';
  else if (score >= 50) riskTier = 'high';
  else if (score >= 25) riskTier = 'medium';

  return {
    riskScore: score,
    riskTier,
    blastRadiusScore,
    isOrphaned,
    isOverdue,
    daysUntilRotationDue,
    nextRotationDueAt: new Date(dueMs).toISOString(),
    dormantDays,
    isDormant,
    isReused,
    hasActiveWaiver: Boolean(activeWaiver),
    activeWaiverId: activeWaiver ? activeWaiver.id : null,
    openCriticalFindings,
    drivers,
  };
}

function enrichIdentity(store, nhi, opts = {}) {
  const nowMs = opts.nowMs || Date.now();
  const maskInternal = Boolean(opts.maskInternal);
  const owner = getOwnerById(store, nhi.ownerId);
  const risk = computeIdentityRisk(store, nhi, nowMs);
  const activeRotation = store.state.rotations.find(
    (r) => r.identityId === nhi.id && (r.stage === 'dual_active' || r.stage === 'pending_cutover')
  );

  const out = {
    ...nhi,
    ownerName: owner ? owner.name : 'Unassigned',
    ownerEmail: maskInternal ? undefined : (owner ? owner.email : null),
    ownerStatus: owner ? owner.status : 'missing',
    activeRotationId: activeRotation ? activeRotation.id : null,
    ...risk,
  };

  if (maskInternal) {
    delete out.internalNotes;
    delete out.ownerEmail;
    delete out.previousFingerprints;
    if (out.secretFingerprint) {
      out.secretFingerprint = `${out.secretFingerprint.slice(0, 14)}••••`;
    }
  }
  return out;
}

function createOwner(store, input, actor = 'system') {
  const name = String(input.name || '').trim();
  const email = String(input.email || '').trim().toLowerCase();
  if (!name || !email) {
    const err = new Error('Owner name and email are required');
    err.statusCode = 400;
    err.code = 'INVALID_OWNER';
    throw err;
  }
  const existing = store.state.owners.find((o) => o.email === email);
  if (existing) {
    const err = new Error(`Owner with email ${email} already exists`);
    err.statusCode = 409;
    err.code = 'OWNER_ALREADY_EXISTS';
    throw err;
  }
  const owner = {
    id: randomId('own_', 8),
    name,
    email,
    department: String(input.department || 'Engineering').trim(),
    team: String(input.team || 'platform').trim().toLowerCase(),
    roleTitle: String(input.roleTitle || 'Engineer').trim(),
    status: ['active', 'offboarded', 'transferred', 'external_partner'].includes(input.status)
      ? input.status
      : 'active',
    hrEmployeeId: input.hrEmployeeId ? String(input.hrEmployeeId).trim() : null,
    offboardedAt: input.status === 'offboarded' ? new Date().toISOString() : null,
    createdAt: new Date().toISOString(),
  };
  store.state.owners.push(owner);
  store.appendAudit('owner.created', actor, { ownerId: owner.id, email: owner.email, team: owner.team });
  store.save();
  return owner;
}

function offboardOwner(store, ownerId, { reason = 'hr_termination', autoQuarantine = false, actor = 'system' } = {}) {
  const owner = getOwnerById(store, ownerId);
  if (!owner) {
    const err = new Error('Owner not found');
    err.statusCode = 404;
    err.code = 'OWNER_NOT_FOUND';
    throw err;
  }
  const nowIso = new Date().toISOString();
  owner.status = 'offboarded';
  owner.offboardedAt = nowIso;
  owner.offboardReason = String(reason || 'hr_termination');

  const affectedIdentities = store.state.identities.filter(
    (nhi) => nhi.ownerId === owner.id && nhi.status !== 'revoked'
  );
  const createdFindings = [];

  for (const nhi of affectedIdentities) {
    if (autoQuarantine && nhi.status === 'active') {
      nhi.status = 'quarantined';
      nhi.quarantinedAt = nowIso;
    }
    const existingFinding = store.state.findings.find(
      (f) => f.identityId === nhi.id && f.category === 'orphaned_owner' && f.status === 'open'
    );
    if (!existingFinding) {
      const f = {
        id: randomId('fnd_', 8),
        identityId: nhi.id,
        category: 'orphaned_owner',
        severity: nhi.environment === 'production' ? 'critical' : 'high',
        status: 'open',
        title: `Orphaned NHI: ${nhi.name} owned by offboarded user ${owner.name}`,
        description: `Human owner ${owner.email} was offboarded (${owner.offboardReason}). Transfer ownership and rotate credential immediately.`,
        remediation: 'Reassign to an active team owner and execute dual-stage rotation or pull the Kill-Switch.',
        createdAt: nowIso,
        resolvedAt: null,
        internalNotes: `Auto-flagged during HR offboarding sync by ${normalizeActor(actor)}`,
      };
      store.state.findings.unshift(f);
      createdFindings.push(f);
    }
  }

  store.appendAudit('owner.offboarded', actor, {
    ownerId: owner.id,
    email: owner.email,
    reason: owner.offboardReason,
    autoQuarantine,
    affectedIdentityIds: affectedIdentities.map((i) => i.id),
  });
  store.save();

  return {
    owner,
    affectedIdentities: affectedIdentities.map((i) => enrichIdentity(store, i)),
    createdFindings,
  };
}

function createIdentity(store, input, actor = 'system') {
  const name = String(input.name || '').trim();
  const type = String(input.type || 'api_key').trim().toLowerCase();
  const environment = String(input.environment || 'production').trim().toLowerCase();

  if (!name) {
    const err = new Error('NHI name is required');
    err.statusCode = 400;
    err.code = 'INVALID_NHI_NAME';
    throw err;
  }
  if (!VALID_NHI_TYPES.has(type)) {
    const err = new Error(`Unsupported NHI type: ${type}`);
    err.statusCode = 400;
    err.code = 'INVALID_NHI_TYPE';
    throw err;
  }
  if (!VALID_ENVIRONMENTS.has(environment)) {
    const err = new Error(`Unsupported environment: ${environment}`);
    err.statusCode = 400;
    err.code = 'INVALID_ENVIRONMENT';
    throw err;
  }
  if (input.ownerId && !getOwnerById(store, input.ownerId)) {
    const err = new Error(`Owner ${input.ownerId} does not exist`);
    err.statusCode = 400;
    err.code = 'OWNER_NOT_FOUND';
    throw err;
  }

  const scopes = Array.isArray(input.scopes)
    ? input.scopes.map((s) => String(s).trim()).filter(Boolean)
    : ['read'];

  const dependentServices = Array.isArray(input.dependentServices)
    ? input.dependentServices.map((s) => String(s).trim()).filter(Boolean)
    : [];

  let secretFingerprint = input.secretFingerprint ? String(input.secretFingerprint).trim() : null;
  let prefixHint = input.prefixHint ? String(input.prefixHint).trim() : null;
  let entropyBits = typeof input.entropyBits === 'number' ? input.entropyBits : null;
  let entropyGrade = input.entropyGrade || null;

  // Zero-knowledge ingestion: if rawSecret is supplied, fingerprint & measure entropy, NEVER store rawSecret!
  if (input.rawSecret) {
    const evaluated = evaluateCandidateSecret(store, input.rawSecret);
    secretFingerprint = evaluated.fingerprint;
    prefixHint = prefixHint || evaluated.prefixHint;
    entropyBits = evaluated.entropy.totalBits;
    entropyGrade = evaluated.entropy.grade;
  } else if (!secretFingerprint) {
    const synthetic = `${name}:${Date.now()}:${randomId('', 16)}`;
    secretFingerprint = fingerprintSecret(synthetic, store.state.workspace.fingerprintPepper);
    prefixHint = prefixHint || redactSecretHint(synthetic);
    const ent = computeShannonEntropy(synthetic);
    entropyBits = entropyBits ?? ent.totalBits;
    entropyGrade = entropyGrade || ent.grade;
  } else {
    entropyBits = entropyBits ?? 128;
    entropyGrade = entropyGrade || 'strong';
    prefixHint = prefixHint || 'ext_••••key';
  }

  const nowIso = new Date().toISOString();
  const lastRotatedAt = input.lastRotatedAt || nowIso;
  const rotationSlaDays = Number(input.rotationSlaDays) > 0
    ? Math.floor(Number(input.rotationSlaDays))
    : defaultSlaDaysFor(store, environment, scopes);

  const nhi = {
    id: randomId('nhi_', 8),
    name,
    type,
    provider: String(input.provider || 'internal').trim().toLowerCase(),
    environment,
    team: String(input.team || 'platform').trim().toLowerCase(),
    ownerId: input.ownerId || null,
    partnerOrg: input.partnerOrg ? String(input.partnerOrg).trim() : null,
    scopes,
    dependentServices,
    rotationSlaDays,
    graceWindowHours: Math.max(1, Math.min(720, Number(input.graceWindowHours) || 24)),
    status: 'active',
    prefixHint,
    secretFingerprint,
    previousFingerprints: [],
    entropyBits,
    entropyGrade,
    lastRotatedAt,
    lastUsedAt: input.lastUsedAt || nowIso,
    expiresAt: input.expiresAt || null,
    revokedAt: null,
    revocationReason: null,
    internalNotes: String(input.internalNotes || ''),
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  store.state.identities.push(nhi);
  store.appendAudit('nhi.created', actor, {
    identityId: nhi.id,
    name: nhi.name,
    type: nhi.type,
    provider: nhi.provider,
    environment: nhi.environment,
    team: nhi.team,
    rotationSlaDays: nhi.rotationSlaDays,
    entropyBits: nhi.entropyBits,
  });
  store.save();
  return enrichIdentity(store, nhi);
}

function reassignIdentityOwner(store, identityId, newOwnerId, actor = 'system') {
  const nhi = store.state.identities.find((i) => i.id === identityId);
  if (!nhi) {
    const err = new Error('NHI not found');
    err.statusCode = 404;
    err.code = 'NHI_NOT_FOUND';
    throw err;
  }
  const newOwner = getOwnerById(store, newOwnerId);
  if (!newOwner || newOwner.status === 'offboarded') {
    const err = new Error('Target owner must exist and be active');
    err.statusCode = 400;
    err.code = 'INVALID_TARGET_OWNER';
    throw err;
  }
  const previousOwnerId = nhi.ownerId;
  nhi.ownerId = newOwner.id;
  nhi.updatedAt = new Date().toISOString();
  if (nhi.status === 'quarantined') {
    nhi.status = 'active';
  }
  for (const f of store.state.findings) {
    if (f.identityId === nhi.id && f.category === 'orphaned_owner' && f.status === 'open') {
      f.status = 'resolved';
      f.resolvedAt = nhi.updatedAt;
    }
  }
  store.appendAudit('nhi.owner_reassigned', actor, {
    identityId: nhi.id,
    previousOwnerId,
    newOwnerId: newOwner.id,
  });
  store.save();
  return enrichIdentity(store, nhi);
}

function revokeIdentityKillSwitch(store, identityId, { reason = 'emergency_kill_switch', incidentRef = null, actor = 'system' } = {}) {
  const nhi = store.state.identities.find((i) => i.id === identityId);
  if (!nhi) {
    const err = new Error('NHI not found');
    err.statusCode = 404;
    err.code = 'NHI_NOT_FOUND';
    throw err;
  }
  if (nhi.status === 'revoked') {
    const err = new Error('NHI is already revoked');
    err.statusCode = 409;
    err.code = 'NHI_ALREADY_REVOKED';
    throw err;
  }

  const nowIso = new Date().toISOString();
  const retiredFingerprint = nhi.secretFingerprint;
  if (retiredFingerprint && !nhi.previousFingerprints.includes(retiredFingerprint)) {
    nhi.previousFingerprints.push(retiredFingerprint);
  }
  nhi.status = 'revoked';
  nhi.revokedAt = nowIso;
  nhi.revocationReason = String(reason || 'emergency_kill_switch');
  nhi.updatedAt = nowIso;

  // Abort any in-flight rotations for this NHI
  for (const rot of store.state.rotations) {
    if (rot.identityId === nhi.id && (rot.stage === 'dual_active' || rot.stage === 'pending_cutover')) {
      rot.stage = 'aborted';
      rot.abortedAt = nowIso;
      rot.abortReason = `Identity revoked via Kill-Switch (${nhi.revocationReason})`;
    }
  }

  // Resolve open leak/orphan findings since credential is neutralized
  for (const f of store.state.findings) {
    if (f.identityId === nhi.id && f.status === 'open') {
      f.status = 'resolved';
      f.resolvedAt = nowIso;
    }
  }

  const signingKey = store.getActiveSigningKey();
  const certificate = signCertificate(
    'KFRE1',
    {
      workspaceId: store.state.workspace.id,
      organizationName: store.state.workspace.organizationName,
      identityId: nhi.id,
      identityName: nhi.name,
      provider: nhi.provider,
      environment: nhi.environment,
      retiredFingerprint,
      revocationReason: nhi.revocationReason,
      incidentRef: incidentRef || null,
      dependentServicesNotified: nhi.dependentServices,
      revokedBy: normalizeActor(actor),
      revokedAt: nowIso,
    },
    signingKey
  );

  store.state.certificates.unshift(certificate);
  store.appendAudit('nhi.kill_switch_revoked', actor, {
    identityId: nhi.id,
    name: nhi.name,
    environment: nhi.environment,
    reason: nhi.revocationReason,
    certId: certificate.certId,
    dependentServices: nhi.dependentServices,
  });
  store.save();

  return {
    identity: enrichIdentity(store, nhi),
    certificate,
  };
}

function getBlastRadiusSummary(store, identityId) {
  const nhi = store.state.identities.find((i) => i.id === identityId);
  if (!nhi) {
    const err = new Error('NHI not found');
    err.statusCode = 404;
    err.code = 'NHI_NOT_FOUND';
    throw err;
  }
  const enriched = enrichIdentity(store, nhi);
  const siblingIdentities = store.state.identities
    .filter(
      (other) =>
        other.id !== nhi.id &&
        other.status !== 'revoked' &&
        other.dependentServices.some((svc) => nhi.dependentServices.includes(svc))
    )
    .map((o) => ({ id: o.id, name: o.name, provider: o.provider, environment: o.environment }));

  return {
    identityId: nhi.id,
    name: nhi.name,
    environment: nhi.environment,
    scopes: nhi.scopes,
    blastRadiusScore: enriched.blastRadiusScore,
    riskScore: enriched.riskScore,
    riskTier: enriched.riskTier,
    dependentServices: nhi.dependentServices,
    coLocatedIdentities: siblingIdentities,
    recommendedAction: enriched.isOrphaned
      ? 'REASSIGN_AND_ROTATE_OR_REVOKE'
      : enriched.isOverdue
      ? 'INITIATE_DUAL_STAGE_ROTATION'
      : 'MONITOR',
  };
}

function setGlobalKillSwitch(store, { active, reason = '', actor = 'system' }) {
  const flag = Boolean(active);
  const nowIso = new Date().toISOString();
  store.state.workspace.globalKillSwitchActive = flag;
  store.state.workspace.globalKillSwitchReason = flag ? String(reason || 'Emergency NHI lockdown') : null;
  store.state.workspace.globalKillSwitchUpdatedAt = nowIso;
  store.appendAudit(flag ? 'workspace.kill_switch_engaged' : 'workspace.kill_switch_released', actor, {
    active: flag,
    reason: store.state.workspace.globalKillSwitchReason,
  });
  store.save();
  return {
    active: flag,
    reason: store.state.workspace.globalKillSwitchReason,
    updatedAt: nowIso,
  };
}

module.exports = {
  VALID_NHI_TYPES,
  VALID_ENVIRONMENTS,
  PRIVILEGED_SCOPES,
  getOwnerById,
  getActiveWaiverForIdentity,
  computeIdentityRisk,
  enrichIdentity,
  createOwner,
  offboardOwner,
  createIdentity,
  reassignIdentityOwner,
  revokeIdentityKillSwitch,
  getBlastRadiusSummary,
  setGlobalKillSwitch,
};
