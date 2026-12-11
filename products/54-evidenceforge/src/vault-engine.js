'use strict';

const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  normalizeSlug,
  isValidSlug,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  encryptEnvelope,
  decryptEnvelope,
  parseIsoTimestampMs,
} = require('./security');
const { normalizeActor } = require('./store');
const { computeFrameworkScorecard } = require('./radar-engine');

const VALID_CLASSIFICATIONS = new Set(['confidential', 'restricted', 'auditor_shareable', 'internal']);

function buildArtifactAad(workspaceId, artifactId, version, classification) {
  return `${workspaceId}|${artifactId}|v${version}|${classification}`;
}

function createVaultArtifact(store, input = {}, actor = 'system') {
  const title = String(input.title || '').trim();
  const plaintext = String(input.content ?? '');
  if (!title || !plaintext) {
    const err = new Error('Vault artifact requires title and content');
    err.statusCode = 400;
    err.code = 'MISSING_VAULT_FIELDS';
    throw err;
  }
  const classification = VALID_CLASSIFICATIONS.has(input.classification) ? input.classification : 'confidential';
  const activeKey = store.getActiveVaultKey();
  const artifactId = randomId('vlt_', 8);
  const version = 1;
  const aad = buildArtifactAad(store.state.workspace.id, artifactId, version, classification);
  const envelope = encryptEnvelope(plaintext, activeKey.keyHex, aad);
  const contentSha256 = sha256Hex(plaintext);
  const nowIso = new Date().toISOString();

  const control = input.controlId
    ? store.state.controls.find((c) => c.id === input.controlId || c.controlCode === input.controlId)
    : null;

  const record = {
    id: artifactId,
    title,
    artifactType: String(input.artifactType || 'compliance_evidence').trim(),
    classification,
    controlId: control ? control.id : null,
    controlCode: control ? control.controlCode : null,
    frameworks: Array.isArray(input.frameworks) && input.frameworks.length > 0
      ? input.frameworks.map((f) => String(f).toUpperCase())
      : control
        ? [...new Set(control.frameworkMappings.map((m) => m.framework))]
        : ['SOC2'],
    version,
    keyId: activeKey.keyId,
    contentSha256,
    byteSize: Buffer.byteLength(plaintext, 'utf8'),
    envelope,
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  store.state.vaultArtifacts.unshift(record);
  store.appendAudit('vault_artifact.created', actor, {
    artifactId: record.id,
    title: record.title,
    classification: record.classification,
    controlCode: record.controlCode,
    keyId: record.keyId,
    contentSha256: record.contentSha256,
  });
  store.save();

  return {
    id: record.id,
    title: record.title,
    artifactType: record.artifactType,
    classification: record.classification,
    controlId: record.controlId,
    controlCode: record.controlCode,
    frameworks: record.frameworks,
    version: record.version,
    keyId: record.keyId,
    contentSha256: record.contentSha256,
    byteSize: record.byteSize,
    createdBy: record.createdBy,
    createdAt: record.createdAt,
  };
}

function decryptVaultArtifact(store, artifactId, actor = 'system') {
  const record = store.state.vaultArtifacts.find((v) => v.id === artifactId);
  if (!record) {
    const err = new Error('Vault artifact not found');
    err.statusCode = 404;
    err.code = 'VAULT_ARTIFACT_NOT_FOUND';
    throw err;
  }
  const keyObj = store.state.vaultKeys.keys[record.keyId];
  if (!keyObj) {
    const err = new Error('Encryption key not found for vault artifact');
    err.statusCode = 500;
    err.code = 'VAULT_KEY_MISSING';
    throw err;
  }
  const aad = buildArtifactAad(store.state.workspace.id, record.id, record.version, record.classification);
  let plaintext;
  try {
    plaintext = decryptEnvelope(record.envelope, keyObj.keyHex, aad);
  } catch {
    const err = new Error('AES-256-GCM authentication failed: ciphertext or AAD metadata has been tampered with');
    err.statusCode = 422;
    err.code = 'VAULT_DECRYPT_INTEGRITY_FAILED';
    throw err;
  }
  const recomputedSha = sha256Hex(plaintext);
  if (recomputedSha !== record.contentSha256) {
    const err = new Error('Decrypted content SHA-256 mismatch');
    err.statusCode = 422;
    err.code = 'VAULT_SHA256_MISMATCH';
    throw err;
  }

  store.appendAudit('vault_artifact.decrypted', actor, {
    artifactId: record.id,
    title: record.title,
    classification: record.classification,
  });
  store.save();

  return {
    id: record.id,
    title: record.title,
    artifactType: record.artifactType,
    classification: record.classification,
    controlCode: record.controlCode,
    frameworks: record.frameworks,
    version: record.version,
    keyId: record.keyId,
    contentSha256: record.contentSha256,
    content: plaintext,
    createdAt: record.createdAt,
  };
}

function rotateVaultKek(store, actor = 'system') {
  const newKeyId = randomId('efvk_', 8);
  const newKeyHex = crypto.randomBytes(32).toString('hex');
  const nowIso = new Date().toISOString();

  for (const k of Object.values(store.state.vaultKeys.keys)) {
    k.active = false;
  }
  store.state.vaultKeys.keys[newKeyId] = {
    keyId: newKeyId,
    keyHex: newKeyHex,
    createdAt: nowIso,
    active: true,
  };
  store.state.vaultKeys.activeKeyId = newKeyId;

  let rewrappedCount = 0;
  for (const record of store.state.vaultArtifacts) {
    const oldKeyObj = store.state.vaultKeys.keys[record.keyId];
    if (!oldKeyObj) continue;
    const oldAad = buildArtifactAad(store.state.workspace.id, record.id, record.version, record.classification);
    const plaintext = decryptEnvelope(record.envelope, oldKeyObj.keyHex, oldAad);
    record.version += 1;
    const newAad = buildArtifactAad(store.state.workspace.id, record.id, record.version, record.classification);
    record.envelope = encryptEnvelope(plaintext, newKeyHex, newAad);
    record.keyId = newKeyId;
    record.updatedAt = nowIso;
    rewrappedCount += 1;
  }

  store.appendAudit('vault_kek.rotated', actor, {
    newKeyId,
    rewrappedCount,
  });
  store.save();

  return {
    activeKeyId: newKeyId,
    rewrappedCount,
    rotatedAt: nowIso,
  };
}

function createAuditorPortal(store, input = {}, actor = 'system') {
  const slug = normalizeSlug(input.slug || input.name);
  if (!isValidSlug(slug)) {
    const err = new Error('Invalid portal slug');
    err.statusCode = 400;
    err.code = 'INVALID_PORTAL_SLUG';
    throw err;
  }
  if (store.state.portals.some((p) => p.slug === slug)) {
    const err = new Error(`Portal slug '${slug}' already exists`);
    err.statusCode = 409;
    err.code = 'PORTAL_ALREADY_EXISTS';
    throw err;
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 4 || pin.length > 32) {
    const err = new Error('Portal PIN must be 4-32 characters');
    err.statusCode = 400;
    err.code = 'INVALID_PIN';
    throw err;
  }
  const allowedFrameworks = Array.isArray(input.allowedFrameworks) && input.allowedFrameworks.length > 0
    ? input.allowedFrameworks.map((f) => String(f).toUpperCase())
    : ['SOC2'];
  const nowMs = Date.now();
  const expiresAt = parseIsoTimestampMs(input.expiresAt)
    ? new Date(parseIsoTimestampMs(input.expiresAt)).toISOString()
    : new Date(nowMs + 90 * 86400 * 1000).toISOString();

  const portal = {
    id: randomId('prt_', 8),
    slug,
    name: String(input.name || `Auditor PBC Room (${slug})`).trim(),
    auditorFirm: String(input.auditorFirm || 'External CPA Firm').trim(),
    auditorEmail: String(input.auditorEmail || 'lead-auditor@cpa-firm.local').trim().toLowerCase(),
    allowedFrameworks,
    auditWindowId: input.auditWindowId || null,
    allowPbcSubmission: input.allowPbcSubmission !== false,
    pinHash: hashPin(pin),
    active: true,
    expiresAt,
    createdBy: normalizeActor(actor),
    createdAt: new Date(nowMs).toISOString(),
  };

  store.state.portals.unshift(portal);
  store.appendAudit('auditor_portal.created', actor, {
    portalId: portal.id,
    slug: portal.slug,
    auditorFirm: portal.auditorFirm,
    allowedFrameworks: portal.allowedFrameworks,
  });
  store.save();

  return {
    id: portal.id,
    slug: portal.slug,
    name: portal.name,
    auditorFirm: portal.auditorFirm,
    auditorEmail: portal.auditorEmail,
    allowedFrameworks: portal.allowedFrameworks,
    auditWindowId: portal.auditWindowId,
    allowPbcSubmission: portal.allowPbcSubmission,
    active: portal.active,
    expiresAt: portal.expiresAt,
    createdAt: portal.createdAt,
  };
}

function unlockAuditorPortal(store, slug, pin, ttlSeconds = 86400) {
  const portal = store.state.portals.find((p) => p.slug === slug);
  if (!portal || !portal.active) {
    const err = new Error('Auditor portal not found or inactive');
    err.statusCode = 404;
    err.code = 'PORTAL_NOT_FOUND';
    throw err;
  }
  if (parseIsoTimestampMs(portal.expiresAt) <= Date.now()) {
    const err = new Error('Auditor portal access window has expired');
    err.statusCode = 403;
    err.code = 'PORTAL_EXPIRED';
    throw err;
  }
  if (!verifyPin(pin, portal.pinHash)) {
    const err = new Error('Invalid portal PIN');
    err.statusCode = 401;
    err.code = 'INVALID_PORTAL_PIN';
    throw err;
  }

  const signed = signPortalToken(
    {
      portalId: portal.id,
      slug: portal.slug,
      auditorFirm: portal.auditorFirm,
      auditorEmail: portal.auditorEmail,
      allowedFrameworks: portal.allowedFrameworks,
      auditWindowId: portal.auditWindowId,
    },
    store.state.workspace.portalSigningSecret,
    ttlSeconds
  );

  store.appendAudit('auditor_portal.unlocked', portal.auditorEmail, {
    portalId: portal.id,
    slug: portal.slug,
    jti: signed.jti,
  });
  store.save();

  return {
    token: signed.token,
    jti: signed.jti,
    expiresAt: signed.expiresAt,
    portal: {
      id: portal.id,
      slug: portal.slug,
      name: portal.name,
      auditorFirm: portal.auditorFirm,
      allowedFrameworks: portal.allowedFrameworks,
      auditWindowId: portal.auditWindowId,
    },
  };
}

function verifyAuditorPortalAccess(store, slug, token) {
  const portal = store.state.portals.find((p) => p.slug === slug);
  if (!portal || !portal.active) {
    const err = new Error('Auditor portal not found or inactive');
    err.statusCode = 404;
    err.code = 'PORTAL_NOT_FOUND';
    throw err;
  }
  const verified = verifyPortalToken(token, store.state.workspace.portalSigningSecret, store.state.revokedJtis);
  if (!verified.valid) {
    const err = new Error(verified.reason);
    err.statusCode = 401;
    err.code = verified.code;
    throw err;
  }
  if (verified.claims.slug !== slug || verified.claims.portalId !== portal.id) {
    const err = new Error('Portal token scope mismatch');
    err.statusCode = 403;
    err.code = 'PORTAL_SCOPE_MISMATCH';
    throw err;
  }
  return { portal, claims: verified.claims };
}

function buildAuditorPortalView(store, portal) {
  const allowed = new Set(portal.allowedFrameworks || []);
  const frameworks = Array.from(allowed).map((fw) => computeFrameworkScorecard(store, fw));

  const controls = store.state.controls
    .filter((c) => c.active !== false && c.frameworkMappings.some((m) => allowed.has(m.framework)))
    .map((c) => ({
      id: c.id,
      controlCode: c.controlCode,
      title: c.title,
      domain: c.domain,
      severity: c.severity,
      evidenceType: c.evidenceType,
      status: c.status,
      frequencyDays: c.frequencyDays,
      lastTestedAt: c.lastTestedAt,
      lastPassedAt: c.lastPassedAt,
      nextDueAt: c.nextDueAt,
      ruleVersionSha256: c.ruleVersionSha256,
      frameworkMappings: c.frameworkMappings.filter((m) => allowed.has(m.framework)),
    }));

  const allowedControlIds = new Set(controls.map((c) => c.id));
  const recentTestRuns = store.state.testRuns
    .filter((r) => allowedControlIds.has(r.controlId))
    .slice(0, 40)
    .map((r) => ({
      id: r.id,
      controlId: r.controlId,
      controlCode: r.controlCode,
      status: r.status,
      passedAssertions: r.passedAssertions,
      totalAssertions: r.totalAssertions,
      snapshotSha256: r.snapshotSha256,
      assertionDigest: r.assertionDigest,
      certificateId: r.certificateId,
      certificate: r.certificate,
      evaluatedAt: r.evaluatedAt,
      validUntil: r.validUntil,
    }));

  const pbcRequests = store.state.pbcRequests
    .filter((p) => allowed.has(p.framework) && (!portal.auditWindowId || !p.auditWindowId || p.auditWindowId === portal.auditWindowId))
    .map((p) => ({
      id: p.id,
      pbcCode: p.pbcCode,
      title: p.title,
      description: p.description,
      framework: p.framework,
      controlCode: p.controlCode,
      priority: p.priority,
      status: p.status,
      dueAt: p.dueAt,
      evidenceBundleSha256: p.evidenceBundleSha256,
      attachedEvidenceIds: p.attachedEvidenceIds,
      attachedTestRunIds: p.attachedTestRunIds,
      attachedVaultArtifactIds: p.attachedVaultArtifactIds,
      submittedBy: p.submittedBy,
      submittedAt: p.submittedAt,
      reviewedBy: p.reviewedBy,
      reviewedAt: p.reviewedAt,
      reviewNotes: p.reviewNotes,
      certificateId: p.certificateId,
      certificate: p.certificate,
      comments: p.comments,
    }));

  const shareableArtifacts = store.state.vaultArtifacts
    .filter(
      (v) =>
        v.classification === 'auditor_shareable' &&
        Array.isArray(v.frameworks) &&
        v.frameworks.some((f) => allowed.has(f))
    )
    .map((v) => ({
      id: v.id,
      title: v.title,
      artifactType: v.artifactType,
      classification: v.classification,
      controlCode: v.controlCode,
      frameworks: v.frameworks.filter((f) => allowed.has(f)),
      contentSha256: v.contentSha256,
      byteSize: v.byteSize,
      createdAt: v.createdAt,
    }));

  const auditWindow = portal.auditWindowId
    ? store.state.auditWindows.find((w) => w.id === portal.auditWindowId) || null
    : null;

  return {
    organizationName: store.state.workspace.organizationName,
    portal: {
      id: portal.id,
      slug: portal.slug,
      name: portal.name,
      auditorFirm: portal.auditorFirm,
      allowedFrameworks: portal.allowedFrameworks,
      allowPbcSubmission: portal.allowPbcSubmission,
      expiresAt: portal.expiresAt,
    },
    auditWindow,
    frameworks: frameworks.map((f) => ({
      framework: f.framework,
      name: f.name,
      readinessScore: f.readinessScore,
      counts: f.counts,
      pbcSummary: f.pbcSummary,
    })),
    controls,
    recentTestRuns,
    pbcRequests,
    shareableArtifacts,
    jwks: store.getJwks(),
  };
}

module.exports = {
  buildArtifactAad,
  createVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  createAuditorPortal,
  unlockAuditorPortal,
  verifyAuditorPortalAccess,
  buildAuditorPortalView,
};
