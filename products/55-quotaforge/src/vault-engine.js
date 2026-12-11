'use strict';

const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  normalizeSlug,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  encryptAes256Gcm,
  decryptAes256Gcm,
} = require('./security');
const { normalizeActor } = require('./store');
const { resolveTenantEntitlements, issueEntitlementSnapshot } = require('./entitlement-engine');

function createError(message, statusCode = 400, code = 'BAD_REQUEST') {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  return err;
}

function buildVaultAad(workspaceId, artifactId, version, classification) {
  return `${workspaceId}|${artifactId}|v${version}|${classification}`;
}

function storeVaultArtifact(store, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const title = String(clean.title || '').trim();
  const content = String(clean.content || '');
  if (!title) throw createError('Artifact title is required', 400, 'MISSING_TITLE');
  if (!content) throw createError('Artifact content is required', 400, 'MISSING_CONTENT');

  const classification = ['confidential', 'restricted', 'internal', 'customer_shared'].includes(clean.classification)
    ? clean.classification
    : 'confidential';
  const tenantId = clean.tenantId ? String(clean.tenantId).trim().toLowerCase() : null;
  const contractRef = String(clean.contractRef || '').trim();

  const artifactId = randomId('art_', 8);
  const version = 1;
  const activeKey = store.getActiveVaultKey();
  const aad = buildVaultAad(store.state.workspace.id, artifactId, version, classification);
  const envelope = encryptAes256Gcm(content, activeKey.keyHex, aad);
  const contentSha256 = sha256Hex(content);
  const now = new Date().toISOString();

  const artifact = {
    id: artifactId,
    title,
    tenantId,
    contractRef,
    classification,
    mimeType: String(clean.mimeType || 'text/plain').trim(),
    version,
    keyId: activeKey.keyId,
    aad,
    contentSha256,
    byteLength: Buffer.byteLength(content, 'utf8'),
    envelope,
    createdBy: normalizeActor(actor),
    createdAt: now,
    updatedAt: now,
  };

  store.state.vaultArtifacts.push(artifact);
  store.appendAudit('vault.artifact_stored', actor, {
    artifactId,
    tenantId,
    classification,
    contentSha256,
  });
  store.save();

  return {
    id: artifact.id,
    title: artifact.title,
    tenantId: artifact.tenantId,
    contractRef: artifact.contractRef,
    classification: artifact.classification,
    mimeType: artifact.mimeType,
    version: artifact.version,
    keyId: artifact.keyId,
    contentSha256: artifact.contentSha256,
    byteLength: artifact.byteLength,
    createdBy: artifact.createdBy,
    createdAt: artifact.createdAt,
  };
}

function decryptVaultArtifact(store, artifactId, reason = '', actor = 'system') {
  const artifact = store.state.vaultArtifacts.find((a) => a.id === artifactId);
  if (!artifact) throw createError('Vault artifact not found', 404, 'ARTIFACT_NOT_FOUND');

  const keyRec = store.state.vaultKeys.keys[artifact.keyId];
  if (!keyRec) throw createError('Encryption key not found', 500, 'VAULT_KEY_MISSING');

  const expectedAad = buildVaultAad(
    store.state.workspace.id,
    artifact.id,
    artifact.version,
    artifact.classification
  );

  let plaintext;
  try {
    plaintext = decryptAes256Gcm(artifact.envelope, keyRec.keyHex, expectedAad);
  } catch {
    throw createError(
      'Vault integrity verification failed: AAD mismatch or ciphertext tampering detected',
      422,
      'VAULT_TAMPER_DETECTED'
    );
  }

  if (sha256Hex(plaintext) !== artifact.contentSha256) {
    throw createError('Vault plaintext digest mismatch', 422, 'VAULT_TAMPER_DETECTED');
  }

  store.appendAudit('vault.artifact_decrypted', actor, {
    artifactId: artifact.id,
    reason: String(reason || 'Authorized inspection').trim(),
  });
  store.save();

  return {
    id: artifact.id,
    title: artifact.title,
    tenantId: artifact.tenantId,
    contractRef: artifact.contractRef,
    classification: artifact.classification,
    mimeType: artifact.mimeType,
    version: artifact.version,
    keyId: artifact.keyId,
    contentSha256: artifact.contentSha256,
    content: plaintext,
  };
}

function rotateVaultKek(store, actor = 'system') {
  const newKeyId = randomId('qfvk_', 8);
  const newKeyHex = crypto.randomBytes(32).toString('hex');
  const now = new Date().toISOString();

  let rewrappedCount = 0;
  for (const artifact of store.state.vaultArtifacts) {
    const oldKey = store.state.vaultKeys.keys[artifact.keyId];
    if (!oldKey) continue;
    const expectedAad = buildVaultAad(
      store.state.workspace.id,
      artifact.id,
      artifact.version,
      artifact.classification
    );
    const pt = decryptAes256Gcm(artifact.envelope, oldKey.keyHex, expectedAad);
    artifact.envelope = encryptAes256Gcm(pt, newKeyHex, expectedAad);
    artifact.keyId = newKeyId;
    artifact.updatedAt = now;
    rewrappedCount += 1;
  }

  for (const k of Object.values(store.state.vaultKeys.keys)) {
    k.active = false;
  }
  store.state.vaultKeys.keys[newKeyId] = {
    keyId: newKeyId,
    keyHex: newKeyHex,
    createdAt: now,
    active: true,
  };
  store.state.vaultKeys.activeKeyId = newKeyId;

  store.appendAudit('vault.kek_rotated', actor, {
    newKeyId,
    rewrappedCount,
  });
  store.save();
  return {
    activeKeyId: newKeyId,
    rewrappedCount,
    rotatedAt: now,
  };
}

// --- Zero-Leakage Customer Plan Inspector Portal ---

function createCustomerPortal(store, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const tenantId = String(clean.tenantId || '').trim().toLowerCase();
  const customer = store.state.customers.find((c) => c.tenantId === tenantId);
  if (!customer) throw createError(`Customer "${tenantId}" not found`, 404, 'CUSTOMER_NOT_FOUND');

  const slug = normalizeSlug(clean.slug || `${tenantId}-plan`);
  if (!slug || slug.length < 3) throw createError('Portal slug must be at least 3 chars', 400, 'INVALID_PORTAL_SLUG');
  if (store.state.portals.some((p) => p.slug === slug)) {
    throw createError(`Portal slug "${slug}" already exists`, 409, 'DUPLICATE_PORTAL_SLUG');
  }
  const pin = String(clean.pin || '').trim();
  if (pin.length < 4) throw createError('Portal access PIN must be at least 4 characters', 400, 'INVALID_PIN');

  const now = new Date().toISOString();
  const portal = {
    id: randomId('prt_', 8),
    slug,
    tenantId,
    title: String(clean.title || `${customer.companyName} — Plan & Entitlements Inspector`).trim(),
    pinHash: hashPin(pin),
    active: true,
    allowSnapshotDownload: clean.allowSnapshotDownload !== false,
    issuedJtis: [],
    createdBy: normalizeActor(actor),
    createdAt: now,
    updatedAt: now,
  };

  store.state.portals.push(portal);
  store.appendAudit('portal.created', actor, { portalId: portal.id, slug, tenantId });
  store.save();

  return {
    id: portal.id,
    slug: portal.slug,
    tenantId: portal.tenantId,
    title: portal.title,
    active: portal.active,
    allowSnapshotDownload: portal.allowSnapshotDownload,
    createdAt: portal.createdAt,
  };
}

function authenticatePortalPin(store, slug, pin) {
  const portal = store.state.portals.find((p) => p.slug === slug && p.active);
  if (!portal) throw createError('Customer portal not found', 404, 'PORTAL_NOT_FOUND');
  if (!verifyPin(pin, portal.pinHash)) {
    throw createError('Invalid portal access PIN', 401, 'INVALID_PIN');
  }
  const signed = signPortalToken(
    {
      portalId: portal.id,
      slug: portal.slug,
      tenantId: portal.tenantId,
    },
    store.state.workspace.portalSigningSecret,
    86400
  );
  portal.issuedJtis.push(signed.jti);
  if (portal.issuedJtis.length > 200) portal.issuedJtis = portal.issuedJtis.slice(-200);
  store.appendAudit('portal.authenticated', `portal:${portal.slug}`, {
    portalId: portal.id,
    tenantId: portal.tenantId,
    jti: signed.jti,
  });
  store.save();

  return {
    token: signed.token,
    jti: signed.jti,
    expiresAt: signed.expiresAt,
    portal: {
      slug: portal.slug,
      title: portal.title,
      tenantId: portal.tenantId,
    },
  };
}

function verifyPortalRequest(store, slug, token) {
  const portal = store.state.portals.find((p) => p.slug === slug && p.active);
  if (!portal) throw createError('Customer portal not found', 404, 'PORTAL_NOT_FOUND');
  const v = verifyPortalToken(token, store.state.workspace.portalSigningSecret, store.state.revokedJtis);
  if (!v.valid) throw createError(v.reason, 401, v.code);
  if (v.claims.portalId !== portal.id || v.claims.slug !== portal.slug) {
    throw createError('Portal token scope mismatch', 403, 'PORTAL_SCOPE_MISMATCH');
  }
  return { portal, claims: v.claims };
}

function revokePortalTokens(store, portalId, actor = 'system') {
  const portal = store.state.portals.find((p) => p.id === portalId);
  if (!portal) throw createError('Portal not found', 404, 'PORTAL_NOT_FOUND');
  let revokedCount = 0;
  for (const jti of portal.issuedJtis || []) {
    if (!store.state.revokedJtis.includes(jti)) {
      store.state.revokedJtis.push(jti);
      revokedCount += 1;
    }
  }
  portal.updatedAt = new Date().toISOString();
  store.appendAudit('portal.tokens_revoked', actor, {
    portalId: portal.id,
    slug: portal.slug,
    revokedCount,
  });
  store.save();
  return { portalId: portal.id, slug: portal.slug, revokedCount };
}

function getPortalViewData(store, portal) {
  const resolved = resolveTenantEntitlements(store, portal.tenantId);
  const customer = store.state.customers.find((c) => c.tenantId === portal.tenantId);
  const seats = store.state.seatAssignments
    .filter((s) => s.tenantId === portal.tenantId && s.active)
    .map((s) => ({
      featureKey: s.featureKey,
      userId: s.userId,
      userEmail: s.userEmail,
      roleLabel: s.roleLabel,
      assignedAt: s.assignedAt,
    }));

  // Strictly customer-safe approved custom grants (zero internal approval notes or other tenants)
  const approvedGrants = store.state.overrides
    .filter((o) => o.tenantId === portal.tenantId && o.status === 'approved')
    .map((o) => ({
      contractRef: o.contractRef,
      title: o.title,
      overrideType: o.overrideType,
      featureOverrides: o.featureOverrides,
      startsAt: o.startsAt,
      expiresAt: o.expiresAt,
      certificateId: o.certificateId,
    }));

  // Strictly customer-shared vault documents metadata (never ciphertext or confidential/restricted files)
  const sharedDocuments = store.state.vaultArtifacts
    .filter((a) => a.tenantId === portal.tenantId && a.classification === 'customer_shared')
    .map((a) => ({
      id: a.id,
      title: a.title,
      contractRef: a.contractRef,
      contentSha256: a.contentSha256,
      createdAt: a.createdAt,
    }));

  const safeEntitlements = Object.values(resolved.entitlements).map((e) => ({
    featureKey: e.featureKey,
    featureName: e.featureName,
    type: e.type,
    unit: e.unit,
    resetPeriod: e.resetPeriod,
    enabled: e.enabled,
    unlimited: e.unlimited,
    limit: e.limit,
    used: e.used,
    remaining: e.remaining,
    utilizationPct: e.utilizationPct,
    overageMode: e.overageMode,
    graceCap: e.graceCap,
  }));

  return {
    portalTitle: portal.title,
    organizationName: store.state.workspace.organizationName,
    tenantId: resolved.tenantId,
    companyName: resolved.companyName,
    status: resolved.status,
    planKey: resolved.planKey,
    planName: resolved.planName,
    planVersion: resolved.planVersion,
    billingCycle: customer?.billingCycle || 'monthly',
    addons: resolved.addons,
    entitlementHash: resolved.entitlementHash,
    resolvedAt: resolved.resolvedAt,
    entitlements: safeEntitlements,
    seats,
    approvedGrants,
    sharedDocuments,
    allowSnapshotDownload: portal.allowSnapshotDownload,
  };
}

function issuePortalSnapshotCertificate(store, portal) {
  if (!portal.allowSnapshotDownload) {
    throw createError('Snapshot download is disabled for this portal', 403, 'SNAPSHOT_DISABLED');
  }
  return issueEntitlementSnapshot(store, portal.tenantId, 3600, `portal:${portal.slug}`);
}

module.exports = {
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  createCustomerPortal,
  authenticatePortalPin,
  verifyPortalRequest,
  revokePortalTokens,
  getPortalViewData,
  issuePortalSnapshotCertificate,
};
