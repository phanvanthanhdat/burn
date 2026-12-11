'use strict';

const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  normalizeSlug,
  scrubSecretsFromText,
  encryptAes256Gcm,
  decryptAes256Gcm,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
} = require('./security');
const { computeBlastRadius } = require('./lineage-engine');

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return actor.label || actor.id || actor.role || 'system';
}

function buildArtifactAad(artifactId, datasetKey, classification) {
  return `dataforge:vault:v1|${artifactId}|${datasetKey}|${classification}`;
}

function storeVaultArtifact(store, input, actor = 'data_engineer') {
  const clean = sanitizeObject(input || {});
  const datasetKey = String(clean.datasetKey || 'workspace').trim().toLowerCase();
  const title = String(clean.title || 'Quarantined Sample Artifact').trim();
  const classification = String(clean.classification || 'quarantine_sample').trim().toLowerCase();
  const contentRaw = typeof clean.content === 'string' ? clean.content : JSON.stringify(clean.content || {});
  if (!contentRaw) {
    const err = new Error('Artifact content is required');
    err.statusCode = 400;
    err.code = 'MISSING_CONTENT';
    throw err;
  }

  const shouldScrub = clean.scrubSecrets !== false;
  const scrubRes = shouldScrub ? scrubSecretsFromText(contentRaw) : { text: contentRaw, redactedCount: 0 };
  const plaintext = scrubRes.text;

  const artifactId = randomId('vlt', 8);
  const activeKekId = store.state.vault.activeKekId;
  const kekHex = store.state.vault.keks[activeKekId];
  const aad = buildArtifactAad(artifactId, datasetKey, classification);
  const envelope = encryptAes256Gcm(plaintext, kekHex, aad);

  const artifact = {
    id: artifactId,
    datasetKey,
    title,
    classification,
    kekId: activeKekId,
    plaintextSha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    redactedSecretCount: scrubRes.redactedCount,
    envelope,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  store.state.vault.artifacts.unshift(artifact);
  store.appendAudit({
    action: 'vault.artifact_stored',
    actor: actorLabel(actor),
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { datasetKey, classification, kekId: activeKekId, redactedSecretCount: scrubRes.redactedCount },
  });
  store.save();

  return {
    id: artifact.id,
    datasetKey: artifact.datasetKey,
    title: artifact.title,
    classification: artifact.classification,
    kekId: artifact.kekId,
    plaintextSha256: artifact.plaintextSha256,
    byteLength: artifact.byteLength,
    redactedSecretCount: artifact.redactedSecretCount,
    createdBy: artifact.createdBy,
    createdAt: artifact.createdAt,
  };
}

function decryptVaultArtifact(store, artifactId, actor = 'admin') {
  const artifact = (store.state.vault.artifacts || []).find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error('Vault artifact not found');
    err.statusCode = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  const kekHex = store.state.vault.keks[artifact.kekId];
  if (!kekHex) {
    const err = new Error('Missing KEK for vault artifact');
    err.statusCode = 500;
    err.code = 'MISSING_KEK';
    throw err;
  }
  const aad = buildArtifactAad(artifact.id, artifact.datasetKey, artifact.classification);
  let plaintext;
  try {
    plaintext = decryptAes256Gcm(artifact.envelope, kekHex, aad);
  } catch {
    const err = new Error('Vault artifact failed AES-256-GCM AAD authentication tag verification');
    err.statusCode = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
  if (sha256Hex(plaintext) !== artifact.plaintextSha256) {
    const err = new Error('Vault artifact plaintext SHA-256 mismatch');
    err.statusCode = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }

  store.appendAudit({
    action: 'vault.artifact_decrypted',
    actor: actorLabel(actor),
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { datasetKey: artifact.datasetKey },
  });
  return {
    id: artifact.id,
    datasetKey: artifact.datasetKey,
    title: artifact.title,
    classification: artifact.classification,
    kekId: artifact.kekId,
    plaintextSha256: artifact.plaintextSha256,
    content: plaintext,
    createdAt: artifact.createdAt,
  };
}

function rotateVaultKek(store, actor = 'admin') {
  const newKekId = randomId('kek', 6);
  const newKekHex = crypto.randomBytes(32).toString('hex');
  store.state.vault.keks[newKekId] = newKekHex;

  let rewrappedCount = 0;
  for (const artifact of store.state.vault.artifacts || []) {
    const oldKekHex = store.state.vault.keks[artifact.kekId];
    const aad = buildArtifactAad(artifact.id, artifact.datasetKey, artifact.classification);
    const plaintext = decryptAes256Gcm(artifact.envelope, oldKekHex, aad);
    artifact.envelope = encryptAes256Gcm(plaintext, newKekHex, aad);
    artifact.kekId = newKekId;
    rewrappedCount += 1;
  }

  const previousKekId = store.state.vault.activeKekId;
  store.state.vault.activeKekId = newKekId;
  store.appendAudit({
    action: 'vault.kek_rotated',
    actor: actorLabel(actor),
    resourceType: 'vault',
    resourceId: newKekId,
    details: { previousKekId, newKekId, rewrappedCount },
  });
  store.save();
  return { previousKekId, activeKekId: newKekId, rewrappedCount };
}

function createPortalShare(store, input, actor = 'admin') {
  const clean = sanitizeObject(input || {});
  const slug = normalizeSlug(clean.slug || clean.consumerName || randomId('portal', 4));
  if (!slug) {
    const err = new Error('Valid portal slug is required');
    err.statusCode = 400;
    err.code = 'INVALID_SLUG';
    throw err;
  }
  if ((store.state.portalShares || []).some((p) => p.slug === slug)) {
    const err = new Error(`Portal share slug "${slug}" already exists`);
    err.statusCode = 409;
    err.code = 'PORTAL_SLUG_EXISTS';
    throw err;
  }
  const pin = String(clean.pin || '').trim();
  if (pin.length < 4) {
    const err = new Error('Portal access PIN must be at least 4 characters');
    err.statusCode = 400;
    err.code = 'INVALID_PIN';
    throw err;
  }

  const allowedDomains = Array.isArray(clean.allowedDomains)
    ? clean.allowedDomains.map((d) => String(d).trim().toLowerCase()).filter(Boolean)
    : [];
  const allowedDatasets = Array.isArray(clean.allowedDatasets)
    ? clean.allowedDatasets.map((d) => String(d).trim().toLowerCase()).filter(Boolean)
    : [];

  const share = {
    id: randomId('psh', 8),
    slug,
    consumerName: String(clean.consumerName || 'Enterprise Data Consumer').trim(),
    allowedDomains,
    allowedDatasets,
    pinHash: hashPin(pin),
    active: true,
    issuedJtis: [],
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  store.state.portalShares.unshift(share);
  store.appendAudit({
    action: 'portal.share_created',
    actor: actorLabel(actor),
    resourceType: 'portal_share',
    resourceId: share.slug,
    details: { consumerName: share.consumerName, allowedDomains, allowedDatasets },
  });
  store.save();

  return {
    id: share.id,
    slug: share.slug,
    consumerName: share.consumerName,
    allowedDomains: share.allowedDomains,
    allowedDatasets: share.allowedDatasets,
    active: share.active,
    portalPath: `/portal/${share.slug}`,
    createdAt: share.createdAt,
  };
}

function authenticatePortalShare(store, slug, pin) {
  const share = (store.state.portalShares || []).find((p) => p.slug === slug && p.active);
  if (!share) {
    const err = new Error('Portal share not found or inactive');
    err.statusCode = 404;
    err.code = 'PORTAL_NOT_FOUND';
    throw err;
  }
  if (!verifyPin(pin, share.pinHash)) {
    const err = new Error('Invalid portal access PIN');
    err.statusCode = 401;
    err.code = 'INVALID_PORTAL_PIN';
    throw err;
  }

  const signed = signPortalToken(
    {
      shareId: share.id,
      slug: share.slug,
      consumerName: share.consumerName,
      allowedDomains: share.allowedDomains,
      allowedDatasets: share.allowedDatasets,
    },
    store.state.portalSecret,
    86400
  );
  share.issuedJtis.push(signed.jti);
  if (share.issuedJtis.length > 50) share.issuedJtis = share.issuedJtis.slice(-50);
  store.save();
  return {
    token: signed.token,
    jti: signed.jti,
    expiresAt: signed.expiresAt,
    consumerName: share.consumerName,
    slug: share.slug,
  };
}

function verifyPortalAccess(store, token, expectedSlug = null) {
  const res = verifyPortalToken(token, store.state.portalSecret, store.state.revokedJtis || []);
  if (!res.valid) {
    const err = new Error(res.reason);
    err.statusCode = 401;
    err.code = res.code;
    throw err;
  }
  if (expectedSlug && res.claims.slug !== expectedSlug) {
    const err = new Error('Portal token scope does not match requested portal slug');
    err.statusCode = 403;
    err.code = 'PORTAL_SCOPE_FORBIDDEN';
    throw err;
  }
  const share = (store.state.portalShares || []).find((p) => p.id === res.claims.shareId && p.active);
  if (!share) {
    const err = new Error('Portal share has been revoked');
    err.statusCode = 401;
    err.code = 'TOKEN_REVOKED';
    throw err;
  }
  return { share, claims: res.claims };
}

function getZeroLeakagePortalPayload(store, share) {
  const allowedDomains = share.allowedDomains || [];
  const allowedDatasets = share.allowedDatasets || [];

  const scopedContracts = (store.state.contracts || []).filter((c) => {
    const domMatch = allowedDomains.length === 0 || allowedDomains.includes(c.domain);
    const dsMatch = allowedDatasets.length === 0 || allowedDatasets.includes(c.datasetKey);
    return domMatch && dsMatch;
  });

  const scopedKeys = new Set(scopedContracts.map((c) => c.datasetKey));

  // Zero-Leakage Projection: strictly exclude internalNotes, warehouseConnectionHint,
  // vault artifacts, webhook secrets, internalPostmortemNotes, and raw PII samples.
  const datasets = scopedContracts.map((c) => {
    const blast = computeBlastRadius(store, c.datasetKey);
    return {
      datasetKey: c.datasetKey,
      name: c.name,
      description: c.description,
      domain: c.domain,
      tier: c.tier,
      version: c.version,
      contractVersionSha256: c.contractVersionSha256,
      freshnessSlaMinutes: c.freshnessSlaMinutes,
      status: c.latestHealth?.status || 'UNKNOWN',
      healthScore: c.latestHealth?.healthScore ?? 100,
      lastLoadedAt: c.latestHealth?.lastLoadedAt || null,
      freshnessLagMinutes: c.latestHealth?.freshnessLagMinutes ?? null,
      rowCount: c.latestHealth?.rowCount ?? null,
      psiScore: c.latestHealth?.psiScore ?? null,
      downstreamAffectedCount: blast.affectedCount,
      columns: c.columns.map((col) => ({
        name: col.name,
        type: col.type,
        nullable: col.nullable,
        piiMasked: col.pii !== 'none' ? col.masked : null,
      })),
    };
  });

  const incidents = (store.state.incidents || [])
    .filter((i) => scopedKeys.has(i.datasetKey))
    .slice(0, 20)
    .map((i) => ({
      id: i.id,
      datasetKey: i.datasetKey,
      severity: i.severity,
      category: i.category,
      title: i.title,
      status: i.status,
      openedAt: i.openedAt,
      resolvedAt: i.resolvedAt,
    }));

  const certificates = (store.state.certificates || [])
    .filter((cert) => {
      if (cert.certType === 'DFPS1' || cert.certType === 'DFSL1') return true;
      return scopedKeys.has(cert.payload?.datasetKey);
    })
    .slice(0, 10);

  return {
    portalSlug: share.slug,
    consumerName: share.consumerName,
    workspaceName: store.state.workspace.name,
    workspaceFrozen: Boolean(store.state.workspace.frozen),
    datasetCount: datasets.length,
    healthyCount: datasets.filter((d) => d.status === 'PASS' || d.status === 'UNKNOWN').length,
    failingCount: datasets.filter((d) => d.status === 'FAIL').length,
    datasets,
    incidents,
    certificates,
    generatedAt: new Date().toISOString(),
  };
}

function revokePortalTokens(store, slug, actor = 'admin') {
  const share = (store.state.portalShares || []).find((p) => p.slug === slug);
  if (!share) {
    const err = new Error('Portal share not found');
    err.statusCode = 404;
    err.code = 'PORTAL_NOT_FOUND';
    throw err;
  }
  share.active = false;
  for (const jti of share.issuedJtis || []) {
    if (!store.state.revokedJtis.includes(jti)) {
      store.state.revokedJtis.push(jti);
    }
  }
  store.appendAudit({
    action: 'portal.share_revoked',
    actor: actorLabel(actor),
    resourceType: 'portal_share',
    resourceId: share.slug,
    details: { revokedJtiCount: (share.issuedJtis || []).length },
  });
  store.save();
  return { slug: share.slug, active: false, revokedJtiCount: (share.issuedJtis || []).length };
}

module.exports = {
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  createPortalShare,
  authenticatePortalShare,
  verifyPortalAccess,
  getZeroLeakagePortalPayload,
  revokePortalTokens,
};
