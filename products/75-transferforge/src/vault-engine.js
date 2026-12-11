'use strict';

const crypto = require('node:crypto');
const { appendAudit, sha256Hex, actorLabel } = require('./security');

function ensureVaultState(state) {
  if (!state.vault) {
    state.vault = {
      activeKekId: 'kek_v1',
      keks: {
        kek_v1: {
          id: 'kek_v1',
          keyHex: crypto.randomBytes(32).toString('hex'),
          createdAt: new Date().toISOString(),
          status: 'active',
        },
      },
      entityDeks: {},
      artifacts: [],
    };
  }
  return state.vault;
}

function wrapDek(dekBuf, kekHex, entityId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(Buffer.from(`tp_dek|${entityId}`, 'utf8'));
  const enc = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    ciphertextHex: enc.toString('hex'),
    tagHex: tag.toString('hex'),
  };
}

function unwrapDek(wrapped, kekHex, entityId) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(kekHex, 'hex'),
    Buffer.from(wrapped.ivHex, 'hex')
  );
  decipher.setAAD(Buffer.from(`tp_dek|${entityId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(wrapped.ciphertextHex, 'hex')), decipher.final()]);
}

function getOrCreateEntityDek(state, entityId) {
  const vault = ensureVaultState(state);
  const existing = vault.entityDeks[entityId];
  if (existing) {
    const kek = vault.keks[existing.kekId];
    if (!kek) {
      const err = new Error(`KEK missing for entity DEK: ${existing.kekId}`);
      err.status = 500;
      err.code = 'VAULT_KEK_MISSING';
      throw err;
    }
    return unwrapDek(existing.wrapped, kek.keyHex, entityId);
  }
  const dek = crypto.randomBytes(32);
  const activeKek = vault.keks[vault.activeKekId];
  vault.entityDeks[entityId] = {
    kekId: activeKek.id,
    wrapped: wrapDek(dek, activeKek.keyHex, entityId),
    createdAt: new Date().toISOString(),
  };
  return dek;
}

function buildAad(entityId, agreementId, artifactId, version) {
  return Buffer.from(`${entityId}|${agreementId || 'general'}|${artifactId}|v${version}`, 'utf8');
}

function sanitizeArtifactMeta(artifact) {
  return {
    id: artifact.id,
    entityId: artifact.entityId,
    agreementId: artifact.agreementId,
    period: artifact.period,
    version: artifact.version,
    category: artifact.category,
    filename: artifact.filename,
    mimeType: artifact.mimeType,
    plaintextSha256: artifact.plaintextSha256,
    sizeBytes: artifact.sizeBytes,
    alg: artifact.alg,
    legalHold: artifact.legalHold,
    legalHoldUntil: artifact.legalHoldUntil,
    shredded: artifact.shredded,
    shreddedAt: artifact.shreddedAt,
    uploadedBy: artifact.uploadedBy,
    createdAt: artifact.createdAt,
  };
}

function storeVaultArtifact(state, input, actor = 'system') {
  const vault = ensureVaultState(state);
  const entityId = String(input.entityId || '').trim();
  if (!entityId) {
    const err = new Error('entityId is required for intercompany transfer pricing vault artifact');
    err.status = 400;
    err.code = 'MISSING_ENTITY_ID';
    throw err;
  }
  const content = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || '');
  if (content.length === 0) {
    const err = new Error('Artifact content cannot be empty');
    err.status = 400;
    err.code = 'EMPTY_ARTIFACT_CONTENT';
    throw err;
  }

  const id = input.id || `tpdoc_${crypto.randomBytes(5).toString('hex')}`;
  const agreementId = String(input.agreementId || 'general').trim();
  const version = 1;
  const dek = getOrCreateEntityDek(state, entityId);
  const iv = crypto.randomBytes(12);
  const aad = buildAad(entityId, agreementId, id, version);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(aad);
  const enc = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  // OECD BEPS / IRS §482 / VN Decree 132 statutory tax-audit retention: 10 years
  const retentionYears = Number(input.retentionYears || 10);
  const legalHoldUntil = input.legalHold
    ? input.legalHoldUntil || new Date(Date.now() + retentionYears * 365 * 86400 * 1000).toISOString()
    : null;

  const artifact = {
    id,
    entityId,
    agreementId,
    period: input.period || null,
    version,
    category: String(input.category || 'INTERCOMPANY_AGREEMENT').toUpperCase(),
    filename: String(input.filename || 'intercompany-agreement.txt').trim(),
    mimeType: String(input.mimeType || 'text/plain').trim(),
    plaintextSha256: sha256Hex(content),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    alg: 'AES-256-GCM',
    ivHex: iv.toString('hex'),
    ciphertextHex: enc.toString('hex'),
    tagHex: tag.toString('hex'),
    legalHold: Boolean(input.legalHold),
    legalHoldUntil,
    shredded: false,
    shreddedAt: null,
    uploadedBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  vault.artifacts.push(artifact);
  appendAudit(state, {
    action: 'vault.artifact_stored',
    actor,
    entityId,
    targetId: artifact.id,
    details: {
      agreementId,
      period: artifact.period,
      category: artifact.category,
      filename: artifact.filename,
      plaintextSha256: artifact.plaintextSha256,
      legalHold: artifact.legalHold,
    },
  });
  return sanitizeArtifactMeta(artifact);
}

function listVaultArtifacts(state, filter = {}) {
  const vault = ensureVaultState(state);
  return vault.artifacts
    .filter((a) => {
      if (filter.entityId && a.entityId !== filter.entityId) return false;
      if (Array.isArray(filter.entityIds) && filter.entityIds.length > 0 && !filter.entityIds.includes(a.entityId)) return false;
      if (filter.agreementId && a.agreementId !== filter.agreementId) return false;
      return true;
    })
    .map(sanitizeArtifactMeta);
}

function decryptVaultArtifact(state, artifactId, actor = 'system', reason = '') {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Vault artifact has been irreversibly crypto-shredded');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  const dek = getOrCreateEntityDek(state, artifact.entityId);
  const aad = buildAad(artifact.entityId, artifact.agreementId, artifact.id, artifact.version);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(artifact.ivHex, 'hex'));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(artifact.tagHex, 'hex'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(artifact.ciphertextHex, 'hex')),
      decipher.final(),
    ]).toString('utf8');
    if (sha256Hex(plain) !== artifact.plaintextSha256) {
      throw new Error('Digest mismatch');
    }
    appendAudit(state, {
      action: 'vault.artifact_decrypted',
      actor,
      entityId: artifact.entityId,
      targetId: artifact.id,
      details: { filename: artifact.filename, agreementId: artifact.agreementId, reason: String(reason || 'tax_audit_review') },
    });
    return {
      ...sanitizeArtifactMeta(artifact),
      content: plain,
    };
  } catch {
    const err = new Error('Vault ciphertext or AAD integrity verification failed');
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
}

function setLegalHold(state, artifactId, legalHold, actor = 'system', reason = '') {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Cannot alter legal hold on shredded artifact');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  artifact.legalHold = Boolean(legalHold);
  artifact.legalHoldUntil = artifact.legalHold
    ? new Date(Date.now() + 10 * 365 * 86400 * 1000).toISOString()
    : null;
  appendAudit(state, {
    action: 'vault.legal_hold_updated',
    actor,
    entityId: artifact.entityId,
    targetId: artifact.id,
    details: { legalHold: artifact.legalHold, reason: String(reason || '') },
  });
  return sanitizeArtifactMeta(artifact);
}

function shredVaultArtifact(state, artifactId, actor = 'system', reason = '') {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.legalHold) {
    const err = new Error('Cannot shred artifact while 10-year OECD/statutory tax legal hold is active');
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Artifact is already shredded');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  artifact.ciphertextHex = '';
  artifact.ivHex = '';
  artifact.tagHex = '';
  artifact.shredded = true;
  artifact.shreddedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'vault.artifact_shredded',
    actor,
    entityId: artifact.entityId,
    targetId: artifact.id,
    details: { filename: artifact.filename, reason: String(reason || '') },
  });
  return sanitizeArtifactMeta(artifact);
}

function rotateVaultKek(state, actor = 'system') {
  const vault = ensureVaultState(state);
  const prevKekId = vault.activeKekId;
  const nextNum = Object.keys(vault.keks).length + 1;
  const nextKekId = `kek_v${nextNum}`;
  const nextKeyHex = crypto.randomBytes(32).toString('hex');

  if (vault.keks[prevKekId]) {
    vault.keks[prevKekId].status = 'retired';
    vault.keks[prevKekId].retiredAt = new Date().toISOString();
  }
  vault.keks[nextKekId] = {
    id: nextKekId,
    keyHex: nextKeyHex,
    createdAt: new Date().toISOString(),
    status: 'active',
  };
  vault.activeKekId = nextKekId;

  let rewrappedCount = 0;
  for (const [entityId, rec] of Object.entries(vault.entityDeks)) {
    const oldKek = vault.keks[rec.kekId];
    const dek = unwrapDek(rec.wrapped, oldKek.keyHex, entityId);
    rec.wrapped = wrapDek(dek, nextKeyHex, entityId);
    rec.kekId = nextKekId;
    rec.rotatedAt = new Date().toISOString();
    rewrappedCount++;
  }

  appendAudit(state, {
    action: 'vault.kek_rotated',
    actor,
    targetId: nextKekId,
    details: { previousKekId: prevKekId, activeKekId: nextKekId, rewrappedDeks: rewrappedCount },
  });

  return {
    previousKekId: prevKekId,
    activeKekId: nextKekId,
    rewrappedDeks: rewrappedCount,
  };
}

module.exports = {
  ensureVaultState,
  storeVaultArtifact,
  listVaultArtifacts,
  decryptVaultArtifact,
  setLegalHold,
  shredVaultArtifact,
  rotateVaultKek,
};
