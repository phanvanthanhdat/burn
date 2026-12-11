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
      importerDeks: {},
      artifacts: [],
    };
  }
  return state.vault;
}

function wrapDek(dekBuf, kekHex, importerId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(Buffer.from(`tf_dek|${importerId}`, 'utf8'));
  const enc = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    ciphertextHex: enc.toString('hex'),
    tagHex: tag.toString('hex'),
  };
}

function unwrapDek(wrapped, kekHex, importerId) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(kekHex, 'hex'),
    Buffer.from(wrapped.ivHex, 'hex')
  );
  decipher.setAAD(Buffer.from(`tf_dek|${importerId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(wrapped.ciphertextHex, 'hex')), decipher.final()]);
}

function getOrCreateImporterDek(state, importerId) {
  const vault = ensureVaultState(state);
  const existing = vault.importerDeks[importerId];
  if (existing) {
    const kek = vault.keks[existing.kekId];
    if (!kek) {
      const err = new Error(`KEK missing for importer DEK: ${existing.kekId}`);
      err.status = 500;
      err.code = 'VAULT_KEK_MISSING';
      throw err;
    }
    return unwrapDek(existing.wrapped, kek.keyHex, importerId);
  }
  const dek = crypto.randomBytes(32);
  const activeKek = vault.keks[vault.activeKekId];
  vault.importerDeks[importerId] = {
    kekId: activeKek.id,
    wrapped: wrapDek(dek, activeKek.keyHex, importerId),
    createdAt: new Date().toISOString(),
  };
  return dek;
}

function buildAad(importerId, referenceId, artifactId, version) {
  return Buffer.from(`${importerId}|${referenceId || 'general'}|${artifactId}|v${version}`, 'utf8');
}

function sanitizeArtifactMeta(artifact) {
  return {
    id: artifact.id,
    importerId: artifact.importerId,
    referenceId: artifact.referenceId,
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
  const importerId = String(input.importerId || '').trim();
  if (!importerId) {
    const err = new Error('importerId is required for CBP 19 CFR §163 vault artifact');
    err.status = 400;
    err.code = 'MISSING_IMPORTER_ID';
    throw err;
  }
  const content = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || '');
  if (content.length === 0) {
    const err = new Error('Customs document content cannot be empty');
    err.status = 400;
    err.code = 'EMPTY_ARTIFACT_CONTENT';
    throw err;
  }

  const id = input.id || `cbpdoc_${crypto.randomBytes(5).toString('hex')}`;
  const referenceId = String(input.referenceId || 'general').trim();
  const version = 1;
  const dek = getOrCreateImporterDek(state, importerId);
  const iv = crypto.randomBytes(12);
  const aad = buildAad(importerId, referenceId, id, version);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(aad);
  const enc = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  // CBP 19 CFR §163.4 / EU UCC Art. 51 mandatory customs recordkeeping: 5 years
  const retentionYears = Number(input.retentionYears || 5);
  const legalHoldUntil = input.legalHold
    ? input.legalHoldUntil || new Date(Date.now() + retentionYears * 365 * 86400 * 1000).toISOString()
    : null;

  const artifact = {
    id,
    importerId,
    referenceId,
    version,
    category: String(input.category || 'COMMERCIAL_INVOICE').toUpperCase(),
    filename: String(input.filename || 'customs-record.txt').trim(),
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
    action: 'vault.record_stored',
    actor,
    importerId,
    targetId: artifact.id,
    details: {
      referenceId,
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
      if (filter.importerId && a.importerId !== filter.importerId) return false;
      if (Array.isArray(filter.importerIds) && filter.importerIds.length > 0 && !filter.importerIds.includes(a.importerId)) {
        return false;
      }
      if (filter.referenceId && a.referenceId !== filter.referenceId) return false;
      return true;
    })
    .map(sanitizeArtifactMeta);
}

function decryptVaultArtifact(state, artifactId, actor = 'system', reason = '') {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault record not found: ${artifactId}`);
    err.status = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Vault record has been irreversibly crypto-shredded');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  const dek = getOrCreateImporterDek(state, artifact.importerId);
  const aad = buildAad(artifact.importerId, artifact.referenceId, artifact.id, artifact.version);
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
      action: 'vault.record_decrypted',
      actor,
      importerId: artifact.importerId,
      targetId: artifact.id,
      details: { filename: artifact.filename, referenceId: artifact.referenceId, reason: String(reason || 'customs_audit_review') },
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
    const err = new Error(`Vault record not found: ${artifactId}`);
    err.status = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Cannot alter legal hold on shredded record');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  artifact.legalHold = Boolean(legalHold);
  artifact.legalHoldUntil = artifact.legalHold
    ? new Date(Date.now() + 5 * 365 * 86400 * 1000).toISOString()
    : null;
  appendAudit(state, {
    action: 'vault.legal_hold_updated',
    actor,
    importerId: artifact.importerId,
    targetId: artifact.id,
    details: { legalHold: artifact.legalHold, reason: String(reason || '') },
  });
  return sanitizeArtifactMeta(artifact);
}

function shredVaultArtifact(state, artifactId, actor = 'system', reason = '') {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault record not found: ${artifactId}`);
    err.status = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.legalHold) {
    const err = new Error('Cannot shred record while 5-year CBP 19 CFR §163.4 legal hold is active');
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Record is already shredded');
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
    action: 'vault.record_shredded',
    actor,
    importerId: artifact.importerId,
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
  for (const [importerId, rec] of Object.entries(vault.importerDeks)) {
    const oldKek = vault.keks[rec.kekId];
    const dek = unwrapDek(rec.wrapped, oldKek.keyHex, importerId);
    rec.wrapped = wrapDek(dek, nextKeyHex, importerId);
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
