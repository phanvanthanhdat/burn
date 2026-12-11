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
      partnerDeks: {},
      artifacts: [],
    };
  }
  return state.vault;
}

function wrapDek(dekBuf, kekHex, partnerId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(Buffer.from(`rf_dek|${partnerId}`, 'utf8'));
  const enc = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    ciphertextHex: enc.toString('hex'),
    tagHex: tag.toString('hex'),
  };
}

function unwrapDek(wrapped, kekHex, partnerId) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(kekHex, 'hex'),
    Buffer.from(wrapped.ivHex, 'hex')
  );
  decipher.setAAD(Buffer.from(`rf_dek|${partnerId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(wrapped.ciphertextHex, 'hex')), decipher.final()]);
}

function getOrCreatePartnerDek(state, partnerId) {
  const vault = ensureVaultState(state);
  const existing = vault.partnerDeks[partnerId];
  if (existing) {
    const kek = vault.keks[existing.kekId];
    if (!kek) {
      const err = new Error(`KEK missing for partner DEK: ${existing.kekId}`);
      err.status = 500;
      err.code = 'VAULT_KEK_MISSING';
      throw err;
    }
    return unwrapDek(existing.wrapped, kek.keyHex, partnerId);
  }
  const dek = crypto.randomBytes(32);
  const activeKek = vault.keks[vault.activeKekId];
  vault.partnerDeks[partnerId] = {
    kekId: activeKek.id,
    wrapped: wrapDek(dek, activeKek.keyHex, partnerId),
    createdAt: new Date().toISOString(),
  };
  return dek;
}

function buildAad(partnerId, referenceId, artifactId, version) {
  return Buffer.from(`${partnerId}|${referenceId || 'general'}|${artifactId}|v${version}`, 'utf8');
}

function sanitizeArtifactMeta(artifact) {
  return {
    id: artifact.id,
    partnerId: artifact.partnerId,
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
  const partnerId = String(input.partnerId || '').trim();
  if (!partnerId) {
    const err = new Error('partnerId is required for rebate contract/PoP vault artifact');
    err.status = 400;
    err.code = 'MISSING_PARTNER_ID';
    throw err;
  }
  const content = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || '');
  if (content.length === 0) {
    const err = new Error('Vault artifact content cannot be empty');
    err.status = 400;
    err.code = 'EMPTY_ARTIFACT_CONTENT';
    throw err;
  }

  const id = input.id || `rbdoc_${crypto.randomBytes(5).toString('hex')}`;
  const referenceId = String(input.referenceId || 'general').trim();
  const version = 1;
  const dek = getOrCreatePartnerDek(state, partnerId);
  const iv = crypto.randomBytes(12);
  const aad = buildAad(partnerId, referenceId, id, version);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(aad);
  const enc = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  // IRS / SOX 7-year commercial rebate & variable-consideration recordkeeping
  const retentionYears = Number(input.retentionYears || 7);
  const legalHoldUntil = input.legalHold
    ? input.legalHoldUntil || new Date(Date.now() + retentionYears * 365 * 86400 * 1000).toISOString()
    : null;

  const artifact = {
    id,
    partnerId,
    referenceId,
    version,
    category: String(input.category || 'REBATE_CONTRACT').toUpperCase(),
    filename: String(input.filename || 'rebate-evidence.txt').trim(),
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
    partnerId,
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

function decryptVaultArtifact(state, artifactId, actor = 'system') {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Vault artifact has been cryptographically shredded');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  const dek = getOrCreatePartnerDek(state, artifact.partnerId);
  const aad = buildAad(artifact.partnerId, artifact.referenceId, artifact.id, artifact.version);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(artifact.ivHex, 'hex'));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(artifact.tagHex, 'hex'));
    const dec = Buffer.concat([
      decipher.update(Buffer.from(artifact.ciphertextHex, 'hex')),
      decipher.final(),
    ]).toString('utf8');
    if (sha256Hex(dec) !== artifact.plaintextSha256) {
      throw new Error('Plaintext digest mismatch');
    }
    appendAudit(state, {
      action: 'vault.record_decrypted',
      actor,
      partnerId: artifact.partnerId,
      targetId: artifact.id,
      details: { filename: artifact.filename },
    });
    return {
      ...sanitizeArtifactMeta(artifact),
      content: dec,
    };
  } catch (err) {
    const tamperErr = new Error(`Vault integrity check failed (AES-256-GCM AAD tamper detected): ${err.message}`);
    tamperErr.status = 422;
    tamperErr.code = 'VAULT_TAMPER_DETECTED';
    throw tamperErr;
  }
}

function rotateVaultKek(state, actor = 'system') {
  const vault = ensureVaultState(state);
  const oldKekId = vault.activeKekId;
  const oldKek = vault.keks[oldKekId];
  const nextNum = Object.keys(vault.keks).length + 1;
  const newKekId = `kek_v${nextNum}`;
  const newKekHex = crypto.randomBytes(32).toString('hex');

  vault.keks[newKekId] = {
    id: newKekId,
    keyHex: newKekHex,
    createdAt: new Date().toISOString(),
    status: 'active',
  };
  if (oldKek) {
    oldKek.status = 'rotated';
    oldKek.rotatedAt = new Date().toISOString();
  }
  vault.activeKekId = newKekId;

  let rewrapped = 0;
  for (const [partnerId, entry] of Object.entries(vault.partnerDeks)) {
    const srcKek = vault.keks[entry.kekId];
    if (!srcKek) continue;
    const rawDek = unwrapDek(entry.wrapped, srcKek.keyHex, partnerId);
    entry.wrapped = wrapDek(rawDek, newKekHex, partnerId);
    entry.kekId = newKekId;
    entry.rewrappedAt = new Date().toISOString();
    rewrapped += 1;
  }

  appendAudit(state, {
    action: 'vault.kek_rotated',
    actor,
    targetId: newKekId,
    details: { previousKekId: oldKekId, activeKekId: newKekId, rewrappedDeks: rewrapped },
  });
  return {
    previousKekId: oldKekId,
    activeKekId: newKekId,
    rewrappedDeks: rewrapped,
    totalKeks: Object.keys(vault.keks).length,
  };
}

function setArtifactLegalHold(state, artifactId, enabled, actor = 'system', retentionYears = 7) {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  artifact.legalHold = Boolean(enabled);
  artifact.legalHoldUntil = artifact.legalHold
    ? new Date(Date.now() + Number(retentionYears) * 365 * 86400 * 1000).toISOString()
    : null;
  appendAudit(state, {
    action: 'vault.legal_hold_updated',
    actor,
    partnerId: artifact.partnerId,
    targetId: artifact.id,
    details: { legalHold: artifact.legalHold, legalHoldUntil: artifact.legalHoldUntil },
  });
  return sanitizeArtifactMeta(artifact);
}

function shredVaultArtifact(state, artifactId, actor = 'system') {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.legalHold) {
    const err = new Error(
      `Cannot shred artifact ${artifactId}: active IRS/SOX 7-year statutory legal hold until ${artifact.legalHoldUntil || 'indefinite'}`
    );
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  artifact.shredded = true;
  artifact.shreddedAt = new Date().toISOString();
  artifact.ciphertextHex = '';
  artifact.ivHex = '';
  artifact.tagHex = '';
  appendAudit(state, {
    action: 'vault.record_shredded',
    actor,
    partnerId: artifact.partnerId,
    targetId: artifact.id,
    details: { shreddedAt: artifact.shreddedAt },
  });
  return sanitizeArtifactMeta(artifact);
}

function listVaultArtifacts(state, filter = {}) {
  const vault = ensureVaultState(state);
  return vault.artifacts
    .filter((a) => {
      if (filter.partnerId && a.partnerId !== filter.partnerId) return false;
      if (filter.category && a.category !== String(filter.category).toUpperCase()) return false;
      if (Array.isArray(filter.allowedPartnerIds) && !filter.allowedPartnerIds.includes(a.partnerId)) return false;
      return true;
    })
    .map(sanitizeArtifactMeta);
}

module.exports = {
  ensureVaultState,
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  setArtifactLegalHold,
  shredVaultArtifact,
  listVaultArtifacts,
};
