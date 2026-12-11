'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, actorLabel, appendAudit } = require('./security');

function ensureVaultState(state) {
  if (!state.vault) {
    const kekId = randomId('kek', 4);
    state.vault = {
      activeKekId: kekId,
      keks: {
        [kekId]: {
          kekId,
          keyHex: crypto.randomBytes(32).toString('hex'),
          createdAt: new Date().toISOString(),
          status: 'active',
        },
      },
      artifacts: [],
    };
  }
  return state.vault;
}

function getKekBuffer(vault, kekId) {
  const rec = vault.keks[kekId];
  if (!rec) {
    const err = new Error(`KEK not found: ${kekId}`);
    err.status = 500;
    err.code = 'KEK_NOT_FOUND';
    throw err;
  }
  return Buffer.from(rec.keyHex, 'hex');
}

function buildAad(artifactId, category, accountId) {
  return Buffer.from(`sanctionforge:vault:v1:${artifactId}:${category}:${accountId || 'global'}`, 'utf8');
}

function wrapDek(kekBuf, dekBuf, aadBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
  cipher.setAAD(aadBuf);
  const encrypted = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    ciphertextHex: encrypted.toString('hex'),
    tagHex: tag.toString('hex'),
  };
}

function unwrapDek(kekBuf, wrapped, aadBuf) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, Buffer.from(wrapped.ivHex, 'hex'));
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(Buffer.from(wrapped.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(wrapped.ciphertextHex, 'hex')), decipher.final()]);
}

function storeArtifact(state, input, actor) {
  const vault = ensureVaultState(state);
  const title = String(input.title || '').trim();
  const category = String(input.category || 'kyc_ubo_dossier').trim();
  const accountId = input.accountId ? String(input.accountId).trim() : null;
  const content = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || '');
  if (!title || !content) {
    const err = new Error('Vault artifact requires title and content.');
    err.status = 400;
    err.code = 'VAULT_INVALID_INPUT';
    throw err;
  }

  const id = randomId('vlt', 6);
  const kekId = vault.activeKekId;
  const kekBuf = getKekBuffer(vault, kekId);
  const dekBuf = crypto.randomBytes(32);
  const aadBuf = buildAad(id, category, accountId);

  const dataIv = crypto.randomBytes(12);
  const dataCipher = crypto.createCipheriv('aes-256-gcm', dekBuf, dataIv);
  dataCipher.setAAD(aadBuf);
  const plaintextBuf = Buffer.from(content, 'utf8');
  const encryptedContent = Buffer.concat([dataCipher.update(plaintextBuf), dataCipher.final()]);
  const dataTag = dataCipher.getAuthTag();

  const wrappedDek = wrapDek(kekBuf, dekBuf, aadBuf);
  const retentionYears = Number(input.retentionYears) > 0 ? Number(input.retentionYears) : 5;
  const createdAt = new Date().toISOString();
  const retentionUntil = new Date(Date.now() + retentionYears * 365 * 86400 * 1000).toISOString();

  const artifact = {
    id,
    title,
    category,
    accountId,
    plaintextSha256: sha256Hex(plaintextBuf),
    byteLength: plaintextBuf.length,
    kekId,
    wrappedDek,
    dataIvHex: dataIv.toString('hex'),
    dataCiphertextHex: encryptedContent.toString('hex'),
    dataTagHex: dataTag.toString('hex'),
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold ? String(input.legalHoldReason || 'OFAC 31 C.F.R. §501.601 5-Year Recordkeeping') : null,
    retentionUntil,
    shredded: false,
    shreddedAt: null,
    createdAt,
    createdBy: actorLabel(actor),
    accessCount: 0,
  };

  vault.artifacts.push(artifact);
  appendAudit(state, {
    actor,
    action: 'VAULT_ARTIFACT_STORED',
    resourceType: 'vault_artifact',
    resourceId: id,
    details: { title, category, accountId, kekId, legalHold: artifact.legalHold, byteLength: artifact.byteLength },
  });

  return sanitizeArtifactMeta(artifact);
}

function sanitizeArtifactMeta(a) {
  return {
    id: a.id,
    title: a.title,
    category: a.category,
    accountId: a.accountId,
    plaintextSha256: a.plaintextSha256,
    byteLength: a.byteLength,
    kekId: a.kekId,
    legalHold: a.legalHold,
    legalHoldReason: a.legalHoldReason,
    retentionUntil: a.retentionUntil,
    shredded: a.shredded,
    shreddedAt: a.shreddedAt,
    createdAt: a.createdAt,
    createdBy: a.createdBy,
    accessCount: a.accessCount,
  };
}

function decryptArtifact(state, artifactId, reason, actor) {
  const vault = ensureVaultState(state);
  const cleanReason = String(reason || '').trim();
  if (cleanReason.length < 8) {
    const err = new Error('Decrypting KYC/OFAC vault artifacts requires an audit reason (min 8 chars).');
    err.status = 400;
    err.code = 'DECRYPT_REASON_REQUIRED';
    throw err;
  }
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Vault artifact has been cryptographically shredded.');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }

  try {
    const kekBuf = getKekBuffer(vault, artifact.kekId);
    const aadBuf = buildAad(artifact.id, artifact.category, artifact.accountId);
    const dekBuf = unwrapDek(kekBuf, artifact.wrappedDek, aadBuf);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dekBuf, Buffer.from(artifact.dataIvHex, 'hex'));
    decipher.setAAD(aadBuf);
    decipher.setAuthTag(Buffer.from(artifact.dataTagHex, 'hex'));
    const plainBuf = Buffer.concat([
      decipher.update(Buffer.from(artifact.dataCiphertextHex, 'hex')),
      decipher.final(),
    ]);
    const content = plainBuf.toString('utf8');
    artifact.accessCount += 1;
    appendAudit(state, {
      actor,
      action: 'VAULT_ARTIFACT_DECRYPTED',
      resourceType: 'vault_artifact',
      resourceId: artifact.id,
      details: { reason: cleanReason, kekId: artifact.kekId, accessCount: artifact.accessCount },
    });
    return {
      ...sanitizeArtifactMeta(artifact),
      content,
    };
  } catch (err) {
    appendAudit(state, {
      actor,
      action: 'VAULT_TAMPER_DETECTED',
      resourceType: 'vault_artifact',
      resourceId: artifact.id,
      details: { error: err.message },
    });
    const tamperErr = new Error('Vault ciphertext or AAD integrity check failed (tamper detected).');
    tamperErr.status = 422;
    tamperErr.code = 'VAULT_TAMPER_DETECTED';
    throw tamperErr;
  }
}

function rotateKek(state, actor) {
  const vault = ensureVaultState(state);
  const newKekId = randomId('kek', 4);
  const newKekHex = crypto.randomBytes(32).toString('hex');
  const newKekBuf = Buffer.from(newKekHex, 'hex');

  for (const rec of Object.values(vault.keks)) {
    if (rec.status === 'active') rec.status = 'retired';
  }
  vault.keks[newKekId] = {
    kekId: newKekId,
    keyHex: newKekHex,
    createdAt: new Date().toISOString(),
    status: 'active',
  };
  vault.activeKekId = newKekId;

  let rewrapped = 0;
  for (const artifact of vault.artifacts) {
    if (artifact.shredded) continue;
    const oldKekBuf = getKekBuffer(vault, artifact.kekId);
    const aadBuf = buildAad(artifact.id, artifact.category, artifact.accountId);
    const dekBuf = unwrapDek(oldKekBuf, artifact.wrappedDek, aadBuf);
    artifact.wrappedDek = wrapDek(newKekBuf, dekBuf, aadBuf);
    artifact.kekId = newKekId;
    rewrapped += 1;
  }

  appendAudit(state, {
    actor,
    action: 'VAULT_KEK_ROTATED',
    resourceType: 'vault',
    resourceId: newKekId,
    details: { newKekId, rewrappedCount: rewrapped },
  });

  return { activeKekId: newKekId, rewrappedCount: rewrapped };
}

function setLegalHold(state, artifactId, enabled, reason, actor) {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Cannot alter legal hold on shredded artifact.');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  artifact.legalHold = Boolean(enabled);
  artifact.legalHoldReason = artifact.legalHold ? String(reason || 'OFAC/BIS Statutory Preservation Hold') : null;
  appendAudit(state, {
    actor,
    action: artifact.legalHold ? 'VAULT_LEGAL_HOLD_ENABLED' : 'VAULT_LEGAL_HOLD_RELEASED',
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { reason: artifact.legalHoldReason },
  });
  return sanitizeArtifactMeta(artifact);
}

function shredArtifact(state, artifactId, reason, actor) {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Artifact already shredded.');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  if (artifact.legalHold) {
    const err = new Error('Cannot shred artifact while OFAC/Regulatory Legal Hold is active.');
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  artifact.wrappedDek = null;
  artifact.dataCiphertextHex = '';
  artifact.dataIvHex = '';
  artifact.dataTagHex = '';
  artifact.shredded = true;
  artifact.shreddedAt = new Date().toISOString();
  appendAudit(state, {
    actor,
    action: 'VAULT_ARTIFACT_SHREDDED',
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { reason: String(reason || 'GDPR / Retention Expiry') },
  });
  return sanitizeArtifactMeta(artifact);
}

function listArtifacts(state) {
  const vault = ensureVaultState(state);
  return vault.artifacts.map(sanitizeArtifactMeta);
}

module.exports = {
  ensureVaultState,
  storeArtifact,
  decryptArtifact,
  rotateKek,
  setLegalHold,
  shredArtifact,
  listArtifacts,
  sanitizeArtifactMeta,
};
