'use strict';

const crypto = require('crypto');
const { randomId, sha256Hex, actorLabel } = require('./security');

const VALID_DOC_TYPES = new Set([
  'safe_agreement',
  'convertible_note',
  'valuation_409a',
  'election_83b',
  'stock_purchase_agreement',
  'option_grant_notice',
  'board_consent',
  'charter_amendment',
]);

function getKeyBuffer(store, version) {
  const hex = store.state.vaultKeys && store.state.vaultKeys.keys && store.state.vaultKeys.keys[version];
  if (!hex) {
    const err = new Error(`Vault KEK version not found: ${version}`);
    err.statusCode = 500;
    err.code = 'VAULT_KEK_MISSING';
    throw err;
  }
  return Buffer.from(hex, 'hex');
}

function buildAad(artifactId, docType, stakeholderId) {
  return Buffer.from(`capforge:vault:${artifactId}:${docType}:${stakeholderId || 'company'}`, 'utf8');
}

function encryptContent(plaintextStr, kekBuf, aadBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
  cipher.setAAD(aadBuf);
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintextStr, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    authTag: tag.toString('base64'),
    ciphertext: ct.toString('base64'),
  };
}

function decryptContent(enc, kekBuf, aadBuf) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, Buffer.from(enc.iv, 'base64'));
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(Buffer.from(enc.authTag, 'base64'));
  const pt = Buffer.concat([
    decipher.update(Buffer.from(enc.ciphertext, 'base64')),
    decipher.final(),
  ]);
  return pt.toString('utf8');
}

function storeVaultArtifact(store, {
  title,
  docType = 'safe_agreement',
  stakeholderId = null,
  content,
  legalHold = false,
  actor = 'system',
}) {
  if (!title || String(title).trim().length < 2) {
    const err = new Error('Artifact title is required');
    err.statusCode = 400;
    err.code = 'INVALID_VAULT_TITLE';
    throw err;
  }
  if (!VALID_DOC_TYPES.has(docType)) {
    const err = new Error(`Unsupported docType: ${docType}`);
    err.statusCode = 400;
    err.code = 'INVALID_DOC_TYPE';
    throw err;
  }
  const plainStr = typeof content === 'string' ? content : JSON.stringify(content ?? {});
  if (!plainStr) {
    const err = new Error('Artifact content is required');
    err.statusCode = 400;
    err.code = 'EMPTY_VAULT_CONTENT';
    throw err;
  }
  if (stakeholderId) {
    const sh = store.state.stakeholders.find((s) => s.id === stakeholderId);
    if (!sh) {
      const err = new Error('Stakeholder not found for vault artifact');
      err.statusCode = 404;
      err.code = 'STAKEHOLDER_NOT_FOUND';
      throw err;
    }
  }

  const id = randomId('vlt', 6);
  const kekVersion = store.state.vaultKeys.activeVersion;
  const kekBuf = getKeyBuffer(store, kekVersion);
  const aadBuf = buildAad(id, docType, stakeholderId);
  const encrypted = encryptContent(plainStr, kekBuf, aadBuf);

  const artifact = {
    id,
    title: String(title).trim(),
    docType,
    stakeholderId: stakeholderId || null,
    kekVersion,
    alg: 'AES-256-GCM',
    contentSha256: sha256Hex(plainStr),
    byteLength: Buffer.byteLength(plainStr, 'utf8'),
    legalHold: Boolean(legalHold),
    shredded: false,
    shreddedAt: null,
    shredReason: null,
    iv: encrypted.iv,
    authTag: encrypted.authTag,
    ciphertext: encrypted.ciphertext,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
    lastDecryptedAt: null,
    decryptCount: 0,
  };

  store.state.vaultArtifacts.push(artifact);
  store.appendAudit({
    action: 'vault.artifact_stored',
    actor,
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { docType, stakeholderId: artifact.stakeholderId, kekVersion, contentSha256: artifact.contentSha256 },
  });
  store.save();
  return summarizeArtifact(artifact);
}

function summarizeArtifact(a) {
  return {
    id: a.id,
    title: a.title,
    docType: a.docType,
    stakeholderId: a.stakeholderId,
    kekVersion: a.kekVersion,
    alg: a.alg,
    contentSha256: a.contentSha256,
    byteLength: a.byteLength,
    legalHold: a.legalHold,
    shredded: a.shredded,
    shreddedAt: a.shreddedAt,
    shredReason: a.shredReason,
    createdAt: a.createdAt,
    createdBy: a.createdBy,
    lastDecryptedAt: a.lastDecryptedAt,
    decryptCount: a.decryptCount,
  };
}

function decryptVaultArtifact(store, artifactId, { reason = '', actor = 'system' } = {}) {
  const artifact = store.state.vaultArtifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error('Vault artifact not found');
    err.statusCode = 404;
    err.code = 'VAULT_ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Vault artifact has been crypto-shredded and is permanently unrecoverable');
    err.statusCode = 410;
    err.code = 'VAULT_ARTIFACT_SHREDDED';
    throw err;
  }
  if (!reason || String(reason).trim().length < 3) {
    const err = new Error('Decrypt justification reason (>= 3 chars) is required');
    err.statusCode = 400;
    err.code = 'DECRYPT_REASON_REQUIRED';
    throw err;
  }

  const kekBuf = getKeyBuffer(store, artifact.kekVersion);
  const aadBuf = buildAad(artifact.id, artifact.docType, artifact.stakeholderId);
  let plaintext;
  try {
    plaintext = decryptContent(artifact, kekBuf, aadBuf);
  } catch (_) {
    const err = new Error('AES-256-GCM authentication failed — ciphertext or AAD tampered');
    err.statusCode = 409;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }

  artifact.lastDecryptedAt = new Date().toISOString();
  artifact.decryptCount = (artifact.decryptCount || 0) + 1;
  store.appendAudit({
    action: 'vault.artifact_decrypted',
    actor,
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { reason: String(reason).trim(), kekVersion: artifact.kekVersion },
  });
  store.save();

  return {
    artifact: summarizeArtifact(artifact),
    plaintext,
    verifiedSha256: sha256Hex(plaintext) === artifact.contentSha256,
  };
}

function rotateVaultKey(store, actor = 'system') {
  const existingKeys = Object.keys(store.state.vaultKeys.keys || {});
  const nextNum = existingKeys.length + 1;
  const nextVersion = `kek-v${nextNum}`;
  const nextHex = crypto.randomBytes(32).toString('hex');
  const nextBuf = Buffer.from(nextHex, 'hex');
  const prevVersion = store.state.vaultKeys.activeVersion;

  let rewrappedCount = 0;
  for (const artifact of store.state.vaultArtifacts) {
    if (artifact.shredded) continue;
    const oldBuf = getKeyBuffer(store, artifact.kekVersion);
    const aadBuf = buildAad(artifact.id, artifact.docType, artifact.stakeholderId);
    const plaintext = decryptContent(artifact, oldBuf, aadBuf);
    const reEnc = encryptContent(plaintext, nextBuf, aadBuf);
    artifact.iv = reEnc.iv;
    artifact.authTag = reEnc.authTag;
    artifact.ciphertext = reEnc.ciphertext;
    artifact.kekVersion = nextVersion;
    rewrappedCount += 1;
  }

  store.state.vaultKeys.keys[nextVersion] = nextHex;
  store.state.vaultKeys.activeVersion = nextVersion;
  store.appendAudit({
    action: 'vault.kek_rotated',
    actor,
    resourceType: 'vault_kek',
    resourceId: nextVersion,
    details: { previousVersion: prevVersion, activeVersion: nextVersion, rewrappedCount },
  });
  store.save();
  return {
    previousVersion: prevVersion,
    activeVersion: nextVersion,
    rewrappedCount,
  };
}

function shredVaultArtifact(store, artifactId, { reason = 'Statutory retention expiry', actor = 'system' } = {}) {
  const artifact = store.state.vaultArtifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error('Vault artifact not found');
    err.statusCode = 404;
    err.code = 'VAULT_ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Vault artifact is already shredded');
    err.statusCode = 409;
    err.code = 'ALREADY_SHREDDED';
    throw err;
  }
  const stakeholder = artifact.stakeholderId
    ? store.state.stakeholders.find((s) => s.id === artifact.stakeholderId)
    : null;
  if (artifact.legalHold || (stakeholder && stakeholder.legalHold)) {
    const err = new Error('Cannot shred artifact while legal hold is active');
    err.statusCode = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }

  artifact.shredded = true;
  artifact.shreddedAt = new Date().toISOString();
  artifact.shredReason = String(reason || 'Retention purge').trim();
  artifact.iv = null;
  artifact.authTag = null;
  artifact.ciphertext = null;

  store.appendAudit({
    action: 'vault.artifact_shredded',
    actor,
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { reason: artifact.shredReason },
  });
  store.save();
  return summarizeArtifact(artifact);
}

module.exports = {
  VALID_DOC_TYPES,
  storeVaultArtifact,
  summarizeArtifact,
  decryptVaultArtifact,
  rotateVaultKey,
  shredVaultArtifact,
};
