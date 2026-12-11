'use strict';

const crypto = require('crypto');
const { randomId, sha256Hex, actorLabel } = require('./security');

function buildAad({ artifactId, tenantId, blueprintId, kind }) {
  return Buffer.from(
    `exportforge-vault-v1|${artifactId}|${tenantId || 'workspace'}|${blueprintId || 'general'}|${kind || 'export_payload'}`,
    'utf8'
  );
}

function encryptWithKek(plaintextBuf, kekHex, aadBuf) {
  const key = Buffer.from(kekHex, 'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aadBuf);
  const ciphertext = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

function decryptWithKek(enc, kekHex, aadBuf) {
  const key = Buffer.from(kekHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(enc.iv, 'base64'));
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(Buffer.from(enc.authTag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(enc.ciphertext, 'base64')), decipher.final()]);
}

function storeVaultArtifact(store, {
  title,
  kind = 'export_payload',
  tenantId = 'workspace',
  blueprintId = null,
  runId = null,
  contentType = 'application/octet-stream',
  content,
  actor = 'system',
}) {
  const artifactId = randomId('vlt', 6);
  const plaintextBuf = Buffer.isBuffer(content) ? content : Buffer.from(String(content ?? ''), 'utf8');
  const sha256 = sha256Hex(plaintextBuf);
  const kekVersion = store.state.vaultKeys.activeVersion;
  const kekHex = store.state.vaultKeys.keys[kekVersion];
  const aad = buildAad({ artifactId, tenantId, blueprintId, kind });
  const encrypted = encryptWithKek(plaintextBuf, kekHex, aad);

  const record = {
    id: artifactId,
    title: String(title || `Artifact ${artifactId}`),
    kind: String(kind),
    tenantId: String(tenantId || 'workspace'),
    blueprintId: blueprintId ? String(blueprintId) : null,
    runId: runId ? String(runId) : null,
    contentType: String(contentType),
    sizeBytes: plaintextBuf.length,
    plaintextSha256: sha256,
    kekVersion,
    iv: encrypted.iv,
    authTag: encrypted.authTag,
    ciphertext: encrypted.ciphertext,
    shredded: false,
    shreddedAt: null,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
    decryptCount: 0,
  };

  store.state.vaultArtifacts.push(record);
  store.appendAudit({
    action: 'vault.artifact_stored',
    actor,
    resourceType: 'vault_artifact',
    resourceId: artifactId,
    details: { kind: record.kind, tenantId: record.tenantId, sizeBytes: record.sizeBytes, kekVersion },
  });
  store.save();
  return summarizeArtifact(record);
}

function summarizeArtifact(a) {
  return {
    id: a.id,
    title: a.title,
    kind: a.kind,
    tenantId: a.tenantId,
    blueprintId: a.blueprintId,
    runId: a.runId,
    contentType: a.contentType,
    sizeBytes: a.sizeBytes,
    plaintextSha256: a.plaintextSha256,
    kekVersion: a.kekVersion,
    shredded: Boolean(a.shredded),
    shreddedAt: a.shreddedAt,
    createdAt: a.createdAt,
    createdBy: a.createdBy,
    decryptCount: a.decryptCount || 0,
  };
}

function decryptVaultArtifact(store, artifactId, { reason, actor = 'system', asBuffer = false } = {}) {
  const cleanReason = String(reason || '').trim();
  if (cleanReason.length < 5) {
    const err = new Error('Decrypt reason (>= 5 characters) is mandatory for audit compliance');
    err.statusCode = 400;
    err.code = 'DECRYPT_REASON_REQUIRED';
    throw err;
  }
  const record = store.state.vaultArtifacts.find((a) => a.id === artifactId);
  if (!record) {
    const err = new Error('Vault artifact not found');
    err.statusCode = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (record.shredded) {
    const err = new Error('Vault artifact has been cryptographically shredded');
    err.statusCode = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  const kekHex = store.state.vaultKeys.keys[record.kekVersion];
  if (!kekHex) {
    const err = new Error('KEK version unavailable');
    err.statusCode = 500;
    err.code = 'KEK_MISSING';
    throw err;
  }
  const aad = buildAad({
    artifactId: record.id,
    tenantId: record.tenantId,
    blueprintId: record.blueprintId,
    kind: record.kind,
  });
  let plainBuf;
  try {
    plainBuf = decryptWithKek(
      { iv: record.iv, authTag: record.authTag, ciphertext: record.ciphertext },
      kekHex,
      aad
    );
  } catch (_) {
    const err = new Error('AES-256-GCM AAD authentication failed — ciphertext or metadata was tampered');
    err.statusCode = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }

  record.decryptCount = (record.decryptCount || 0) + 1;
  store.appendAudit({
    action: 'vault.artifact_decrypted',
    actor,
    resourceType: 'vault_artifact',
    resourceId: record.id,
    details: { reason: cleanReason, tenantId: record.tenantId, decryptCount: record.decryptCount },
  });
  store.save();

  return {
    artifact: summarizeArtifact(record),
    contentBuffer: plainBuf,
    content: asBuffer ? plainBuf : plainBuf.toString('utf8'),
  };
}

function rotateVaultKey(store, actor = 'system') {
  const prevVersion = store.state.vaultKeys.activeVersion;
  const currentNum = Number(String(prevVersion).replace(/^kek-v/, '')) || 1;
  const nextVersion = `kek-v${currentNum + 1}`;
  const nextKekHex = crypto.randomBytes(32).toString('hex');
  store.state.vaultKeys.keys[nextVersion] = nextKekHex;

  let rewrapped = 0;
  for (const record of store.state.vaultArtifacts) {
    if (record.shredded) continue;
    const oldKekHex = store.state.vaultKeys.keys[record.kekVersion];
    if (!oldKekHex) continue;
    const aad = buildAad({
      artifactId: record.id,
      tenantId: record.tenantId,
      blueprintId: record.blueprintId,
      kind: record.kind,
    });
    const plainBuf = decryptWithKek(
      { iv: record.iv, authTag: record.authTag, ciphertext: record.ciphertext },
      oldKekHex,
      aad
    );
    const reEncrypted = encryptWithKek(plainBuf, nextKekHex, aad);
    record.iv = reEncrypted.iv;
    record.authTag = reEncrypted.authTag;
    record.ciphertext = reEncrypted.ciphertext;
    record.kekVersion = nextVersion;
    rewrapped += 1;
  }

  store.state.vaultKeys.activeVersion = nextVersion;
  store.appendAudit({
    action: 'vault.kek_rotated',
    actor,
    resourceType: 'vault',
    resourceId: nextVersion,
    details: { previousVersion: prevVersion, activeVersion: nextVersion, rewrappedCount: rewrapped },
  });
  store.save();
  return { previousVersion: prevVersion, activeVersion: nextVersion, rewrappedCount: rewrapped };
}

function shredVaultArtifact(store, artifactId, { reason = 'GDPR erasure', actor = 'system' } = {}) {
  const record = store.state.vaultArtifacts.find((a) => a.id === artifactId);
  if (!record) {
    const err = new Error('Vault artifact not found');
    err.statusCode = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  record.shredded = true;
  record.shreddedAt = new Date().toISOString();
  record.ciphertext = '';
  record.iv = '';
  record.authTag = '';
  store.appendAudit({
    action: 'vault.artifact_shredded',
    actor,
    resourceType: 'vault_artifact',
    resourceId: record.id,
    details: { reason: String(reason), tenantId: record.tenantId },
  });
  store.save();
  return summarizeArtifact(record);
}

module.exports = {
  storeVaultArtifact,
  summarizeArtifact,
  decryptVaultArtifact,
  rotateVaultKey,
  shredVaultArtifact,
};
