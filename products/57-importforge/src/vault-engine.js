'use strict';

const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  scrubSecretsDeep,
} = require('./security');

function buildAadBuffer({ artifactId, blueprintKey, sessionId, category }) {
  return Buffer.from(
    `importforge:vault:v1:${artifactId}:${blueprintKey || 'workspace'}:${sessionId || 'none'}:${category || 'staging'}`,
    'utf8'
  );
}

function getKekBuffer(store, kekId) {
  const hex = store.state.vault?.keks?.[kekId];
  if (!hex) return null;
  return Buffer.from(hex, 'hex');
}

function storeVaultArtifact(store, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const blueprintKey = clean.blueprintKey ? String(clean.blueprintKey) : 'workspace';
  const sessionId = clean.sessionId ? String(clean.sessionId) : null;
  const category = String(clean.category || 'staging_payload');
  const title = String(clean.title || 'Staged Import Payload').slice(0, 160);
  const rawContent = clean.content !== undefined ? clean.content : clean.payload;
  const scrubbed = scrubSecretsDeep(rawContent ?? '');
  const plaintext = typeof scrubbed.value === 'string' ? scrubbed.value : JSON.stringify(scrubbed.value);

  const artifactId = randomId('vlt', 8);
  const kekId = store.state.vault.activeKekId;
  const kekBuf = getKekBuffer(store, kekId);
  const iv = crypto.randomBytes(12);
  const aad = buildAadBuffer({ artifactId, blueprintKey, sessionId, category });
  const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const record = {
    id: artifactId,
    blueprintKey,
    sessionId,
    category,
    title,
    kekId,
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextB64: ciphertext.toString('base64'),
    plaintextSha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    redactedSecretCount: scrubbed.redactedCount,
    shredded: false,
    shreddedAt: null,
    createdAt: new Date().toISOString(),
    createdBy: typeof actor === 'string' ? actor : (actor?.label || actor?.id || 'system'),
  };

  store.state.vault.artifacts.push(record);
  store.appendAudit({
    action: 'vault.artifact_stored',
    actor,
    resourceType: 'vault_artifact',
    resourceId: artifactId,
    details: { blueprintKey, sessionId, category, kekId, redactedSecretCount: scrubbed.redactedCount },
  });

  return {
    ok: true,
    artifact: summarizeArtifact(record),
  };
}

function summarizeArtifact(rec) {
  return {
    id: rec.id,
    blueprintKey: rec.blueprintKey,
    sessionId: rec.sessionId,
    category: rec.category,
    title: rec.title,
    kekId: rec.kekId,
    plaintextSha256: rec.plaintextSha256,
    byteLength: rec.byteLength,
    redactedSecretCount: rec.redactedSecretCount,
    shredded: Boolean(rec.shredded),
    shreddedAt: rec.shreddedAt || null,
    createdAt: rec.createdAt,
    createdBy: rec.createdBy,
  };
}

function decryptVaultArtifact(store, artifactId, reason, actor = 'system') {
  if (!reason || typeof reason !== 'string' || reason.trim().length < 4) {
    return { ok: false, status: 400, code: 'DECRYPT_REASON_REQUIRED', error: 'Mandatory decrypt audit reason (>= 4 chars) is required' };
  }
  const rec = (store.state.vault?.artifacts || []).find((a) => a.id === artifactId);
  if (!rec) {
    return { ok: false, status: 404, code: 'ARTIFACT_NOT_FOUND', error: `Vault artifact "${artifactId}" not found` };
  }
  if (rec.shredded) {
    return { ok: false, status: 410, code: 'ARTIFACT_SHREDDED', error: 'Vault artifact has been cryptographically shredded' };
  }
  const kekBuf = getKekBuffer(store, rec.kekId);
  if (!kekBuf) {
    return { ok: false, status: 500, code: 'KEK_MISSING', error: `Encryption key "${rec.kekId}" not found` };
  }
  try {
    const iv = Buffer.from(rec.ivHex, 'hex');
    const authTag = Buffer.from(rec.authTagHex, 'hex');
    const ciphertext = Buffer.from(rec.ciphertextB64, 'base64');
    const aad = buildAadBuffer({
      artifactId: rec.id,
      blueprintKey: rec.blueprintKey,
      sessionId: rec.sessionId,
      category: rec.category,
    });
    const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    if (sha256Hex(plain) !== rec.plaintextSha256) {
      return { ok: false, status: 422, code: 'VAULT_TAMPER_DETECTED', error: 'Plaintext digest verification failed' };
    }
    store.appendAudit({
      action: 'vault.artifact_decrypted',
      actor,
      resourceType: 'vault_artifact',
      resourceId: rec.id,
      details: { reason: reason.trim(), kekId: rec.kekId },
    });
    return {
      ok: true,
      artifact: summarizeArtifact(rec),
      plaintext: plain,
    };
  } catch {
    store.appendAudit({
      action: 'vault.tamper_detected',
      actor,
      resourceType: 'vault_artifact',
      resourceId: rec.id,
      details: { reason: reason.trim(), kekId: rec.kekId },
    });
    return {
      ok: false,
      status: 422,
      code: 'VAULT_TAMPER_DETECTED',
      error: 'AES-256-GCM AAD integrity authentication failed — ciphertext or metadata tampered',
    };
  }
}

function rotateVaultKek(store, actor = 'system') {
  const newKekId = randomId('kek', 6);
  const newKekHex = crypto.randomBytes(32).toString('hex');
  const newKekBuf = Buffer.from(newKekHex, 'hex');
  store.state.vault.keks[newKekId] = newKekHex;
  const previousKekId = store.state.vault.activeKekId;

  let rewrappedCount = 0;
  for (const rec of store.state.vault.artifacts || []) {
    if (rec.shredded) continue;
    const oldKekBuf = getKekBuffer(store, rec.kekId);
    if (!oldKekBuf) continue;
    const aad = buildAadBuffer({
      artifactId: rec.id,
      blueprintKey: rec.blueprintKey,
      sessionId: rec.sessionId,
      category: rec.category,
    });
    const decipher = crypto.createDecipheriv('aes-256-gcm', oldKekBuf, Buffer.from(rec.ivHex, 'hex'));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(rec.authTagHex, 'hex'));
    const plain = Buffer.concat([decipher.update(Buffer.from(rec.ciphertextB64, 'base64')), decipher.final()]);

    const nextIv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', newKekBuf, nextIv);
    cipher.setAAD(aad);
    const nextCt = Buffer.concat([cipher.update(plain), cipher.final()]);
    const nextTag = cipher.getAuthTag();

    rec.kekId = newKekId;
    rec.ivHex = nextIv.toString('hex');
    rec.authTagHex = nextTag.toString('hex');
    rec.ciphertextB64 = nextCt.toString('base64');
    rewrappedCount += 1;
  }

  store.state.vault.activeKekId = newKekId;
  store.appendAudit({
    action: 'vault.kek_rotated',
    actor,
    resourceType: 'vault',
    resourceId: newKekId,
    details: { previousKekId, newKekId, rewrappedCount },
  });
  return { ok: true, previousKekId, activeKekId: newKekId, rewrappedCount };
}

function shredVaultArtifact(store, artifactId, reason = 'GDPR retention purge', actor = 'system') {
  const rec = (store.state.vault?.artifacts || []).find((a) => a.id === artifactId);
  if (!rec) {
    return { ok: false, status: 404, code: 'ARTIFACT_NOT_FOUND', error: `Vault artifact "${artifactId}" not found` };
  }
  rec.shredded = true;
  rec.shreddedAt = new Date().toISOString();
  rec.ciphertextB64 = '';
  rec.ivHex = '';
  rec.authTagHex = '';
  store.appendAudit({
    action: 'vault.artifact_shredded',
    actor,
    resourceType: 'vault_artifact',
    resourceId: rec.id,
    details: { reason },
  });
  return { ok: true, artifact: summarizeArtifact(rec) };
}

module.exports = {
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  shredVaultArtifact,
  summarizeArtifact,
};
