'use strict';

const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  actorLabel,
} = require('./security');

function buildAad(artifactId, vendorId, category, kekVersion) {
  return Buffer.from(`${artifactId}|${vendorId}|${category}|${kekVersion}`, 'utf8');
}

function getKekBuffer(store, version) {
  const hex = store.state.vaultKeys.keys[version];
  if (!hex) return null;
  return Buffer.from(hex, 'hex');
}

function storeVaultArtifact(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});
  const vendorId = String(input.vendorId || 'vendor_general').trim();
  const category = String(input.category || 'vendor_tax_w9').trim().toLowerCase();
  const title = String(input.title || `${vendorId} ${category}`).trim();
  const payload = input.payload !== undefined ? input.payload : input.content;

  if (payload === undefined || payload === null || payload === '') {
    return { ok: false, status: 400, code: 'EMPTY_VAULT_PAYLOAD', error: 'payload is required for vault storage' };
  }

  const plaintext = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const artifactId = randomId('vlt', 6);
  const kekVersion = store.state.vaultKeys.activeVersion;
  const kek = getKekBuffer(store, kekVersion);
  const iv = crypto.randomBytes(12);
  const aad = buildAad(artifactId, vendorId, category, kekVersion);

  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const now = new Date().toISOString();
  const artifact = {
    id: artifactId,
    vendorId,
    category,
    title,
    poNumber: input.poNumber ? String(input.poNumber).trim() : null,
    kekVersion,
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextBase64: encrypted.toString('base64'),
    plaintextSha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    shredded: false,
    shreddedAt: null,
    createdAt: now,
    updatedAt: now,
    createdBy: actorLabel(actor),
  };

  store.state.vaultArtifacts.push(artifact);
  store.appendAudit({
    action: 'vault.artifact_stored',
    actor,
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { vendorId, category, kekVersion, byteLength: artifact.byteLength },
  });

  return { ok: true, artifact: summarizeArtifact(artifact) };
}

function decryptVaultArtifact(store, artifactId, { reason = '' } = {}, actor = 'system') {
  const artifact = store.state.vaultArtifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    return { ok: false, status: 404, code: 'ARTIFACT_NOT_FOUND', error: `Vault artifact "${artifactId}" not found` };
  }
  if (artifact.shredded) {
    return { ok: false, status: 410, code: 'ARTIFACT_SHREDDED', error: 'Vault artifact has been cryptographically shredded' };
  }
  const cleanReason = String(reason || '').trim();
  if (cleanReason.length < 4) {
    return { ok: false, status: 400, code: 'DECRYPT_REASON_REQUIRED', error: 'A decrypt reason (>= 4 chars) is required for SOX audit logging' };
  }

  const kek = getKekBuffer(store, artifact.kekVersion);
  if (!kek) {
    return { ok: false, status: 500, code: 'KEK_NOT_FOUND', error: `Vault KEK "${artifact.kekVersion}" not found` };
  }

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', kek, Buffer.from(artifact.ivHex, 'hex'));
    decipher.setAAD(buildAad(artifact.id, artifact.vendorId, artifact.category, artifact.kekVersion));
    decipher.setAuthTag(Buffer.from(artifact.authTagHex, 'hex'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(artifact.ciphertextBase64, 'base64')),
      decipher.final(),
    ]).toString('utf8');

    if (sha256Hex(decrypted) !== artifact.plaintextSha256) {
      return { ok: false, status: 422, code: 'VAULT_TAMPER_DETECTED', error: 'Vault plaintext digest mismatch detected' };
    }

    let parsed = decrypted;
    try {
      parsed = JSON.parse(decrypted);
    } catch {
      // keep raw string
    }

    store.appendAudit({
      action: 'vault.artifact_decrypted',
      actor,
      resourceType: 'vault_artifact',
      resourceId: artifact.id,
      details: { vendorId: artifact.vendorId, category: artifact.category, reason: cleanReason },
    });

    return {
      ok: true,
      artifact: summarizeArtifact(artifact),
      payload: parsed,
    };
  } catch {
    store.appendAudit({
      action: 'vault.tamper_detected',
      actor,
      resourceType: 'vault_artifact',
      resourceId: artifact.id,
      details: { reason: cleanReason },
    });
    return {
      ok: false,
      status: 422,
      code: 'VAULT_TAMPER_DETECTED',
      error: 'AES-256-GCM authentication tag verification failed — ciphertext or AAD was tampered with',
    };
  }
}

function rotateVaultKek(store, actor = 'system') {
  const prevVersion = store.state.vaultKeys.activeVersion;
  const nextNum = Object.keys(store.state.vaultKeys.keys).length + 1;
  const nextVersion = `kek-v${nextNum}`;
  const nextKekBuf = crypto.randomBytes(32);
  store.state.vaultKeys.keys[nextVersion] = nextKekBuf.toString('hex');
  store.state.vaultKeys.activeVersion = nextVersion;

  let rewrappedCount = 0;
  for (const artifact of store.state.vaultArtifacts) {
    if (artifact.shredded) continue;
    const oldKek = getKekBuffer(store, artifact.kekVersion);
    if (!oldKek) continue;
    const decipher = crypto.createDecipheriv('aes-256-gcm', oldKek, Buffer.from(artifact.ivHex, 'hex'));
    decipher.setAAD(buildAad(artifact.id, artifact.vendorId, artifact.category, artifact.kekVersion));
    decipher.setAuthTag(Buffer.from(artifact.authTagHex, 'hex'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(artifact.ciphertextBase64, 'base64')),
      decipher.final(),
    ]).toString('utf8');

    const newIv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', nextKekBuf, newIv);
    cipher.setAAD(buildAad(artifact.id, artifact.vendorId, artifact.category, nextVersion));
    const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);

    artifact.kekVersion = nextVersion;
    artifact.ivHex = newIv.toString('hex');
    artifact.authTagHex = cipher.getAuthTag().toString('hex');
    artifact.ciphertextBase64 = enc.toString('base64');
    artifact.updatedAt = new Date().toISOString();
    rewrappedCount += 1;
  }

  store.appendAudit({
    action: 'vault.kek_rotated',
    actor,
    resourceType: 'vault',
    resourceId: nextVersion,
    details: { previousVersion: prevVersion, activeVersion: nextVersion, rewrappedCount },
  });

  return { ok: true, previousVersion: prevVersion, activeVersion: nextVersion, rewrappedCount };
}

function shredVaultArtifact(store, artifactId, actor = 'system') {
  const artifact = store.state.vaultArtifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    return { ok: false, status: 404, code: 'ARTIFACT_NOT_FOUND', error: `Vault artifact "${artifactId}" not found` };
  }
  artifact.ciphertextBase64 = '';
  artifact.ivHex = '';
  artifact.authTagHex = '';
  artifact.shredded = true;
  artifact.shreddedAt = new Date().toISOString();
  artifact.updatedAt = artifact.shreddedAt;

  store.appendAudit({
    action: 'vault.artifact_shredded',
    actor,
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { vendorId: artifact.vendorId, category: artifact.category },
  });

  return { ok: true, artifact: summarizeArtifact(artifact) };
}

function summarizeArtifact(artifact) {
  return {
    id: artifact.id,
    vendorId: artifact.vendorId,
    category: artifact.category,
    title: artifact.title,
    poNumber: artifact.poNumber,
    kekVersion: artifact.kekVersion,
    plaintextSha256: artifact.plaintextSha256,
    byteLength: artifact.byteLength,
    shredded: artifact.shredded,
    shreddedAt: artifact.shreddedAt,
    createdAt: artifact.createdAt,
    updatedAt: artifact.updatedAt,
    createdBy: artifact.createdBy,
  };
}

module.exports = {
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  shredVaultArtifact,
  summarizeArtifact,
};
