'use strict';

const {
  randomId,
  sha256Hex,
  generateVaultKey,
  encryptVaultBlob,
  decryptVaultBlob,
  appendAudit
} = require('./security');

function buildAad(certId, artifactId, artifactType) {
  return `certforge:vault:${certId}:${artifactId}:${artifactType}`;
}

function storeVaultArtifact(state, { certId, artifactType = 'CSR_PEM', label, content, actor }) {
  const cert = (state.certificates || []).find((c) => c.id === certId);
  if (!cert) {
    const err = new Error('Certificate not found');
    err.status = 404;
    err.code = 'CERT_NOT_FOUND';
    throw err;
  }
  const activeVaultKey = state.vaultKeys[0];
  const id = randomId('vlt');
  const type = String(artifactType || 'CSR_PEM').toUpperCase();
  const aad = buildAad(cert.id, id, type);
  const rawStr = String(content ?? '');
  const envelope = encryptVaultBlob(rawStr, activeVaultKey, aad);

  const record = {
    id,
    certId: cert.id,
    commonName: cert.commonName,
    artifactType: type,
    label: String(label || `${cert.commonName} ${type}`),
    byteLength: Buffer.byteLength(rawStr, 'utf8'),
    contentSha256: sha256Hex(rawStr),
    envelope,
    createdBy: actor || 'system',
    createdAt: new Date().toISOString(),
    decryptCount: 0,
    lastDecryptedAt: null
  };

  if (!Array.isArray(state.vaultArtifacts)) state.vaultArtifacts = [];
  state.vaultArtifacts.unshift(record);
  appendAudit(state, 'vault.stored', record.createdBy, 'vault_artifact', record.id, {
    certId: cert.id,
    artifactType: type,
    kid: activeVaultKey.kid
  });

  return sanitizeArtifactMeta(record);
}

function sanitizeArtifactMeta(rec) {
  return {
    id: rec.id,
    certId: rec.certId,
    commonName: rec.commonName,
    artifactType: rec.artifactType,
    label: rec.label,
    byteLength: rec.byteLength,
    contentSha256: rec.contentSha256,
    kid: rec.envelope ? rec.envelope.kid : null,
    alg: rec.envelope ? rec.envelope.alg : 'AES-256-GCM',
    createdBy: rec.createdBy,
    createdAt: rec.createdAt,
    decryptCount: rec.decryptCount || 0,
    lastDecryptedAt: rec.lastDecryptedAt || null
  };
}

function decryptVaultArtifact(state, artifactId, { reason, actor }) {
  const rec = (state.vaultArtifacts || []).find((a) => a.id === artifactId);
  if (!rec) {
    const err = new Error('Vault artifact not found');
    err.status = 404;
    err.code = 'VAULT_ARTIFACT_NOT_FOUND';
    throw err;
  }
  const cleanReason = String(reason || '').trim();
  if (!cleanReason) {
    const err = new Error('Audit reason is mandatory to decrypt vault artifacts');
    err.status = 400;
    err.code = 'DECRYPT_REASON_REQUIRED';
    throw err;
  }
  const aad = buildAad(rec.certId, rec.id, rec.artifactType);
  const plaintext = decryptVaultBlob(rec.envelope, state.vaultKeys, aad);
  rec.decryptCount = (rec.decryptCount || 0) + 1;
  rec.lastDecryptedAt = new Date().toISOString();

  appendAudit(state, 'vault.decrypted', actor || 'system', 'vault_artifact', rec.id, {
    certId: rec.certId,
    artifactType: rec.artifactType,
    reason: cleanReason
  });

  return {
    ...sanitizeArtifactMeta(rec),
    content: plaintext
  };
}

function rotateVaultKey(state, actor) {
  const newKey = generateVaultKey();
  const previousKeys = [...state.vaultKeys];
  let rewrapped = 0;

  for (const rec of (state.vaultArtifacts || [])) {
    const aad = buildAad(rec.certId, rec.id, rec.artifactType);
    const plain = decryptVaultBlob(rec.envelope, previousKeys, aad);
    rec.envelope = encryptVaultBlob(plain, newKey, aad);
    rewrapped += 1;
  }

  state.vaultKeys.unshift(newKey);
  appendAudit(state, 'vault.kek_rotated', actor || 'admin', 'vault', newKey.kid, {
    newKid: newKey.kid,
    rewrappedArtifacts: rewrapped,
    totalKeysRetained: state.vaultKeys.length
  });

  return {
    newKid: newKey.kid,
    rewrappedArtifacts: rewrapped,
    totalKeysRetained: state.vaultKeys.length
  };
}

module.exports = {
  buildAad,
  storeVaultArtifact,
  sanitizeArtifactMeta,
  decryptVaultArtifact,
  rotateVaultKey
};
