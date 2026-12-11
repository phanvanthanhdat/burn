import crypto from 'node:crypto';
import { appendAuditEntry, canonicalJson, generateId, sha256Hex, verifyTotp } from './security.js';

/**
 * PQCForge 10-Year (>= 3,653-Day) AES-256-GCM Live-Metadata AAD Evidence Vault.
 * - Encrypts sensitive CBOMs, PKI root ceremony logs, HSM zeroization proofs,
 *   & regulator dossiers with AES-256-GCM.
 * - AAD is computed dynamically from LIVE record metadata
 *   { id, profileId, retentionDays, legalHold, createdAt } so any tamper or
 *   unauthorized retention downgrade fails GCM auth tag verification.
 * - Supports zero-downtime KEK rotation, Legal Hold re-encryption (HTTP 423),
 *   and Dual-Control 2FA TOTP shred.
 */

export const MIN_PQC_RETENTION_DAYS = 3653; // 10 years (including leap years)

function deriveKekBuffer(kekSecret) {
  return crypto.createHash('sha256').update(String(kekSecret)).digest();
}

export function buildVaultAad(record) {
  return Buffer.from(
    canonicalJson({
      id: record.id,
      profileId: record.profileId,
      retentionDays: record.retentionDays,
      legalHold: Boolean(record.legalHold),
      createdAt: record.createdAt,
    }),
    'utf8'
  );
}

function encryptWithKek(plaintextObj, kekSecret, aadBuffer) {
  const key = deriveKekBuffer(kekSecret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aadBuffer);
  const plaintext = Buffer.from(JSON.stringify(plaintextObj), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ivB64: iv.toString('base64'),
    authTagB64: authTag.toString('base64'),
    ciphertextB64: ciphertext.toString('base64'),
    plaintextSha256: sha256Hex(plaintext),
  };
}

function decryptWithKek(record, kekSecret) {
  const key = deriveKekBuffer(kekSecret);
  const iv = Buffer.from(record.ivB64, 'base64');
  const authTag = Buffer.from(record.authTagB64, 'base64');
  const ciphertext = Buffer.from(record.ciphertextB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(buildVaultAad(record));
  decipher.setAuthTag(authTag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

export function getActiveVaultKek(storeData) {
  return (
    storeData.vaultKeys.find((k) => k.status === 'active') ||
    storeData.vaultKeys[0]
  );
}

export function findVaultKekById(storeData, keyId) {
  return storeData.vaultKeys.find((k) => k.keyId === keyId);
}

export function storeVaultArtifact(storeData, params) {
  const retentionDays = Math.max(
    MIN_PQC_RETENTION_DAYS,
    Number(params.retentionDays || MIN_PQC_RETENTION_DAYS)
  );
  const activeKek = getActiveVaultKek(storeData);
  const id = params.id || generateId('pqv');
  const createdAt = new Date().toISOString();
  const baseMeta = {
    id,
    profileId: params.profileId,
    title: String(params.title || 'PQC Cryptographic Evidence'),
    category: String(params.category || 'cbom-inventory'),
    classification: String(params.classification || 'CONFIDENTIAL-CRYPTO-INVENTORY'),
    retentionDays,
    retainUntil: new Date(Date.now() + retentionDays * 86_400_000).toISOString(),
    legalHold: Boolean(params.legalHold),
    createdAt,
    kekId: activeKek.keyId,
    algorithm: 'AES-256-GCM',
  };
  const encrypted = encryptWithKek(params.payload || {}, activeKek.secretHex, buildVaultAad(baseMeta));
  const record = { ...baseMeta, ...encrypted };
  storeData.vaultArtifacts.push(record);
  appendAuditEntry(storeData.auditChain, params.actor || 'operator', 'VAULT_SEAL', 'vault', id, {
    profileId: params.profileId,
    kekId: activeKek.keyId,
    retentionDays,
    legalHold: record.legalHold,
  });
  return sanitizeVaultMeta(record);
}

export function sanitizeVaultMeta(record) {
  return {
    id: record.id,
    profileId: record.profileId,
    title: record.title,
    category: record.category,
    classification: record.classification,
    retentionDays: record.retentionDays,
    retainUntil: record.retainUntil,
    legalHold: record.legalHold,
    createdAt: record.createdAt,
    kekId: record.kekId,
    algorithm: record.algorithm,
    plaintextSha256: record.plaintextSha256,
  };
}

export function decryptVaultArtifact(storeData, artifactId, actor = 'operator') {
  const record = storeData.vaultArtifacts.find((v) => v.id === artifactId);
  if (!record) return { found: false };
  const kek = findVaultKekById(storeData, record.kekId);
  if (!kek) throw new Error(`KEK ${record.kekId} not found`);
  const payload = decryptWithKek(record, kek.secretHex);
  appendAuditEntry(storeData.auditChain, actor, 'VAULT_DECRYPT', 'vault', artifactId, {
    kekId: record.kekId,
  });
  return { found: true, meta: sanitizeVaultMeta(record), payload };
}

export function toggleVaultLegalHold(storeData, artifactId, legalHold, actor = 'operator') {
  const idx = storeData.vaultArtifacts.findIndex((v) => v.id === artifactId);
  if (idx === -1) return { found: false };
  const record = storeData.vaultArtifacts[idx];
  const kek = findVaultKekById(storeData, record.kekId);
  const plaintext = decryptWithKek(record, kek.secretHex);
  const updatedMeta = { ...record, legalHold: Boolean(legalHold) };
  const reEncrypted = encryptWithKek(plaintext, kek.secretHex, buildVaultAad(updatedMeta));
  const updated = { ...updatedMeta, ...reEncrypted };
  storeData.vaultArtifacts[idx] = updated;
  appendAuditEntry(storeData.auditChain, actor, 'VAULT_LEGAL_HOLD', 'vault', artifactId, {
    legalHold: updated.legalHold,
  });
  return { found: true, meta: sanitizeVaultMeta(updated) };
}

export function rotateVaultKek(storeData, actor = 'operator') {
  const prevActive = getActiveVaultKek(storeData);
  const nextKek = {
    keyId: `kek-${crypto.randomBytes(4).toString('hex')}`,
    secretHex: crypto.randomBytes(32).toString('hex'),
    createdAt: new Date().toISOString(),
    status: 'active',
  };
  for (const k of storeData.vaultKeys) {
    if (k.status === 'active') k.status = 'retired';
  }
  storeData.vaultKeys.push(nextKek);

  let reEncryptedCount = 0;
  for (let i = 0; i < storeData.vaultArtifacts.length; i += 1) {
    const rec = storeData.vaultArtifacts[i];
    const oldKek = findVaultKekById(storeData, rec.kekId);
    const plaintext = decryptWithKek(rec, oldKek.secretHex);
    const updatedMeta = { ...rec, kekId: nextKek.keyId };
    const reEnc = encryptWithKek(plaintext, nextKek.secretHex, buildVaultAad(updatedMeta));
    storeData.vaultArtifacts[i] = { ...updatedMeta, ...reEnc };
    reEncryptedCount += 1;
  }

  appendAuditEntry(storeData.auditChain, actor, 'VAULT_KEK_ROTATE', 'vault', nextKek.keyId, {
    previousKeyId: prevActive?.keyId || null,
    reEncryptedCount,
  });
  return {
    previousKeyId: prevActive?.keyId || null,
    activeKeyId: nextKek.keyId,
    reEncryptedCount,
  };
}

export function shredVaultArtifact(storeData, artifactId, totpCode, totpSecret, actor = 'operator') {
  const idx = storeData.vaultArtifacts.findIndex((v) => v.id === artifactId);
  if (idx === -1) return { found: false };
  const record = storeData.vaultArtifacts[idx];
  if (record.legalHold) {
    return {
      found: true,
      blocked: true,
      statusCode: 423,
      error: 'Artifact is under active Legal Hold and cannot be shredded (HTTP 423)',
    };
  }
  if (!verifyTotp(totpCode, totpSecret)) {
    return {
      found: true,
      blocked: true,
      statusCode: 403,
      error: 'Valid 6-digit Dual-Control 2FA TOTP code required to shred cryptographic evidence',
    };
  }
  storeData.vaultArtifacts.splice(idx, 1);
  appendAuditEntry(storeData.auditChain, actor, 'VAULT_SHRED', 'vault', artifactId, {
    profileId: record.profileId,
  });
  return { found: true, shredded: true, id: artifactId };
}
