import crypto from 'node:crypto';
import { canonicalJson } from './security.js';

/* ============================================================================
 * DroneSecForge 10-Year (>= 3,653-day) AES-256-GCM Evidence Vault
 * - Live-Metadata AAD binding (id, fleetId, category, retentionUntil, legalHold, kekVersion)
 * - Zero-downtime KEK rotation (re-encrypts all records atomically)
 * - Legal Hold toggle (re-encrypts AAD, blocks shredding with HTTP 423)
 * - Dual-Control 2FA Shred with retention & legal-hold enforcement
 * ============================================================================ */

export const MIN_RETENTION_DAYS = 3653; // 10 years incl. leap days

export function createKekRecord(version = 1) {
  return {
    version,
    keyHex: crypto.randomBytes(32).toString('hex'),
    createdAt: new Date().toISOString(),
    status: 'ACTIVE',
  };
}

function buildVaultAad(meta) {
  return Buffer.from(
    canonicalJson({
      id: meta.id,
      fleetId: meta.fleetId,
      category: meta.category,
      retentionUntil: meta.retentionUntil,
      legalHold: Boolean(meta.legalHold),
      kekVersion: Number(meta.kekVersion),
    }),
    'utf8',
  );
}

function encryptPayload(plaintext, keyHex, meta) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(keyHex, 'hex'), iv);
  const aad = buildVaultAad(meta);
  cipher.setAAD(aad);
  const enc = Buffer.concat([cipher.update(Buffer.from(String(plaintext), 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    ciphertextB64: enc.toString('base64'),
    authTagHex: tag.toString('hex'),
    aadSha256: crypto.createHash('sha256').update(aad).digest('hex'),
  };
}

function decryptPayload(record, keyHex) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(keyHex, 'hex'),
    Buffer.from(record.ivHex, 'hex'),
  );
  const aad = buildVaultAad(record);
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(record.authTagHex, 'hex'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(record.ciphertextB64, 'base64')),
    decipher.final(),
  ]);
  return plain.toString('utf8');
}

export function createVaultRecord(state, input) {
  const activeKek = state.vaultKeks.find((k) => k.status === 'ACTIVE');
  if (!activeKek) throw new Error('No active Vault KEK available');

  const retentionDays = Math.max(MIN_RETENTION_DAYS, Number(input.retentionDays || MIN_RETENTION_DAYS));
  const now = new Date();
  const retentionUntil = new Date(now.getTime() + retentionDays * 86_400_000).toISOString();
  const id = input.id || `ev-${crypto.randomBytes(6).toString('hex')}`;
  const plaintext = typeof input.content === 'string' ? input.content : JSON.stringify(input.content ?? {});

  const meta = {
    id,
    fleetId: input.fleetId || 'fleet-us-grid-01',
    category: String(input.category || 'SORA_OSO_EVIDENCE').toUpperCase(),
    title: String(input.title || 'UAS Compliance Evidence'),
    retentionDays,
    retentionUntil,
    legalHold: Boolean(input.legalHold),
    kekVersion: activeKek.version,
    sha256Plaintext: crypto.createHash('sha256').update(plaintext, 'utf8').digest('hex'),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    uploadedBy: input.uploadedBy || 'UAS_CISO',
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
  };

  const encrypted = encryptPayload(plaintext, activeKek.keyHex, meta);
  return { ...meta, ...encrypted };
}

export function decryptVaultRecord(state, record) {
  const kek = state.vaultKeks.find((k) => k.version === record.kekVersion);
  if (!kek) {
    const err = new Error(`Vault KEK v${record.kekVersion} not found`);
    err.statusCode = 500;
    throw err;
  }
  return decryptPayload(record, kek.keyHex);
}

export function setVaultLegalHold(state, record, legalHold, actor = 'UAS_CISO') {
  const plaintext = decryptVaultRecord(state, record);
  const activeKek = state.vaultKeks.find((k) => k.status === 'ACTIVE');
  record.legalHold = Boolean(legalHold);
  record.kekVersion = activeKek.version;
  record.updatedAt = new Date().toISOString();
  record.legalHoldUpdatedBy = actor;
  const encrypted = encryptPayload(plaintext, activeKek.keyHex, record);
  Object.assign(record, encrypted);
  return record;
}

export function rotateVaultKek(state) {
  const currentMax = state.vaultKeks.reduce((m, k) => Math.max(m, k.version), 0);
  const newKek = createKekRecord(currentMax + 1);

  // Decrypt all existing records under their old KEKs first, then re-encrypt under new KEK
  const plaintexts = new Map();
  for (const rec of state.vaultRecords) {
    plaintexts.set(rec.id, decryptVaultRecord(state, rec));
  }

  for (const k of state.vaultKeks) {
    if (k.status === 'ACTIVE') k.status = 'RETIRED';
  }
  state.vaultKeks.push(newKek);

  const now = new Date().toISOString();
  for (const rec of state.vaultRecords) {
    rec.kekVersion = newKek.version;
    rec.updatedAt = now;
    const encrypted = encryptPayload(plaintexts.get(rec.id), newKek.keyHex, rec);
    Object.assign(rec, encrypted);
  }

  return {
    newKekVersion: newKek.version,
    reencryptedRecords: state.vaultRecords.length,
    rotatedAt: now,
  };
}

export function shredVaultRecord(state, recordId, { forceExpiredBypass = false } = {}) {
  const idx = state.vaultRecords.findIndex((r) => r.id === recordId);
  if (idx < 0) {
    const err = new Error(`Vault evidence ${recordId} not found`);
    err.statusCode = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  const rec = state.vaultRecords[idx];
  if (rec.legalHold) {
    const err = new Error(`Vault evidence ${recordId} is under active Legal Hold and cannot be shredded`);
    err.statusCode = 423;
    err.code = 'VAULT_LEGAL_HOLD_LOCKED';
    throw err;
  }
  const retentionActive = new Date(rec.retentionUntil).getTime() > Date.now();
  if (retentionActive && !forceExpiredBypass) {
    const err = new Error(`Vault evidence ${recordId} is within its mandatory 10-year retention window until ${rec.retentionUntil}`);
    err.statusCode = 423;
    err.code = 'VAULT_RETENTION_LOCKED';
    throw err;
  }
  state.vaultRecords.splice(idx, 1);
  return { shreddedId: recordId, shreddedAt: new Date().toISOString() };
}

export function sanitizeVaultRecordForList(rec) {
  return {
    id: rec.id,
    fleetId: rec.fleetId,
    category: rec.category,
    title: rec.title,
    retentionDays: rec.retentionDays,
    retentionUntil: rec.retentionUntil,
    legalHold: rec.legalHold,
    kekVersion: rec.kekVersion,
    sha256Plaintext: rec.sha256Plaintext,
    aadSha256: rec.aadSha256,
    byteLength: rec.byteLength,
    uploadedBy: rec.uploadedBy,
    createdAt: rec.createdAt,
    updatedAt: rec.updatedAt,
  };
}
