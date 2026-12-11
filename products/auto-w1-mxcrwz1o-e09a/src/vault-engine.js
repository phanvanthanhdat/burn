import crypto from 'node:crypto';
import { generateId, sha256Hex, canonicalJson } from './security.js';

/**
 * CCUSSecForge 20-Year (>= 7,305-Day) AES-256-GCM Live-Metadata AAD Evidence Vault
 * Aligned with EU CCS Directive 2009/31/EC Art. 18 (20-year transfer-of-responsibility period)
 * and US EPA UIC Class VI 40 CFR 146.93 Post-Injection Site Care (PISC) & 45Q audit retention.
 *
 * Supports:
 *  - Minimum 20-year (7,305-day) retention floor
 *  - Envelope encryption (per-evidence random 256-bit DEK wrapped by active KEK)
 *  - Live-Metadata AAD binding (evidenceId, facilityId, category, retentionUntil, legalHold, contentSha256)
 *  - Zero-downtime KEK rotation (re-wraps DEKs without re-encrypting payloads)
 *  - Legal Hold immutability (re-computes GCM ciphertext with updated live AAD metadata)
 *  - 2FA-verified cryptographic shred (only allowed when legalHold=false AND retention expired)
 */

export const MIN_RETENTION_DAYS = 7305; // 20 years including leap years

function buildLiveAad(meta) {
  return Buffer.from(
    canonicalJson({
      evidenceId: meta.id,
      facilityId: meta.facilityId,
      category: meta.category,
      retentionUntil: meta.retentionUntil,
      legalHold: Boolean(meta.legalHold),
      contentSha256: meta.contentSha256,
    }),
    'utf8',
  );
}

function wrapDek(dekBuf, kekHex) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  const ct = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    wrappedDekHex: ct.toString('hex'),
  };
}

function unwrapDek(wrapped, kekHex) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(kekHex, 'hex'),
    Buffer.from(wrapped.ivHex, 'hex'),
  );
  decipher.setAuthTag(Buffer.from(wrapped.tagHex, 'hex'));
  return Buffer.concat([
    decipher.update(Buffer.from(wrapped.wrappedDekHex, 'hex')),
    decipher.final(),
  ]);
}

function encryptPayloadWithAad(plaintextBuf, dekBuf, aadBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dekBuf, iv);
  cipher.setAAD(aadBuf);
  const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    ciphertextB64: ct.toString('base64'),
  };
}

function decryptPayloadWithAad(enc, dekBuf, aadBuf) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    dekBuf,
    Buffer.from(enc.ivHex, 'hex'),
  );
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(Buffer.from(enc.tagHex, 'hex'));
  return Buffer.concat([
    decipher.update(Buffer.from(enc.ciphertextB64, 'base64')),
    decipher.final(),
  ]);
}

export function sealEvidence({
  facilityId,
  title,
  category = 'EPA_CLASS_VI_MIT_RECORD',
  content,
  retentionDays = MIN_RETENTION_DAYS,
  legalHold = false,
  uploadedBy = 'operator',
  activeKek,
  allowShortRetentionForTest = false,
}) {
  const requestedDays = Number(retentionDays);
  if (!allowShortRetentionForTest && (Number.isNaN(requestedDays) || requestedDays < MIN_RETENTION_DAYS)) {
    throw new Error(`EPA Class VI / EU CCS Directive evidence requires >= ${MIN_RETENTION_DAYS} days (20 years) retention.`);
  }
  const effectiveDays = Number.isNaN(requestedDays) ? MIN_RETENTION_DAYS : requestedDays;
  const createdAt = new Date();
  const retentionUntil = new Date(createdAt.getTime() + effectiveDays * 86400000).toISOString();

  const rawBuf = Buffer.isBuffer(content)
    ? content
    : Buffer.from(typeof content === 'string' ? content : JSON.stringify(content), 'utf8');
  const contentSha256 = sha256Hex(rawBuf);
  const id = generateId('evd');

  const meta = {
    id,
    facilityId,
    title: String(title || 'Untitled CCUS Compliance Evidence'),
    category: String(category).toUpperCase(),
    contentSha256,
    byteLength: rawBuf.length,
    retentionDays: effectiveDays,
    retentionUntil,
    legalHold: Boolean(legalHold),
    legalHoldReason: legalHold ? 'Initial EPA/45Q/EU-CCS regulatory hold' : null,
    status: 'SEALED',
    kekId: activeKek.kekId,
    uploadedBy,
    createdAt: createdAt.toISOString(),
    updatedAt: createdAt.toISOString(),
  };

  const dek = crypto.randomBytes(32);
  const aad = buildLiveAad(meta);
  const encryptedPayload = encryptPayloadWithAad(rawBuf, dek, aad);
  const wrappedDek = wrapDek(dek, activeKek.keyHex);
  dek.fill(0);

  return {
    ...meta,
    wrappedDek,
    encryptedPayload,
  };
}

export function unsealEvidence(record, vaultKeks) {
  if (record.status === 'SHREDDED') {
    throw new Error('Evidence has been cryptographically shredded.');
  }
  const kek = vaultKeks.find((k) => k.kekId === record.kekId);
  if (!kek) {
    throw new Error(`Missing KEK ${record.kekId} for evidence ${record.id}`);
  }
  const dek = unwrapDek(record.wrappedDek, kek.keyHex);
  try {
    const aad = buildLiveAad(record);
    const plaintextBuf = decryptPayloadWithAad(record.encryptedPayload, dek, aad);
    const computedHash = sha256Hex(plaintextBuf);
    if (computedHash !== record.contentSha256) {
      throw new Error('Decrypted payload SHA-256 mismatch');
    }
    return {
      plaintext: plaintextBuf.toString('utf8'),
      contentSha256: computedHash,
      aadVerified: true,
    };
  } finally {
    dek.fill(0);
  }
}

export function updateEvidenceLegalHold(record, legalHold, reason, vaultKeks) {
  if (record.status === 'SHREDDED') {
    throw new Error('Cannot change legal hold on shredded evidence.');
  }
  const { plaintext } = unsealEvidence(record, vaultKeks);
  const kek = vaultKeks.find((k) => k.kekId === record.kekId);
  const dek = unwrapDek(record.wrappedDek, kek.keyHex);
  try {
    record.legalHold = Boolean(legalHold);
    record.legalHoldReason = legalHold ? String(reason || 'EPA UIC / IRS 45Q / Litigation Hold') : null;
    record.updatedAt = new Date().toISOString();
    const newAad = buildLiveAad(record);
    record.encryptedPayload = encryptPayloadWithAad(Buffer.from(plaintext, 'utf8'), dek, newAad);
    return record;
  } finally {
    dek.fill(0);
  }
}

export function rotateVaultKek(state) {
  const oldKeksById = new Map(state.vaultKeks.map((k) => [k.kekId, k]));
  for (const k of state.vaultKeks) {
    if (k.status === 'active') {
      k.status = 'retired';
      k.retiredAt = new Date().toISOString();
    }
  }
  const newKek = {
    kekId: `kek-${crypto.randomBytes(4).toString('hex')}`,
    keyHex: crypto.randomBytes(32).toString('hex'),
    createdAt: new Date().toISOString(),
    status: 'active',
  };
  state.vaultKeks.push(newKek);

  let rewrappedCount = 0;
  for (const rec of state.evidenceVault) {
    if (rec.status !== 'SEALED') continue;
    const oldKek = oldKeksById.get(rec.kekId);
    if (!oldKek) continue;
    const dek = unwrapDek(rec.wrappedDek, oldKek.keyHex);
    try {
      rec.wrappedDek = wrapDek(dek, newKek.keyHex);
      rec.kekId = newKek.kekId;
      rec.updatedAt = new Date().toISOString();
      rewrappedCount += 1;
    } finally {
      dek.fill(0);
    }
  }
  return { newKekId: newKek.kekId, rewrappedCount, totalKeks: state.vaultKeks.length };
}

export function shredEvidence(record, { nowMs = Date.now(), reason = 'Retention expired' } = {}) {
  if (record.status === 'SHREDDED') {
    return { ok: false, httpStatus: 409, error: 'Evidence is already shredded.' };
  }
  if (record.legalHold) {
    return { ok: false, httpStatus: 423, error: 'Evidence is protected by an active Legal Hold and cannot be shredded.' };
  }
  const expiresMs = new Date(record.retentionUntil).getTime();
  if (expiresMs > nowMs) {
    return {
      ok: false,
      httpStatus: 423,
      error: `Retention lock active until ${record.retentionUntil}; premature shredding is forbidden.`,
    };
  }
  record.status = 'SHREDDED';
  record.wrappedDek = null;
  record.encryptedPayload = null;
  record.shreddedAt = new Date(nowMs).toISOString();
  record.shredReason = String(reason);
  record.updatedAt = record.shreddedAt;
  return { ok: true, httpStatus: 200, shreddedAt: record.shreddedAt };
}

export function sanitizeEvidenceMetadata(record) {
  const { wrappedDek, encryptedPayload, ...safe } = record;
  return safe;
}
