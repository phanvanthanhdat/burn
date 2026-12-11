import crypto from 'node:crypto';
import { canonicalJson, generateId, sha256Hex, verifyTotpCode } from './security.js';

/**
 * 10-Year (>=3,652-day) AES-256-GCM Evidence Vault with Live-Metadata AAD,
 * Envelope KEK Rotation, Legal Hold & Dual-Control 2FA Shred Override.
 * Meets EU NIS2 / Seveso III / US OSHA PSM / IRS §45V & ATEX Technical File retention rules.
 */

export const MIN_RETENTION_DAYS = 3652; // 10 years including leap years

function buildAad(meta) {
  return Buffer.from(
    canonicalJson({
      id: meta.id,
      facilityId: meta.facilityId,
      category: meta.category,
      filename: meta.filename,
      retentionUntil: meta.retentionUntil,
      legalHold: Boolean(meta.legalHold),
    }),
    'utf8'
  );
}

function encryptWithKek(plaintextBuf, kekHex, aadBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(aadBuf);
  const encrypted = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextB64: encrypted.toString('base64'),
  };
}

function decryptWithKek(ciphertextB64, ivHex, authTagHex, kekHex, aadBuf) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(kekHex, 'hex'),
    Buffer.from(ivHex, 'hex')
  );
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(ciphertextB64, 'base64')), decipher.final()]);
}

export function storeVaultEvidence(state, input) {
  const {
    facilityId,
    category = 'atex-dossier',
    filename = 'evidence.json',
    content,
    retentionDays = MIN_RETENTION_DAYS,
    legalHold = false,
    uploadedBy = 'operator',
    notes = '',
  } = input || {};

  if (!facilityId) throw new Error('facilityId is required for vault evidence');
  if (content === undefined || content === null) throw new Error('content is required');

  const effectiveDays = Math.max(MIN_RETENTION_DAYS, Number(retentionDays) || MIN_RETENTION_DAYS);
  const now = new Date();
  const retentionUntil = new Date(now.getTime() + effectiveDays * 86400000).toISOString();
  const id = generateId('evd');
  const plaintext = Buffer.isBuffer(content)
    ? content
    : Buffer.from(typeof content === 'string' ? content : JSON.stringify(content, null, 2), 'utf8');
  const sha256 = sha256Hex(plaintext);

  const activeKekId = state.vault.activeKekId;
  const kekRec = state.vault.keks[activeKekId];
  const meta = {
    id,
    facilityId,
    category,
    filename,
    retentionUntil,
    legalHold: Boolean(legalHold),
  };
  const aad = buildAad(meta);
  const enc = encryptWithKek(plaintext, kekRec.hex, aad);

  const record = {
    ...meta,
    retentionDays: effectiveDays,
    sha256,
    byteLength: plaintext.length,
    kekId: activeKekId,
    ivHex: enc.ivHex,
    authTagHex: enc.authTagHex,
    ciphertextB64: enc.ciphertextB64,
    uploadedBy,
    notes,
    createdAt: now.toISOString(),
    shredded: false,
    shreddedAt: null,
  };
  state.vault.items.push(record);
  return sanitizeVaultItem(record);
}

export function sanitizeVaultItem(item) {
  return {
    id: item.id,
    facilityId: item.facilityId,
    category: item.category,
    filename: item.filename,
    sha256: item.sha256,
    byteLength: item.byteLength,
    kekId: item.kekId,
    retentionDays: item.retentionDays,
    retentionUntil: item.retentionUntil,
    legalHold: item.legalHold,
    uploadedBy: item.uploadedBy,
    notes: item.notes,
    createdAt: item.createdAt,
    shredded: item.shredded,
    shreddedAt: item.shreddedAt,
  };
}

export function retrieveVaultEvidence(state, evidenceId) {
  const item = state.vault.items.find((i) => i.id === evidenceId);
  if (!item) throw new Error(`Evidence ${evidenceId} not found`);
  if (item.shredded) throw new Error(`Evidence ${evidenceId} has been cryptographically shredded`);
  const kekRec = state.vault.keks[item.kekId];
  if (!kekRec) throw new Error(`Missing KEK ${item.kekId}`);
  const aad = buildAad(item);
  const plaintext = decryptWithKek(item.ciphertextB64, item.ivHex, item.authTagHex, kekRec.hex, aad);
  const computedHash = sha256Hex(plaintext);
  if (computedHash !== item.sha256) {
    throw new Error('Vault integrity failure: decrypted SHA-256 mismatch');
  }
  return {
    meta: sanitizeVaultItem(item),
    content: plaintext.toString('utf8'),
    verifiedSha256: computedHash,
  };
}

export function setVaultLegalHold(state, evidenceId, legalHold) {
  const item = state.vault.items.find((i) => i.id === evidenceId);
  if (!item) throw new Error(`Evidence ${evidenceId} not found`);
  if (item.shredded) throw new Error('Cannot alter legal hold on shredded item');
  const kekRec = state.vault.keks[item.kekId];
  // Re-encrypt with updated live-metadata AAD so legalHold is cryptographically bound
  const oldAad = buildAad(item);
  const plaintext = decryptWithKek(item.ciphertextB64, item.ivHex, item.authTagHex, kekRec.hex, oldAad);
  item.legalHold = Boolean(legalHold);
  const newAad = buildAad(item);
  const enc = encryptWithKek(plaintext, kekRec.hex, newAad);
  item.ivHex = enc.ivHex;
  item.authTagHex = enc.authTagHex;
  item.ciphertextB64 = enc.ciphertextB64;
  return sanitizeVaultItem(item);
}

export function rotateVaultKek(state) {
  const oldKekId = state.vault.activeKekId;
  const newKekId = `kek-${crypto.randomBytes(4).toString('hex')}`;
  const newHex = crypto.randomBytes(32).toString('hex');
  if (state.vault.keks[oldKekId]) {
    state.vault.keks[oldKekId].status = 'retired';
    state.vault.keks[oldKekId].retiredAt = new Date().toISOString();
  }
  state.vault.keks[newKekId] = {
    id: newKekId,
    hex: newHex,
    createdAt: new Date().toISOString(),
    status: 'active',
  };
  state.vault.activeKekId = newKekId;

  let rewrapped = 0;
  for (const item of state.vault.items) {
    if (item.shredded) continue;
    const prevKek = state.vault.keks[item.kekId];
    const aad = buildAad(item);
    const plaintext = decryptWithKek(item.ciphertextB64, item.ivHex, item.authTagHex, prevKek.hex, aad);
    const enc = encryptWithKek(plaintext, newHex, aad);
    item.kekId = newKekId;
    item.ivHex = enc.ivHex;
    item.authTagHex = enc.authTagHex;
    item.ciphertextB64 = enc.ciphertextB64;
    rewrapped += 1;
  }
  return { previousKekId: oldKekId, activeKekId: newKekId, rewrappedCount: rewrapped };
}

export function shredVaultEvidence(state, evidenceId, { requestedBy, approver, totpCode, reason }) {
  const item = state.vault.items.find((i) => i.id === evidenceId);
  if (!item) throw new Error(`Evidence ${evidenceId} not found`);
  if (item.shredded) throw new Error('Evidence is already shredded');
  if (item.legalHold) {
    const err = new Error('Shred blocked: Evidence is under active Legal Hold');
    err.statusCode = 423;
    throw err;
  }
  const retentionActive = Date.now() < Date.parse(item.retentionUntil);
  if (retentionActive) {
    if (!requestedBy || !approver || requestedBy === approver) {
      const err = new Error('Dual-control approval (distinct requestedBy and approver) required to override active 10-year retention lock');
      err.statusCode = 403;
      throw err;
    }
    if (!verifyTotpCode(state.auth.totpSecret, totpCode)) {
      const err = new Error('Invalid 2FA TOTP code for retention-lock shred override');
      err.statusCode = 403;
      throw err;
    }
    if (!reason || String(reason).trim().length < 10) {
      const err = new Error('Shred justification reason (>=10 chars) is required');
      err.statusCode = 400;
      throw err;
    }
  }
  item.ciphertextB64 = '';
  item.ivHex = '';
  item.authTagHex = '';
  item.shredded = true;
  item.shreddedAt = new Date().toISOString();
  item.shredAudit = { requestedBy, approver, reason };
  return sanitizeVaultItem(item);
}
