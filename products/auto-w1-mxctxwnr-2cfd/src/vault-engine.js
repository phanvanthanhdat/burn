import crypto from 'node:crypto';
import { generateId, sha256Hex } from './security.js';

const MIN_RETENTION_DAYS = 5479; // 15 years (including leap days)

function buildVaultAad(meta) {
  return Buffer.from(
    [
      meta.record_id,
      meta.cable_system_id,
      meta.classification,
      meta.evidence_type,
      meta.retention_until,
      String(Boolean(meta.legal_hold))
    ].join('|'),
    'utf8'
  );
}

function encryptWithKek(plaintextBuf, kekHex, meta) {
  const iv = crypto.randomBytes(12);
  const key = Buffer.from(kekHex, 'hex');
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(buildVaultAad(meta));
  const encrypted = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv_b64: iv.toString('base64'),
    ciphertext_b64: encrypted.toString('base64'),
    auth_tag_b64: tag.toString('base64')
  };
}

function decryptWithKek(record, kekHex) {
  const key = Buffer.from(kekHex, 'hex');
  const iv = Buffer.from(record.iv_b64, 'base64');
  const tag = Buffer.from(record.auth_tag_b64, 'base64');
  const ciphertext = Buffer.from(record.ciphertext_b64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(buildVaultAad(record));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function storeVaultEvidence(store, input, actor = 'operator') {
  const retentionDays = Math.max(MIN_RETENTION_DAYS, Number(input.retention_days || MIN_RETENTION_DAYS));
  const createdAt = new Date();
  const retentionUntil = new Date(createdAt.getTime() + retentionDays * 86400 * 1000).toISOString();
  const activeKek = store.getActiveKek();
  const payloadStr = typeof input.payload === 'string' ? input.payload : JSON.stringify(input.payload ?? {});
  const payloadBuf = Buffer.from(payloadStr, 'utf8');

  const meta = {
    record_id: generateId('ev'),
    cable_system_id: String(input.cable_system_id || 'PLATFORM'),
    classification: String(input.classification || 'REGULATORY_RESTRICTED'),
    evidence_type: String(input.evidence_type || 'AS_BUILT_ROUTE_AND_OT_AUDIT'),
    retention_days: retentionDays,
    retention_until: retentionUntil,
    legal_hold: Boolean(input.legal_hold),
    created_at: createdAt.toISOString(),
    created_by: String(actor),
    kek_id: activeKek.kek_id,
    plaintext_sha256: sha256Hex(payloadBuf),
    shredded: false
  };

  const enc = encryptWithKek(payloadBuf, activeKek.key_hex, meta);
  const record = { ...meta, ...enc };
  store.state.vault_records.push(record);
  store.appendAudit('VAULT_EVIDENCE_STORED', actor, {
    record_id: record.record_id,
    cable_system_id: record.cable_system_id,
    retention_days: retentionDays,
    kek_id: activeKek.kek_id
  });
  store.save();
  return record;
}

export function retrieveVaultEvidence(store, recordId) {
  const record = store.state.vault_records.find((r) => r.record_id === recordId);
  if (!record) return { ok: false, status: 404, error: 'VAULT_RECORD_NOT_FOUND' };
  if (record.shredded) return { ok: false, status: 410, error: 'VAULT_RECORD_CRYPTO_SHREDDED' };
  const kek = store.getKekById(record.kek_id);
  if (!kek) return { ok: false, status: 500, error: 'KEK_NOT_FOUND' };
  try {
    const plainBuf = decryptWithKek(record, kek.key_hex);
    return {
      ok: true,
      record: {
        record_id: record.record_id,
        cable_system_id: record.cable_system_id,
        classification: record.classification,
        evidence_type: record.evidence_type,
        retention_days: record.retention_days,
        retention_until: record.retention_until,
        legal_hold: record.legal_hold,
        kek_id: record.kek_id,
        plaintext_sha256: record.plaintext_sha256,
        payload: plainBuf.toString('utf8')
      }
    };
  } catch (err) {
    return { ok: false, status: 409, error: 'VAULT_AAD_OR_GCM_TAMPER_DETECTED', detail: err.message };
  }
}

export function setVaultLegalHold(store, recordId, legalHold, actor = 'legal-counsel') {
  const record = store.state.vault_records.find((r) => r.record_id === recordId);
  if (!record) return { ok: false, status: 404, error: 'VAULT_RECORD_NOT_FOUND' };
  if (record.shredded) return { ok: false, status: 410, error: 'VAULT_RECORD_CRYPTO_SHREDDED' };
  const kek = store.getKekById(record.kek_id);
  if (!kek) return { ok: false, status: 500, error: 'KEK_NOT_FOUND' };
  let plainBuf;
  try {
    plainBuf = decryptWithKek(record, kek.key_hex);
  } catch (err) {
    return { ok: false, status: 409, error: 'VAULT_AAD_OR_GCM_TAMPER_DETECTED', detail: err.message };
  }
  record.legal_hold = Boolean(legalHold);
  const activeKek = store.getActiveKek();
  const enc = encryptWithKek(plainBuf, activeKek.key_hex, record);
  record.kek_id = activeKek.kek_id;
  record.iv_b64 = enc.iv_b64;
  record.ciphertext_b64 = enc.ciphertext_b64;
  record.auth_tag_b64 = enc.auth_tag_b64;
  store.appendAudit('VAULT_LEGAL_HOLD_UPDATED', actor, {
    record_id: recordId,
    legal_hold: record.legal_hold
  });
  store.save();
  return { ok: true, record_id: recordId, legal_hold: record.legal_hold, kek_id: record.kek_id };
}

export function rotateVaultKek(store, actor = 'security-admin') {
  // Pre-decrypt all active records before mutating KEK state so tampered records cannot cause partial rotation
  const decryptedPairs = [];
  for (const record of store.state.vault_records) {
    if (record.shredded) continue;
    const prevKek = store.getKekById(record.kek_id);
    if (!prevKek) {
      throw Object.assign(new Error('KEK_NOT_FOUND'), { status: 500 });
    }
    try {
      decryptedPairs.push([record, decryptWithKek(record, prevKek.key_hex)]);
    } catch {
      throw Object.assign(new Error('VAULT_AAD_OR_GCM_TAMPER_DETECTED'), { status: 409 });
    }
  }

  const oldKek = store.getActiveKek();
  if (oldKek) oldKek.status = 'RETIRED';
  const nextNum = store.state.keys.keks.length + 1;
  const newKek = {
    kek_id: `kek-subsea-v${nextNum}`,
    key_hex: crypto.randomBytes(32).toString('hex'),
    status: 'ACTIVE',
    created_at: new Date().toISOString()
  };
  store.state.keys.keks.push(newKek);
  store.state.keys.active_kek_id = newKek.kek_id;

  let reencrypted = 0;
  for (const [record, plainBuf] of decryptedPairs) {
    const enc = encryptWithKek(plainBuf, newKek.key_hex, record);
    record.kek_id = newKek.kek_id;
    record.iv_b64 = enc.iv_b64;
    record.ciphertext_b64 = enc.ciphertext_b64;
    record.auth_tag_b64 = enc.auth_tag_b64;
    reencrypted += 1;
  }

  store.appendAudit('VAULT_KEK_ROTATED', actor, {
    old_kek_id: oldKek?.kek_id || null,
    new_kek_id: newKek.kek_id,
    reencrypted_records: reencrypted
  });
  store.save();
  return { old_kek_id: oldKek?.kek_id || null, new_kek_id: newKek.kek_id, reencrypted_records: reencrypted };
}

export function shredVaultEvidence(store, recordId, { actor, approver_id, totpValid }) {
  const record = store.state.vault_records.find((r) => r.record_id === recordId);
  if (!record) return { ok: false, status: 404, error: 'VAULT_RECORD_NOT_FOUND' };
  if (record.legal_hold) {
    return {
      ok: false,
      status: 423,
      error: 'LEGAL_HOLD_ACTIVE_SHRED_LOCKED',
      message: 'Evidence record is under active regulatory Legal Hold (HTTP 423)'
    };
  }
  if (!actor || !approver_id || actor === approver_id) {
    return { ok: false, status: 400, error: 'DUAL_CONTROL_REQUIRED' };
  }
  if (!totpValid) {
    return { ok: false, status: 401, error: 'INVALID_TOTP_2FA' };
  }
  record.shredded = true;
  record.shredded_at = new Date().toISOString();
  record.ciphertext_b64 = '';
  record.iv_b64 = '';
  record.auth_tag_b64 = '';
  store.appendAudit('VAULT_EVIDENCE_SHREDDED', actor, { record_id: recordId, approver_id });
  store.save();
  return { ok: true, record_id: recordId, shredded: true };
}

export function auditVaultIntegrity(store) {
  let verified = 0;
  let shredded = 0;
  const tampered = [];
  for (const record of store.state.vault_records) {
    if (record.shredded) {
      shredded += 1;
      continue;
    }
    const kek = store.getKekById(record.kek_id);
    if (!kek) {
      tampered.push(record.record_id);
      continue;
    }
    try {
      decryptWithKek(record, kek.key_hex);
      verified += 1;
    } catch {
      tampered.push(record.record_id);
    }
  }
  return {
    valid: tampered.length === 0,
    active_kek_id: store.state.keys.active_kek_id,
    verified_records: verified,
    shredded_records: shredded,
    tampered_records: tampered
  };
}
