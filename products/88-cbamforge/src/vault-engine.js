'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex } = require('./security');

function ensureVaultState(state) {
  if (!state.vault) {
    state.vault = {
      activeKekVersion: 1,
      keks: {
        1: crypto.randomBytes(32).toString('hex'),
      },
      installationDeks: {},
      records: [],
    };
  }
  return state.vault;
}

function getKekBuffer(vault, version) {
  const hex = vault.keks[version];
  if (!hex) {
    const err = new Error(`KEK version ${version} not found`);
    err.code = 'KEK_NOT_FOUND';
    err.statusCode = 500;
    throw err;
  }
  return Buffer.from(hex, 'hex');
}

function wrapDek(dekBuf, kekBuf, scopeKey) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
  cipher.setAAD(Buffer.from(`DEK:${scopeKey}`, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('hex'),
    ciphertext: encrypted.toString('hex'),
    tag: tag.toString('hex'),
  };
}

function unwrapDek(wrapped, kekBuf, scopeKey) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, Buffer.from(wrapped.iv, 'hex'));
  decipher.setAAD(Buffer.from(`DEK:${scopeKey}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.tag, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(wrapped.ciphertext, 'hex')), decipher.final()]);
}

function getOrCreateScopeDek(state, scopeKey) {
  const vault = ensureVaultState(state);
  const existing = vault.installationDeks[scopeKey];
  if (existing) {
    const kekBuf = getKekBuffer(vault, existing.kekVersion);
    return unwrapDek(existing.wrapped, kekBuf, scopeKey);
  }
  const dekBuf = crypto.randomBytes(32);
  const kekBuf = getKekBuffer(vault, vault.activeKekVersion);
  vault.installationDeks[scopeKey] = {
    kekVersion: vault.activeKekVersion,
    wrapped: wrapDek(dekBuf, kekBuf, scopeKey),
    createdAt: new Date().toISOString(),
  };
  return dekBuf;
}

function storeVaultDocument(state, input, actor) {
  const vault = ensureVaultState(state);
  const scopeKey = String(input.installationId || input.importerId || 'GLOBAL');
  const memberState = String(input.memberState || 'DE').toUpperCase();
  const docType = String(input.docType || 'VERIFIER_ATTESTATION').toUpperCase();
  const contentStr = typeof input.content === 'string' ? input.content : JSON.stringify(input.content ?? '');
  if (!contentStr) {
    const err = new Error('Vault document content is required');
    err.code = 'VAULT_CONTENT_REQUIRED';
    err.statusCode = 400;
    throw err;
  }
  const dekBuf = getOrCreateScopeDek(state, scopeKey);
  const id = randomId('vlt');
  const aad = `${id}|${scopeKey}|${memberState}|${docType}`;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dekBuf, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(contentStr, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  const retentionYears = Number.isInteger(input.retentionYears) && input.retentionYears >= 4 ? input.retentionYears : 7;
  const now = new Date();
  const retainUntil = new Date(now.getTime() + retentionYears * 365 * 24 * 3600 * 1000).toISOString();

  const record = {
    id,
    scopeKey,
    installationId: input.installationId || null,
    importerId: input.importerId || null,
    memberState,
    docType,
    title: String(input.title || `${docType} Evidence`),
    plaintextSha256: sha256Hex(contentStr),
    byteLength: Buffer.byteLength(contentStr, 'utf8'),
    aad,
    iv: iv.toString('hex'),
    ciphertext: ciphertext.toString('hex'),
    tag: tag.toString('hex'),
    retentionYears,
    retainUntil,
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold ? String(input.legalHoldReason || 'EU CBAM Art. 6 Customs Audit Hold') : null,
    shredded: false,
    shreddedAt: null,
    createdBy: actor?.id || 'system',
    createdAt: now.toISOString(),
  };
  vault.records.push(record);
  return sanitizeVaultRecord(record);
}

function decryptVaultDocument(state, recordId) {
  const vault = ensureVaultState(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error('Vault document not found');
    err.code = 'VAULT_RECORD_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  if (rec.shredded) {
    const err = new Error('Vault document has been irreversibly crypto-shredded');
    err.code = 'VAULT_CRYPTO_SHREDDED';
    err.statusCode = 410;
    throw err;
  }
  try {
    const dekBuf = getOrCreateScopeDek(state, rec.scopeKey);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dekBuf, Buffer.from(rec.iv, 'hex'));
    decipher.setAAD(Buffer.from(rec.aad, 'utf8'));
    decipher.setAuthTag(Buffer.from(rec.tag, 'hex'));
    const plainBuf = Buffer.concat([decipher.update(Buffer.from(rec.ciphertext, 'hex')), decipher.final()]);
    const plaintext = plainBuf.toString('utf8');
    if (sha256Hex(plaintext) !== rec.plaintextSha256) {
      throw new Error('SHA256 mismatch');
    }
    return {
      ...sanitizeVaultRecord(rec),
      content: plaintext,
      integrityVerified: true,
    };
  } catch {
    const err = new Error('AES-256-GCM authentication failed: ciphertext or AAD tampered');
    err.code = 'VAULT_TAMPER_DETECTED';
    err.statusCode = 422;
    throw err;
  }
}

function rotateVaultKek(state) {
  const vault = ensureVaultState(state);
  const nextVersion = vault.activeKekVersion + 1;
  const newKek = crypto.randomBytes(32);
  vault.keks[nextVersion] = newKek.toString('hex');
  let rewrapped = 0;
  for (const [scopeKey, entry] of Object.entries(vault.installationDeks)) {
    const oldKek = getKekBuffer(vault, entry.kekVersion);
    const dekBuf = unwrapDek(entry.wrapped, oldKek, scopeKey);
    entry.wrapped = wrapDek(dekBuf, newKek, scopeKey);
    entry.kekVersion = nextVersion;
    entry.rotatedAt = new Date().toISOString();
    rewrapped += 1;
  }
  vault.activeKekVersion = nextVersion;
  return { activeKekVersion: nextVersion, rewrappedDeks: rewrapped };
}

function setVaultLegalHold(state, recordId, active, reason) {
  const vault = ensureVaultState(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error('Vault document not found');
    err.code = 'VAULT_RECORD_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  if (rec.shredded) {
    const err = new Error('Cannot alter legal hold on shredded document');
    err.code = 'VAULT_CRYPTO_SHREDDED';
    err.statusCode = 410;
    throw err;
  }
  rec.legalHold = Boolean(active);
  rec.legalHoldReason = rec.legalHold ? String(reason || 'Statutory EU CBAM Customs Audit Hold') : null;
  rec.legalHoldUpdatedAt = new Date().toISOString();
  return sanitizeVaultRecord(rec);
}

function cryptoShredVaultDocument(state, recordId) {
  const vault = ensureVaultState(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error('Vault document not found');
    err.code = 'VAULT_RECORD_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  if (rec.legalHold) {
    const err = new Error('Cannot crypto-shred vault document while statutory legal hold is active');
    err.code = 'VAULT_LEGAL_HOLD_ACTIVE';
    err.statusCode = 409;
    throw err;
  }
  if (rec.shredded) {
    const err = new Error('Vault document already crypto-shredded');
    err.code = 'VAULT_CRYPTO_SHREDDED';
    err.statusCode = 410;
    throw err;
  }
  rec.ciphertext = '0'.repeat(64);
  rec.iv = '0'.repeat(24);
  rec.tag = '0'.repeat(32);
  rec.shredded = true;
  rec.shreddedAt = new Date().toISOString();
  return sanitizeVaultRecord(rec);
}

function sanitizeVaultRecord(rec) {
  return {
    id: rec.id,
    scopeKey: rec.scopeKey,
    installationId: rec.installationId,
    importerId: rec.importerId,
    memberState: rec.memberState,
    docType: rec.docType,
    title: rec.title,
    plaintextSha256: rec.plaintextSha256,
    byteLength: rec.byteLength,
    retentionYears: rec.retentionYears,
    retainUntil: rec.retainUntil,
    legalHold: rec.legalHold,
    legalHoldReason: rec.legalHoldReason,
    shredded: rec.shredded,
    shreddedAt: rec.shreddedAt,
    createdBy: rec.createdBy,
    createdAt: rec.createdAt,
  };
}

module.exports = {
  ensureVaultState,
  storeVaultDocument,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  cryptoShredVaultDocument,
  sanitizeVaultRecord,
};
