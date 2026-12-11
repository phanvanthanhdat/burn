'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, appendAudit, actorLabel } = require('./security');

const SEVEN_YEARS_MS = 7 * 365 * 24 * 60 * 60 * 1000;

function ensureVaultState(state) {
  if (!state.vault) {
    const kekId = `kek_${crypto.randomBytes(4).toString('hex')}`;
    state.vault = {
      activeKekId: kekId,
      keks: {
        [kekId]: {
          id: kekId,
          keyHex: crypto.randomBytes(32).toString('hex'),
          createdAt: new Date().toISOString(),
          status: 'ACTIVE',
        },
      },
      licensorDeks: {},
      documents: [],
    };
  }
  return state.vault;
}

function wrapDek(dekBuf, kekHex, licensorId, kekId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(Buffer.from(`rf-dek:${licensorId}:${kekId}`, 'utf8'));
  const enc = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    kekId,
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    wrappedHex: enc.toString('hex'),
  };
}

function unwrapDek(wrappedRecord, keks, licensorId) {
  const kek = keks[wrappedRecord.kekId];
  if (!kek) {
    const err = new Error('KEK missing for licensor DEK');
    err.status = 500;
    err.code = 'VAULT_KEK_MISSING';
    throw err;
  }
  try {
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      Buffer.from(kek.keyHex, 'hex'),
      Buffer.from(wrappedRecord.ivHex, 'hex')
    );
    decipher.setAAD(Buffer.from(`rf-dek:${licensorId}:${wrappedRecord.kekId}`, 'utf8'));
    decipher.setAuthTag(Buffer.from(wrappedRecord.tagHex, 'hex'));
    return Buffer.concat([decipher.update(Buffer.from(wrappedRecord.wrappedHex, 'hex')), decipher.final()]);
  } catch {
    const err = new Error('DEK authentication tag mismatch — vault tamper detected');
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
}

function getOrCreateLicensorDek(state, licensorId) {
  const vault = ensureVaultState(state);
  if (vault.licensorDeks[licensorId]) {
    return unwrapDek(vault.licensorDeks[licensorId], vault.keks, licensorId);
  }
  const dek = crypto.randomBytes(32);
  const kek = vault.keks[vault.activeKekId];
  vault.licensorDeks[licensorId] = wrapDek(dek, kek.keyHex, licensorId, kek.id);
  return dek;
}

function storeVaultDocument(state, actor, input) {
  const vault = ensureVaultState(state);
  const licensorId = String(input.licensorId || '').trim();
  const docType = String(input.docType || 'LICENSE_AGREEMENT').toUpperCase();
  const title = String(input.title || `${docType} Evidence`).trim();
  const contentText = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || '');
  if (!licensorId || !contentText) {
    const err = new Error('licensorId and content are required');
    err.status = 400;
    err.code = 'INVALID_VAULT_INPUT';
    throw err;
  }

  const docId = input.id || randomId('vdoc');
  const dek = getOrCreateLicensorDek(state, licensorId);
  const iv = crypto.randomBytes(12);
  const aadStr = `rf-doc:${docId}:${licensorId}:${docType}`;
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf8'));
  const plainBuf = Buffer.from(contentText, 'utf8');
  const cipherBuf = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const createdAt = input.createdAt || new Date().toISOString();
  const retentionUntil = input.retentionUntil || new Date(Date.parse(createdAt) + SEVEN_YEARS_MS).toISOString();

  const record = {
    id: docId,
    licensorId,
    agreementId: input.agreementId || null,
    docType,
    title,
    mimeType: input.mimeType || 'text/plain',
    sha256: sha256Hex(plainBuf),
    byteLength: plainBuf.length,
    ivHex: iv.toString('hex'),
    tagHex: authTag.toString('hex'),
    ciphertextHex: cipherBuf.toString('hex'),
    aad: aadStr,
    kekIdAtWrite: vault.licensorDeks[licensorId].kekId,
    legalHold: input.legalHold !== undefined ? Boolean(input.legalHold) : true,
    legalHoldReason: input.legalHoldReason || '7-Year IP Licensing, Royalty Audit & Tax Treaty Retention Policy',
    retentionUntil,
    shredded: false,
    shreddedAt: null,
    uploadedBy: actorLabel(actor),
    createdAt,
  };

  vault.documents.push(record);
  appendAudit(state, {
    action: 'vault.document_stored',
    actor,
    licensorId,
    targetId: docId,
    details: { docType, title, sha256: record.sha256, legalHold: record.legalHold },
  });
  return sanitizeVaultMeta(record);
}

function sanitizeVaultMeta(rec) {
  return {
    id: rec.id,
    licensorId: rec.licensorId,
    agreementId: rec.agreementId,
    docType: rec.docType,
    title: rec.title,
    mimeType: rec.mimeType,
    sha256: rec.sha256,
    byteLength: rec.byteLength,
    kekIdAtWrite: rec.kekIdAtWrite,
    legalHold: rec.legalHold,
    legalHoldReason: rec.legalHoldReason,
    retentionUntil: rec.retentionUntil,
    shredded: rec.shredded,
    shreddedAt: rec.shreddedAt,
    uploadedBy: rec.uploadedBy,
    createdAt: rec.createdAt,
  };
}

function decryptVaultDocument(state, actor, docId) {
  const vault = ensureVaultState(state);
  const rec = vault.documents.find((d) => d.id === docId);
  if (!rec) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error('Vault document has been cryptographically shredded');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  const dek = getOrCreateLicensorDek(state, rec.licensorId);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(rec.ivHex, 'hex'));
    decipher.setAAD(Buffer.from(rec.aad, 'utf8'));
    decipher.setAuthTag(Buffer.from(rec.tagHex, 'hex'));
    const plain = Buffer.concat([decipher.update(Buffer.from(rec.ciphertextHex, 'hex')), decipher.final()]);
    const content = plain.toString('utf8');
    if (sha256Hex(plain) !== rec.sha256) {
      const err = new Error('Vault content SHA-256 mismatch');
      err.status = 422;
      err.code = 'VAULT_TAMPER_DETECTED';
      throw err;
    }
    appendAudit(state, {
      action: 'vault.document_decrypted',
      actor,
      licensorId: rec.licensorId,
      targetId: rec.id,
      details: { docType: rec.docType },
    });
    return {
      ...sanitizeVaultMeta(rec),
      content,
    };
  } catch (e) {
    if (e.code === 'VAULT_TAMPER_DETECTED') throw e;
    const err = new Error('AES-256-GCM authentication failed — ciphertext or AAD tampered');
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
}

function rotateVaultKek(state, actor) {
  const vault = ensureVaultState(state);
  const prevKekId = vault.activeKekId;
  if (vault.keks[prevKekId]) {
    vault.keks[prevKekId].status = 'ROTATED';
    vault.keks[prevKekId].rotatedAt = new Date().toISOString();
  }
  const newKekId = `kek_${crypto.randomBytes(4).toString('hex')}`;
  const newKeyHex = crypto.randomBytes(32).toString('hex');
  vault.keks[newKekId] = {
    id: newKekId,
    keyHex: newKeyHex,
    createdAt: new Date().toISOString(),
    status: 'ACTIVE',
  };
  vault.activeKekId = newKekId;

  let rewrappedCount = 0;
  for (const [licensorId, wrapped] of Object.entries(vault.licensorDeks)) {
    const dek = unwrapDek(wrapped, vault.keks, licensorId);
    vault.licensorDeks[licensorId] = wrapDek(dek, newKeyHex, licensorId, newKekId);
    rewrappedCount++;
  }

  appendAudit(state, {
    action: 'vault.kek_rotated',
    actor,
    targetId: newKekId,
    details: { previousKekId: prevKekId, activeKekId: newKekId, rewrappedDeks: rewrappedCount },
  });
  return {
    previousKekId: prevKekId,
    activeKekId: newKekId,
    rewrappedDeks: rewrappedCount,
  };
}

function setLegalHold(state, actor, docId, legalHold, reason = '') {
  const vault = ensureVaultState(state);
  const rec = vault.documents.find((d) => d.id === docId);
  if (!rec) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error('Cannot alter legal hold on shredded document');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  rec.legalHold = Boolean(legalHold);
  if (reason) rec.legalHoldReason = String(reason);
  appendAudit(state, {
    action: rec.legalHold ? 'vault.legal_hold_enabled' : 'vault.legal_hold_released',
    actor,
    licensorId: rec.licensorId,
    targetId: rec.id,
    details: { legalHold: rec.legalHold, reason: rec.legalHoldReason },
  });
  return sanitizeVaultMeta(rec);
}

function shredVaultDocument(state, actor, docId) {
  const vault = ensureVaultState(state);
  const rec = vault.documents.find((d) => d.id === docId);
  if (!rec) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error('Vault document already shredded');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  if (rec.legalHold) {
    const err = new Error(`Document ${docId} is protected under statutory legal hold (${rec.legalHoldReason})`);
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  rec.ciphertextHex = '';
  rec.ivHex = '';
  rec.tagHex = '';
  rec.shredded = true;
  rec.shreddedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'vault.document_shredded',
    actor,
    licensorId: rec.licensorId,
    targetId: rec.id,
    details: { docType: rec.docType, shreddedAt: rec.shreddedAt },
  });
  return sanitizeVaultMeta(rec);
}

module.exports = {
  ensureVaultState,
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument,
};
