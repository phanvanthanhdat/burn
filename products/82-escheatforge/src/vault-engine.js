'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, appendAudit, actorLabel } = require('./security');

const TEN_YEARS_MS = 10 * 365 * 24 * 60 * 60 * 1000;

function ensureVaultState(state) {
  if (!state.vault) state.vault = {};
  if (!Array.isArray(state.vault.keks) || state.vault.keks.length === 0) {
    const kekId = randomId('kek');
    state.vault.keks = [
      {
        id: kekId,
        keyHex: crypto.randomBytes(32).toString('hex'),
        createdAt: new Date().toISOString(),
        active: true,
      },
    ];
    state.vault.activeKekId = kekId;
  }
  if (!state.vault.entityDeks) state.vault.entityDeks = {};
  if (!Array.isArray(state.vault.documents)) state.vault.documents = [];
  return state.vault;
}

function getKek(vault, kekId) {
  const k = vault.keks.find((x) => x.id === kekId);
  if (!k) {
    const err = new Error(`KEK not found: ${kekId}`);
    err.status = 500;
    err.code = 'VAULT_KEK_NOT_FOUND';
    throw err;
  }
  return k;
}

function wrapDek(dekBuf, kekBuf, entityId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
  cipher.setAAD(Buffer.from(`ef-dek:${entityId}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ivHex: iv.toString('hex'), ctHex: ct.toString('hex'), tagHex: tag.toString('hex') };
}

function unwrapDek(entry, kekBuf, entityId) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, Buffer.from(entry.ivHex, 'hex'));
  decipher.setAAD(Buffer.from(`ef-dek:${entityId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(entry.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(entry.ctHex, 'hex')), decipher.final()]);
}

function getOrCreateEntityDek(state, entityId) {
  const vault = ensureVaultState(state);
  const eid = String(entityId || 'default_holder').trim();
  if (!vault.entityDeks[eid]) {
    const activeKek = getKek(vault, vault.activeKekId);
    const dek = crypto.randomBytes(32);
    const wrapped = wrapDek(dek, Buffer.from(activeKek.keyHex, 'hex'), eid);
    vault.entityDeks[eid] = {
      entityId: eid,
      kekId: activeKek.id,
      ...wrapped,
      createdAt: new Date().toISOString(),
    };
  }
  const rec = vault.entityDeks[eid];
  const kek = getKek(vault, rec.kekId);
  return unwrapDek(rec, Buffer.from(kek.keyHex, 'hex'), eid);
}

function storeVaultDocument(state, actor, input) {
  const vault = ensureVaultState(state);
  const entityId = String(input.entityId || 'ent_meridian_us').trim();
  const stateCode = input.stateCode ? String(input.stateCode).trim().toUpperCase() : null;
  const itemId = input.itemId || null;
  const filingId = input.filingId || null;
  const docType = String(input.docType || 'DUE_DILIGENCE_CERTIFIED_MAIL').toUpperCase();
  const title = String(input.title || 'RUUPA Unclaimed Property Evidence').trim();
  const content = String(input.content ?? '');

  if (!content) {
    const err = new Error('Vault document content is required');
    err.status = 400;
    err.code = 'EMPTY_VAULT_CONTENT';
    throw err;
  }

  const docId = input.id || randomId('vdoc');
  const dek = getOrCreateEntityDek(state, entityId);
  const iv = crypto.randomBytes(12);
  const aadStr = `ef-doc:${docId}:${entityId}:${docType}`;
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf8'));
  const ct = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  const record = {
    id: docId,
    entityId,
    stateCode,
    itemId,
    filingId,
    docType,
    title,
    sha256: sha256Hex(content),
    byteLength: Buffer.byteLength(content, 'utf8'),
    ivHex: iv.toString('hex'),
    ciphertextHex: ct.toString('hex'),
    authTagHex: tag.toString('hex'),
    aadStr,
    legalHold: input.legalHold !== undefined ? Boolean(input.legalHold) : true,
    retentionUntil: new Date(Date.now() + TEN_YEARS_MS).toISOString(),
    shredded: false,
    shreddedAt: null,
    uploadedBy: actorLabel(actor),
    uploadedAt: new Date().toISOString(),
  };

  vault.documents.push(record);
  appendAudit(state, {
    action: 'vault.document_stored',
    actor,
    stateCode,
    targetId: docId,
    details: { entityId, docType, itemId, filingId, sha256: record.sha256, legalHold: record.legalHold },
  });

  return sanitizeVaultMeta(record);
}

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    entityId: doc.entityId,
    stateCode: doc.stateCode,
    itemId: doc.itemId,
    filingId: doc.filingId,
    docType: doc.docType,
    title: doc.title,
    sha256: doc.sha256,
    byteLength: doc.byteLength,
    legalHold: doc.legalHold,
    retentionUntil: doc.retentionUntil,
    shredded: doc.shredded,
    shreddedAt: doc.shreddedAt,
    uploadedBy: doc.uploadedBy,
    uploadedAt: doc.uploadedAt,
  };
}

function decryptVaultDocument(state, actor, docId) {
  const vault = ensureVaultState(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  if (doc.shredded) {
    const err = new Error('Vault document has been irreversibly crypto-shredded');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }

  try {
    const dek = getOrCreateEntityDek(state, doc.entityId);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(doc.ivHex, 'hex'));
    decipher.setAAD(Buffer.from(doc.aadStr, 'utf8'));
    decipher.setAuthTag(Buffer.from(doc.authTagHex, 'hex'));
    const pt = Buffer.concat([decipher.update(Buffer.from(doc.ciphertextHex, 'hex')), decipher.final()]);
    const text = pt.toString('utf8');
    if (sha256Hex(text) !== doc.sha256) {
      throw new Error('SHA256 mismatch');
    }
    appendAudit(state, {
      action: 'vault.document_decrypted',
      actor,
      stateCode: doc.stateCode,
      targetId: doc.id,
      details: { entityId: doc.entityId, docType: doc.docType },
    });
    return { ...sanitizeVaultMeta(doc), content: text };
  } catch {
    const err = new Error('Vault AES-256-GCM authentication failed — ciphertext or AAD tampered');
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
}

function rotateVaultKek(state, actor) {
  const vault = ensureVaultState(state);
  const prevKekId = vault.activeKekId;
  const newKekId = randomId('kek');
  const newKekBuf = crypto.randomBytes(32);
  vault.keks.forEach((k) => { k.active = false; });
  vault.keks.push({
    id: newKekId,
    keyHex: newKekBuf.toString('hex'),
    createdAt: new Date().toISOString(),
    active: true,
  });
  vault.activeKekId = newKekId;

  let rewrapped = 0;
  for (const [eid, rec] of Object.entries(vault.entityDeks)) {
    const oldKek = getKek(vault, rec.kekId);
    const dek = unwrapDek(rec, Buffer.from(oldKek.keyHex, 'hex'), eid);
    const wrapped = wrapDek(dek, newKekBuf, eid);
    vault.entityDeks[eid] = {
      ...rec,
      kekId: newKekId,
      ...wrapped,
      rotatedAt: new Date().toISOString(),
    };
    rewrapped++;
  }

  appendAudit(state, {
    action: 'vault.kek_rotated',
    actor,
    targetId: newKekId,
    details: { previousKekId: prevKekId, activeKekId: newKekId, rewrappedDeks: rewrapped },
  });
  return { activeKekId: newKekId, previousKekId: prevKekId, rewrappedDeks: rewrapped };
}

function setLegalHold(state, actor, docId, active, reason = '') {
  const vault = ensureVaultState(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  doc.legalHold = Boolean(active);
  doc.legalHoldReason = String(reason || '').trim();
  appendAudit(state, {
    action: active ? 'vault.legal_hold_enabled' : 'vault.legal_hold_released',
    actor,
    stateCode: doc.stateCode,
    targetId: doc.id,
    details: { reason: doc.legalHoldReason },
  });
  return sanitizeVaultMeta(doc);
}

function shredVaultDocument(state, actor, docId) {
  const vault = ensureVaultState(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  if (doc.legalHold) {
    const err = new Error('Cannot crypto-shred vault document while 10-year RUUPA statutory legal hold is active');
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  if (doc.shredded) {
    const err = new Error('Vault document already shredded');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  doc.ciphertextHex = '';
  doc.ivHex = '';
  doc.authTagHex = '';
  doc.shredded = true;
  doc.shreddedAt = new Date().toISOString();
  doc.shreddedBy = actorLabel(actor);

  appendAudit(state, {
    action: 'vault.document_shredded',
    actor,
    stateCode: doc.stateCode,
    targetId: doc.id,
    details: { entityId: doc.entityId, docType: doc.docType },
  });
  return sanitizeVaultMeta(doc);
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
