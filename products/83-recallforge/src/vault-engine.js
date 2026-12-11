'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, appendAudit, actorLabel } = require('./security');

const SEVEN_YEARS_MS = 7 * 365 * 24 * 60 * 60 * 1000;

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
  cipher.setAAD(Buffer.from(`rf-dek:${entityId}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ivHex: iv.toString('hex'), ctHex: ct.toString('hex'), tagHex: tag.toString('hex') };
}

function unwrapDek(entry, kekBuf, entityId) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, Buffer.from(entry.ivHex, 'hex'));
  decipher.setAAD(Buffer.from(`rf-dek:${entityId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(entry.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(entry.ctHex, 'hex')), decipher.final()]);
}

function getOrCreateEntityDek(state, entityId) {
  const vault = ensureVaultState(state);
  const eid = String(entityId || 'oem_primary').trim();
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
  const entityId = String(input.entityId || 'oem_apex_hardware').trim();
  const region = input.region ? String(input.region).trim().toUpperCase() : 'US';
  const recallId = input.recallId || null;
  const shipmentId = input.shipmentId || null;
  const docType = String(input.docType || 'HHE_LAB_REPORT').toUpperCase();
  const title = String(input.title || 'FDA/CPSC Recall Regulatory Evidence').trim();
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
  const aadStr = `rf-doc:${docId}:${entityId}:${docType}`;
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf8'));
  const ct = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  const now = Date.now();
  const record = {
    id: docId,
    entityId,
    region,
    recallId,
    shipmentId,
    docType,
    title,
    aad: aadStr,
    ivHex: iv.toString('hex'),
    ctHex: ct.toString('hex'),
    tagHex: tag.toString('hex'),
    sha256: sha256Hex(content),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold ? String(input.legalHoldReason || 'FDA/CPSC 7-Year Statutory Retention') : null,
    retentionUntil: new Date(now + SEVEN_YEARS_MS).toISOString(),
    shredded: false,
    shreddedAt: null,
    createdBy: actorLabel(actor),
    createdAt: new Date(now).toISOString(),
  };

  vault.documents.push(record);
  appendAudit(state, {
    action: 'vault.document_stored',
    actor,
    region,
    targetId: docId,
    details: { docType, title, recallId, legalHold: record.legalHold, sha256: record.sha256 },
  });
  return sanitizeVaultMeta(record);
}

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    entityId: doc.entityId,
    region: doc.region,
    recallId: doc.recallId,
    shipmentId: doc.shipmentId,
    docType: doc.docType,
    title: doc.title,
    sha256: doc.sha256,
    sizeBytes: doc.sizeBytes,
    legalHold: doc.legalHold,
    legalHoldReason: doc.legalHoldReason,
    retentionUntil: doc.retentionUntil,
    shredded: doc.shredded,
    shreddedAt: doc.shreddedAt,
    createdBy: doc.createdBy,
    createdAt: doc.createdAt,
  };
}

function decryptVaultDocument(state, actor, docId) {
  const vault = ensureVaultState(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  if (doc.shredded) {
    const err = new Error('Vault document has been cryptographically shredded');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  try {
    const dek = getOrCreateEntityDek(state, doc.entityId);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(doc.ivHex, 'hex'));
    decipher.setAAD(Buffer.from(doc.aad, 'utf8'));
    decipher.setAuthTag(Buffer.from(doc.tagHex, 'hex'));
    const pt = Buffer.concat([decipher.update(Buffer.from(doc.ctHex, 'hex')), decipher.final()]).toString('utf8');
    if (sha256Hex(pt) !== doc.sha256) {
      throw new Error('Digest mismatch');
    }
    appendAudit(state, {
      action: 'vault.document_decrypted',
      actor,
      region: doc.region,
      targetId: doc.id,
      details: { docType: doc.docType, recallId: doc.recallId },
    });
    return { meta: sanitizeVaultMeta(doc), content: pt };
  } catch {
    const err = new Error('AES-256-GCM AAD authentication failed — vault tamper detected');
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
}

function rotateVaultKek(state, actor) {
  const vault = ensureVaultState(state);
  const newKekId = randomId('kek');
  const newKekBuf = crypto.randomBytes(32);
  const newKekRecord = {
    id: newKekId,
    keyHex: newKekBuf.toString('hex'),
    createdAt: new Date().toISOString(),
    active: true,
  };
  for (const k of vault.keks) k.active = false;
  vault.keks.push(newKekRecord);
  vault.activeKekId = newKekId;

  let rewrapped = 0;
  for (const [eid, entry] of Object.entries(vault.entityDeks)) {
    const oldKek = getKek(vault, entry.kekId);
    const dek = unwrapDek(entry, Buffer.from(oldKek.keyHex, 'hex'), eid);
    const wrapped = wrapDek(dek, newKekBuf, eid);
    vault.entityDeks[eid] = {
      entityId: eid,
      kekId: newKekId,
      ...wrapped,
      createdAt: entry.createdAt,
      rotatedAt: new Date().toISOString(),
    };
    rewrapped += 1;
  }

  appendAudit(state, {
    action: 'vault.kek_rotated',
    actor,
    targetId: newKekId,
    details: { activeKekId: newKekId, rewrappedEntityDeks: rewrapped, totalKeks: vault.keks.length },
  });
  return { activeKekId: newKekId, rewrappedEntityDeks: rewrapped, totalKeks: vault.keks.length };
}

function setLegalHold(state, actor, docId, enabled, reason) {
  const vault = ensureVaultState(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  if (doc.shredded) {
    const err = new Error('Cannot alter legal hold on shredded document');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  doc.legalHold = Boolean(enabled);
  doc.legalHoldReason = doc.legalHold ? String(reason || 'FDA/CPSC 7-Year Regulatory Inspection Hold') : null;
  appendAudit(state, {
    action: doc.legalHold ? 'vault.legal_hold_enabled' : 'vault.legal_hold_released',
    actor,
    region: doc.region,
    targetId: doc.id,
    details: { legalHold: doc.legalHold, reason: doc.legalHoldReason },
  });
  return sanitizeVaultMeta(doc);
}

function shredVaultDocument(state, actor, docId, reason) {
  const vault = ensureVaultState(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  if (doc.legalHold) {
    const err = new Error('Document is under active 7-year FDA/CPSC/EU MDR legal hold and cannot be shredded');
    err.status = 409;
    err.code = 'VAULT_LEGAL_HOLD_ACTIVE';
    throw err;
  }
  if (doc.shredded) {
    const err = new Error('Vault document is already shredded');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  doc.ivHex = '';
  doc.ctHex = '';
  doc.tagHex = '';
  doc.shredded = true;
  doc.shreddedAt = new Date().toISOString();
  doc.shredReason = String(reason || 'Retention schedule satisfied');
  appendAudit(state, {
    action: 'vault.document_shredded',
    actor,
    region: doc.region,
    targetId: doc.id,
    details: { reason: doc.shredReason },
  });
  return sanitizeVaultMeta(doc);
}

module.exports = {
  SEVEN_YEARS_MS,
  ensureVaultState,
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument,
};
