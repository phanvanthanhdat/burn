'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, appendAudit, actorLabel } = require('./security');

// EU ESPR (EU 2024/1781) Art. 10(4) & Art. 24(4): minimum 5-year unsold-goods record retention + 7-year product compliance technical documentation archive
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
  if (!state.vault.operatorDeks) state.vault.operatorDeks = {};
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

function wrapDek(dekBuf, kekBuf, operatorId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
  cipher.setAAD(Buffer.from(`espr-dek:${operatorId}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ivHex: iv.toString('hex'), ctHex: ct.toString('hex'), tagHex: tag.toString('hex') };
}

function unwrapDek(entry, kekBuf, operatorId) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, Buffer.from(entry.ivHex, 'hex'));
  decipher.setAAD(Buffer.from(`espr-dek:${operatorId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(entry.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(entry.ctHex, 'hex')), decipher.final()]);
}

function getOrCreateOperatorDek(state, operatorId) {
  const vault = ensureVaultState(state);
  const oid = String(operatorId || 'op_default').trim();
  if (!vault.operatorDeks[oid]) {
    const activeKek = getKek(vault, vault.activeKekId);
    const dek = crypto.randomBytes(32);
    const wrapped = wrapDek(dek, Buffer.from(activeKek.keyHex, 'hex'), oid);
    vault.operatorDeks[oid] = {
      operatorId: oid,
      kekId: activeKek.id,
      ...wrapped,
      createdAt: new Date().toISOString(),
    };
  }
  const rec = vault.operatorDeks[oid];
  const kek = getKek(vault, rec.kekId);
  return unwrapDek(rec, Buffer.from(kek.keyHex, 'hex'), oid);
}

function storeVaultDocument(state, actor, input) {
  const vault = ensureVaultState(state);
  const operatorId = String(input.operatorId || 'op_default').trim();
  const productId = input.productId || null;
  let memberState = input.memberState ? String(input.memberState).trim().toUpperCase() : null;
  if (!memberState && operatorId) {
    const op = (state.operators || []).find((o) => o.id === operatorId);
    if (op) memberState = op.memberState;
  }
  memberState = memberState || 'FR';
  const docType = String(input.docType || 'TECHNICAL_FILE').toUpperCase();
  const title = String(input.title || 'EU ESPR 2024/1781 Technical Documentation & Compliance Evidence').trim();
  const content = String(input.content ?? '');

  if (!content) {
    const err = new Error('Vault document content is required');
    err.status = 400;
    err.code = 'EMPTY_VAULT_CONTENT';
    throw err;
  }

  const docId = input.id || randomId('vdoc');
  const dek = getOrCreateOperatorDek(state, operatorId);
  const iv = crypto.randomBytes(12);
  const aadStr = `espr-doc:${docId}:${operatorId}:${docType}`;
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf8'));
  const ct = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  const now = Date.now();
  const record = {
    id: docId,
    operatorId,
    productId,
    memberState,
    docType,
    title,
    aad: aadStr,
    ivHex: iv.toString('hex'),
    ctHex: ct.toString('hex'),
    tagHex: tag.toString('hex'),
    sha256: sha256Hex(content),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold
      ? String(input.legalHoldReason || 'EU ESPR 2024/1781 Art. 10 & Art. 24 7-Year Technical Documentation Hold')
      : null,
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
    memberState,
    targetId: docId,
    details: { docType, title, operatorId, productId, legalHold: record.legalHold, sha256: record.sha256 },
  });
  return sanitizeVaultMeta(record);
}

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    operatorId: doc.operatorId,
    productId: doc.productId,
    memberState: doc.memberState,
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
    const dek = getOrCreateOperatorDek(state, doc.operatorId);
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
      memberState: doc.memberState,
      targetId: doc.id,
      details: { docType: doc.docType, operatorId: doc.operatorId },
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
  for (const [oid, entry] of Object.entries(vault.operatorDeks)) {
    const oldKek = getKek(vault, entry.kekId);
    const dek = unwrapDek(entry, Buffer.from(oldKek.keyHex, 'hex'), oid);
    const wrapped = wrapDek(dek, newKekBuf, oid);
    vault.operatorDeks[oid] = {
      operatorId: oid,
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
    details: { activeKekId: newKekId, rewrappedOperatorDeks: rewrapped, totalKeks: vault.keks.length },
  });
  return { activeKekId: newKekId, rewrappedOperatorDeks: rewrapped, totalKeks: vault.keks.length };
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
  doc.legalHoldReason = doc.legalHold
    ? String(reason || 'EU ESPR 2024/1781 Art. 10 & Art. 24 7-Year Statutory Hold')
    : null;
  appendAudit(state, {
    action: doc.legalHold ? 'vault.legal_hold_enabled' : 'vault.legal_hold_released',
    actor,
    memberState: doc.memberState,
    targetId: doc.id,
    details: { legalHold: doc.legalHold, reason: doc.legalHoldReason },
  });
  return sanitizeVaultMeta(doc);
}

function shredVaultDocument(state, actor, docId) {
  const vault = ensureVaultState(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  if (doc.shredded) {
    const err = new Error('Vault document is already cryptographically shredded');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  if (doc.legalHold) {
    const err = new Error(`Document ${doc.id} is under active legal hold (${doc.legalHoldReason}) and cannot be shredded`);
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  doc.ctHex = '';
  doc.ivHex = '';
  doc.tagHex = '';
  doc.shredded = true;
  doc.shreddedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'vault.document_shredded',
    actor,
    memberState: doc.memberState,
    targetId: doc.id,
    details: { docType: doc.docType, operatorId: doc.operatorId },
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
