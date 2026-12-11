'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, appendAudit, actorLabel } = require('./security');

// EU 2023/1542 Art. 38(3) mandates 10-year retention of EU technical documentation & Declaration of Conformity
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
  if (!state.vault.partnerDeks) state.vault.partnerDeks = {};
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

function wrapDek(dekBuf, kekBuf, partnerId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
  cipher.setAAD(Buffer.from(`bp-dek:${partnerId}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ivHex: iv.toString('hex'), ctHex: ct.toString('hex'), tagHex: tag.toString('hex') };
}

function unwrapDek(entry, kekBuf, partnerId) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, Buffer.from(entry.ivHex, 'hex'));
  decipher.setAAD(Buffer.from(`bp-dek:${partnerId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(entry.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(entry.ctHex, 'hex')), decipher.final()]);
}

function getOrCreatePartnerDek(state, partnerId) {
  const vault = ensureVaultState(state);
  const pid = String(partnerId || 'prt_default').trim();
  if (!vault.partnerDeks[pid]) {
    const activeKek = getKek(vault, vault.activeKekId);
    const dek = crypto.randomBytes(32);
    const wrapped = wrapDek(dek, Buffer.from(activeKek.keyHex, 'hex'), pid);
    vault.partnerDeks[pid] = {
      partnerId: pid,
      kekId: activeKek.id,
      ...wrapped,
      createdAt: new Date().toISOString(),
    };
  }
  const rec = vault.partnerDeks[pid];
  const kek = getKek(vault, rec.kekId);
  return unwrapDek(rec, Buffer.from(kek.keyHex, 'hex'), pid);
}

function storeVaultDocument(state, actor, input) {
  const vault = ensureVaultState(state);
  const partnerId = String(input.partnerId || 'prt_default').trim();
  const batteryId = input.batteryId || null;
  let regionCode = input.regionCode ? String(input.regionCode).trim().toUpperCase() : null;
  if (!regionCode && partnerId) {
    const prt = (state.partners || []).find((p) => p.id === partnerId);
    if (prt) regionCode = prt.regionCode;
  }
  if (!regionCode && batteryId) {
    const bat = (state.batteries || []).find((b) => b.id === batteryId);
    if (bat) regionCode = bat.regionCode;
  }
  regionCode = regionCode || 'DACH';
  const docType = String(input.docType || 'CELL_TECHNICAL_DOSSIER').toUpperCase();
  const title = String(input.title || 'EU 2023/1542 Art. 38 Technical Documentation & Cell Spec').trim();
  const content = String(input.content ?? '');

  if (!content) {
    const err = new Error('Vault document content is required');
    err.status = 400;
    err.code = 'EMPTY_VAULT_CONTENT';
    throw err;
  }

  const docId = input.id || randomId('vdoc');
  const dek = getOrCreatePartnerDek(state, partnerId);
  const iv = crypto.randomBytes(12);
  const aadStr = `bp-doc:${docId}:${partnerId}:${docType}`;
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf8'));
  const ct = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  const now = Date.now();
  const record = {
    id: docId,
    partnerId,
    batteryId,
    regionCode,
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
      ? String(input.legalHoldReason || 'EU 2023/1542 Art. 38(3) 10-Year Statutory Technical Dossier Hold')
      : null,
    retentionUntil: new Date(now + TEN_YEARS_MS).toISOString(),
    shredded: false,
    shreddedAt: null,
    createdBy: actorLabel(actor),
    createdAt: new Date(now).toISOString(),
  };

  vault.documents.push(record);
  appendAudit(state, {
    action: 'vault.document_stored',
    actor,
    regionCode,
    targetId: docId,
    details: { docType, title, partnerId, batteryId, legalHold: record.legalHold, sha256: record.sha256 },
  });
  return sanitizeVaultMeta(record);
}

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    partnerId: doc.partnerId,
    batteryId: doc.batteryId,
    regionCode: doc.regionCode,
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
    const dek = getOrCreatePartnerDek(state, doc.partnerId);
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
      regionCode: doc.regionCode,
      targetId: doc.id,
      details: { docType: doc.docType, partnerId: doc.partnerId },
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
  for (const [pid, entry] of Object.entries(vault.partnerDeks)) {
    const oldKek = getKek(vault, entry.kekId);
    const dek = unwrapDek(entry, Buffer.from(oldKek.keyHex, 'hex'), pid);
    const wrapped = wrapDek(dek, newKekBuf, pid);
    vault.partnerDeks[pid] = {
      partnerId: pid,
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
    details: { activeKekId: newKekId, rewrappedPartnerDeks: rewrapped, totalKeks: vault.keks.length },
  });
  return { activeKekId: newKekId, rewrappedPartnerDeks: rewrapped, totalKeks: vault.keks.length };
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
    ? String(reason || 'EU 2023/1542 Art. 38(3) 10-Year Statutory Hold')
    : null;
  appendAudit(state, {
    action: doc.legalHold ? 'vault.legal_hold_enabled' : 'vault.legal_hold_released',
    actor,
    regionCode: doc.regionCode,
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
    regionCode: doc.regionCode,
    targetId: doc.id,
    details: { docType: doc.docType, partnerId: doc.partnerId },
  });
  return sanitizeVaultMeta(doc);
}

module.exports = {
  TEN_YEARS_MS,
  ensureVaultState,
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument,
};
