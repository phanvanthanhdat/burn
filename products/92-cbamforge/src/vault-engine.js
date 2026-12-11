'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, appendAudit, actorLabel } = require('./security');

// EU 2023/956 Art. 7(5) & Art. 19(4): 4-year minimum + EU customs/tax 7-year evidentiary retention for CBAM verification & carbon price proofs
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
  if (!state.vault.installationDeks) state.vault.installationDeks = {};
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

function wrapDek(dekBuf, kekBuf, installationId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
  cipher.setAAD(Buffer.from(`cbam-dek:${installationId}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ivHex: iv.toString('hex'), ctHex: ct.toString('hex'), tagHex: tag.toString('hex') };
}

function unwrapDek(entry, kekBuf, installationId) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, Buffer.from(entry.ivHex, 'hex'));
  decipher.setAAD(Buffer.from(`cbam-dek:${installationId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(entry.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(entry.ctHex, 'hex')), decipher.final()]);
}

function getOrCreateInstallationDek(state, installationId) {
  const vault = ensureVaultState(state);
  const iid = String(installationId || 'inst_default').trim();
  if (!vault.installationDeks[iid]) {
    const activeKek = getKek(vault, vault.activeKekId);
    const dek = crypto.randomBytes(32);
    const wrapped = wrapDek(dek, Buffer.from(activeKek.keyHex, 'hex'), iid);
    vault.installationDeks[iid] = {
      installationId: iid,
      kekId: activeKek.id,
      ...wrapped,
      createdAt: new Date().toISOString(),
    };
  }
  const rec = vault.installationDeks[iid];
  const kek = getKek(vault, rec.kekId);
  return unwrapDek(rec, Buffer.from(kek.keyHex, 'hex'), iid);
}

function storeVaultDocument(state, actor, input) {
  const vault = ensureVaultState(state);
  const installationId = String(input.installationId || 'inst_default').trim();
  const importerId = input.importerId || null;
  let memberState = input.memberState ? String(input.memberState).trim().toUpperCase() : null;
  if (!memberState && importerId) {
    const imp = (state.importers || []).find((i) => i.id === importerId);
    if (imp) memberState = imp.memberState;
  }
  memberState = memberState || 'DE';
  const docType = String(input.docType || 'VERIFIER_REPORT').toUpperCase();
  const title = String(input.title || 'EU 2023/956 Accredited Verification & Carbon Price Evidence').trim();
  const content = String(input.content ?? '');

  if (!content) {
    const err = new Error('Vault document content is required');
    err.status = 400;
    err.code = 'EMPTY_VAULT_CONTENT';
    throw err;
  }

  const docId = input.id || randomId('vdoc');
  const dek = getOrCreateInstallationDek(state, installationId);
  const iv = crypto.randomBytes(12);
  const aadStr = `cbam-doc:${docId}:${installationId}:${docType}`;
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf8'));
  const ct = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  const now = Date.now();
  const record = {
    id: docId,
    installationId,
    importerId,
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
      ? String(input.legalHoldReason || 'EU 2023/956 Art. 19 7-Year CBAM Verification & Customs Audit Hold')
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
    details: { docType, title, installationId, importerId, legalHold: record.legalHold, sha256: record.sha256 },
  });
  return sanitizeVaultMeta(record);
}

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    installationId: doc.installationId,
    importerId: doc.importerId,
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
    const dek = getOrCreateInstallationDek(state, doc.installationId);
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
      details: { docType: doc.docType, installationId: doc.installationId },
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
  for (const [iid, entry] of Object.entries(vault.installationDeks)) {
    const oldKek = getKek(vault, entry.kekId);
    const dek = unwrapDek(entry, Buffer.from(oldKek.keyHex, 'hex'), iid);
    const wrapped = wrapDek(dek, newKekBuf, iid);
    vault.installationDeks[iid] = {
      installationId: iid,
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
    details: { activeKekId: newKekId, rewrappedInstallationDeks: rewrapped, totalKeks: vault.keks.length },
  });
  return { activeKekId: newKekId, rewrappedInstallationDeks: rewrapped, totalKeks: vault.keks.length };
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
    ? String(reason || 'EU 2023/956 Art. 19 7-Year CBAM Statutory Hold')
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
    details: { docType: doc.docType, installationId: doc.installationId },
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
