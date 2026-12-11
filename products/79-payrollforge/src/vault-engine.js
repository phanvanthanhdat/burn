'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, appendAudit } = require('./security');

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
      contractorDeks: {},
      documents: [],
    };
  }
  return state.vault;
}

function wrapDek(dekBuf, kekHex, contractorId, kekId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(Buffer.from(`pf-dek:${contractorId}:${kekId}`, 'utf8'));
  const enc = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    kekId,
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    wrappedHex: enc.toString('hex'),
  };
}

function unwrapDek(wrappedRecord, keks, contractorId) {
  const kek = keks[wrappedRecord.kekId];
  if (!kek) {
    const err = new Error('KEK missing for contractor DEK');
    err.status = 500;
    err.code = 'VAULT_KEK_MISSING';
    throw err;
  }
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(kek.keyHex, 'hex'),
    Buffer.from(wrappedRecord.ivHex, 'hex')
  );
  decipher.setAAD(Buffer.from(`pf-dek:${contractorId}:${wrappedRecord.kekId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrappedRecord.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(wrappedRecord.wrappedHex, 'hex')), decipher.final()]);
}

function getOrCreateContractorDek(state, contractorId) {
  const vault = ensureVaultState(state);
  if (vault.contractorDeks[contractorId]) {
    return unwrapDek(vault.contractorDeks[contractorId], vault.keks, contractorId);
  }
  const dek = crypto.randomBytes(32);
  const kek = vault.keks[vault.activeKekId];
  vault.contractorDeks[contractorId] = wrapDek(dek, kek.keyHex, contractorId, kek.id);
  return dek;
}

function storeVaultDocument(state, actor, input) {
  const vault = ensureVaultState(state);
  const contractorId = String(input.contractorId || '').trim();
  const docType = String(input.docType || 'W8BEN').toUpperCase();
  const title = String(input.title || `${docType} Tax Document`).trim();
  const contentText = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || '');
  if (!contractorId || !contentText) {
    const err = new Error('contractorId and content are required');
    err.status = 400;
    err.code = 'INVALID_VAULT_INPUT';
    throw err;
  }

  const docId = input.id || randomId('vdoc');
  const dek = getOrCreateContractorDek(state, contractorId);
  const iv = crypto.randomBytes(12);
  const aadStr = `pf-doc:${docId}:${contractorId}:${docType}`;
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf8'));
  const plainBuf = Buffer.from(contentText, 'utf8');
  const cipherBuf = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const createdAt = input.createdAt || new Date().toISOString();
  const retentionUntil = input.retentionUntil || new Date(Date.parse(createdAt) + SEVEN_YEARS_MS).toISOString();

  const record = {
    id: docId,
    contractorId,
    docType,
    title,
    mimeType: input.mimeType || 'text/plain',
    taxYear: input.taxYear || new Date().getUTCFullYear(),
    sha256: sha256Hex(plainBuf),
    byteLength: plainBuf.length,
    ivHex: iv.toString('hex'),
    tagHex: authTag.toString('hex'),
    ciphertextHex: cipherBuf.toString('hex'),
    aad: aadStr,
    kekIdAtWrite: vault.contractorDeks[contractorId].kekId,
    legalHold: input.legalHold !== undefined ? Boolean(input.legalHold) : true,
    legalHoldReason: input.legalHoldReason || 'IRS 26 CFR §31.6001-1 / 7-Year Statutory Tax Record Retention',
    retentionUntil,
    shredded: false,
    shreddedAt: null,
    uploadedBy: typeof actor === 'object' ? actor.id : String(actor || 'system'),
    createdAt,
  };

  vault.documents.push(record);
  appendAudit(state, actor, 'vault.document_stored', docId, {
    contractorId,
    docType,
    sha256: record.sha256,
    legalHold: record.legalHold,
  });

  return sanitizeVaultMeta(record, vault);
}

function sanitizeVaultMeta(doc, vault) {
  const dekRec = vault && vault.contractorDeks ? vault.contractorDeks[doc.contractorId] : null;
  return {
    id: doc.id,
    contractorId: doc.contractorId,
    docType: doc.docType,
    title: doc.title,
    mimeType: doc.mimeType,
    taxYear: doc.taxYear,
    sha256: doc.sha256,
    byteLength: doc.byteLength,
    kekId: dekRec ? dekRec.kekId : doc.kekIdAtWrite,
    legalHold: doc.legalHold,
    legalHoldReason: doc.legalHoldReason,
    retentionUntil: doc.retentionUntil,
    shredded: doc.shredded,
    shreddedAt: doc.shreddedAt,
    uploadedBy: doc.uploadedBy,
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
    const err = new Error('Vault document has been irreversibly crypto-shredded');
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }

  try {
    const dek = getOrCreateContractorDek(state, doc.contractorId);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(doc.ivHex, 'hex'));
    const expectedAad = `pf-doc:${doc.id}:${doc.contractorId}:${doc.docType}`;
    decipher.setAAD(Buffer.from(expectedAad, 'utf8'));
    decipher.setAuthTag(Buffer.from(doc.tagHex, 'hex'));
    const plainBuf = Buffer.concat([decipher.update(Buffer.from(doc.ciphertextHex, 'hex')), decipher.final()]);
    const actualSha = sha256Hex(plainBuf);
    if (actualSha !== doc.sha256) {
      throw new Error('SHA256_MISMATCH');
    }
    appendAudit(state, actor, 'vault.document_decrypted', docId, { contractorId: doc.contractorId, docType: doc.docType });
    return {
      ...sanitizeVaultMeta(doc, vault),
      content: plainBuf.toString('utf8'),
      integrityVerified: true,
    };
  } catch (e) {
    const err = new Error(`Vault AAD/ciphertext tamper detected for ${docId}`);
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
}

function rotateVaultKek(state, actor) {
  const vault = ensureVaultState(state);
  const newKekId = `kek_${crypto.randomBytes(4).toString('hex')}`;
  const newKekHex = crypto.randomBytes(32).toString('hex');
  for (const id of Object.keys(vault.keks)) {
    vault.keks[id].status = 'RETIRED';
  }
  vault.keks[newKekId] = {
    id: newKekId,
    keyHex: newKekHex,
    createdAt: new Date().toISOString(),
    status: 'ACTIVE',
  };
  let rewrappedCount = 0;
  for (const contractorId of Object.keys(vault.contractorDeks)) {
    const plainDek = unwrapDek(vault.contractorDeks[contractorId], vault.keks, contractorId);
    vault.contractorDeks[contractorId] = wrapDek(plainDek, newKekHex, contractorId, newKekId);
    rewrappedCount += 1;
  }
  vault.activeKekId = newKekId;
  appendAudit(state, actor, 'vault.kek_rotated', newKekId, { rewrappedCount });
  return { activeKekId: newKekId, rewrappedCount };
}

function setLegalHold(state, actor, docId, legalHold, reason) {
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
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  doc.legalHold = Boolean(legalHold);
  doc.legalHoldReason = reason || (doc.legalHold ? 'IRS 7-Year Statutory Legal Hold' : 'Legal hold lifted by Admin');
  appendAudit(state, actor, 'vault.legal_hold_updated', docId, {
    contractorId: doc.contractorId,
    legalHold: doc.legalHold,
    reason: doc.legalHoldReason,
  });
  return sanitizeVaultMeta(doc, vault);
}

function shredVaultDocument(state, actor, docId, reason = 'GDPR Art. 17 erasure after statutory period') {
  const vault = ensureVaultState(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  if (doc.shredded) {
    const err = new Error('Document already crypto-shredded');
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  if (doc.legalHold) {
    const err = new Error(`Document ${docId} is protected by 7-Year IRS Legal Hold — lift hold first`);
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  doc.ciphertextHex = '00'.repeat(16);
  doc.ivHex = '00'.repeat(12);
  doc.tagHex = '00'.repeat(16);
  doc.shredded = true;
  doc.shreddedAt = new Date().toISOString();
  doc.shredReason = reason;
  appendAudit(state, actor, 'vault.document_shredded', docId, { contractorId: doc.contractorId, reason });
  return sanitizeVaultMeta(doc, vault);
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
