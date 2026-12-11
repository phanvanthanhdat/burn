'use strict';

const crypto = require('node:crypto');
const { generateId, sha256Hex, appendAudit } = require('./security');

// EU CRA Art. 13(13) & Annex VII: 10-year technical documentation & EU DoC retention
const STATUTORY_RETENTION_YEARS = 10;

function ensureVault(state) {
  if (!state.vault) {
    state.vault = {
      kekVersion: 1,
      keks: {
        '1': crypto.randomBytes(32).toString('hex'),
      },
      productDeks: {},
      documents: [],
    };
  }
  return state.vault;
}

function wrapDek(dekBuf, kekHex, productId, kekVersion) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(Buffer.from(`cra-dek:${productId}:v${kekVersion}`, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    kekVersion,
    iv: iv.toString('hex'),
    ciphertext: encrypted.toString('hex'),
    authTag: tag.toString('hex'),
  };
}

function unwrapDek(wrapped, vault, productId) {
  const kekHex = vault.keks[String(wrapped.kekVersion)];
  if (!kekHex) {
    const err = new Error('Vault KEK version unavailable');
    err.status = 500;
    err.code = 'VAULT_KEK_MISSING';
    throw err;
  }
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(kekHex, 'hex'),
    Buffer.from(wrapped.iv, 'hex')
  );
  decipher.setAAD(Buffer.from(`cra-dek:${productId}:v${wrapped.kekVersion}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.authTag, 'hex'));
  return Buffer.concat([
    decipher.update(Buffer.from(wrapped.ciphertext, 'hex')),
    decipher.final(),
  ]);
}

function getOrCreateProductDek(vault, productId) {
  const key = productId || 'GLOBAL';
  if (!vault.productDeks[key]) {
    const rawDek = crypto.randomBytes(32);
    const v = vault.kekVersion;
    vault.productDeks[key] = wrapDek(rawDek, vault.keks[String(v)], key, v);
    return rawDek;
  }
  return unwrapDek(vault.productDeks[key], vault, key);
}

function storeVaultDocument(state, input, actor) {
  const vault = ensureVault(state);
  const productId = String(input.productId || 'GLOBAL').trim();
  const memberState = String(input.memberState || 'DE').trim().toUpperCase();
  const docType = String(input.docType || 'ANNEX_VII_TECHNICAL_FILE').trim().toUpperCase();
  const title = String(input.title || '').trim();
  const content = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || '');
  if (!title || !content) {
    const err = new Error('title and content are required');
    err.status = 400;
    err.code = 'INVALID_VAULT_DOCUMENT';
    throw err;
  }
  const id = generateId('vlt');
  const dek = getOrCreateProductDek(vault, productId);
  const iv = crypto.randomBytes(12);
  const aad = `cra-doc:${id}:${productId}:${docType}`;
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const now = new Date();
  const retainUntil = new Date(now);
  retainUntil.setUTCFullYear(retainUntil.getUTCFullYear() + STATUTORY_RETENTION_YEARS);
  const doc = {
    id,
    productId,
    memberState,
    docType,
    title,
    sha256: sha256Hex(content),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    aad,
    iv: iv.toString('hex'),
    ciphertext: ciphertext.toString('hex'),
    authTag: authTag.toString('hex'),
    kekVersionAtWrite: vault.kekVersion,
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHoldReason || null,
    status: 'ACTIVE',
    retentionYears: STATUTORY_RETENTION_YEARS,
    retainUntil: retainUntil.toISOString(),
    createdAt: now.toISOString(),
    createdBy: actor.id,
  };
  vault.documents.push(doc);
  appendAudit(state, 'VAULT_DOCUMENT_STORED', actor, {
    vaultDocId: id,
    productId,
    memberState,
    docType,
    sha256: doc.sha256,
  });
  return sanitizeVaultMeta(doc);
}

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    productId: doc.productId,
    memberState: doc.memberState,
    docType: doc.docType,
    title: doc.title,
    sha256: doc.sha256,
    sizeBytes: doc.sizeBytes,
    kekVersionAtWrite: doc.kekVersionAtWrite,
    legalHold: doc.legalHold,
    legalHoldReason: doc.legalHoldReason,
    status: doc.status,
    retentionYears: doc.retentionYears,
    retainUntil: doc.retainUntil,
    createdAt: doc.createdAt,
    createdBy: doc.createdBy,
    shreddedAt: doc.shreddedAt || null,
  };
}

function decryptVaultDocument(state, docId, actor) {
  const vault = ensureVault(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error(`Vault document ${docId} not found`);
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  if (doc.status === 'SHREDDED') {
    const err = new Error(`Vault document ${docId} has been cryptographically shredded`);
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  try {
    const dek = unwrapDek(vault.productDeks[doc.productId], vault, doc.productId);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(doc.iv, 'hex'));
    decipher.setAAD(Buffer.from(doc.aad, 'utf8'));
    decipher.setAuthTag(Buffer.from(doc.authTag, 'hex'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(doc.ciphertext, 'hex')),
      decipher.final(),
    ]).toString('utf8');
    appendAudit(state, 'VAULT_DOCUMENT_DECRYPTED', actor, { vaultDocId: doc.id, productId: doc.productId });
    return {
      ...sanitizeVaultMeta(doc),
      content: plain,
    };
  } catch {
    const err = new Error('AES-256-GCM authentication failed: vault ciphertext or AAD tampered');
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
}

function rotateVaultKek(state, actor) {
  const vault = ensureVault(state);
  const nextVersion = vault.kekVersion + 1;
  const nextKekHex = crypto.randomBytes(32).toString('hex');
  vault.keks[String(nextVersion)] = nextKekHex;
  const rewrapped = [];
  for (const [productId, wrapped] of Object.entries(vault.productDeks)) {
    const rawDek = unwrapDek(wrapped, vault, productId);
    vault.productDeks[productId] = wrapDek(rawDek, nextKekHex, productId, nextVersion);
    rewrapped.push(productId);
  }
  vault.kekVersion = nextVersion;
  appendAudit(state, 'VAULT_KEK_ROTATED', actor, { kekVersion: nextVersion, rewrappedCount: rewrapped.length });
  return {
    kekVersion: nextVersion,
    rewrappedProducts: rewrapped.length,
  };
}

function setLegalHold(state, docId, enabled, reason, actor) {
  const vault = ensureVault(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error(`Vault document ${docId} not found`);
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  if (doc.status === 'SHREDDED') {
    const err = new Error('Cannot alter legal hold on shredded document');
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  doc.legalHold = Boolean(enabled);
  doc.legalHoldReason = doc.legalHold ? String(reason || 'EU CRA Art. 13(13) 10-Year MSA Technical File Hold') : null;
  appendAudit(state, 'VAULT_LEGAL_HOLD_UPDATED', actor, {
    vaultDocId: doc.id,
    legalHold: doc.legalHold,
    reason: doc.legalHoldReason,
  });
  return sanitizeVaultMeta(doc);
}

function shredVaultDocument(state, docId, actor) {
  const vault = ensureVault(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error(`Vault document ${docId} not found`);
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  if (doc.status === 'SHREDDED') {
    const err = new Error(`Vault document ${docId} already shredded`);
    err.status = 410;
    err.code = 'VAULT_DOCUMENT_SHREDDED';
    throw err;
  }
  if (doc.legalHold) {
    const err = new Error(`Cannot shred vault document ${docId}: active EU CRA Art. 13(13) 10-year statutory legal hold`);
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  doc.ciphertext = '';
  doc.authTag = '';
  doc.iv = '';
  doc.status = 'SHREDDED';
  doc.shreddedAt = new Date().toISOString();
  appendAudit(state, 'VAULT_DOCUMENT_SHREDDED', actor, { vaultDocId: doc.id, productId: doc.productId });
  return sanitizeVaultMeta(doc);
}

module.exports = {
  STATUTORY_RETENTION_YEARS,
  ensureVault,
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument,
};
