'use strict';

const crypto = require('node:crypto');
const { generateId, sha256Hex, appendAudit } = require('./security');
const { scanForCardholderData } = require('./pci-engine');

// PCI-DSS v4.0.1 & Card-Brand PFI Audit Evidence Retention: 7-Year Encrypted QSA Evidence Vault
const STATUTORY_RETENTION_YEARS = 7;

function ensureVault(state) {
  if (!state.vault) {
    state.vault = {
      kekVersion: 1,
      keks: {
        '1': crypto.randomBytes(32).toString('hex'),
      },
      cdeDeks: {},
      documents: [],
    };
  }
  return state.vault;
}

function wrapDek(dekBuf, kekHex, cdeId, kekVersion) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(Buffer.from(`pci-dek:${cdeId}:v${kekVersion}`, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    kekVersion,
    iv: iv.toString('hex'),
    ciphertext: encrypted.toString('hex'),
    authTag: tag.toString('hex'),
  };
}

function unwrapDek(wrapped, vault, cdeId) {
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
  decipher.setAAD(Buffer.from(`pci-dek:${cdeId}:v${wrapped.kekVersion}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.authTag, 'hex'));
  return Buffer.concat([
    decipher.update(Buffer.from(wrapped.ciphertext, 'hex')),
    decipher.final(),
  ]);
}

function getOrCreateCdeDek(vault, cdeId) {
  const key = cdeId || 'GLOBAL';
  if (!vault.cdeDeks[key]) {
    const rawDek = crypto.randomBytes(32);
    const v = vault.kekVersion;
    vault.cdeDeks[key] = wrapDek(rawDek, vault.keks[String(v)], key, v);
    return rawDek;
  }
  return unwrapDek(vault.cdeDeks[key], vault, key);
}

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    cdeId: doc.cdeId,
    cdeScope: doc.cdeScope,
    docType: doc.docType,
    sensitivityMarking: doc.sensitivityMarking,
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

function storeVaultDocument(state, input, actor) {
  const vault = ensureVault(state);
  const cdeId = String(input.cdeId || 'GLOBAL').trim();
  const cdeScope = String(input.cdeScope || 'PAYMENTS_CORE').trim().toUpperCase();
  const docType = String(input.docType || 'ROC_QSA_WORKPAPER').trim().toUpperCase();
  const sensitivityMarking = String(input.sensitivityMarking || 'PCI-CONFIDENTIAL//NO-RAW-PAN').trim().toUpperCase();
  const title = String(input.title || '').trim();
  const content = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || '');
  if (!title || !content) {
    const err = new Error('title and content are required');
    err.status = 400;
    err.code = 'INVALID_VAULT_DOCUMENT';
    throw err;
  }
  // PCI-DSS Req. 3.3 / 3.4 Guard: never allow raw PAN or SAD (CVV/Track1/Track2) inside vault metadata OR payload
  const titleScan = scanForCardholderData(title);
  const contentScan = scanForCardholderData(content);
  if (!titleScan.chdSafe || !contentScan.chdSafe) {
    const err = new Error('Unredacted PAN or Sensitive Authentication Data (SAD) blocked by PCI-DSS Req. 3.3/3.4 guard');
    err.status = 400;
    err.code = 'RAW_CHD_SAD_BLOCKED';
    err.details = [...titleScan.findings, ...contentScan.findings];
    throw err;
  }

  const id = generateId('vlt');
  const dek = getOrCreateCdeDek(vault, cdeId);
  const iv = crypto.randomBytes(12);
  const aad = `pci-doc:${id}:${cdeId}:${docType}`;
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(content, 'utf8')), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const now = new Date();
  const retainUntil = new Date(now);
  retainUntil.setUTCFullYear(retainUntil.getUTCFullYear() + STATUTORY_RETENTION_YEARS);

  const doc = {
    id,
    cdeId,
    cdeScope,
    docType,
    sensitivityMarking,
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
    cdeId,
    cdeScope,
    docType,
    sensitivityMarking,
    sha256: doc.sha256,
  });
  return sanitizeVaultMeta(doc);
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
    const dek = getOrCreateCdeDek(vault, doc.cdeId);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(doc.iv, 'hex'));
    decipher.setAAD(Buffer.from(doc.aad, 'utf8'));
    decipher.setAuthTag(Buffer.from(doc.authTag, 'hex'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(doc.ciphertext, 'hex')),
      decipher.final(),
    ]).toString('utf8');
    if (sha256Hex(plaintext) !== doc.sha256) {
      throw new Error('SHA-256 integrity mismatch');
    }
    appendAudit(state, 'VAULT_DOCUMENT_DECRYPTED', actor, { vaultDocId: doc.id, cdeId: doc.cdeId });
    return {
      ...sanitizeVaultMeta(doc),
      content: plaintext,
    };
  } catch (cause) {
    const err = new Error(`Vault AES-256-GCM integrity verification failed: ${cause.message}`);
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
}

function rotateVaultKek(state, actor) {
  const vault = ensureVault(state);
  const nextVersion = Number(vault.kekVersion || 1) + 1;
  const freshKekHex = crypto.randomBytes(32).toString('hex');
  vault.keks[String(nextVersion)] = freshKekHex;
  let rewrapped = 0;
  for (const cdeId of Object.keys(vault.cdeDeks)) {
    const rawDek = unwrapDek(vault.cdeDeks[cdeId], vault, cdeId);
    vault.cdeDeks[cdeId] = wrapDek(rawDek, freshKekHex, cdeId, nextVersion);
    rewrapped += 1;
  }
  vault.kekVersion = nextVersion;
  appendAudit(state, 'VAULT_KEK_ROTATED', actor, { kekVersion: nextVersion, rewrappedDeks: rewrapped });
  return { kekVersion: nextVersion, rewrappedDeks: rewrapped };
}

function setLegalHold(state, docId, hold, reason, actor) {
  const vault = ensureVault(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error(`Vault document ${docId} not found`);
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  doc.legalHold = Boolean(hold);
  doc.legalHoldReason = hold ? String(reason || 'Card-Brand PFI Forensic Investigation / Acquirer Litigation Hold') : null;
  appendAudit(state, 'VAULT_LEGAL_HOLD_UPDATED', actor, {
    vaultDocId: doc.id,
    legalHold: doc.legalHold,
    reason: doc.legalHoldReason,
  });
  return sanitizeVaultMeta(doc);
}

function shredVaultDocument(state, docId, actor, options = {}) {
  const vault = ensureVault(state);
  const doc = vault.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error(`Vault document ${docId} not found`);
    err.status = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  if (doc.status === 'SHREDDED') {
    return sanitizeVaultMeta(doc);
  }
  if (doc.legalHold) {
    const err = new Error(`Vault document ${docId} is under active Card-Brand PFI legal hold`);
    err.status = 409;
    err.code = 'VAULT_LEGAL_HOLD_ACTIVE';
    throw err;
  }
  const bypassRetention = Boolean(options.bypassRetention);
  if (!bypassRetention && Date.now() < Date.parse(doc.retainUntil)) {
    const err = new Error(
      `Vault document ${docId} is locked by 7-year PCI QSA/PFI retention until ${doc.retainUntil}`
    );
    err.status = 409;
    err.code = 'VAULT_RETENTION_LOCKED';
    throw err;
  }
  doc.ciphertext = '';
  doc.iv = '';
  doc.authTag = '';
  doc.status = 'SHREDDED';
  doc.shreddedAt = new Date().toISOString();
  doc.shreddedBy = actor.id;
  appendAudit(state, 'VAULT_DOCUMENT_SHREDDED', actor, { vaultDocId: doc.id, cdeId: doc.cdeId });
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
