'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, canonicalJson, appendAuditEvent } = require('./security');

const MIN_RETENTION_DAYS = 3652; // 10 years (>= 120 months)

function ensureVaultKeys(state) {
  if (!state.vaultKeys || !Array.isArray(state.vaultKeys) || state.vaultKeys.length === 0) {
    state.vaultKeys = [
      {
        kekId: `kek-${crypto.randomBytes(4).toString('hex')}`,
        keyHex: crypto.randomBytes(32).toString('hex'),
        status: 'ACTIVE',
        createdAt: new Date().toISOString(),
      },
    ];
  }
  let active = state.vaultKeys.find((k) => k.status === 'ACTIVE');
  if (!active) {
    active = {
      kekId: `kek-${crypto.randomBytes(4).toString('hex')}`,
      keyHex: crypto.randomBytes(32).toString('hex'),
      status: 'ACTIVE',
      createdAt: new Date().toISOString(),
    };
    state.vaultKeys.unshift(active);
  }
  return active;
}

function buildLiveMetadataAad(doc) {
  return Buffer.from(
    canonicalJson({
      id: doc.id,
      plantId: doc.plantId,
      category: doc.category,
      title: doc.title,
      retentionUntil: doc.retentionUntil,
      legalHold: Boolean(doc.legalHold),
    }),
    'utf8'
  );
}

function encryptWithKek(plaintextUtf8, keyHex, aadBuf) {
  const key = Buffer.from(keyHex, 'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aadBuf);
  const encrypted = Buffer.concat([cipher.update(Buffer.from(plaintextUtf8, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    ciphertextB64: encrypted.toString('base64'),
  };
}

function decryptWithKek(enc, keyHex, aadBuf) {
  const key = Buffer.from(keyHex, 'hex');
  const iv = Buffer.from(enc.ivHex, 'hex');
  const tag = Buffer.from(enc.tagHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(Buffer.from(enc.ciphertextB64, 'base64')), decipher.final()]);
  return plain.toString('utf8');
}

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    plantId: doc.plantId,
    category: doc.category,
    title: doc.title,
    kekId: doc.kekId,
    plaintextSha256: doc.plaintextSha256,
    byteLength: doc.byteLength,
    retentionDays: doc.retentionDays,
    retentionUntil: doc.retentionUntil,
    legalHold: Boolean(doc.legalHold),
    shredded: Boolean(doc.shredded),
    shreddedAt: doc.shreddedAt || null,
    createdBy: doc.createdBy,
    createdAt: doc.createdAt,
  };
}

function storeVaultDocument(state, { plantId, category, title, content, retentionDays = MIN_RETENTION_DAYS, legalHold = false }, actor) {
  const activeKek = ensureVaultKeys(state);
  const clampedDays = Math.max(Number(retentionDays) || MIN_RETENTION_DAYS, MIN_RETENTION_DAYS);
  const createdAt = new Date().toISOString();
  const retentionUntil = new Date(Date.now() + clampedDays * 86400 * 1000).toISOString();
  const plaintext = typeof content === 'string' ? content : JSON.stringify(content, null, 2);

  const doc = {
    id: randomId('evd'),
    plantId: plantId || 'global',
    category: String(category || 'REGULATORY_EVIDENCE').slice(0, 80),
    title: String(title || 'Untitled Solar OT Evidence').slice(0, 180),
    kekId: activeKek.kekId,
    plaintextSha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    retentionDays: clampedDays,
    retentionUntil,
    legalHold: Boolean(legalHold),
    shredded: false,
    shreddedAt: null,
    createdBy: (actor && actor.id) || 'system',
    createdAt,
  };

  const aad = buildLiveMetadataAad(doc);
  doc.encrypted = encryptWithKek(plaintext, activeKek.keyHex, aad);

  if (!Array.isArray(state.vaultDocuments)) state.vaultDocuments = [];
  state.vaultDocuments.unshift(doc);

  appendAuditEvent(state, {
    actor: (actor && actor.id) || 'system',
    role: (actor && actor.role) || 'SYSTEM',
    action: 'vault.stored',
    targetId: doc.id,
    details: { plantId: doc.plantId, category: doc.category, kekId: doc.kekId, retentionDays: clampedDays },
  });

  return sanitizeVaultMeta(doc);
}

function decryptVaultDocument(state, docId, actor) {
  const doc = (state.vaultDocuments || []).find((d) => d.id === docId);
  if (!doc) {
    const err = new Error(`Vault document not found: ${docId}`);
    err.status = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  if (doc.shredded) {
    const err = new Error('Vault document has been cryptographically shredded');
    err.status = 410;
    err.code = 'VAULT_DOC_SHREDDED';
    throw err;
  }
  const kek = (state.vaultKeys || []).find((k) => k.kekId === doc.kekId);
  if (!kek) {
    const err = new Error(`KEK not found for document: ${doc.kekId}`);
    err.status = 500;
    err.code = 'VAULT_KEK_MISSING';
    throw err;
  }
  const aad = buildLiveMetadataAad(doc);
  let plaintext;
  try {
    plaintext = decryptWithKek(doc.encrypted, kek.keyHex, aad);
  } catch {
    const err = new Error('AES-256-GCM AAD integrity check failed (ciphertext or live metadata was tampered)');
    err.status = 409;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }

  appendAuditEvent(state, {
    actor: (actor && actor.id) || 'system',
    role: (actor && actor.role) || 'SYSTEM',
    action: 'vault.decrypted',
    targetId: doc.id,
    details: { plantId: doc.plantId, kekId: doc.kekId },
  });

  return {
    meta: sanitizeVaultMeta(doc),
    content: plaintext,
  };
}

function setVaultLegalHold(state, docId, legalHold, actor) {
  const doc = (state.vaultDocuments || []).find((d) => d.id === docId);
  if (!doc) {
    const err = new Error(`Vault document not found: ${docId}`);
    err.status = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  if (doc.shredded) {
    const err = new Error('Cannot alter legal hold on shredded document');
    err.status = 410;
    err.code = 'VAULT_DOC_SHREDDED';
    throw err;
  }
  const kek = (state.vaultKeys || []).find((k) => k.kekId === doc.kekId);
  const oldAad = buildLiveMetadataAad(doc);
  let plaintext;
  try {
    plaintext = decryptWithKek(doc.encrypted, kek.keyHex, oldAad);
  } catch {
    const err = new Error('Cannot update legal hold: existing AAD authentication failed');
    err.status = 409;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
  doc.legalHold = Boolean(legalHold);
  const newAad = buildLiveMetadataAad(doc);
  doc.encrypted = encryptWithKek(plaintext, kek.keyHex, newAad);

  appendAuditEvent(state, {
    actor: (actor && actor.id) || 'system',
    role: (actor && actor.role) || 'SYSTEM',
    action: 'vault.legal_hold_updated',
    targetId: doc.id,
    details: { legalHold: doc.legalHold },
  });

  return sanitizeVaultMeta(doc);
}

function rotateVaultKek(state, actor) {
  ensureVaultKeys(state);
  const oldKeysById = new Map(state.vaultKeys.map((k) => [k.kekId, k]));
  const now = new Date().toISOString();
  for (const k of state.vaultKeys) {
    if (k.status === 'ACTIVE') {
      k.status = 'RETIRED';
      k.retiredAt = now;
    }
  }
  const nextKek = {
    kekId: `kek-${crypto.randomBytes(4).toString('hex')}`,
    keyHex: crypto.randomBytes(32).toString('hex'),
    status: 'ACTIVE',
    createdAt: now,
  };
  state.vaultKeys.unshift(nextKek);

  let rewrapped = 0;
  for (const doc of state.vaultDocuments || []) {
    if (doc.shredded) continue;
    const prevKek = oldKeysById.get(doc.kekId);
    if (!prevKek) continue;
    const aad = buildLiveMetadataAad(doc);
    const plaintext = decryptWithKek(doc.encrypted, prevKek.keyHex, aad);
    doc.kekId = nextKek.kekId;
    doc.encrypted = encryptWithKek(plaintext, nextKek.keyHex, aad);
    rewrapped += 1;
  }

  appendAuditEvent(state, {
    actor: (actor && actor.id) || 'system',
    role: (actor && actor.role) || 'SYSTEM',
    action: 'vault.kek_rotated',
    targetId: nextKek.kekId,
    details: { rewrappedDocuments: rewrapped },
  });

  return {
    activeKekId: nextKek.kekId,
    rewrappedDocuments: rewrapped,
    rotatedAt: now,
  };
}

function shredVaultDocument(state, docId, { reason, esigReceipt }, actor) {
  const doc = (state.vaultDocuments || []).find((d) => d.id === docId);
  if (!doc) {
    const err = new Error(`Vault document not found: ${docId}`);
    err.status = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  if (doc.legalHold) {
    const err = new Error('Document is locked under Legal Hold and cannot be shredded');
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  if (!esigReceipt) {
    const err = new Error('Cryptographic shred requires verified 2FA e-Signature');
    err.status = 400;
    err.code = 'ESIG_REQUIRED';
    throw err;
  }

  doc.shredded = true;
  doc.shreddedAt = new Date().toISOString();
  doc.shredReason = String(reason || 'Authorized retention/emergency purge').slice(0, 200);
  doc.shredEsig = esigReceipt;
  doc.encrypted = { ivHex: '', tagHex: '', ciphertextB64: '' };

  appendAuditEvent(state, {
    actor: (actor && actor.id) || 'system',
    role: (actor && actor.role) || 'SYSTEM',
    action: 'vault.shredded',
    targetId: doc.id,
    details: { reason: doc.shredReason, esigDigest: esigReceipt.signatureDigest },
  });

  return sanitizeVaultMeta(doc);
}

module.exports = {
  MIN_RETENTION_DAYS,
  ensureVaultKeys,
  sanitizeVaultMeta,
  storeVaultDocument,
  decryptVaultDocument,
  setVaultLegalHold,
  rotateVaultKek,
  shredVaultDocument,
};
