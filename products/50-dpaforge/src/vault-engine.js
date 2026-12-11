'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, normalizeSlug } = require('./security');

const VALID_DOC_TYPES = new Set([
  'tia_dossier',
  'wet_ink_dpa',
  'redline_markup',
  'subprocessor_soc2_bridge',
  'pdpd_impact_assessment',
  'audit_evidence'
]);

function buildAad(docId, scopeKey, docType) {
  return Buffer.from(`dpaforge-vault:v1|${docId}|${scopeKey}|${docType}`, 'utf8');
}

function getKeyBuffer(store, keyId) {
  const entry = store.state.vaultKeys && store.state.vaultKeys.keys && store.state.vaultKeys.keys[keyId];
  if (!entry || !entry.keyHex) {
    throw new Error(`Vault key "${keyId}" not found`);
  }
  return Buffer.from(entry.keyHex, 'hex');
}

function encryptPayload(plaintextStr, keyBuf, aadBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  cipher.setAAD(aadBuf);
  const encrypted = Buffer.concat([cipher.update(Buffer.from(String(plaintextStr), 'utf8')), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextBase64: encrypted.toString('base64')
  };
}

function decryptPayload(enc, keyBuf, aadBuf) {
  const iv = Buffer.from(enc.ivHex, 'hex');
  const authTag = Buffer.from(enc.authTagHex, 'hex');
  const ciphertext = Buffer.from(enc.ciphertextBase64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(authTag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plain.toString('utf8');
}

function storeVaultDocument(store, input, actor = 'system') {
  const title = String(input.title || '').trim();
  if (!title) {
    return { error: 'Document title is required', code: 'VAULT_TITLE_REQUIRED', status: 400 };
  }
  const content = String(input.content ?? '');
  if (!content) {
    return { error: 'Document content is required', code: 'VAULT_CONTENT_REQUIRED', status: 400 };
  }
  const docType = VALID_DOC_TYPES.has(input.docType) ? input.docType : 'tia_dossier';
  const docId = randomId('vdoc');
  const agreementId = input.agreementId ? String(input.agreementId).trim() : null;
  const customerSlug = input.customerSlug ? normalizeSlug(input.customerSlug) : null;
  const scope = agreementId || customerSlug ? 'customer' : 'workspace';
  const scopeKey = agreementId || customerSlug || 'workspace';

  const keyId = store.state.vaultKeys.activeKeyId;
  const keyBuf = getKeyBuffer(store, keyId);
  const aadBuf = buildAad(docId, scopeKey, docType);
  const enc = encryptPayload(content, keyBuf, aadBuf);
  const now = new Date().toISOString();

  const record = {
    id: docId,
    title: title.slice(0, 160),
    docType,
    scope,
    scopeKey,
    agreementId,
    customerSlug,
    jurisdiction: String(input.jurisdiction || 'EU').trim().toUpperCase().slice(0, 16),
    contentSha256: sha256Hex(content),
    byteLength: Buffer.byteLength(content, 'utf8'),
    keyId,
    algorithm: 'aes-256-gcm',
    ivHex: enc.ivHex,
    authTagHex: enc.authTagHex,
    ciphertextBase64: enc.ciphertextBase64,
    uploadedBy: actor,
    createdAt: now,
    rotatedAt: null
  };

  store.state.vaultDocuments.push(record);
  store.appendAudit({
    action: 'vault_document.stored',
    actor,
    resourceType: 'vault_document',
    resourceId: record.id,
    details: { title: record.title, docType: record.docType, keyId, contentSha256: record.contentSha256 }
  });
  store.save();

  const { ciphertextBase64, ivHex, authTagHex, ...summary } = record;
  return { document: summary };
}

function decryptVaultDocument(store, docId, actor = 'system') {
  const record = store.state.vaultDocuments.find((d) => d.id === docId);
  if (!record) {
    return { error: 'Vault document not found', code: 'VAULT_DOC_NOT_FOUND', status: 404 };
  }
  try {
    const keyBuf = getKeyBuffer(store, record.keyId);
    const aadBuf = buildAad(record.id, record.scopeKey, record.docType);
    const plaintext = decryptPayload(record, keyBuf, aadBuf);
    store.appendAudit({
      action: 'vault_document.decrypted',
      actor,
      resourceType: 'vault_document',
      resourceId: record.id,
      details: { title: record.title, keyId: record.keyId }
    });
    store.save();
    return {
      document: {
        id: record.id,
        title: record.title,
        docType: record.docType,
        scope: record.scope,
        agreementId: record.agreementId,
        customerSlug: record.customerSlug,
        jurisdiction: record.jurisdiction,
        keyId: record.keyId,
        contentSha256: record.contentSha256,
        byteLength: record.byteLength,
        createdAt: record.createdAt,
        rotatedAt: record.rotatedAt
      },
      content: plaintext
    };
  } catch (err) {
    return {
      error: `Vault decryption integrity check failed: ${err.message}`,
      code: 'VAULT_INTEGRITY_FAILED',
      status: 500
    };
  }
}

function rotateVaultKey(store, actor = 'system') {
  const previousKeyId = store.state.vaultKeys.activeKeyId;
  const newKeyId = `dpvk_${crypto.randomBytes(4).toString('hex')}`;
  const newKeyHex = crypto.randomBytes(32).toString('hex');
  const newKeyBuf = Buffer.from(newKeyHex, 'hex');
  const now = new Date().toISOString();

  // Re-wrap all existing documents under the new active key before committing
  const rewrapped = [];
  for (const doc of store.state.vaultDocuments) {
    const oldKeyBuf = getKeyBuffer(store, doc.keyId);
    const aadBuf = buildAad(doc.id, doc.scopeKey, doc.docType);
    const plaintext = decryptPayload(doc, oldKeyBuf, aadBuf);
    const enc = encryptPayload(plaintext, newKeyBuf, aadBuf);
    rewrapped.push({ doc, enc });
  }

  for (const keyEntry of Object.values(store.state.vaultKeys.keys)) {
    keyEntry.active = false;
  }
  store.state.vaultKeys.keys[newKeyId] = {
    keyId: newKeyId,
    keyHex: newKeyHex,
    createdAt: now,
    active: true
  };
  store.state.vaultKeys.activeKeyId = newKeyId;

  for (const { doc, enc } of rewrapped) {
    doc.keyId = newKeyId;
    doc.ivHex = enc.ivHex;
    doc.authTagHex = enc.authTagHex;
    doc.ciphertextBase64 = enc.ciphertextBase64;
    doc.rotatedAt = now;
  }

  store.appendAudit({
    action: 'vault_key.rotated',
    actor,
    resourceType: 'vault_key',
    resourceId: newKeyId,
    details: { previousKeyId, newKeyId, rewrappedCount: rewrapped.length }
  });
  store.save();

  return {
    previousKeyId,
    activeKeyId: newKeyId,
    rewrappedCount: rewrapped.length,
    rotatedAt: now
  };
}

module.exports = {
  VALID_DOC_TYPES,
  storeVaultDocument,
  decryptVaultDocument,
  rotateVaultKey
};
