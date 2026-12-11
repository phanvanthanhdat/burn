'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex } = require('./security');

function buildAad(docId, serviceSlug, docType) {
  return Buffer.from(`sloforge:vault:${docId}:${serviceSlug}:${docType}`, 'utf8');
}

function encryptPayload(plaintextStr, keyHex, aadBuf) {
  const iv = crypto.randomBytes(12);
  const keyBuf = Buffer.from(keyHex, 'hex');
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  cipher.setAAD(aadBuf);
  const enc = Buffer.concat([cipher.update(String(plaintextStr), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    ciphertextHex: enc.toString('hex'),
    authTagHex: authTag.toString('hex')
  };
}

function decryptPayload({ ivHex, ciphertextHex, authTagHex }, keyHex, aadBuf) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(keyHex, 'hex'),
    Buffer.from(ivHex, 'hex')
  );
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));
  const dec = Buffer.concat([
    decipher.update(Buffer.from(ciphertextHex, 'hex')),
    decipher.final()
  ]);
  return dec.toString('utf8');
}

function storeVaultDocument(
  store,
  { serviceSlug, docType = 'postmortem_rca', title, content, metadata = {}, uploadedBy = 'system' }
) {
  const activeKeyId = store.state.vaultKeys.activeKeyId;
  const keyObj = store.state.vaultKeys.keys[activeKeyId];
  if (!keyObj) {
    const err = new Error('Active vault encryption key not found');
    err.statusCode = 500;
    err.code = 'VAULT_KEY_MISSING';
    throw err;
  }

  const plaintext = typeof content === 'string' ? content : JSON.stringify(content, null, 2);
  const docId = randomId('vdoc');
  const aad = buildAad(docId, serviceSlug, docType);
  const encrypted = encryptPayload(plaintext, keyObj.keyHex, aad);

  const record = {
    id: docId,
    serviceSlug,
    docType,
    title: String(title || `${serviceSlug} ${docType}`).slice(0, 140),
    keyId: activeKeyId,
    ivHex: encrypted.ivHex,
    ciphertextHex: encrypted.ciphertextHex,
    authTagHex: encrypted.authTagHex,
    plaintextSha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    metadata,
    uploadedBy,
    createdAt: new Date().toISOString()
  };

  store.state.vaultDocuments.push(record);
  store.appendAudit({
    action: 'vault.document_stored',
    actor: uploadedBy,
    resourceType: 'vault_document',
    resourceId: docId,
    details: {
      serviceSlug,
      docType,
      keyId: activeKeyId,
      byteLength: record.byteLength,
      plaintextSha256: record.plaintextSha256
    }
  });
  store.save();

  return {
    id: record.id,
    serviceSlug: record.serviceSlug,
    docType: record.docType,
    title: record.title,
    keyId: record.keyId,
    plaintextSha256: record.plaintextSha256,
    byteLength: record.byteLength,
    metadata: record.metadata,
    uploadedBy: record.uploadedBy,
    createdAt: record.createdAt
  };
}

function retrieveVaultDocument(store, docId, { actor = 'system' } = {}) {
  const record = store.state.vaultDocuments.find((d) => d.id === docId);
  if (!record) {
    const err = new Error(`Vault document "${docId}" not found`);
    err.statusCode = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  const keyObj = store.state.vaultKeys.keys[record.keyId];
  if (!keyObj) {
    const err = new Error(`Vault key "${record.keyId}" unavailable`);
    err.statusCode = 500;
    err.code = 'VAULT_KEY_UNAVAILABLE';
    throw err;
  }
  const aad = buildAad(record.id, record.serviceSlug, record.docType);
  let plaintext;
  try {
    plaintext = decryptPayload(record, keyObj.keyHex, aad);
  } catch {
    const err = new Error('AES-256-GCM authentication failed — ciphertext or AAD was tampered');
    err.statusCode = 409;
    err.code = 'VAULT_DECRYPT_INTEGRITY_FAILED';
    throw err;
  }

  store.appendAudit({
    action: 'vault.document_accessed',
    actor,
    resourceType: 'vault_document',
    resourceId: record.id,
    details: { serviceSlug: record.serviceSlug, docType: record.docType, keyId: record.keyId }
  });
  store.save();

  return {
    id: record.id,
    serviceSlug: record.serviceSlug,
    docType: record.docType,
    title: record.title,
    keyId: record.keyId,
    plaintextSha256: record.plaintextSha256,
    byteLength: record.byteLength,
    metadata: record.metadata,
    uploadedBy: record.uploadedBy,
    createdAt: record.createdAt,
    content: plaintext
  };
}

function rotateVaultKey(store, actor = 'system') {
  const prevKeyId = store.state.vaultKeys.activeKeyId;
  const newKeyId = `slvk_${crypto.randomBytes(4).toString('hex')}`;
  const newKeyHex = crypto.randomBytes(32).toString('hex');

  if (store.state.vaultKeys.keys[prevKeyId]) {
    store.state.vaultKeys.keys[prevKeyId].active = false;
  }
  store.state.vaultKeys.keys[newKeyId] = {
    keyId: newKeyId,
    keyHex: newKeyHex,
    createdAt: new Date().toISOString(),
    active: true
  };
  store.state.vaultKeys.activeKeyId = newKeyId;

  let reEncryptedCount = 0;
  for (const doc of store.state.vaultDocuments) {
    const oldKey = store.state.vaultKeys.keys[doc.keyId];
    if (!oldKey) continue;
    const aad = buildAad(doc.id, doc.serviceSlug, doc.docType);
    const plaintext = decryptPayload(doc, oldKey.keyHex, aad);
    const reEnc = encryptPayload(plaintext, newKeyHex, aad);
    doc.keyId = newKeyId;
    doc.ivHex = reEnc.ivHex;
    doc.ciphertextHex = reEnc.ciphertextHex;
    doc.authTagHex = reEnc.authTagHex;
    doc.rotatedAt = new Date().toISOString();
    reEncryptedCount += 1;
  }

  store.appendAudit({
    action: 'vault.key_rotated',
    actor,
    resourceType: 'vault_key',
    resourceId: newKeyId,
    details: { previousKeyId: prevKeyId, activeKeyId: newKeyId, reEncryptedCount }
  });
  store.save();

  return {
    previousKeyId: prevKeyId,
    activeKeyId: newKeyId,
    reEncryptedCount
  };
}

function listVaultDocumentsMetadata(store, serviceSlug = null) {
  return store.state.vaultDocuments
    .filter((d) => !serviceSlug || d.serviceSlug === serviceSlug)
    .map((d) => ({
      id: d.id,
      serviceSlug: d.serviceSlug,
      docType: d.docType,
      title: d.title,
      keyId: d.keyId,
      plaintextSha256: d.plaintextSha256,
      byteLength: d.byteLength,
      metadata: d.metadata,
      uploadedBy: d.uploadedBy,
      createdAt: d.createdAt,
      rotatedAt: d.rotatedAt || null
    }));
}

module.exports = {
  storeVaultDocument,
  retrieveVaultDocument,
  rotateVaultKey,
  listVaultDocumentsMetadata
};
