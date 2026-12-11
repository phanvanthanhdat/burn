'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, sanitizeObject } = require('./security');

function buildAad(workspaceId, docId, docType) {
  return Buffer.from(`dmarcforge:v1:${workspaceId}:${docId}:${docType}`, 'utf8');
}

function encryptPayload(plaintextStr, keyHex, aadBuf) {
  const key = Buffer.from(keyHex, 'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aadBuf);
  const encrypted = Buffer.concat([
    cipher.update(Buffer.from(String(plaintextStr), 'utf8')),
    cipher.final()
  ]);
  const authTag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextBase64: encrypted.toString('base64')
  };
}

function decryptPayload({ ivHex, authTagHex, ciphertextBase64 }, keyHex, aadBuf) {
  const key = Buffer.from(keyHex, 'hex');
  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const ciphertext = Buffer.from(ciphertextBase64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

function storeVaultDocument(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  if (!clean.title) {
    const err = new Error('Vault document requires a title');
    err.status = 400;
    err.code = 'VAULT_TITLE_REQUIRED';
    throw err;
  }
  if (clean.content === undefined || clean.content === null) {
    const err = new Error('Vault document requires content');
    err.status = 400;
    err.code = 'VAULT_CONTENT_REQUIRED';
    throw err;
  }

  const docId = randomId('vdoc');
  // docType: ruf_forensic_sample | rua_xml_archive | bimi_vmc_pem | dkim_rotation_runbook | isp_escalation_ticket
  const docType = String(clean.docType || 'ruf_forensic_sample');
  const activeKeyId = store.state.vaultKeys.activeKeyId;
  const keyEntry = store.state.vaultKeys.keys[activeKeyId];
  const contentStr = typeof clean.content === 'string' ? clean.content : JSON.stringify(clean.content, null, 2);
  const aad = buildAad(store.state.workspace.id, docId, docType);
  const enc = encryptPayload(contentStr, keyEntry.keyHex, aad);

  const record = {
    id: docId,
    domain: String(clean.domain || 'workspace'),
    title: String(clean.title),
    docType,
    classification: String(clean.classification || 'CONFIDENTIAL_FORENSICS'),
    keyId: activeKeyId,
    plaintextSha256: sha256Hex(contentStr),
    byteLength: Buffer.byteLength(contentStr, 'utf8'),
    ivHex: enc.ivHex,
    authTagHex: enc.authTagHex,
    ciphertextBase64: enc.ciphertextBase64,
    uploadedBy: actorEmail,
    createdAt: new Date().toISOString()
  };

  store.state.vaultDocuments.push(record);
  store.appendAudit({
    action: 'vault.document.stored',
    actor: actorEmail,
    resourceType: 'vault_document',
    resourceId: docId,
    details: {
      title: record.title,
      docType,
      domain: record.domain,
      keyId: activeKeyId,
      plaintextSha256: record.plaintextSha256
    }
  });
  store.save();

  return {
    id: record.id,
    domain: record.domain,
    title: record.title,
    docType: record.docType,
    classification: record.classification,
    keyId: record.keyId,
    plaintextSha256: record.plaintextSha256,
    byteLength: record.byteLength,
    uploadedBy: record.uploadedBy,
    createdAt: record.createdAt
  };
}

function revealVaultDocument(store, docId, { actorEmail = 'system', reason = '' } = {}) {
  const cleanReason = String(reason || '').trim();
  if (cleanReason.length < 4) {
    const err = new Error('Decrypting forensic vault documents requires a recorded reason (>= 4 chars)');
    err.status = 400;
    err.code = 'VAULT_DECRYPT_REASON_REQUIRED';
    throw err;
  }

  const record = store.state.vaultDocuments.find((d) => d.id === docId);
  if (!record) {
    const err = new Error('Vault document not found');
    err.status = 404;
    err.code = 'VAULT_DOC_NOT_FOUND';
    throw err;
  }
  const keyEntry = store.state.vaultKeys.keys[record.keyId];
  if (!keyEntry) {
    const err = new Error(`Vault encryption key ${record.keyId} unavailable`);
    err.status = 500;
    err.code = 'VAULT_KEY_MISSING';
    throw err;
  }
  const aad = buildAad(store.state.workspace.id, record.id, record.docType);
  let plaintext;
  try {
    plaintext = decryptPayload(record, keyEntry.keyHex, aad);
  } catch {
    const err = new Error('AES-256-GCM authentication failed: ciphertext or AAD tampered');
    err.status = 409;
    err.code = 'VAULT_DECRYPT_INTEGRITY_FAILED';
    throw err;
  }

  store.appendAudit({
    action: 'vault.document.decrypted',
    actor: actorEmail,
    resourceType: 'vault_document',
    resourceId: record.id,
    details: { title: record.title, keyId: record.keyId, reason: cleanReason }
  });
  store.save();

  return {
    id: record.id,
    domain: record.domain,
    title: record.title,
    docType: record.docType,
    keyId: record.keyId,
    plaintextSha256: record.plaintextSha256,
    reason: cleanReason,
    content: plaintext
  };
}

/**
 * Zero-downtime AES-256-GCM KEK rotation: re-wraps all stored forensic vault documents under a fresh 256-bit key.
 */
function rotateVaultKey(store, actorEmail = 'system') {
  const previousKeyId = store.state.vaultKeys.activeKeyId;
  const newKeyId = `dmvk_${crypto.randomBytes(4).toString('hex')}`;
  const newKeyHex = crypto.randomBytes(32).toString('hex');

  store.state.vaultKeys.keys[newKeyId] = {
    keyId: newKeyId,
    keyHex: newKeyHex,
    createdAt: new Date().toISOString(),
    active: true
  };
  if (store.state.vaultKeys.keys[previousKeyId]) {
    store.state.vaultKeys.keys[previousKeyId].active = false;
  }
  store.state.vaultKeys.activeKeyId = newKeyId;

  let rewrappedCount = 0;
  for (const doc of store.state.vaultDocuments) {
    const oldKey = store.state.vaultKeys.keys[doc.keyId];
    if (!oldKey) continue;
    const aad = buildAad(store.state.workspace.id, doc.id, doc.docType);
    const plaintext = decryptPayload(doc, oldKey.keyHex, aad);
    const nextEnc = encryptPayload(plaintext, newKeyHex, aad);
    doc.keyId = newKeyId;
    doc.ivHex = nextEnc.ivHex;
    doc.authTagHex = nextEnc.authTagHex;
    doc.ciphertextBase64 = nextEnc.ciphertextBase64;
    doc.rewrappedAt = new Date().toISOString();
    rewrappedCount += 1;
  }

  store.appendAudit({
    action: 'vault.kek.rotated',
    actor: actorEmail,
    resourceType: 'vault_key',
    resourceId: newKeyId,
    details: { previousKeyId, newKeyId, rewrappedCount }
  });
  store.save();

  return {
    previousKeyId,
    activeKeyId: newKeyId,
    rewrappedCount
  };
}

module.exports = {
  buildAad,
  encryptPayload,
  decryptPayload,
  storeVaultDocument,
  revealVaultDocument,
  rotateVaultKey
};
