'use strict';

const crypto = require('crypto');
const { randomId, sha256Hex } = require('./security');

function makeError(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  err.error = message;
  return err;
}

function buildAad(docId, docType, scopeRef) {
  return Buffer.from(`chaosforge:v1:${docId}:${docType}:${scopeRef}`, 'utf8');
}

function extractKeyId(keyRecord) {
  if (!keyRecord || typeof keyRecord !== 'object') return null;
  return keyRecord.keyId || keyRecord.id || null;
}

function extractKeyBuffer(keyRecord) {
  if (!keyRecord || typeof keyRecord !== 'object') return null;
  if (typeof keyRecord.keyHex === 'string' && keyRecord.keyHex.length === 64) {
    return Buffer.from(keyRecord.keyHex, 'hex');
  }
  if (typeof keyRecord.materialHex === 'string' && keyRecord.materialHex.length === 64) {
    return Buffer.from(keyRecord.materialHex, 'hex');
  }
  if (typeof keyRecord.secretHex === 'string' && keyRecord.secretHex.length === 64) {
    return Buffer.from(keyRecord.secretHex, 'hex');
  }
  if (typeof keyRecord.keyB64 === 'string' && keyRecord.keyB64.length > 0) {
    const buf = Buffer.from(keyRecord.keyB64, 'base64');
    return buf.length === 32 ? buf : null;
  }
  return null;
}

function ensureVaultContainers(store) {
  if (!store || !store.state) {
    throw makeError(500, 'STORE_UNAVAILABLE', 'ChaosStore instance is required');
  }
  if (!Array.isArray(store.state.vaultDocuments)) {
    store.state.vaultDocuments = [];
  }
  if (!store.state.vaultKeys || typeof store.state.vaultKeys !== 'object') {
    const initialId = randomId('cfvk_', 8);
    const initialHex = crypto.randomBytes(32).toString('hex');
    store.state.vaultKeys = {
      activeKeyId: initialId,
      keys: {
        [initialId]: {
          keyId: initialId,
          keyHex: initialHex,
          createdAt: new Date().toISOString(),
          active: true,
        },
      },
    };
  }
}

function getAllVaultKeys(store) {
  ensureVaultContainers(store);
  const vk = store.state.vaultKeys;
  if (Array.isArray(vk)) {
    return vk;
  }
  if (vk && Array.isArray(vk.keys)) {
    return vk.keys;
  }
  if (vk && vk.keys && typeof vk.keys === 'object') {
    return Object.entries(vk.keys).map(([mapKey, val]) => ({
      ...val,
      keyId: (val && (val.keyId || val.id)) || mapKey,
    }));
  }
  return [];
}

function getActiveVaultKey(store) {
  ensureVaultContainers(store);
  const vk = store.state.vaultKeys;

  if (!Array.isArray(vk) && vk.activeKeyId && vk.keys && !Array.isArray(vk.keys)) {
    const direct = vk.keys[vk.activeKeyId];
    if (direct) {
      return { ...direct, keyId: direct.keyId || direct.id || vk.activeKeyId };
    }
  }

  const list = getAllVaultKeys(store);
  if (!Array.isArray(vk) && vk.activeKeyId) {
    const byId = list.find((k) => extractKeyId(k) === vk.activeKeyId);
    if (byId) return byId;
  }

  const active = list.find((k) => k && k.active === true) || list[list.length - 1];
  if (active) return active;

  const newId = randomId('cfvk_', 8);
  const generated = {
    keyId: newId,
    keyHex: crypto.randomBytes(32).toString('hex'),
    createdAt: new Date().toISOString(),
    active: true,
  };
  if (Array.isArray(vk)) {
    vk.push(generated);
  } else if (Array.isArray(vk.keys)) {
    vk.keys.push(generated);
    vk.activeKeyId = newId;
  } else {
    if (!vk.keys || typeof vk.keys !== 'object') vk.keys = {};
    vk.keys[newId] = generated;
    vk.activeKeyId = newId;
  }
  return generated;
}

function findVaultKeyById(store, keyId) {
  ensureVaultContainers(store);
  const vk = store.state.vaultKeys;
  if (!Array.isArray(vk) && vk.keys && !Array.isArray(vk.keys) && vk.keys[keyId]) {
    const entry = vk.keys[keyId];
    return { ...entry, keyId: entry.keyId || entry.id || keyId };
  }
  const list = getAllVaultKeys(store);
  return list.find((k) => extractKeyId(k) === keyId) || null;
}

function encryptBufferWithKey(plaintextBuf, keyBuf, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextB64: encrypted.toString('base64'),
  };
}

function decryptRecordWithKey(doc, keyBuf) {
  try {
    const iv = Buffer.from(String(doc.ivHex || ''), 'hex');
    const authTag = Buffer.from(String(doc.authTagHex || ''), 'hex');
    const ciphertext = Buffer.from(String(doc.ciphertextB64 || ''), 'base64');
    if (iv.length !== 12 || authTag.length !== 16) {
      throw new Error('Invalid IV or authentication tag length');
    }
    const aad = buildAad(doc.id, doc.docType, doc.scopeRef);
    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    if (doc.contentSha256 && sha256Hex(decrypted) !== doc.contentSha256) {
      throw new Error('Content SHA-256 mismatch');
    }
    return decrypted;
  } catch {
    throw makeError(
      422,
      'VAULT_TAMPER_DETECTED',
      'AES-256-GCM authentication failed: ciphertext or AAD was tampered'
    );
  }
}

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return String(actor.email || actor.name || actor.id || 'system');
}

function storeVaultDocument(store, payload = {}, actor = 'system') {
  ensureVaultContainers(store);

  const title = String(payload.title || '').trim();
  if (!title) {
    throw makeError(400, 'VALIDATION_ERROR', 'title is required');
  }

  let rawContent = payload.content;
  if (rawContent === undefined || rawContent === null) {
    throw makeError(400, 'VALIDATION_ERROR', 'content is required');
  }
  if (typeof rawContent !== 'string' && !Buffer.isBuffer(rawContent)) {
    rawContent = JSON.stringify(rawContent, null, 2);
  }

  const plaintextBuf = Buffer.isBuffer(rawContent) ? rawContent : Buffer.from(rawContent, 'utf8');
  if (plaintextBuf.length === 0) {
    throw makeError(400, 'VALIDATION_ERROR', 'content must not be empty');
  }

  const docId = randomId('cfdoc', 8);
  const docType = String(payload.docType || 'evidence').trim() || 'evidence';
  const scopeRef = String(payload.scopeRef || 'workspace').trim() || 'workspace';
  const activeKey = getActiveVaultKey(store);
  const activeKeyId = extractKeyId(activeKey);
  const keyBuf = extractKeyBuffer(activeKey);
  if (!activeKeyId || !keyBuf || keyBuf.length !== 32) {
    throw makeError(500, 'VAULT_KEY_INVALID', 'Active vault KEK is invalid or corrupted');
  }

  const aad = buildAad(docId, docType, scopeRef);
  const { ivHex, authTagHex, ciphertextB64 } = encryptBufferWithKey(plaintextBuf, keyBuf, aad);

  const creator = actorLabel(actor);
  const record = {
    id: docId,
    title,
    docType,
    scopeRef,
    keyId: activeKeyId,
    ivHex,
    authTagHex,
    ciphertextB64,
    contentSha256: sha256Hex(plaintextBuf),
    byteLength: plaintextBuf.length,
    createdBy: creator,
    createdAt: new Date().toISOString(),
  };

  store.state.vaultDocuments.push(record);
  if (typeof store.appendAudit === 'function') {
    store.appendAudit('VAULT_DOCUMENT_STORED', creator, {
      docId: record.id,
      docType: record.docType,
      scopeRef: record.scopeRef,
      keyId: record.keyId,
      byteLength: record.byteLength,
      contentSha256: record.contentSha256,
    });
  }
  if (typeof store.save === 'function') {
    store.save();
  }

  return record;
}

function decryptVaultDocument(store, docId, actor = 'system', options = {}) {
  ensureVaultContainers(store);
  const doc = store.state.vaultDocuments.find((d) => d.id === docId);
  if (!doc) {
    throw makeError(404, 'VAULT_DOCUMENT_NOT_FOUND', `Vault document '${docId}' not found`);
  }

  const keyRecord = findVaultKeyById(store, doc.keyId);
  const keyBuf = extractKeyBuffer(keyRecord);
  if (!keyBuf || keyBuf.length !== 32) {
    throw makeError(
      422,
      'VAULT_TAMPER_DETECTED',
      'AES-256-GCM authentication failed: ciphertext or AAD was tampered'
    );
  }

  const decryptedBuf = decryptRecordWithKey(doc, keyBuf);

  if (!options.skipAudit && typeof store.appendAudit === 'function') {
    store.appendAudit('VAULT_DOCUMENT_DECRYPTED', actorLabel(actor), {
      docId: doc.id,
      scopeRef: doc.scopeRef,
      keyId: doc.keyId,
    });
    if (typeof store.save === 'function') {
      store.save();
    }
  }

  return {
    id: doc.id,
    title: doc.title,
    docType: doc.docType,
    scopeRef: doc.scopeRef,
    keyId: doc.keyId,
    contentSha256: doc.contentSha256,
    byteLength: doc.byteLength,
    createdBy: doc.createdBy,
    createdAt: doc.createdAt,
    content: decryptedBuf.toString('utf8'),
  };
}

function rotateVaultKey(store, actor = 'system') {
  ensureVaultContainers(store);
  const previousKey = getActiveVaultKey(store);
  const previousKeyId = extractKeyId(previousKey);

  const newKeyId = randomId('cfvk_', 8);
  const newKeyBuf = crypto.randomBytes(32);
  const newKeyHex = newKeyBuf.toString('hex');
  const now = new Date().toISOString();
  const actorStr = actorLabel(actor);

  // Stage atomic decrypt + re-encrypt of all vault documents before mutating store state.
  const reencryptedDocs = [];
  for (const doc of store.state.vaultDocuments) {
    const oldKeyRecord = findVaultKeyById(store, doc.keyId);
    const oldKeyBuf = extractKeyBuffer(oldKeyRecord);
    if (!oldKeyBuf || oldKeyBuf.length !== 32) {
      throw makeError(
        422,
        'VAULT_TAMPER_DETECTED',
        'AES-256-GCM authentication failed: ciphertext or AAD was tampered'
      );
    }
    const plaintextBuf = decryptRecordWithKey(doc, oldKeyBuf);
    const aad = buildAad(doc.id, doc.docType, doc.scopeRef);
    const enc = encryptBufferWithKey(plaintextBuf, newKeyBuf, aad);
    reencryptedDocs.push({
      ...doc,
      keyId: newKeyId,
      ivHex: enc.ivHex,
      authTagHex: enc.authTagHex,
      ciphertextB64: enc.ciphertextB64,
      reencryptedAt: now,
    });
  }

  const newKeyEntry = {
    keyId: newKeyId,
    keyHex: newKeyHex,
    createdAt: now,
    active: true,
    rotatedBy: actorStr,
  };

  const vk = store.state.vaultKeys;
  if (Array.isArray(vk)) {
    for (const k of vk) {
      if (k && k.active) {
        k.active = false;
        k.retiredAt = now;
      }
    }
    vk.push(newKeyEntry);
  } else if (Array.isArray(vk.keys)) {
    for (const k of vk.keys) {
      if (k && k.active) {
        k.active = false;
        k.retiredAt = now;
      }
    }
    vk.keys.push(newKeyEntry);
    vk.activeKeyId = newKeyId;
  } else {
    if (!vk.keys || typeof vk.keys !== 'object') vk.keys = {};
    for (const keyName of Object.keys(vk.keys)) {
      const k = vk.keys[keyName];
      if (k && k.active) {
        k.active = false;
        k.retiredAt = now;
      }
    }
    vk.keys[newKeyId] = newKeyEntry;
    vk.activeKeyId = newKeyId;
  }

  store.state.vaultDocuments = reencryptedDocs;

  if (typeof store.appendAudit === 'function') {
    store.appendAudit('VAULT_KEY_ROTATED', actorStr, {
      previousKeyId,
      activeKeyId: newKeyId,
      reencryptedCount: reencryptedDocs.length,
    });
  }
  if (typeof store.save === 'function') {
    store.save();
  }

  return {
    previousKeyId,
    activeKeyId: newKeyId,
    reencryptedCount: reencryptedDocs.length,
  };
}

module.exports = {
  storeVaultDocument,
  decryptVaultDocument,
  rotateVaultKey,
};
