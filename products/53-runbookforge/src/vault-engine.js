'use strict';

const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  encryptEnvelope,
  decryptEnvelope,
} = require('./security');
const { normalizeActor } = require('./store');

function buildDocumentAad(workspaceId, docId, version, classification) {
  return `${workspaceId}|${docId}|v${version}|${classification}`;
}

function storeVaultDocument(store, input, actor = 'system') {
  const title = String(input.title || '').trim();
  const content = input.content !== undefined ? String(input.content) : '';
  if (!title || !content) {
    const err = new Error('Vault document title and content are required');
    err.statusCode = 400;
    err.code = 'INVALID_VAULT_DOCUMENT';
    throw err;
  }
  const classification = ['public_evidence', 'confidential', 'restricted_forensics'].includes(input.classification)
    ? input.classification
    : 'confidential';
  const docType = String(input.docType || 'post_incident_rca').trim();
  const executionId = input.executionId || null;
  const runbookId = input.runbookId || null;
  const nowIso = new Date().toISOString();

  const existing = input.documentId
    ? store.state.vaultDocuments.find((d) => d.id === input.documentId)
    : null;

  const docId = existing ? existing.id : randomId('vdoc_', 8);
  const version = existing ? existing.version + 1 : 1;
  const activeKey = store.getActiveVaultKey();
  const aad = buildDocumentAad(store.state.workspace.id, docId, version, classification);
  const encrypted = encryptEnvelope(content, activeKey.keyHex, aad);

  const versionRecord = {
    version,
    keyId: activeKey.keyId,
    classification,
    contentSha256: sha256Hex(content),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    encrypted,
    uploadedBy: normalizeActor(actor),
    uploadedAt: nowIso,
  };

  if (existing) {
    existing.title = title;
    existing.docType = docType;
    existing.classification = classification;
    existing.executionId = executionId || existing.executionId;
    existing.runbookId = runbookId || existing.runbookId;
    existing.version = version;
    existing.keyId = activeKey.keyId;
    existing.contentSha256 = versionRecord.contentSha256;
    existing.sizeBytes = versionRecord.sizeBytes;
    existing.updatedAt = nowIso;
    existing.versions.push(versionRecord);
  } else {
    store.state.vaultDocuments.unshift({
      id: docId,
      title,
      docType,
      classification,
      executionId,
      runbookId,
      version,
      keyId: activeKey.keyId,
      contentSha256: versionRecord.contentSha256,
      sizeBytes: versionRecord.sizeBytes,
      createdBy: normalizeActor(actor),
      createdAt: nowIso,
      updatedAt: nowIso,
      versions: [versionRecord],
    });
  }

  store.appendAudit('vault.document_stored', actor, {
    documentId: docId,
    title,
    version,
    classification,
    keyId: activeKey.keyId,
  });
  store.save();

  const doc = store.state.vaultDocuments.find((d) => d.id === docId);
  return summarizeVaultDocument(doc);
}

function summarizeVaultDocument(doc) {
  return {
    id: doc.id,
    title: doc.title,
    docType: doc.docType,
    classification: doc.classification,
    executionId: doc.executionId,
    runbookId: doc.runbookId,
    version: doc.version,
    keyId: doc.keyId,
    contentSha256: doc.contentSha256,
    sizeBytes: doc.sizeBytes,
    createdBy: doc.createdBy,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
    versionCount: doc.versions.length,
  };
}

function decryptVaultDocument(store, documentId, { version = null, actor = 'system' } = {}) {
  const doc = store.state.vaultDocuments.find((d) => d.id === documentId);
  if (!doc) {
    const err = new Error('Vault document not found');
    err.statusCode = 404;
    err.code = 'VAULT_DOCUMENT_NOT_FOUND';
    throw err;
  }
  const targetVer = version
    ? doc.versions.find((v) => v.version === Number(version))
    : doc.versions[doc.versions.length - 1];
  if (!targetVer) {
    const err = new Error('Requested document version not found');
    err.statusCode = 404;
    err.code = 'VAULT_VERSION_NOT_FOUND';
    throw err;
  }
  const vaultKey = store.state.vaultKeys.keys[targetVer.keyId];
  if (!vaultKey) {
    const err = new Error(`Vault key ${targetVer.keyId} missing`);
    err.statusCode = 500;
    err.code = 'VAULT_KEY_MISSING';
    throw err;
  }
  const aad = buildDocumentAad(store.state.workspace.id, doc.id, targetVer.version, targetVer.classification);
  const content = decryptEnvelope(targetVer.encrypted, vaultKey.keyHex, aad);

  store.appendAudit('vault.document_decrypted', actor, {
    documentId: doc.id,
    version: targetVer.version,
    keyId: targetVer.keyId,
  });
  store.save();

  return {
    ...summarizeVaultDocument(doc),
    version: targetVer.version,
    keyId: targetVer.keyId,
    content,
  };
}

function rotateVaultKek(store, actor = 'system') {
  const nowIso = new Date().toISOString();
  const newKeyId = randomId('rfvk_', 8);
  const newKeyHex = crypto.randomBytes(32).toString('hex');

  for (const k of Object.values(store.state.vaultKeys.keys)) {
    k.active = false;
  }
  store.state.vaultKeys.keys[newKeyId] = {
    keyId: newKeyId,
    keyHex: newKeyHex,
    createdAt: nowIso,
    active: true,
  };
  store.state.vaultKeys.activeKeyId = newKeyId;

  let rewrappedVersions = 0;
  for (const doc of store.state.vaultDocuments) {
    for (const ver of doc.versions) {
      const oldKey = store.state.vaultKeys.keys[ver.keyId];
      if (!oldKey) continue;
      const aad = buildDocumentAad(store.state.workspace.id, doc.id, ver.version, ver.classification);
      const plaintext = decryptEnvelope(ver.encrypted, oldKey.keyHex, aad);
      ver.encrypted = encryptEnvelope(plaintext, newKeyHex, aad);
      ver.keyId = newKeyId;
      rewrappedVersions += 1;
    }
    doc.keyId = newKeyId;
    doc.updatedAt = nowIso;
  }

  store.appendAudit('vault.kek_rotated', actor, {
    newKeyId,
    documentsProcessed: store.state.vaultDocuments.length,
    rewrappedVersions,
  });
  store.save();

  return {
    activeKeyId: newKeyId,
    documentsProcessed: store.state.vaultDocuments.length,
    rewrappedVersions,
    rotatedAt: nowIso,
  };
}

module.exports = {
  buildDocumentAad,
  storeVaultDocument,
  summarizeVaultDocument,
  decryptVaultDocument,
  rotateVaultKek,
};
