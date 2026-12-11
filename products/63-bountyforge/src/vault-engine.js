'use strict';

const crypto = require('node:crypto');
const {
  genId,
  nowIso,
  sha256Hex,
  ensureCryptoKeys,
  encryptAesGcm,
  decryptAesGcm,
  appendAudit
} = require('./security');

const ALLOWED_DOC_TYPES = new Set([
  'poc_exploit',
  'pcap_trace',
  'tax_w8_w9',
  'safe_harbor_agreement',
  'patch_diff',
  'forensic_artifact',
  'cve_advisory',
  'payout_receipt'
]);

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    title: doc.title,
    docType: doc.docType,
    reportId: doc.reportId,
    researcherId: doc.researcherId,
    kekId: doc.kekId,
    plaintextSha256: doc.plaintextSha256,
    sizeBytes: doc.sizeBytes,
    legalHold: doc.legalHold,
    legalHoldReason: doc.legalHoldReason,
    shredded: doc.shredded,
    shreddedAt: doc.shreddedAt,
    uploadedBy: doc.uploadedBy,
    createdAt: doc.createdAt
  };
}

function storeVaultDocument(state, input, actor) {
  ensureCryptoKeys(state);
  const title = String(input.title || '').trim();
  const docType = String(input.docType || 'poc_exploit').trim();
  const content = String(input.content || '');
  if (!title) throw Object.assign(new Error('Document title is required'), { statusCode: 400, code: 'TITLE_REQUIRED' });
  if (!ALLOWED_DOC_TYPES.has(docType)) {
    throw Object.assign(new Error(`Unsupported docType: ${docType}`), { statusCode: 400, code: 'INVALID_DOC_TYPE' });
  }
  if (!content) throw Object.assign(new Error('Document content is required'), { statusCode: 400, code: 'CONTENT_REQUIRED' });

  const id = genId('vdoc');
  const kekId = state.crypto.activeKekId;
  const kek = state.crypto.keks[kekId];
  const aad = `${id}:${docType}:${input.reportId || input.researcherId || 'workspace'}`;
  const encrypted = encryptAesGcm(content, kek, aad);
  const record = {
    id,
    title: title.slice(0, 140),
    docType,
    reportId: input.reportId || null,
    researcherId: input.researcherId || null,
    kekId,
    aad,
    plaintextSha256: sha256Hex(content),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext,
    authTag: encrypted.authTag,
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold ? String(input.legalHoldReason || 'ISO 29147 Forensic Retention') : null,
    shredded: false,
    shreddedAt: null,
    uploadedBy: actor && actor.email ? actor.email : 'system',
    createdAt: nowIso()
  };
  state.vaultDocuments.push(record);
  appendAudit(state, {
    action: 'vault.document_stored',
    actor,
    resourceType: 'vault_document',
    resourceId: id,
    details: { title: record.title, docType, kekId, sizeBytes: record.sizeBytes, legalHold: record.legalHold }
  });
  return sanitizeVaultMeta(record);
}

function decryptVaultDocument(state, docId, reason, actor) {
  ensureCryptoKeys(state);
  const doc = state.vaultDocuments.find((d) => d.id === docId);
  if (!doc) throw Object.assign(new Error('Vault document not found'), { statusCode: 404, code: 'VAULT_DOC_NOT_FOUND' });
  if (doc.shredded) {
    throw Object.assign(new Error('Document has been permanently crypto-shredded'), { statusCode: 410, code: 'VAULT_DOC_SHREDDED' });
  }
  const cleanReason = String(reason || '').trim();
  if (cleanReason.length < 4) {
    throw Object.assign(new Error('Explicit decrypt reason (>= 4 chars) is required'), { statusCode: 400, code: 'DECRYPT_REASON_REQUIRED' });
  }
  const kek = state.crypto.keks[doc.kekId];
  if (!kek) {
    throw Object.assign(new Error(`Missing KEK ${doc.kekId}`), { statusCode: 500, code: 'KEK_MISSING' });
  }
  let plaintext;
  try {
    plaintext = decryptAesGcm(
      { iv: doc.iv, ciphertext: doc.ciphertext, authTag: doc.authTag },
      kek,
      doc.aad
    );
  } catch {
    throw Object.assign(new Error('AES-256-GCM AAD integrity check failed — ciphertext or tag tampered'), {
      statusCode: 422,
      code: 'VAULT_TAMPER_DETECTED'
    });
  }
  if (sha256Hex(plaintext) !== doc.plaintextSha256) {
    throw Object.assign(new Error('Plaintext SHA-256 mismatch — document tampered'), {
      statusCode: 422,
      code: 'VAULT_TAMPER_DETECTED'
    });
  }
  appendAudit(state, {
    action: 'vault.document_decrypted',
    actor,
    resourceType: 'vault_document',
    resourceId: doc.id,
    details: { reason: cleanReason, kekId: doc.kekId }
  });
  return {
    metadata: sanitizeVaultMeta(doc),
    content: plaintext
  };
}

function rotateVaultKek(state, actor) {
  ensureCryptoKeys(state);
  const existingKeys = Object.keys(state.crypto.keks);
  const nextId = `kek-v${existingKeys.length + 1}`;
  const newKek = crypto.randomBytes(32).toString('base64');
  state.crypto.keks[nextId] = newKek;

  let rewrapped = 0;
  for (const doc of state.vaultDocuments) {
    if (doc.shredded) continue;
    const oldKek = state.crypto.keks[doc.kekId];
    const plaintext = decryptAesGcm(
      { iv: doc.iv, ciphertext: doc.ciphertext, authTag: doc.authTag },
      oldKek,
      doc.aad
    );
    const enc = encryptAesGcm(plaintext, newKek, doc.aad);
    doc.kekId = nextId;
    doc.iv = enc.iv;
    doc.ciphertext = enc.ciphertext;
    doc.authTag = enc.authTag;
    rewrapped++;
  }
  state.crypto.activeKekId = nextId;
  appendAudit(state, {
    action: 'vault.kek_rotated',
    actor,
    resourceType: 'vault',
    resourceId: nextId,
    details: { activeKekId: nextId, rewrappedDocuments: rewrapped }
  });
  return { activeKekId: nextId, rewrappedDocuments: rewrapped };
}

function setLegalHold(state, docId, enabled, reason, actor) {
  const doc = state.vaultDocuments.find((d) => d.id === docId);
  if (!doc) throw Object.assign(new Error('Vault document not found'), { statusCode: 404, code: 'VAULT_DOC_NOT_FOUND' });
  if (doc.shredded) {
    throw Object.assign(new Error('Cannot modify legal hold on shredded document'), { statusCode: 410, code: 'VAULT_DOC_SHREDDED' });
  }
  doc.legalHold = Boolean(enabled);
  doc.legalHoldReason = doc.legalHold ? String(reason || 'ISO 29147 / SOC2 Legal Hold').slice(0, 200) : null;
  appendAudit(state, {
    action: doc.legalHold ? 'vault.legal_hold_enabled' : 'vault.legal_hold_released',
    actor,
    resourceType: 'vault_document',
    resourceId: doc.id,
    details: { legalHold: doc.legalHold, reason: doc.legalHoldReason }
  });
  return sanitizeVaultMeta(doc);
}

function shredVaultDocument(state, docId, reason, actor) {
  const doc = state.vaultDocuments.find((d) => d.id === docId);
  if (!doc) throw Object.assign(new Error('Vault document not found'), { statusCode: 404, code: 'VAULT_DOC_NOT_FOUND' });
  if (doc.shredded) {
    throw Object.assign(new Error('Document already shredded'), { statusCode: 410, code: 'VAULT_DOC_SHREDDED' });
  }
  if (doc.legalHold) {
    throw Object.assign(new Error('Cannot shred document while legal hold is active'), {
      statusCode: 409,
      code: 'LEGAL_HOLD_ACTIVE'
    });
  }
  doc.ciphertext = null;
  doc.iv = null;
  doc.authTag = null;
  doc.shredded = true;
  doc.shreddedAt = nowIso();
  appendAudit(state, {
    action: 'vault.document_shredded',
    actor,
    resourceType: 'vault_document',
    resourceId: doc.id,
    details: { reason: String(reason || 'PoC retention purge').slice(0, 200) }
  });
  return sanitizeVaultMeta(doc);
}

module.exports = {
  ALLOWED_DOC_TYPES,
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument
};
