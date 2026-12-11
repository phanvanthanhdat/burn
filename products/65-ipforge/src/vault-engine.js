'use strict';

const crypto = require('node:crypto');
const {
  genId,
  nowIso,
  sha256Hex,
  actorLabel,
  ensureCryptoKeys,
  encryptAesGcm,
  decryptAesGcm,
  appendAudit
} = require('./security');

const ALLOWED_DOC_TYPES = new Set([
  'signed_piia',
  'founder_ip_assignment',
  'contractor_sow_ip',
  'prior_invention_schedule',
  'clean_room_spec',
  'patent_provisional_draft',
  'trade_secret_deposit',
  'ma_legal_opinion'
]);

function sanitizeVaultMeta(doc) {
  return {
    id: doc.id,
    title: doc.title,
    docType: doc.docType,
    contributorId: doc.contributorId,
    assetId: doc.assetId,
    packId: doc.packId,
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
  const docType = String(input.docType || 'signed_piia').trim();
  const content = String(input.content || '');
  if (!title) throw Object.assign(new Error('Document title is required'), { statusCode: 400, code: 'TITLE_REQUIRED' });
  if (!ALLOWED_DOC_TYPES.has(docType)) {
    throw Object.assign(new Error(`Unsupported docType: ${docType}`), { statusCode: 400, code: 'INVALID_DOC_TYPE' });
  }
  if (!content) throw Object.assign(new Error('Document content is required'), { statusCode: 400, code: 'CONTENT_REQUIRED' });

  const id = genId('vdoc');
  const kekId = state.crypto.activeKekId;
  const kek = state.crypto.keks[kekId];
  const aad = `${id}:${docType}:${input.contributorId || input.assetId || input.packId || 'workspace'}`;
  const encrypted = encryptAesGcm(content, kek, aad);
  const record = {
    id,
    title: title.slice(0, 140),
    docType,
    contributorId: input.contributorId || null,
    assetId: input.assetId || null,
    packId: input.packId || null,
    kekId,
    aad,
    plaintextSha256: sha256Hex(content),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext,
    authTag: encrypted.authTag,
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold ? String(input.legalHoldReason || 'M&A Chain-of-Title & Litigation Preservation Hold') : null,
    shredded: false,
    shreddedAt: null,
    uploadedBy: actorLabel(actor),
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
  const doc = (state.vaultDocuments || []).find((d) => d.id === docId);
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
    meta: sanitizeVaultMeta(doc),
    content: plaintext
  };
}

function setVaultLegalHold(state, docId, legalHold, reason, actor) {
  const doc = (state.vaultDocuments || []).find((d) => d.id === docId);
  if (!doc) throw Object.assign(new Error('Vault document not found'), { statusCode: 404, code: 'VAULT_DOC_NOT_FOUND' });
  if (doc.shredded) {
    throw Object.assign(new Error('Cannot update legal hold on shredded document'), { statusCode: 410, code: 'VAULT_DOC_SHREDDED' });
  }
  doc.legalHold = Boolean(legalHold);
  doc.legalHoldReason = doc.legalHold ? String(reason || 'M&A Chain-of-Title Preservation Hold') : null;
  appendAudit(state, {
    action: 'vault.legal_hold_updated',
    actor,
    resourceType: 'vault_document',
    resourceId: doc.id,
    details: { legalHold: doc.legalHold, reason: doc.legalHoldReason }
  });
  return sanitizeVaultMeta(doc);
}

function shredVaultDocument(state, docId, reason, actor) {
  const doc = (state.vaultDocuments || []).find((d) => d.id === docId);
  if (!doc) throw Object.assign(new Error('Vault document not found'), { statusCode: 404, code: 'VAULT_DOC_NOT_FOUND' });
  if (doc.legalHold) {
    throw Object.assign(new Error(`Document is protected by Legal Hold (${doc.legalHoldReason})`), {
      statusCode: 409,
      code: 'LEGAL_HOLD_ACTIVE'
    });
  }
  if (doc.shredded) {
    throw Object.assign(new Error('Document is already crypto-shredded'), { statusCode: 410, code: 'VAULT_DOC_SHREDDED' });
  }
  doc.iv = '';
  doc.ciphertext = '';
  doc.authTag = '';
  doc.shredded = true;
  doc.shreddedAt = nowIso();
  appendAudit(state, {
    action: 'vault.document_shredded',
    actor,
    resourceType: 'vault_document',
    resourceId: doc.id,
    details: { reason: String(reason || 'Retention expiry') }
  });
  return sanitizeVaultMeta(doc);
}

function rotateVaultKek(state, actor) {
  ensureCryptoKeys(state);
  const nextVersion = Object.keys(state.crypto.keks).length + 1;
  const newKekId = `kek-v${nextVersion}`;
  const newKek = crypto.randomBytes(32).toString('base64');
  state.crypto.keks[newKekId] = newKek;
  state.crypto.activeKekId = newKekId;

  let reEncryptedCount = 0;
  for (const doc of state.vaultDocuments || []) {
    if (doc.shredded) continue;
    const oldKek = state.crypto.keks[doc.kekId];
    if (!oldKek) continue;
    const plain = decryptAesGcm({ iv: doc.iv, ciphertext: doc.ciphertext, authTag: doc.authTag }, oldKek, doc.aad);
    const enc = encryptAesGcm(plain, newKek, doc.aad);
    doc.iv = enc.iv;
    doc.ciphertext = enc.ciphertext;
    doc.authTag = enc.authTag;
    doc.kekId = newKekId;
    reEncryptedCount += 1;
  }

  appendAudit(state, {
    action: 'vault.kek_rotated',
    actor,
    resourceType: 'vault',
    resourceId: newKekId,
    details: { activeKekId: newKekId, reEncryptedCount }
  });

  return {
    activeKekId: newKekId,
    reEncryptedCount,
    totalKeks: Object.keys(state.crypto.keks).length
  };
}

module.exports = {
  ALLOWED_DOC_TYPES,
  sanitizeVaultMeta,
  storeVaultDocument,
  decryptVaultDocument,
  setVaultLegalHold,
  shredVaultDocument,
  rotateVaultKek
};
