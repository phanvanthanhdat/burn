'use strict';

const {
  randomId,
  sha256Hex,
  sanitizeObject,
  encryptVaultBlob,
  decryptVaultBlob,
  generateVaultKey,
  signEd25519Certificate,
  appendAudit
} = require('./security');

const VALID_EVIDENCE_TYPES = new Set([
  'SIEM_LOG_EXTRACT',
  'IOC_MANIFEST',
  'PCAP_SUMMARY',
  'EXFILTRATION_QUERY',
  'CLOUD_AUDIT_TRAIL',
  'RANSOM_NOTE',
  'PRIVILEGED_COUNSEL_MEMO',
  'REMEDIATION_PROOF',
  'REGULATOR_CORRESPONDENCE'
]);

function getActiveVaultKey(state) {
  const keys = state.keys && Array.isArray(state.keys.vaultKeys) ? state.keys.vaultKeys : [];
  const active = keys.find((k) => k.active) || keys[0];
  if (!active) {
    throw new Error('VAULT_KEY_UNAVAILABLE');
  }
  return active;
}

function getActiveSigningKey(state) {
  const keys = state.keys && Array.isArray(state.keys.signingKeys) ? state.keys.signingKeys : [];
  const active = keys.find((k) => k.active) || keys[0];
  if (!active) {
    throw new Error('SIGNING_KEY_UNAVAILABLE');
  }
  return active;
}

function evidenceAad(incidentId, evidenceId) {
  return `bf-evidence:${incidentId}:${evidenceId}`;
}

function sanitizeEvidenceSummary(item) {
  return {
    id: item.id,
    incidentId: item.incidentId,
    title: item.title,
    evidenceType: item.evidenceType,
    classification: item.classification,
    sourceSystem: item.sourceSystem,
    contentSha256: item.contentSha256,
    byteLength: item.byteLength,
    vaultKeyId: item.encryptedBlob ? item.encryptedBlob.kid : null,
    legalHold: Boolean(item.legalHold),
    legalHoldReason: item.legalHoldReason || null,
    collectedBy: item.collectedBy,
    collectedAt: item.collectedAt,
    currentCustodian: item.currentCustodian,
    custodyChainLength: Array.isArray(item.custodyChain) ? item.custodyChain.length : 0,
    custodyChain: item.custodyChain || [],
    sealCertificate: item.sealCertificate || null,
    sealFingerprint: item.sealFingerprint || null
  };
}

function addForensicEvidence(state, incident, input = {}, actor = 'ir_lead') {
  const clean = sanitizeObject(input);
  const title = String(clean.title || '').trim();
  const content = String(clean.content ?? '');
  if (!title) {
    const err = new Error('Evidence title is required');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  if (!content) {
    const err = new Error('Evidence content payload is required');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  const evidenceType = VALID_EVIDENCE_TYPES.has(String(clean.evidenceType || '').toUpperCase())
    ? String(clean.evidenceType).toUpperCase()
    : 'SIEM_LOG_EXTRACT';

  const id = randomId('evd');
  const now = new Date().toISOString();
  const contentSha256 = sha256Hex(content);
  const byteLength = Buffer.byteLength(content, 'utf8');
  const vaultKey = getActiveVaultKey(state);
  const encryptedBlob = encryptVaultBlob(content, vaultKey, evidenceAad(incident.id, id));

  const custodyEntry = {
    seq: 1,
    action: 'COLLECTED',
    fromCustodian: String(clean.sourceSystem || 'endpoint'),
    toCustodian: String(clean.custodian || actor),
    actor,
    purpose: String(clean.collectionMethod || 'Forensic preservation & AES-256-GCM sealing'),
    contentSha256,
    ts: now,
    entryHash: sha256Hex(JSON.stringify({ seq: 1, id, contentSha256, actor, ts: now }))
  };

  const record = {
    id,
    incidentId: incident.id,
    title,
    evidenceType,
    classification: String(clean.classification || 'CONFIDENTIAL_PRIVILEGED').toUpperCase(),
    sourceSystem: String(clean.sourceSystem || 'siem-prod'),
    contentSha256,
    byteLength,
    encryptedBlob,
    legalHold: clean.legalHold !== false,
    legalHoldReason: clean.legalHold !== false ? String(clean.legalHoldReason || 'Regulatory breach litigation hold') : null,
    collectedBy: actor,
    collectedAt: now,
    currentCustodian: String(clean.custodian || actor),
    custodyChain: [custodyEntry],
    sealCertificate: null,
    sealFingerprint: null
  };

  // Issue Ed25519 BFFC1 Evidence Seal Certificate immediately
  const signingKey = getActiveSigningKey(state);
  const sealPayload = {
    certType: 'BFFC1',
    workspace: state.workspace.name,
    evidenceId: record.id,
    incidentId: incident.id,
    incidentRef: incident.referenceCode,
    title: record.title,
    evidenceType: record.evidenceType,
    contentSha256: record.contentSha256,
    byteLength: record.byteLength,
    legalHold: record.legalHold,
    collectedBy: record.collectedBy,
    collectedAt: record.collectedAt,
    custodyHeadHash: custodyEntry.entryHash
  };
  const signed = signEd25519Certificate(sealPayload, signingKey, 'BFFC1');
  record.sealCertificate = signed.certificate;
  record.sealFingerprint = signed.fingerprint;
  record.sealKid = signed.kid;

  if (!Array.isArray(state.evidence)) state.evidence = [];
  state.evidence.push(record);

  appendAudit(state, 'FORENSIC_EVIDENCE_SEALED', actor, 'evidence', record.id, {
    incidentId: incident.id,
    evidenceType,
    contentSha256,
    legalHold: record.legalHold,
    sealFingerprint: signed.fingerprint
  });

  return sanitizeEvidenceSummary(record);
}

function transferCustody(state, evidenceId, input = {}, actor = 'ir_lead') {
  const item = (state.evidence || []).find((e) => e.id === evidenceId);
  if (!item) {
    const err = new Error(`Evidence not found: ${evidenceId}`);
    err.statusCode = 404;
    err.code = 'NOT_FOUND';
    throw err;
  }
  const clean = sanitizeObject(input);
  const toCustodian = String(clean.toCustodian || '').trim();
  const purpose = String(clean.purpose || '').trim();
  if (!toCustodian || !purpose) {
    const err = new Error('toCustodian and purpose are required for custody transfer');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  const prev = item.custodyChain[item.custodyChain.length - 1];
  const now = new Date().toISOString();
  const seq = item.custodyChain.length + 1;
  const entry = {
    seq,
    action: 'TRANSFERRED',
    fromCustodian: item.currentCustodian,
    toCustodian,
    actor,
    purpose,
    contentSha256: item.contentSha256,
    prevEntryHash: prev ? prev.entryHash : 'GENESIS',
    ts: now
  };
  entry.entryHash = sha256Hex(JSON.stringify(entry));
  item.custodyChain.push(entry);
  item.currentCustodian = toCustodian;

  appendAudit(state, 'FORENSIC_CUSTODY_TRANSFERRED', actor, 'evidence', item.id, {
    incidentId: item.incidentId,
    fromCustodian: entry.fromCustodian,
    toCustodian,
    seq
  });

  return sanitizeEvidenceSummary(item);
}

function setLegalHold(state, evidenceId, hold, reason, actor = 'counsel') {
  const item = (state.evidence || []).find((e) => e.id === evidenceId);
  if (!item) {
    const err = new Error(`Evidence not found: ${evidenceId}`);
    err.statusCode = 404;
    err.code = 'NOT_FOUND';
    throw err;
  }
  const enabled = Boolean(hold);
  item.legalHold = enabled;
  item.legalHoldReason = enabled ? String(reason || 'Litigation & regulator hold active') : null;

  const prev = item.custodyChain[item.custodyChain.length - 1];
  const now = new Date().toISOString();
  const entry = {
    seq: item.custodyChain.length + 1,
    action: enabled ? 'LEGAL_HOLD_LOCKED' : 'LEGAL_HOLD_RELEASED',
    fromCustodian: item.currentCustodian,
    toCustodian: item.currentCustodian,
    actor,
    purpose: String(reason || (enabled ? 'Legal hold applied' : 'Legal hold released')),
    contentSha256: item.contentSha256,
    prevEntryHash: prev ? prev.entryHash : 'GENESIS',
    ts: now
  };
  entry.entryHash = sha256Hex(JSON.stringify(entry));
  item.custodyChain.push(entry);

  appendAudit(state, enabled ? 'LEGAL_HOLD_LOCKED' : 'LEGAL_HOLD_RELEASED', actor, 'evidence', item.id, {
    incidentId: item.incidentId,
    legalHold: enabled
  });
  return sanitizeEvidenceSummary(item);
}

function deleteEvidence(state, evidenceId, actor = 'admin') {
  const idx = (state.evidence || []).findIndex((e) => e.id === evidenceId);
  if (idx === -1) {
    const err = new Error(`Evidence not found: ${evidenceId}`);
    err.statusCode = 404;
    err.code = 'NOT_FOUND';
    throw err;
  }
  const item = state.evidence[idx];
  if (item.legalHold) {
    const err = new Error('Cannot delete forensic evidence while Legal Hold is active');
    err.statusCode = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  state.evidence.splice(idx, 1);
  appendAudit(state, 'FORENSIC_EVIDENCE_DELETED', actor, 'evidence', evidenceId, {
    incidentId: item.incidentId,
    contentSha256: item.contentSha256
  });
  return { deleted: true, id: evidenceId };
}

function decryptForensicEvidence(state, evidenceId, actor = 'counsel', purpose = 'Authorized review') {
  const item = (state.evidence || []).find((e) => e.id === evidenceId);
  if (!item) {
    const err = new Error(`Evidence not found: ${evidenceId}`);
    err.statusCode = 404;
    err.code = 'NOT_FOUND';
    throw err;
  }
  const plaintext = decryptVaultBlob(
    item.encryptedBlob,
    state.keys.vaultKeys,
    evidenceAad(item.incidentId, item.id)
  );
  const verifiedHash = sha256Hex(plaintext) === item.contentSha256;

  const prev = item.custodyChain[item.custodyChain.length - 1];
  const now = new Date().toISOString();
  const entry = {
    seq: item.custodyChain.length + 1,
    action: 'DECRYPTED_FOR_REVIEW',
    fromCustodian: item.currentCustodian,
    toCustodian: item.currentCustodian,
    actor,
    purpose: String(purpose || 'Authorized legal/forensic review'),
    contentSha256: item.contentSha256,
    prevEntryHash: prev ? prev.entryHash : 'GENESIS',
    ts: now
  };
  entry.entryHash = sha256Hex(JSON.stringify(entry));
  item.custodyChain.push(entry);

  appendAudit(state, 'FORENSIC_EVIDENCE_DECRYPTED', actor, 'evidence', item.id, {
    incidentId: item.incidentId,
    verifiedHash
  });

  return {
    ...sanitizeEvidenceSummary(item),
    plaintext,
    integrityVerified: verifiedHash
  };
}

function rotateVaultKeys(state, actor = 'admin') {
  if (!state.keys || !Array.isArray(state.keys.vaultKeys)) {
    throw new Error('Vault key store missing');
  }
  const previousKeys = state.keys.vaultKeys;
  const newKey = { ...generateVaultKey(), active: true };
  let rewrapped = 0;

  for (const item of state.evidence || []) {
    if (!item.encryptedBlob) continue;
    const aad = evidenceAad(item.incidentId, item.id);
    const plain = decryptVaultBlob(item.encryptedBlob, previousKeys, aad);
    item.encryptedBlob = encryptVaultBlob(plain, newKey, aad);
    rewrapped += 1;
  }

  for (const k of previousKeys) {
    k.active = false;
    k.retiredAt = new Date().toISOString();
  }
  state.keys.vaultKeys.unshift(newKey);

  appendAudit(state, 'VAULT_KEY_ROTATED', actor, 'vault', newKey.kid, {
    rewrappedEvidenceCount: rewrapped,
    totalKeysRetained: state.keys.vaultKeys.length
  });

  return {
    activeVaultKeyId: newKey.kid,
    rewrappedEvidenceCount: rewrapped,
    totalKeys: state.keys.vaultKeys.length
  };
}

module.exports = {
  VALID_EVIDENCE_TYPES,
  evidenceAad,
  sanitizeEvidenceSummary,
  addForensicEvidence,
  transferCustody,
  setLegalHold,
  deleteEvidence,
  decryptForensicEvidence,
  rotateVaultKeys
};
