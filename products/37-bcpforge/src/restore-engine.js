'use strict';

const {
  randomId,
  sha256Hex,
  encryptVaultBlob,
  decryptVaultBlob,
  generateVaultKey,
  signEd25519Certificate
} = require('./security');

const VALID_RESTORE_TYPES = new Set([
  'FULL_DB_RESTORE',
  'PITR_WAL_REPLAY',
  'SNAPSHOT_VOLUME_MOUNT',
  'OBJECT_STORAGE_SYNC',
  'CONFIG_IAC_REBUILD',
  'KMS_KEY_RECOVERY'
]);

function getActiveVaultKey(state) {
  const keys = state.vaultKeys || [];
  return keys.find((k) => k.kid === state.activeVaultKid) || keys[0];
}

function buildRestoreAad(restoreId, serviceId) {
  return `bcpforge:restore:${restoreId}:${serviceId}`;
}

function logBackupRestoreTest(state, input) {
  const service = (state.services || []).find((s) => s.id === input.serviceId);
  if (!service) {
    const err = new Error(`Service not found: ${input.serviceId}`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }

  const restoreType = VALID_RESTORE_TYPES.has(input.restoreType) ? input.restoreType : 'FULL_DB_RESTORE';
  const operatorEmail = String(input.operatorEmail || service.ownerEmail).trim().toLowerCase();
  const backupSnapshotId = String(input.backupSnapshotId || '').trim();
  if (!backupSnapshotId) {
    const err = new Error('backupSnapshotId is required');
    err.statusCode = 400;
    err.code = 'BACKUP_SNAPSHOT_REQUIRED';
    throw err;
  }

  const now = new Date();
  const backupCreatedAt = input.backupCreatedAt
    ? new Date(input.backupCreatedAt).toISOString()
    : new Date(now.getTime() - 3 * 60 * 1000).toISOString();
  const restoreDurationSeconds = Math.max(1, Math.round(Number(input.restoreDurationSeconds) || 60));
  const backupAgeSeconds = input.backupAgeSeconds !== undefined && Number.isFinite(Number(input.backupAgeSeconds))
    ? Math.max(0, Math.round(Number(input.backupAgeSeconds)))
    : Math.max(0, Math.round((now.getTime() - Date.parse(backupCreatedAt)) / 1000));

  const expectedChecksum = String(input.expectedChecksum || '').trim().toLowerCase();
  const restoredChecksum = String(input.restoredChecksum || '').trim().toLowerCase();
  const checksumProvided = Boolean(expectedChecksum && restoredChecksum);
  const checksumMatched = checksumProvided ? expectedChecksum === restoredChecksum : Boolean(input.integrityChecksPassed);

  const expectedRowCount = input.expectedRowCount !== undefined ? Math.max(0, Number(input.expectedRowCount) || 0) : null;
  const restoredRowCount = input.restoredRowCount !== undefined ? Math.max(0, Number(input.restoredRowCount) || 0) : null;
  const rowCountMatched = expectedRowCount === null || restoredRowCount === null
    ? true
    : restoredRowCount >= expectedRowCount;

  const targetRtoSec = Math.max(0, Number(service.targetRtoMinutes || 0) * 60);
  const targetRpoSec = Math.max(0, Number(service.targetRpoMinutes || 0) * 60);
  const rtoMet = restoreDurationSeconds <= targetRtoSec;
  const rpoMet = backupAgeSeconds <= targetRpoSec;

  const integrityPassed = checksumMatched && rowCountMatched;
  const overallStatus = integrityPassed && rtoMet && rpoMet ? 'PENDING_VERIFICATION' : 'FAILED_CHECK';

  const restoreId = input.id ? String(input.id).trim() : randomId('rst');
  let vaultItemId = null;
  const evidenceTranscript = String(input.evidenceTranscript || '').trim();
  if (evidenceTranscript) {
    const activeVaultKey = getActiveVaultKey(state);
    const aadContext = buildRestoreAad(restoreId, service.id);
    const envelope = encryptVaultBlob(evidenceTranscript, activeVaultKey, aadContext);
    vaultItemId = randomId('vlt');
    if (!Array.isArray(state.vaultItems)) state.vaultItems = [];
    state.vaultItems.unshift({
      id: vaultItemId,
      targetType: 'restore',
      targetId: restoreId,
      serviceId: service.id,
      label: String(input.evidenceLabel || `Restore Transcript — ${backupSnapshotId}`).trim(),
      aadContext,
      contentSha256: sha256Hex(evidenceTranscript),
      byteLength: Buffer.byteLength(evidenceTranscript, 'utf8'),
      envelope,
      createdBy: operatorEmail,
      createdAt: now.toISOString()
    });
  }

  const record = {
    id: restoreId,
    serviceId: service.id,
    serviceName: service.name,
    serviceTier: service.tier,
    restoreType,
    targetEnvironment: String(input.targetEnvironment || 'isolated-dr-sandbox').trim(),
    backupSnapshotId,
    backupCreatedAt,
    backupSizeGb: Math.max(0, Number(input.backupSizeGb) || 0),
    restoreDurationSeconds,
    actualRtoMinutes: Math.round((restoreDurationSeconds / 60) * 100) / 100,
    backupAgeSeconds,
    actualRpoMinutes: Math.round((backupAgeSeconds / 60) * 100) / 100,
    targetRtoMinutes: service.targetRtoMinutes,
    targetRpoMinutes: service.targetRpoMinutes,
    rtoMet,
    rpoMet,
    expectedChecksum: expectedChecksum || null,
    restoredChecksum: restoredChecksum || null,
    checksumMatched,
    expectedRowCount,
    restoredRowCount,
    rowCountMatched,
    integrityPassed,
    status: overallStatus,
    operatorEmail,
    verifierEmail: null,
    verificationNotes: '',
    verifiedAt: null,
    vaultItemId,
    certificateId: null,
    certificate: null,
    testedAt: input.testedAt ? new Date(input.testedAt).toISOString() : now.toISOString(),
    createdAt: now.toISOString()
  };

  if (!Array.isArray(state.restores)) state.restores = [];
  state.restores.unshift(record);
  return record;
}

function certifyBackupRestore(state, restoreId, input = {}) {
  const record = (state.restores || []).find((r) => r.id === restoreId);
  if (!record) {
    const err = new Error(`Backup restore record not found: ${restoreId}`);
    err.statusCode = 404;
    err.code = 'RESTORE_NOT_FOUND';
    throw err;
  }
  if (!record.integrityPassed) {
    const err = new Error('Cannot certify backup restore that failed cryptographic checksum or row-count integrity verification');
    err.statusCode = 409;
    err.code = 'INTEGRITY_CHECK_FAILED';
    throw err;
  }
  if (record.status === 'VERIFIED_PASS') {
    const err = new Error('Backup restore is already certified');
    err.statusCode = 409;
    err.code = 'ALREADY_CERTIFIED';
    throw err;
  }
  const verifierEmail = String(input.verifierEmail || '').trim().toLowerCase();
  if (!verifierEmail) {
    const err = new Error('verifierEmail is required for dual-control backup restore certification');
    err.statusCode = 400;
    err.code = 'VERIFIER_REQUIRED';
    throw err;
  }
  if (verifierEmail === record.operatorEmail) {
    const err = new Error('Segregation of Duties violation: restore verifier cannot equal operator');
    err.statusCode = 409;
    err.code = 'SELF_VERIFICATION_FORBIDDEN';
    throw err;
  }

  const activeKey = (state.signingKeys || []).find((k) => k.kid === state.activeSigningKid) || (state.signingKeys || [])[0];
  const now = new Date().toISOString();
  const certId = randomId('bcfr');
  const certPayload = {
    certId,
    type: 'BACKUP_RESTORE_VERIFICATION',
    frameworks: ['SOC2_A1.2', 'SOC2_A1.3', 'ISO27001_A8.13', 'EU_DORA_ART12'],
    workspace: state.workspace.name,
    restoreId: record.id,
    serviceId: record.serviceId,
    serviceName: record.serviceName,
    restoreType: record.restoreType,
    targetEnvironment: record.targetEnvironment,
    backupSnapshotId: record.backupSnapshotId,
    restoreDurationSeconds: record.restoreDurationSeconds,
    actualRtoMinutes: record.actualRtoMinutes,
    targetRtoMinutes: record.targetRtoMinutes,
    rtoMet: record.rtoMet,
    rpoMet: record.rpoMet,
    checksumMatched: record.checksumMatched,
    restoredChecksum: record.restoredChecksum,
    vaultItemId: record.vaultItemId,
    operatorEmail: record.operatorEmail,
    verifierEmail,
    verifiedAt: now
  };

  const signed = signEd25519Certificate(certPayload, activeKey, 'BCFR1');

  record.status = record.rtoMet && record.rpoMet ? 'VERIFIED_PASS' : 'VERIFIED_SLA_BREACH';
  record.verifierEmail = verifierEmail;
  record.verificationNotes = String(input.verificationNotes || '').trim();
  record.verifiedAt = now;
  record.certificateId = certId;
  record.certificate = signed.certificate;

  if (!Array.isArray(state.certificates)) state.certificates = [];
  const certRecord = {
    id: certId,
    typ: 'BCFR1',
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    targetType: 'restore',
    targetId: record.id,
    serviceId: record.serviceId,
    issuedAt: now,
    payload: certPayload,
    certificate: signed.certificate
  };
  state.certificates.unshift(certRecord);

  return { restore: record, certificate: certRecord };
}

function decryptVaultItem(state, vaultItemId) {
  const item = (state.vaultItems || []).find((v) => v.id === vaultItemId);
  if (!item) {
    const err = new Error(`Vault item not found: ${vaultItemId}`);
    err.statusCode = 404;
    err.code = 'VAULT_ITEM_NOT_FOUND';
    throw err;
  }
  const plaintext = decryptVaultBlob(item.envelope, state.vaultKeys || [], item.aadContext);
  return {
    id: item.id,
    targetType: item.targetType,
    targetId: item.targetId,
    serviceId: item.serviceId,
    label: item.label,
    kid: item.envelope.kid,
    contentSha256: item.contentSha256,
    byteLength: item.byteLength,
    createdBy: item.createdBy,
    createdAt: item.createdAt,
    plaintext
  };
}

function rotateVaultKey(state) {
  const newKey = generateVaultKey();
  if (!Array.isArray(state.vaultKeys)) state.vaultKeys = [];
  state.vaultKeys.unshift(newKey);
  const previousKid = state.activeVaultKid;
  state.activeVaultKid = newKey.kid;

  let rewrappedCount = 0;
  for (const item of (state.vaultItems || [])) {
    const plain = decryptVaultBlob(item.envelope, state.vaultKeys, item.aadContext);
    item.envelope = encryptVaultBlob(plain, newKey, item.aadContext);
    rewrappedCount += 1;
  }

  return {
    previousKid,
    activeVaultKid: newKey.kid,
    rewrappedCount,
    totalKeysRetained: state.vaultKeys.length
  };
}

module.exports = {
  VALID_RESTORE_TYPES,
  buildRestoreAad,
  logBackupRestoreTest,
  certifyBackupRestore,
  decryptVaultItem,
  rotateVaultKey
};
