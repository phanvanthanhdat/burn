'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  scrubSecretsDeep,
  signEd25519Certificate,
} = require('./security');
const { parseImportPayload, autoMapHeaders } = require('./parser-mapper');
const { processSessionRows } = require('./transform-validator');
const { findActiveWaiverForSession } = require('./waiver-engine');
const { storeVaultArtifact } = require('./vault-engine');

function createImportSession(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});
  const bp = store.state.blueprints.find((b) => b.blueprintKey === input.blueprintKey);
  if (!bp) {
    return { ok: false, status: 404, code: 'BLUEPRINT_NOT_FOUND', error: `Blueprint "${input.blueprintKey}" not found` };
  }

  const parsed = parseImportPayload({
    format: input.format || 'auto',
    content: input.content,
    rows: input.rows,
  });

  if (parsed.rows.length === 0) {
    return { ok: false, status: 400, code: 'EMPTY_IMPORT_PAYLOAD', error: 'Import payload contains zero data rows' };
  }

  const autoMap = autoMapHeaders(bp, parsed.headers, parsed.rows);
  const customMapping = input.mapping && typeof input.mapping === 'object' ? sanitizeObject(input.mapping) : null;
  const activeMapping = customMapping ? { ...autoMap.mapping, ...customMapping } : autoMap.mapping;

  const mappedTargets = new Set(Object.values(activeMapping).filter(Boolean));
  const missingRequiredColumns = bp.columns
    .filter((c) => c.required && (c.defaultValue === null || c.defaultValue === undefined) && !mappedTargets.has(c.key))
    .map((c) => c.key);

  const validation = processSessionRows(bp, parsed.rows, activeMapping);
  const scrubbedNotes = scrubSecretsDeep(String(input.notes || ''));
  const scrubbedInternal = scrubSecretsDeep(String(input.internalNotes || ''));
  const payloadSha256 = sha256Hex(canonicalJson({
    blueprintKey: bp.blueprintKey,
    blueprintVersionSha256: bp.blueprintVersionSha256,
    mapping: activeMapping,
    rows: parsed.rows,
  }));

  const now = new Date().toISOString();
  const session = {
    id: randomId('imp', 8),
    blueprintKey: bp.blueprintKey,
    blueprintVersion: bp.version,
    blueprintVersionSha256: bp.blueprintVersionSha256,
    domain: bp.domain,
    customerId: String(input.customerId || 'cust_default').trim(),
    customerName: String(input.customerName || 'Customer Workspace').trim(),
    sourceFilename: String(input.sourceFilename || `upload.${parsed.format}`).trim(),
    sourceFormat: parsed.format,
    status: missingRequiredColumns.length > 0 ? 'mapped_incomplete' : 'validated',
    headers: parsed.headers,
    mapping: activeMapping,
    autoMappingDetails: autoMap.details,
    unmappedHeaders: parsed.headers.filter((h) => !activeMapping[h]),
    missingRequiredColumns,
    averageMappingConfidence: autoMap.averageConfidence,
    totalRows: validation.totalRows,
    validCount: validation.validCount,
    quarantineCount: validation.quarantineCount,
    errorRatePct: validation.errorRatePct,
    totalTransformsApplied: validation.totalTransformsApplied,
    secretDetections: validation.secretDetections,
    rawRows: parsed.rows,
    validRows: validation.validRows,
    quarantineRows: validation.quarantineRows,
    payloadSha256,
    notes: scrubbedNotes.value,
    internalNotes: scrubbedInternal.value,
    redactedNoteSecrets: scrubbedNotes.redactedCount + scrubbedInternal.redactedCount,
    commitId: null,
    rollbackId: null,
    vaultArtifactId: null,
    createdAt: now,
    updatedAt: now,
    createdBy: typeof actor === 'string' ? actor : (actor?.label || actor?.id || 'system'),
  };

  store.state.sessions.push(session);
  store.appendAudit({
    action: 'session.created',
    actor,
    resourceType: 'session',
    resourceId: session.id,
    details: {
      blueprintKey: bp.blueprintKey,
      customerId: session.customerId,
      totalRows: session.totalRows,
      validCount: session.validCount,
      quarantineCount: session.quarantineCount,
      errorRatePct: session.errorRatePct,
    },
  });

  return { ok: true, session };
}

function updateSessionMapping(store, sessionId, newMapping, actor = 'system') {
  const session = store.state.sessions.find((s) => s.id === sessionId);
  if (!session) {
    return { ok: false, status: 404, code: 'SESSION_NOT_FOUND', error: `Import session "${sessionId}" not found` };
  }
  if (session.status === 'committed' || session.status === 'rolled_back') {
    return { ok: false, status: 409, code: 'SESSION_IMMUTABLE', error: `Cannot remap session in status "${session.status}"` };
  }
  const bp = store.state.blueprints.find((b) => b.blueprintKey === session.blueprintKey);
  const cleanMap = sanitizeObject(newMapping || {});
  session.mapping = cleanMap;
  const mappedTargets = new Set(Object.values(cleanMap).filter(Boolean));
  session.missingRequiredColumns = bp.columns
    .filter((c) => c.required && (c.defaultValue === null || c.defaultValue === undefined) && !mappedTargets.has(c.key))
    .map((c) => c.key);
  session.unmappedHeaders = session.headers.filter((h) => !cleanMap[h]);

  const validation = processSessionRows(bp, session.rawRows, session.mapping);
  session.validCount = validation.validCount;
  session.quarantineCount = validation.quarantineCount;
  session.errorRatePct = validation.errorRatePct;
  session.totalTransformsApplied = validation.totalTransformsApplied;
  session.secretDetections = validation.secretDetections;
  session.validRows = validation.validRows;
  session.quarantineRows = validation.quarantineRows;
  session.status = session.missingRequiredColumns.length > 0 ? 'mapped_incomplete' : 'validated';
  session.payloadSha256 = sha256Hex(canonicalJson({
    blueprintKey: bp.blueprintKey,
    blueprintVersionSha256: bp.blueprintVersionSha256,
    mapping: session.mapping,
    rows: session.rawRows,
  }));
  session.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'session.remapped',
    actor,
    resourceType: 'session',
    resourceId: session.id,
    details: { validCount: session.validCount, quarantineCount: session.quarantineCount },
  });
  return { ok: true, session };
}

function patchSessionRows(store, sessionId, patches, actor = 'system') {
  const session = store.state.sessions.find((s) => s.id === sessionId);
  if (!session) {
    return { ok: false, status: 404, code: 'SESSION_NOT_FOUND', error: `Import session "${sessionId}" not found` };
  }
  if (session.status === 'committed' || session.status === 'rolled_back') {
    return { ok: false, status: 409, code: 'SESSION_IMMUTABLE', error: `Cannot patch session in status "${session.status}"` };
  }
  const bp = store.state.blueprints.find((b) => b.blueprintKey === session.blueprintKey);
  const patchList = Array.isArray(patches) ? patches : [];
  if (patchList.length === 0) {
    return { ok: false, status: 400, code: 'EMPTY_PATCHES', error: 'patches array is required' };
  }

  const inverseMap = {};
  for (const [src, target] of Object.entries(session.mapping || {})) {
    if (target) inverseMap[target] = src;
  }

  let appliedCount = 0;
  for (const item of patchList) {
    const cleanItem = sanitizeObject(item || {});
    const rowNumber = Number(cleanItem.rowNumber);
    if (!Number.isInteger(rowNumber) || rowNumber < 1 || rowNumber > session.rawRows.length) continue;
    const targetRow = session.rawRows[rowNumber - 1];
    const values = sanitizeObject(cleanItem.values || {});
    for (const [k, v] of Object.entries(values)) {
      const srcHeader = inverseMap[k] || k;
      targetRow[srcHeader] = v;
    }
    appliedCount += 1;
  }

  const validation = processSessionRows(bp, session.rawRows, session.mapping);
  session.validCount = validation.validCount;
  session.quarantineCount = validation.quarantineCount;
  session.errorRatePct = validation.errorRatePct;
  session.totalTransformsApplied = validation.totalTransformsApplied;
  session.secretDetections = validation.secretDetections;
  session.validRows = validation.validRows;
  session.quarantineRows = validation.quarantineRows;
  session.payloadSha256 = sha256Hex(canonicalJson({
    blueprintKey: bp.blueprintKey,
    blueprintVersionSha256: bp.blueprintVersionSha256,
    mapping: session.mapping,
    rows: session.rawRows,
  }));
  session.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'session.quarantine_patched',
    actor,
    resourceType: 'session',
    resourceId: session.id,
    details: { appliedCount, validCount: session.validCount, quarantineCount: session.quarantineCount },
  });
  return { ok: true, appliedCount, session };
}

function evaluateImportGate(store, { sessionId, blueprintKey, strictZeroQuarantine = false }) {
  const reasons = [];
  if (store.state.workspace.frozen) {
    reasons.push({
      code: 'WORKSPACE_FROZEN',
      status: 423,
      message: `Global workspace import freeze active: ${store.state.workspace.freezeReason || 'maintenance'}`,
    });
  }

  let session = null;
  let bp = null;
  if (sessionId) {
    session = store.state.sessions.find((s) => s.id === sessionId) || null;
    if (!session) {
      return { decision: 'BLOCK', httpStatus: 404, code: 'SESSION_NOT_FOUND', reasons: [{ code: 'SESSION_NOT_FOUND', message: `Session "${sessionId}" not found` }] };
    }
    bp = store.state.blueprints.find((b) => b.blueprintKey === session.blueprintKey) || null;
  } else if (blueprintKey) {
    bp = store.state.blueprints.find((b) => b.blueprintKey === blueprintKey) || null;
    if (!bp) {
      return { decision: 'BLOCK', httpStatus: 404, code: 'BLUEPRINT_NOT_FOUND', reasons: [{ code: 'BLUEPRINT_NOT_FOUND', message: `Blueprint "${blueprintKey}" not found` }] };
    }
  }

  if (bp && bp.frozen) {
    reasons.push({
      code: 'BLUEPRINT_FROZEN',
      status: 423,
      message: `Blueprint "${bp.blueprintKey}" is frozen: ${bp.freezeReason || 'change lock'}`,
    });
  }

  if (session && bp) {
    const activeWaiver = findActiveWaiverForSession(store, session);
    if (session.missingRequiredColumns.length > 0) {
      reasons.push({
        code: 'MAPPING_INCOMPLETE',
        status: 409,
        message: `Missing required column mappings: ${session.missingRequiredColumns.join(', ')}`,
      });
    }
    if (session.secretDetections > 0) {
      reasons.push({
        code: 'SECRETS_IN_PAYLOAD_BLOCKED',
        status: 409,
        message: `${session.secretDetections} raw credential/secret leak(s) detected in staging rows`,
      });
    }
    if (session.validCount === 0) {
      reasons.push({
        code: 'NO_VALID_ROWS',
        status: 409,
        message: 'Import session has zero valid rows to commit',
      });
    }
    if (session.quarantineCount > 0 && (!bp.allowPartialCommit || strictZeroQuarantine) && !activeWaiver) {
      reasons.push({
        code: 'QUARANTINE_ROWS_BLOCKING',
        status: 409,
        message: `${session.quarantineCount} quarantined row(s) block commit under strict zero-quarantine policy`,
      });
    }
    if (session.errorRatePct > bp.maxErrorRatePct && !activeWaiver) {
      reasons.push({
        code: 'ERROR_RATE_EXCEEDED',
        status: 409,
        message: `Error rate ${session.errorRatePct}% exceeds blueprint maxErrorRatePct (${bp.maxErrorRatePct}%)`,
      });
    }
    if (session.validCount > bp.requireGovernanceOverRows && !activeWaiver) {
      reasons.push({
        code: 'GOVERNANCE_WAIVER_REQUIRED',
        status: 409,
        message: `Row count ${session.validCount} exceeds requireGovernanceOverRows (${bp.requireGovernanceOverRows}) without approved IFWA1 waiver`,
      });
    }
  }

  if (reasons.length > 0) {
    const hasFreeze = reasons.some((r) => r.status === 423);
    return {
      decision: 'BLOCK',
      httpStatus: hasFreeze ? 423 : 409,
      code: reasons[0].code,
      blueprintKey: bp?.blueprintKey || null,
      sessionId: session?.id || null,
      reasons,
    };
  }

  const warn = session && session.quarantineCount > 0;
  return {
    decision: warn ? 'WARN' : 'ALLOW',
    httpStatus: 200,
    code: warn ? 'PARTIAL_COMMIT_READY' : 'IMPORT_GATE_ALLOWED',
    blueprintKey: bp?.blueprintKey || null,
    sessionId: session?.id || null,
    reasons: warn ? [{ code: 'QUARANTINE_PRESENT', message: `${session.quarantineCount} quarantined row(s) will be excluded from partial commit` }] : [],
  };
}

function commitImportSession(store, sessionId, options = {}, actor = 'system') {
  const opts = sanitizeObject(options || {});
  const idempotencyKey = opts.idempotencyKey ? String(opts.idempotencyKey).trim() : null;

  if (idempotencyKey) {
    const existingCommit = store.state.commits.find((c) => c.idempotencyKey === idempotencyKey && c.sessionId === sessionId);
    if (existingCommit) {
      return { ok: true, deduplicated: true, commit: existingCommit, certificate: existingCommit.certificate };
    }
  }

  const session = store.state.sessions.find((s) => s.id === sessionId);
  if (!session) {
    return { ok: false, status: 404, code: 'SESSION_NOT_FOUND', error: `Import session "${sessionId}" not found` };
  }
  if (session.status === 'committed') {
    const existing = store.state.commits.find((c) => c.id === session.commitId);
    return { ok: false, status: 409, code: 'SESSION_ALREADY_COMMITTED', error: 'Import session has already been committed', commit: existing };
  }
  if (session.status === 'rolled_back') {
    return { ok: false, status: 409, code: 'SESSION_ROLLED_BACK', error: 'Rolled-back sessions cannot be re-committed' };
  }

  const gate = evaluateImportGate(store, {
    sessionId,
    strictZeroQuarantine: Boolean(opts.strictZeroQuarantine),
  });
  if (gate.decision === 'BLOCK') {
    return {
      ok: false,
      status: gate.httpStatus,
      code: gate.code,
      error: gate.reasons[0]?.message || 'Commit blocked by ImportForge gate',
      gate,
    };
  }

  const activeWaiver = findActiveWaiverForSession(store, session);
  const committedRowManifest = session.validRows.map((r) => ({
    rowNumber: r.rowNumber,
    recordId: randomId('rec', 6),
    rowHash: r.rowHash,
  }));
  const commitManifestSha256 = sha256Hex(canonicalJson({
    sessionId: session.id,
    blueprintKey: session.blueprintKey,
    blueprintVersionSha256: session.blueprintVersionSha256,
    rows: committedRowManifest,
  }));

  // Encrypt raw staging payload into AES-256-GCM AAD Vault
  const vaultRes = storeVaultArtifact(store, {
    blueprintKey: session.blueprintKey,
    sessionId: session.id,
    category: 'committed_staging_payload',
    title: `Committed Payload ${session.sourceFilename}`,
    content: {
      customerId: session.customerId,
      rowCount: session.validCount,
      quarantineCount: session.quarantineCount,
      committedRows: session.validRows.map((r) => r.data),
    },
  }, actor);

  const commitId = randomId('cmt', 8);
  const now = new Date().toISOString();
  const keyRecord = store.getActiveSigningKey();
  const certificate = signEd25519Certificate('IFCM1', {
    commitId,
    sessionId: session.id,
    blueprintKey: session.blueprintKey,
    blueprintVersion: session.blueprintVersion,
    blueprintVersionSha256: session.blueprintVersionSha256,
    customerId: session.customerId,
    committedRowCount: session.validCount,
    quarantinedRowCount: session.quarantineCount,
    errorRatePct: session.errorRatePct,
    commitManifestSha256,
    waiverId: activeWaiver?.id || null,
    committedAt: now,
  }, keyRecord);

  const commit = {
    id: commitId,
    sessionId: session.id,
    blueprintKey: session.blueprintKey,
    blueprintVersion: session.blueprintVersion,
    domain: session.domain,
    customerId: session.customerId,
    customerName: session.customerName,
    idempotencyKey,
    status: 'committed',
    committedRowCount: session.validCount,
    quarantinedRowCount: session.quarantineCount,
    errorRatePct: session.errorRatePct,
    commitManifestSha256,
    rollbackManifest: committedRowManifest,
    waiverId: activeWaiver?.id || null,
    vaultArtifactId: vaultRes.artifact.id,
    certificate,
    committedAt: now,
    committedBy: typeof actor === 'string' ? actor : (actor?.label || actor?.id || 'system'),
    rolledBackAt: null,
    rollbackId: null,
  };

  session.status = 'committed';
  session.commitId = commitId;
  session.vaultArtifactId = vaultRes.artifact.id;
  session.updatedAt = now;

  store.state.commits.push(commit);
  store.state.certificates.push(certificate);
  store.appendAudit({
    action: 'import.committed',
    actor,
    resourceType: 'commit',
    resourceId: commitId,
    details: {
      sessionId: session.id,
      blueprintKey: session.blueprintKey,
      committedRowCount: commit.committedRowCount,
      quarantinedRowCount: commit.quarantinedRowCount,
      certId: certificate.id,
    },
  });

  return { ok: true, deduplicated: false, commit, certificate };
}

function rollbackCommit(store, commitId, reason, actor = 'system') {
  const commit = store.state.commits.find((c) => c.id === commitId);
  if (!commit) {
    return { ok: false, status: 404, code: 'COMMIT_NOT_FOUND', error: `Commit "${commitId}" not found` };
  }
  if (commit.status === 'rolled_back') {
    return { ok: false, status: 409, code: 'ALREADY_ROLLED_BACK', error: `Commit "${commitId}" has already been rolled back` };
  }
  const cleanReason = String(reason || '').trim();
  if (cleanReason.length < 4) {
    return { ok: false, status: 400, code: 'ROLLBACK_REASON_REQUIRED', error: 'Rollback reason (>= 4 chars) is required' };
  }

  const now = new Date().toISOString();
  const rollbackId = randomId('rbk', 8);
  const rollbackManifestSha256 = sha256Hex(canonicalJson({
    rollbackId,
    commitId: commit.id,
    revertedRecordIds: commit.rollbackManifest.map((m) => m.recordId),
    commitManifestSha256: commit.commitManifestSha256,
  }));

  const keyRecord = store.getActiveSigningKey();
  const certificate = signEd25519Certificate('IFRB1', {
    rollbackId,
    commitId: commit.id,
    sessionId: commit.sessionId,
    blueprintKey: commit.blueprintKey,
    customerId: commit.customerId,
    revertedRowCount: commit.committedRowCount,
    commitManifestSha256: commit.commitManifestSha256,
    rollbackManifestSha256,
    reason: cleanReason,
    rolledBackAt: now,
  }, keyRecord);

  const rollback = {
    id: rollbackId,
    commitId: commit.id,
    sessionId: commit.sessionId,
    blueprintKey: commit.blueprintKey,
    customerId: commit.customerId,
    revertedRowCount: commit.committedRowCount,
    revertedRecordIds: commit.rollbackManifest.map((m) => m.recordId),
    rollbackManifestSha256,
    reason: cleanReason,
    certificate,
    rolledBackAt: now,
    rolledBackBy: typeof actor === 'string' ? actor : (actor?.label || actor?.id || 'system'),
  };

  commit.status = 'rolled_back';
  commit.rolledBackAt = now;
  commit.rollbackId = rollbackId;

  const session = store.state.sessions.find((s) => s.id === commit.sessionId);
  if (session) {
    session.status = 'rolled_back';
    session.rollbackId = rollbackId;
    session.updatedAt = now;
  }

  store.state.rollbacks.push(rollback);
  store.state.certificates.push(certificate);
  store.appendAudit({
    action: 'import.rolled_back',
    actor,
    resourceType: 'rollback',
    resourceId: rollbackId,
    details: { commitId: commit.id, revertedRowCount: rollback.revertedRowCount, certId: certificate.id },
  });

  return { ok: true, rollback, certificate };
}

function summarizeSession(s, { customerSafe = false } = {}) {
  const base = {
    id: s.id,
    blueprintKey: s.blueprintKey,
    blueprintVersion: s.blueprintVersion,
    domain: s.domain,
    customerId: s.customerId,
    customerName: s.customerName,
    sourceFilename: s.sourceFilename,
    sourceFormat: s.sourceFormat,
    status: s.status,
    headers: s.headers,
    mapping: s.mapping,
    autoMappingDetails: s.autoMappingDetails,
    unmappedHeaders: s.unmappedHeaders,
    missingRequiredColumns: s.missingRequiredColumns,
    averageMappingConfidence: s.averageMappingConfidence,
    totalRows: s.totalRows,
    validCount: s.validCount,
    quarantineCount: s.quarantineCount,
    errorRatePct: s.errorRatePct,
    totalTransformsApplied: s.totalTransformsApplied,
    secretDetections: s.secretDetections,
    payloadSha256: s.payloadSha256,
    notes: s.notes,
    commitId: s.commitId,
    rollbackId: s.rollbackId,
    createdAt: s.createdAt,
    updatedAt: s.updatedAt,
  };
  if (!customerSafe) {
    base.internalNotes = s.internalNotes;
    base.vaultArtifactId = s.vaultArtifactId;
    base.createdBy = s.createdBy;
  }
  return base;
}

module.exports = {
  createImportSession,
  updateSessionMapping,
  patchSessionRows,
  evaluateImportGate,
  commitImportSession,
  rollbackCommit,
  summarizeSession,
};
