'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  signCertificate,
  parseIsoTimestampMs,
} = require('./security');
const { normalizeActor } = require('./store');

const VALID_PRIORITIES = new Set(['critical', 'high', 'medium', 'low']);
const APPROVER_ROLES = new Set(['admin', 'compliance_lead', 'security_reviewer']);

function createPbcRequest(store, input = {}, actor = 'system') {
  const title = String(input.title || '').trim();
  const framework = String(input.framework || '').trim().toUpperCase();
  if (!title) {
    const err = new Error('PBC request title is required');
    err.statusCode = 400;
    err.code = 'MISSING_TITLE';
    throw err;
  }
  const control = input.controlId
    ? store.state.controls.find((c) => c.id === input.controlId || c.controlCode === input.controlId)
    : null;
  const resolvedFramework = framework || (control && control.frameworkMappings[0]?.framework) || 'SOC2';
  const nowMs = Date.now();
  const dueMs = parseIsoTimestampMs(input.dueAt) || nowMs + 7 * 86400 * 1000;
  const nowIso = new Date(nowMs).toISOString();

  const seqNum = (store.state.pbcRequests.length || 0) + 1;
  const pbcCode = String(input.pbcCode || `PBC-${String(seqNum).padStart(3, '0')}`).toUpperCase();

  const pbc = {
    id: randomId('pbc_', 8),
    pbcCode,
    title,
    description: String(input.description || '').trim(),
    framework: resolvedFramework,
    auditWindowId: input.auditWindowId || (store.state.auditWindows.find((w) => w.framework === resolvedFramework)?.id || null),
    controlId: control ? control.id : null,
    controlCode: control ? control.controlCode : null,
    priority: VALID_PRIORITIES.has(input.priority) ? input.priority : 'high',
    assigneeEmail: String(input.assigneeEmail || control?.ownerEmail || 'compliance@meridian.local').trim().toLowerCase(),
    requestedBy: normalizeActor(actor),
    status: 'requested',
    dueAt: new Date(dueMs).toISOString(),
    attachedEvidenceIds: [],
    attachedTestRunIds: [],
    attachedVaultArtifactIds: [],
    evidenceBundleSha256: null,
    submissionNotes: null,
    submittedBy: null,
    submittedAt: null,
    reviewedBy: null,
    reviewedAt: null,
    reviewNotes: null,
    certificateId: null,
    certificate: null,
    comments: [
      {
        id: randomId('cmt_', 6),
        author: normalizeActor(actor),
        role: 'requester',
        message: String(input.description || `Requested evidence package for ${title}`),
        createdAt: nowIso,
      },
    ],
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  store.state.pbcRequests.unshift(pbc);
  store.appendAudit('pbc.created', actor, {
    pbcId: pbc.id,
    pbcCode: pbc.pbcCode,
    framework: pbc.framework,
    controlCode: pbc.controlCode,
    priority: pbc.priority,
    dueAt: pbc.dueAt,
  });
  store.save();
  return pbc;
}

function submitPbcEvidence(store, pbcId, input = {}, actor = 'system') {
  const pbc = store.state.pbcRequests.find((p) => p.id === pbcId || p.pbcCode === pbcId);
  if (!pbc) {
    const err = new Error('PBC request not found');
    err.statusCode = 404;
    err.code = 'PBC_NOT_FOUND';
    throw err;
  }
  if (pbc.status === 'accepted') {
    const err = new Error('Accepted PBC requests are locked and immutable');
    err.statusCode = 409;
    err.code = 'PBC_ALREADY_ACCEPTED';
    throw err;
  }

  const evidenceIds = Array.isArray(input.evidenceIds) ? input.evidenceIds.map(String) : [];
  const testRunIds = Array.isArray(input.testRunIds) ? input.testRunIds.map(String) : [];
  const vaultArtifactIds = Array.isArray(input.vaultArtifactIds) ? input.vaultArtifactIds.map(String) : [];

  if (evidenceIds.length === 0 && testRunIds.length === 0 && vaultArtifactIds.length === 0) {
    const err = new Error('Submitting a PBC response requires at least one evidenceId, testRunId, or vaultArtifactId');
    err.statusCode = 400;
    err.code = 'EMPTY_PBC_SUBMISSION';
    throw err;
  }

  const bundleHashes = [];
  for (const id of evidenceIds) {
    const ev = store.state.evidenceItems.find((e) => e.id === id);
    if (!ev) {
      const err = new Error(`Evidence item '${id}' not found`);
      err.statusCode = 404;
      err.code = 'EVIDENCE_NOT_FOUND';
      throw err;
    }
    bundleHashes.push({ type: 'evidence', id: ev.id, sha256: ev.contentSha256 });
  }
  for (const id of testRunIds) {
    const tr = store.state.testRuns.find((t) => t.id === id);
    if (!tr) {
      const err = new Error(`Test run '${id}' not found`);
      err.statusCode = 404;
      err.code = 'TEST_RUN_NOT_FOUND';
      throw err;
    }
    bundleHashes.push({ type: 'test_run', id: tr.id, sha256: tr.snapshotSha256, status: tr.status });
  }
  for (const id of vaultArtifactIds) {
    const va = store.state.vaultArtifacts.find((v) => v.id === id);
    if (!va) {
      const err = new Error(`Vault artifact '${id}' not found`);
      err.statusCode = 404;
      err.code = 'VAULT_ARTIFACT_NOT_FOUND';
      throw err;
    }
    bundleHashes.push({ type: 'vault_artifact', id: va.id, sha256: va.contentSha256 });
  }

  const nowIso = new Date().toISOString();
  pbc.attachedEvidenceIds = Array.from(new Set(evidenceIds));
  pbc.attachedTestRunIds = Array.from(new Set(testRunIds));
  pbc.attachedVaultArtifactIds = Array.from(new Set(vaultArtifactIds));
  pbc.evidenceBundleSha256 = sha256Hex(canonicalJson(bundleHashes));
  pbc.submissionNotes = String(input.notes || 'Evidence package attached for auditor review').trim();
  pbc.submittedBy = normalizeActor(actor);
  pbc.submittedAt = nowIso;
  pbc.status = 'submitted';
  pbc.updatedAt = nowIso;
  pbc.comments.push({
    id: randomId('cmt_', 6),
    author: normalizeActor(actor),
    role: 'control_owner',
    message: pbc.submissionNotes,
    createdAt: nowIso,
  });

  store.appendAudit('pbc.submitted', actor, {
    pbcId: pbc.id,
    pbcCode: pbc.pbcCode,
    evidenceBundleSha256: pbc.evidenceBundleSha256,
    itemCount: bundleHashes.length,
  });
  store.save();
  return pbc;
}

function reviewPbcRequest(store, pbcId, input = {}, actor = 'system') {
  const pbc = store.state.pbcRequests.find((p) => p.id === pbcId || p.pbcCode === pbcId);
  if (!pbc) {
    const err = new Error('PBC request not found');
    err.statusCode = 404;
    err.code = 'PBC_NOT_FOUND';
    throw err;
  }
  const decision = String(input.decision || '').trim().toLowerCase();
  if (!['accept', 'clarification_needed', 'reject'].includes(decision)) {
    const err = new Error('decision must be accept, clarification_needed, or reject');
    err.statusCode = 400;
    err.code = 'INVALID_PBC_DECISION';
    throw err;
  }
  if (decision === 'accept' && !pbc.evidenceBundleSha256) {
    const err = new Error('Cannot accept a PBC request with no submitted evidence bundle');
    err.statusCode = 409;
    err.code = 'PBC_EVIDENCE_REQUIRED';
    throw err;
  }

  const reviewerLabel = normalizeActor(actor);
  if (decision === 'accept' && pbc.submittedBy && reviewerLabel.toLowerCase() === pbc.submittedBy.toLowerCase()) {
    const err = new Error('Separation of Duties violation: submitter cannot self-accept their own PBC evidence package');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowIso = new Date().toISOString();
  pbc.reviewedBy = reviewerLabel;
  pbc.reviewedAt = nowIso;
  pbc.reviewNotes = String(input.notes || `Auditor marked PBC as ${decision}`).trim();
  pbc.status = decision === 'accept' ? 'accepted' : decision === 'reject' ? 'rejected' : 'clarification_needed';
  pbc.updatedAt = nowIso;
  pbc.comments.push({
    id: randomId('cmt_', 6),
    author: reviewerLabel,
    role: 'auditor',
    message: pbc.reviewNotes,
    createdAt: nowIso,
  });

  let cert = null;
  if (decision === 'accept') {
    cert = signCertificate(
      'EFPB1',
      {
        pbcId: pbc.id,
        pbcCode: pbc.pbcCode,
        workspaceId: store.state.workspace.id,
        framework: pbc.framework,
        auditWindowId: pbc.auditWindowId,
        controlId: pbc.controlId,
        controlCode: pbc.controlCode,
        evidenceBundleSha256: pbc.evidenceBundleSha256,
        attachedCounts: {
          evidence: pbc.attachedEvidenceIds.length,
          testRuns: pbc.attachedTestRunIds.length,
          vaultArtifacts: pbc.attachedVaultArtifactIds.length,
        },
        submittedBy: pbc.submittedBy,
        submittedAt: pbc.submittedAt,
        acceptedBy: reviewerLabel,
        acceptedAt: nowIso,
      },
      store.getActiveSigningKey()
    );
    pbc.certificateId = cert.certId;
    pbc.certificate = cert;
    store.state.certificates.unshift(cert);
  }

  store.appendAudit('pbc.reviewed', actor, {
    pbcId: pbc.id,
    pbcCode: pbc.pbcCode,
    decision,
    status: pbc.status,
    certId: cert ? cert.certId : null,
  });
  store.save();
  return { pbc, certificate: cert };
}

function requestControlException(store, input = {}, actor = 'system') {
  const control = store.state.controls.find(
    (c) => c.id === input.controlId || c.controlCode === input.controlId
  );
  if (!control) {
    const err = new Error('Control not found');
    err.statusCode = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  const justification = String(input.justification || '').trim();
  const compensatingControl = String(input.compensatingControl || '').trim();
  if (!justification || !compensatingControl) {
    const err = new Error('Exception requires both justification and compensatingControl');
    err.statusCode = 400;
    err.code = 'MISSING_EXCEPTION_FIELDS';
    throw err;
  }
  const maxDays = store.state.workspace.maxExceptionDays || 90;
  const durationDays = Math.max(1, Math.min(maxDays, Math.round(Number(input.durationDays) || 30)));
  const nowMs = Date.now();
  const expiresAt = parseIsoTimestampMs(input.expiresAt)
    ? new Date(Math.min(parseIsoTimestampMs(input.expiresAt), nowMs + maxDays * 86400 * 1000)).toISOString()
    : new Date(nowMs + durationDays * 86400 * 1000).toISOString();

  const requester = String(input.requestedBy || normalizeActor(actor)).trim();
  const nowIso = new Date(nowMs).toISOString();
  const ex = {
    id: randomId('exc_', 8),
    controlId: control.id,
    controlCode: control.controlCode,
    justification,
    compensatingControl,
    riskLevel: VALID_PRIORITIES.has(input.riskLevel) ? input.riskLevel : control.severity,
    requestedBy: requester,
    status: 'pending',
    expiresAt,
    decidedBy: null,
    decidedAt: null,
    decisionNotes: null,
    certificateId: null,
    certificate: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  store.state.exceptions.unshift(ex);
  store.appendAudit('exception.requested', actor, {
    exceptionId: ex.id,
    controlCode: ex.controlCode,
    requestedBy: ex.requestedBy,
    expiresAt: ex.expiresAt,
  });
  store.save();
  return ex;
}

function decideControlException(store, exceptionId, input = {}, actor = 'system', actorRole = 'admin') {
  const ex = store.state.exceptions.find((e) => e.id === exceptionId);
  if (!ex) {
    const err = new Error('Exception not found');
    err.statusCode = 404;
    err.code = 'EXCEPTION_NOT_FOUND';
    throw err;
  }
  if (ex.status !== 'pending') {
    const err = new Error(`Exception is already ${ex.status}`);
    err.statusCode = 409;
    err.code = 'EXCEPTION_ALREADY_DECIDED';
    throw err;
  }
  if (!APPROVER_ROLES.has(actorRole)) {
    const err = new Error('Only admin, compliance_lead, or security_reviewer may approve/reject exceptions');
    err.statusCode = 403;
    err.code = 'INSUFFICIENT_APPROVER_ROLE';
    throw err;
  }
  const decision = String(input.decision || '').trim().toLowerCase();
  if (!['approve', 'reject'].includes(decision)) {
    const err = new Error('decision must be approve or reject');
    err.statusCode = 400;
    err.code = 'INVALID_DECISION';
    throw err;
  }
  const approverLabel = String(input.approver || normalizeActor(actor)).trim();
  if (decision === 'approve' && approverLabel.toLowerCase() === ex.requestedBy.toLowerCase()) {
    const err = new Error('Dual-Control Separation of Duties violation: requester cannot self-approve a control exception');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowIso = new Date().toISOString();
  ex.status = decision === 'approve' ? 'approved' : 'rejected';
  ex.decidedBy = approverLabel;
  ex.decidedAt = nowIso;
  ex.decisionNotes = String(input.notes || `Exception ${ex.status} by ${approverLabel}`).trim();
  ex.updatedAt = nowIso;

  let cert = null;
  const control = store.state.controls.find((c) => c.id === ex.controlId);
  if (decision === 'approve') {
    cert = signCertificate(
      'EFEX1',
      {
        exceptionId: ex.id,
        workspaceId: store.state.workspace.id,
        controlId: ex.controlId,
        controlCode: ex.controlCode,
        justification: ex.justification,
        compensatingControl: ex.compensatingControl,
        requestedBy: ex.requestedBy,
        approvedBy: approverLabel,
        approvedAt: nowIso,
        expiresAt: ex.expiresAt,
      },
      store.getActiveSigningKey()
    );
    ex.certificateId = cert.certId;
    ex.certificate = cert;
    store.state.certificates.unshift(cert);
    if (control && control.status !== 'passing') {
      control.status = 'waived';
      control.activeExceptionId = ex.id;
      control.updatedAt = nowIso;
    }
  }

  store.appendAudit('exception.decided', actor, {
    exceptionId: ex.id,
    controlCode: ex.controlCode,
    decision: ex.status,
    decidedBy: approverLabel,
    certId: cert ? cert.certId : null,
  });
  store.save();
  return { exception: ex, control, certificate: cert };
}

module.exports = {
  createPbcRequest,
  submitPbcEvidence,
  reviewPbcRequest,
  requestControlException,
  decideControlException,
};
