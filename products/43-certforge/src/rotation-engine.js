'use strict';

const { randomId, signEd25519Certificate, appendAudit } = require('./security');
const { inspectPem, evaluateCertPolicy } = require('./x509-engine');

const RUNBOOK_TEMPLATES = {
  TLS_PUBLIC: [
    'Verify CAA DNS records and ACME/CA issuer authorization',
    'Generate fresh ECDSA P-256 or RSA-2048+ keypair & CSR (zero key reuse)',
    'Stage new fullchain PEM on canary load balancer / ingress controller',
    'Execute TLS handshake & chain verification smoke test (TLS 1.2/1.3)',
    'Promote to 100% production edge nodes and archive superseded fingerprint'
  ],
  MTLS_INTERNAL: [
    'Confirm dual-trust CA bundle is loaded on all upstream & downstream mesh peers',
    'Mint short-lived leaf certificate from internal Issuing CA with SPIFFE/SAN match',
    'Roll out client/server certificate via zero-downtime hot reload',
    'Validate mutual authentication across dependent microservices',
    'Revoke old serial number in internal CRL/OCSP after drain window'
  ],
  SAML_IDP: [
    'Publish secondary X.509 signing certificate in IdP SAML 2.0 metadata XML',
    'Notify all external enterprise SPs / partners via Partner Rotation Portal',
    'Confirm dual-certificate ingestion on all connected Service Providers',
    'Switch active signing key to new certificate and run SSO login smoke test',
    'Remove expired primary certificate from metadata after grace period'
  ],
  CODE_SIGNING: [
    'Verify HSM/vault signing key custody and dual-control authorization',
    'Issue replacement code-signing certificate with RFC 3161 timestamping',
    'Update CI/CD signing pipeline secret reference and sign canary artifact',
    'Verify signature chain on clean verification runner (Windows/macOS/Linux)',
    'Publish updated public trust anchor and retire previous signing cert'
  ],
  API_CLIENT: [
    'Generate new client X.509 keypair and submit public PEM to API partner',
    'Confirm partner allowlist has registered new SHA-256 thumbprint alongside old',
    'Perform canary authenticated API call with new client certificate',
    'Cut over production worker fleet and verify zero 401/403 TLS errors',
    'Request partner removal of superseded client thumbprint'
  ]
};

function getActiveWaiver(state, certId, nowMs = Date.now()) {
  return (state.waivers || []).find(
    (w) => w.certId === certId && w.status === 'APPROVED' && Date.parse(w.expiresAt) > nowMs
  ) || null;
}

function buildRunbookSteps(category) {
  const templates = RUNBOOK_TEMPLATES[category] || RUNBOOK_TEMPLATES.TLS_PUBLIC;
  return templates.map((title, idx) => ({
    stepNumber: idx + 1,
    title,
    completed: false,
    completedBy: null,
    completedAt: null
  }));
}

function initiateRotation(state, { certId, targetDate, notes, initiatedBy }) {
  const cert = (state.certificates || []).find((c) => c.id === certId);
  if (!cert) {
    const err = new Error('Certificate not found');
    err.status = 404;
    err.code = 'CERT_NOT_FOUND';
    throw err;
  }

  const now = new Date().toISOString();
  const rotation = {
    id: randomId('rot'),
    certId: cert.id,
    commonName: cert.commonName,
    category: cert.category,
    status: 'IN_PROGRESS',
    initiatedBy: initiatedBy || 'sre@cloudpay.io',
    initiatedAt: now,
    targetDate: targetDate || new Date(Date.now() + 3 * 86400000).toISOString(),
    notes: String(notes || ''),
    oldFingerprint256: cert.fingerprint256,
    oldValidTo: cert.validTo,
    stagedPem: null,
    stagedInspection: null,
    stagedAt: null,
    stagedBy: null,
    steps: buildRunbookSteps(cert.category),
    approvedBy: null,
    approvedAt: null,
    completedAt: null,
    rotationCertificate: null,
    certificateFingerprint: null
  };

  state.rotations.unshift(rotation);
  appendAudit(state, 'rotation.initiated', rotation.initiatedBy, 'rotation', rotation.id, {
    certId: cert.id,
    commonName: cert.commonName,
    oldFingerprint256: cert.fingerprint256
  });
  return rotation;
}

function completeRunbookStep(state, rotationId, stepNumber, actor) {
  const rot = (state.rotations || []).find((r) => r.id === rotationId);
  if (!rot) {
    const err = new Error('Rotation not found');
    err.status = 404;
    err.code = 'ROTATION_NOT_FOUND';
    throw err;
  }
  const step = rot.steps.find((s) => s.stepNumber === Number(stepNumber));
  if (!step) {
    const err = new Error('Runbook step not found');
    err.status = 404;
    err.code = 'STEP_NOT_FOUND';
    throw err;
  }
  step.completed = true;
  step.completedBy = actor;
  step.completedAt = new Date().toISOString();
  appendAudit(state, 'rotation.step_completed', actor, 'rotation', rot.id, { stepNumber: step.stepNumber });
  return rot;
}

function stageReplacementPem(state, rotationId, { pem, actor }) {
  const rot = (state.rotations || []).find((r) => r.id === rotationId);
  if (!rot) {
    const err = new Error('Rotation not found');
    err.status = 404;
    err.code = 'ROTATION_NOT_FOUND';
    throw err;
  }
  if (rot.status === 'COMPLETED' || rot.status === 'CANCELLED') {
    const err = new Error(`Cannot stage PEM for rotation in status ${rot.status}`);
    err.status = 409;
    err.code = 'INVALID_ROTATION_STATE';
    throw err;
  }

  const inspected = inspectPem(pem);
  if (inspected.fingerprint256 === rot.oldFingerprint256) {
    const err = new Error('Replacement certificate has identical SHA-256 fingerprint to existing certificate');
    err.status = 400;
    err.code = 'SAME_CERTIFICATE_FINGERPRINT';
    throw err;
  }
  if (Date.parse(inspected.validTo) <= Date.now()) {
    const err = new Error('Replacement certificate is already expired');
    err.status = 400;
    err.code = 'REPLACEMENT_CERT_EXPIRED';
    throw err;
  }

  const cert = state.certificates.find((c) => c.id === rot.certId);
  const policyEval = evaluateCertPolicy(inspected, cert || { category: rot.category }, state.policy || {});
  const waiver = getActiveWaiver(state, rot.certId);
  if (policyEval.hasCriticalCrypto && !waiver) {
    const err = new Error('Replacement certificate fails cryptographic hygiene policy (weak SHA-1 or RSA < 2048)');
    err.status = 422;
    err.code = 'WEAK_CRYPTO_REJECTED';
    err.details = policyEval.findings;
    throw err;
  }

  rot.stagedPem = pem;
  rot.stagedInspection = inspected;
  rot.stagedAt = new Date().toISOString();
  rot.stagedBy = actor;
  rot.status = 'AWAITING_APPROVAL';

  appendAudit(state, 'rotation.pem_staged', actor, 'rotation', rot.id, {
    certId: rot.certId,
    newFingerprint256: inspected.fingerprint256,
    newValidTo: inspected.validTo
  });

  return rot;
}

function approveAndCompleteRotation(state, rotationId, { approverEmail, approverNotes = '' }) {
  const rot = (state.rotations || []).find((r) => r.id === rotationId);
  if (!rot) {
    const err = new Error('Rotation not found');
    err.status = 404;
    err.code = 'ROTATION_NOT_FOUND';
    throw err;
  }
  if (rot.status !== 'AWAITING_APPROVAL') {
    const err = new Error(`Rotation must be in AWAITING_APPROVAL state (current: ${rot.status})`);
    err.status = 409;
    err.code = 'ROTATION_NOT_STAGED';
    throw err;
  }
  if (!rot.stagedPem || !rot.stagedInspection) {
    const err = new Error('Cannot approve rotation without staged replacement PEM');
    err.status = 400;
    err.code = 'MISSING_STAGED_PEM';
    throw err;
  }

  // Strict Dual-Control Segregation of Duties (SOC2 CC6.7 / CC8.1)
  const normApprover = String(approverEmail || '').trim().toLowerCase();
  const normInitiator = String(rot.initiatedBy || '').trim().toLowerCase();
  const normStager = String(rot.stagedBy || '').trim().toLowerCase();
  if (!normApprover || normApprover === normInitiator || normApprover === normStager) {
    const err = new Error('Segregation of Duties violation: approver cannot be the rotation initiator or stager');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = state.certificates.find((c) => c.id === rot.certId);
  if (!cert) {
    const err = new Error('Target certificate missing from inventory');
    err.status = 404;
    err.code = 'CERT_NOT_FOUND';
    throw err;
  }

  const nowIso = new Date().toISOString();
  const nextMeta = rot.stagedInspection;

  // Archive superseded version in certificate rotation history
  if (!Array.isArray(cert.rotationHistory)) cert.rotationHistory = [];
  cert.rotationHistory.unshift({
    rotationId: rot.id,
    supersededFingerprint256: cert.fingerprint256,
    supersededValidTo: cert.validTo,
    replacedByFingerprint256: nextMeta.fingerprint256,
    replacedAt: nowIso,
    initiatedBy: rot.initiatedBy,
    approvedBy: approverEmail
  });

  // Update certificate record atomically
  cert.pem = rot.stagedPem;
  cert.commonName = nextMeta.commonName;
  cert.organization = nextMeta.organization;
  cert.subject = nextMeta.subject;
  cert.issuer = nextMeta.issuer;
  cert.issuerCn = nextMeta.issuerCn;
  cert.serialNumber = nextMeta.serialNumber;
  cert.fingerprint256 = nextMeta.fingerprint256;
  cert.fingerprintSha1 = nextMeta.fingerprintSha1;
  cert.validFrom = nextMeta.validFrom;
  cert.validTo = nextMeta.validTo;
  cert.validityDays = nextMeta.validityDays;
  cert.isCa = nextMeta.isCa;
  cert.selfSigned = nextMeta.selfSigned;
  cert.sans = nextMeta.sans;
  cert.hasWildcardSan = nextMeta.hasWildcardSan;
  cert.publicKeyAlgorithm = nextMeta.publicKeyAlgorithm;
  cert.publicKeyCurve = nextMeta.publicKeyCurve;
  cert.publicKeyBits = nextMeta.publicKeyBits;
  cert.signatureAlgorithm = nextMeta.signatureAlgorithm;
  cert.signatureHash = nextMeta.signatureHash;
  cert.weakSignature = nextMeta.weakSignature;
  cert.status = 'ACTIVE';
  cert.lastRotatedAt = nowIso;
  cert.updatedAt = nowIso;

  // Mark all runbook steps completed if not already
  for (const s of rot.steps) {
    if (!s.completed) {
      s.completed = true;
      s.completedBy = approverEmail;
      s.completedAt = nowIso;
    }
  }

  // Issue native Ed25519 CFRC1 Rotation Attestation Certificate
  const activeKey = state.ed25519Keys[0];
  const certPayload = {
    certType: 'CFRC1',
    workspaceId: state.workspace.id,
    workspaceName: state.workspace.name,
    rotationId: rot.id,
    certId: cert.id,
    commonName: cert.commonName,
    category: cert.category,
    oldFingerprint256: rot.oldFingerprint256,
    newFingerprint256: cert.fingerprint256,
    newValidTo: cert.validTo,
    initiatedBy: rot.initiatedBy,
    approvedBy: approverEmail,
    dualControlVerified: true,
    issuedAt: nowIso
  };
  const signed = signEd25519Certificate(certPayload, activeKey, 'CFRC1');

  rot.status = 'COMPLETED';
  rot.approvedBy = approverEmail;
  rot.approvedAt = nowIso;
  rot.approverNotes = String(approverNotes || '');
  rot.completedAt = nowIso;
  rot.newFingerprint256 = cert.fingerprint256;
  rot.newValidTo = cert.validTo;
  rot.rotationCertificate = signed.certificate;
  rot.certificateFingerprint = signed.fingerprint;
  rot.certificateKid = signed.kid;

  appendAudit(state, 'rotation.completed', approverEmail, 'rotation', rot.id, {
    certId: cert.id,
    oldFingerprint256: rot.oldFingerprint256,
    newFingerprint256: cert.fingerprint256,
    certificateFingerprint: signed.fingerprint
  });

  return { rotation: rot, certificate: cert, signedCertificate: signed };
}

function createExceptionWaiver(state, { certId, findingCode, justification, expiresInDays = 30, requestedBy }) {
  const cert = (state.certificates || []).find((c) => c.id === certId);
  if (!cert) {
    const err = new Error('Certificate not found');
    err.status = 404;
    err.code = 'CERT_NOT_FOUND';
    throw err;
  }
  const days = Math.max(1, Math.min(180, Number(expiresInDays) || 30));
  const now = Date.now();
  const waiver = {
    id: randomId('wvr'),
    certId: cert.id,
    commonName: cert.commonName,
    findingCode: String(findingCode || 'LEGACY_CRYPTO_TRANSITION'),
    justification: String(justification || ''),
    requestedBy: requestedBy || 'sre@cloudpay.io',
    requestedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + days * 86400000).toISOString(),
    status: 'PENDING',
    approvedBy: null,
    approvedAt: null,
    waiverCertificate: null,
    certificateFingerprint: null
  };
  state.waivers.unshift(waiver);
  appendAudit(state, 'waiver.requested', waiver.requestedBy, 'waiver', waiver.id, {
    certId: cert.id,
    findingCode: waiver.findingCode,
    expiresAt: waiver.expiresAt
  });
  return waiver;
}

function approveExceptionWaiver(state, waiverId, { approverEmail, decision = 'APPROVE' }) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING') {
    const err = new Error(`Waiver already decided (${waiver.status})`);
    err.status = 409;
    err.code = 'WAIVER_ALREADY_DECIDED';
    throw err;
  }
  if (String(approverEmail || '').trim().toLowerCase() === String(waiver.requestedBy || '').trim().toLowerCase()) {
    const err = new Error('Segregation of Duties violation: requester cannot approve own crypto policy waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowIso = new Date().toISOString();
  if (String(decision).toUpperCase() === 'REJECT') {
    waiver.status = 'REJECTED';
    waiver.approvedBy = approverEmail;
    waiver.approvedAt = nowIso;
    appendAudit(state, 'waiver.rejected', approverEmail, 'waiver', waiver.id, { certId: waiver.certId });
    return waiver;
  }

  const activeKey = state.ed25519Keys[0];
  const signed = signEd25519Certificate({
    certType: 'CFEX1',
    workspaceId: state.workspace.id,
    waiverId: waiver.id,
    certId: waiver.certId,
    commonName: waiver.commonName,
    findingCode: waiver.findingCode,
    requestedBy: waiver.requestedBy,
    approvedBy: approverEmail,
    expiresAt: waiver.expiresAt,
    issuedAt: nowIso
  }, activeKey, 'CFEX1');

  waiver.status = 'APPROVED';
  waiver.approvedBy = approverEmail;
  waiver.approvedAt = nowIso;
  waiver.waiverCertificate = signed.certificate;
  waiver.certificateFingerprint = signed.fingerprint;
  waiver.certificateKid = signed.kid;

  appendAudit(state, 'waiver.approved', approverEmail, 'waiver', waiver.id, {
    certId: waiver.certId,
    certificateFingerprint: signed.fingerprint
  });
  return waiver;
}

module.exports = {
  RUNBOOK_TEMPLATES,
  getActiveWaiver,
  initiateRotation,
  completeRunbookStep,
  stageReplacementPem,
  approveAndCompleteRotation,
  createExceptionWaiver,
  approveExceptionWaiver
};
