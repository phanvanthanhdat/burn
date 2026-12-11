'use strict';

const { randomId, actorLabel, signCertificate, appendAudit } = require('./security');
const { storeVaultArtifact } = require('./vault-engine');

const ALLOWED_FORM_TYPES = new Set([
  'MTC_UNIFORM',
  'SST_F0003',
  'NY_ST120',
  'TX_01_339',
  'CA_CDTFA_230',
  'NONPROFIT_501C3',
  'GOVERNMENT',
  'EU_VAT_LETTER',
]);

function computeExemptionStatus(cert, nowMs = Date.now()) {
  if (cert.status === 'REVOKED') return 'REVOKED';
  if (cert.status === 'PENDING_REVIEW') return 'PENDING_REVIEW';
  if (cert.expiresAt) {
    const expMs = Date.parse(cert.expiresAt);
    if (Number.isFinite(expMs)) {
      if (expMs <= nowMs) return 'EXPIRED';
      if (expMs - nowMs <= 30 * 86400 * 1000) return 'EXPIRING_30D';
    }
  }
  return 'VERIFIED';
}

function createExemptionCertificate(state, input, actor) {
  if (!input || !input.customerId || !input.customerName || !input.jurisdictionCode) {
    const err = new Error('Exemption certificate requires customerId, customerName, and jurisdictionCode.');
    err.status = 400;
    err.code = 'INVALID_EXEMPTION_INPUT';
    throw err;
  }

  const formType = String(input.formType || 'MTC_UNIFORM').toUpperCase();
  if (!ALLOWED_FORM_TYPES.has(formType)) {
    const err = new Error(`Unsupported exemption formType: ${formType}`);
    err.status = 400;
    err.code = 'UNSUPPORTED_FORM_TYPE';
    throw err;
  }

  const id = input.id || randomId('exm', 6);
  const jurisdictionCode = String(input.jurisdictionCode).toUpperCase();
  const documentContent =
    input.documentContent ||
    `Exemption Certificate ${formType} for ${input.customerName} (${jurisdictionCode}) — Permit #${input.exemptionNumber || 'N/A'}`;

  const vaultMeta = storeVaultArtifact(
    state,
    {
      title: `${formType} — ${input.customerName} (${jurisdictionCode})`,
      category: 'exemption_cert',
      jurisdictionCode,
      plaintext: documentContent,
      legalHold: Boolean(input.legalHold !== false),
      metadata: { customerId: input.customerId, formType },
    },
    actor
  );

  const nowIso = new Date().toISOString();
  const cert = {
    id,
    customerId: String(input.customerId),
    customerName: String(input.customerName),
    jurisdictionCode,
    formType,
    exemptionReason: String(input.exemptionReason || 'RESALE'),
    exemptionNumber: String(input.exemptionNumber || '').trim(),
    issuedAt: input.issuedAt || nowIso,
    expiresAt: input.expiresAt || null,
    status: input.autoVerify ? 'VERIFIED' : 'PENDING_REVIEW',
    vaultArtifactId: vaultMeta.id,
    submittedBy: actorLabel(actor),
    verifiedBy: input.autoVerify ? actorLabel(actor) : null,
    verifiedAt: input.autoVerify ? nowIso : null,
    attestationCertId: null,
    revokedAt: null,
    revokedReason: null,
    createdAt: nowIso,
  };

  if (input.autoVerify) {
    const signed = signCertificate(state, 'TXEX1', {
      exemptionId: cert.id,
      customerId: cert.customerId,
      customerName: cert.customerName,
      jurisdictionCode: cert.jurisdictionCode,
      formType: cert.formType,
      exemptionNumber: cert.exemptionNumber,
      expiresAt: cert.expiresAt,
      vaultArtifactId: cert.vaultArtifactId,
      verifiedBy: cert.verifiedBy,
    });
    cert.attestationCertId = signed.certId;
  }

  state.exemptions.push(cert);
  appendAudit(state, {
    actor,
    action: 'EXEMPTION_CERT_CREATED',
    resourceType: 'exemption_cert',
    resourceId: cert.id,
    details: { customerId: cert.customerId, jurisdictionCode: cert.jurisdictionCode, formType: cert.formType, status: cert.status },
  });

  return {
    ...cert,
    effectiveStatus: computeExemptionStatus(cert),
  };
}

function verifyExemptionCertificate(state, exemptionId, { notes = '' } = {}, actor) {
  const cert = state.exemptions.find((e) => e.id === exemptionId);
  if (!cert) {
    const err = new Error(`Exemption certificate not found: ${exemptionId}`);
    err.status = 404;
    err.code = 'EXEMPTION_NOT_FOUND';
    throw err;
  }
  if (cert.status === 'REVOKED') {
    const err = new Error('Cannot verify a revoked exemption certificate.');
    err.status = 409;
    err.code = 'EXEMPTION_REVOKED';
    throw err;
  }
  if (cert.expiresAt && Date.parse(cert.expiresAt) <= Date.now()) {
    const err = new Error('Cannot verify an already-expired exemption certificate.');
    err.status = 409;
    err.code = 'EXEMPTION_EXPIRED';
    throw err;
  }

  cert.status = 'VERIFIED';
  cert.verifiedBy = actorLabel(actor);
  cert.verifiedAt = new Date().toISOString();
  cert.verificationNotes = String(notes || '');

  const signed = signCertificate(state, 'TXEX1', {
    exemptionId: cert.id,
    customerId: cert.customerId,
    customerName: cert.customerName,
    jurisdictionCode: cert.jurisdictionCode,
    formType: cert.formType,
    exemptionNumber: cert.exemptionNumber,
    expiresAt: cert.expiresAt,
    vaultArtifactId: cert.vaultArtifactId,
    verifiedBy: cert.verifiedBy,
  });
  cert.attestationCertId = signed.certId;

  appendAudit(state, {
    actor,
    action: 'EXEMPTION_CERT_VERIFIED',
    resourceType: 'exemption_cert',
    resourceId: cert.id,
    details: { certId: signed.certId, verifiedBy: cert.verifiedBy },
  });

  return {
    exemption: { ...cert, effectiveStatus: computeExemptionStatus(cert) },
    certificate: signed,
  };
}

function revokeExemptionCertificate(state, exemptionId, { reason = 'Customer exemption invalid' } = {}, actor) {
  const cert = state.exemptions.find((e) => e.id === exemptionId);
  if (!cert) {
    const err = new Error(`Exemption certificate not found: ${exemptionId}`);
    err.status = 404;
    err.code = 'EXEMPTION_NOT_FOUND';
    throw err;
  }
  cert.status = 'REVOKED';
  cert.revokedAt = new Date().toISOString();
  cert.revokedReason = String(reason);
  appendAudit(state, {
    actor,
    action: 'EXEMPTION_CERT_REVOKED',
    resourceType: 'exemption_cert',
    resourceId: cert.id,
    details: { reason: cert.revokedReason },
  });
  return { ...cert, effectiveStatus: 'REVOKED' };
}

function findActiveExemption(state, customerId, jurisdictionCode, nowMs = Date.now()) {
  if (!customerId || !jurisdictionCode) return null;
  const code = String(jurisdictionCode).toUpperCase();
  for (const cert of state.exemptions) {
    if (cert.customerId !== customerId) continue;
    if (cert.jurisdictionCode !== code && cert.jurisdictionCode !== 'US-ALL') continue;
    const eff = computeExemptionStatus(cert, nowMs);
    if (eff === 'VERIFIED' || eff === 'EXPIRING_30D') {
      return cert;
    }
  }
  return null;
}

function listExemptions(state, nowMs = Date.now()) {
  return state.exemptions.map((c) => ({
    ...c,
    effectiveStatus: computeExemptionStatus(c, nowMs),
  }));
}

module.exports = {
  ALLOWED_FORM_TYPES,
  computeExemptionStatus,
  createExemptionCertificate,
  verifyExemptionCertificate,
  revokeExemptionCertificate,
  findActiveExemption,
  listExemptions,
};
