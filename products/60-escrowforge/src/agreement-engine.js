'use strict';

const {
  randomId,
  normalizeSlug,
  canonicalJson,
  sha256Hex,
  actorLabel,
} = require('./security');

const AGREEMENT_TYPES = Object.freeze([
  'two_party_continuity',
  'three_party_single',
  'multi_beneficiary_master',
]);

const VERIFICATION_LEVELS = Object.freeze([
  'L1_MANIFEST',
  'L2_BUILD_REPRO',
  'L3_FULL_USABILITY',
]);

const VERIFICATION_RANK = Object.freeze({
  L1_MANIFEST: 1,
  L2_BUILD_REPRO: 2,
  L3_FULL_USABILITY: 3,
});

const ALLOWED_RELEASE_TRIGGERS = Object.freeze([
  'bankruptcy_insolvency',
  'cessation_of_business',
  'sla_material_breach',
  'failure_to_support',
  'change_of_control_discontinuation',
  'mutual_written_consent',
]);

const ARTIFACT_KINDS = Object.freeze([
  'source_archive',
  'build_manifest',
  'db_schema',
  'deploy_runbook',
  'container_sbom',
]);

function lintAgreement(spec) {
  const errors = [];
  const warnings = [];
  if (!spec || typeof spec !== 'object') {
    return { valid: false, errors: [{ code: 'INVALID_SPEC', message: 'Agreement spec object is required' }], warnings };
  }

  const name = String(spec.name || '').trim();
  if (name.length < 3) {
    errors.push({ code: 'INVALID_NAME', message: 'Agreement name must be at least 3 characters' });
  }

  const depositorName = String(spec.depositorName || '').trim();
  if (depositorName.length < 2) {
    errors.push({ code: 'MISSING_DEPOSITOR', message: 'depositorName is required' });
  }

  const applicationName = String(spec.applicationName || '').trim();
  if (applicationName.length < 2) {
    errors.push({ code: 'MISSING_APPLICATION', message: 'applicationName is required' });
  }

  const agreementType = String(spec.agreementType || 'multi_beneficiary_master');
  if (!AGREEMENT_TYPES.includes(agreementType)) {
    errors.push({ code: 'INVALID_AGREEMENT_TYPE', message: `agreementType must be one of: ${AGREEMENT_TYPES.join(', ')}` });
  }

  const cadence = Number(spec.depositCadenceDays ?? 30);
  if (!Number.isInteger(cadence) || cadence < 7 || cadence > 365) {
    errors.push({ code: 'INVALID_CADENCE', message: 'depositCadenceDays must be an integer between 7 and 365' });
  } else if (cadence > 90) {
    warnings.push({ code: 'WIDE_DEPOSIT_CADENCE', message: `Deposit cadence of ${cadence}d exceeds banking 90-day continuity standard` });
  }

  const verificationLevel = String(spec.requiredVerificationLevel || 'L1_MANIFEST');
  if (!VERIFICATION_LEVELS.includes(verificationLevel)) {
    errors.push({ code: 'INVALID_VERIFICATION_LEVEL', message: `requiredVerificationLevel must be one of: ${VERIFICATION_LEVELS.join(', ')}` });
  }

  const disputeWindowDays = Number(spec.disputeWindowDays ?? 10);
  if (!Number.isInteger(disputeWindowDays) || disputeWindowDays < 3 || disputeWindowDays > 30) {
    errors.push({ code: 'INVALID_DISPUTE_WINDOW', message: 'disputeWindowDays must be an integer between 3 and 30 days' });
  }

  const triggers = Array.isArray(spec.releaseTriggers) ? spec.releaseTriggers.map(String) : [];
  if (triggers.length === 0) {
    errors.push({ code: 'MISSING_RELEASE_TRIGGERS', message: 'At least one contractual releaseTrigger is required' });
  } else {
    for (const t of triggers) {
      if (!ALLOWED_RELEASE_TRIGGERS.includes(t)) {
        errors.push({ code: 'UNSUPPORTED_RELEASE_TRIGGER', message: `Unsupported release trigger: ${t}` });
      }
    }
  }

  const requiredArtifacts = Array.isArray(spec.requiredArtifactKinds)
    ? spec.requiredArtifactKinds.map(String)
    : ['source_archive', 'build_manifest'];
  if (requiredArtifacts.length === 0) {
    errors.push({ code: 'MISSING_REQUIRED_ARTIFACTS', message: 'At least one requiredArtifactKind is required' });
  } else {
    for (const k of requiredArtifacts) {
      if (!ARTIFACT_KINDS.includes(k)) {
        errors.push({ code: 'INVALID_ARTIFACT_KIND', message: `Unsupported artifact kind: ${k}` });
      }
    }
  }

  const splitCustody = Boolean(spec.splitCustody);
  if (splitCustody) {
    const threshold = Number(spec.splitThreshold ?? 2);
    const totalShares = Number(spec.splitTotalShares ?? 3);
    if (!Number.isInteger(threshold) || !Number.isInteger(totalShares) || threshold < 2 || threshold > totalShares || totalShares > 7) {
      errors.push({ code: 'INVALID_SPLIT_CUSTODY', message: 'splitCustody requires 2 <= splitThreshold <= splitTotalShares <= 7' });
    }
  }

  const acvCents = Number(spec.annualContractValueCents ?? 0);
  if (!Number.isInteger(acvCents) || acvCents < 0) {
    errors.push({ code: 'INVALID_ACV_CENTS', message: 'annualContractValueCents must be a non-negative integer' });
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

function createAgreement(store, spec, actor = 'system') {
  const lint = lintAgreement(spec);
  if (!lint.valid) {
    const err = new Error(`Agreement lint failed: ${lint.errors.map((e) => e.code).join(', ')}`);
    err.statusCode = 409;
    err.code = 'AGREEMENT_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  const slug = normalizeSlug(spec.slug || spec.id || spec.name);
  const id = spec.id ? normalizeSlug(spec.id) : `agr-${slug || randomId('a', 4)}`;
  if (store.state.agreements.some((a) => a.id === id || a.slug === slug)) {
    const err = new Error(`Escrow agreement with id/slug '${id}' already exists`);
    err.statusCode = 409;
    err.code = 'AGREEMENT_ALREADY_EXISTS';
    throw err;
  }

  const now = new Date().toISOString();
  const normalized = {
    id,
    slug: slug || id,
    name: String(spec.name).trim(),
    depositorName: String(spec.depositorName).trim(),
    applicationName: String(spec.applicationName).trim(),
    agreementType: String(spec.agreementType || 'multi_beneficiary_master'),
    depositCadenceDays: Number(spec.depositCadenceDays ?? 30),
    requiredVerificationLevel: String(spec.requiredVerificationLevel || 'L1_MANIFEST'),
    disputeWindowDays: Number(spec.disputeWindowDays ?? 10),
    releaseTriggers: Array.from(new Set(spec.releaseTriggers.map(String))),
    requiredArtifactKinds: Array.from(
      new Set(
        Array.isArray(spec.requiredArtifactKinds) && spec.requiredArtifactKinds.length > 0
          ? spec.requiredArtifactKinds.map(String)
          : ['source_archive', 'build_manifest']
      )
    ),
    splitCustody: Boolean(spec.splitCustody),
    splitThreshold: Boolean(spec.splitCustody) ? Number(spec.splitThreshold ?? 2) : 0,
    splitTotalShares: Boolean(spec.splitCustody) ? Number(spec.splitTotalShares ?? 3) : 0,
    targetRtoMinutes: Number(spec.targetRtoMinutes ?? 240),
    annualContractValueCents: Number(spec.annualContractValueCents ?? 0),
    legalHold: Boolean(spec.legalHold),
    legalHoldReason: String(spec.legalHoldReason || ''),
    internalNotes: String(spec.internalNotes || ''),
    status: 'active',
    version: 1,
    createdAt: now,
    updatedAt: now,
    createdBy: actorLabel(actor),
  };
  normalized.policySha256 = sha256Hex(canonicalJson({
    agreementType: normalized.agreementType,
    depositCadenceDays: normalized.depositCadenceDays,
    requiredVerificationLevel: normalized.requiredVerificationLevel,
    disputeWindowDays: normalized.disputeWindowDays,
    releaseTriggers: normalized.releaseTriggers,
    requiredArtifactKinds: normalized.requiredArtifactKinds,
    splitCustody: normalized.splitCustody,
    splitThreshold: normalized.splitThreshold,
    splitTotalShares: normalized.splitTotalShares,
  }));

  store.state.agreements.push(normalized);
  store.appendAudit({
    action: 'agreement.created',
    actor,
    resourceType: 'agreement',
    resourceId: normalized.id,
    details: {
      name: normalized.name,
      requiredVerificationLevel: normalized.requiredVerificationLevel,
      splitCustody: normalized.splitCustody,
      policySha256: normalized.policySha256,
    },
  });
  store.save();
  return normalized;
}

function setAgreementLegalHold(store, agreementId, { legalHold, reason = '' }, actor = 'system') {
  const agr = store.state.agreements.find((a) => a.id === agreementId);
  if (!agr) {
    const err = new Error('Escrow agreement not found');
    err.statusCode = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  agr.legalHold = Boolean(legalHold);
  agr.legalHoldReason = String(reason || '').trim();
  agr.updatedAt = new Date().toISOString();
  store.appendAudit({
    action: agr.legalHold ? 'agreement.legal_hold_enabled' : 'agreement.legal_hold_released',
    actor,
    resourceType: 'agreement',
    resourceId: agr.id,
    details: { legalHold: agr.legalHold, reason: agr.legalHoldReason },
  });
  store.save();
  return agr;
}

function enrollBeneficiary(store, agreementId, payload, actor = 'system') {
  const agr = store.state.agreements.find((a) => a.id === agreementId);
  if (!agr) {
    const err = new Error('Escrow agreement not found');
    err.statusCode = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  const orgName = String(payload.organizationName || '').trim();
  const contactEmail = String(payload.contactEmail || '').trim().toLowerCase();
  if (orgName.length < 2 || !contactEmail.includes('@')) {
    const err = new Error('organizationName and valid contactEmail are required');
    err.statusCode = 400;
    err.code = 'INVALID_BENEFICIARY';
    throw err;
  }

  if (agr.agreementType === 'three_party_single') {
    const existingActive = store.state.beneficiaries.filter(
      (b) => b.agreementId === agr.id && b.status === 'active'
    );
    if (existingActive.length >= 1) {
      const err = new Error('Three-party single-beneficiary agreement already has an enrolled beneficiary');
      err.statusCode = 409;
      err.code = 'SINGLE_BENEFICIARY_LIMIT';
      throw err;
    }
  }

  const ben = {
    id: payload.id ? normalizeSlug(payload.id) : randomId('ben', 6),
    agreementId: agr.id,
    organizationName: orgName,
    contactName: String(payload.contactName || 'Procurement Legal').trim(),
    contactEmail,
    tier: String(payload.tier || 'enterprise').trim(),
    arrCoveredCents: Number.isInteger(Number(payload.arrCoveredCents)) ? Number(payload.arrCoveredCents) : 0,
    internalBillingCode: String(payload.internalBillingCode || ''),
    status: 'active',
    enrolledAt: new Date().toISOString(),
    enrolledBy: actorLabel(actor),
  };

  store.state.beneficiaries.push(ben);
  store.appendAudit({
    action: 'beneficiary.enrolled',
    actor,
    resourceType: 'beneficiary',
    resourceId: ben.id,
    details: { agreementId: agr.id, organizationName: ben.organizationName, tier: ben.tier },
  });
  store.save();
  return ben;
}

module.exports = {
  AGREEMENT_TYPES,
  VERIFICATION_LEVELS,
  VERIFICATION_RANK,
  ALLOWED_RELEASE_TRIGGERS,
  ARTIFACT_KINDS,
  lintAgreement,
  createAgreement,
  setAgreementLegalHold,
  enrollBeneficiary,
};
