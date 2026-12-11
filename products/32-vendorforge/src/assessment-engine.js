'use strict';

const {
  randomId,
  sha256Hex,
  hashPin,
  signToken,
  signEd25519Certificate,
  encryptVaultBlob,
  decryptVaultBlob,
  generateVaultKey,
  appendAudit
} = require('./security');
const { recalculateVendorRisk } = require('./risk-engine');
const { formatUtcYmd } = require('./contract-engine');

const DAY_MS = 86400 * 1000;

function createTemplate(state, input, actor = 'admin') {
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('Template name is required');
    err.status = 400;
    err.code = 'INVALID_TEMPLATE';
    throw err;
  }
  const questions = Array.isArray(input.questions) ? input.questions : [];
  if (questions.length === 0) {
    const err = new Error('Template must include at least one question');
    err.status = 400;
    err.code = 'INVALID_TEMPLATE';
    throw err;
  }

  const normalizedQuestions = questions.map((q, idx) => ({
    id: String(q.id || `q${idx + 1}`),
    domain: String(q.domain || 'Security'),
    prompt: String(q.prompt || '').trim(),
    type: ['yes_no', 'single_choice', 'text'].includes(q.type) ? q.type : 'yes_no',
    weight: Math.max(1, Math.min(50, Math.round(Number(q.weight) || 10))),
    expectedAnswer: q.expectedAnswer !== undefined ? String(q.expectedAnswer) : 'yes',
    knockout: Boolean(q.knockout),
    knockoutSeverity: ['critical', 'high', 'medium'].includes(q.knockoutSeverity) ? q.knockoutSeverity : 'high',
    options: Array.isArray(q.options) ? q.options.map(String) : undefined
  }));

  const tpl = {
    id: randomId('tpl'),
    name,
    framework: String(input.framework || 'SOC2_CC9_2'),
    description: String(input.description || ''),
    version: 1,
    questions: normalizedQuestions,
    createdAt: new Date().toISOString()
  };
  state.templates.push(tpl);
  appendAudit(state, 'template.created', actor, 'template', tpl.id, {
    name: tpl.name,
    framework: tpl.framework,
    questionCount: tpl.questions.length
  });
  return tpl;
}

function dispatchAssessment(state, input, actor = 'security_reviewer') {
  const vendor = (state.vendors || []).find((v) => v.id === input.vendorId);
  if (!vendor) {
    const err = new Error('Vendor not found');
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  const template = (state.templates || []).find((t) => t.id === input.templateId) || state.templates[0];
  if (!template) {
    const err = new Error('Questionnaire template not found');
    err.status = 404;
    err.code = 'TEMPLATE_NOT_FOUND';
    throw err;
  }

  // Idempotency guard
  if (input.idempotencyKey) {
    const dup = (state.assessments || []).find((a) => a.idempotencyKey === input.idempotencyKey);
    if (dup) {
      return { assessment: dup, deduplicated: true };
    }
  }

  const nowIso = new Date().toISOString();
  const dueDays = Math.max(1, Math.min(180, Math.round(Number(input.dueDays) || 14)));
  const dueDate = input.dueDate || formatUtcYmd(Date.now() + dueDays * DAY_MS);
  const assessmentId = randomId('asm');

  const signed = signToken(
    {
      assessmentId,
      vendorId: vendor.id,
      scope: 'vendor_assessment_portal'
    },
    state.secrets.tokenSecret,
    Math.max(86400, (dueDays + 30) * 86400),
    'VFVA1'
  );

  const pinHash = input.portalPin ? hashPin(String(input.portalPin)) : null;

  const assessment = {
    id: assessmentId,
    vendorId: vendor.id,
    templateId: template.id,
    templateName: template.name,
    framework: template.framework,
    title: String(input.title || `${vendor.name} — ${template.name}`),
    vendorContactEmail: String(input.vendorContactEmail || vendor.securityContactEmail || ''),
    status: 'sent',
    dueDate,
    pinProtected: Boolean(pinHash),
    pinHash,
    portalJti: signed.payload.jti,
    portalToken: signed.token,
    portalExpiresAt: new Date(signed.payload.exp * 1000).toISOString(),
    questionsSnapshot: template.questions.map((q) => ({ ...q })),
    answers: {},
    scorePercent: null,
    knockoutFailures: [],
    submittedBy: null,
    submittedAt: null,
    reviewedBy: null,
    reviewedAt: null,
    reviewNotes: '',
    internalNotes: String(input.internalNotes || ''),
    idempotencyKey: input.idempotencyKey || null,
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.assessments.push(assessment);
  appendAudit(state, 'assessment.dispatched', actor, 'assessment', assessment.id, {
    vendorId: vendor.id,
    templateId: template.id,
    pinProtected: assessment.pinProtected,
    dueDate
  });

  return {
    assessment,
    deduplicated: false,
    portalUrl: `/portal?token=${encodeURIComponent(signed.token)}`
  };
}

function gradeAndSubmitAssessment(state, assessment, submission, actor = 'vendor_contact') {
  if (assessment.status === 'reviewed') {
    const err = new Error('Assessment has already been finalized');
    err.status = 409;
    err.code = 'ASSESSMENT_FINALIZED';
    throw err;
  }

  const vendor = (state.vendors || []).find((v) => v.id === assessment.vendorId);
  if (!vendor) {
    const err = new Error('Vendor not found');
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }

  const submittedAnswers = submission.answers && typeof submission.answers === 'object' ? submission.answers : {};
  let totalWeight = 0;
  let earnedWeight = 0;
  const knockoutFailures = [];
  const generatedFindings = [];
  const normalizedAnswers = {};
  const nowIso = new Date().toISOString();

  for (const q of assessment.questionsSnapshot || []) {
    const rawAns = submittedAnswers[q.id];
    const value = rawAns && typeof rawAns === 'object' ? String(rawAns.value ?? '') : String(rawAns ?? '');
    const comment = rawAns && typeof rawAns === 'object' ? String(rawAns.comment ?? '') : '';
    const trimmed = value.trim();

    normalizedAnswers[q.id] = {
      value: trimmed,
      comment: comment.trim(),
      passed: false
    };

    totalWeight += q.weight;

    let passed = false;
    if (q.type === 'text') {
      passed = trimmed.length >= 4;
    } else {
      passed = trimmed.toLowerCase() === String(q.expectedAnswer || 'yes').toLowerCase();
    }

    normalizedAnswers[q.id].passed = passed;
    if (passed) {
      earnedWeight += q.weight;
    } else if (q.knockout) {
      knockoutFailures.push({
        questionId: q.id,
        domain: q.domain,
        prompt: q.prompt,
        actualAnswer: trimmed || '(blank)',
        expectedAnswer: q.expectedAnswer,
        severity: q.knockoutSeverity || 'high'
      });

      // Automatically generate a tracked Risk Finding for every failed knockout control
      const slaDays = (q.knockoutSeverity || 'high') === 'critical' ? 14 : 30;
      const finding = {
        id: randomId('fnd'),
        vendorId: vendor.id,
        assessmentId: assessment.id,
        questionId: q.id,
        title: `Failed Knockout Control [${q.domain}]: ${q.prompt.slice(0, 90)}`,
        description: `Vendor answered "${trimmed || '(blank)'}" (expected "${q.expectedAnswer}"). ${comment ? `Vendor note: ${comment}` : ''}`.trim(),
        severity: q.knockoutSeverity || 'high',
        status: 'open',
        dueDate: formatUtcYmd(Date.now() + slaDays * DAY_MS),
        ownerEmail: vendor.ownerEmail || 'security@company.com',
        internalWhisperNotes: [],
        createdAt: nowIso,
        updatedAt: nowIso
      };
      state.findings.push(finding);
      generatedFindings.push(finding);
    }
  }

  const scorePercent = totalWeight > 0 ? Math.round((earnedWeight / totalWeight) * 100) : 100;
  assessment.answers = normalizedAnswers;
  assessment.scorePercent = scorePercent;
  assessment.knockoutFailures = knockoutFailures;
  assessment.submittedBy = String(submission.submittedBy || assessment.vendorContactEmail || actor);
  assessment.submittedAt = nowIso;
  assessment.status = 'submitted';
  assessment.updatedAt = nowIso;

  // Optional self-reported evidence note uploaded by vendor in portal
  if (submission.evidenceDocument && submission.evidenceDocument.title && submission.evidenceDocument.content) {
    uploadVendorEvidence(
      state,
      vendor.id,
      {
        evidenceType: submission.evidenceDocument.evidenceType || 'soc2_type2',
        title: submission.evidenceDocument.title,
        content: submission.evidenceDocument.content,
        expiresAt: submission.evidenceDocument.expiresAt || formatUtcYmd(Date.now() + 365 * DAY_MS),
        verified: false
      },
      assessment.submittedBy
    );
  }

  const riskProfile = recalculateVendorRisk(state, vendor);
  appendAudit(state, 'assessment.submitted', assessment.submittedBy, 'assessment', assessment.id, {
    vendorId: vendor.id,
    scorePercent,
    knockoutFailureCount: knockoutFailures.length,
    generatedFindingIds: generatedFindings.map((f) => f.id)
  });

  return {
    assessment,
    scorePercent,
    knockoutFailures,
    generatedFindings,
    riskProfile
  };
}

function uploadVendorEvidence(state, vendorId, input, actor = 'security_reviewer') {
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    const err = new Error('Vendor not found');
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  const title = String(input.title || '').trim();
  const content = String(input.content ?? '');
  if (!title || !content) {
    const err = new Error('Evidence title and content are required');
    err.status = 400;
    err.code = 'INVALID_EVIDENCE';
    throw err;
  }

  const activeVaultKey = state.keys.activeVaultKey;
  const evidenceId = randomId('evd');
  const existingSameType = (state.evidence || []).filter(
    (e) => e.vendorId === vendor.id && e.evidenceType === (input.evidenceType || 'other')
  );
  const version = existingSameType.length + 1;
  const aadContext = `${vendor.id}:${evidenceId}:v${version}`;
  const encrypted = encryptVaultBlob(content, activeVaultKey, aadContext);
  const nowIso = new Date().toISOString();

  const record = {
    id: evidenceId,
    vendorId: vendor.id,
    evidenceType: String(input.evidenceType || 'soc2_type2'),
    title,
    version,
    sha256: sha256Hex(content),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    expiresAt: input.expiresAt || null,
    verified: Boolean(input.verified),
    verifiedBy: input.verified ? actor : null,
    verifiedAt: input.verified ? nowIso : null,
    uploadedBy: actor,
    uploadedAt: nowIso,
    archived: false,
    vaultEnvelope: encrypted
  };

  state.evidence.push(record);
  const riskProfile = recalculateVendorRisk(state, vendor);
  appendAudit(state, 'evidence.uploaded', actor, 'evidence', record.id, {
    vendorId: vendor.id,
    evidenceType: record.evidenceType,
    version,
    verified: record.verified,
    kid: activeVaultKey.kid
  });

  return {
    evidence: sanitizeEvidenceMetadata(record),
    riskProfile
  };
}

function sanitizeEvidenceMetadata(record) {
  return {
    id: record.id,
    vendorId: record.vendorId,
    evidenceType: record.evidenceType,
    title: record.title,
    version: record.version,
    sha256: record.sha256,
    sizeBytes: record.sizeBytes,
    expiresAt: record.expiresAt,
    verified: record.verified,
    verifiedBy: record.verifiedBy,
    verifiedAt: record.verifiedAt,
    uploadedBy: record.uploadedBy,
    uploadedAt: record.uploadedAt,
    archived: record.archived,
    vaultKeyId: record.vaultEnvelope ? record.vaultEnvelope.kid : null
  };
}

function readVendorEvidenceContent(state, evidenceId, actor = 'security_reviewer') {
  const record = (state.evidence || []).find((e) => e.id === evidenceId);
  if (!record) {
    const err = new Error('Evidence not found');
    err.status = 404;
    err.code = 'EVIDENCE_NOT_FOUND';
    throw err;
  }
  const allVaultKeys = [state.keys.activeVaultKey, ...(state.keys.previousVaultKeys || [])].filter(Boolean);
  const aadContext = `${record.vendorId}:${record.id}:v${record.version}`;
  const content = decryptVaultBlob(record.vaultEnvelope, allVaultKeys, aadContext);
  appendAudit(state, 'evidence.decrypted', actor, 'evidence', record.id, {
    vendorId: record.vendorId,
    evidenceType: record.evidenceType
  });
  return {
    metadata: sanitizeEvidenceMetadata(record),
    content
  };
}

function rotateEvidenceVaultKey(state, actor = 'admin') {
  const oldActive = state.keys.activeVaultKey;
  const nextKey = generateVaultKey();
  if (!Array.isArray(state.keys.previousVaultKeys)) state.keys.previousVaultKeys = [];
  if (oldActive) {
    state.keys.previousVaultKeys.unshift(oldActive);
    if (state.keys.previousVaultKeys.length > 5) {
      state.keys.previousVaultKeys.length = 5;
    }
  }
  state.keys.activeVaultKey = nextKey;

  // Re-wrap all existing evidence records to the new vault key for zero-downtime migration
  const allKeys = [nextKey, ...state.keys.previousVaultKeys];
  let reencryptedCount = 0;
  for (const record of state.evidence || []) {
    if (!record.vaultEnvelope) continue;
    const aadContext = `${record.vendorId}:${record.id}:v${record.version}`;
    const plaintext = decryptVaultBlob(record.vaultEnvelope, allKeys, aadContext);
    record.vaultEnvelope = encryptVaultBlob(plaintext, nextKey, aadContext);
    reencryptedCount += 1;
  }

  appendAudit(state, 'vault.key_rotated', actor, 'workspace', state.workspace.slug, {
    newKid: nextKey.kid,
    previousKid: oldActive ? oldActive.kid : null,
    reencryptedCount
  });
  return {
    activeVaultKeyId: nextKey.kid,
    previousVaultKeyCount: state.keys.previousVaultKeys.length,
    reencryptedCount
  };
}

function approveOrRejectVendor(state, vendorId, decisionInput, actor = 'security_reviewer', actorRole = 'security_reviewer') {
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    const err = new Error('Vendor not found');
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  const decision = String(decisionInput.decision || '').toLowerCase();
  if (!['approved', 'conditionally_approved', 'rejected'].includes(decision)) {
    const err = new Error('Decision must be approved, conditionally_approved, or rejected');
    err.status = 400;
    err.code = 'INVALID_APPROVAL_DECISION';
    throw err;
  }

  const riskProfile = recalculateVendorRisk(state, vendor);
  const overrideRequested = Boolean(decisionInput.overrideWithRiskAcceptance);
  const justification = String(decisionInput.justification || '').trim();

  // Compliance Gate Enforcement for SOC2 CC9.2
  if (decision === 'approved' && !riskProfile.gateReady) {
    if (!overrideRequested) {
      const err = new Error(
        `Compliance Gate Blocked: Vendor cannot be approved due to ${riskProfile.complianceBlockers.join(', ')}`
      );
      err.status = 409;
      err.code = 'COMPLIANCE_GATE_BLOCKED';
      err.blockers = riskProfile.complianceBlockers;
      throw err;
    }
    if (actorRole !== 'admin') {
      const err = new Error('Only an Admin can override a Compliance Gate with formal Risk Acceptance');
      err.status = 403;
      err.code = 'RISK_ACCEPTANCE_ADMIN_ONLY';
      throw err;
    }
    if (justification.length < 10) {
      const err = new Error('Risk Acceptance override requires a written justification (>= 10 characters)');
      err.status = 400;
      err.code = 'JUSTIFICATION_REQUIRED';
      throw err;
    }
  }

  const nowIso = new Date().toISOString();
  const nextReviewDays = Math.max(30, Math.round(Number(decisionInput.nextReviewDays) || riskProfile.reviewCadenceDays));
  const nextReviewAt = formatUtcYmd(Date.now() + nextReviewDays * DAY_MS);

  vendor.status = decision;
  vendor.lastReviewedAt = nowIso;
  vendor.lastReviewedBy = String(decisionInput.reviewerEmail || actor);
  vendor.nextReviewAt = decision === 'rejected' ? null : nextReviewAt;
  vendor.riskAcceptanceOverride = overrideRequested
    ? { approvedBy: actor, justification, approvedAt: nowIso, waivedBlockers: riskProfile.complianceBlockers }
    : null;
  vendor.updatedAt = nowIso;

  // Issue tamper-proof Native Ed25519 TPRM Review Certificate (VFRA1)
  const certPayload = {
    certId: randomId('cert'),
    workspace: state.workspace.slug,
    workspaceName: state.workspace.name,
    vendorId: vendor.id,
    vendorName: vendor.name,
    vendorDomain: vendor.domain,
    isSubprocessor: Boolean(vendor.isSubprocessor),
    decision,
    inherentScore: riskProfile.inherentScore,
    inherentTier: riskProfile.inherentTier,
    residualScore: riskProfile.residualScore,
    residualTier: riskProfile.residualTier,
    verifiedEvidenceTypes: riskProfile.verifiedEvidenceTypes,
    openFindingsCount: riskProfile.openFindingsCount,
    riskAcceptanceOverride: Boolean(overrideRequested),
    reviewer: vendor.lastReviewedBy,
    reviewedAt: nowIso,
    validUntil: vendor.nextReviewAt
  };

  const signedCert = signEd25519Certificate(certPayload, state.keys.activeSigningKey, 'VFRA1');
  const certRecord = {
    id: certPayload.certId,
    vendorId: vendor.id,
    decision,
    kid: signedCert.kid,
    fingerprint: signedCert.fingerprint,
    certificate: signedCert.certificate,
    payload: certPayload,
    issuedAt: nowIso
  };
  state.certificates.push(certRecord);
  vendor.latestCertificateId = certRecord.id;

  // If an assessmentId was linked, mark it reviewed
  if (decisionInput.assessmentId) {
    const asm = (state.assessments || []).find((a) => a.id === decisionInput.assessmentId && a.vendorId === vendor.id);
    if (asm) {
      asm.status = 'reviewed';
      asm.reviewedBy = vendor.lastReviewedBy;
      asm.reviewedAt = nowIso;
      asm.reviewNotes = justification;
      asm.updatedAt = nowIso;
    }
  }

  recalculateVendorRisk(state, vendor);
  appendAudit(state, `vendor.${decision}`, vendor.lastReviewedBy, 'vendor', vendor.id, {
    certificateId: certRecord.id,
    fingerprint: certRecord.fingerprint,
    inherentTier: riskProfile.inherentTier,
    residualScore: riskProfile.residualScore,
    overrideWithRiskAcceptance: overrideRequested
  });

  return {
    vendor,
    certificate: certRecord,
    riskProfile
  };
}

module.exports = {
  createTemplate,
  dispatchAssessment,
  gradeAndSubmitAssessment,
  uploadVendorEvidence,
  sanitizeEvidenceMetadata,
  readVendorEvidenceContent,
  rotateEvidenceVaultKey,
  approveOrRejectVendor
};
