'use strict';

const {
  randomId,
  sha256Hex,
  sanitizeObject,
  signEd25519Certificate,
  encryptVaultBlob,
  decryptVaultBlob,
  appendAudit
} = require('./security');
const {
  LAWFUL_BASES,
  SPECIAL_CATEGORY_CONDITIONS,
  TRANSFER_MECHANISMS,
  addDaysIso,
  daysBetweenUtc,
  evaluateDpiaTriggers,
  scoreDpiaRisk,
  evaluateTransferRisk,
  evaluateRetentionStatus
} = require('./privacy-engine');

function httpError(statusCode, code, message, details = null) {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  if (details) err.details = details;
  return err;
}

function getActiveEd25519Key(state) {
  const key = (state.signingKeys || []).find((k) => k.kid === state.activeSigningKid) || (state.signingKeys || [])[0];
  if (!key) throw httpError(500, 'NO_SIGNING_KEY', 'No Ed25519 signing key configured');
  return key;
}

function getActiveVaultKey(state) {
  const key = (state.vaultKeys || []).find((k) => k.kid === state.activeVaultKid) || (state.vaultKeys || [])[0];
  if (!key) throw httpError(500, 'NO_VAULT_KEY', 'No AES-256-GCM vault key configured');
  return key;
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function createRopaActivity(state, input, actor) {
  const clean = sanitizeObject(input || {});
  const name = String(clean.name || '').trim();
  if (!name) throw httpError(400, 'VALIDATION_ERROR', 'Activity name is required');
  const department = String(clean.department || '').trim();
  if (!department) throw httpError(400, 'VALIDATION_ERROR', 'Department is required');
  const ownerEmail = normalizeEmail(clean.ownerEmail);
  if (!ownerEmail || !ownerEmail.includes('@')) {
    throw httpError(400, 'VALIDATION_ERROR', 'Valid ownerEmail is required');
  }
  const lawfulBasis = String(clean.lawfulBasis || 'contract').trim().toLowerCase();
  if (!LAWFUL_BASES.has(lawfulBasis)) {
    throw httpError(400, 'INVALID_LAWFUL_BASIS', `Unsupported GDPR Art. 6 lawfulBasis: ${lawfulBasis}`);
  }
  const specialCategoryData = Boolean(clean.specialCategoryData);
  const specialCategoryCondition = clean.specialCategoryCondition ? String(clean.specialCategoryCondition).trim().toLowerCase() : null;
  if (specialCategoryData && (!specialCategoryCondition || !SPECIAL_CATEGORY_CONDITIONS.has(specialCategoryCondition))) {
    throw httpError(400, 'ART9_CONDITION_REQUIRED', 'Special category personal data requires a valid GDPR Art. 9(2) condition');
  }

  const nowIso = new Date().toISOString();
  const code = String(clean.code || `ROPA-${String((state.ropaActivities || []).length + 1).padStart(3, '0')}`).trim().toUpperCase();
  if ((state.ropaActivities || []).some((a) => a.code === code)) {
    throw httpError(409, 'DUPLICATE_ROPA_CODE', `RoPA activity code "${code}" already exists`);
  }

  const activity = {
    id: randomId('ropa'),
    code,
    name,
    department,
    ownerEmail,
    role: ['controller', 'processor', 'joint_controller'].includes(clean.role) ? clean.role : 'controller',
    status: ['DRAFT', 'ACTIVE', 'ARCHIVED'].includes(String(clean.status || '').toUpperCase())
      ? String(clean.status).toUpperCase()
      : 'ACTIVE',
    purposes: Array.isArray(clean.purposes) ? clean.purposes.map(String).filter(Boolean) : [],
    lawfulBasis,
    legitimateInterestSummary: clean.legitimateInterestSummary ? String(clean.legitimateInterestSummary) : null,
    dataSubjectCategories: Array.isArray(clean.dataSubjectCategories) ? clean.dataSubjectCategories.map(String).filter(Boolean) : [],
    personalDataCategories: Array.isArray(clean.personalDataCategories) ? clean.personalDataCategories.map(String).filter(Boolean) : [],
    specialCategoryData,
    specialCategoryCondition: specialCategoryData ? specialCategoryCondition : null,
    recipients: Array.isArray(clean.recipients) ? clean.recipients.map(String).filter(Boolean) : [],
    subprocessors: Array.isArray(clean.subprocessors) ? clean.subprocessors.map(String).filter(Boolean) : [],
    retentionDays: Number.isFinite(Number(clean.retentionDays)) ? Number(clean.retentionDays) : 365,
    retentionTrigger: String(clean.retentionTrigger || 'contract_termination'),
    securityMeasures: Array.isArray(clean.securityMeasures) ? clean.securityMeasures.map(String).filter(Boolean) : [],
    jurisdictions: Array.isArray(clean.jurisdictions) && clean.jurisdictions.length > 0
      ? clean.jurisdictions.map((j) => String(j).toUpperCase())
      : ['GDPR'],
    estimatedSubjects: Math.max(0, Number(clean.estimatedSubjects || 0)),
    dpiaCriteria: sanitizeObject(clean.dpiaCriteria || {}),
    internalLegalNotes: clean.internalLegalNotes ? String(clean.internalLegalNotes) : '',
    reviewCycleDays: Math.max(30, Number(clean.reviewCycleDays || 365)),
    lastReviewedAt: clean.lastReviewedAt || nowIso,
    reviewDueAt: clean.reviewDueAt || addDaysIso(nowIso, Math.max(30, Number(clean.reviewCycleDays || 365))),
    createdAt: nowIso,
    updatedAt: nowIso,
    createdBy: actor
  };

  activity.dpiaEvaluation = evaluateDpiaTriggers(activity);
  state.ropaActivities.push(activity);
  appendAudit(state, 'ropa.created', actor, 'ropa', activity.id, {
    code: activity.code,
    department: activity.department,
    lawfulBasis: activity.lawfulBasis,
    dpiaMandatory: activity.dpiaEvaluation.dpiaMandatory
  });
  return activity;
}

function updateRopaActivity(state, activityId, input, actor) {
  const activity = (state.ropaActivities || []).find((a) => a.id === activityId || a.code === activityId);
  if (!activity) throw httpError(404, 'ROPA_NOT_FOUND', 'RoPA activity not found');
  const clean = sanitizeObject(input || {});

  if (clean.lawfulBasis !== undefined) {
    const lb = String(clean.lawfulBasis).trim().toLowerCase();
    if (!LAWFUL_BASES.has(lb)) throw httpError(400, 'INVALID_LAWFUL_BASIS', `Unsupported lawfulBasis: ${lb}`);
    activity.lawfulBasis = lb;
  }
  const nextSpecial = clean.specialCategoryData !== undefined ? Boolean(clean.specialCategoryData) : activity.specialCategoryData;
  const nextCond = clean.specialCategoryCondition !== undefined
    ? (clean.specialCategoryCondition ? String(clean.specialCategoryCondition).trim().toLowerCase() : null)
    : activity.specialCategoryCondition;
  if (nextSpecial && (!nextCond || !SPECIAL_CATEGORY_CONDITIONS.has(nextCond))) {
    throw httpError(400, 'ART9_CONDITION_REQUIRED', 'Special category personal data requires a valid GDPR Art. 9(2) condition');
  }
  activity.specialCategoryData = nextSpecial;
  activity.specialCategoryCondition = nextSpecial ? nextCond : null;

  const stringFields = ['name', 'department', 'retentionTrigger', 'legitimateInterestSummary', 'internalLegalNotes'];
  for (const f of stringFields) {
    if (clean[f] !== undefined) activity[f] = String(clean[f]);
  }
  if (clean.ownerEmail !== undefined) activity.ownerEmail = normalizeEmail(clean.ownerEmail);
  if (clean.role !== undefined && ['controller', 'processor', 'joint_controller'].includes(clean.role)) {
    activity.role = clean.role;
  }
  if (clean.status !== undefined && ['DRAFT', 'ACTIVE', 'ARCHIVED'].includes(String(clean.status).toUpperCase())) {
    activity.status = String(clean.status).toUpperCase();
  }
  const arrayFields = ['purposes', 'dataSubjectCategories', 'personalDataCategories', 'recipients', 'subprocessors', 'securityMeasures', 'jurisdictions'];
  for (const f of arrayFields) {
    if (Array.isArray(clean[f])) {
      activity[f] = f === 'jurisdictions'
        ? clean[f].map((j) => String(j).toUpperCase())
        : clean[f].map(String).filter(Boolean);
    }
  }
  if (clean.retentionDays !== undefined && Number.isFinite(Number(clean.retentionDays))) {
    activity.retentionDays = Number(clean.retentionDays);
  }
  if (clean.estimatedSubjects !== undefined && Number.isFinite(Number(clean.estimatedSubjects))) {
    activity.estimatedSubjects = Math.max(0, Number(clean.estimatedSubjects));
  }
  if (clean.dpiaCriteria && typeof clean.dpiaCriteria === 'object') {
    activity.dpiaCriteria = { ...(activity.dpiaCriteria || {}), ...sanitizeObject(clean.dpiaCriteria) };
  }
  if (clean.markReviewed) {
    const nowIso = new Date().toISOString();
    activity.lastReviewedAt = nowIso;
    activity.reviewDueAt = addDaysIso(nowIso, activity.reviewCycleDays || 365);
  }
  if (clean.reviewDueAt) {
    activity.reviewDueAt = String(clean.reviewDueAt);
  }

  activity.updatedAt = new Date().toISOString();
  activity.dpiaEvaluation = evaluateDpiaTriggers(activity);
  appendAudit(state, 'ropa.updated', actor, 'ropa', activity.id, {
    code: activity.code,
    dpiaMandatory: activity.dpiaEvaluation.dpiaMandatory
  });
  return activity;
}

function evaluateActivityLaunchGate(state, activityId) {
  const activity = (state.ropaActivities || []).find((a) => a.id === activityId || a.code === activityId);
  if (!activity) throw httpError(404, 'ROPA_NOT_FOUND', 'RoPA activity not found');

  const nowIso = new Date().toISOString();
  const blockers = [];
  const warnings = [];

  if (!activity.purposes || activity.purposes.length === 0) {
    blockers.push({ code: 'ART30_MISSING_PURPOSES', message: 'GDPR Art. 30(1)(b) requires documented processing purposes' });
  }
  if (!activity.dataSubjectCategories || activity.dataSubjectCategories.length === 0) {
    blockers.push({ code: 'ART30_MISSING_SUBJECTS', message: 'GDPR Art. 30(1)(c) requires data subject categories' });
  }
  if (!activity.personalDataCategories || activity.personalDataCategories.length === 0) {
    blockers.push({ code: 'ART30_MISSING_DATA_CATEGORIES', message: 'GDPR Art. 30(1)(c) requires personal data categories' });
  }
  if (!activity.securityMeasures || activity.securityMeasures.length === 0) {
    blockers.push({ code: 'ART30_MISSING_TOMS', message: 'GDPR Art. 30(1)(g) requires technical & organizational security measures' });
  }
  if (activity.specialCategoryData && !activity.specialCategoryCondition) {
    blockers.push({ code: 'ART9_EXEMPTION_MISSING', message: 'Special category data requires an explicit GDPR Art. 9(2) condition' });
  }
  if (activity.retentionDays <= 0) {
    blockers.push({ code: 'ART5_INDEFINITE_RETENTION', message: 'GDPR Art. 5(1)(e) forbids indefinite personal data retention' });
  }

  const dpiaEval = evaluateDpiaTriggers(activity);
  const linkedDpias = (state.dpias || []).filter((d) => d.activityId === activity.id);
  const approvedDpia = linkedDpias.find((d) => d.status === 'APPROVED' && (!d.validUntil || Date.parse(d.validUntil) > Date.now()));
  if (dpiaEval.dpiaMandatory && !approvedDpia) {
    blockers.push({
      code: 'DPIA_APPROVAL_REQUIRED',
      message: `Mandatory GDPR Art. 35 DPIA required (${dpiaEval.triggers.join(', ')}) — no active DPO-approved DPIA found`
    });
  }

  const linkedTransfers = (state.transfers || []).filter((t) => t.activityId === activity.id && t.status !== 'RETIRED');
  for (const tr of linkedTransfers) {
    const evalTr = evaluateTransferRisk(tr, activity);
    if (!evalTr.isAdequate && tr.status !== 'APPROVED') {
      blockers.push({
        code: 'TIA_APPROVAL_REQUIRED',
        message: `Cross-border transfer to ${tr.destinationCountry} (${tr.importerName}) lacks DPO-approved TIA/SCC`,
        transferId: tr.id
      });
    } else if (!evalTr.compliant) {
      blockers.push({
        code: 'TRANSFER_NON_COMPLIANT',
        message: `Cross-border transfer ${tr.id} to ${tr.destinationCountry} failed compliance checks: ${evalTr.blockers.join('; ')}`,
        transferId: tr.id
      });
    }
  }

  const linkedSchedules = (state.retentionSchedules || []).filter((s) => s.activityId === activity.id);
  for (const sch of linkedSchedules) {
    const retEval = evaluateRetentionStatus(sch, state.legalHolds || [], nowIso);
    if (retEval.status === 'OVERDUE') {
      blockers.push({
        code: 'RETENTION_PURGE_OVERDUE',
        message: `Retention schedule "${sch.name}" is overdue by ${retEval.overdueDays} day(s) without an active Legal Hold`,
        scheduleId: sch.id
      });
    } else if (retEval.status === 'DUE_SOON') {
      warnings.push(`Retention schedule "${sch.name}" is due for purge in ${retEval.daysUntilDue} day(s)`);
    }
  }

  if (activity.reviewDueAt && daysBetweenUtc(nowIso, activity.reviewDueAt) < 0) {
    warnings.push(`Annual Art. 30 RoPA review overdue since ${activity.reviewDueAt}`);
  }

  const allowed = blockers.length === 0;
  return {
    activityId: activity.id,
    code: activity.code,
    name: activity.name,
    department: activity.department,
    allowed,
    gateStatus: allowed ? 'PASS' : 'BLOCKED',
    dpiaMandatory: dpiaEval.dpiaMandatory,
    approvedDpiaId: approvedDpia ? approvedDpia.id : null,
    blockers,
    warnings,
    evaluatedAt: nowIso
  };
}

function createDpia(state, input, actor) {
  const clean = sanitizeObject(input || {});
  const activity = (state.ropaActivities || []).find((a) => a.id === clean.activityId || a.code === clean.activityId);
  if (!activity) throw httpError(404, 'ROPA_NOT_FOUND', 'Target RoPA activity not found');

  const title = String(clean.title || `DPIA: ${activity.name}`).trim();
  const submittedBy = normalizeEmail(clean.submittedBy || actor || activity.ownerEmail);
  const riskVectors = sanitizeObject(clean.riskVectors || {});
  const mitigations = Array.isArray(clean.mitigations)
    ? clean.mitigations.map((m) => ({
      id: m.id || randomId('mit'),
      title: String(m.title || '').trim(),
      category: String(m.category || 'technical'),
      status: String(m.status || 'IMPLEMENTED').toUpperCase(),
      effectiveness: Number(m.effectiveness ?? 0.14)
    })).filter((m) => m.title)
    : [];

  const risk = scoreDpiaRisk(riskVectors, mitigations);
  const nowIso = new Date().toISOString();
  const dpia = {
    id: randomId('dpia'),
    activityId: activity.id,
    activityCode: activity.code,
    department: activity.department,
    title,
    necessityProportionality: String(clean.necessityProportionality || 'Data minimization and purpose limitation verified'),
    dataFlowSummary: String(clean.dataFlowSummary || ''),
    riskVectors,
    mitigations,
    ...risk,
    status: 'DRAFT',
    submittedBy,
    dpoDecision: null,
    dpoReviewer: null,
    dpoComments: null,
    supervisoryConsultationRef: clean.supervisoryConsultationRef ? String(clean.supervisoryConsultationRef) : null,
    certificate: null,
    certificateFingerprint: null,
    certificateKid: null,
    approvedAt: null,
    validUntil: null,
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.dpias.push(dpia);
  appendAudit(state, 'dpia.created', actor, 'dpia', dpia.id, {
    activityId: activity.id,
    inherentScore: dpia.inherentScore,
    residualScore: dpia.residualScore,
    residualLevel: dpia.residualLevel
  });
  return dpia;
}

function updateDpia(state, dpiaId, input, actor) {
  const dpia = (state.dpias || []).find((d) => d.id === dpiaId);
  if (!dpia) throw httpError(404, 'DPIA_NOT_FOUND', 'DPIA assessment not found');
  if (dpia.status === 'APPROVED') {
    throw httpError(409, 'DPIA_LOCKED', 'Approved DPIA is sealed; create a new revision instead');
  }
  const clean = sanitizeObject(input || {});
  if (clean.title) dpia.title = String(clean.title).trim();
  if (clean.necessityProportionality !== undefined) dpia.necessityProportionality = String(clean.necessityProportionality);
  if (clean.dataFlowSummary !== undefined) dpia.dataFlowSummary = String(clean.dataFlowSummary);
  if (clean.riskVectors && typeof clean.riskVectors === 'object') {
    dpia.riskVectors = sanitizeObject(clean.riskVectors);
  }
  if (Array.isArray(clean.mitigations)) {
    dpia.mitigations = clean.mitigations.map((m) => ({
      id: m.id || randomId('mit'),
      title: String(m.title || '').trim(),
      category: String(m.category || 'technical'),
      status: String(m.status || 'IMPLEMENTED').toUpperCase(),
      effectiveness: Number(m.effectiveness ?? 0.14)
    })).filter((m) => m.title);
  }
  if (clean.supervisoryConsultationRef !== undefined) {
    dpia.supervisoryConsultationRef = clean.supervisoryConsultationRef ? String(clean.supervisoryConsultationRef) : null;
  }
  if (clean.submitForReview) {
    dpia.status = 'IN_REVIEW';
    dpia.submittedBy = normalizeEmail(clean.submittedBy || actor || dpia.submittedBy);
  }

  const risk = scoreDpiaRisk(dpia.riskVectors, dpia.mitigations);
  Object.assign(dpia, risk);
  dpia.updatedAt = new Date().toISOString();
  appendAudit(state, 'dpia.updated', actor, 'dpia', dpia.id, {
    status: dpia.status,
    residualScore: dpia.residualScore,
    residualLevel: dpia.residualLevel
  });
  return dpia;
}

function decideDpia(state, dpiaId, input, actor) {
  const dpia = (state.dpias || []).find((d) => d.id === dpiaId);
  if (!dpia) throw httpError(404, 'DPIA_NOT_FOUND', 'DPIA assessment not found');
  const clean = sanitizeObject(input || {});
  const decision = String(clean.decision || '').toUpperCase();
  if (!['APPROVED', 'CHANGES_REQUESTED', 'REJECTED'].includes(decision)) {
    throw httpError(400, 'INVALID_DECISION', 'Decision must be APPROVED, CHANGES_REQUESTED, or REJECTED');
  }

  const reviewerEmail = normalizeEmail(clean.reviewerEmail || actor);
  const activity = (state.ropaActivities || []).find((a) => a.id === dpia.activityId);

  // Strict GDPR Art. 38(6) DPO independence / Segregation of Duties
  if (decision === 'APPROVED') {
    if (reviewerEmail && (reviewerEmail === normalizeEmail(dpia.submittedBy) || (activity && reviewerEmail === normalizeEmail(activity.ownerEmail)))) {
      throw httpError(409, 'SELF_APPROVAL_FORBIDDEN', 'GDPR Art. 38(6) Segregation of Duties: DPO reviewer cannot self-approve a DPIA they authored or own');
    }
    const consultationRef = clean.supervisoryConsultationRef || dpia.supervisoryConsultationRef;
    if (dpia.priorConsultationRequired && !consultationRef) {
      throw httpError(409, 'PRIOR_CONSULTATION_REQUIRED', 'GDPR Art. 36 Prior Consultation required: residual risk is CRITICAL (>= 75). Reduce residual risk or provide supervisoryConsultationRef.');
    }
    if (consultationRef) {
      dpia.supervisoryConsultationRef = String(consultationRef);
    }
  }

  const nowIso = new Date().toISOString();
  dpia.status = decision;
  dpia.dpoDecision = decision;
  dpia.dpoReviewer = reviewerEmail || actor;
  dpia.dpoComments = String(clean.comments || '');
  dpia.updatedAt = nowIso;

  if (decision === 'APPROVED') {
    const validDays = Math.max(30, Number(clean.validDays || 365));
    dpia.approvedAt = nowIso;
    dpia.validUntil = addDaysIso(nowIso, validDays);

    const keypair = getActiveEd25519Key(state);
    const certPayload = {
      org: state.org.name,
      orgSlug: state.org.slug,
      dpiaId: dpia.id,
      activityId: dpia.activityId,
      activityCode: dpia.activityCode,
      title: dpia.title,
      inherentScore: dpia.inherentScore,
      residualScore: dpia.residualScore,
      residualLevel: dpia.residualLevel,
      mitigationCount: dpia.mitigations.length,
      priorConsultationRef: dpia.supervisoryConsultationRef || null,
      dpoReviewer: dpia.dpoReviewer,
      approvedAt: dpia.approvedAt,
      validUntil: dpia.validUntil
    };
    const signed = signEd25519Certificate(certPayload, keypair, 'PFDP1');
    dpia.certificate = signed.certificate;
    dpia.certificateFingerprint = signed.fingerprint;
    dpia.certificateKid = signed.kid;
  }

  appendAudit(state, `dpia.${decision.toLowerCase()}`, dpia.dpoReviewer, 'dpia', dpia.id, {
    activityId: dpia.activityId,
    residualScore: dpia.residualScore,
    certificateFingerprint: dpia.certificateFingerprint
  });
  return dpia;
}

function createTransfer(state, input, actor) {
  const clean = sanitizeObject(input || {});
  const activity = (state.ropaActivities || []).find((a) => a.id === clean.activityId || a.code === clean.activityId);
  if (!activity) throw httpError(404, 'ROPA_NOT_FOUND', 'Linked RoPA activity not found');

  const importerName = String(clean.importerName || '').trim();
  if (!importerName) throw httpError(400, 'VALIDATION_ERROR', 'importerName is required');
  const destinationCountry = String(clean.destinationCountry || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(destinationCountry)) {
    throw httpError(400, 'VALIDATION_ERROR', 'destinationCountry must be a 2-letter ISO 3166-1 alpha-2 country code');
  }
  const transferMechanism = String(clean.transferMechanism || 'NONE').trim().toUpperCase();
  if (!TRANSFER_MECHANISMS.has(transferMechanism)) {
    throw httpError(400, 'INVALID_TRANSFER_MECHANISM', `Unsupported transfer mechanism: ${transferMechanism}`);
  }

  const nowIso = new Date().toISOString();
  const transfer = {
    id: randomId('tia'),
    activityId: activity.id,
    activityCode: activity.code,
    department: activity.department,
    importerName,
    importerRole: ['processor', 'controller', 'subprocessor'].includes(clean.importerRole) ? clean.importerRole : 'processor',
    destinationCountry,
    transferMechanism,
    dpfCertified: Boolean(clean.dpfCertified),
    sccVersion: clean.sccVersion ? String(clean.sccVersion) : (transferMechanism === 'EU_SCC_2021' ? '2021/914 Module 2 (C2P)' : null),
    supplementaryMeasures: Array.isArray(clean.supplementaryMeasures) ? clean.supplementaryMeasures.map(String) : [],
    includesSpecialCategory: Boolean(clean.includesSpecialCategory ?? activity.specialCategoryData),
    transferStartAt: clean.transferStartAt || nowIso,
    vnPdpdFiledAt: clean.vnPdpdFiledAt || null,
    expiresAt: clean.expiresAt || addDaysIso(nowIso, 365),
    submittedBy: normalizeEmail(clean.submittedBy || actor || activity.ownerEmail),
    status: 'PENDING_REVIEW',
    dpoReviewer: null,
    approvedAt: null,
    certificate: null,
    certificateFingerprint: null,
    certificateKid: null,
    createdAt: nowIso,
    updatedAt: nowIso
  };

  transfer.assessment = evaluateTransferRisk(transfer, activity);
  state.transfers.push(transfer);
  appendAudit(state, 'transfer.created', actor, 'transfer', transfer.id, {
    activityId: activity.id,
    importerName: transfer.importerName,
    destinationCountry: transfer.destinationCountry,
    transferMechanism: transfer.transferMechanism
  });
  return transfer;
}

function approveTransfer(state, transferId, input, actor) {
  const transfer = (state.transfers || []).find((t) => t.id === transferId);
  if (!transfer) throw httpError(404, 'TRANSFER_NOT_FOUND', 'Transfer Impact Assessment not found');
  const clean = sanitizeObject(input || {});
  const activity = (state.ropaActivities || []).find((a) => a.id === transfer.activityId);

  if (clean.transferMechanism) {
    const mech = String(clean.transferMechanism).trim().toUpperCase();
    if (!TRANSFER_MECHANISMS.has(mech)) throw httpError(400, 'INVALID_TRANSFER_MECHANISM', `Unsupported transferMechanism: ${mech}`);
    transfer.transferMechanism = mech;
  }
  if (Array.isArray(clean.supplementaryMeasures)) {
    transfer.supplementaryMeasures = clean.supplementaryMeasures.map(String);
  }
  if (clean.vnPdpdFiledAt !== undefined) {
    transfer.vnPdpdFiledAt = clean.vnPdpdFiledAt ? String(clean.vnPdpdFiledAt) : null;
  }
  if (clean.dpfCertified !== undefined) {
    transfer.dpfCertified = Boolean(clean.dpfCertified);
  }
  if (clean.expiresAt) {
    transfer.expiresAt = String(clean.expiresAt);
  }

  const reviewerEmail = normalizeEmail(clean.reviewerEmail || actor);
  if (reviewerEmail && reviewerEmail === normalizeEmail(transfer.submittedBy)) {
    throw httpError(409, 'SELF_APPROVAL_FORBIDDEN', 'Segregation of Duties: Transfer submitter cannot self-approve TIA');
  }

  const assessment = evaluateTransferRisk(transfer, activity);
  transfer.assessment = assessment;
  if (!assessment.compliant) {
    throw httpError(409, 'TRANSFER_MECHANISM_REQUIRED', `Cannot approve non-compliant transfer: ${assessment.blockers.join('; ')}`, { blockers: assessment.blockers });
  }

  const nowIso = new Date().toISOString();
  transfer.status = 'APPROVED';
  transfer.dpoReviewer = reviewerEmail || actor;
  transfer.approvedAt = nowIso;
  transfer.updatedAt = nowIso;

  const keypair = getActiveEd25519Key(state);
  const signed = signEd25519Certificate({
    org: state.org.name,
    orgSlug: state.org.slug,
    transferId: transfer.id,
    activityId: transfer.activityId,
    importerName: transfer.importerName,
    destinationCountry: transfer.destinationCountry,
    transferMechanism: transfer.transferMechanism,
    safeguardScore: assessment.safeguardScore,
    riskScore: assessment.riskScore,
    dpoReviewer: transfer.dpoReviewer,
    approvedAt: transfer.approvedAt,
    expiresAt: transfer.expiresAt
  }, keypair, 'PFTR1');

  transfer.certificate = signed.certificate;
  transfer.certificateFingerprint = signed.fingerprint;
  transfer.certificateKid = signed.kid;

  appendAudit(state, 'transfer.approved', transfer.dpoReviewer, 'transfer', transfer.id, {
    destinationCountry: transfer.destinationCountry,
    transferMechanism: transfer.transferMechanism,
    certificateFingerprint: transfer.certificateFingerprint
  });
  return transfer;
}

function createRetentionSchedule(state, input, actor) {
  const clean = sanitizeObject(input || {});
  const activity = (state.ropaActivities || []).find((a) => a.id === clean.activityId || a.code === clean.activityId);
  if (!activity) throw httpError(404, 'ROPA_NOT_FOUND', 'Linked RoPA activity not found');

  const name = String(clean.name || `${activity.name} Retention Policy`).trim();
  const retentionDays = Number(clean.retentionDays ?? activity.retentionDays ?? 365);
  if (!Number.isFinite(retentionDays) || retentionDays < 1) {
    throw httpError(400, 'INVALID_RETENTION_DAYS', 'retentionDays must be a positive integer (>= 1)');
  }
  const purgeCadenceDays = Math.max(1, Number(clean.purgeCadenceDays || 90));
  const deletionMethod = ['hard_delete', 'crypto_shred', 'irreversible_anonymize'].includes(clean.deletionMethod)
    ? clean.deletionMethod
    : 'hard_delete';
  const nowIso = new Date().toISOString();

  const schedule = {
    id: randomId('ret'),
    activityId: activity.id,
    activityCode: activity.code,
    department: activity.department,
    name,
    targetSystem: String(clean.targetSystem || 'primary-postgres-db'),
    dataCategory: String(clean.dataCategory || (activity.personalDataCategories[0] || 'Customer PII')),
    retentionDays,
    purgeCadenceDays,
    deletionMethod,
    statutoryRequirement: clean.statutoryRequirement ? String(clean.statutoryRequirement) : null,
    ownerEmail: normalizeEmail(clean.ownerEmail || activity.ownerEmail),
    lastPurgeAt: clean.lastPurgeAt || null,
    nextPurgeDueAt: clean.nextPurgeDueAt || addDaysIso(nowIso, purgeCadenceDays),
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.retentionSchedules.push(schedule);
  appendAudit(state, 'retention.schedule_created', actor, 'retention_schedule', schedule.id, {
    activityId: activity.id,
    retentionDays: schedule.retentionDays,
    deletionMethod: schedule.deletionMethod
  });
  return schedule;
}

function createLegalHold(state, input, actor) {
  const clean = sanitizeObject(input || {});
  const reason = String(clean.reason || '').trim();
  if (!reason) throw httpError(400, 'VALIDATION_ERROR', 'Legal hold reason is required');
  const caseReference = String(clean.caseReference || '').trim();
  if (!caseReference) throw httpError(400, 'VALIDATION_ERROR', 'caseReference is required');

  const schedule = clean.scheduleId
    ? (state.retentionSchedules || []).find((s) => s.id === clean.scheduleId)
    : null;
  const activity = clean.activityId
    ? (state.ropaActivities || []).find((a) => a.id === clean.activityId || a.code === clean.activityId)
    : (schedule ? (state.ropaActivities || []).find((a) => a.id === schedule.activityId) : null);

  if (!schedule && !activity) {
    throw httpError(400, 'TARGET_REQUIRED', 'Legal hold must reference a valid scheduleId or activityId');
  }

  const nowIso = new Date().toISOString();
  const hold = {
    id: randomId('hold'),
    scheduleId: schedule ? schedule.id : null,
    activityId: activity ? activity.id : null,
    caseReference,
    reason,
    placedBy: normalizeEmail(clean.placedBy || actor),
    status: 'ACTIVE',
    placedAt: nowIso,
    expiresAt: clean.expiresAt || null,
    releasedAt: null,
    releasedBy: null
  };

  state.legalHolds.push(hold);
  appendAudit(state, 'legal_hold.placed', actor, 'legal_hold', hold.id, {
    caseReference: hold.caseReference,
    scheduleId: hold.scheduleId,
    activityId: hold.activityId
  });
  return hold;
}

function releaseLegalHold(state, holdId, input, actor) {
  const hold = (state.legalHolds || []).find((h) => h.id === holdId);
  if (!hold) throw httpError(404, 'LEGAL_HOLD_NOT_FOUND', 'Legal hold not found');
  if (hold.status !== 'ACTIVE') throw httpError(409, 'LEGAL_HOLD_ALREADY_RELEASED', 'Legal hold is already released');
  const clean = sanitizeObject(input || {});
  hold.status = 'RELEASED';
  hold.releasedAt = new Date().toISOString();
  hold.releasedBy = normalizeEmail(clean.releasedBy || actor);
  hold.releaseNote = String(clean.releaseNote || 'Hold lifted by Legal/DPO');
  appendAudit(state, 'legal_hold.released', hold.releasedBy, 'legal_hold', hold.id, {
    caseReference: hold.caseReference
  });
  return hold;
}

function executeRetentionPurge(state, scheduleId, input, actor) {
  const schedule = (state.retentionSchedules || []).find((s) => s.id === scheduleId);
  if (!schedule) throw httpError(404, 'SCHEDULE_NOT_FOUND', 'Retention schedule not found');
  const clean = sanitizeObject(input || {});

  const activeHolds = (state.legalHolds || []).filter((h) => h.status === 'ACTIVE' && (
    h.scheduleId === schedule.id || (schedule.activityId && h.activityId === schedule.activityId)
  ));
  if (activeHolds.length > 0 && !clean.partialBypassForHold) {
    throw httpError(409, 'LEGAL_HOLD_ACTIVE', `Purge blocked by active Legal Hold (${activeHolds.map((h) => h.caseReference).join(', ')}) to prevent spoliation of evidence`, {
      holdIds: activeHolds.map((h) => h.id)
    });
  }

  const recordsEvaluated = Math.max(0, Number(clean.recordsEvaluated ?? 0));
  const recordsPurged = Math.max(0, Number(clean.recordsPurged ?? 0));
  const recordsRetainedLegalHold = Math.max(0, Number(clean.recordsRetainedLegalHold ?? 0));
  if (activeHolds.length > 0 && clean.partialBypassForHold && recordsRetainedLegalHold <= 0) {
    throw httpError(400, 'HOLD_RETENTION_COUNT_REQUIRED', 'Partial purge during an active legal hold must document recordsRetainedLegalHold > 0');
  }
  if (recordsPurged + recordsRetainedLegalHold > recordsEvaluated && recordsEvaluated > 0) {
    throw httpError(400, 'INVALID_PURGE_COUNTS', 'recordsPurged + recordsRetainedLegalHold cannot exceed recordsEvaluated');
  }

  const nowIso = new Date().toISOString();
  const purge = {
    id: randomId('prg'),
    scheduleId: schedule.id,
    activityId: schedule.activityId,
    activityCode: schedule.activityCode,
    department: schedule.department,
    targetSystem: schedule.targetSystem,
    deletionMethod: clean.deletionMethod || schedule.deletionMethod,
    recordsEvaluated,
    recordsPurged,
    recordsRetainedLegalHold,
    proofHash: sha256Hex(String(clean.executionProofSummary || `${schedule.id}:${nowIso}:${recordsPurged}`)),
    executionProofSummary: String(clean.executionProofSummary || 'Automated retention deletion batch executed'),
    executedBy: normalizeEmail(clean.executedBy || actor),
    executedAt: nowIso,
    status: 'PENDING_CERTIFICATION',
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    certificateFingerprint: null,
    certificateKid: null
  };

  state.purgeLogs.push(purge);
  appendAudit(state, 'retention.purge_executed', purge.executedBy, 'purge_log', purge.id, {
    scheduleId: schedule.id,
    recordsPurged: purge.recordsPurged,
    deletionMethod: purge.deletionMethod
  });
  return purge;
}

function certifyRetentionPurge(state, purgeId, input, actor) {
  const purge = (state.purgeLogs || []).find((p) => p.id === purgeId);
  if (!purge) throw httpError(404, 'PURGE_LOG_NOT_FOUND', 'Purge log not found');
  if (purge.status === 'CERTIFIED') {
    throw httpError(409, 'ALREADY_CERTIFIED', 'Purge execution is already certified');
  }
  const clean = sanitizeObject(input || {});
  const verifierEmail = normalizeEmail(clean.certifiedBy || actor);
  if (verifierEmail && verifierEmail === normalizeEmail(purge.executedBy)) {
    throw httpError(409, 'SELF_CERTIFICATION_FORBIDDEN', 'Segregation of Duties: Purge executor cannot self-certify their own deletion log');
  }

  const nowIso = new Date().toISOString();
  purge.status = 'CERTIFIED';
  purge.certifiedBy = verifierEmail || actor;
  purge.certifiedAt = nowIso;
  purge.verificationNotes = String(clean.verificationNotes || 'Row counts and deletion proof verified');

  const keypair = getActiveEd25519Key(state);
  const signed = signEd25519Certificate({
    org: state.org.name,
    orgSlug: state.org.slug,
    purgeId: purge.id,
    scheduleId: purge.scheduleId,
    activityId: purge.activityId,
    targetSystem: purge.targetSystem,
    deletionMethod: purge.deletionMethod,
    recordsEvaluated: purge.recordsEvaluated,
    recordsPurged: purge.recordsPurged,
    recordsRetainedLegalHold: purge.recordsRetainedLegalHold,
    proofHash: purge.proofHash,
    executedBy: purge.executedBy,
    certifiedBy: purge.certifiedBy,
    certifiedAt: purge.certifiedAt
  }, keypair, 'PFRP1');

  purge.certificate = signed.certificate;
  purge.certificateFingerprint = signed.fingerprint;
  purge.certificateKid = signed.kid;

  const schedule = (state.retentionSchedules || []).find((s) => s.id === purge.scheduleId);
  if (schedule) {
    schedule.lastPurgeAt = nowIso;
    schedule.nextPurgeDueAt = addDaysIso(nowIso, schedule.purgeCadenceDays || 90);
    schedule.updatedAt = nowIso;
  }

  appendAudit(state, 'retention.purge_certified', purge.certifiedBy, 'purge_log', purge.id, {
    scheduleId: purge.scheduleId,
    recordsPurged: purge.recordsPurged,
    certificateFingerprint: purge.certificateFingerprint
  });
  return purge;
}

function storeEvidenceItem(state, input, actor) {
  const clean = sanitizeObject(input || {});
  const title = String(clean.title || '').trim();
  if (!title) throw httpError(400, 'VALIDATION_ERROR', 'Evidence title is required');
  const content = String(clean.content || '');
  if (!content) throw httpError(400, 'VALIDATION_ERROR', 'Evidence content is required');

  const entityType = ['ropa', 'dpia', 'transfer', 'retention', 'org'].includes(clean.entityType)
    ? clean.entityType
    : 'org';
  const entityId = String(clean.entityId || state.org.slug);
  const docId = randomId('evd');
  const aadContext = `${state.org.slug}:${entityType}:${entityId}:${docId}`;
  const vaultKey = getActiveVaultKey(state);
  const envelope = encryptVaultBlob(content, vaultKey, aadContext);

  const item = {
    id: docId,
    title,
    category: String(clean.category || 'dpa_annex'),
    entityType,
    entityId,
    contentHash: sha256Hex(content),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    envelope,
    uploadedBy: actor,
    createdAt: new Date().toISOString()
  };

  state.evidenceVault.push(item);
  appendAudit(state, 'vault.evidence_stored', actor, 'evidence', item.id, {
    title: item.title,
    entityType: item.entityType,
    entityId: item.entityId,
    kid: envelope.kid
  });
  return {
    id: item.id,
    title: item.title,
    category: item.category,
    entityType: item.entityType,
    entityId: item.entityId,
    contentHash: item.contentHash,
    sizeBytes: item.sizeBytes,
    kid: item.envelope.kid,
    uploadedBy: item.uploadedBy,
    createdAt: item.createdAt
  };
}

function decryptEvidenceItem(state, docId, actor) {
  const item = (state.evidenceVault || []).find((e) => e.id === docId);
  if (!item) throw httpError(404, 'EVIDENCE_NOT_FOUND', 'Evidence document not found');
  const aadContext = `${state.org.slug}:${item.entityType}:${item.entityId}:${item.id}`;
  const plaintext = decryptVaultBlob(item.envelope, state.vaultKeys || [], aadContext);
  appendAudit(state, 'vault.evidence_decrypted', actor, 'evidence', item.id, {
    title: item.title,
    kid: item.envelope.kid
  });
  return {
    id: item.id,
    title: item.title,
    category: item.category,
    entityType: item.entityType,
    entityId: item.entityId,
    contentHash: item.contentHash,
    kid: item.envelope.kid,
    content: plaintext,
    createdAt: item.createdAt
  };
}

function sanitizeActivityForPortal(activity) {
  return {
    id: activity.id,
    code: activity.code,
    name: activity.name,
    department: activity.department,
    ownerEmail: activity.ownerEmail,
    role: activity.role,
    status: activity.status,
    purposes: activity.purposes,
    lawfulBasis: activity.lawfulBasis,
    dataSubjectCategories: activity.dataSubjectCategories,
    personalDataCategories: activity.personalDataCategories,
    specialCategoryData: activity.specialCategoryData,
    retentionDays: activity.retentionDays,
    securityMeasures: activity.securityMeasures,
    jurisdictions: activity.jurisdictions,
    dpiaMandatory: Boolean(activity.dpiaEvaluation && activity.dpiaEvaluation.dpiaMandatory),
    reviewDueAt: activity.reviewDueAt
  };
}

module.exports = {
  httpError,
  getActiveEd25519Key,
  getActiveVaultKey,
  createRopaActivity,
  updateRopaActivity,
  evaluateActivityLaunchGate,
  createDpia,
  updateDpia,
  decideDpia,
  createTransfer,
  approveTransfer,
  createRetentionSchedule,
  createLegalHold,
  releaseLegalHold,
  executeRetentionPurge,
  certifyRetentionPurge,
  storeEvidenceItem,
  decryptEvidenceItem,
  sanitizeActivityForPortal
};
