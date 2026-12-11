'use strict';

const {
  CONTROL_BY_ID,
  POAM_MAX_DAYS,
  ALLOWED_CMMC_LEVELS,
  ALLOWED_BRANCHES,
  ALLOWED_ASSET_SCOPES,
  validateCageCode,
  validateSamUei,
  lintEnclaveSsp,
  createInitialControlStates,
  calculateSprsScore,
  compileOscalSsp,
  evaluateDfarsIncidentSla,
  evaluateSubcontractorFlowdown,
} = require('./cmmc-engine');

const {
  generateId,
  issueCertificate,
  appendAudit,
  hashPin,
  verifyPin,
  issuePortalToken,
  canAccessBranch,
  ensureSigningKeys,
} = require('./security');

const NON_WAIVABLE_RULES = new Set([
  'DFARS_72H_DIBNET_REPORT',
  'POAM_180D_STATUTORY_CAP',
  'NON_POAMABLE_5PT_CONTROL',
  'SSP_MISSING_PREREQUISITE',
]);

const RADAR_COOLDOWN_MS = 24 * 3600 * 1000;

function makeError(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  return err;
}

function assertNotFrozen(state, operation) {
  if (state.governance && state.governance.dodAuditFreeze) {
    throw makeError(
      423,
      'DOD_AUDIT_FREEZE_ACTIVE',
      `Operation "${operation}" blocked: Global DoD / DIBCAC Audit Freeze is active`
    );
  }
}

function getEnclaveOrThrow(state, enclaveId, actor) {
  const enclave = (state.enclaves || []).find((e) => e.id === enclaveId);
  if (!enclave) throw makeError(404, 'ENCLAVE_NOT_FOUND', `CUI enclave ${enclaveId} not found`);
  if (actor && !canAccessBranch(actor, enclave.contractBranch)) {
    throw makeError(
      403,
      'BRANCH_SCOPE_FORBIDDEN',
      `Actor scoped to ${actor.branchScope} cannot access ${enclave.contractBranch} enclave`
    );
  }
  return enclave;
}

function registerEnclave(state, input, actor) {
  assertNotFrozen(state, 'registerEnclave');
  const name = String(input.name || '').trim();
  if (!name) throw makeError(400, 'ENCLAVE_NAME_REQUIRED', 'Enclave name is required');

  const cageCheck = validateCageCode(input.cageCode);
  if (!cageCheck.valid) throw makeError(400, cageCheck.code, cageCheck.error);
  const ueiCheck = validateSamUei(input.samUei);
  if (!ueiCheck.valid) throw makeError(400, ueiCheck.code, ueiCheck.error);

  const targetLevel = String(input.targetLevel || 'LEVEL_2_C3PAO').toUpperCase();
  if (!ALLOWED_CMMC_LEVELS.has(targetLevel)) {
    throw makeError(400, 'INVALID_CMMC_LEVEL', `Unsupported targetLevel: ${targetLevel}`);
  }
  const contractBranch = String(input.contractBranch || 'DOD_JOINT').toUpperCase();
  if (!ALLOWED_BRANCHES.has(contractBranch)) {
    throw makeError(400, 'INVALID_BRANCH', `Unsupported contractBranch: ${contractBranch}`);
  }
  if (!canAccessBranch(actor, contractBranch)) {
    throw makeError(403, 'BRANCH_SCOPE_FORBIDDEN', `Actor cannot create enclave in branch ${contractBranch}`);
  }
  const assetCategory = String(input.assetCategory || 'CUI_ENCLAVE').toUpperCase();
  if (!ALLOWED_ASSET_SCOPES.has(assetCategory)) {
    throw makeError(400, 'INVALID_ASSET_CATEGORY', `Unsupported assetCategory: ${assetCategory}`);
  }

  const nowIso = new Date().toISOString();
  const initialMode = input.initialControlMode === 'ALL_NOT_MET' ? 'ALL_NOT_MET' : 'ALL_MET';
  const enclave = {
    id: generateId('enc'),
    name,
    cageCode: cageCheck.normalized,
    samUei: ueiCheck.normalized,
    targetLevel,
    contractBranch,
    assetCategory,
    sspVersion: String(input.sspVersion || '1.0.0').trim(),
    boundaryDescription: String(input.boundaryDescription || '').trim(),
    usesExternalCsp: Boolean(input.usesExternalCsp),
    fedrampModerateEquivalent: Boolean(input.fedrampModerateEquivalent),
    fips140ValidatedCrypto: input.fips140ValidatedCrypto !== false,
    cuiCategories: Array.isArray(input.cuiCategories) && input.cuiCategories.length > 0 ? input.cuiCategories : ['CTI'],
    status: 'DRAFT',
    sspCertificate: null,
    sprsAttestationCertificate: null,
    lastAssessmentId: null,
    controlStates: createInitialControlStates(initialMode),
    createdAt: nowIso,
    updatedAt: nowIso,
    createdBy: actor.id,
  };

  if (input.controlOverrides && typeof input.controlOverrides === 'object') {
    for (const [k, v] of Object.entries(input.controlOverrides)) {
      const ctrl = CONTROL_BY_ID.get(k);
      if (ctrl && enclave.controlStates[ctrl.cmmcId]) {
        const nextStatus = typeof v === 'string' ? v.toUpperCase() : String(v.status || 'NOT_MET').toUpperCase();
        enclave.controlStates[ctrl.cmmcId] = {
          ...enclave.controlStates[ctrl.cmmcId],
          status: nextStatus,
          implementationNotes: typeof v === 'object' && v.notes ? String(v.notes) : enclave.controlStates[ctrl.cmmcId].implementationNotes,
          updatedAt: nowIso,
          updatedBy: actor.id,
        };
      }
    }
  }

  const lint = lintEnclaveSsp(enclave);
  enclave.sspLint = lint;

  state.enclaves.push(enclave);
  appendAudit(state, 'ENCLAVE_REGISTERED', actor, {
    enclaveId: enclave.id,
    cageCode: enclave.cageCode,
    samUei: enclave.samUei,
    targetLevel: enclave.targetLevel,
    contractBranch: enclave.contractBranch,
  });

  return summarizeEnclave(state, enclave);
}

function certifyEnclaveSsp(state, enclaveId, notes, actor) {
  assertNotFrozen(state, 'certifyEnclaveSsp');
  const enclave = getEnclaveOrThrow(state, enclaveId, actor);
  if (enclave.createdBy === actor.id) {
    throw makeError(
      409,
      'SOD_DUAL_CONTROL_VIOLATION',
      'Dual-Control SoD Violation: SSP creator cannot self-certify System Security Plan'
    );
  }
  const lint = lintEnclaveSsp(enclave);
  enclave.sspLint = lint;
  if (!lint.valid) {
    throw makeError(
      409,
      'SSP_LINT_FAILED',
      `SSP failed statutory pre-certification lint: ${lint.errors.map((e) => e.code).join(', ')}`
    );
  }
  const score = calculateSprsScore(enclave.controlStates, {
    targetLevel: enclave.targetLevel,
    poams: (state.poams || []).filter((p) => p.enclaveId === enclave.id),
  });
  const cert = issueCertificate(state, 'CMSP1', {
    enclaveId: enclave.id,
    cageCode: enclave.cageCode,
    samUei: enclave.samUei,
    sspVersion: enclave.sspVersion,
    targetLevel: enclave.targetLevel,
    contractBranch: enclave.contractBranch,
    fedrampModerateEquivalent: enclave.fedrampModerateEquivalent,
    fips140ValidatedCrypto: enclave.fips140ValidatedCrypto,
    sprsScoreAtCert: score.sprsScore,
    certifiedBy: actor.id,
    notes: String(notes || '').trim(),
  });
  enclave.status = 'CERTIFIED';
  enclave.sspCertificate = cert.certificate;
  enclave.certifiedAt = new Date().toISOString();
  enclave.certifiedBy = actor.id;
  enclave.updatedAt = enclave.certifiedAt;

  appendAudit(state, 'ENCLAVE_SSP_CERTIFIED', actor, {
    enclaveId: enclave.id,
    cageCode: enclave.cageCode,
    kid: cert.kid,
  });
  return { enclave: summarizeEnclave(state, enclave), certificate: cert.certificate, payload: cert.payload };
}

function updateEnclaveControls(state, enclaveId, updates, actor) {
  assertNotFrozen(state, 'updateEnclaveControls');
  const enclave = getEnclaveOrThrow(state, enclaveId, actor);
  const items = Array.isArray(updates) ? updates : [updates];
  if (items.length === 0) throw makeError(400, 'EMPTY_CONTROL_UPDATES', 'At least one control update is required');
  const nowIso = new Date().toISOString();
  const updatedIds = [];

  for (const item of items) {
    const ctrl = CONTROL_BY_ID.get(item.controlId || item.cmmcId || item.reqId);
    if (!ctrl) throw makeError(400, 'UNKNOWN_CONTROL_ID', `Unknown NIST 800-171 control "${item.controlId}"`);
    const nextStatus = String(item.status || '').toUpperCase();
    if (!['MET', 'NOT_MET', 'PARTIAL'].includes(nextStatus)) {
      throw makeError(400, 'INVALID_CONTROL_STATUS', `Status must be MET, NOT_MET, or PARTIAL`);
    }
    if (nextStatus === 'PARTIAL' && ctrl.partialDeduction === null) {
      throw makeError(
        400,
        'PARTIAL_CREDIT_NOT_ALLOWED',
        `DoD Assessment Methodology v1.2.1 allows PARTIAL credit only for IA.L2-3.5.3 (MFA) and SC.L2-3.13.11 (FIPS Crypto), not ${ctrl.cmmcId}`
      );
    }
    enclave.controlStates[ctrl.cmmcId] = {
      status: nextStatus,
      implementationNotes:
        item.implementationNotes !== undefined
          ? String(item.implementationNotes)
          : (enclave.controlStates[ctrl.cmmcId] && enclave.controlStates[ctrl.cmmcId].implementationNotes) || '',
      evidenceRef:
        item.evidenceRef !== undefined
          ? item.evidenceRef
          : (enclave.controlStates[ctrl.cmmcId] && enclave.controlStates[ctrl.cmmcId].evidenceRef) || null,
      updatedAt: nowIso,
      updatedBy: actor.id,
    };
    updatedIds.push(ctrl.cmmcId);
  }

  enclave.updatedAt = nowIso;
  // Invalidate previous SPRS attestation when control statuses change
  enclave.sprsAttestationStale = true;

  const score = calculateSprsScore(enclave.controlStates, {
    targetLevel: enclave.targetLevel,
    poams: (state.poams || []).filter((p) => p.enclaveId === enclave.id),
  });
  appendAudit(state, 'ENCLAVE_CONTROLS_UPDATED', actor, {
    enclaveId: enclave.id,
    updatedCount: updatedIds.length,
    updatedIds: updatedIds.slice(0, 10),
    sprsScore: score.sprsScore,
  });
  return { enclaveId: enclave.id, updatedIds, score };
}

function createSprsAssessment(state, input, actor) {
  assertNotFrozen(state, 'createSprsAssessment');
  const enclave = getEnclaveOrThrow(state, input.enclaveId, actor);
  const enclavePoams = (state.poams || []).filter((p) => p.enclaveId === enclave.id);
  const score = calculateSprsScore(enclave.controlStates, {
    targetLevel: enclave.targetLevel,
    poams: enclavePoams,
  });
  if (score.sspMissing) {
    throw makeError(
      409,
      'SSP_PREREQUISITE_MISSING',
      'Cannot submit SPRS Assessment: CA.L2-3.12.4 (System Security Plan) is NOT_MET'
    );
  }
  const nowIso = new Date().toISOString();
  const assessment = {
    id: generateId('asm'),
    enclaveId: enclave.id,
    cageCode: enclave.cageCode,
    contractBranch: enclave.contractBranch,
    assessmentType: String(input.assessmentType || 'C3PAO_CERTIFICATION').toUpperCase(),
    assessorOrg: String(input.assessorOrg || 'Internal ISSM Pre-Assessment').trim(),
    targetLevel: enclave.targetLevel,
    sprsScore: score.sprsScore,
    metCount: score.metCount,
    notMetCount: score.notMetCount,
    complianceBps: score.complianceBps,
    certificationStatus: score.certificationStatus,
    nonPoamableGapCount: score.nonPoamableGaps.length,
    poamEligibleGapCount: score.poamEligibleGaps.length,
    status: 'PENDING_AFFIRMATION',
    certificate: null,
    assessedAt: nowIso,
    assessedBy: actor.id,
    affirmedAt: null,
    affirmedBy: null,
  };
  state.assessments.push(assessment);
  enclave.lastAssessmentId = assessment.id;
  appendAudit(state, 'SPRS_ASSESSMENT_RECORDED', actor, {
    assessmentId: assessment.id,
    enclaveId: enclave.id,
    sprsScore: assessment.sprsScore,
    certificationStatus: assessment.certificationStatus,
  });
  return assessment;
}

function affirmSprsAssessment(state, assessmentId, notes, actor) {
  assertNotFrozen(state, 'affirmSprsAssessment');
  const assessment = (state.assessments || []).find((a) => a.id === assessmentId);
  if (!assessment) throw makeError(404, 'ASSESSMENT_NOT_FOUND', `Assessment ${assessmentId} not found`);
  const enclave = getEnclaveOrThrow(state, assessment.enclaveId, actor);

  if (assessment.assessedBy === actor.id) {
    throw makeError(
      409,
      'SOD_DUAL_CONTROL_VIOLATION',
      '32 CFR §170.22 Affirming Official must be distinct from the assessor who recorded the SPRS score'
    );
  }
  const cert = issueCertificate(state, 'CMSR1', {
    assessmentId: assessment.id,
    enclaveId: enclave.id,
    cageCode: enclave.cageCode,
    samUei: enclave.samUei,
    contractBranch: enclave.contractBranch,
    sprsScore: assessment.sprsScore,
    metCount: assessment.metCount,
    certificationStatus: assessment.certificationStatus,
    affirmedBy: actor.id,
    affirmationValidUntil: new Date(Date.now() + 365 * 86400 * 1000).toISOString(),
    notes: String(notes || '').trim(),
  });
  assessment.status = 'AFFIRMED';
  assessment.affirmedAt = new Date().toISOString();
  assessment.affirmedBy = actor.id;
  assessment.certificate = cert.certificate;
  enclave.sprsAttestationCertificate = cert.certificate;
  enclave.sprsAttestationStale = false;
  enclave.lastAffirmedAt = assessment.affirmedAt;

  appendAudit(state, 'SPRS_ASSESSMENT_AFFIRMED', actor, {
    assessmentId: assessment.id,
    enclaveId: enclave.id,
    sprsScore: assessment.sprsScore,
    kid: cert.kid,
  });
  return { assessment, certificate: cert.certificate, payload: cert.payload };
}

function createPoamItem(state, input, actor) {
  assertNotFrozen(state, 'createPoamItem');
  const enclave = getEnclaveOrThrow(state, input.enclaveId, actor);
  const ctrl = CONTROL_BY_ID.get(input.controlId);
  if (!ctrl) throw makeError(400, 'UNKNOWN_CONTROL_ID', `Unknown control "${input.controlId}"`);
  if (!ctrl.poamEligible) {
    throw makeError(
      409,
      'POAM_INELIGIBLE_CONTROL',
      `32 CFR §170.21(a)(2) prohibits placing ${ctrl.cmmcId} (weight ${ctrl.weight}) on a CMMC Conditional Certification POA&M`
    );
  }
  const existingOpen = (state.poams || []).find(
    (p) => p.enclaveId === enclave.id && p.controlId === ctrl.cmmcId && p.status !== 'CLOSED'
  );
  if (existingOpen) {
    throw makeError(409, 'POAM_ALREADY_OPEN', `An active POA&M (${existingOpen.id}) already exists for ${ctrl.cmmcId}`);
  }

  const openedAtMs = input.openedAt ? Date.parse(input.openedAt) : Date.now();
  if (!Number.isFinite(openedAtMs)) throw makeError(400, 'INVALID_OPENED_AT', 'Invalid openedAt timestamp');
  const statutoryCapMs = openedAtMs + POAM_MAX_DAYS * 86400 * 1000;
  let dueDateMs = input.dueDate ? Date.parse(input.dueDate) : statutoryCapMs;
  if (!Number.isFinite(dueDateMs)) throw makeError(400, 'INVALID_DUE_DATE', 'Invalid dueDate timestamp');
  if (dueDateMs > statutoryCapMs) {
    throw makeError(
      409,
      'POAM_EXCEEDS_180D_CAP',
      `32 CFR §170.21(b) strictly caps CMMC POA&M closeout at 180 calendar days (max ${new Date(statutoryCapMs).toISOString()})`
    );
  }

  // Exact integer-cent BigInt remediation budget validation
  const costStr = String(input.estimatedCostCents !== undefined ? input.estimatedCostCents : '0').trim();
  if (!/^\d+$/.test(costStr)) {
    throw makeError(400, 'INVALID_COST_CENTS', 'estimatedCostCents must be a non-negative integer string');
  }
  const costBig = BigInt(costStr);

  const poam = {
    id: generateId('poam'),
    enclaveId: enclave.id,
    cageCode: enclave.cageCode,
    contractBranch: enclave.contractBranch,
    controlId: ctrl.cmmcId,
    controlWeight: ctrl.weight,
    weaknessDescription: String(input.weaknessDescription || `Gap in ${ctrl.cmmcId}: ${ctrl.title}`).trim(),
    remediationPlan: String(input.remediationPlan || 'Implement control & upload verification artifact').trim(),
    milestoneOwner: String(input.milestoneOwner || actor.id).trim(),
    estimatedCostCents: costBig.toString(),
    openedAt: new Date(openedAtMs).toISOString(),
    dueDate: new Date(dueDateMs).toISOString(),
    statutoryCapDate: new Date(statutoryCapMs).toISOString(),
    status: 'OPEN',
    evidenceVaultDocId: input.evidenceVaultDocId || null,
    closeoutCertificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    closedAt: null,
    closedBy: null,
  };
  state.poams.push(poam);
  appendAudit(state, 'POAM_CREATED', actor, {
    poamId: poam.id,
    enclaveId: enclave.id,
    controlId: poam.controlId,
    dueDate: poam.dueDate,
  });
  return poam;
}

function closePoamItem(state, poamId, input, actor) {
  assertNotFrozen(state, 'closePoamItem');
  const poam = (state.poams || []).find((p) => p.id === poamId);
  if (!poam) throw makeError(404, 'POAM_NOT_FOUND', `POA&M ${poamId} not found`);
  const enclave = getEnclaveOrThrow(state, poam.enclaveId, actor);
  if (poam.status === 'CLOSED') {
    throw makeError(409, 'POAM_ALREADY_CLOSED', `POA&M ${poamId} is already closed`);
  }
  if (poam.createdBy === actor.id) {
    throw makeError(
      409,
      'SOD_DUAL_CONTROL_VIOLATION',
      'Dual-Control SoD Violation: POA&M creator cannot independently verify POA&M closeout'
    );
  }
  const evidenceRef = String((input && input.evidenceVaultDocId) || poam.evidenceVaultDocId || '').trim();
  if (!evidenceRef) {
    throw makeError(
      400,
      'CLOSEOUT_EVIDENCE_REQUIRED',
      'POA&M closeout requires a verified evidence artifact reference (evidenceVaultDocId)'
    );
  }

  const nowIso = new Date().toISOString();
  poam.status = 'CLOSED';
  poam.evidenceVaultDocId = evidenceRef;
  poam.closedAt = nowIso;
  poam.closedBy = actor.id;
  poam.closeoutNotes = String((input && input.notes) || 'Independent closeout verified').trim();

  // Automatically flip underlying NIST control to MET and recalculate SPRS score
  if (enclave.controlStates && enclave.controlStates[poam.controlId]) {
    enclave.controlStates[poam.controlId] = {
      status: 'MET',
      implementationNotes: `Closed via POA&M ${poam.id}: ${poam.closeoutNotes}`,
      evidenceRef,
      updatedAt: nowIso,
      updatedBy: actor.id,
    };
  }
  const newScore = calculateSprsScore(enclave.controlStates, {
    targetLevel: enclave.targetLevel,
    poams: (state.poams || []).filter((p) => p.enclaveId === enclave.id),
  });

  const cert = issueCertificate(state, 'CMPO1', {
    poamId: poam.id,
    enclaveId: enclave.id,
    cageCode: enclave.cageCode,
    controlId: poam.controlId,
    evidenceVaultDocId: evidenceRef,
    closedBy: actor.id,
    updatedSprsScore: newScore.sprsScore,
  });
  poam.closeoutCertificate = cert.certificate;
  appendAudit(state, 'POAM_CLOSED', actor, {
    poamId: poam.id,
    enclaveId: enclave.id,
    controlId: poam.controlId,
    updatedSprsScore: newScore.sprsScore,
    kid: cert.kid,
  });
  return { poam, updatedScore: newScore, certificate: cert.certificate, payload: cert.payload };
}

function reportDfarsIncident(state, input, actor) {
  assertNotFrozen(state, 'reportDfarsIncident');
  const enclave = getEnclaveOrThrow(state, input.enclaveId, actor);
  const summary = String(input.summary || '').trim();
  if (!summary) throw makeError(400, 'INCIDENT_SUMMARY_REQUIRED', 'Cyber incident summary is required');
  const discoveredAt = input.discoveredAt ? new Date(input.discoveredAt).toISOString() : new Date().toISOString();
  const inc = {
    id: generateId('inc'),
    enclaveId: enclave.id,
    cageCode: enclave.cageCode,
    contractBranch: enclave.contractBranch,
    contractNumber: String(input.contractNumber || 'FA8750-26-C-0001').trim(),
    summary,
    severity: String(input.severity || 'HIGH').toUpperCase(),
    cuiCompromised: Boolean(input.cuiCompromised !== false),
    maliciousSoftwareIsolated: Boolean(input.maliciousSoftwareIsolated),
    forensicImagesPreserved: Boolean(input.forensicImagesPreserved),
    mediumAssuranceCertVerified: Boolean(input.mediumAssuranceCertVerified),
    primeContractorNotified: Boolean(input.primeContractorNotified),
    dibnetCaseNumber: input.dibnetCaseNumber ? String(input.dibnetCaseNumber).trim() : null,
    discoveredAt,
    dibnetSubmittedAt: input.dibnetSubmittedAt ? new Date(input.dibnetSubmittedAt).toISOString() : null,
    status: input.dibnetSubmittedAt ? 'SUBMITTED_DIBNET' : 'OPEN',
    closureCertificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  inc.sla = evaluateDfarsIncidentSla(inc);
  state.incidents.push(inc);
  appendAudit(state, 'DFARS_INCIDENT_REPORTED', actor, {
    incidentId: inc.id,
    enclaveId: enclave.id,
    overdue72h: inc.sla.overdue72h,
  });
  return inc;
}

function submitAndCloseDfarsIncident(state, incidentId, input, actor) {
  assertNotFrozen(state, 'submitAndCloseDfarsIncident');
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) throw makeError(404, 'INCIDENT_NOT_FOUND', `Cyber incident ${incidentId} not found`);
  getEnclaveOrThrow(state, inc.enclaveId, actor);
  if (inc.createdBy === actor.id) {
    throw makeError(
      409,
      'SOD_DUAL_CONTROL_VIOLATION',
      'Dual-Control SoD Violation: Incident reporter cannot self-certify DFARS 252.204-7012 DIBNet submission/closure'
    );
  }
  const dibnetCaseNumber = String((input && input.dibnetCaseNumber) || inc.dibnetCaseNumber || '').trim();
  if (!dibnetCaseNumber) {
    throw makeError(400, 'DIBNET_CASE_REQUIRED', 'DoD DIBNet Incident Case Number is required under DFARS 252.204-7012(c)');
  }
  const medCert = input && input.mediumAssuranceCertVerified !== undefined
    ? Boolean(input.mediumAssuranceCertVerified)
    : inc.mediumAssuranceCertVerified;
  const forensic = input && input.forensicImagesPreserved !== undefined
    ? Boolean(input.forensicImagesPreserved)
    : inc.forensicImagesPreserved;

  if (!medCert) {
    throw makeError(
      409,
      'MEDIUM_ASSURANCE_CERT_REQUIRED',
      'DFARS 252.204-7012(c)(3) requires DoD-approved Medium Assurance Certificate for DIBNet submission'
    );
  }
  if (!forensic) {
    throw makeError(
      409,
      'FORENSIC_90D_PRESERVATION_REQUIRED',
      'DFARS 252.204-7012(e) requires 90-day forensic media & packet-capture preservation before closing incident'
    );
  }

  inc.dibnetCaseNumber = dibnetCaseNumber;
  inc.mediumAssuranceCertVerified = true;
  inc.forensicImagesPreserved = true;
  inc.maliciousSoftwareIsolated = input && input.maliciousSoftwareIsolated !== undefined
    ? Boolean(input.maliciousSoftwareIsolated)
    : inc.maliciousSoftwareIsolated;
  inc.dibnetSubmittedAt = inc.dibnetSubmittedAt || new Date().toISOString();
  inc.status = 'CLOSED';
  inc.closedAt = new Date().toISOString();
  inc.closedBy = actor.id;
  inc.sla = evaluateDfarsIncidentSla(inc);

  const cert = issueCertificate(state, 'CMIN1', {
    incidentId: inc.id,
    enclaveId: inc.enclaveId,
    cageCode: inc.cageCode,
    dibnetCaseNumber: inc.dibnetCaseNumber,
    overdue72h: inc.sla.overdue72h,
    forensicPreserveUntil: inc.sla.forensicPreserveUntil,
    closedBy: actor.id,
  });
  inc.closureCertificate = cert.certificate;
  appendAudit(state, 'DFARS_INCIDENT_CLOSED', actor, {
    incidentId: inc.id,
    dibnetCaseNumber: inc.dibnetCaseNumber,
    kid: cert.kid,
  });
  return { incident: inc, certificate: cert.certificate, payload: cert.payload };
}

function registerSubcontractor(state, input, actor) {
  assertNotFrozen(state, 'registerSubcontractor');
  const enclave = getEnclaveOrThrow(state, input.enclaveId, actor);
  const name = String(input.name || '').trim();
  if (!name) throw makeError(400, 'SUBCONTRACTOR_NAME_REQUIRED', 'Subcontractor legal name is required');
  const cageCheck = validateCageCode(input.cageCode);
  if (!cageCheck.valid) throw makeError(400, cageCheck.code, cageCheck.error);
  const ueiCheck = validateSamUei(input.samUei);
  if (!ueiCheck.valid) throw makeError(400, ueiCheck.code, ueiCheck.error);

  const sub = {
    id: generateId('sub'),
    enclaveId: enclave.id,
    contractBranch: enclave.contractBranch,
    name,
    cageCode: cageCheck.normalized,
    samUei: ueiCheck.normalized,
    handlesCui: Boolean(input.handlesCui !== false),
    certifiedLevel: String(input.certifiedLevel || 'LEVEL_2_C3PAO').toUpperCase(),
    sprsScore: Number(input.sprsScore !== undefined ? input.sprsScore : 100),
    dfars7012FlowdownAccepted: Boolean(input.dfars7012FlowdownAccepted),
    dfars7021FlowdownAccepted: Boolean(input.dfars7021FlowdownAccepted),
    certExpiresAt: input.certExpiresAt || new Date(Date.now() + 365 * 86400 * 1000).toISOString(),
    status: 'PENDING_VERIFICATION',
    verificationCertificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.subcontractors.push(sub);
  appendAudit(state, 'SUBCONTRACTOR_REGISTERED', actor, {
    subcontractorId: sub.id,
    enclaveId: enclave.id,
    cageCode: sub.cageCode,
  });
  return { ...sub, flowdownCheck: evaluateSubcontractorFlowdown(sub) };
}

function verifySubcontractorFlowdown(state, subId, notes, actor) {
  assertNotFrozen(state, 'verifySubcontractorFlowdown');
  const sub = (state.subcontractors || []).find((s) => s.id === subId);
  if (!sub) throw makeError(404, 'SUBCONTRACTOR_NOT_FOUND', `Subcontractor ${subId} not found`);
  getEnclaveOrThrow(state, sub.enclaveId, actor);
  if (sub.createdBy === actor.id) {
    throw makeError(
      409,
      'SOD_DUAL_CONTROL_VIOLATION',
      'Dual-Control SoD Violation: Subcontractor registrar cannot self-verify DFARS 252.204-7021 flow-down'
    );
  }
  const preCheck = evaluateSubcontractorFlowdown({ ...sub, status: 'VERIFIED' });
  if (!preCheck.compliant) {
    throw makeError(
      409,
      'SUBCONTRACTOR_FLOWDOWN_NONCOMPLIANT',
      `Subcontractor failed DFARS 252.204-7021 flow-down checks: ${preCheck.issues.join(', ')}`
    );
  }
  sub.status = 'VERIFIED';
  sub.verifiedAt = new Date().toISOString();
  sub.verifiedBy = actor.id;
  const cert = issueCertificate(state, 'CMSC1', {
    subcontractorId: sub.id,
    enclaveId: sub.enclaveId,
    cageCode: sub.cageCode,
    samUei: sub.samUei,
    certifiedLevel: sub.certifiedLevel,
    sprsScore: sub.sprsScore,
    verifiedBy: actor.id,
    notes: String(notes || '').trim(),
  });
  sub.verificationCertificate = cert.certificate;
  appendAudit(state, 'SUBCONTRACTOR_FLOWDOWN_VERIFIED', actor, {
    subcontractorId: sub.id,
    cageCode: sub.cageCode,
    kid: cert.kid,
  });
  return { subcontractor: { ...sub, flowdownCheck: evaluateSubcontractorFlowdown(sub) }, certificate: cert.certificate, payload: cert.payload };
}

function requestWaiver(state, input, actor) {
  assertNotFrozen(state, 'requestWaiver');
  const enclave = getEnclaveOrThrow(state, input.enclaveId, actor);
  const ruleCode = String(input.ruleCode || '').trim().toUpperCase();
  if (!ruleCode) throw makeError(400, 'WAIVER_RULE_REQUIRED', 'ruleCode is required');
  if (NON_WAIVABLE_RULES.has(ruleCode)) {
    throw makeError(
      403,
      'NON_WAIVABLE_STATUTORY_BLOCK',
      `Statutory DoD CMMC / DFARS requirement "${ruleCode}" cannot be waived under 32 CFR Part 170`
    );
  }
  const days = Math.min(Math.max(Number(input.durationDays || 30), 1), 90);
  const waiver = {
    id: generateId('wav'),
    enclaveId: enclave.id,
    contractBranch: enclave.contractBranch,
    ruleCode,
    justification: String(input.justification || '').trim() || 'Operational scheduling grace window',
    durationDays: days,
    expiresAt: new Date(Date.now() + days * 86400 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    approvedAt: null,
    approvedBy: null,
    revokedAt: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, 'WAIVER_REQUESTED', actor, { waiverId: waiver.id, enclaveId: enclave.id, ruleCode });
  return waiver;
}

function approveWaiver(state, waiverId, notes, actor) {
  assertNotFrozen(state, 'approveWaiver');
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver ${waiverId} not found`);
  getEnclaveOrThrow(state, waiver.enclaveId, actor);
  if (waiver.createdBy === actor.id) {
    throw makeError(409, 'SOD_DUAL_CONTROL_VIOLATION', 'Dual-Control SoD Violation: Waiver requester cannot self-approve');
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    throw makeError(409, 'WAIVER_INVALID_STATE', `Waiver ${waiverId} is in state ${waiver.status}`);
  }
  const cert = issueCertificate(state, 'CMWA1', {
    waiverId: waiver.id,
    enclaveId: waiver.enclaveId,
    ruleCode: waiver.ruleCode,
    expiresAt: waiver.expiresAt,
    approvedBy: actor.id,
    notes: String(notes || '').trim(),
  });
  waiver.status = 'APPROVED';
  waiver.approvedAt = new Date().toISOString();
  waiver.approvedBy = actor.id;
  waiver.certificate = cert.certificate;
  appendAudit(state, 'WAIVER_APPROVED', actor, { waiverId: waiver.id, ruleCode: waiver.ruleCode, kid: cert.kid });
  return { waiver, certificate: cert.certificate, payload: cert.payload };
}

function revokeWaiver(state, waiverId, reason, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver ${waiverId} not found`);
  getEnclaveOrThrow(state, waiver.enclaveId, actor);
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokedBy = actor.id;
  waiver.revocationReason = String(reason || 'Revoked by FSO / Governance').trim();
  appendAudit(state, 'WAIVER_REVOKED', actor, { waiverId: waiver.id, reason: waiver.revocationReason });
  return waiver;
}

function setDodAuditFreeze(state, active, reason, actor) {
  if (!state.governance) state.governance = {};
  state.governance.dodAuditFreeze = Boolean(active);
  state.governance.freezeReason = active ? String(reason || 'DoD DIBCAC / DCMA Assessment Freeze').trim() : null;
  state.governance.freezeUpdatedAt = new Date().toISOString();
  state.governance.freezeUpdatedBy = actor.id;
  appendAudit(state, active ? 'DOD_AUDIT_FREEZE_ENABLED' : 'DOD_AUDIT_FREEZE_RELEASED', actor, {
    dodAuditFreeze: state.governance.dodAuditFreeze,
    reason: state.governance.freezeReason,
  });
  return state.governance;
}

function evaluateCmmcGate(state, enclaveId, actor) {
  const enclave = getEnclaveOrThrow(state, enclaveId, actor);
  const nowMs = Date.now();
  const enclavePoams = (state.poams || []).filter((p) => p.enclaveId === enclave.id);
  const enclaveIncidents = (state.incidents || []).filter((i) => i.enclaveId === enclave.id);
  const enclaveSubs = (state.subcontractors || []).filter((s) => s.enclaveId === enclave.id);
  const activeWaivers = (state.waivers || []).filter(
    (w) => w.enclaveId === enclave.id && w.status === 'APPROVED' && Date.parse(w.expiresAt) > nowMs
  );
  const waivedRules = new Set(activeWaivers.map((w) => w.ruleCode));

  const score = calculateSprsScore(enclave.controlStates, {
    targetLevel: enclave.targetLevel,
    poams: enclavePoams,
    nowMs,
  });

  const blockers = [];
  const dodAuditFreeze = Boolean(state.governance && state.governance.dodAuditFreeze);
  if (dodAuditFreeze) blockers.push('DOD_AUDIT_FREEZE_ACTIVE');
  if (enclave.status !== 'CERTIFIED' || !enclave.sspCertificate) {
    blockers.push('SSP_NOT_CERTIFIED');
  }
  if (!enclave.sprsAttestationCertificate || enclave.sprsAttestationStale) {
    if (!waivedRules.has('ANNUAL_AFFIRMATION_EXTENSION')) {
      blockers.push('SPRS_AFFIRMATION_REQUIRED');
    }
  }
  if (score.sspMissing) blockers.push('SSP_PREREQUISITE_MISSING');
  if (score.certificationStatus === 'NOT_CERTIFIABLE') {
    if (!score.meets80PercentFloor && enclave.targetLevel !== 'LEVEL_1') {
      blockers.push('BELOW_80_PERCENT_FLOOR');
    }
    if (score.nonPoamableGaps.length > 0) blockers.push('NON_POAMABLE_CONTROLS_OPEN');
    if (score.uncoveredPoamGaps.length > 0) blockers.push('UNCOVERED_POAM_GAPS');
    if (score.overduePoams.length > 0) blockers.push('POAM_180D_OVERDUE');
    if (enclave.targetLevel === 'LEVEL_1' && score.level1MetCount < score.level1TotalCount) {
      blockers.push('LEVEL_1_FCI_GAPS_OPEN');
    }
  }

  for (const inc of enclaveIncidents) {
    const sla = evaluateDfarsIncidentSla(inc, nowMs);
    if (inc.status !== 'CLOSED' && sla.overdue72h) {
      blockers.push(`DFARS_72H_INCIDENT_OVERDUE:${inc.id}`);
    }
  }

  for (const sub of enclaveSubs) {
    const check = evaluateSubcontractorFlowdown(sub, nowMs);
    if (!check.compliant && !waivedRules.has('SUBCONTRACTOR_GRACE')) {
      blockers.push(`SUBCONTRACTOR_NONCOMPLIANT:${sub.cageCode}`);
    }
  }

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    enclaveId: enclave.id,
    enclaveName: enclave.name,
    cageCode: enclave.cageCode,
    samUei: enclave.samUei,
    contractBranch: enclave.contractBranch,
    targetLevel: enclave.targetLevel,
    dodAuditFreeze,
    decision,
    certificationStatus: score.certificationStatus,
    sprsScore: score.sprsScore,
    metCount: score.metCount,
    totalControls: score.totalControls,
    compliancePct: score.compliancePct,
    openPoamCount: enclavePoams.filter((p) => p.status !== 'CLOSED').length,
    activeWaivers: activeWaivers.map((w) => ({ id: w.id, ruleCode: w.ruleCode, expiresAt: w.expiresAt })),
    blockers,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function runPostureRadar(state, force, actor) {
  const lastRun = state.radarRuns && state.radarRuns.length > 0
    ? state.radarRuns[state.radarRuns.length - 1]
    : null;
  if (!force && lastRun && Date.now() - Date.parse(lastRun.ranAt) < RADAR_COOLDOWN_MS) {
    throw makeError(
      429,
      'RADAR_COOLDOWN_ACTIVE',
      `Posture radar is within 24h cooldown (last ran ${lastRun.ranAt}). Pass force=true to override.`
    );
  }
  const results = (state.enclaves || []).map((enc) => evaluateCmmcGate(state, enc.id, null));
  const passingCount = results.filter((r) => r.decision === 'PASS').length;
  const avgSprs = results.length > 0
    ? Math.round(results.reduce((sum, r) => sum + r.sprsScore, 0) / results.length)
    : 0;
  const cert = issueCertificate(state, 'CMPR1', {
    enclaveCount: results.length,
    passingCount,
    blockedCount: results.length - passingCount,
    avgSprsScore: avgSprs,
    ranBy: actor.id,
  });
  const snapshot = {
    id: generateId('rad'),
    ranAt: new Date().toISOString(),
    ranBy: actor.id,
    enclaveCount: results.length,
    passingCount,
    blockedCount: results.length - passingCount,
    avgSprsScore: avgSprs,
    results,
    certificate: cert.certificate,
  };
  if (!Array.isArray(state.radarRuns)) state.radarRuns = [];
  state.radarRuns.push(snapshot);
  appendAudit(state, 'POSTURE_RADAR_COMPLETED', actor, {
    radarId: snapshot.id,
    passingCount,
    blockedCount: snapshot.blockedCount,
    avgSprsScore: avgSprs,
    kid: cert.kid,
  });
  return snapshot;
}

function createPortalInvite(state, input, actor) {
  const enclave = getEnclaveOrThrow(state, input.enclaveId, actor);
  const assessorRole = String(input.assessorRole || 'C3PAO_LEAD_ASSESSOR').toUpperCase();
  if (!['C3PAO_LEAD_ASSESSOR', 'DIBCAC_AUDITOR', 'PRIME_CONTRACTOR_FLOWDOWN'].includes(assessorRole)) {
    throw makeError(400, 'INVALID_PORTAL_ROLE', `Unsupported external portal role "${assessorRole}"`);
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    throw makeError(400, 'PIN_TOO_SHORT', 'Portal PIN must be at least 6 characters');
  }
  const invite = {
    id: generateId('pinv'),
    enclaveId: enclave.id,
    enclaveName: enclave.name,
    cageCode: enclave.cageCode,
    contractBranch: enclave.contractBranch,
    assessorRole,
    recipientName: String(input.recipientName || 'C3PAO Assessment Team').trim(),
    recipientOrg: String(input.recipientOrg || 'Accredited C3PAO').trim(),
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    activeJtis: [],
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    revokedAt: null,
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    enclaveId: enclave.id,
    assessorRole,
  });
  return sanitizePortalInvite(invite);
}

function sanitizePortalInvite(inv) {
  return {
    id: inv.id,
    enclaveId: inv.enclaveId,
    enclaveName: inv.enclaveName,
    cageCode: inv.cageCode,
    contractBranch: inv.contractBranch,
    assessorRole: inv.assessorRole,
    recipientName: inv.recipientName,
    recipientOrg: inv.recipientOrg,
    status: inv.status,
    createdAt: inv.createdAt,
    revokedAt: inv.revokedAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw makeError(401, 'PORTAL_AUTH_FAILED', 'Invalid or revoked portal invite');
  }
  if (!verifyPin(pin, invite.pinHash)) {
    throw makeError(401, 'PORTAL_AUTH_FAILED', 'Invalid portal PIN');
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    enclaveId: invite.enclaveId,
    assessorRole: invite.assessorRole,
    recipientOrg: invite.recipientOrg,
  });
  if (!Array.isArray(invite.activeJtis)) invite.activeJtis = [];
  invite.activeJtis.push(issued.jti);
  appendAudit(
    state,
    'PORTAL_SESSION_ISSUED',
    { id: `portal:${invite.id}`, role: invite.assessorRole, branchScope: invite.contractBranch },
    { inviteId: invite.id, enclaveId: invite.enclaveId, jti: issued.jti }
  );
  return {
    token: issued.token,
    jti: issued.jti,
    invite: sanitizePortalInvite(invite),
  };
}

function revokePortalInvite(state, inviteId, actor) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) throw makeError(404, 'PORTAL_INVITE_NOT_FOUND', `Portal invite ${inviteId} not found`);
  getEnclaveOrThrow(state, invite.enclaveId, actor);
  const sec = ensureSigningKeys(state);
  invite.status = 'REVOKED';
  invite.revokedAt = new Date().toISOString();
  for (const jti of invite.activeJtis || []) {
    if (!sec.revokedPortalJtis.includes(jti)) {
      sec.revokedPortalJtis.push(jti);
    }
  }
  appendAudit(state, 'PORTAL_INVITE_REVOKED', actor, {
    inviteId: invite.id,
    revokedJtis: (invite.activeJtis || []).length,
  });
  return sanitizePortalInvite(invite);
}

function getPortalWorkspace(state, portalSession) {
  const enclave = (state.enclaves || []).find((e) => e.id === portalSession.payload.enclaveId);
  if (!enclave) throw makeError(404, 'ENCLAVE_NOT_FOUND', 'Authorized enclave not found');
  const poams = (state.poams || [])
    .filter((p) => p.enclaveId === enclave.id)
    .map((p) => ({
      id: p.id,
      controlId: p.controlId,
      controlWeight: p.controlWeight,
      status: p.status,
      dueDate: p.dueDate,
      remediationPlan: p.remediationPlan,
    }));
  const gate = evaluateCmmcGate(state, enclave.id, null);
  const rfis = (state.portalRfis || []).filter((r) => r.enclaveId === enclave.id);
  const vaultEvidence = ((state.vault && state.vault.documents) || [])
    .filter((d) => d.enclaveId === enclave.id && d.status === 'ACTIVE')
    .map((d) => ({
      id: d.id,
      docType: d.docType,
      cuiMarking: d.cuiMarking,
      title: d.title,
      sha256: d.sha256,
      createdAt: d.createdAt,
    }));
  return {
    assessorRole: portalSession.payload.assessorRole,
    recipientOrg: portalSession.payload.recipientOrg,
    enclave: {
      id: enclave.id,
      name: enclave.name,
      cageCode: enclave.cageCode,
      samUei: enclave.samUei,
      targetLevel: enclave.targetLevel,
      sspVersion: enclave.sspVersion,
      status: enclave.status,
      fedrampModerateEquivalent: enclave.fedrampModerateEquivalent,
      fips140ValidatedCrypto: enclave.fips140ValidatedCrypto,
      cuiCategories: enclave.cuiCategories,
      sspCertificate: enclave.sspCertificate,
      sprsAttestationCertificate: enclave.sprsAttestationCertificate,
    },
    gate,
    poams,
    vaultEvidence,
    rfis,
  };
}

function submitPortalRfi(state, portalSession, input) {
  const enclaveId = portalSession.payload.enclaveId;
  if (input.enclaveId && input.enclaveId !== enclaveId) {
    throw makeError(403, 'PORTAL_CROSS_ENCLAVE_FORBIDDEN', 'External assessor cannot submit RFI for another enclave');
  }
  const question = String(input.question || '').trim();
  if (!question) throw makeError(400, 'RFI_QUESTION_REQUIRED', 'Assessor RFI question/finding is required');
  const rfi = {
    id: generateId('rfi'),
    enclaveId,
    inviteId: portalSession.payload.inviteId,
    assessorRole: portalSession.payload.assessorRole,
    recipientOrg: portalSession.payload.recipientOrg,
    controlId: input.controlId ? String(input.controlId).trim() : null,
    question,
    status: 'OPEN',
    response: null,
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalRfis)) state.portalRfis = [];
  state.portalRfis.push(rfi);
  appendAudit(
    state,
    'PORTAL_RFI_SUBMITTED',
    { id: `portal:${portalSession.payload.inviteId}`, role: portalSession.payload.assessorRole, branchScope: 'ALL' },
    { rfiId: rfi.id, enclaveId, controlId: rfi.controlId }
  );
  return rfi;
}

function summarizeEnclave(state, enclave) {
  const enclavePoams = (state.poams || []).filter((p) => p.enclaveId === enclave.id);
  const score = calculateSprsScore(enclave.controlStates, {
    targetLevel: enclave.targetLevel,
    poams: enclavePoams,
  });
  return {
    id: enclave.id,
    name: enclave.name,
    cageCode: enclave.cageCode,
    samUei: enclave.samUei,
    targetLevel: enclave.targetLevel,
    contractBranch: enclave.contractBranch,
    assetCategory: enclave.assetCategory,
    sspVersion: enclave.sspVersion,
    boundaryDescription: enclave.boundaryDescription,
    usesExternalCsp: enclave.usesExternalCsp,
    fedrampModerateEquivalent: enclave.fedrampModerateEquivalent,
    fips140ValidatedCrypto: enclave.fips140ValidatedCrypto,
    cuiCategories: enclave.cuiCategories,
    status: enclave.status,
    sspLint: lintEnclaveSsp(enclave),
    sspCertificate: enclave.sspCertificate,
    sprsAttestationCertificate: enclave.sprsAttestationCertificate,
    sprsAttestationStale: Boolean(enclave.sprsAttestationStale),
    score,
    createdAt: enclave.createdAt,
    updatedAt: enclave.updatedAt,
    createdBy: enclave.createdBy,
    certifiedAt: enclave.certifiedAt || null,
    certifiedBy: enclave.certifiedBy || null,
  };
}

function getOscalSspForEnclave(state, enclaveId, actor) {
  const enclave = getEnclaveOrThrow(state, enclaveId, actor);
  const enclavePoams = (state.poams || []).filter((p) => p.enclaveId === enclave.id);
  const score = calculateSprsScore(enclave.controlStates, {
    targetLevel: enclave.targetLevel,
    poams: enclavePoams,
  });
  return compileOscalSsp(enclave, score, enclavePoams);
}

function getOverview(state, actor) {
  const enclaves = (state.enclaves || []).filter((e) => canAccessBranch(actor, e.contractBranch));
  const enclaveIds = new Set(enclaves.map((e) => e.id));
  const summaries = enclaves.map((e) => summarizeEnclave(state, e));
  const gates = enclaves.map((e) => evaluateCmmcGate(state, e.id, actor));
  const poams = (state.poams || []).filter((p) => enclaveIds.has(p.enclaveId));
  const incidents = (state.incidents || []).filter((i) => enclaveIds.has(i.enclaveId));
  const subs = (state.subcontractors || []).filter((s) => enclaveIds.has(s.enclaveId));
  const openPoams = poams.filter((p) => p.status !== 'CLOSED');
  const openIncidents = incidents.filter((i) => i.status !== 'CLOSED');
  const totalRemediationCents = openPoams.reduce((acc, p) => acc + BigInt(p.estimatedCostCents || '0'), 0n);

  return {
    product: 'CMMCForge',
    version: '1.0.0',
    regulation: 'DoD CMMC 2.0 (32 CFR Part 170) + NIST SP 800-171 Rev. 2/3 + DFARS 252.204-7012/7019/7021',
    dodAuditFreeze: Boolean(state.governance && state.governance.dodAuditFreeze),
    freezeReason: (state.governance && state.governance.freezeReason) || null,
    totals: {
      enclaves: enclaves.length,
      certifiedSsps: enclaves.filter((e) => e.status === 'CERTIFIED').length,
      passingGates: gates.filter((g) => g.decision === 'PASS').length,
      blockedGates: gates.filter((g) => g.decision !== 'PASS').length,
      avgSprsScore: summaries.length > 0
        ? Math.round(summaries.reduce((sum, s) => sum + s.score.sprsScore, 0) / summaries.length)
        : 0,
      openPoams: openPoams.length,
      overduePoams: openPoams.filter((p) => Date.parse(p.dueDate) < Date.now()).length,
      totalOpenPoamCostCents: totalRemediationCents.toString(),
      openDfarsIncidents: openIncidents.length,
      subcontractors: subs.length,
      compliantSubcontractors: subs.filter((s) => evaluateSubcontractorFlowdown(s).compliant).length,
      vaultDocuments: ((state.vault && state.vault.documents) || []).filter(
        (d) => canAccessBranch(actor, d.contractBranch) && d.status === 'ACTIVE'
      ).length,
    },
    enclaves: summaries,
    gates,
    lastRadar: state.radarRuns && state.radarRuns.length > 0 ? state.radarRuns[state.radarRuns.length - 1] : null,
  };
}

module.exports = {
  NON_WAIVABLE_RULES,
  RADAR_COOLDOWN_MS,
  getEnclaveOrThrow,
  registerEnclave,
  certifyEnclaveSsp,
  updateEnclaveControls,
  createSprsAssessment,
  affirmSprsAssessment,
  createPoamItem,
  closePoamItem,
  reportDfarsIncident,
  submitAndCloseDfarsIncident,
  registerSubcontractor,
  verifySubcontractorFlowdown,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setDodAuditFreeze,
  evaluateCmmcGate,
  runPostureRadar,
  createPortalInvite,
  sanitizePortalInvite,
  authenticatePortalInvite,
  revokePortalInvite,
  getPortalWorkspace,
  submitPortalRfi,
  summarizeEnclave,
  getOscalSspForEnclave,
  getOverview,
};
