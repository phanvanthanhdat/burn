'use strict';

const {
  generateId,
  canAccessEntityScope,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
} = require('./security');
const {
  HIPAA_CONTROLS_CATALOG,
  validateNpi,
  validateEin,
  classifyHipaaEntity,
  scanForPhiIdentifiers,
  evaluateEntityControls,
  scoreSraRisk,
  lintBaaClauses,
  adjudicateBreachLoProCo,
  evaluateRestoreDrill,
  parseExactCents,
} = require('./hipaa-engine');

const NON_WAIVABLE_STATUTORY_RULES = new Set([
  'EPHI_ENCRYPTION_AT_REST',
  'MFA_EPHI_ACCESS',
  'BAA_REQUIRED_BEFORE_PHI',
  'HHS_OCR_60D_BREACH_NOTICE',
  'ANNUAL_SRA_MANDATORY',
]);

const PORTAL_ROLES = new Set([
  'HHS_OCR_INVESTIGATOR',
  'COVERED_ENTITY_CISO',
  'EXTERNAL_HIPAA_AUDITOR',
]);

function makeError(status, code, message, details = undefined) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

function assertNotFrozen(state) {
  if (state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active) {
    throw makeError(
      423,
      'GLOBAL_OCR_FREEZE_ACTIVE',
      `HHS OCR Audit / Investigation Freeze active: ${state.governance.globalFreeze.reason || 'Under federal audit'}`
    );
  }
}

function assertSodDistinct(creatorId, approverId, actionLabel) {
  if (creatorId && approverId && String(creatorId) === String(approverId)) {
    throw makeError(
      403,
      'SOD_VIOLATION',
      `Strict Dual-Control SoD violation: creator (${creatorId}) cannot self-approve ${actionLabel}`
    );
  }
}

function findEntityOrThrow(state, entityId, actor = null) {
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) {
    throw makeError(404, 'ENTITY_NOT_FOUND', `HIPAA entity ${entityId} not found`);
  }
  if (actor && !canAccessEntityScope(actor, entity.entityScope)) {
    throw makeError(403, 'ENTITY_SCOPE_FORBIDDEN', `Actor scope ${actor.entityScope} cannot access ${entity.entityScope}`);
  }
  return entity;
}

function registerEntity(state, input, actor) {
  assertNotFrozen(state);
  const name = String(input.name || '').trim();
  const entityScope = String(input.entityScope || (actor.entityScope !== 'ALL' ? actor.entityScope : 'TELEHEALTH_BA')).trim().toUpperCase();
  if (!canAccessEntityScope(actor, entityScope)) {
    throw makeError(403, 'ENTITY_SCOPE_FORBIDDEN', `Cannot register entity outside actor scope ${actor.entityScope}`);
  }
  if (!name) {
    throw makeError(400, 'INVALID_ENTITY', 'Entity name is required');
  }
  const einCheck = validateEin(input.ein);
  if (!einCheck.valid) {
    throw makeError(400, 'INVALID_EIN', einCheck.error);
  }
  const classification = classifyHipaaEntity(input);
  let npiValue = null;
  if (input.npi) {
    const npiCheck = validateNpi(input.npi);
    if (!npiCheck.valid) {
      throw makeError(400, 'INVALID_NPI', npiCheck.error);
    }
    npiValue = npiCheck.npi;
  } else if (classification.entityType === 'COVERED_ENTITY_PROVIDER') {
    throw makeError(400, 'NPI_REQUIRED_FOR_PROVIDER', 'Covered Entity Healthcare Providers must supply a valid 10-digit CMS NPI');
  }
  const id = input.id ? String(input.id).trim() : generateId('ent');
  if ((state.entities || []).some((e) => e.id === id)) {
    throw makeError(409, 'ENTITY_ALREADY_EXISTS', `Entity ${id} already exists`);
  }
  const entity = {
    id,
    name,
    entityType: classification.entityType,
    entityScope,
    ein: einCheck.ein,
    npi: npiValue,
    securityOfficer: String(input.securityOfficer || 'HIPAA Security Officer').trim(),
    privacyOfficer: String(input.privacyOfficer || 'HIPAA Privacy Officer').trim(),
    ePhiEnclaveDescription: String(input.ePhiEnclaveDescription || 'Encrypted Cloud ePHI Production Enclave').trim(),
    annualEphiRecords: Number(input.annualEphiRecords || 50000),
    usesSubcontractors: Boolean(input.usesSubcontractors),
    classification,
    status: 'PENDING_SRA',
    lastSraCertifiedAt: null,
    sraCertificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.entities)) state.entities = [];
  state.entities.push(entity);
  if (!state.controlStates) state.controlStates = {};
  state.controlStates[entity.id] = {};
  for (const ctrl of HIPAA_CONTROLS_CATALOG) {
    state.controlStates[entity.id][ctrl.id] = {
      status: 'NOT_ASSESSED',
      evidenceRef: '',
      owner: entity.securityOfficer,
      updatedAt: null,
    };
  }
  appendAudit(state, 'HIPAA_ENTITY_REGISTERED', actor, {
    entityId: entity.id,
    entityType: entity.entityType,
    entityScope: entity.entityScope,
    ein: entity.ein,
    npi: entity.npi,
  });
  return entity;
}

function updateControlState(state, entityId, controlId, input, actor) {
  assertNotFrozen(state);
  const entity = findEntityOrThrow(state, entityId, actor);
  const catalogItem = HIPAA_CONTROLS_CATALOG.find((c) => c.id === controlId);
  if (!catalogItem) {
    throw makeError(404, 'CONTROL_NOT_FOUND', `HIPAA control ${controlId} not found in 45 CFR Part 164 catalog`);
  }
  const allowedStatuses = new Set(['NOT_ASSESSED', 'IN_PROGRESS', 'IMPLEMENTED', 'VERIFIED_BY_ASSESSOR', 'NON_COMPLIANT']);
  const status = String(input.status || '').trim().toUpperCase();
  if (!allowedStatuses.has(status)) {
    throw makeError(400, 'INVALID_CONTROL_STATUS', `Status must be one of: ${Array.from(allowedStatuses).join(', ')}`);
  }
  if (!state.controlStates) state.controlStates = {};
  if (!state.controlStates[entity.id]) state.controlStates[entity.id] = {};
  const record = {
    status,
    evidenceRef: String(input.evidenceRef || '').trim(),
    owner: String(input.owner || actor.id).trim(),
    updatedAt: new Date().toISOString(),
    updatedBy: actor.id,
  };
  state.controlStates[entity.id][controlId] = record;
  appendAudit(state, 'HIPAA_CONTROL_UPDATED', actor, {
    entityId: entity.id,
    controlId,
    status,
    evidenceRef: record.evidenceRef,
  });
  return {
    entityId: entity.id,
    controlId,
    ...record,
    evaluation: evaluateEntityControls(entity, state.controlStates[entity.id]),
  };
}

function certifyAnnualSra(state, entityId, input, actor) {
  assertNotFrozen(state);
  const entity = findEntityOrThrow(state, entityId, actor);
  assertSodDistinct(entity.createdBy, actor.id, 'Annual HIPAA Security Risk Analysis (HPRA1)');
  const evalRes = evaluateEntityControls(entity, (state.controlStates || {})[entity.id] || {});
  if (evalRes.nprmReadinessBps < 10000) {
    throw makeError(
      409,
      'NPRM_MANDATORY_CONTROLS_INCOMPLETE',
      `Cannot certify Annual SRA while mandatory 45 CFR §164 / 2025 NPRM controls are incomplete (${evalRes.nprmReadinessPct}%)`,
      { gaps: evalRes.gaps.filter((g) => g.nprmMandatory) }
    );
  }
  const openCriticalRisks = (state.risks || []).filter(
    (r) => r.entityId === entity.id && r.status !== 'CLOSED' && r.severity === 'CRITICAL'
  );
  if (openCriticalRisks.length > 0) {
    throw makeError(
      409,
      'OPEN_CRITICAL_SRA_RISKS',
      `Cannot certify Annual SRA with ${openCriticalRisks.length} open CRITICAL ePHI risk(s)`
    );
  }
  const cert = issueCertificate(state, 'HPRA1', {
    entityId: entity.id,
    entityName: entity.name,
    entityType: entity.entityType,
    ein: entity.ein,
    npi: entity.npi,
    readinessPct: evalRes.readinessPct,
    nprmReadinessPct: evalRes.nprmReadinessPct,
    methodology: String(input.methodology || 'NIST SP 800-30 Rev. 1 / 45 CFR §164.308(a)(1)(ii)(A)'),
    certifiedBy: actor.id,
  });
  entity.status = 'SRA_CERTIFIED';
  entity.lastSraCertifiedAt = cert.payload.issuedAt;
  entity.sraCertificate = cert;
  appendAudit(state, 'ANNUAL_SRA_CERTIFIED', actor, {
    entityId: entity.id,
    kid: cert.kid,
    readinessPct: evalRes.readinessPct,
  });
  return { entity, certificate: cert };
}

function createRiskItem(state, input, actor) {
  assertNotFrozen(state);
  const entity = findEntityOrThrow(state, input.entityId, actor);
  const title = String(input.title || '').trim();
  const assetName = String(input.assetName || 'ePHI Production Database').trim();
  if (!title) {
    throw makeError(400, 'INVALID_RISK_ITEM', 'Risk title is required');
  }
  const phiCheck = scanForPhiIdentifiers(`${title} ${input.description || ''}`);
  if (!phiCheck.ePhiSafe) {
    throw makeError(400, 'RAW_PHI_IN_RISK_BLOCKED', 'Raw PHI identifiers are forbidden inside SRA risk entries', phiCheck.findings);
  }
  const scored = scoreSraRisk(input);
  const risk = {
    id: generateId('rsk'),
    entityId: entity.id,
    entityScope: entity.entityScope,
    controlId: String(input.controlId || '164.308(a)(1)(ii)(A)').trim(),
    assetName,
    title,
    description: String(input.description || '').trim(),
    ...scored,
    status: 'OPEN',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    closedAt: null,
    closedBy: null,
    closeoutCertificate: null,
  };
  if (!Array.isArray(state.risks)) state.risks = [];
  state.risks.push(risk);
  appendAudit(state, 'SRA_RISK_CREATED', actor, {
    riskId: risk.id,
    entityId: entity.id,
    severity: risk.severity,
    riskScore: risk.riskScore,
  });
  return risk;
}

function closeRiskItem(state, riskId, input, actor) {
  assertNotFrozen(state);
  const risk = (state.risks || []).find((r) => r.id === riskId);
  if (!risk) throw makeError(404, 'RISK_NOT_FOUND', `Risk ${riskId} not found`);
  findEntityOrThrow(state, risk.entityId, actor);
  if (risk.status === 'CLOSED') {
    throw makeError(409, 'RISK_ALREADY_CLOSED', `Risk ${riskId} is already closed`);
  }
  assertSodDistinct(risk.createdBy, actor.id, 'SRA Risk Remediation Closeout (HPRM1)');
  const evidenceRef = String(input.remediationEvidenceRef || '').trim();
  if (!evidenceRef) {
    throw makeError(400, 'REMEDIATION_EVIDENCE_REQUIRED', 'remediationEvidenceRef is required to close an ePHI risk');
  }
  const cert = issueCertificate(state, 'HPRM1', {
    riskId: risk.id,
    entityId: risk.entityId,
    controlId: risk.controlId,
    severity: risk.severity,
    remediationEvidenceRef: evidenceRef,
    closedBy: actor.id,
  });
  risk.status = 'CLOSED';
  risk.remediationEvidenceRef = evidenceRef;
  risk.closedAt = cert.payload.issuedAt;
  risk.closedBy = actor.id;
  risk.overdue = false;
  risk.closeoutCertificate = cert;
  appendAudit(state, 'SRA_RISK_CLOSED', actor, { riskId: risk.id, entityId: risk.entityId, evidenceRef });
  return { risk, certificate: cert };
}

function createBaa(state, input, actor) {
  assertNotFrozen(state);
  const entity = findEntityOrThrow(state, input.entityId, actor);
  const counterpartyName = String(input.counterpartyName || '').trim();
  if (!counterpartyName) {
    throw makeError(400, 'INVALID_BAA', 'counterpartyName is required');
  }
  const einCheck = validateEin(input.counterpartyEin || '94-3827165');
  if (!einCheck.valid) {
    throw makeError(400, 'INVALID_COUNTERPARTY_EIN', einCheck.error);
  }
  const breachNoticeHours =
    input.breachNoticeHours === undefined || input.breachNoticeHours === null
      ? 24
      : Number(input.breachNoticeHours);
  const lint = lintBaaClauses({
    clauses: input.clauses,
    breachNoticeHours,
    subcontractorFlowDownRequired: Boolean(input.subcontractorFlowDownRequired),
    expiresAt: input.expiresAt,
  });
  const baa = {
    id: generateId('baa'),
    entityId: entity.id,
    entityScope: entity.entityScope,
    counterpartyName,
    counterpartyEin: einCheck.ein,
    relationshipRole: String(input.relationshipRole || 'SUBCONTRACTOR_BA').trim().toUpperCase(),
    parentBaaId: input.parentBaaId || null,
    ePhiCategories: Array.isArray(input.ePhiCategories) ? input.ePhiCategories : ['EHR_API', 'AUDIT_LOGS'],
    clauses: Array.isArray(input.clauses) ? input.clauses.map((c) => String(c).toUpperCase()) : [],
    breachNoticeHours,
    subcontractorFlowDownRequired: Boolean(input.subcontractorFlowDownRequired),
    clausesCompliant: lint.compliant,
    lintReport: lint,
    expiresAt: input.expiresAt || new Date(Date.now() + 365 * 86400 * 1000).toISOString(),
    status: 'PENDING_EXECUTION',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    executedAt: null,
    executedBy: null,
    baaCertificate: null,
  };
  if (!Array.isArray(state.baas)) state.baas = [];
  state.baas.push(baa);
  appendAudit(state, 'BAA_CREATED', actor, {
    baaId: baa.id,
    entityId: entity.id,
    counterpartyName: baa.counterpartyName,
    clausesCompliant: baa.clausesCompliant,
  });
  return baa;
}

function executeBaa(state, baaId, input, actor) {
  assertNotFrozen(state);
  const baa = (state.baas || []).find((b) => b.id === baaId);
  if (!baa) throw makeError(404, 'BAA_NOT_FOUND', `BAA ${baaId} not found`);
  findEntityOrThrow(state, baa.entityId, actor);
  assertSodDistinct(baa.createdBy, actor.id, 'BAA Counter-Execution (HPBA1)');
  const lint = lintBaaClauses({
    clauses: baa.clauses,
    breachNoticeHours: baa.breachNoticeHours,
    subcontractorFlowDownRequired: baa.subcontractorFlowDownRequired,
    expiresAt: baa.expiresAt,
  });
  baa.lintReport = lint;
  baa.clausesCompliant = lint.compliant;
  if (!lint.compliant) {
    throw makeError(409, 'BAA_CLAUSES_NON_COMPLIANT', `Cannot execute non-compliant BAA: ${lint.issues.join('; ')}`, lint);
  }
  const cert = issueCertificate(state, 'HPBA1', {
    baaId: baa.id,
    entityId: baa.entityId,
    counterpartyName: baa.counterpartyName,
    counterpartyEin: baa.counterpartyEin,
    relationshipRole: baa.relationshipRole,
    breachNoticeHours: baa.breachNoticeHours,
    expiresAt: baa.expiresAt,
    counterSignedBy: actor.id,
  });
  baa.status = 'EXECUTED';
  baa.executedAt = cert.payload.issuedAt;
  baa.executedBy = actor.id;
  baa.counterpartySignatory = String(input.counterpartySignatory || 'Authorized Legal Officer').trim();
  baa.baaCertificate = cert;
  appendAudit(state, 'BAA_EXECUTED', actor, {
    baaId: baa.id,
    entityId: baa.entityId,
    counterpartyName: baa.counterpartyName,
    kid: cert.kid,
  });
  return { baa, certificate: cert };
}

function reportBreachIncident(state, input, actor) {
  assertNotFrozen(state);
  const entity = findEntityOrThrow(state, input.entityId, actor);
  const incidentTitle = String(input.incidentTitle || '').trim();
  if (!incidentTitle) {
    throw makeError(400, 'INVALID_BREACH', 'incidentTitle is required');
  }
  const phiCheck = scanForPhiIdentifiers(`${incidentTitle} ${input.summary || ''}`);
  if (!phiCheck.ePhiSafe) {
    throw makeError(400, 'RAW_PHI_IN_BREACH_SUMMARY_BLOCKED', 'Do not store raw patient SSN/MRN/DOB inside breach summary text', phiCheck.findings);
  }
  const assessment = adjudicateBreachLoProCo(input);
  const breach = {
    id: generateId('brc'),
    entityId: entity.id,
    entityScope: entity.entityScope,
    incidentTitle,
    summary: String(input.summary || '').trim(),
    encryptedNistSafeHarbor: Boolean(input.encryptedNistSafeHarbor),
    encryptionKeyCompromised: Boolean(input.encryptionKeyCompromised),
    ...assessment,
    hhsOcrSubmittedAt: null,
    hhsOcrTrackingNumber: null,
    mediaNotifiedAt: null,
    individualsNotifiedAt: null,
    status: assessment.safeHarborExempt ? 'PENDING_SAFE_HARBOR_ATTESTATION' : 'UNDER_LOPROCO_REVIEW',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    certifiedAt: null,
    certifiedBy: null,
    breachCertificate: null,
  };
  if (!Array.isArray(state.breaches)) state.breaches = [];
  state.breaches.push(breach);
  appendAudit(state, 'HITECH_BREACH_REPORTED', actor, {
    breachId: breach.id,
    entityId: entity.id,
    individualsAffected: breach.individualsAffected,
    determination: breach.determination,
    isMajorBreach500Plus: breach.isMajorBreach500Plus,
  });
  return breach;
}

function adjudicateAndCertifyBreach(state, breachId, input, actor) {
  assertNotFrozen(state);
  const breach = (state.breaches || []).find((b) => b.id === breachId);
  if (!breach) throw makeError(404, 'BREACH_NOT_FOUND', `Breach ${breachId} not found`);
  findEntityOrThrow(state, breach.entityId, actor);
  assertSodDistinct(breach.createdBy, actor.id, 'HITECH 4-Factor LoProCo Adjudication (HPBR1)');

  if (input.hhsOcrTrackingNumber) {
    breach.hhsOcrTrackingNumber = String(input.hhsOcrTrackingNumber).trim();
    breach.hhsOcrSubmittedAt = new Date().toISOString();
  }
  if (input.mediaNotified) {
    breach.mediaNotifiedAt = new Date().toISOString();
  }
  if (input.individualsNotified) {
    breach.individualsNotifiedAt = new Date().toISOString();
  }

  // Enforce 45 CFR §164.408 (>= 500 individuals HHS OCR + Prominent Media notice) before closing a reportable major breach
  if (breach.isMajorBreach500Plus) {
    if (!breach.hhsOcrSubmittedAt || !breach.mediaNotifiedAt || !breach.individualsNotifiedAt) {
      throw makeError(
        409,
        'MAJOR_BREACH_NOTICES_INCOMPLETE',
        'Breaches affecting >= 500 individuals require HHS OCR Portal filing, Prominent Media Notice, and Individual Notice before certification'
      );
    }
  } else if (breach.presumptionOfBreach && !breach.individualsNotifiedAt) {
    throw makeError(
      409,
      'INDIVIDUAL_NOTICE_REQUIRED',
      'Reportable breach requires Individual Notice (45 CFR §164.404) before certification'
    );
  }

  const cert = issueCertificate(state, 'HPBR1', {
    breachId: breach.id,
    entityId: breach.entityId,
    determination: breach.determination,
    compromiseProbabilityScore: breach.compromiseProbabilityScore,
    individualsAffected: breach.individualsAffected,
    isMajorBreach500Plus: breach.isMajorBreach500Plus,
    hhsOcrTrackingNumber: breach.hhsOcrTrackingNumber,
    certifiedBy: actor.id,
  });
  breach.status = breach.safeHarborExempt
    ? 'CLOSED_SAFE_HARBOR_EXEMPT'
    : breach.presumptionOfBreach
      ? 'NOTIFIED_AND_CERTIFIED'
      : 'CLOSED_LOPROCO_EXEMPT';
  breach.certifiedAt = cert.payload.issuedAt;
  breach.certifiedBy = actor.id;
  breach.breachCertificate = cert;
  appendAudit(state, 'HITECH_BREACH_CERTIFIED', actor, {
    breachId: breach.id,
    entityId: breach.entityId,
    status: breach.status,
    kid: cert.kid,
  });
  return { breach, certificate: cert };
}

function recordAccessReview(state, input, actor) {
  assertNotFrozen(state);
  const entity = findEntityOrThrow(state, input.entityId, actor);
  const totalUsers = Math.max(1, Math.floor(Number(input.totalEphiUsers || 1)));
  const excessPrivilegeCount = Math.max(0, Math.floor(Number(input.excessPrivilegeCount || 0)));
  const terminatedTotal = Math.max(0, Math.floor(Number(input.terminatedCount || 0)));
  const terminatedWithin24h = Math.min(terminatedTotal, Math.max(0, Math.floor(Number(input.terminatedWithin24hCount ?? terminatedTotal))));
  const terminatedWithin24hPct = terminatedTotal === 0
    ? '100.00'
    : ((terminatedWithin24h * 100) / terminatedTotal).toFixed(2);
  const mfaEnforcedPct = Number(input.mfaEnforcedPct ?? 100);
  const compliant = excessPrivilegeCount === 0 && terminatedWithin24h === terminatedTotal && mfaEnforcedPct >= 100;
  const review = {
    id: generateId('acr'),
    entityId: entity.id,
    entityScope: entity.entityScope,
    reviewPeriod: String(input.reviewPeriod || '2026-Q4').trim(),
    totalEphiUsers: totalUsers,
    excessPrivilegeCount,
    terminatedCount: terminatedTotal,
    terminatedWithin24hCount: terminatedWithin24h,
    terminatedWithin24hPct,
    mfaEnforcedPct,
    compliant,
    status: 'PENDING_ATTESTATION',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    attestedAt: null,
    attestedBy: null,
    accessCertificate: null,
  };
  if (!Array.isArray(state.accessReviews)) state.accessReviews = [];
  state.accessReviews.push(review);
  appendAudit(state, 'MINIMUM_NECESSARY_REVIEW_RECORDED', actor, {
    reviewId: review.id,
    entityId: entity.id,
    compliant: review.compliant,
  });
  return review;
}

function attestAccessReview(state, reviewId, actor) {
  assertNotFrozen(state);
  const review = (state.accessReviews || []).find((a) => a.id === reviewId);
  if (!review) throw makeError(404, 'ACCESS_REVIEW_NOT_FOUND', `Access review ${reviewId} not found`);
  findEntityOrThrow(state, review.entityId, actor);
  assertSodDistinct(review.createdBy, actor.id, 'Minimum-Necessary Access Review Attestation (HPMN1)');
  if (!review.compliant) {
    throw makeError(
      409,
      'ACCESS_REVIEW_NON_COMPLIANT',
      'Cannot attest non-compliant Minimum-Necessary review (excess privileges, missed 24h termination SLA, or <100% MFA)'
    );
  }
  const cert = issueCertificate(state, 'HPMN1', {
    reviewId: review.id,
    entityId: review.entityId,
    reviewPeriod: review.reviewPeriod,
    terminatedWithin24hPct: review.terminatedWithin24hPct,
    mfaEnforcedPct: review.mfaEnforcedPct,
    attestedBy: actor.id,
  });
  review.status = 'ATTESTED';
  review.attestedAt = cert.payload.issuedAt;
  review.attestedBy = actor.id;
  review.accessCertificate = cert;
  appendAudit(state, 'MINIMUM_NECESSARY_REVIEW_ATTESTED', actor, {
    reviewId: review.id,
    entityId: review.entityId,
    kid: cert.kid,
  });
  return { review, certificate: cert };
}

function recordRestoreDrill(state, input, actor) {
  assertNotFrozen(state);
  const entity = findEntityOrThrow(state, input.entityId, actor);
  const systemName = String(input.systemName || 'Primary ePHI EHR Cluster').trim();
  const evalDrill = evaluateRestoreDrill(input);
  const drill = {
    id: generateId('drl'),
    entityId: entity.id,
    entityScope: entity.entityScope,
    systemName,
    backupSnapshotId: String(input.backupSnapshotId || 'snap-immutable-001').trim(),
    ...evalDrill,
    status: 'PENDING_CERTIFICATION',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    certifiedAt: null,
    certifiedBy: null,
    drillCertificate: null,
  };
  if (!Array.isArray(state.restoreDrills)) state.restoreDrills = [];
  state.restoreDrills.push(drill);
  appendAudit(state, 'RESTORE_DRILL_RECORDED', actor, {
    drillId: drill.id,
    entityId: entity.id,
    actualRtoHours: drill.actualRtoHours,
    compliant: drill.compliant,
  });
  return drill;
}

function certifyRestoreDrill(state, drillId, actor) {
  assertNotFrozen(state);
  const drill = (state.restoreDrills || []).find((d) => d.id === drillId);
  if (!drill) throw makeError(404, 'RESTORE_DRILL_NOT_FOUND', `Restore drill ${drillId} not found`);
  findEntityOrThrow(state, drill.entityId, actor);
  assertSodDistinct(drill.createdBy, actor.id, '72-Hour ePHI Restore Drill Certification (HPDR1)');
  if (!drill.compliant) {
    throw makeError(409, 'RESTORE_DRILL_NON_COMPLIANT', `Cannot certify non-compliant drill: ${drill.issues.join('; ')}`, drill.issues);
  }
  const cert = issueCertificate(state, 'HPDR1', {
    drillId: drill.id,
    entityId: drill.entityId,
    systemName: drill.systemName,
    actualRtoHours: drill.actualRtoHours,
    maxAllowedRtoHours: drill.maxAllowedRtoHours,
    certifiedBy: actor.id,
  });
  drill.status = 'CERTIFIED';
  drill.certifiedAt = cert.payload.issuedAt;
  drill.certifiedBy = actor.id;
  drill.drillCertificate = cert;
  appendAudit(state, 'RESTORE_DRILL_CERTIFIED', actor, {
    drillId: drill.id,
    entityId: drill.entityId,
    actualRtoHours: drill.actualRtoHours,
    kid: cert.kid,
  });
  return { drill, certificate: cert };
}

function createWaiver(state, input, actor) {
  assertNotFrozen(state);
  const entity = findEntityOrThrow(state, input.entityId, actor);
  const ruleCode = String(input.ruleCode || '').trim().toUpperCase();
  if (!ruleCode) throw makeError(400, 'INVALID_WAIVER', 'ruleCode is required');
  if (NON_WAIVABLE_STATUTORY_RULES.has(ruleCode)) {
    throw makeError(
      403,
      'NON_WAIVABLE_STATUTORY_RULE',
      `HIPAA statutory mandate "${ruleCode}" cannot be waived under 45 CFR Part 164 / 2025 HHS OCR NPRM`
    );
  }
  const compensatingControl = String(input.compensatingControl || '').trim();
  if (!compensatingControl) {
    throw makeError(400, 'COMPENSATING_CONTROL_REQUIRED', 'Documented compensatingControl is required for HIPAA exceptions');
  }
  const waiver = {
    id: generateId('wvr'),
    entityId: entity.id,
    entityScope: entity.entityScope,
    ruleCode,
    justification: String(input.justification || '').trim(),
    compensatingControl,
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 86400 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    approvedAt: null,
    approvedBy: null,
    waiverCertificate: null,
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);
  appendAudit(state, 'HIPAA_WAIVER_CREATED', actor, {
    waiverId: waiver.id,
    entityId: entity.id,
    ruleCode: waiver.ruleCode,
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  assertNotFrozen(state);
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver ${waiverId} not found`);
  findEntityOrThrow(state, waiver.entityId, actor);
  assertSodDistinct(waiver.createdBy, actor.id, 'HIPAA Compensating Control Waiver (HPWA1)');
  const cert = issueCertificate(state, 'HPWA1', {
    waiverId: waiver.id,
    entityId: waiver.entityId,
    ruleCode: waiver.ruleCode,
    compensatingControl: waiver.compensatingControl,
    expiresAt: waiver.expiresAt,
    approvedBy: actor.id,
  });
  waiver.status = 'APPROVED';
  waiver.approvedAt = cert.payload.issuedAt;
  waiver.approvedBy = actor.id;
  waiver.waiverCertificate = cert;
  appendAudit(state, 'HIPAA_WAIVER_APPROVED', actor, {
    waiverId: waiver.id,
    entityId: waiver.entityId,
    ruleCode: waiver.ruleCode,
    kid: cert.kid,
  });
  return { waiver, certificate: cert };
}

function toggleGlobalFreeze(state, active, reason, actor) {
  if (!state.governance) state.governance = {};
  state.governance.globalFreeze = {
    active: Boolean(active),
    reason: active ? String(reason || 'HHS OCR Investigation / Desk Audit Freeze') : null,
    updatedAt: new Date().toISOString(),
    updatedBy: actor.id,
  };
  appendAudit(state, active ? 'GLOBAL_OCR_FREEZE_ENABLED' : 'GLOBAL_OCR_FREEZE_RELEASED', actor, {
    reason: state.governance.globalFreeze.reason,
  });
  return state.governance.globalFreeze;
}

function evaluateHipaaGate(state, entityId, actor = null) {
  const entity = findEntityOrThrow(state, entityId, actor);
  const frozen = Boolean(state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active);
  const ctrlEval = evaluateEntityControls(entity, (state.controlStates || {})[entity.id] || {});
  const blockers = [];

  if (frozen) {
    blockers.push({ code: 'GLOBAL_OCR_FREEZE_ACTIVE', detail: state.governance.globalFreeze.reason || 'Global HHS OCR freeze active' });
  }
  const sraAgeDays = entity.lastSraCertifiedAt
    ? Math.floor((Date.now() - Date.parse(entity.lastSraCertifiedAt)) / (86400 * 1000))
    : null;
  if (!entity.lastSraCertifiedAt || sraAgeDays > 365) {
    blockers.push({ code: 'ANNUAL_SRA_MISSING_OR_STALE', detail: 'Certified Annual Security Risk Analysis (<= 365 days) is required under 45 CFR §164.308(a)(1)(ii)(A)' });
  }
  if (ctrlEval.nprmReadinessBps < 10000) {
    blockers.push({
      code: 'NPRM_2025_CONTROLS_INCOMPLETE',
      detail: `Mandatory 45 CFR Part 164 / 2025 NPRM controls at ${ctrlEval.nprmReadinessPct}% (must be 100.00%)`,
    });
  }

  const entityRisks = (state.risks || []).filter((r) => r.entityId === entity.id);
  const openCriticalOrOverdueHigh = entityRisks.filter(
    (r) =>
      r.status !== 'CLOSED' &&
      (r.severity === 'CRITICAL' || (r.severity === 'HIGH' && Date.now() > Date.parse(r.statutoryDueDate)))
  );
  if (openCriticalOrOverdueHigh.length > 0) {
    blockers.push({
      code: 'OVERDUE_HIGH_OR_CRITICAL_EPHI_RISK',
      detail: `${openCriticalOrOverdueHigh.length} open CRITICAL or overdue HIGH ePHI risk(s) blocking release`,
    });
  }

  const entityBaas = (state.baas || []).filter((b) => b.entityId === entity.id);
  const nonCompliantBaas = entityBaas.filter(
    (b) => b.status !== 'EXECUTED' || !b.clausesCompliant || Date.now() > Date.parse(b.expiresAt)
  );
  if (nonCompliantBaas.length > 0) {
    blockers.push({
      code: 'UNEXECUTED_OR_EXPIRED_BAA',
      detail: `${nonCompliantBaas.length} Business Associate Agreement(s) unexecuted, expired, or missing 45 CFR §164.504(e) clauses`,
    });
  }

  const entityBreaches = (state.breaches || []).filter((b) => b.entityId === entity.id);
  const openMajorBreaches = entityBreaches.filter(
    (b) => b.isMajorBreach500Plus && b.status !== 'NOTIFIED_AND_CERTIFIED'
  );
  if (openMajorBreaches.length > 0) {
    blockers.push({
      code: 'OPEN_MAJOR_500_PLUS_BREACH',
      detail: `${openMajorBreachLabel(openMajorBreaches.length)} pending 60-day HHS OCR & Media notification`,
    });
  }

  const certifiedDrills = (state.restoreDrills || []).filter(
    (d) => d.entityId === entity.id && d.status === 'CERTIFIED' && d.compliant && Date.now() - Date.parse(d.executedAt) <= 365 * 86400 * 1000
  );
  if (certifiedDrills.length === 0) {
    blockers.push({
      code: 'MISSING_72H_RESTORE_DRILL',
      detail: 'Annual certified <= 72-hour ePHI restoration drill required under 2025 NPRM',
    });
  }

  const attestedAccess = (state.accessReviews || []).filter(
    (a) => a.entityId === entity.id && a.status === 'ATTESTED' && a.compliant
  );
  if (attestedAccess.length === 0) {
    blockers.push({
      code: 'MISSING_MINIMUM_NECESSARY_ATTESTATION',
      detail: 'Attested Minimum-Necessary & 24h termination access review required',
    });
  }

  let totalRemediationBudgetCents = 0n;
  for (const r of entityRisks) {
    if (r.status !== 'CLOSED') totalRemediationBudgetCents += parseExactCents(r.remediationBudgetCents);
  }

  return {
    entityId: entity.id,
    entityName: entity.name,
    entityType: entity.entityType,
    entityScope: entity.entityScope,
    ein: entity.ein,
    npi: entity.npi,
    frozen,
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    readinessPct: ctrlEval.readinessPct,
    nprmReadinessPct: ctrlEval.nprmReadinessPct,
    sraCertified: Boolean(entity.lastSraCertifiedAt),
    sraAgeDays,
    openRisksCount: entityRisks.filter((r) => r.status !== 'CLOSED').length,
    executedBaasCount: entityBaas.filter((b) => b.status === 'EXECUTED').length,
    openMajorBreachesCount: openMajorBreaches.length,
    openRemediationBudgetCents: totalRemediationBudgetCents.toString(),
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function openMajorBreachLabel(count) {
  return `${count} HITECH >=500-individual breach(es)`;
}

function runPostureRadar(state, actor, force = false) {
  const now = Date.now();
  const lastRunAt = state.radar && state.radar.lastRunAt ? Date.parse(state.radar.lastRunAt) : 0;
  const minIntervalMs = 24 * 3600 * 1000;
  if (!force && lastRunAt > 0 && now - lastRunAt < minIntervalMs) {
    throw makeError(
      429,
      'RADAR_COOLDOWN_ACTIVE',
      'Automated 24-hour HIPAA Posture Radar already executed within the last 24 hours (pass force: true to override)'
    );
  }
  const entities = (state.entities || []).filter((e) => canAccessEntityScope(actor, e.entityScope));
  const results = entities.map((e) => evaluateHipaaGate(state, e.id, actor));
  const passCount = results.filter((r) => r.decision === 'PASS').length;
  const blockedCount = results.length - passCount;
  const cert = issueCertificate(state, 'HPPR1', {
    entitiesEvaluated: results.length,
    passCount,
    blockedCount,
    runBy: actor.id,
  });
  state.radar = {
    lastRunAt: cert.payload.issuedAt,
    runCount: ((state.radar && state.radar.runCount) || 0) + 1,
    lastCertificate: cert,
    results,
  };
  appendAudit(state, 'HIPAA_POSTURE_RADAR_EXECUTED', actor, {
    entitiesEvaluated: results.length,
    passCount,
    blockedCount,
    kid: cert.kid,
  });
  return {
    lastRunAt: state.radar.lastRunAt,
    entitiesEvaluated: results.length,
    passCount,
    blockedCount,
    results,
    certificate: cert,
  };
}

function createPortalInvite(state, input, actor) {
  assertNotFrozen(state);
  const entity = findEntityOrThrow(state, input.entityId, actor);
  const assessorName = String(input.assessorName || '').trim();
  const assessorRole = String(input.assessorRole || 'HHS_OCR_INVESTIGATOR').trim().toUpperCase();
  const pin = String(input.pin || '').trim();
  if (!assessorName || pin.length < 6) {
    throw makeError(400, 'INVALID_PORTAL_INVITE', 'assessorName and pin (>= 6 chars) are required');
  }
  if (!PORTAL_ROLES.has(assessorRole)) {
    throw makeError(400, 'INVALID_PORTAL_ROLE', `assessorRole must be one of: ${Array.from(PORTAL_ROLES).join(', ')}`);
  }
  const invite = {
    id: input.id ? String(input.id).trim() : generateId('pinv'),
    entityId: entity.id,
    entityScope: entity.entityScope,
    assessorName,
    assessorRole,
    organization: String(input.organization || 'HHS Office for Civil Rights / External Assessor').trim(),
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
    entityId: entity.id,
    assessorRole,
  });
  return sanitizeInvite(invite);
}

function sanitizeInvite(inv) {
  return {
    id: inv.id,
    entityId: inv.entityId,
    entityScope: inv.entityScope,
    assessorName: inv.assessorName,
    assessorRole: inv.assessorRole,
    organization: inv.organization,
    status: inv.status,
    createdAt: inv.createdAt,
    revokedAt: inv.revokedAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw makeError(401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid or revoked portal invite');
  }
  if (!verifyPin(pin, invite.pinHash)) {
    throw makeError(401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid portal PIN');
  }
  const tokenObj = issuePortalToken(state, {
    inviteId: invite.id,
    entityId: invite.entityId,
    entityScope: invite.entityScope,
    assessorName: invite.assessorName,
    assessorRole: invite.assessorRole,
  });
  if (!Array.isArray(invite.activeJtis)) invite.activeJtis = [];
  invite.activeJtis.push(tokenObj.jti);
  appendAudit(
    state,
    'PORTAL_SESSION_AUTHENTICATED',
    { id: invite.id, role: invite.assessorRole, entityScope: invite.entityScope },
    { inviteId: invite.id, entityId: invite.entityId, jti: tokenObj.jti }
  );
  return {
    token: tokenObj.token,
    jti: tokenObj.jti,
    invite: sanitizeInvite(invite),
  };
}

function revokePortalInvite(state, inviteId, actor) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) throw makeError(404, 'PORTAL_INVITE_NOT_FOUND', `Portal invite ${inviteId} not found`);
  findEntityOrThrow(state, invite.entityId, actor);
  invite.status = 'REVOKED';
  invite.revokedAt = new Date().toISOString();
  if (!state.security) state.security = {};
  if (!Array.isArray(state.security.revokedPortalJtis)) state.security.revokedPortalJtis = [];
  for (const jti of invite.activeJtis || []) {
    if (!state.security.revokedPortalJtis.includes(jti)) {
      state.security.revokedPortalJtis.push(jti);
    }
  }
  appendAudit(state, 'PORTAL_INVITE_REVOKED', actor, {
    inviteId: invite.id,
    entityId: invite.entityId,
    revokedJtiCount: (invite.activeJtis || []).length,
  });
  return sanitizeInvite(invite);
}

// Zero-Leakage Scoped Portal Summary: returns ONLY data belonging to portalPayload.entityId
function getScopedPortalSummary(state, portalPayload) {
  const entity = findEntityOrThrow(state, portalPayload.entityId);
  const gate = evaluateHipaaGate(state, entity.id);
  const risks = (state.risks || [])
    .filter((r) => r.entityId === entity.id)
    .map((r) => ({
      id: r.id,
      controlId: r.controlId,
      assetName: r.assetName,
      title: r.title,
      severity: r.severity,
      riskScore: r.riskScore,
      statutoryDueDate: r.statutoryDueDate,
      status: r.status,
    }));
  const baas = (state.baas || [])
    .filter((b) => b.entityId === entity.id)
    .map((b) => ({
      id: b.id,
      counterpartyName: b.counterpartyName,
      relationshipRole: b.relationshipRole,
      breachNoticeHours: b.breachNoticeHours,
      clausesCompliant: b.clausesCompliant,
      expiresAt: b.expiresAt,
      status: b.status,
    }));
  const breaches = (state.breaches || [])
    .filter((b) => b.entityId === entity.id)
    .map((b) => ({
      id: b.id,
      incidentTitle: b.incidentTitle,
      individualsAffected: b.individualsAffected,
      determination: b.determination,
      isMajorBreach500Plus: b.isMajorBreach500Plus,
      hhsOcrNoticeDeadline: b.hhsOcrNoticeDeadline,
      status: b.status,
    }));
  const rfis = (state.portalRfis || []).filter((r) => r.entityId === entity.id);
  return {
    assessor: {
      inviteId: portalPayload.inviteId,
      assessorName: portalPayload.assessorName,
      assessorRole: portalPayload.assessorRole,
    },
    entity: {
      id: entity.id,
      name: entity.name,
      entityType: entity.entityType,
      ein: entity.ein,
      npi: entity.npi,
      lastSraCertifiedAt: entity.lastSraCertifiedAt,
    },
    gate,
    risks,
    baas,
    breaches,
    rfis,
  };
}

function submitPortalRfi(state, portalPayload, input) {
  const subject = String(input.subject || '').trim();
  const question = String(input.question || '').trim();
  if (!subject || !question) {
    throw makeError(400, 'INVALID_RFI', 'subject and question are required');
  }
  const phiCheck = scanForPhiIdentifiers(`${subject} ${question}`);
  if (!phiCheck.ePhiSafe) {
    throw makeError(400, 'RAW_PHI_IN_RFI_BLOCKED', 'Do not include raw patient PHI identifiers inside portal RFI messages', phiCheck.findings);
  }
  const rfi = {
    id: generateId('rfi'),
    entityId: portalPayload.entityId,
    inviteId: portalPayload.inviteId,
    assessorName: portalPayload.assessorName,
    assessorRole: portalPayload.assessorRole,
    cfrCitation: String(input.cfrCitation || '164.308(a)(1)(ii)(A)').trim(),
    subject,
    question,
    status: 'OPEN',
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalRfis)) state.portalRfis = [];
  state.portalRfis.push(rfi);
  appendAudit(
    state,
    'PORTAL_RFI_SUBMITTED',
    { id: portalPayload.inviteId, role: portalPayload.assessorRole, entityScope: portalPayload.entityScope },
    { rfiId: rfi.id, entityId: rfi.entityId, cfrCitation: rfi.cfrCitation }
  );
  return rfi;
}

function computeOverview(state, actor) {
  const entities = (state.entities || []).filter((e) => canAccessEntityScope(actor, e.entityScope));
  const entityIds = new Set(entities.map((e) => e.id));
  const gates = entities.map((e) => evaluateHipaaGate(state, e.id, actor));
  const risks = (state.risks || []).filter((r) => entityIds.has(r.entityId));
  const baas = (state.baas || []).filter((b) => entityIds.has(b.entityId));
  const breaches = (state.breaches || []).filter((b) => entityIds.has(b.entityId));
  const drills = (state.restoreDrills || []).filter((d) => entityIds.has(d.entityId));
  const accessReviews = (state.accessReviews || []).filter((a) => entityIds.has(a.entityId));
  const vaultDocs = ((state.vault && state.vault.documents) || []).filter((v) => canAccessEntityScope(actor, v.entityScope));

  let openBudgetCents = 0n;
  for (const r of risks) {
    if (r.status !== 'CLOSED') openBudgetCents += parseExactCents(r.remediationBudgetCents);
  }

  return {
    actor: { id: actor.id, role: actor.role, entityScope: actor.entityScope },
    globalFreeze: (state.governance && state.governance.globalFreeze) || { active: false, reason: null },
    kpis: {
      entitiesTotal: entities.length,
      entitiesPassingGate: gates.filter((g) => g.decision === 'PASS').length,
      entitiesBlocked: gates.filter((g) => g.decision === 'BLOCKED').length,
      openRisks: risks.filter((r) => r.status !== 'CLOSED').length,
      openRemediationBudgetCents: openBudgetCents.toString(),
      executedBaas: baas.filter((b) => b.status === 'EXECUTED').length,
      pendingBaas: baas.filter((b) => b.status !== 'EXECUTED').length,
      activeMajorBreaches500Plus: breaches.filter((b) => b.isMajorBreach500Plus && b.status !== 'NOTIFIED_AND_CERTIFIED').length,
      certified72hDrills: drills.filter((d) => d.status === 'CERTIFIED' && d.compliant).length,
      attestedAccessReviews: accessReviews.filter((a) => a.status === 'ATTESTED').length,
      vaultDocuments: vaultDocs.length,
    },
    gates,
    lastRadarRunAt: (state.radar && state.radar.lastRunAt) || null,
  };
}

module.exports = {
  NON_WAIVABLE_STATUTORY_RULES,
  PORTAL_ROLES,
  findEntityOrThrow,
  registerEntity,
  updateControlState,
  certifyAnnualSra,
  createRiskItem,
  closeRiskItem,
  createBaa,
  executeBaa,
  reportBreachIncident,
  adjudicateAndCertifyBreach,
  recordAccessReview,
  attestAccessReview,
  recordRestoreDrill,
  certifyRestoreDrill,
  createWaiver,
  approveWaiver,
  toggleGlobalFreeze,
  evaluateHipaaGate,
  runPostureRadar,
  createPortalInvite,
  sanitizeInvite,
  authenticatePortalInvite,
  revokePortalInvite,
  getScopedPortalSummary,
  submitPortalRfi,
  computeOverview,
};
