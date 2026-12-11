'use strict';

const {
  NIS2_SECTORS,
  ART21_MEASURES,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  getMemberStateCsirt,
  validateMemberState,
  validateLei,
  toBigIntCents,
  classifyNis2Entity,
  evaluateBoardGovernance,
  classifyIncidentSignificance,
  evaluateCsirtSla,
  scoreSupplierRisk,
  buildBalancedReserveJournalEntry,
} = require('./nis2-engine');
const {
  generateId,
  canAccessMemberState,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
} = require('./security');

function makeError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function getActiveFreezeForMemberState(state, memberState) {
  const freezes = (state.governance && state.governance.freezes) || [];
  const ms = String(memberState || '').toUpperCase();
  return freezes.find((f) => f.active && (f.scope === 'GLOBAL' || f.scope === ms)) || null;
}

function assertNotFrozen(state, memberState) {
  const freeze = getActiveFreezeForMemberState(state, memberState);
  if (freeze) {
    throw makeError(
      423,
      'SUPERVISORY_FREEZE_ACTIVE',
      `NCA supervisory freeze active (${freeze.scope}): ${freeze.reason}`,
      { freeze }
    );
  }
}

function registerEntity(state, input, actor) {
  const msCheck = validateMemberState(input.memberState);
  if (!msCheck.valid) throw makeError(400, 'INVALID_MEMBER_STATE', msCheck.error);
  if (!canAccessMemberState(actor, msCheck.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', `Role ${actor.role} cannot manage ${msCheck.memberState} entities`);
  }
  assertNotFrozen(state, msCheck.memberState);

  const leiCheck = validateLei(input.lei);
  if (!leiCheck.valid) throw makeError(400, 'INVALID_LEI', leiCheck.error);

  const name = String(input.name || '').trim();
  if (!name) throw makeError(400, 'ENTITY_NAME_REQUIRED', 'Entity legal name is required');

  const cls = classifyNis2Entity(input);
  if (!cls.valid) throw makeError(400, 'INVALID_NIS2_SECTOR', cls.error);

  const mainEstablishmentMs = input.mainEstablishmentMs
    ? String(input.mainEstablishmentMs).trim().toUpperCase()
    : msCheck.memberState;
  const mainMsCheck = validateMemberState(mainEstablishmentMs);
  if (!mainMsCheck.valid) throw makeError(400, 'INVALID_MAIN_ESTABLISHMENT', mainMsCheck.error);

  const csirtInfo = getMemberStateCsirt(cls.art26OneStopShop ? mainMsCheck.memberState : msCheck.memberState);

  const entity = {
    id: input.id || generateId('ent'),
    name,
    lei: leiCheck.lei,
    memberState: msCheck.memberState,
    mainEstablishmentMs: mainMsCheck.memberState,
    euRepresentative: input.euRepresentative ? String(input.euRepresentative).trim() : null,
    sector: cls.sector,
    sectorName: cls.sectorName,
    annex: cls.annex,
    subsector: cls.subsector,
    sizeTier: cls.sizeTier,
    employees: cls.employees,
    annualTurnoverEurCents: cls.annualTurnoverEurCents,
    balanceSheetEurCents: cls.balanceSheetEurCents,
    isSoleProvider: Boolean(input.isSoleProvider),
    isCriticalCer: Boolean(input.isCriticalCer),
    isSystemicDisruption: Boolean(input.isSystemicDisruption),
    classification: cls.classification,
    inScope: cls.inScope,
    supervisionRegime: cls.supervisionRegime,
    legalBasis: cls.legalBasis,
    doraLexSpecialis: cls.doraLexSpecialis,
    implementingReg2024_2690Applies: cls.implementingReg2024_2690Applies,
    art26OneStopShop: cls.art26OneStopShop,
    tspFastNotification24h: cls.tspFastNotification24h,
    fineExposure: cls.fineExposure,
    csirtAuthority: csirtInfo.authority,
    csirtName: csirtInfo.csirt,
    art27RegistryFiled: Boolean(input.art27RegistryFiled),
    art27RegistryRef: input.art27RegistryRef ? String(input.art27RegistryRef).trim() : null,
    ipRanges: Array.isArray(input.ipRanges) ? input.ipRanges.map(String) : [],
    internalNotes: input.internalNotes ? String(input.internalNotes) : '',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!Array.isArray(state.entities)) state.entities = [];
  state.entities.push(entity);
  appendAudit(state, 'ENTITY_REGISTERED', actor, {
    entityId: entity.id,
    lei: entity.lei,
    memberState: entity.memberState,
    classification: entity.classification,
    sector: entity.sector,
  });
  return entity;
}

function submitArt27Registry(state, entityId, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', `Entity ${entityId} not found`);
  if (!canAccessMemberState(actor, entity.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, entity.memberState);

  const registryRef = String(input.registryRef || `NIS2-${entity.memberState}-${Date.now().toString(36).toUpperCase()}`).trim();
  entity.art27RegistryFiled = true;
  entity.art27RegistryRef = registryRef;
  entity.art27FiledAt = new Date().toISOString();
  if (Array.isArray(input.ipRanges)) entity.ipRanges = input.ipRanges.map(String);
  if (input.euRepresentative) entity.euRepresentative = String(input.euRepresentative).trim();

  appendAudit(state, 'ART27_REGISTRY_FILED', actor, {
    entityId: entity.id,
    memberState: entity.memberState,
    registryRef,
  });
  return entity;
}

function createArt21Assessment(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', `Entity ${input.entityId} not found`);
  if (!canAccessMemberState(actor, entity.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, entity.memberState);

  const provided = input.controls && typeof input.controls === 'object' ? input.controls : {};
  const controls = ART21_MEASURES.map((m) => {
    const entry = provided[m.id] || {};
    const status = String(entry.status || 'PASS').toUpperCase();
    return {
      id: m.id,
      article: m.article,
      title: m.title,
      ir2024_2690: m.ir2024_2690,
      status: ['PASS', 'FAIL', 'NOT_STARTED'].includes(status) ? status : 'NOT_STARTED',
      evidenceRef: entry.evidenceRef ? String(entry.evidenceRef) : null,
      notes: entry.notes ? String(entry.notes) : '',
    };
  });

  const passedCount = controls.filter((c) => c.status === 'PASS').length;
  const failedControls = controls.filter((c) => c.status !== 'PASS').map((c) => c.id);

  const assessment = {
    id: generateId('asm'),
    entityId: entity.id,
    memberState: entity.memberState,
    cycleLabel: String(input.cycleLabel || '2026-Q4').trim(),
    implementingReg2024_2690Checked: Boolean(input.implementingReg2024_2690Checked !== false),
    controls,
    totalMeasures: ART21_MEASURES.length,
    passedCount,
    failedControls,
    status: 'DRAFT',
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
    verifiedBy: null,
    verifiedAt: null,
    certificate: null,
  };

  if (!Array.isArray(state.assessments)) state.assessments = [];
  state.assessments.push(assessment);
  appendAudit(state, 'ART21_ASSESSMENT_CREATED', actor, {
    assessmentId: assessment.id,
    entityId: entity.id,
    passedCount,
    totalMeasures: ART21_MEASURES.length,
  });
  return assessment;
}

function updateArt21Assessment(state, assessmentId, input, actor) {
  const asm = (state.assessments || []).find((a) => a.id === assessmentId);
  if (!asm) throw makeError(404, 'ASSESSMENT_NOT_FOUND', `Assessment ${assessmentId} not found`);
  if (!canAccessMemberState(actor, asm.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  if (asm.status === 'VERIFIED') {
    throw makeError(423, 'ASSESSMENT_LOCKED', 'Verified Art. 21 assessment is immutable');
  }
  assertNotFrozen(state, asm.memberState);

  const updates = input.controls && typeof input.controls === 'object' ? input.controls : {};
  for (const ctrl of asm.controls) {
    if (updates[ctrl.id]) {
      const st = String(updates[ctrl.id].status || ctrl.status).toUpperCase();
      if (['PASS', 'FAIL', 'NOT_STARTED'].includes(st)) ctrl.status = st;
      if (updates[ctrl.id].evidenceRef !== undefined) ctrl.evidenceRef = updates[ctrl.id].evidenceRef;
      if (updates[ctrl.id].notes !== undefined) ctrl.notes = String(updates[ctrl.id].notes);
    }
  }
  asm.passedCount = asm.controls.filter((c) => c.status === 'PASS').length;
  asm.failedControls = asm.controls.filter((c) => c.status !== 'PASS').map((c) => c.id);
  asm.updatedAt = new Date().toISOString();
  appendAudit(state, 'ART21_ASSESSMENT_UPDATED', actor, {
    assessmentId: asm.id,
    passedCount: asm.passedCount,
  });
  return asm;
}

function verifyArt21Assessment(state, assessmentId, actor) {
  const asm = (state.assessments || []).find((a) => a.id === assessmentId);
  if (!asm) throw makeError(404, 'ASSESSMENT_NOT_FOUND', `Assessment ${assessmentId} not found`);
  if (!canAccessMemberState(actor, asm.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  if (asm.status === 'VERIFIED') {
    throw makeError(423, 'ASSESSMENT_LOCKED', 'Assessment is already verified and sealed');
  }
  assertNotFrozen(state, asm.memberState);

  if (asm.createdBy === actor.id) {
    throw makeError(
      403,
      'SOD_VIOLATION',
      'Dual-control Separation of Duties: Art. 21 assessment creator cannot self-verify'
    );
  }
  if (asm.failedControls.length > 0) {
    throw makeError(
      409,
      'ART21_CONTROLS_INCOMPLETE',
      `Cannot verify Art. 21 assessment: ${asm.failedControls.length} statutory measure(s) not PASS (${asm.failedControls.join(', ')})`,
      { failedControls: asm.failedControls }
    );
  }

  const entity = (state.entities || []).find((e) => e.id === asm.entityId);
  const cert = issueCertificate(state, 'NI2A1', {
    assessmentId: asm.id,
    entityId: asm.entityId,
    lei: entity ? entity.lei : null,
    memberState: asm.memberState,
    classification: entity ? entity.classification : null,
    cycleLabel: asm.cycleLabel,
    passedCount: asm.passedCount,
    totalMeasures: asm.totalMeasures,
    createdBy: asm.createdBy,
    verifiedBy: actor.id,
  });

  asm.status = 'VERIFIED';
  asm.verifiedBy = actor.id;
  asm.verifiedAt = new Date().toISOString();
  asm.certificate = cert.certificate;
  asm.certificateKid = cert.kid;

  appendAudit(state, 'ART21_ASSESSMENT_VERIFIED', actor, {
    assessmentId: asm.id,
    entityId: asm.entityId,
    certificatePrefix: 'NI2A1',
    kid: cert.kid,
  });
  return { assessment: asm, certificate: cert };
}

// Art. 20 Board Governance, Training & Resolution Attestation
function registerBoardMember(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', `Entity ${input.entityId} not found`);
  if (!canAccessMemberState(actor, entity.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, entity.memberState);

  const fullName = String(input.fullName || '').trim();
  const title = String(input.title || 'Board Director').trim();
  if (!fullName) throw makeError(400, 'DIRECTOR_NAME_REQUIRED', 'Board member fullName is required');

  const record = {
    id: generateId('dir'),
    entityId: entity.id,
    memberState: entity.memberState,
    fullName,
    title,
    email: String(input.email || '').trim().toLowerCase(),
    lastTrainingCompletedAt: input.lastTrainingCompletedAt || null,
    trainingCourseRef: input.trainingCourseRef ? String(input.trainingCourseRef).trim() : 'NIS2-ART20-EXEC-2026',
    trainingCadenceDays: Number(input.trainingCadenceDays || 365),
    liabilityAcknowledged: Boolean(input.liabilityAcknowledged),
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!Array.isArray(state.boardMembers)) state.boardMembers = [];
  state.boardMembers.push(record);
  appendAudit(state, 'BOARD_MEMBER_REGISTERED', actor, {
    directorId: record.id,
    entityId: entity.id,
    fullName: record.fullName,
  });
  return record;
}

function recordBoardTraining(state, directorId, input, actor) {
  const dir = (state.boardMembers || []).find((d) => d.id === directorId);
  if (!dir) throw makeError(404, 'DIRECTOR_NOT_FOUND', `Board member ${directorId} not found`);
  if (!canAccessMemberState(actor, dir.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, dir.memberState);

  dir.lastTrainingCompletedAt = input.completedAt || new Date().toISOString();
  if (input.trainingCourseRef) dir.trainingCourseRef = String(input.trainingCourseRef).trim();
  dir.liabilityAcknowledged = true;
  dir.updatedAt = new Date().toISOString();

  appendAudit(state, 'ART20_TRAINING_RECORDED', actor, {
    directorId: dir.id,
    entityId: dir.entityId,
    completedAt: dir.lastTrainingCompletedAt,
  });
  return dir;
}

function createBoardResolution(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', `Entity ${input.entityId} not found`);
  if (!canAccessMemberState(actor, entity.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, entity.memberState);

  const resolution = {
    id: generateId('res'),
    entityId: entity.id,
    memberState: entity.memberState,
    resolutionRef: String(input.resolutionRef || `BRD-${new Date().getUTCFullYear()}-${Math.floor(Math.random() * 900 + 100)}`).trim(),
    approvedBudgetEurCents: toBigIntCents(input.approvedBudgetEurCents || 25_000_000n).toString(),
    summary: String(input.summary || 'Board formal approval of Art. 21(2) cybersecurity risk-management measures').trim(),
    status: 'PENDING_CERTIFICATION',
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  if (!Array.isArray(state.boardResolutions)) state.boardResolutions = [];
  state.boardResolutions.push(resolution);
  appendAudit(state, 'ART20_BOARD_RESOLUTION_CREATED', actor, {
    resolutionId: resolution.id,
    entityId: entity.id,
    resolutionRef: resolution.resolutionRef,
  });
  return resolution;
}

function certifyBoardResolution(state, resolutionId, actor) {
  const res = (state.boardResolutions || []).find((r) => r.id === resolutionId);
  if (!res) throw makeError(404, 'RESOLUTION_NOT_FOUND', `Board resolution ${resolutionId} not found`);
  if (!canAccessMemberState(actor, res.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  if (res.status === 'CERTIFIED') {
    throw makeError(423, 'RESOLUTION_LOCKED', 'Board resolution is already certified and immutable');
  }
  assertNotFrozen(state, res.memberState);

  if (res.createdBy === actor.id) {
    throw makeError(403, 'SOD_VIOLATION', 'Dual-control SoD: resolution drafter cannot self-certify Art. 20 board attestation');
  }

  const members = (state.boardMembers || []).filter((d) => d.entityId === res.entityId);
  const evalBoard = evaluateBoardGovernance(members, null);
  if (members.length === 0 || evalBoard.expiredCount > 0) {
    throw makeError(
      409,
      'ART20_BOARD_TRAINING_INCOMPLETE',
      `Cannot certify Art. 20 resolution: ${members.length === 0 ? 'no directors registered' : `${evalBoard.expiredCount} director(s) have expired training`}`
    );
  }

  const entity = (state.entities || []).find((e) => e.id === res.entityId);
  const cert = issueCertificate(state, 'NI2B1', {
    resolutionId: res.id,
    entityId: res.entityId,
    lei: entity ? entity.lei : null,
    memberState: res.memberState,
    resolutionRef: res.resolutionRef,
    directorsCertified: members.length,
    approvedBudgetEurCents: res.approvedBudgetEurCents,
    createdBy: res.createdBy,
    certifiedBy: actor.id,
  });

  res.status = 'CERTIFIED';
  res.certifiedBy = actor.id;
  res.certifiedAt = new Date().toISOString();
  res.certificate = cert.certificate;
  res.certificateKid = cert.kid;

  // Post strictly balanced GL cyber resilience budget/reserve entry
  const je = buildBalancedReserveJournalEntry(
    res.entityId,
    res.memberState,
    res.id,
    res.approvedBudgetEurCents,
    `Art. 20 Board-Approved Cyber Resilience Reserve (${res.resolutionRef})`
  );
  if (!Array.isArray(state.journalEntries)) state.journalEntries = [];
  state.journalEntries.push(je);

  appendAudit(state, 'ART20_BOARD_RESOLUTION_CERTIFIED', actor, {
    resolutionId: res.id,
    entityId: res.entityId,
    certificatePrefix: 'NI2B1',
    kid: cert.kid,
  });
  return { resolution: res, certificate: cert, journalEntry: je };
}

// Art. 23 CSIRT Significant Incident 24h / 72h / 30d Studio
function createCsirtIncident(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', `Entity ${input.entityId} not found`);
  if (!canAccessMemberState(actor, entity.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, entity.memberState);

  const title = String(input.title || '').trim();
  if (!title) throw makeError(400, 'INCIDENT_TITLE_REQUIRED', 'Incident title is required');

  const sig = classifyIncidentSignificance(input, entity.annualTurnoverEurCents);
  const awareAt = input.awareAt || new Date().toISOString();
  const csirtInfo = getMemberStateCsirt(entity.art26OneStopShop ? entity.mainEstablishmentMs : entity.memberState);

  const incident = {
    id: generateId('inc'),
    entityId: entity.id,
    memberState: entity.memberState,
    csirtTarget: csirtInfo.csirt,
    title,
    vector: String(input.vector || 'RANSOMWARE').trim().toUpperCase(),
    awareAt,
    tspFastNotification24h: Boolean(entity.tspFastNotification24h),
    significance: sig,
    significant: sig.significant,
    status: 'OPEN',
    stage: 'DETECTED',
    earlyWarningAt: null,
    earlyWarningNotes: null,
    incidentNotificationAt: null,
    incidentNotificationNotes: null,
    iocs: Array.isArray(input.iocs) ? input.iocs.map(String) : [],
    intermediateReports: [],
    finalReportAt: null,
    finalReportSummary: null,
    progressReportAt: null,
    recipientAdvisoryAt: null,
    recipientAdvisorySummary: null,
    remediationReserveEurCents: toBigIntCents(input.remediationReserveEurCents || sig.financialLossEurCents).toString(),
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
    closedBy: null,
    closedAt: null,
    certificate: null,
  };

  if (!Array.isArray(state.incidents)) state.incidents = [];
  state.incidents.push(incident);

  if (BigInt(incident.remediationReserveEurCents) > 0n) {
    const je = buildBalancedReserveJournalEntry(
      entity.id,
      entity.memberState,
      incident.id,
      incident.remediationReserveEurCents,
      `Art. 23 Incident Remediation Reserve (${incident.title})`
    );
    if (!Array.isArray(state.journalEntries)) state.journalEntries = [];
    state.journalEntries.push(je);
  }

  appendAudit(state, 'ART23_INCIDENT_OPENED', actor, {
    incidentId: incident.id,
    entityId: entity.id,
    significant: incident.significant,
    csirtTarget: incident.csirtTarget,
  });
  return {
    ...incident,
    sla: evaluateCsirtSla(incident),
  };
}

function advanceCsirtIncidentStage(state, incidentId, input, actor) {
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) throw makeError(404, 'INCIDENT_NOT_FOUND', `Incident ${incidentId} not found`);
  if (!canAccessMemberState(actor, inc.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  if (inc.status === 'CERTIFIED_CLOSED') {
    throw makeError(423, 'INCIDENT_LOCKED', 'Closed and certified Art. 23 incident is immutable');
  }
  assertNotFrozen(state, inc.memberState);

  const stage = String(input.stage || '').trim().toUpperCase();
  const timestamp = input.submittedAt || new Date().toISOString();

  if (stage === 'EARLY_WARNING') {
    if (inc.earlyWarningAt) throw makeError(409, 'STAGE_ALREADY_SUBMITTED', '24h Early Warning already submitted');
    inc.earlyWarningAt = timestamp;
    inc.earlyWarningNotes = String(input.notes || 'Art. 23(4)(a) 24h Early Warning filed with national CSIRT').trim();
    inc.stage = 'EARLY_WARNING_SUBMITTED';
  } else if (stage === 'INCIDENT_NOTIFICATION') {
    if (!inc.earlyWarningAt) {
      throw makeError(409, 'STAGE_ORDER_VIOLATION', 'Art. 23(4)(a) 24h Early Warning must be filed before 72h Incident Notification');
    }
    if (inc.incidentNotificationAt) throw makeError(409, 'STAGE_ALREADY_SUBMITTED', '72h Incident Notification already submitted');
    inc.incidentNotificationAt = timestamp;
    inc.incidentNotificationNotes = String(input.notes || 'Art. 23(4)(b) 72h Initial Assessment & IoCs filed').trim();
    if (Array.isArray(input.iocs)) inc.iocs = input.iocs.map(String);
    inc.stage = 'NOTIFICATION_SUBMITTED';
  } else if (stage === 'INTERMEDIATE_REPORT') {
    if (!inc.incidentNotificationAt) {
      throw makeError(409, 'STAGE_ORDER_VIOLATION', '72h Incident Notification must precede Intermediate Report');
    }
    inc.intermediateReports.push({
      submittedAt: timestamp,
      summary: String(input.notes || 'Art. 23(4)(c) Intermediate status update').trim(),
      submittedBy: actor.id,
    });
  } else if (stage === 'FINAL_REPORT' || stage === 'PROGRESS_REPORT') {
    if (!inc.incidentNotificationAt) {
      throw makeError(409, 'STAGE_ORDER_VIOLATION', '72h Incident Notification must be filed before 30-day Final/Progress Report');
    }
    if (stage === 'FINAL_REPORT') {
      inc.finalReportAt = timestamp;
      inc.finalReportSummary = String(input.notes || 'Art. 23(4)(d) 30-day Final Root-Cause & Mitigation Report filed').trim();
      inc.stage = 'FINAL_REPORT_SUBMITTED';
    } else {
      inc.progressReportAt = timestamp;
      inc.finalReportSummary = String(input.notes || 'Art. 23(4)(d) 30-day Progress Report (ongoing incident)').trim();
      inc.stage = 'PROGRESS_REPORT_SUBMITTED';
    }
  } else if (stage === 'RECIPIENT_ADVISORY') {
    inc.recipientAdvisoryAt = timestamp;
    inc.recipientAdvisorySummary = String(input.notes || 'Art. 23(1)/(2) Service Recipient Advisory issued').trim();
  } else {
    throw makeError(400, 'INVALID_CSIRT_STAGE', `Unsupported stage "${stage}"`);
  }

  appendAudit(state, `ART23_${stage}_SUBMITTED`, actor, {
    incidentId: inc.id,
    entityId: inc.entityId,
    stage,
  });
  return {
    ...inc,
    sla: evaluateCsirtSla(inc),
  };
}

function certifyCsirtIncidentClosure(state, incidentId, actor) {
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) throw makeError(404, 'INCIDENT_NOT_FOUND', `Incident ${incidentId} not found`);
  if (!canAccessMemberState(actor, inc.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  if (inc.status === 'CERTIFIED_CLOSED') {
    throw makeError(423, 'INCIDENT_LOCKED', 'Incident is already certified and closed');
  }
  assertNotFrozen(state, inc.memberState);

  if (inc.createdBy === actor.id) {
    throw makeError(403, 'SOD_VIOLATION', 'Dual-control SoD: incident creator cannot self-certify CSIRT closure');
  }
  if (!inc.earlyWarningAt || !inc.incidentNotificationAt || !inc.finalReportAt) {
    throw makeError(
      409,
      'CSIRT_STAGES_INCOMPLETE',
      'Cannot certify Art. 23 closure: 24h Early Warning, 72h Notification, and 30d Final Report are all required'
    );
  }
  if (inc.significance && inc.significance.recipientAdvisoryRequired && !inc.recipientAdvisoryAt) {
    throw makeError(
      409,
      'RECIPIENT_ADVISORY_MISSING',
      'Art. 23(1) Service Recipient Advisory must be issued before certifying closure of this significant incident'
    );
  }

  const sla = evaluateCsirtSla(inc);
  const entity = (state.entities || []).find((e) => e.id === inc.entityId);
  const cert = issueCertificate(state, 'NI2I1', {
    incidentId: inc.id,
    entityId: inc.entityId,
    lei: entity ? entity.lei : null,
    memberState: inc.memberState,
    csirtTarget: inc.csirtTarget,
    earlyWarningAt: inc.earlyWarningAt,
    incidentNotificationAt: inc.incidentNotificationAt,
    finalReportAt: inc.finalReportAt,
    slaBreached: sla.slaBreached,
    createdBy: inc.createdBy,
    closedBy: actor.id,
  });

  inc.status = 'CERTIFIED_CLOSED';
  inc.stage = 'CERTIFIED_CLOSED';
  inc.closedBy = actor.id;
  inc.closedAt = new Date().toISOString();
  inc.certificate = cert.certificate;
  inc.certificateKid = cert.kid;

  appendAudit(state, 'ART23_INCIDENT_CERTIFIED_CLOSED', actor, {
    incidentId: inc.id,
    entityId: inc.entityId,
    certificatePrefix: 'NI2I1',
    kid: cert.kid,
  });
  return { incident: { ...inc, sla }, certificate: cert };
}

// Art. 21(2)(d) Supply-Chain & Direct ICT Supplier Ledger
function registerSupplier(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', `Entity ${input.entityId} not found`);
  if (!canAccessMemberState(actor, entity.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, entity.memberState);

  const name = String(input.name || '').trim();
  if (!name) throw makeError(400, 'SUPPLIER_NAME_REQUIRED', 'Supplier name is required');

  const supplier = {
    id: generateId('sup'),
    entityId: entity.id,
    memberState: entity.memberState,
    name,
    serviceCategory: String(input.serviceCategory || 'CLOUD_HOSTING').trim().toUpperCase(),
    criticality: String(input.criticality || 'STANDARD').trim().toUpperCase(),
    country: String(input.country || 'DE').trim().toUpperCase(),
    hasSecuritySlaClause: Boolean(input.hasSecuritySlaClause),
    hasIncidentNotify24hClause: Boolean(input.hasIncidentNotify24hClause),
    iso27001OrSoc2Verified: Boolean(input.iso27001OrSoc2Verified),
    art22CoordinatedRiskFlag: Boolean(input.art22CoordinatedRiskFlag),
    reviewStatus: String(input.reviewStatus || 'PENDING').trim().toUpperCase(),
    lastReviewedAt: input.lastReviewedAt || null,
    attestationNotes: input.attestationNotes ? String(input.attestationNotes) : '',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  supplier.risk = scoreSupplierRisk(supplier);

  if (!Array.isArray(state.suppliers)) state.suppliers = [];
  state.suppliers.push(supplier);
  appendAudit(state, 'SUPPLIER_REGISTERED', actor, {
    supplierId: supplier.id,
    entityId: entity.id,
    criticality: supplier.criticality,
    riskTier: supplier.risk.riskTier,
  });
  return supplier;
}

function updateSupplierReview(state, supplierId, input, actor) {
  const sup = (state.suppliers || []).find((s) => s.id === supplierId);
  if (!sup) throw makeError(404, 'SUPPLIER_NOT_FOUND', `Supplier ${supplierId} not found`);
  if (actor && !canAccessMemberState(actor, sup.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, sup.memberState);

  if (input.hasSecuritySlaClause !== undefined) sup.hasSecuritySlaClause = Boolean(input.hasSecuritySlaClause);
  if (input.hasIncidentNotify24hClause !== undefined) sup.hasIncidentNotify24hClause = Boolean(input.hasIncidentNotify24hClause);
  if (input.iso27001OrSoc2Verified !== undefined) sup.iso27001OrSoc2Verified = Boolean(input.iso27001OrSoc2Verified);
  if (input.art22CoordinatedRiskFlag !== undefined) sup.art22CoordinatedRiskFlag = Boolean(input.art22CoordinatedRiskFlag);
  if (input.reviewStatus) sup.reviewStatus = String(input.reviewStatus).trim().toUpperCase();
  if (input.attestationNotes !== undefined) sup.attestationNotes = String(input.attestationNotes);
  sup.lastReviewedAt = new Date().toISOString();
  sup.risk = scoreSupplierRisk(sup);

  appendAudit(state, 'SUPPLIER_REVIEW_UPDATED', actor, {
    supplierId: sup.id,
    entityId: sup.entityId,
    reviewStatus: sup.reviewStatus,
    riskTier: sup.risk.riskTier,
  });
  return sup;
}

// Non-Waivable Statutory Guard (403) & Dual-Control Time-Boxed Waivers (NI2W1)
function requestWaiver(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', `Entity ${input.entityId} not found`);
  if (!canAccessMemberState(actor, entity.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, entity.memberState);

  const waiverType = String(input.waiverType || '').trim().toUpperCase();
  if (NON_WAIVABLE_PROHIBITIONS.has(waiverType)) {
    throw makeError(
      403,
      'NON_WAIVABLE_STATUTORY_PROHIBITION',
      `EU NIS2 statutory requirement "${waiverType}" is strictly non-waivable`
    );
  }
  if (!ALLOWED_WAIVER_TYPES.has(waiverType)) {
    throw makeError(400, 'INVALID_WAIVER_TYPE', `Unsupported waiverType "${waiverType}"`);
  }

  const durationDays = Math.min(90, Math.max(1, Number(input.durationDays || 30)));
  const expiresAt = new Date(Date.now() + durationDays * 86400 * 1000).toISOString();
  const waiver = {
    id: generateId('wav'),
    entityId: entity.id,
    memberState: entity.memberState,
    waiverType,
    justification: String(input.justification || 'Compensating control active during migration').trim(),
    compensatingControl: String(input.compensatingControl || 'Network air-gap + 24/7 SOC monitoring').trim(),
    durationDays,
    expiresAt,
    status: 'PENDING_APPROVAL',
    requestedBy: actor.id,
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  };

  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);
  appendAudit(state, 'WAIVER_REQUESTED', actor, {
    waiverId: waiver.id,
    entityId: entity.id,
    waiverType,
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver ${waiverId} not found`);
  if (!canAccessMemberState(actor, waiver.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  assertNotFrozen(state, waiver.memberState);

  if (waiver.status === 'APPROVED') {
    throw makeError(409, 'WAIVER_ALREADY_APPROVED', 'Waiver is already approved');
  }
  if (waiver.requestedBy === actor.id) {
    throw makeError(403, 'SOD_VIOLATION', 'Dual-control SoD: waiver requester cannot self-approve');
  }

  const cert = issueCertificate(state, 'NI2W1', {
    waiverId: waiver.id,
    entityId: waiver.entityId,
    memberState: waiver.memberState,
    waiverType: waiver.waiverType,
    expiresAt: waiver.expiresAt,
    requestedBy: waiver.requestedBy,
    approvedBy: actor.id,
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = actor.id;
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = cert.certificate;
  waiver.certificateKid = cert.kid;

  appendAudit(state, 'WAIVER_APPROVED', actor, {
    waiverId: waiver.id,
    entityId: waiver.entityId,
    certificatePrefix: 'NI2W1',
  });
  return { waiver, certificate: cert };
}

// Governance Freeze & 24h-Cooldown Posture Radar (NI2P1)
function setSupervisoryFreeze(state, input, actor) {
  const scope = String(input.scope || 'GLOBAL').trim().toUpperCase();
  if (scope !== 'GLOBAL') {
    const check = validateMemberState(scope);
    if (!check.valid) throw makeError(400, 'INVALID_FREEZE_SCOPE', check.error);
  }
  const active = Boolean(input.active);
  const reason = String(input.reason || 'NCA Supervisory Audit Hold').trim();
  if (!state.governance) state.governance = { freezes: [], lastRadarRunAt: null, radarHistory: [] };
  if (!Array.isArray(state.governance.freezes)) state.governance.freezes = [];

  const existing = state.governance.freezes.find((f) => f.scope === scope);
  if (existing) {
    existing.active = active;
    existing.reason = reason;
    existing.updatedAt = new Date().toISOString();
    existing.updatedBy = actor.id;
  } else {
    state.governance.freezes.push({
      id: generateId('frz'),
      scope,
      active,
      reason,
      updatedAt: new Date().toISOString(),
      updatedBy: actor.id,
    });
  }
  appendAudit(state, active ? 'SUPERVISORY_FREEZE_ENABLED' : 'SUPERVISORY_FREEZE_CLEARED', actor, { scope, reason });
  return state.governance.freezes.find((f) => f.scope === scope);
}

function evaluateEntityNis2Gate(state, entityId, nowIso = new Date().toISOString()) {
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', `Entity ${entityId} not found`);

  const freeze = getActiveFreezeForMemberState(state, entity.memberState);
  if (freeze) {
    return {
      entityId: entity.id,
      entityName: entity.name,
      lei: entity.lei,
      memberState: entity.memberState,
      classification: entity.classification,
      decision: 'FREEZE',
      httpStatus: 423,
      blockers: [`SUPERVISORY_FREEZE_ACTIVE:${freeze.scope}`],
      freeze,
    };
  }

  if (!entity.inScope) {
    return {
      entityId: entity.id,
      entityName: entity.name,
      lei: entity.lei,
      memberState: entity.memberState,
      classification: entity.classification,
      decision: 'PASS',
      httpStatus: 200,
      blockers: [],
      outOfScope: true,
    };
  }

  const blockers = [];
  if (!entity.art27RegistryFiled) {
    blockers.push('ART27_NATIONAL_REGISTRY_UNFILED');
  }

  const assessments = (state.assessments || []).filter((a) => a.entityId === entity.id);
  const verifiedAsm = assessments.find((a) => a.status === 'VERIFIED');
  if (!verifiedAsm) {
    blockers.push('ART21_VERIFIED_ASSESSMENT_MISSING');
  }

  const directors = (state.boardMembers || []).filter((d) => d.entityId === entity.id);
  const certifiedRes = (state.boardResolutions || []).find((r) => r.entityId === entity.id && r.status === 'CERTIFIED');
  const boardEval = evaluateBoardGovernance(directors, certifiedRes, nowIso);
  if (!boardEval.resolutionApproved) {
    blockers.push('ART20_BOARD_RESOLUTION_MISSING');
  }
  if (!boardEval.allTrained) {
    blockers.push('ART20_BOARD_TRAINING_EXPIRED');
  }

  const openIncidents = (state.incidents || []).filter((i) => i.entityId === entity.id && i.status !== 'CERTIFIED_CLOSED');
  for (const inc of openIncidents) {
    if (inc.significant) {
      const sla = evaluateCsirtSla(inc, nowIso);
      if (sla.earlyOverdue) blockers.push(`ART23_24H_EARLY_WARNING_OVERDUE:${inc.id}`);
      if (sla.notifOverdue) blockers.push(`ART23_72H_NOTIFICATION_OVERDUE:${inc.id}`);
      if (sla.finalOverdue) blockers.push(`ART23_30D_FINAL_REPORT_OVERDUE:${inc.id}`);
    }
  }

  const suppliers = (state.suppliers || []).filter((s) => s.entityId === entity.id);
  for (const sup of suppliers) {
    const risk = scoreSupplierRisk(sup);
    for (const b of risk.blockers) {
      blockers.push(`${b}:${sup.id}`);
    }
  }

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    entityId: entity.id,
    entityName: entity.name,
    lei: entity.lei,
    memberState: entity.memberState,
    classification: entity.classification,
    supervisionRegime: entity.supervisionRegime,
    doraLexSpecialis: entity.doraLexSpecialis,
    fineExposure: entity.fineExposure,
    decision,
    httpStatus: decision === 'PASS' ? 200 : 451,
    blockers,
    verifiedAssessmentId: verifiedAsm ? verifiedAsm.id : null,
    boardGovernance: {
      totalDirectors: boardEval.totalDirectors,
      expiredCount: boardEval.expiredCount,
      resolutionApproved: boardEval.resolutionApproved,
    },
    openSignificantIncidents: openIncidents.filter((i) => i.significant).length,
  };
}

function runPostureRadar(state, actor, options = {}) {
  if (!state.governance) state.governance = { freezes: [], lastRadarRunAt: null, radarHistory: [] };
  const nowMs = Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  if (
    !options.bypassCooldown &&
    state.governance.lastRadarRunAt &&
    nowMs - Date.parse(state.governance.lastRadarRunAt) < cooldownMs
  ) {
    throw makeError(
      429,
      'RADAR_COOLDOWN_ACTIVE',
      '24-hour posture radar cooldown active; retry after cooldown window'
    );
  }

  const gates = (state.entities || []).map((e) => evaluateEntityNis2Gate(state, e.id));
  const passCount = gates.filter((g) => g.decision === 'PASS').length;
  const blockedCount = gates.filter((g) => g.decision === 'BLOCKED').length;
  const freezeCount = gates.filter((g) => g.decision === 'FREEZE').length;
  const totalFineExposureCents = (state.entities || []).reduce(
    (acc, e) => acc + BigInt((e.fineExposure && e.fineExposure.maxFineEurCents) || '0'),
    0n
  );

  const cert = issueCertificate(state, 'NI2P1', {
    entitiesScanned: gates.length,
    passCount,
    blockedCount,
    freezeCount,
    totalFineExposureEurCents: totalFineExposureCents.toString(),
    executedBy: actor.id,
  });

  const snapshot = {
    id: generateId('rad'),
    runAt: new Date(nowMs).toISOString(),
    executedBy: actor.id,
    entitiesScanned: gates.length,
    passCount,
    blockedCount,
    freezeCount,
    totalFineExposureEurCents: totalFineExposureCents.toString(),
    certificate: cert.certificate,
    kid: cert.kid,
  };

  state.governance.lastRadarRunAt = snapshot.runAt;
  if (!Array.isArray(state.governance.radarHistory)) state.governance.radarHistory = [];
  state.governance.radarHistory.push(snapshot);

  appendAudit(state, 'POSTURE_RADAR_EXECUTED', actor, {
    radarId: snapshot.id,
    passCount,
    blockedCount,
    certificatePrefix: 'NI2P1',
  });
  return { snapshot, certificate: cert, gates };
}

// External Partner Portal (NI2X1): CSIRT_NCA, DIRECT_SUPPLIER, BOARD_DIRECTOR
function createPortalInvite(state, input, actor) {
  const partnerRole = String(input.partnerRole || 'DIRECT_SUPPLIER').trim().toUpperCase();
  if (!['CSIRT_NCA', 'DIRECT_SUPPLIER', 'BOARD_DIRECTOR'].includes(partnerRole)) {
    throw makeError(400, 'INVALID_PARTNER_ROLE', 'partnerRole must be CSIRT_NCA, DIRECT_SUPPLIER, or BOARD_DIRECTOR');
  }
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', `Entity ${input.entityId} not found`);
  if (!canAccessMemberState(actor, entity.memberState)) {
    throw makeError(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-member-state access forbidden');
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) throw makeError(400, 'WEAK_PORTAL_PIN', 'Portal PIN must be at least 6 characters');

  const invite = {
    id: generateId('inv'),
    entityId: entity.id,
    memberState: entity.memberState,
    supplierId: input.supplierId || null,
    directorId: input.directorId || null,
    partnerRole,
    partnerName: String(input.partnerName || 'External NIS2 Partner').trim(),
    partnerEmail: String(input.partnerEmail || '').trim().toLowerCase(),
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    entityId: entity.id,
    partnerRole,
  });
  return {
    id: invite.id,
    entityId: invite.entityId,
    memberState: invite.memberState,
    partnerRole: invite.partnerRole,
    partnerName: invite.partnerName,
    status: invite.status,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw makeError(401, 'PORTAL_INVITE_INVALID', 'Portal invite invalid or revoked');
  }
  if (!verifyPin(pin, invite.pinHash)) {
    throw makeError(401, 'INVALID_PORTAL_PIN', 'Invalid PIN');
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    entityId: invite.entityId,
    memberState: invite.memberState,
    supplierId: invite.supplierId,
    directorId: invite.directorId,
    partnerRole: invite.partnerRole,
    partnerName: invite.partnerName,
  });
  appendAudit(
    state,
    'PORTAL_SESSION_ISSUED',
    { id: `portal:${invite.id}`, role: invite.partnerRole, memberStateScope: invite.memberState },
    { inviteId: invite.id, jti: issued.jti }
  );
  return {
    token: issued.token,
    jti: issued.jti,
    partnerRole: invite.partnerRole,
    partnerName: invite.partnerName,
    entityId: invite.entityId,
    memberState: invite.memberState,
  };
}

function revokePortalTokenOrInvite(state, input, actor) {
  if (input.jti) {
    if (!state.security.revokedPortalJtis.includes(input.jti)) {
      state.security.revokedPortalJtis.push(input.jti);
    }
  }
  if (input.inviteId) {
    const invite = (state.portalInvites || []).find((i) => i.id === input.inviteId);
    if (invite) invite.status = 'REVOKED';
  }
  appendAudit(state, 'PORTAL_ACCESS_REVOKED', actor, {
    jti: input.jti || null,
    inviteId: input.inviteId || null,
  });
  return { revoked: true, jti: input.jti || null, inviteId: input.inviteId || null };
}

// Zero-Leakage External Portal Workspace Projection (strictly strips internal notes, fine exposure, unrelated entities)
function getPortalWorkspace(state, portalPayload) {
  const entity = (state.entities || []).find((e) => e.id === portalPayload.entityId);
  if (!entity) throw makeError(404, 'ENTITY_NOT_FOUND', 'Scoped entity not found');

  const baseEntity = {
    id: entity.id,
    name: entity.name,
    lei: entity.lei,
    memberState: entity.memberState,
    sector: entity.sector,
    subsector: entity.subsector,
    classification: entity.classification,
    art27RegistryFiled: entity.art27RegistryFiled,
    art27RegistryRef: entity.art27RegistryRef,
  };

  if (portalPayload.partnerRole === 'DIRECT_SUPPLIER') {
    const suppliers = (state.suppliers || [])
      .filter((s) => s.entityId === entity.id && (!portalPayload.supplierId || s.id === portalPayload.supplierId))
      .map((s) => ({
        id: s.id,
        name: s.name,
        serviceCategory: s.serviceCategory,
        criticality: s.criticality,
        hasSecuritySlaClause: s.hasSecuritySlaClause,
        hasIncidentNotify24hClause: s.hasIncidentNotify24hClause,
        iso27001OrSoc2Verified: s.iso27001OrSoc2Verified,
        reviewStatus: s.reviewStatus,
        lastReviewedAt: s.lastReviewedAt,
      }));
    return {
      partnerRole: 'DIRECT_SUPPLIER',
      partnerName: portalPayload.partnerName,
      entity: baseEntity,
      suppliers,
    };
  }

  if (portalPayload.partnerRole === 'BOARD_DIRECTOR') {
    const directors = (state.boardMembers || [])
      .filter((d) => d.entityId === entity.id && (!portalPayload.directorId || d.id === portalPayload.directorId))
      .map((d) => ({
        id: d.id,
        fullName: d.fullName,
        title: d.title,
        lastTrainingCompletedAt: d.lastTrainingCompletedAt,
        trainingCourseRef: d.trainingCourseRef,
        liabilityAcknowledged: d.liabilityAcknowledged,
      }));
    const resolutions = (state.boardResolutions || [])
      .filter((r) => r.entityId === entity.id)
      .map((r) => ({
        id: r.id,
        resolutionRef: r.resolutionRef,
        summary: r.summary,
        status: r.status,
        certifiedAt: r.certifiedAt,
      }));
    return {
      partnerRole: 'BOARD_DIRECTOR',
      partnerName: portalPayload.partnerName,
      entity: baseEntity,
      directors,
      resolutions,
    };
  }

  // CSIRT_NCA view: scoped entity Art. 23 incidents + Art. 21 posture summary (zero internal notes/vault ciphertexts)
  const incidents = (state.incidents || [])
    .filter((i) => i.entityId === entity.id)
    .map((i) => ({
      id: i.id,
      title: i.title,
      vector: i.vector,
      csirtTarget: i.csirtTarget,
      significant: i.significant,
      status: i.status,
      stage: i.stage,
      awareAt: i.awareAt,
      earlyWarningAt: i.earlyWarningAt,
      incidentNotificationAt: i.incidentNotificationAt,
      finalReportAt: i.finalReportAt,
      sla: evaluateCsirtSla(i),
    }));
  const gate = evaluateEntityNis2Gate(state, entity.id);
  return {
    partnerRole: 'CSIRT_NCA',
    partnerName: portalPayload.partnerName,
    entity: baseEntity,
    gateDecision: gate.decision,
    blockers: gate.blockers,
    incidents,
  };
}

function getOverview(state, actor) {
  const entities = (state.entities || []).filter((e) => canAccessMemberState(actor, e.memberState));
  const entityIds = new Set(entities.map((e) => e.id));
  const gates = entities.map((e) => evaluateEntityNis2Gate(state, e.id));
  const assessments = (state.assessments || []).filter((a) => entityIds.has(a.entityId));
  const incidents = (state.incidents || []).filter((i) => entityIds.has(i.entityId));
  const suppliers = (state.suppliers || []).filter((s) => entityIds.has(s.entityId));
  const directors = (state.boardMembers || []).filter((d) => entityIds.has(d.entityId));
  const journalEntries = (state.journalEntries || []).filter((j) => entityIds.has(j.entityId));

  const essentialCount = entities.filter((e) => e.classification === 'ESSENTIAL').length;
  const importantCount = entities.filter((e) => e.classification === 'IMPORTANT').length;
  const passCount = gates.filter((g) => g.decision === 'PASS').length;
  const blockedCount = gates.filter((g) => g.decision === 'BLOCKED').length;
  const freezeCount = gates.filter((g) => g.decision === 'FREEZE').length;

  const totalFineExposureCents = entities.reduce(
    (acc, e) => acc + BigInt((e.fineExposure && e.fineExposure.maxFineEurCents) || '0'),
    0n
  );
  const totalReserveCents = journalEntries.reduce((acc, j) => acc + BigInt(j.totalDebitEurCents || '0'), 0n);

  const openSignificantIncidents = incidents.filter((i) => i.significant && i.status !== 'CERTIFIED_CLOSED');
  const overdueIncidents = openSignificantIncidents.filter((i) => evaluateCsirtSla(i).slaBreached);

  const boardSummary = evaluateBoardGovernance(directors, null);
  const activeFreezes = ((state.governance && state.governance.freezes) || []).filter(
    (f) => f.active && (f.scope === 'GLOBAL' || canAccessMemberState(actor, f.scope))
  );

  return {
    scope: actor.memberStateScope || 'ALL',
    kpis: {
      totalEntities: entities.length,
      essentialCount,
      importantCount,
      passCount,
      blockedCount,
      freezeCount,
      verifiedAssessments: assessments.filter((a) => a.status === 'VERIFIED').length,
      openSignificantIncidents: openSignificantIncidents.length,
      overdueCsirtSlas: overdueIncidents.length,
      totalSuppliers: suppliers.length,
      criticalSuppliers: suppliers.filter((s) => s.criticality === 'CRITICAL').length,
      totalDirectors: boardSummary.totalDirectors,
      expiredDirectorTrainings: boardSummary.expiredCount,
      totalFineExposureEurCents: totalFineExposureCents.toString(),
      totalReserveEurCents: totalReserveCents.toString(),
      journalEntriesBalanced: journalEntries.every((j) => j.balanced),
    },
    activeFreezes,
    lastRadarRunAt: (state.governance && state.governance.lastRadarRunAt) || null,
    gates,
  };
}

function getPublicPosture(state) {
  const entities = state.entities || [];
  const gates = entities.map((e) => evaluateEntityNis2Gate(state, e.id));
  return {
    product: 'NIS2Forge',
    directive: 'Directive (EU) 2022/2555 (EU NIS2)',
    totalEntities: entities.length,
    essentialEntities: entities.filter((e) => e.classification === 'ESSENTIAL').length,
    importantEntities: entities.filter((e) => e.classification === 'IMPORTANT').length,
    compliantCount: gates.filter((g) => g.decision === 'PASS').length,
    blockedCount: gates.filter((g) => g.decision === 'BLOCKED').length,
    frozenCount: gates.filter((g) => g.decision === 'FREEZE').length,
    sectorsSupported: Object.keys(NIS2_SECTORS).length,
    art21MeasuresCount: ART21_MEASURES.length,
    lastRadarRunAt: (state.governance && state.governance.lastRadarRunAt) || null,
  };
}

module.exports = {
  makeError,
  getActiveFreezeForMemberState,
  registerEntity,
  submitArt27Registry,
  createArt21Assessment,
  updateArt21Assessment,
  verifyArt21Assessment,
  registerBoardMember,
  recordBoardTraining,
  createBoardResolution,
  certifyBoardResolution,
  createCsirtIncident,
  advanceCsirtIncidentStage,
  certifyCsirtIncidentClosure,
  registerSupplier,
  updateSupplierReview,
  requestWaiver,
  approveWaiver,
  setSupervisoryFreeze,
  evaluateEntityNis2Gate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalTokenOrInvite,
  getPortalWorkspace,
  getOverview,
  getPublicPosture,
};
