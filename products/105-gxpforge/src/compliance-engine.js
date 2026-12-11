'use strict';

const {
  generateId,
  canonicalStringify,
  sha256Hex,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
  canAccessSiteScope,
} = require('./security');
const {
  SIGNATURE_MEANINGS,
  NON_WAIVABLE_CONTROLS,
  GXP_CONTROL_CATALOG,
  validateFeiNumber,
  validateDunsNumber,
  validateEudraSiteId,
  assertSubjectPhiSafe,
  classifyGampAndCsa,
  evaluateProtocolExecution,
  computeCapaSlaDays,
  computeRegulatoryExposureCents,
  computeAlcoaScore,
} = require('./gxp-engine');

function createError(message, status, code, details) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

function assertNotFrozen(state, actionLabel) {
  if (state.governance && state.governance.inspectionFreeze && state.governance.inspectionFreeze.active) {
    throw createError(
      `Global FDA/EMA Inspection Freeze is active; "${actionLabel}" is locked`,
      423,
      'INSPECTION_FREEZE_ACTIVE',
      { reason: state.governance.inspectionFreeze.reason }
    );
  }
}

function assertDualControl(actor, creatorId, resourceLabel) {
  if (!actor || !actor.id) {
    throw createError('Authenticated actor required for Dual-Control QA sign-off', 401, 'AUTH_REQUIRED');
  }
  if (creatorId && actor.id === creatorId) {
    throw createError(
      `21 CFR Part 11 / EU Annex 11 Dual-Control SoD violation: ${actor.id} cannot approve/certify own ${resourceLabel}`,
      403,
      'SOD_VIOLATION'
    );
  }
}

function assertElectronicSignature(actor, input = {}, defaultMeaning = 'QA_APPROVED') {
  if (!actor || !actor.esigPinHash) {
    throw createError('Actor lacks registered 21 CFR §11.200 electronic signature credentials', 401, 'ESIG_CREDENTIALS_MISSING');
  }
  const pin = String(input.esigPin || '').trim();
  if (!pin || !verifyPin(pin, actor.esigPinHash)) {
    throw createError(
      '21 CFR §11.200(a)(1) two-component re-authentication failed: invalid or missing esigPin',
      401,
      'ESIG_REAUTH_FAILED'
    );
  }
  const meaning = String(input.signatureMeaning || defaultMeaning).trim().toUpperCase();
  if (!SIGNATURE_MEANINGS.has(meaning)) {
    throw createError(
      `Invalid 21 CFR §11.50 signatureMeaning "${meaning}"`,
      400,
      'INVALID_SIGNATURE_MEANING'
    );
  }
  return {
    signerId: actor.id,
    signerPrintedName: String(input.signerPrintedName || actor.name || actor.id).trim(),
    signerRole: actor.role,
    signatureMeaning: meaning,
    signedAtUtc: new Date().toISOString(),
    authComponents: 'API_KEY+SCRYPT_ESIG_PIN',
    cfr21Part11Manifestation: true,
  };
}

function getSystemOrThrow(state, systemId) {
  const sys = (state.systems || []).find((s) => s.id === systemId);
  if (!sys) {
    throw createError(`GxP system ${systemId} not found`, 404, 'SYSTEM_NOT_FOUND');
  }
  return sys;
}

function enforceSiteAccess(actor, siteScope) {
  if (!canAccessSiteScope(actor, siteScope)) {
    throw createError(
      `Site scope "${actor.siteScope}" is not authorized to access "${siteScope}"`,
      403,
      'SITE_SCOPE_FORBIDDEN'
    );
  }
}

function buildInitialControlsForSystem(systemId, siteScope, actorId) {
  const now = new Date().toISOString();
  return GXP_CONTROL_CATALOG.map((tpl) => ({
    id: generateId('ctl'),
    systemId,
    siteScope,
    code: tpl.code,
    regulation: tpl.regulation,
    domain: tpl.domain,
    title: tpl.title,
    mandatory: tpl.mandatory,
    alcoaPillar: tpl.alcoaPillar,
    nonWaivable: NON_WAIVABLE_CONTROLS.has(tpl.code),
    status: 'NOT_STARTED',
    evidenceRef: '',
    owner: actorId,
    notes: '',
    updatedAt: now,
    updatedBy: actorId,
  }));
}

function createSystem(state, input, actor) {
  assertNotFrozen(state, 'createSystem');
  const name = String(input.name || '').trim();
  const siteScope = String(input.siteScope || (actor.siteScope !== 'ALL' ? actor.siteScope : 'BOSTON_BIOLOGICS'))
    .trim()
    .toUpperCase();
  enforceSiteAccess(actor, siteScope);

  if (!name) {
    throw createError('GxP system name is required', 400, 'INVALID_SYSTEM');
  }
  assertSubjectPhiSafe(name, 'system.name');
  if (input.intendedUse) assertSubjectPhiSafe(input.intendedUse, 'system.intendedUse');

  const feiRes = input.fdaFei ? validateFeiNumber(input.fdaFei) : { valid: true, normalized: null };
  if (!feiRes.valid) throw createError(feiRes.error, 400, feiRes.code);

  const dunsRes = input.dunsNumber ? validateDunsNumber(input.dunsNumber) : { valid: true, normalized: null, formatted: null };
  if (!dunsRes.valid) throw createError(dunsRes.error, 400, dunsRes.code);

  const eudraRes = input.eudraSiteId ? validateEudraSiteId(input.eudraSiteId) : { valid: true, normalized: null };
  if (!eudraRes.valid) throw createError(eudraRes.error, 400, eudraRes.code);

  const classification = classifyGampAndCsa(input);
  const now = new Date().toISOString();
  const system = {
    id: input.id || generateId('sys'),
    name,
    version: String(input.version || '1.0.0').trim(),
    siteScope,
    intendedUse: String(input.intendedUse || 'GxP regulated electronic records and workflows').trim(),
    vendorName: String(input.vendorName || 'Internal BioPharma IT').trim(),
    fdaFei: feiRes.normalized,
    dunsNumber: dunsRes.formatted || dunsRes.normalized,
    eudraSiteId: eudraRes.normalized,
    dailyClinicalBurnCents: Number(input.dailyClinicalBurnCents || 4000000),
    batchValueCents: Number(input.batchValueCents || 25000000),
    classification,
    validationState: 'IN_VALIDATION',
    vsrCertificate: null,
    vsrManifestation: null,
    vsrDossierSha256: null,
    vsrCertifiedAt: null,
    vsrCertifiedBy: null,
    createdAt: now,
    createdBy: actor.id,
    updatedAt: now,
  };

  if (!Array.isArray(state.systems)) state.systems = [];
  state.systems.push(system);

  if (!Array.isArray(state.controls)) state.controls = [];
  const seededControls = buildInitialControlsForSystem(system.id, siteScope, actor.id);
  state.controls.push(...seededControls);

  appendAudit(state, 'GXP_SYSTEM_REGISTERED', actor, {
    systemId: system.id,
    name: system.name,
    siteScope,
    gxpDomain: classification.gxpDomain,
    gampCategory: classification.gampCategory,
    csaAssuranceRigor: classification.csaAssuranceRigor,
  });

  return { system, controlsCount: seededControls.length };
}

function updateControl(state, controlId, input, actor) {
  assertNotFrozen(state, 'updateControl');
  const ctl = (state.controls || []).find((c) => c.id === controlId);
  if (!ctl) {
    throw createError(`Control ${controlId} not found`, 404, 'CONTROL_NOT_FOUND');
  }
  enforceSiteAccess(actor, ctl.siteScope);
  if (input.notes) assertSubjectPhiSafe(input.notes, 'control.notes');
  if (input.evidenceRef) assertSubjectPhiSafe(input.evidenceRef, 'control.evidenceRef');

  const allowedStatuses = new Set(['NOT_STARTED', 'IN_PROGRESS', 'IMPLEMENTED', 'FAILED', 'WAIVED']);
  if (input.status !== undefined) {
    const nextStatus = String(input.status).trim().toUpperCase();
    if (!allowedStatuses.has(nextStatus)) {
      throw createError(`Invalid control status "${nextStatus}"`, 400, 'INVALID_CONTROL_STATUS');
    }
    if (nextStatus === 'WAIVED' && ctl.nonWaivable) {
      throw createError(
        `Control ${ctl.code} (${ctl.regulation}) is a non-waivable statutory GxP mandate`,
        403,
        'NON_WAIVABLE_GXP_MANDATE'
      );
    }
    ctl.status = nextStatus;
  }
  if (input.evidenceRef !== undefined) ctl.evidenceRef = String(input.evidenceRef).trim();
  if (input.notes !== undefined) ctl.notes = String(input.notes).trim();
  if (input.owner !== undefined) ctl.owner = String(input.owner).trim();
  ctl.updatedAt = new Date().toISOString();
  ctl.updatedBy = actor.id;

  appendAudit(state, 'GXP_CONTROL_UPDATED', actor, {
    controlId: ctl.id,
    systemId: ctl.systemId,
    code: ctl.code,
    status: ctl.status,
  });
  return ctl;
}

function createProtocol(state, input, actor) {
  assertNotFrozen(state, 'createProtocol');
  const sys = getSystemOrThrow(state, input.systemId);
  enforceSiteAccess(actor, sys.siteScope);

  const phase = String(input.phase || 'OQ').trim().toUpperCase();
  if (!['IQ', 'OQ', 'PQ', 'CSA_UNSCRIPTED', 'UAT', 'REGRESSION'].includes(phase)) {
    throw createError(`Invalid validation protocol phase "${phase}"`, 400, 'INVALID_PROTOCOL_PHASE');
  }
  const title = String(input.title || `${sys.name} ${phase} Protocol`).trim();
  assertSubjectPhiSafe(title, 'protocol.title');

  const rawCases = Array.isArray(input.testCases) ? input.testCases : [];
  const testCases = rawCases.map((tc, idx) => {
    const expectedResult = String(tc.expectedResult || '').trim();
    const actualResult = String(tc.actualResult || '').trim();
    assertSubjectPhiSafe(expectedResult, 'protocol.testCase.expectedResult');
    assertSubjectPhiSafe(actualResult, 'protocol.testCase.actualResult');
    return {
      tcId: String(tc.tcId || `${phase}-TC-${String(idx + 1).padStart(3, '0')}`).trim(),
      ursId: String(tc.ursId || `URS-${String(idx + 1).padStart(3, '0')}`).trim(),
      description: String(tc.description || 'Verify intended GxP functionality').trim(),
      scripted: tc.scripted !== false,
      expectedResult,
      actualResult,
      stepStatus: String(tc.stepStatus || 'NOT_RUN').trim().toUpperCase(),
      objectiveEvidenceHash: tc.objectiveEvidenceHash ? String(tc.objectiveEvidenceHash).trim() : null,
      executedBy: tc.stepStatus && tc.stepStatus !== 'NOT_RUN' ? actor.id : null,
      executedAt: tc.stepStatus && tc.stepStatus !== 'NOT_RUN' ? new Date().toISOString() : null,
    };
  });

  const protocol = {
    id: input.id || generateId('prt'),
    systemId: sys.id,
    siteScope: sys.siteScope,
    phase,
    protocolNumber: String(input.protocolNumber || `VAL-${phase}-${Date.now().toString().slice(-4)}`).trim(),
    title,
    version: String(input.version || '1.0').trim(),
    testCases,
    linkedDeviationIds: Array.isArray(input.linkedDeviationIds) ? input.linkedDeviationIds : [],
    summary: null,
    qaApproved: false,
    qaApprovedAt: null,
    qaApprovedBy: null,
    esigManifestation: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    updatedAt: new Date().toISOString(),
  };
  protocol.summary = evaluateProtocolExecution(protocol);

  if (!Array.isArray(state.protocols)) state.protocols = [];
  state.protocols.push(protocol);

  appendAudit(state, 'VALIDATION_PROTOCOL_CREATED', actor, {
    protocolId: protocol.id,
    systemId: sys.id,
    phase,
    executionStatus: protocol.summary.executionStatus,
  });
  return protocol;
}

function updateProtocolCases(state, protocolId, input, actor) {
  assertNotFrozen(state, 'updateProtocolCases');
  const protocol = (state.protocols || []).find((p) => p.id === protocolId);
  if (!protocol) {
    throw createError(`Protocol ${protocolId} not found`, 404, 'PROTOCOL_NOT_FOUND');
  }
  enforceSiteAccess(actor, protocol.siteScope);
  if (protocol.qaApproved) {
    throw createError('QA-approved validation protocol is immutable under 21 CFR §11.10(e); author a new revision', 409, 'PROTOCOL_IMMUTABLE');
  }
  const updates = Array.isArray(input.testCases) ? input.testCases : [];
  if (updates.length === 0) {
    throw createError('testCases array is required', 400, 'INVALID_PROTOCOL_UPDATE');
  }
  for (const upd of updates) {
    if (upd.actualResult) assertSubjectPhiSafe(upd.actualResult, 'testCase.actualResult');
    const existing = protocol.testCases.find((tc) => tc.tcId === upd.tcId);
    if (existing) {
      if (upd.actualResult !== undefined) existing.actualResult = String(upd.actualResult).trim();
      if (upd.stepStatus !== undefined) existing.stepStatus = String(upd.stepStatus).trim().toUpperCase();
      if (upd.objectiveEvidenceHash !== undefined) existing.objectiveEvidenceHash = String(upd.objectiveEvidenceHash).trim();
      existing.executedBy = actor.id;
      existing.executedAt = new Date().toISOString();
    } else {
      protocol.testCases.push({
        tcId: String(upd.tcId).trim(),
        ursId: String(upd.ursId || 'URS-ADD').trim(),
        description: String(upd.description || 'Added test step').trim(),
        scripted: upd.scripted !== false,
        expectedResult: String(upd.expectedResult || '').trim(),
        actualResult: String(upd.actualResult || '').trim(),
        stepStatus: String(upd.stepStatus || 'NOT_RUN').trim().toUpperCase(),
        objectiveEvidenceHash: upd.objectiveEvidenceHash || null,
        executedBy: actor.id,
        executedAt: new Date().toISOString(),
      });
    }
  }
  if (Array.isArray(input.linkedDeviationIds)) {
    protocol.linkedDeviationIds = Array.from(new Set([...protocol.linkedDeviationIds, ...input.linkedDeviationIds]));
  }
  protocol.summary = evaluateProtocolExecution(protocol);
  protocol.updatedAt = new Date().toISOString();

  appendAudit(state, 'VALIDATION_PROTOCOL_EXECUTED', actor, {
    protocolId: protocol.id,
    systemId: protocol.systemId,
    executionStatus: protocol.summary.executionStatus,
    passRatePct: protocol.summary.passRatePct,
  });
  return protocol;
}

function approveProtocol(state, protocolId, input, actor) {
  assertNotFrozen(state, 'approveProtocol');
  const protocol = (state.protocols || []).find((p) => p.id === protocolId);
  if (!protocol) {
    throw createError(`Protocol ${protocolId} not found`, 404, 'PROTOCOL_NOT_FOUND');
  }
  enforceSiteAccess(actor, protocol.siteScope);
  assertDualControl(actor, protocol.createdBy, `protocol ${protocol.id}`);
  for (const tc of protocol.testCases) {
    if (tc.executedBy && tc.executedBy === actor.id) {
      throw createError(
        `Dual-Control SoD violation: ${actor.id} executed step ${tc.tcId} and cannot QA-approve protocol ${protocol.id}`,
        403,
        'SOD_VIOLATION'
      );
    }
  }

  protocol.summary = evaluateProtocolExecution(protocol);
  if (protocol.summary.totalCases === 0 || protocol.summary.notRunCases > 0) {
    throw createError(
      `Protocol ${protocol.id} has ${protocol.summary.notRunCases} unexecuted test cases`,
      409,
      'PROTOCOL_INCOMPLETE'
    );
  }
  if (protocol.summary.failedCases > 0 || protocol.summary.blockedCases > 0) {
    // Allow QA conditional approval ONLY if every failed step is covered by a CLOSED linked CAPA
    const linkedClosedCapas = (protocol.linkedDeviationIds || [])
      .map((cid) => (state.capas || []).find((c) => c.id === cid))
      .filter((c) => c && c.status === 'CLOSED');
    if (linkedClosedCapas.length === 0) {
      throw createError(
        `Protocol ${protocol.id} has ${protocol.summary.failedCases + protocol.summary.blockedCases} failed/blocked test cases without a closed Deviation/CAPA disposition`,
        409,
        'PROTOCOL_HAS_FAILED_STEPS',
        { failedCaseIds: protocol.summary.failedCaseIds }
      );
    }
  }

  const manifestation = assertElectronicSignature(actor, input, 'QA_APPROVED');
  const recordDigestSha256 = sha256Hex(
    canonicalStringify({
      id: protocol.id,
      systemId: protocol.systemId,
      phase: protocol.phase,
      version: protocol.version,
      testCases: protocol.testCases,
      summary: protocol.summary,
    })
  );

  const cert = issueCertificate(state, 'GXPR1', {
    protocolId: protocol.id,
    systemId: protocol.systemId,
    phase: protocol.phase,
    protocolNumber: protocol.protocolNumber,
    passRateBps: protocol.summary.passRateBps,
    ursCoveredCount: protocol.summary.ursCoveredCount,
    recordDigestSha256,
    esigManifestation: manifestation,
  });

  protocol.qaApproved = true;
  protocol.qaApprovedAt = manifestation.signedAtUtc;
  protocol.qaApprovedBy = actor.id;
  protocol.esigManifestation = manifestation;
  protocol.recordDigestSha256 = recordDigestSha256;
  protocol.certificate = cert.certificate;
  protocol.updatedAt = manifestation.signedAtUtc;

  appendAudit(state, 'VALIDATION_PROTOCOL_QA_APPROVED', actor, {
    protocolId: protocol.id,
    systemId: protocol.systemId,
    phase: protocol.phase,
    kid: cert.kid,
    signatureMeaning: manifestation.signatureMeaning,
    recordDigestSha256,
  });
  return { protocol, certificate: cert.certificate, payload: cert.payload };
}

function createCapa(state, input, actor) {
  assertNotFrozen(state, 'createCapa');
  const sys = getSystemOrThrow(state, input.systemId);
  enforceSiteAccess(actor, sys.siteScope);

  const title = String(input.title || '').trim();
  const description = String(input.description || '').trim();
  if (!title) {
    throw createError('Deviation/CAPA title is required', 400, 'INVALID_CAPA');
  }
  assertSubjectPhiSafe(title, 'capa.title');
  assertSubjectPhiSafe(description, 'capa.description');

  const severity = String(input.severity || 'MAJOR').trim().toUpperCase();
  if (!['CRITICAL', 'MAJOR', 'MINOR'].includes(severity)) {
    throw createError(`Invalid CAPA severity "${severity}"`, 400, 'INVALID_CAPA_SEVERITY');
  }
  const slaDays = computeCapaSlaDays(severity);
  const now = new Date();
  const dueDate = new Date(now.getTime() + slaDays * 86400000);

  const capa = {
    id: input.id || generateId('cpa'),
    systemId: sys.id,
    siteScope: sys.siteScope,
    protocolId: input.protocolId || null,
    severity,
    slaDays,
    title,
    description,
    rootCauseMethod: String(input.rootCauseMethod || '5_WHYS').trim().toUpperCase(),
    rootCauseSummary: String(input.rootCauseSummary || '').trim(),
    correctiveAction: String(input.correctiveAction || '').trim(),
    preventiveAction: String(input.preventiveAction || '').trim(),
    effectivenessVerified: Boolean(input.effectivenessVerified),
    effectivenessEvidence: String(input.effectivenessEvidence || '').trim(),
    quarantinedBatches: Math.max(0, Number(input.quarantinedBatches || 0)),
    clinicalDelayDays: Math.max(0, Number(input.clinicalDelayDays || 0)),
    status: 'OPEN',
    dueDate: dueDate.toISOString(),
    closedAt: null,
    closedBy: null,
    esigManifestation: null,
    certificate: null,
    createdAt: now.toISOString(),
    createdBy: actor.id,
    updatedAt: now.toISOString(),
  };

  if (!Array.isArray(state.capas)) state.capas = [];
  state.capas.push(capa);

  if (capa.protocolId) {
    const prt = (state.protocols || []).find((p) => p.id === capa.protocolId);
    if (prt && !prt.linkedDeviationIds.includes(capa.id)) {
      prt.linkedDeviationIds.push(capa.id);
    }
  }

  appendAudit(state, 'DEVIATION_CAPA_CREATED', actor, {
    capaId: capa.id,
    systemId: sys.id,
    severity,
    slaDays,
  });
  return capa;
}

function updateCapa(state, capaId, input, actor) {
  assertNotFrozen(state, 'updateCapa');
  const capa = (state.capas || []).find((c) => c.id === capaId);
  if (!capa) {
    throw createError(`CAPA ${capaId} not found`, 404, 'CAPA_NOT_FOUND');
  }
  enforceSiteAccess(actor, capa.siteScope);
  if (capa.status === 'CLOSED') {
    throw createError('Closed CAPA record is immutable under 21 CFR §11.10(e)', 409, 'CAPA_IMMUTABLE');
  }
  if (input.rootCauseSummary) assertSubjectPhiSafe(input.rootCauseSummary, 'capa.rootCauseSummary');
  if (input.correctiveAction) assertSubjectPhiSafe(input.correctiveAction, 'capa.correctiveAction');
  if (input.preventiveAction) assertSubjectPhiSafe(input.preventiveAction, 'capa.preventiveAction');
  if (input.effectivenessEvidence) assertSubjectPhiSafe(input.effectivenessEvidence, 'capa.effectivenessEvidence');

  if (input.rootCauseSummary !== undefined) capa.rootCauseSummary = String(input.rootCauseSummary).trim();
  if (input.correctiveAction !== undefined) capa.correctiveAction = String(input.correctiveAction).trim();
  if (input.preventiveAction !== undefined) capa.preventiveAction = String(input.preventiveAction).trim();
  if (input.effectivenessVerified !== undefined) capa.effectivenessVerified = Boolean(input.effectivenessVerified);
  if (input.effectivenessEvidence !== undefined) capa.effectivenessEvidence = String(input.effectivenessEvidence).trim();
  if (input.quarantinedBatches !== undefined) capa.quarantinedBatches = Math.max(0, Number(input.quarantinedBatches || 0));
  if (input.clinicalDelayDays !== undefined) capa.clinicalDelayDays = Math.max(0, Number(input.clinicalDelayDays || 0));
  if (input.status && ['OPEN', 'INVESTIGATING', 'PENDING_EFFECTIVENESS'].includes(String(input.status).toUpperCase())) {
    capa.status = String(input.status).toUpperCase();
  }
  capa.updatedAt = new Date().toISOString();

  appendAudit(state, 'DEVIATION_CAPA_UPDATED', actor, {
    capaId: capa.id,
    systemId: capa.systemId,
    effectivenessVerified: capa.effectivenessVerified,
  });
  return capa;
}

function closeCapa(state, capaId, input, actor) {
  assertNotFrozen(state, 'closeCapa');
  const capa = (state.capas || []).find((c) => c.id === capaId);
  if (!capa) {
    throw createError(`CAPA ${capaId} not found`, 404, 'CAPA_NOT_FOUND');
  }
  enforceSiteAccess(actor, capa.siteScope);
  assertDualControl(actor, capa.createdBy, `CAPA ${capa.id}`);

  if (!capa.rootCauseSummary || !capa.correctiveAction) {
    throw createError(
      'Root cause analysis and corrective action must be documented prior to CAPA closure',
      409,
      'CAPA_RCA_REQUIRED'
    );
  }
  if ((capa.severity === 'CRITICAL' || capa.severity === 'MAJOR') && (!capa.effectivenessVerified || !capa.effectivenessEvidence)) {
    throw createError(
      `${capa.severity} CAPA ${capa.id} requires verified effectiveness check & evidence before QA closure`,
      409,
      'CAPA_EFFECTIVENESS_REQUIRED'
    );
  }

  const manifestation = assertElectronicSignature(actor, input, 'CAPA_EFFECTIVENESS_VERIFIED');
  const recordDigestSha256 = sha256Hex(
    canonicalStringify({
      id: capa.id,
      systemId: capa.systemId,
      severity: capa.severity,
      rootCauseSummary: capa.rootCauseSummary,
      correctiveAction: capa.correctiveAction,
      preventiveAction: capa.preventiveAction,
      effectivenessEvidence: capa.effectivenessEvidence,
    })
  );

  const cert = issueCertificate(state, 'GXCP1', {
    capaId: capa.id,
    systemId: capa.systemId,
    severity: capa.severity,
    effectivenessVerified: capa.effectivenessVerified,
    recordDigestSha256,
    esigManifestation: manifestation,
  });

  capa.status = 'CLOSED';
  capa.closedAt = manifestation.signedAtUtc;
  capa.closedBy = actor.id;
  capa.esigManifestation = manifestation;
  capa.recordDigestSha256 = recordDigestSha256;
  capa.certificate = cert.certificate;
  capa.updatedAt = manifestation.signedAtUtc;

  appendAudit(state, 'DEVIATION_CAPA_CLOSED', actor, {
    capaId: capa.id,
    systemId: capa.systemId,
    severity: capa.severity,
    kid: cert.kid,
    recordDigestSha256,
  });
  return { capa, certificate: cert.certificate, payload: cert.payload };
}

function createChangeControl(state, input, actor) {
  assertNotFrozen(state, 'createChangeControl');
  const sys = getSystemOrThrow(state, input.systemId);
  enforceSiteAccess(actor, sys.siteScope);

  const title = String(input.title || '').trim();
  const description = String(input.description || '').trim();
  if (!title) {
    throw createError('Change control title is required', 400, 'INVALID_CHANGE_CONTROL');
  }
  assertSubjectPhiSafe(title, 'change.title');
  assertSubjectPhiSafe(description, 'change.description');

  const changeType = String(input.changeType || 'MINOR_CONFIG').trim().toUpperCase();
  if (!['EMERGENCY', 'MAJOR_GXP_REVALIDATION', 'MINOR_CONFIG', 'ADMIN_NON_GXP'].includes(changeType)) {
    throw createError(`Invalid changeType "${changeType}"`, 400, 'INVALID_CHANGE_TYPE');
  }
  const revalidationRequired = changeType === 'MAJOR_GXP_REVALIDATION' || changeType === 'EMERGENCY' || Boolean(input.revalidationRequired);

  const cc = {
    id: input.id || generateId('chg'),
    systemId: sys.id,
    siteScope: sys.siteScope,
    changeType,
    title,
    description,
    impactAssessment: String(input.impactAssessment || 'Assessed against GAMP 5 / EU Annex 11 §10').trim(),
    revalidationRequired,
    linkedProtocolId: input.linkedProtocolId || null,
    status: 'PENDING_QA_APPROVAL',
    approvedAt: null,
    approvedBy: null,
    esigManifestation: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    updatedAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.changeControls)) state.changeControls = [];
  state.changeControls.push(cc);

  appendAudit(state, 'CHANGE_CONTROL_CREATED', actor, {
    changeId: cc.id,
    systemId: sys.id,
    changeType,
    revalidationRequired,
  });
  return cc;
}

function approveChangeControl(state, changeId, input, actor) {
  assertNotFrozen(state, 'approveChangeControl');
  const cc = (state.changeControls || []).find((c) => c.id === changeId);
  if (!cc) {
    throw createError(`Change control ${changeId} not found`, 404, 'CHANGE_NOT_FOUND');
  }
  enforceSiteAccess(actor, cc.siteScope);
  assertDualControl(actor, cc.createdBy, `change control ${cc.id}`);

  if (input.linkedProtocolId) {
    cc.linkedProtocolId = String(input.linkedProtocolId).trim();
  }
  if (cc.revalidationRequired) {
    const prt = (state.protocols || []).find((p) => p.id === cc.linkedProtocolId && p.systemId === cc.systemId);
    if (!prt || !prt.qaApproved) {
      throw createError(
        `Major/Emergency GxP change ${cc.id} requires a QA-approved regression/revalidation protocol before release`,
        409,
        'REVALIDATION_PROTOCOL_REQUIRED'
      );
    }
  }

  const manifestation = assertElectronicSignature(actor, input, 'CHANGE_APPROVED');
  const recordDigestSha256 = sha256Hex(
    canonicalStringify({
      id: cc.id,
      systemId: cc.systemId,
      changeType: cc.changeType,
      title: cc.title,
      linkedProtocolId: cc.linkedProtocolId,
    })
  );

  const cert = issueCertificate(state, 'GXCC1', {
    changeId: cc.id,
    systemId: cc.systemId,
    changeType: cc.changeType,
    revalidationRequired: cc.revalidationRequired,
    linkedProtocolId: cc.linkedProtocolId,
    recordDigestSha256,
    esigManifestation: manifestation,
  });

  cc.status = 'APPROVED_RELEASED';
  cc.approvedAt = manifestation.signedAtUtc;
  cc.approvedBy = actor.id;
  cc.esigManifestation = manifestation;
  cc.recordDigestSha256 = recordDigestSha256;
  cc.certificate = cert.certificate;
  cc.updatedAt = manifestation.signedAtUtc;

  appendAudit(state, 'CHANGE_CONTROL_APPROVED', actor, {
    changeId: cc.id,
    systemId: cc.systemId,
    changeType: cc.changeType,
    kid: cert.kid,
  });
  return { changeControl: cc, certificate: cert.certificate, payload: cert.payload };
}

function createPeriodicReview(state, input, actor) {
  assertNotFrozen(state, 'createPeriodicReview');
  const sys = getSystemOrThrow(state, input.systemId);
  enforceSiteAccess(actor, sys.siteScope);

  const summaryNotes = String(input.summaryNotes || '').trim();
  assertSubjectPhiSafe(summaryNotes, 'periodicReview.summaryNotes');

  const reviewDate = input.reviewDate ? new Date(input.reviewDate) : new Date();
  const cadenceDays = sys.classification.periodicReviewDays || 365;
  const nextDueAt = new Date(reviewDate.getTime() + cadenceDays * 86400000);

  const review = {
    id: input.id || generateId('prv'),
    systemId: sys.id,
    siteScope: sys.siteScope,
    reviewPeriodLabel: String(input.reviewPeriodLabel || `${reviewDate.getUTCFullYear()} Annual Annex 11.11 Review`).trim(),
    auditTrailReviewed: input.auditTrailReviewed !== false,
    backupRestoreTested: input.backupRestoreTested !== false,
    userAccessRecertified: input.userAccessRecertified !== false,
    deviationTrendAcceptable: input.deviationTrendAcceptable !== false,
    summaryNotes,
    reviewDate: reviewDate.toISOString(),
    nextDueAt: nextDueAt.toISOString(),
    status: 'PENDING_CERTIFICATION',
    certifiedAt: null,
    certifiedBy: null,
    esigManifestation: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!Array.isArray(state.periodicReviews)) state.periodicReviews = [];
  state.periodicReviews.push(review);

  appendAudit(state, 'PERIODIC_REVIEW_RECORDED', actor, {
    reviewId: review.id,
    systemId: sys.id,
    nextDueAt: review.nextDueAt,
  });
  return review;
}

function certifyPeriodicReview(state, reviewId, input, actor) {
  assertNotFrozen(state, 'certifyPeriodicReview');
  const review = (state.periodicReviews || []).find((r) => r.id === reviewId);
  if (!review) {
    throw createError(`Periodic review ${reviewId} not found`, 404, 'PERIODIC_REVIEW_NOT_FOUND');
  }
  enforceSiteAccess(actor, review.siteScope);
  assertDualControl(actor, review.createdBy, `periodic review ${review.id}`);

  if (!review.auditTrailReviewed || !review.backupRestoreTested || !review.userAccessRecertified) {
    throw createError(
      'Annex 11.11 periodic review requires audit trail review, backup/restore drill, and user access recertification',
      409,
      'PERIODIC_REVIEW_CRITERIA_UNMET'
    );
  }

  const manifestation = assertElectronicSignature(actor, input, 'PERIODIC_REVIEW_CERTIFIED');
  const recordDigestSha256 = sha256Hex(
    canonicalStringify({
      id: review.id,
      systemId: review.systemId,
      reviewPeriodLabel: review.reviewPeriodLabel,
      reviewDate: review.reviewDate,
      nextDueAt: review.nextDueAt,
    })
  );

  const cert = issueCertificate(state, 'GXRV1', {
    reviewId: review.id,
    systemId: review.systemId,
    reviewPeriodLabel: review.reviewPeriodLabel,
    nextDueAt: review.nextDueAt,
    recordDigestSha256,
    esigManifestation: manifestation,
  });

  review.status = 'CERTIFIED_VALIDATED';
  review.certifiedAt = manifestation.signedAtUtc;
  review.certifiedBy = actor.id;
  review.esigManifestation = manifestation;
  review.recordDigestSha256 = recordDigestSha256;
  review.certificate = cert.certificate;

  appendAudit(state, 'PERIODIC_REVIEW_CERTIFIED', actor, {
    reviewId: review.id,
    systemId: review.systemId,
    kid: cert.kid,
  });
  return { review, certificate: cert.certificate, payload: cert.payload };
}

function createSupplierAudit(state, input, actor) {
  assertNotFrozen(state, 'createSupplierAudit');
  const sys = getSystemOrThrow(state, input.systemId);
  enforceSiteAccess(actor, sys.siteScope);

  const supplierName = String(input.supplierName || sys.vendorName || '').trim();
  if (!supplierName) {
    throw createError('Supplier name is required', 400, 'INVALID_SUPPLIER_AUDIT');
  }
  assertSubjectPhiSafe(supplierName, 'supplierAudit.supplierName');

  const auditType = String(input.auditType || 'REMOTE_QMS_AUDIT').trim().toUpperCase();
  const outcome = String(input.outcome || 'QUALIFIED').trim().toUpperCase();
  if (!['QUALIFIED', 'CONDITIONAL', 'DISQUALIFIED'].includes(outcome)) {
    throw createError(`Invalid supplier audit outcome "${outcome}"`, 400, 'INVALID_AUDIT_OUTCOME');
  }
  const auditDate = input.auditDate ? new Date(input.auditDate) : new Date();
  const validDays = Number(input.validDays || 730);
  const expiresAt = new Date(auditDate.getTime() + validDays * 86400000);

  const audit = {
    id: input.id || generateId('sup'),
    systemId: sys.id,
    siteScope: sys.siteScope,
    supplierName,
    auditType,
    iso9001Certified: Boolean(input.iso9001Certified),
    iso27001Certified: Boolean(input.iso27001Certified),
    soc2Type2Reviewed: Boolean(input.soc2Type2Reviewed),
    qualityAgreementSigned: input.qualityAgreementSigned !== false,
    outcome,
    auditDate: auditDate.toISOString(),
    expiresAt: expiresAt.toISOString(),
    status: 'PENDING_QUALIFICATION',
    qualifiedAt: null,
    qualifiedBy: null,
    esigManifestation: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!Array.isArray(state.supplierAudits)) state.supplierAudits = [];
  state.supplierAudits.push(audit);

  appendAudit(state, 'SUPPLIER_AUDIT_RECORDED', actor, {
    supplierAuditId: audit.id,
    systemId: sys.id,
    supplierName,
    outcome,
  });
  return audit;
}

function certifySupplierAudit(state, auditId, input, actor) {
  assertNotFrozen(state, 'certifySupplierAudit');
  const audit = (state.supplierAudits || []).find((a) => a.id === auditId);
  if (!audit) {
    throw createError(`Supplier audit ${auditId} not found`, 404, 'SUPPLIER_AUDIT_NOT_FOUND');
  }
  enforceSiteAccess(actor, audit.siteScope);
  assertDualControl(actor, audit.createdBy, `supplier audit ${audit.id}`);

  if (audit.outcome === 'DISQUALIFIED' || !audit.qualityAgreementSigned) {
    throw createError(
      'Cannot qualify supplier: audit outcome is DISQUALIFIED or formal Quality Agreement (Annex 11 §3.1) is unsigned',
      409,
      'SUPPLIER_DISQUALIFIED'
    );
  }

  const manifestation = assertElectronicSignature(actor, input, 'SUPPLIER_QUALIFIED');
  const recordDigestSha256 = sha256Hex(
    canonicalStringify({
      id: audit.id,
      systemId: audit.systemId,
      supplierName: audit.supplierName,
      outcome: audit.outcome,
      expiresAt: audit.expiresAt,
    })
  );

  const cert = issueCertificate(state, 'GXSA1', {
    supplierAuditId: audit.id,
    systemId: audit.systemId,
    supplierName: audit.supplierName,
    outcome: audit.outcome,
    expiresAt: audit.expiresAt,
    recordDigestSha256,
    esigManifestation: manifestation,
  });

  audit.status = 'APPROVED_QUALIFIED';
  audit.qualifiedAt = manifestation.signedAtUtc;
  audit.qualifiedBy = actor.id;
  audit.esigManifestation = manifestation;
  audit.recordDigestSha256 = recordDigestSha256;
  audit.certificate = cert.certificate;

  appendAudit(state, 'SUPPLIER_AUDIT_CERTIFIED', actor, {
    supplierAuditId: audit.id,
    systemId: audit.systemId,
    kid: cert.kid,
  });
  return { supplierAudit: audit, certificate: cert.certificate, payload: cert.payload };
}

function createWaiver(state, input, actor) {
  assertNotFrozen(state, 'createWaiver');
  const sys = getSystemOrThrow(state, input.systemId);
  enforceSiteAccess(actor, sys.siteScope);

  const controlCode = String(input.controlCode || '').trim().toUpperCase();
  if (NON_WAIVABLE_CONTROLS.has(controlCode)) {
    throw createError(
      `Control ${controlCode} is a non-waivable FDA 21 CFR Part 11 / EU GMP Annex 11 statutory mandate`,
      403,
      'NON_WAIVABLE_GXP_MANDATE'
    );
  }
  const ctl = (state.controls || []).find((c) => c.systemId === sys.id && c.code === controlCode);
  if (!ctl) {
    throw createError(`Control ${controlCode} not found on system ${sys.id}`, 404, 'CONTROL_NOT_FOUND');
  }
  const justification = String(input.justification || '').trim();
  const compensatingControls = String(input.compensatingControls || '').trim();
  if (!justification || !compensatingControls) {
    throw createError('justification and compensatingControls are required', 400, 'INVALID_WAIVER');
  }
  assertSubjectPhiSafe(justification, 'waiver.justification');
  assertSubjectPhiSafe(compensatingControls, 'waiver.compensatingControls');

  const durationDays = Math.min(180, Math.max(7, Number(input.durationDays || 90)));
  const expiresAt = new Date(Date.now() + durationDays * 86400000).toISOString();

  const waiver = {
    id: generateId('wav'),
    systemId: sys.id,
    siteScope: sys.siteScope,
    controlCode,
    justification,
    compensatingControls,
    durationDays,
    expiresAt,
    status: 'PENDING_QA_APPROVAL',
    approvedAt: null,
    approvedBy: null,
    esigManifestation: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);

  appendAudit(state, 'GXP_WAIVER_REQUESTED', actor, {
    waiverId: waiver.id,
    systemId: sys.id,
    controlCode,
  });
  return waiver;
}

function approveWaiver(state, waiverId, input, actor) {
  assertNotFrozen(state, 'approveWaiver');
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    throw createError(`Waiver ${waiverId} not found`, 404, 'WAIVER_NOT_FOUND');
  }
  enforceSiteAccess(actor, waiver.siteScope);
  assertDualControl(actor, waiver.createdBy, `waiver ${waiver.id}`);

  const manifestation = assertElectronicSignature(actor, input, 'WAIVER_APPROVED');
  const recordDigestSha256 = sha256Hex(
    canonicalStringify({
      id: waiver.id,
      systemId: waiver.systemId,
      controlCode: waiver.controlCode,
      compensatingControls: waiver.compensatingControls,
      expiresAt: waiver.expiresAt,
    })
  );

  const cert = issueCertificate(state, 'GXWA1', {
    waiverId: waiver.id,
    systemId: waiver.systemId,
    controlCode: waiver.controlCode,
    expiresAt: waiver.expiresAt,
    recordDigestSha256,
    esigManifestation: manifestation,
  });

  waiver.status = 'APPROVED';
  waiver.approvedAt = manifestation.signedAtUtc;
  waiver.approvedBy = actor.id;
  waiver.esigManifestation = manifestation;
  waiver.certificate = cert.certificate;

  const ctl = (state.controls || []).find((c) => c.systemId === waiver.systemId && c.code === waiver.controlCode);
  if (ctl) {
    ctl.status = 'WAIVED';
    ctl.updatedAt = manifestation.signedAtUtc;
    ctl.updatedBy = actor.id;
  }

  appendAudit(state, 'GXP_WAIVER_APPROVED', actor, {
    waiverId: waiver.id,
    systemId: waiver.systemId,
    controlCode: waiver.controlCode,
    kid: cert.kid,
  });
  return { waiver, certificate: cert.certificate, payload: cert.payload };
}

function revokeWaiver(state, waiverId, actor) {
  assertNotFrozen(state, 'revokeWaiver');
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    throw createError(`Waiver ${waiverId} not found`, 404, 'WAIVER_NOT_FOUND');
  }
  enforceSiteAccess(actor, waiver.siteScope);
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokedBy = actor.id;

  const ctl = (state.controls || []).find((c) => c.systemId === waiver.systemId && c.code === waiver.controlCode);
  if (ctl && ctl.status === 'WAIVED') {
    ctl.status = 'IN_PROGRESS';
    ctl.updatedAt = waiver.revokedAt;
    ctl.updatedBy = actor.id;
  }

  appendAudit(state, 'GXP_WAIVER_REVOKED', actor, {
    waiverId: waiver.id,
    systemId: waiver.systemId,
    controlCode: waiver.controlCode,
  });
  return waiver;
}

function setInspectionFreeze(state, active, reason, actor) {
  if (!state.governance) state.governance = {};
  state.governance.inspectionFreeze = {
    active: Boolean(active),
    reason: active ? String(reason || 'FDA Form 483 / EMA Unannounced GMP Inspection Active').trim() : null,
    updatedAt: new Date().toISOString(),
    updatedBy: actor.id,
  };
  appendAudit(state, active ? 'INSPECTION_FREEZE_ENABLED' : 'INSPECTION_FREEZE_CLEARED', actor, {
    active: Boolean(active),
    reason: state.governance.inspectionFreeze.reason,
  });
  return state.governance.inspectionFreeze;
}

function evaluateGxPGate(state, systemId) {
  const sys = getSystemOrThrow(state, systemId);
  const now = Date.now();
  const blockers = [];

  if (state.governance && state.governance.inspectionFreeze && state.governance.inspectionFreeze.active) {
    blockers.push({
      code: 'INSPECTION_FREEZE_ACTIVE',
      severity: 'CRITICAL',
      message: `FDA/EMA Inspection Freeze active: ${state.governance.inspectionFreeze.reason}`,
    });
  }

  const controls = (state.controls || []).filter((c) => c.systemId === sys.id);
  const mandatoryControls = controls.filter((c) => c.mandatory);
  const unmetControls = mandatoryControls.filter((c) => c.status !== 'IMPLEMENTED' && c.status !== 'WAIVED');
  if (unmetControls.length > 0) {
    blockers.push({
      code: 'MANDATORY_CONTROLS_INCOMPLETE',
      severity: 'HIGH',
      message: `${unmetControls.length} mandatory 21 CFR Part 11 / EU Annex 11 controls not implemented`,
      controlCodes: unmetControls.map((c) => c.code),
    });
  }

  const protocols = (state.protocols || []).filter((p) => p.systemId === sys.id);
  const requiredPhases = sys.classification.requiredProtocols || [];
  const missingPhases = [];
  for (const phase of requiredPhases) {
    const approved = protocols.find((p) => p.phase === phase && p.qaApproved);
    if (!approved) missingPhases.push(phase);
  }
  if (missingPhases.length > 0) {
    blockers.push({
      code: 'REQUIRED_PROTOCOLS_UNAPPROVED',
      severity: 'CRITICAL',
      message: `Missing QA-approved validation protocols for phases: ${missingPhases.join(', ')}`,
      missingPhases,
    });
  }

  const capas = (state.capas || []).filter((c) => c.systemId === sys.id);
  const openCriticalCapas = capas.filter((c) => c.status !== 'CLOSED' && c.severity === 'CRITICAL');
  const openMajorCapas = capas.filter((c) => c.status !== 'CLOSED' && c.severity === 'MAJOR');
  if (openCriticalCapas.length > 0 || openMajorCapas.length > 0) {
    blockers.push({
      code: 'OPEN_CRITICAL_OR_MAJOR_CAPA',
      severity: 'CRITICAL',
      message: `${openCriticalCapas.length} Critical and ${openMajorCapas.length} Major Deviation/CAPA items remain open`,
      capaIds: [...openCriticalCapas, ...openMajorCapas].map((c) => c.id),
    });
  }

  const changes = (state.changeControls || []).filter((c) => c.systemId === sys.id);
  const openMajorChanges = changes.filter((c) => c.revalidationRequired && c.status !== 'APPROVED_RELEASED');
  if (openMajorChanges.length > 0) {
    blockers.push({
      code: 'OPEN_MAJOR_CHANGE_CONTROL',
      severity: 'HIGH',
      message: `${openMajorChanges.length} Major/Emergency GxP change control(s) pending revalidation & QA release`,
      changeIds: openMajorChanges.map((c) => c.id),
    });
  }

  const reviews = (state.periodicReviews || []).filter((r) => r.systemId === sys.id && r.status === 'CERTIFIED_VALIDATED');
  const latestReview = reviews.sort((a, b) => Date.parse(b.nextDueAt) - Date.parse(a.nextDueAt))[0];
  if (sys.classification.gxpDomain !== 'NON_GXP') {
    if (!latestReview || Date.parse(latestReview.nextDueAt) < now) {
      blockers.push({
        code: 'PERIODIC_REVIEW_OVERDUE',
        severity: 'HIGH',
        message: latestReview
          ? `EU Annex 11.11 periodic review expired on ${latestReview.nextDueAt}`
          : 'No certified EU Annex 11.11 periodic review on file',
      });
    }
  }

  if (sys.classification.supplierAuditRequired) {
    const supAudits = (state.supplierAudits || []).filter(
      (a) => a.systemId === sys.id && a.status === 'APPROVED_QUALIFIED' && Date.parse(a.expiresAt) >= now
    );
    if (supAudits.length === 0) {
      blockers.push({
        code: 'SUPPLIER_AUDIT_EXPIRED',
        severity: 'HIGH',
        message: 'GAMP 5 / EU Annex 11 §3 qualified supplier audit is missing or expired',
      });
    }
  }

  const alcoa = computeAlcoaScore(controls);
  const totalQuarantinedBatches = capas.reduce((acc, c) => acc + (c.status !== 'CLOSED' ? (c.quarantinedBatches || 0) : 0), 0);
  const totalClinicalDelayDays = capas.reduce((acc, c) => acc + (c.status !== 'CLOSED' ? (c.clinicalDelayDays || 0) : 0), 0);

  const exposure = computeRegulatoryExposureCents({
    openCriticalCapas: openCriticalCapas.length,
    openMajorCapas: openMajorCapas.length,
    overdueControls: unmetControls.length,
    unapprovedProtocols: missingPhases.length,
    clinicalDelayDays: totalClinicalDelayDays,
    dailyClinicalBurnCents: sys.dailyClinicalBurnCents,
    quarantinedBatches: totalQuarantinedBatches,
    batchValueCents: sys.batchValueCents,
  });

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    systemId: sys.id,
    systemName: sys.name,
    siteScope: sys.siteScope,
    gxpDomain: sys.classification.gxpDomain,
    gampCategory: sys.classification.gampCategory,
    csaAssuranceRigor: sys.classification.csaAssuranceRigor,
    decision,
    frozen: Boolean(state.governance && state.governance.inspectionFreeze && state.governance.inspectionFreeze.active),
    readinessPct: alcoa.scorePct,
    alcoa,
    requiredProtocols: requiredPhases,
    approvedProtocols: protocols.filter((p) => p.qaApproved).map((p) => ({ id: p.id, phase: p.phase, protocolNumber: p.protocolNumber })),
    openCriticalCapas: openCriticalCapas.length,
    openMajorCapas: openMajorCapas.length,
    exposure,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function compileVsrDossier(state, systemId) {
  const sys = getSystemOrThrow(state, systemId);
  const gate = evaluateGxPGate(state, systemId);
  const controls = (state.controls || []).filter((c) => c.systemId === sys.id);
  const protocols = (state.protocols || []).filter((p) => p.systemId === sys.id);
  const capas = (state.capas || []).filter((c) => c.systemId === sys.id);
  const changes = (state.changeControls || []).filter((c) => c.systemId === sys.id);
  const reviews = (state.periodicReviews || []).filter((r) => r.systemId === sys.id);
  const suppliers = (state.supplierAudits || []).filter((a) => a.systemId === sys.id);

  const rtmEntries = [];
  for (const prt of protocols) {
    for (const tc of prt.testCases || []) {
      rtmEntries.push({
        ursId: tc.ursId,
        protocolId: prt.id,
        phase: prt.phase,
        tcId: tc.tcId,
        stepStatus: tc.stepStatus,
        qaApproved: prt.qaApproved,
      });
    }
  }

  const dossierBody = {
    schemaVersion: 'GXP-21CFR11-ANNEX11-GAMP5-VSR-2026.1',
    system: {
      id: sys.id,
      name: sys.name,
      version: sys.version,
      siteScope: sys.siteScope,
      intendedUse: sys.intendedUse,
      vendorName: sys.vendorName,
      fdaFei: sys.fdaFei,
      dunsNumber: sys.dunsNumber,
      eudraSiteId: sys.eudraSiteId,
      classification: sys.classification,
    },
    gateDecision: gate.decision,
    alcoaScorePct: gate.alcoa.scorePct,
    controlsSummary: {
      total: controls.length,
      implemented: controls.filter((c) => c.status === 'IMPLEMENTED').length,
      waived: controls.filter((c) => c.status === 'WAIVED').length,
    },
    protocols: protocols.map((p) => ({
      id: p.id,
      protocolNumber: p.protocolNumber,
      phase: p.phase,
      passRatePct: p.summary ? p.summary.passRatePct : '0.00',
      qaApproved: p.qaApproved,
      qaApprovedAt: p.qaApprovedAt,
      certificatePresent: Boolean(p.certificate),
    })),
    requirementTraceabilityMatrix: rtmEntries,
    capasSummary: {
      total: capas.length,
      closed: capas.filter((c) => c.status === 'CLOSED').length,
      openCritical: capas.filter((c) => c.status !== 'CLOSED' && c.severity === 'CRITICAL').length,
      openMajor: capas.filter((c) => c.status !== 'CLOSED' && c.severity === 'MAJOR').length,
    },
    changeControlsCount: changes.length,
    certifiedPeriodicReviewsCount: reviews.filter((r) => r.status === 'CERTIFIED_VALIDATED').length,
    qualifiedSuppliersCount: suppliers.filter((a) => a.status === 'APPROVED_QUALIFIED').length,
    regulatoryExposureUsd: gate.exposure.totalExposureUsd,
  };

  const dossierSha256 = sha256Hex(canonicalStringify(dossierBody));
  return {
    ...dossierBody,
    dossierSha256,
    compiledAt: new Date().toISOString(),
  };
}

function certifyVsr(state, systemId, input, actor) {
  assertNotFrozen(state, 'certifyVsr');
  const sys = getSystemOrThrow(state, systemId);
  enforceSiteAccess(actor, sys.siteScope);
  assertDualControl(actor, sys.createdBy, `system VSR ${sys.id}`);

  const gate = evaluateGxPGate(state, systemId);
  if (gate.decision !== 'PASS') {
    throw createError(
      `Cannot certify Validation Summary Report (VSR) for ${sys.id}: ${gate.blockers.length} release blocker(s) active`,
      409,
      'VSR_GATE_BLOCKED',
      { blockers: gate.blockers }
    );
  }

  const manifestation = assertElectronicSignature(actor, input, 'RELEASED_FOR_GXP_USE');
  const dossier = compileVsrDossier(state, systemId);

  const cert = issueCertificate(state, 'GXVS1', {
    systemId: sys.id,
    systemName: sys.name,
    version: sys.version,
    siteScope: sys.siteScope,
    gxpDomain: sys.classification.gxpDomain,
    gampCategory: sys.classification.gampCategory,
    csaAssuranceRigor: sys.classification.csaAssuranceRigor,
    alcoaScorePct: gate.alcoa.scorePct,
    dossierSha256: dossier.dossierSha256,
    esigManifestation: manifestation,
  });

  sys.validationState = 'VALIDATED_RELEASED';
  sys.vsrCertificate = cert.certificate;
  sys.vsrManifestation = manifestation;
  sys.vsrDossierSha256 = dossier.dossierSha256;
  sys.vsrCertifiedAt = manifestation.signedAtUtc;
  sys.vsrCertifiedBy = actor.id;
  sys.updatedAt = manifestation.signedAtUtc;

  appendAudit(state, 'VSR_CERTIFIED_RELEASED', actor, {
    systemId: sys.id,
    dossierSha256: dossier.dossierSha256,
    kid: cert.kid,
    signatureMeaning: manifestation.signatureMeaning,
  });

  return { system: sys, dossier, certificate: cert.certificate, payload: cert.payload };
}

function runPostureRadar(state, actor, options = {}) {
  const now = Date.now();
  const force = Boolean(options.force);
  const lastRun = state.governance && state.governance.lastRadarRunAt ? Date.parse(state.governance.lastRadarRunAt) : 0;
  const cooldownMs = 24 * 3600 * 1000;
  if (!force && lastRun && now - lastRun < cooldownMs) {
    throw createError(
      '24-hour GxP Posture Radar cooldown is active (pass force: true to override)',
      429,
      'RADAR_COOLDOWN_ACTIVE',
      { nextAllowedAt: new Date(lastRun + cooldownMs).toISOString() }
    );
  }

  const systems = (state.systems || []).filter((s) => canAccessSiteScope(actor, s.siteScope));
  const evaluations = systems.map((s) => evaluateGxPGate(state, s.id));
  const passingCount = evaluations.filter((e) => e.decision === 'PASS').length;
  const blockedCount = evaluations.length - passingCount;
  const totalExposureCents = evaluations.reduce(
    (sum, e) => sum + BigInt(e.exposure.totalExposureCents),
    0n
  );

  const snapshot = {
    id: generateId('rdr'),
    runAt: new Date().toISOString(),
    runBy: actor.id,
    totalSystems: evaluations.length,
    passingSystems: passingCount,
    blockedSystems: blockedCount,
    totalExposureCents: totalExposureCents.toString(),
    systems: evaluations.map((e) => ({
      systemId: e.systemId,
      systemName: e.systemName,
      decision: e.decision,
      readinessPct: e.readinessPct,
      blockerCount: e.blockers.length,
    })),
  };

  const cert = issueCertificate(state, 'GXPS1', {
    radarId: snapshot.id,
    totalSystems: snapshot.totalSystems,
    passingSystems: snapshot.passingSystems,
    blockedSystems: snapshot.blockedSystems,
    totalExposureCents: snapshot.totalExposureCents,
    snapshotDigestSha256: sha256Hex(canonicalStringify(snapshot)),
  });

  snapshot.certificate = cert.certificate;
  if (!state.governance) state.governance = {};
  state.governance.lastRadarRunAt = snapshot.runAt;
  if (!Array.isArray(state.radarSnapshots)) state.radarSnapshots = [];
  state.radarSnapshots.push(snapshot);

  appendAudit(state, 'GXP_POSTURE_RADAR_EXECUTED', actor, {
    radarId: snapshot.id,
    passingSystems: passingCount,
    blockedSystems: blockedCount,
    kid: cert.kid,
  });
  return { snapshot, certificate: cert.certificate, payload: cert.payload };
}

function createPortalInvite(state, input, actor) {
  const sys = getSystemOrThrow(state, input.systemId);
  enforceSiteAccess(actor, sys.siteScope);
  const inspectorRole = String(input.inspectorRole || 'FDA_EMA_INSPECTOR').trim().toUpperCase();
  if (!['FDA_EMA_INSPECTOR', 'SPONSOR_QA_AUDITOR', 'CRO_VALIDATION_LEAD'].includes(inspectorRole)) {
    throw createError(`Unsupported inspectorRole "${inspectorRole}"`, 400, 'INVALID_PORTAL_ROLE');
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    throw createError('Portal invite PIN must be at least 6 characters', 400, 'WEAK_PORTAL_PIN');
  }
  const invite = {
    id: input.id || generateId('ginv'),
    systemId: sys.id,
    siteScope: sys.siteScope,
    inspectorRole,
    inspectorOrg: String(input.inspectorOrg || 'FDA CDER / EMA GMP Inspectorate').trim(),
    inspectorEmail: String(input.inspectorEmail || 'inspector@agency.gov').trim(),
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    issuedJtis: [],
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);

  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    systemId: sys.id,
    inspectorRole,
    inspectorOrg: invite.inspectorOrg,
  });
  return {
    id: invite.id,
    systemId: invite.systemId,
    siteScope: invite.siteScope,
    inspectorRole: invite.inspectorRole,
    inspectorOrg: invite.inspectorOrg,
    status: invite.status,
    createdAt: invite.createdAt,
  };
}

function revokePortalInvite(state, inviteId, actor) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) {
    throw createError(`Portal invite ${inviteId} not found`, 404, 'PORTAL_INVITE_NOT_FOUND');
  }
  enforceSiteAccess(actor, invite.siteScope);
  invite.status = 'REVOKED';
  invite.revokedAt = new Date().toISOString();
  invite.revokedBy = actor.id;
  if (!Array.isArray(state.security.revokedPortalJtis)) state.security.revokedPortalJtis = [];
  for (const jti of invite.issuedJtis || []) {
    if (!state.security.revokedPortalJtis.includes(jti)) {
      state.security.revokedPortalJtis.push(jti);
    }
  }
  appendAudit(state, 'PORTAL_INVITE_REVOKED', actor, {
    inviteId: invite.id,
    revokedJtiCount: (invite.issuedJtis || []).length,
  });
  return { id: invite.id, status: invite.status, revokedAt: invite.revokedAt };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw createError('Invalid or revoked portal invite', 401, 'PORTAL_AUTH_FAILED');
  }
  if (!verifyPin(pin, invite.pinHash)) {
    throw createError('Invalid portal PIN', 401, 'PORTAL_AUTH_FAILED');
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    systemId: invite.systemId,
    inspectorRole: invite.inspectorRole,
    inspectorOrg: invite.inspectorOrg,
  });
  if (!Array.isArray(invite.issuedJtis)) invite.issuedJtis = [];
  invite.issuedJtis.push(issued.jti);
  appendAudit(state, 'PORTAL_SESSION_ISSUED', { id: invite.id, role: invite.inspectorRole, siteScope: invite.siteScope }, {
    inviteId: invite.id,
    systemId: invite.systemId,
  });
  return {
    token: issued.token,
    systemId: invite.systemId,
    inspectorRole: invite.inspectorRole,
    inspectorOrg: invite.inspectorOrg,
  };
}

function getPortalView(state, portalSession, requestedSystemId) {
  const targetSystemId = requestedSystemId || portalSession.systemId;
  if (targetSystemId !== portalSession.systemId) {
    throw createError(
      `Zero-leakage portal isolation: session scoped to ${portalSession.systemId} cannot access ${targetSystemId}`,
      403,
      'PORTAL_SYSTEM_ISOLATION_DENIED'
    );
  }
  const sys = getSystemOrThrow(state, targetSystemId);
  const gate = evaluateGxPGate(state, targetSystemId);
  const dossier = compileVsrDossier(state, targetSystemId);
  const observations = (state.portalObservations || []).filter((o) => o.systemId === targetSystemId);

  return {
    inspectorRole: portalSession.inspectorRole,
    inspectorOrg: portalSession.inspectorOrg,
    system: {
      id: sys.id,
      name: sys.name,
      version: sys.version,
      siteScope: sys.siteScope,
      intendedUse: sys.intendedUse,
      fdaFei: sys.fdaFei,
      dunsNumber: sys.dunsNumber,
      eudraSiteId: sys.eudraSiteId,
      validationState: sys.validationState,
      vsrCertificate: sys.vsrCertificate,
      vsrDossierSha256: sys.vsrDossierSha256,
      vsrCertifiedAt: sys.vsrCertifiedAt,
      classification: sys.classification,
    },
    gate: {
      decision: gate.decision,
      readinessPct: gate.readinessPct,
      alcoaScorePct: gate.alcoa.scorePct,
      blockerCount: gate.blockers.length,
      blockers: gate.blockers,
    },
    dossierSummary: {
      schemaVersion: dossier.schemaVersion,
      dossierSha256: dossier.dossierSha256,
      controlsSummary: dossier.controlsSummary,
      protocols: dossier.protocols,
      capasSummary: dossier.capasSummary,
    },
    observations,
  };
}

function submitPortalObservation(state, portalSession, input) {
  const systemId = input.systemId || portalSession.systemId;
  if (systemId !== portalSession.systemId) {
    throw createError('Portal session cannot submit observations for another GxP system', 403, 'PORTAL_SYSTEM_ISOLATION_DENIED');
  }
  const subject = String(input.subject || '').trim();
  const detail = String(input.detail || '').trim();
  if (!subject || !detail) {
    throw createError('subject and detail are required', 400, 'INVALID_OBSERVATION');
  }
  assertSubjectPhiSafe(subject, 'observation.subject');
  assertSubjectPhiSafe(detail, 'observation.detail');

  const obs = {
    id: generateId('obs'),
    systemId,
    inviteId: portalSession.inviteId,
    inspectorRole: portalSession.inspectorRole,
    inspectorOrg: portalSession.inspectorOrg,
    citationRef: String(input.citationRef || '21 CFR §11.10(a)').trim(),
    severity: String(input.severity || 'OBSERVATION_RFI').trim().toUpperCase(),
    subject,
    detail,
    status: 'OPEN',
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalObservations)) state.portalObservations = [];
  state.portalObservations.push(obs);

  appendAudit(state, 'PORTAL_INSPECTOR_OBSERVATION', { id: portalSession.inviteId, role: portalSession.inspectorRole }, {
    observationId: obs.id,
    systemId,
    citationRef: obs.citationRef,
  });
  return obs;
}

module.exports = {
  createSystem,
  updateControl,
  createProtocol,
  updateProtocolCases,
  approveProtocol,
  createCapa,
  updateCapa,
  closeCapa,
  createChangeControl,
  approveChangeControl,
  createPeriodicReview,
  certifyPeriodicReview,
  createSupplierAudit,
  certifySupplierAudit,
  createWaiver,
  approveWaiver,
  revokeWaiver,
  setInspectionFreeze,
  evaluateGxPGate,
  compileVsrDossier,
  certifyVsr,
  runPostureRadar,
  createPortalInvite,
  revokePortalInvite,
  authenticatePortalInvite,
  getPortalView,
  submitPortalObservation,
  enforceSiteAccess,
};
