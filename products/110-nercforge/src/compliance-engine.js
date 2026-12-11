'use strict';

const {
  VALID_REGIONAL_ENTITIES,
  VALID_FUNCTIONAL_ROLES,
  VALID_FACILITY_TYPES,
  CIP_CONTROL_CATALOG,
  validateNcrId,
  validateEspId,
  validateBesAssetId,
  classifyBesImpact,
  evaluatePatchSla,
  evaluateAccessRevocation,
  evaluateBaselineChange,
  evaluateCip008IncidentSla,
  evaluateSupplyChainVendor,
  computeFercPenaltyExposure,
} = require('./nerc-engine');
const {
  randomId,
  hashSecretPin,
  verifySecretPin,
  signCertificate,
  signPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  canAccessRegion,
} = require('./security');

const NON_WAIVABLE_CODES = new Set(['HIGH_IMPACT_NO_ESP', 'CIP008_1H_EISAC_BYPASS']);

function httpError(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  return err;
}

function assertNotFrozen(state, regionalEntity) {
  const freeze = state.governance && state.governance.regionFreezes && state.governance.regionFreezes[regionalEntity];
  const globalFreeze = state.governance && state.governance.globalFreeze;
  if (globalFreeze && globalFreeze.active) {
    throw httpError(
      423,
      'FERC_AUDIT_FREEZE_ACTIVE',
      `Global FERC / NERC CIP Audit Freeze active: ${globalFreeze.reason}`
    );
  }
  if (freeze && freeze.active) {
    throw httpError(
      423,
      'REGIONAL_ENTITY_FREEZE_ACTIVE',
      `${regionalEntity} Regional Entity Audit Freeze active: ${freeze.reason}`
    );
  }
}

function getFacilityOrThrow(state, facilityId) {
  const fac = (state.facilities || []).find((f) => f.id === facilityId);
  if (!fac) throw httpError(404, 'FACILITY_NOT_FOUND', `BES Facility "${facilityId}" not found`);
  return fac;
}

function enforceRegionScope(actor, regionalEntity) {
  if (!canAccessRegion(actor, regionalEntity)) {
    throw httpError(
      403,
      'REGION_SCOPE_FORBIDDEN',
      `Actor scope "${actor.regionScope}" cannot access Regional Entity "${regionalEntity}"`
    );
  }
}

function enforceDualControlSoD(creatorId, approverActor, entityLabel) {
  if (creatorId && approverActor && creatorId === approverActor.id) {
    throw httpError(
      409,
      'SOD_VIOLATION',
      `Dual-Control SoD violation: creator "${creatorId}" cannot self-approve ${entityLabel}`
    );
  }
}

function createFacility(state, input, actor) {
  const regionalEntity = String(input.regionalEntity || 'WECC').trim().toUpperCase();
  if (!VALID_REGIONAL_ENTITIES.has(regionalEntity)) {
    throw httpError(400, 'INVALID_REGIONAL_ENTITY', `Unsupported NERC Regional Entity "${regionalEntity}"`);
  }
  enforceRegionScope(actor, regionalEntity);
  assertNotFrozen(state, regionalEntity);

  const functionalRole = String(input.functionalRole || 'TOP').trim().toUpperCase();
  if (!VALID_FUNCTIONAL_ROLES.has(functionalRole)) {
    throw httpError(400, 'INVALID_FUNCTIONAL_ROLE', `Unsupported NERC Functional Role "${functionalRole}"`);
  }
  const facilityType = String(input.facilityType || 'TRANSMISSION_SUBSTATION').trim().toUpperCase();
  if (!VALID_FACILITY_TYPES.has(facilityType)) {
    throw httpError(400, 'INVALID_FACILITY_TYPE', `Unsupported BES facility type "${facilityType}"`);
  }

  const ncrCheck = validateNcrId(input.ncrId);
  if (!ncrCheck.valid) throw httpError(400, 'INVALID_NCR_ID', ncrCheck.reason);

  const espCheck = validateEspId(input.espId);
  if (!espCheck.valid) throw httpError(400, 'INVALID_ESP_ID', espCheck.reason);

  const classification = classifyBesImpact({
    functionalRole,
    facilityType,
    isControlCenter: Boolean(input.isControlCenter),
    generationMw: Number(input.generationMw || 0),
    reactiveMvar: Number(input.reactiveMvar || 0),
    maxVoltageKv: Number(input.maxVoltageKv || 0),
    lines200to299Kv: Number(input.lines200to299Kv || 0),
    lines300to499Kv: Number(input.lines300to499Kv || 0),
    isBlackstart: Boolean(input.isBlackstart),
    isUflsUvlsOrRas: Boolean(input.isUflsUvlsOrRas),
  });

  const fac = {
    id: input.id || randomId('fac'),
    name: String(input.name || 'Unnamed BES Facility').trim(),
    organizationName: String(input.organizationName || 'Grid Utility Corp').trim(),
    regionalEntity,
    functionalRole,
    facilityType,
    ncrId: ncrCheck.normalized,
    espId: espCheck.normalized,
    isControlCenter: Boolean(input.isControlCenter) || facilityType === 'CONTROL_CENTER',
    generationMw: Number(input.generationMw || 0),
    reactiveMvar: Number(input.reactiveMvar || 0),
    maxVoltageKv: Number(input.maxVoltageKv || 0),
    lines200to299Kv: Number(input.lines200to299Kv || 0),
    lines300to499Kv: Number(input.lines300to499Kv || 0),
    isBlackstart: Boolean(input.isBlackstart),
    isUflsUvlsOrRas: Boolean(input.isUflsUvlsOrRas),
    besAssetCount: Math.max(1, Number(input.besAssetCount || 12)),
    classification,
    cipSeniorManagerCertified: false,
    certificationCertificate: null,
    certifiedAt: null,
    certifiedBy: null,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };

  state.facilities.push(fac);

  // Seed default CIP controls for this facility
  for (const tpl of CIP_CONTROL_CATALOG) {
    if (!tpl.mandatoryFor.includes(classification.impactRating)) continue;
    state.controls.push({
      id: randomId('ctl'),
      facilityId: fac.id,
      regionalEntity: fac.regionalEntity,
      code: tpl.code,
      standard: tpl.standard,
      title: tpl.title,
      category: tpl.category,
      status: 'OPEN',
      evidenceRef: null,
      updatedBy: actor.id,
      updatedAt: fac.createdAt,
    });
  }

  appendAudit(state, {
    action: 'FACILITY_CREATED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'facility',
    resourceId: fac.id,
    summary: `Registered ${fac.name} (${fac.ncrId}, ${classification.impactRating} Impact)`,
    details: { ncrId: fac.ncrId, espId: fac.espId, impactRating: classification.impactRating },
  });

  return fac;
}

function certifyBesClassification(state, facilityId, input, actor) {
  const fac = getFacilityOrThrow(state, facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);
  enforceDualControlSoD(fac.createdBy, actor, 'CIP-002 BES Cyber System Classification');

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, [
    'CIP_002_BES_CLASSIFICATION_APPROVED',
  ]);

  const openControls = (state.controls || []).filter(
    (c) => c.facilityId === fac.id && c.status !== 'COMPLIANT'
  );
  if (openControls.length > 0 && !input.allowPartialControlCertification) {
    throw httpError(
      409,
      'CONTROLS_INCOMPLETE',
      `Cannot certify CIP-002 BES classification with ${openControls.length} non-compliant mandatory CIP controls`
    );
  }

  const cert = signCertificate(state, 'NCBS1', {
    facilityId: fac.id,
    facilityName: fac.name,
    ncrId: fac.ncrId,
    espId: fac.espId,
    regionalEntity: fac.regionalEntity,
    impactRating: fac.classification.impactRating,
    matchedCriteria: fac.classification.matchedCriteria,
    esig,
  });

  fac.cipSeniorManagerCertified = true;
  fac.certificationCertificate = cert.token;
  fac.certifiedAt = esig.signedAt;
  fac.certifiedBy = actor.id;

  appendAudit(state, {
    action: 'CIP002_BES_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'facility',
    resourceId: fac.id,
    summary: `CIP Senior Manager certified ${fac.name} (${fac.classification.impactRating} Impact)`,
    details: { kid: cert.kid, signatureMeaning: esig.signatureMeaning },
  });

  return { facility: fac, certificate: cert.token, kid: cert.kid, esig };
}

function updateControlStatus(state, controlId, input, actor) {
  const ctl = (state.controls || []).find((c) => c.id === controlId);
  if (!ctl) throw httpError(404, 'CONTROL_NOT_FOUND', `CIP control "${controlId}" not found`);
  const fac = getFacilityOrThrow(state, ctl.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);

  const allowedStatuses = new Set(['OPEN', 'IN_PROGRESS', 'COMPLIANT', 'NON_COMPLIANT']);
  const nextStatus = String(input.status || '').trim().toUpperCase();
  if (!allowedStatuses.has(nextStatus)) {
    throw httpError(400, 'INVALID_CONTROL_STATUS', `Invalid control status "${nextStatus}"`);
  }
  ctl.status = nextStatus;
  if (input.evidenceRef !== undefined) ctl.evidenceRef = String(input.evidenceRef || '').trim() || null;
  ctl.updatedBy = actor.id;
  ctl.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'CIP_CONTROL_UPDATED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'control',
    resourceId: ctl.id,
    summary: `Updated ${ctl.code} on ${fac.id} to ${ctl.status}`,
    details: { code: ctl.code, status: ctl.status },
  });

  return ctl;
}

function createPatchAssessment(state, input, actor) {
  const fac = getFacilityOrThrow(state, input.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);

  const assetCheck = validateBesAssetId(input.besAssetId);
  if (!assetCheck.valid) throw httpError(400, 'INVALID_BES_ASSET_ID', assetCheck.reason);

  const patch = {
    id: input.id || randomId('pat'),
    facilityId: fac.id,
    regionalEntity: fac.regionalEntity,
    besAssetId: assetCheck.normalized,
    patchSource: String(input.patchSource || 'SEL / Siemens / GE Vernova Security Advisory').trim(),
    advisoryId: String(input.advisoryId || 'ICS-CERT-2026-001').trim(),
    cveId: String(input.cveId || 'CVE-2026-0001').trim(),
    releasedAt: input.releasedAt || new Date().toISOString(),
    evaluatedAt: input.evaluatedAt || new Date().toISOString(),
    applicable: input.applicable !== false,
    installedAt: input.installedAt || null,
    mitigationPlanText: input.mitigationPlanText ? String(input.mitigationPlanText).trim() : null,
    mitigationDueDate: input.mitigationDueDate || null,
    mitigationApproved: false,
    status: input.installedAt ? 'PATCH_INSTALLED' : 'PENDING_APPROVAL',
    certificate: null,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  patch.sla = evaluatePatchSla(patch);
  state.patches.unshift(patch);

  appendAudit(state, {
    action: 'CIP007_PATCH_LOGGED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'patch',
    resourceId: patch.id,
    summary: `Logged CIP-007 patch ${patch.advisoryId} for ${patch.besAssetId}`,
    details: { complianceStatus: patch.sla.complianceStatus, slaBreached: patch.sla.slaBreached },
  });

  return patch;
}

function approvePatchOrMitigation(state, patchId, input, actor) {
  const patch = (state.patches || []).find((p) => p.id === patchId);
  if (!patch) throw httpError(404, 'PATCH_NOT_FOUND', `CIP-007 patch "${patchId}" not found`);
  const fac = getFacilityOrThrow(state, patch.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);
  enforceDualControlSoD(patch.createdBy, actor, 'CIP-007 35-Day Patch / Mitigation Plan');

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, [
    'CIP_007_PATCH_MITIGATION_APPROVED',
  ]);

  if (input.markInstalled) {
    patch.installedAt = input.installedAt || new Date().toISOString();
    patch.status = 'PATCH_INSTALLED';
  } else {
    if (input.mitigationPlanText) patch.mitigationPlanText = String(input.mitigationPlanText).trim();
    if (input.mitigationDueDate) patch.mitigationDueDate = input.mitigationDueDate;
    if (!patch.mitigationPlanText || patch.mitigationPlanText.length < 12) {
      throw httpError(
        400,
        'MITIGATION_PLAN_REQUIRED',
        'CIP-007-6 R2.3 requires a documented Mitigation Plan (min 12 chars) if patch is not installed'
      );
    }
    patch.mitigationApproved = true;
    patch.status = 'MITIGATION_APPROVED';
  }

  patch.evaluatedAt = patch.evaluatedAt || new Date().toISOString();
  patch.sla = evaluatePatchSla(patch);
  const cert = signCertificate(state, 'NCPT1', {
    patchId: patch.id,
    facilityId: fac.id,
    besAssetId: patch.besAssetId,
    advisoryId: patch.advisoryId,
    status: patch.status,
    slaCompliance: patch.sla.complianceStatus,
    esig,
  });
  patch.certificate = cert.token;
  patch.approvedBy = actor.id;
  patch.approvedAt = esig.signedAt;

  appendAudit(state, {
    action: 'CIP007_PATCH_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'patch',
    resourceId: patch.id,
    summary: `Approved CIP-007 disposition (${patch.status}) for ${patch.advisoryId}`,
    details: { kid: cert.kid, complianceStatus: patch.sla.complianceStatus },
  });

  return { patch, certificate: cert.token, kid: cert.kid, esig };
}

function createAccessRevocation(state, input, actor) {
  const fac = getFacilityOrThrow(state, input.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);

  const rec = {
    id: input.id || randomId('rev'),
    facilityId: fac.id,
    regionalEntity: fac.regionalEntity,
    personnelName: String(input.personnelName || 'Grid Operator').trim(),
    employeeId: String(input.employeeId || 'EMP-0001').trim(),
    triggerType: String(input.triggerType || 'FOR_CAUSE_TERMINATION').toUpperCase(),
    triggeredAt: input.triggeredAt || new Date().toISOString(),
    revokedAt: input.revokedAt || null,
    hadInteractiveRemoteAccess: Boolean(input.hadInteractiveRemoteAccess),
    hadSharedAccounts: Boolean(input.hadSharedAccounts),
    sharedAccountPasswordRotated: Boolean(input.sharedAccountPasswordRotated),
    hadBcsiAccess: Boolean(input.hadBcsiAccess),
    bcsiAccessRevoked: Boolean(input.bcsiAccessRevoked),
    praVerified: input.praVerified !== false,
    status: 'PENDING_ATTESTATION',
    certificate: null,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  rec.evaluation = evaluateAccessRevocation(rec);
  state.revocations.unshift(rec);

  appendAudit(state, {
    action: 'CIP004_REVOCATION_LOGGED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'revocation',
    resourceId: rec.id,
    summary: `Logged CIP-004 ${rec.triggerType} access revocation for ${rec.personnelName}`,
    details: { slaHoursLimit: rec.evaluation.slaHoursLimit, compliant: rec.evaluation.compliant },
  });

  return rec;
}

function attestAccessRevocation(state, revocationId, input, actor) {
  const rec = (state.revocations || []).find((r) => r.id === revocationId);
  if (!rec) throw httpError(404, 'REVOCATION_NOT_FOUND', `CIP-004 revocation "${revocationId}" not found`);
  const fac = getFacilityOrThrow(state, rec.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);
  enforceDualControlSoD(rec.createdBy, actor, 'CIP-004 24-Hour Access Revocation Attestation');

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, [
    'CIP_004_ACCESS_REVOCATION_ATTESTED',
  ]);

  if (input.revokedAt) rec.revokedAt = input.revokedAt;
  else if (!rec.revokedAt) rec.revokedAt = new Date().toISOString();
  if (input.sharedAccountPasswordRotated !== undefined) {
    rec.sharedAccountPasswordRotated = Boolean(input.sharedAccountPasswordRotated);
  }
  if (input.bcsiAccessRevoked !== undefined) {
    rec.bcsiAccessRevoked = Boolean(input.bcsiAccessRevoked);
  }
  if (input.praVerified !== undefined) {
    rec.praVerified = Boolean(input.praVerified);
  }

  rec.evaluation = evaluateAccessRevocation(rec);
  if (!rec.evaluation.compliant && !input.attestWithSlaBreachNotice) {
    throw httpError(
      409,
      'REVOCATION_INCOMPLETE',
      `Cannot attest CIP-004 revocation: ${rec.evaluation.blockers.join('; ')}`
    );
  }

  const cert = signCertificate(state, 'NCAR1', {
    revocationId: rec.id,
    facilityId: fac.id,
    personnelName: rec.personnelName,
    triggerType: rec.triggerType,
    elapsedHours: rec.evaluation.elapsedHours,
    slaHoursLimit: rec.evaluation.slaHoursLimit,
    slaBreached: rec.evaluation.slaBreached,
    esig,
  });

  rec.status = rec.evaluation.slaBreached ? 'ATTESTED_WITH_SELF_REPORT' : 'ATTESTED';
  rec.certificate = cert.token;
  rec.attestedBy = actor.id;
  rec.attestedAt = esig.signedAt;

  appendAudit(state, {
    action: 'CIP004_REVOCATION_ATTESTED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'revocation',
    resourceId: rec.id,
    summary: `Attested CIP-004 revocation for ${rec.personnelName} (${rec.status})`,
    details: { kid: cert.kid, elapsedHours: rec.evaluation.elapsedHours },
  });

  return { revocation: rec, certificate: cert.token, kid: cert.kid, esig };
}

function submitBaselineRecord(state, input, actor) {
  const fac = getFacilityOrThrow(state, input.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);

  const rec = {
    id: input.id || randomId('bsl'),
    facilityId: fac.id,
    regionalEntity: fac.regionalEntity,
    besAssetId: String(input.besAssetId || '').trim().toUpperCase(),
    osFirmwareVersion: String(input.osFirmwareVersion || '').trim(),
    softwareInventory: Array.isArray(input.softwareInventory) ? input.softwareInventory : ['SEL-acSELerator-6.12'],
    logicalPorts: Array.isArray(input.logicalPorts) ? input.logicalPorts : ['TCP/20000-DNP3', 'TCP/443-HTTPS'],
    expectedBaselineSha256: String(input.expectedBaselineSha256 || '').trim().toLowerCase(),
    observedBaselineSha256: String(input.observedBaselineSha256 || '').trim().toLowerCase(),
    changeAuthorized: Boolean(input.changeAuthorized),
    testEnvValidated: Boolean(input.testEnvValidated),
    isTransientCyberAsset: Boolean(input.isTransientCyberAsset),
    tcaMalwareScanPassed: Boolean(input.tcaMalwareScanPassed),
    tcaAvSignatureAgeDays: Number(input.tcaAvSignatureAgeDays ?? 1),
    daysSinceLastActiveMonitor: Number(input.daysSinceLastActiveMonitor ?? 5),
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };

  rec.evaluation = evaluateBaselineChange(rec, fac.classification.impactRating);
  state.baselines.unshift(rec);

  appendAudit(state, {
    action: 'CIP010_BASELINE_SUBMITTED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'baseline',
    resourceId: rec.id,
    summary: `Submitted CIP-010 baseline/TCA check for ${rec.besAssetId} (passed=${rec.evaluation.passed})`,
    details: { passed: rec.evaluation.passed, driftDetected: rec.evaluation.driftDetected },
  });

  return rec;
}

function approveBaselineRecord(state, baselineId, input, actor) {
  const rec = (state.baselines || []).find((b) => b.id === baselineId);
  if (!rec) throw httpError(404, 'BASELINE_NOT_FOUND', `CIP-010 baseline "${baselineId}" not found`);
  const fac = getFacilityOrThrow(state, rec.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);
  enforceDualControlSoD(rec.createdBy, actor, 'CIP-010 Baseline / TCA Gate');

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, [
    'CIP_010_BASELINE_CHANGE_APPROVED',
  ]);

  if (input.changeAuthorized !== undefined) rec.changeAuthorized = Boolean(input.changeAuthorized);
  if (input.testEnvValidated !== undefined) rec.testEnvValidated = Boolean(input.testEnvValidated);
  if (input.tcaMalwareScanPassed !== undefined) rec.tcaMalwareScanPassed = Boolean(input.tcaMalwareScanPassed);
  if (input.tcaAvSignatureAgeDays !== undefined) rec.tcaAvSignatureAgeDays = Number(input.tcaAvSignatureAgeDays);
  if (input.promoteObservedToExpected) rec.expectedBaselineSha256 = rec.observedBaselineSha256;

  rec.evaluation = evaluateBaselineChange(rec, fac.classification.impactRating);
  if (!rec.evaluation.passed) {
    throw httpError(
      409,
      'BASELINE_GATE_FAILED',
      `CIP-010 baseline gate failed: ${rec.evaluation.defects.join('; ')}`
    );
  }

  const cert = signCertificate(state, 'NCBL1', {
    baselineId: rec.id,
    facilityId: fac.id,
    besAssetId: rec.besAssetId,
    expectedBaselineSha256: rec.expectedBaselineSha256,
    observedBaselineSha256: rec.observedBaselineSha256,
    isTransientCyberAsset: rec.isTransientCyberAsset,
    integrityScore: rec.evaluation.integrityScore,
    esig,
  });

  rec.status = 'APPROVED';
  rec.certificate = cert.token;
  rec.approvedBy = actor.id;
  rec.approvedAt = esig.signedAt;

  appendAudit(state, {
    action: 'CIP010_BASELINE_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'baseline',
    resourceId: rec.id,
    summary: `Approved CIP-010 baseline/TCA gate for ${rec.besAssetId}`,
    details: { kid: cert.kid, integrityScore: rec.evaluation.integrityScore },
  });

  return { baseline: rec, certificate: cert.token, kid: cert.kid, esig };
}

function createCip008Incident(state, input, actor) {
  const fac = getFacilityOrThrow(state, input.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);

  const inc = {
    id: input.id || randomId('inc'),
    facilityId: fac.id,
    regionalEntity: fac.regionalEntity,
    title: String(input.title || 'BES Cyber Security Event').trim(),
    classification: String(input.classification || 'REPORTABLE_CYBER_INCIDENT').toUpperCase(),
    affectedAssetId: String(input.affectedAssetId || 'BCA-SUB500-001').trim().toUpperCase(),
    determinedAt: input.determinedAt || new Date().toISOString(),
    reportedToEisacAt: input.reportedToEisacAt || null,
    eisacRefNumber: input.eisacRefNumber ? String(input.eisacRefNumber).trim() : null,
    cisaRefNumber: input.cisaRefNumber ? String(input.cisaRefNumber).trim() : null,
    containmentSummary: input.containmentSummary ? String(input.containmentSummary).trim() : '',
    status: 'OPEN',
    certificate: null,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  inc.sla = evaluateCip008IncidentSla(inc);
  state.incidents.unshift(inc);

  appendAudit(state, {
    action: 'CIP008_INCIDENT_OPENED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'incident',
    resourceId: inc.id,
    summary: `Opened CIP-008 ${inc.classification} on ${fac.name}: ${inc.title}`,
    details: { slaMinutesLimit: inc.sla.slaMinutesLimit, slaBreached: inc.sla.slaBreached },
  });

  return inc;
}

function closeCip008Incident(state, incidentId, input, actor) {
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) throw httpError(404, 'INCIDENT_NOT_FOUND', `CIP-008 incident "${incidentId}" not found`);
  const fac = getFacilityOrThrow(state, inc.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);
  enforceDualControlSoD(inc.createdBy, actor, 'CIP-008 E-ISAC / CISA Incident Closure');

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, [
    'CIP_008_EISAC_INCIDENT_CLOSED',
  ]);

  if (input.eisacRefNumber) inc.eisacRefNumber = String(input.eisacRefNumber).trim();
  if (input.cisaRefNumber) inc.cisaRefNumber = String(input.cisaRefNumber).trim();
  if (input.reportedToEisacAt) inc.reportedToEisacAt = input.reportedToEisacAt;
  else if (!inc.reportedToEisacAt) inc.reportedToEisacAt = new Date().toISOString();
  if (input.containmentSummary) inc.containmentSummary = String(input.containmentSummary).trim();

  if (!inc.eisacRefNumber || !inc.cisaRefNumber) {
    throw httpError(
      409,
      'EISAC_CISA_REF_REQUIRED',
      'CIP-008-6 R4 requires both E-ISAC and CISA notification reference numbers prior to closure'
    );
  }

  inc.sla = evaluateCip008IncidentSla(inc);
  const cert = signCertificate(state, 'NCIN1', {
    incidentId: inc.id,
    facilityId: fac.id,
    classification: inc.classification,
    eisacRefNumber: inc.eisacRefNumber,
    cisaRefNumber: inc.cisaRefNumber,
    elapsedMinutes: inc.sla.elapsedMinutes,
    slaBreached: inc.sla.slaBreached,
    esig,
  });

  inc.status = 'CLOSED';
  inc.certificate = cert.token;
  inc.closedBy = actor.id;
  inc.closedAt = esig.signedAt;

  appendAudit(state, {
    action: 'CIP008_INCIDENT_CLOSED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'incident',
    resourceId: inc.id,
    summary: `Closed CIP-008 incident ${inc.id} (E-ISAC ${inc.eisacRefNumber}, CISA ${inc.cisaRefNumber})`,
    details: { kid: cert.kid, elapsedMinutes: inc.sla.elapsedMinutes },
  });

  return { incident: inc, certificate: cert.token, kid: cert.kid, esig };
}

function createSupplyChainVendor(state, input, actor) {
  const fac = getFacilityOrThrow(state, input.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);

  const vendor = {
    id: input.id || randomId('vnd'),
    facilityId: fac.id,
    regionalEntity: fac.regionalEntity,
    vendorName: String(input.vendorName || 'OT Relay Vendor').trim(),
    productLine: String(input.productLine || 'Protective Relay / EMS SCADA').trim(),
    incidentNotificationClause: Boolean(input.incidentNotificationClause),
    coordinatedResponseClause: Boolean(input.coordinatedResponseClause),
    accessRevocationNoticeClause: Boolean(input.accessRevocationNoticeClause),
    vulnDisclosureClause: Boolean(input.vulnDisclosureClause),
    softwareIntegrityClause: Boolean(input.softwareIntegrityClause),
    vendorRemoteAccessClause: Boolean(input.vendorRemoteAccessClause),
    status: 'PENDING_REVIEW',
    certificate: null,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  vendor.evaluation = evaluateSupplyChainVendor(vendor);
  state.vendors.unshift(vendor);

  appendAudit(state, {
    action: 'CIP013_VENDOR_SUBMITTED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'vendor',
    resourceId: vendor.id,
    summary: `Submitted CIP-013 vendor ${vendor.vendorName} (score ${vendor.evaluation.score}%)`,
    details: { passed: vendor.evaluation.passed, riskTier: vendor.evaluation.riskTier },
  });

  return vendor;
}

function approveSupplyChainVendor(state, vendorId, input, actor) {
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) throw httpError(404, 'VENDOR_NOT_FOUND', `CIP-013 vendor "${vendorId}" not found`);
  const fac = getFacilityOrThrow(state, vendor.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);
  enforceDualControlSoD(vendor.createdBy, actor, 'CIP-013 Supply Chain Vendor Approval');

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, [
    'CIP_013_VENDOR_RISK_APPROVED',
  ]);

  const clauseKeys = [
    'incidentNotificationClause',
    'coordinatedResponseClause',
    'accessRevocationNoticeClause',
    'vulnDisclosureClause',
    'softwareIntegrityClause',
    'vendorRemoteAccessClause',
  ];
  for (const k of clauseKeys) {
    if (input[k] !== undefined) vendor[k] = Boolean(input[k]);
  }
  vendor.evaluation = evaluateSupplyChainVendor(vendor);
  if (!vendor.evaluation.passed) {
    throw httpError(
      409,
      'CIP013_CLAUSES_MISSING',
      `Cannot approve CIP-013 vendor with missing clauses: ${vendor.evaluation.missingClauses.join('; ')}`
    );
  }

  const cert = signCertificate(state, 'NCSC1', {
    vendorId: vendor.id,
    facilityId: fac.id,
    vendorName: vendor.vendorName,
    productLine: vendor.productLine,
    score: vendor.evaluation.score,
    esig,
  });
  vendor.status = 'APPROVED';
  vendor.certificate = cert.token;
  vendor.approvedBy = actor.id;
  vendor.approvedAt = esig.signedAt;

  appendAudit(state, {
    action: 'CIP013_VENDOR_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'vendor',
    resourceId: vendor.id,
    summary: `Approved CIP-013 vendor ${vendor.vendorName}`,
    details: { kid: cert.kid, score: vendor.evaluation.score },
  });

  return { vendor, certificate: cert.token, kid: cert.kid, esig };
}

function createTfeWaiver(state, input, actor) {
  const fac = getFacilityOrThrow(state, input.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);

  const exceptionCode = String(input.exceptionCode || 'LEGACY_RELAY_PATCH_TFE').trim().toUpperCase();
  if (NON_WAIVABLE_CODES.has(exceptionCode)) {
    throw httpError(
      403,
      'NON_WAIVABLE_STATUTORY_MANDATE',
      `FERC/NERC CIP prohibits Technical Feasibility Exceptions for "${exceptionCode}"`
    );
  }

  const waiver = {
    id: input.id || randomId('tfe'),
    facilityId: fac.id,
    regionalEntity: fac.regionalEntity,
    exceptionCode,
    cipRequirement: String(input.cipRequirement || 'CIP-007-6 R2.3').trim(),
    compensatingControls: String(input.compensatingControls || '').trim(),
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  if (waiver.compensatingControls.length < 12) {
    throw httpError(400, 'COMPENSATING_CONTROLS_REQUIRED', 'TFE requires documented compensating controls (min 12 chars)');
  }
  state.waivers.unshift(waiver);

  appendAudit(state, {
    action: 'CIP_TFE_CREATED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Requested TFE ${waiver.exceptionCode} (${waiver.cipRequirement}) for ${fac.id}`,
    details: { exceptionCode: waiver.exceptionCode },
  });

  return waiver;
}

function approveTfeWaiver(state, waiverId, input, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw httpError(404, 'WAIVER_NOT_FOUND', `TFE waiver "${waiverId}" not found`);
  const fac = getFacilityOrThrow(state, waiver.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);
  assertNotFrozen(state, fac.regionalEntity);
  enforceDualControlSoD(waiver.createdBy, actor, 'CIP Technical Feasibility Exception (TFE)');

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, [
    'CIP_TFE_WAIVER_APPROVED',
  ]);

  const cert = signCertificate(state, 'NCWA1', {
    waiverId: waiver.id,
    facilityId: fac.id,
    exceptionCode: waiver.exceptionCode,
    cipRequirement: waiver.cipRequirement,
    expiresAt: waiver.expiresAt,
    esig,
  });

  waiver.status = 'APPROVED';
  waiver.certificate = cert.token;
  waiver.approvedBy = actor.id;
  waiver.approvedAt = esig.signedAt;

  appendAudit(state, {
    action: 'CIP_TFE_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Approved TFE ${waiver.exceptionCode} for ${fac.id}`,
    details: { kid: cert.kid },
  });

  return { waiver, certificate: cert.token, kid: cert.kid, esig };
}

function setGovernanceFreeze(state, input, actor) {
  if (!state.governance) state.governance = { globalFreeze: { active: false }, regionFreezes: {} };
  const regionalEntity = input.regionalEntity ? String(input.regionalEntity).trim().toUpperCase() : null;
  const active = Boolean(input.active);
  const reason = String(input.reason || 'FERC / Regional Entity NERC CIP Compliance Audit Freeze').trim();
  const ts = new Date().toISOString();

  if (regionalEntity) {
    if (!VALID_REGIONAL_ENTITIES.has(regionalEntity)) {
      throw httpError(400, 'INVALID_REGIONAL_ENTITY', `Unsupported Regional Entity "${regionalEntity}"`);
    }
    enforceRegionScope(actor, regionalEntity);
    state.governance.regionFreezes[regionalEntity] = {
      active,
      reason,
      updatedBy: actor.id,
      updatedAt: ts,
    };
  } else {
    state.governance.globalFreeze = {
      active,
      reason,
      updatedBy: actor.id,
      updatedAt: ts,
    };
  }

  appendAudit(state, {
    action: active ? 'GOVERNANCE_FREEZE_ENABLED' : 'GOVERNANCE_FREEZE_RELEASED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: regionalEntity || 'ALL',
    resourceType: 'governance',
    resourceId: regionalEntity || 'global',
    summary: `${active ? 'Enabled' : 'Released'} audit freeze for ${regionalEntity || 'GLOBAL'}: ${reason}`,
    details: { active, regionalEntity: regionalEntity || 'ALL' },
  });

  return state.governance;
}

function evaluateFacilityGate(state, facilityId, nowMs = Date.now()) {
  const fac = getFacilityOrThrow(state, facilityId);
  const blockers = [];
  const impact = fac.classification.impactRating;

  const globalFreeze = state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active;
  const regionFreeze =
    state.governance &&
    state.governance.regionFreezes &&
    state.governance.regionFreezes[fac.regionalEntity] &&
    state.governance.regionFreezes[fac.regionalEntity].active;

  const controls = (state.controls || []).filter((c) => c.facilityId === fac.id);
  const patches = (state.patches || []).filter((p) => p.facilityId === fac.id);
  const revocations = (state.revocations || []).filter((r) => r.facilityId === fac.id);
  const baselines = (state.baselines || []).filter((b) => b.facilityId === fac.id);
  const incidents = (state.incidents || []).filter((i) => i.facilityId === fac.id);
  const vendors = (state.vendors || []).filter((v) => v.facilityId === fac.id);

  if (!fac.cipSeniorManagerCertified) {
    blockers.push('CIP-002-5.1a BES Cyber System Classification pending CIP Senior Manager Ed25519 certification');
  }
  const nonCompliantControls = controls.filter((c) => c.status !== 'COMPLIANT');
  if (nonCompliantControls.length > 0) {
    blockers.push(`${nonCompliantControls.length} mandatory NERC CIP control(s) non-compliant`);
  }

  const overduePatches = patches.filter((p) => {
    const sla = evaluatePatchSla(p, nowMs);
    return sla.slaBreached || (p.applicable !== false && !p.installedAt && !p.mitigationApproved);
  });
  if (overduePatches.length > 0) {
    blockers.push(`${overduePatches.length} CIP-007 35-day security patch(es) overdue or unmitigated`);
  }

  const openRevocations = revocations.filter((r) => {
    const ev = evaluateAccessRevocation(r, nowMs);
    return !ev.compliant || r.status === 'PENDING_ATTESTATION';
  });
  if (openRevocations.length > 0) {
    blockers.push(`${openRevocations.length} CIP-004 24-hour access revocation(s) incomplete or unattested`);
  }

  const failedBaselines = baselines.filter((b) => {
    const ev = evaluateBaselineChange(b, impact);
    return !ev.passed || b.status !== 'APPROVED';
  });
  if (failedBaselines.length > 0) {
    blockers.push(`${failedBaselines.length} CIP-010 baseline configuration / TCA check(s) unapproved or drifted`);
  }

  const openIncidents = incidents.filter((i) => i.status !== 'CLOSED');
  if (openIncidents.length > 0) {
    blockers.push(`${openIncidents.length} open CIP-008 E-ISAC/CISA cyber incident(s)`);
  }

  const unapprovedVendors = vendors.filter((v) => v.status !== 'APPROVED' || !evaluateSupplyChainVendor(v).passed);
  if (fac.classification.requiresCip013SupplyChain && unapprovedVendors.length > 0) {
    blockers.push(`${unapprovedVendors.length} CIP-013 supply-chain vendor(s) missing mandatory 6-clause approval`);
  }

  const totalChecks = 7;
  const passedChecks = Math.max(0, totalChecks - blockers.length);
  const readinessScore = Math.round((passedChecks / totalChecks) * 100);
  const decision = globalFreeze || regionFreeze ? 'FROZEN' : blockers.length === 0 ? 'PASS' : 'BLOCKED';

  const fercExposure = computeFercPenaltyExposure([fac], blockers.length, openIncidents);

  return {
    facilityId: fac.id,
    facilityName: fac.name,
    ncrId: fac.ncrId,
    espId: fac.espId,
    regionalEntity: fac.regionalEntity,
    impactRating: impact,
    decision,
    readinessScore,
    blockers,
    fercExposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function runPostureRadar(state, input, actor) {
  const nowMs = Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  if (
    !input.forceBypassCooldown &&
    state.lastRadarRunAt &&
    nowMs - new Date(state.lastRadarRunAt).getTime() < cooldownMs
  ) {
    throw httpError(
      429,
      'RADAR_COOLDOWN_ACTIVE',
      'NERC CIP Posture Radar is rate-limited to once per 24 hours per organization'
    );
  }

  const scopedFacilities = (state.facilities || []).filter((f) => canAccessRegion(actor, f.regionalEntity));
  const gates = scopedFacilities.map((f) => evaluateFacilityGate(state, f.id, nowMs));
  const passCount = gates.filter((g) => g.decision === 'PASS').length;
  const blockedCount = gates.filter((g) => g.decision !== 'PASS').length;
  const openViolations = gates.reduce((acc, g) => acc + g.blockers.length, 0);
  const openIncidents = (state.incidents || []).filter(
    (i) => i.status !== 'CLOSED' && canAccessRegion(actor, i.regionalEntity)
  );
  const portfolioExposure = computeFercPenaltyExposure(scopedFacilities, openViolations, openIncidents);

  const snapshot = {
    id: randomId('rad'),
    generatedAt: new Date(nowMs).toISOString(),
    generatedBy: actor.id,
    facilityCount: gates.length,
    passCount,
    blockedCount,
    openViolations,
    portfolioExposure,
    gates,
  };

  const cert = signCertificate(state, 'NCPR1', {
    radarId: snapshot.id,
    facilityCount: snapshot.facilityCount,
    passCount: snapshot.passCount,
    blockedCount: snapshot.blockedCount,
    openViolations: snapshot.openViolations,
    combinedExposureUsd: portfolioExposure.combinedExposureUsd,
    generatedAt: snapshot.generatedAt,
  });
  snapshot.certificate = cert.token;
  snapshot.kid = cert.kid;

  state.lastRadarRunAt = snapshot.generatedAt;
  if (!Array.isArray(state.radarSnapshots)) state.radarSnapshots = [];
  state.radarSnapshots.unshift(snapshot);
  state.radarSnapshots = state.radarSnapshots.slice(0, 30);

  appendAudit(state, {
    action: 'POSTURE_RADAR_EXECUTED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: actor.regionScope || 'ALL',
    resourceType: 'radar',
    resourceId: snapshot.id,
    summary: `Executed NERC CIP Posture Radar (${passCount}/${gates.length} PASS, ${openViolations} open findings)`,
    details: { kid: cert.kid, combinedExposureUsd: portfolioExposure.combinedExposureUsd },
  });

  return snapshot;
}

function createPortalInvite(state, input, actor) {
  const fac = getFacilityOrThrow(state, input.facilityId);
  enforceRegionScope(actor, fac.regionalEntity);

  const allowedPortalRoles = new Set(['REGIONAL_ENTITY_AUDITOR', 'FERC_INSPECTOR', 'OT_VENDOR_PARTNER']);
  const portalRole = String(input.portalRole || 'REGIONAL_ENTITY_AUDITOR').trim().toUpperCase();
  if (!allowedPortalRoles.has(portalRole)) {
    throw httpError(400, 'INVALID_PORTAL_ROLE', `Invalid portal role "${portalRole}"`);
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 8) {
    throw httpError(400, 'WEAK_PORTAL_PIN', 'Portal invite PIN must be at least 8 characters');
  }

  const invite = {
    id: input.id || randomId('inv'),
    facilityId: fac.id,
    regionalEntity: fac.regionalEntity,
    recipientName: String(input.recipientName || 'Regional Entity Audit Team').trim(),
    portalRole,
    pinHash: hashSecretPin(pin),
    status: 'ACTIVE',
    expiresAt: input.expiresAt || new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString(),
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.unshift(invite);

  appendAudit(state, {
    action: 'PORTAL_INVITE_CREATED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: fac.regionalEntity,
    resourceType: 'portal_invite',
    resourceId: invite.id,
    summary: `Created ${portalRole} portal invite for ${fac.id}`,
    details: { recipientName: invite.recipientName, portalRole },
  });

  return {
    id: invite.id,
    facilityId: invite.facilityId,
    regionalEntity: invite.regionalEntity,
    recipientName: invite.recipientName,
    portalRole: invite.portalRole,
    status: invite.status,
    expiresAt: invite.expiresAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw httpError(401, 'PORTAL_AUTH_FAILED', 'Invalid or revoked portal invite');
  }
  if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
    throw httpError(401, 'PORTAL_INVITE_EXPIRED', 'Portal invite has expired');
  }
  if (!verifySecretPin(pin, invite.pinHash)) {
    throw httpError(401, 'PORTAL_AUTH_FAILED', 'Invalid portal PIN');
  }
  const signed = signPortalToken(state, {
    inviteId: invite.id,
    facilityId: invite.facilityId,
    regionalEntity: invite.regionalEntity,
    portalRole: invite.portalRole,
    recipientName: invite.recipientName,
  });
  return {
    token: signed.token,
    jti: signed.payload.jti,
    expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
    facilityId: invite.facilityId,
    portalRole: invite.portalRole,
  };
}

function revokePortalTokenJti(state, jti, actorId = 'portal_user') {
  if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
  if (jti && !state.revokedJtis.includes(jti)) {
    state.revokedJtis.push(jti);
  }
  appendAudit(state, {
    action: 'PORTAL_TOKEN_REVOKED',
    actorId,
    actorRole: 'PORTAL',
    regionScope: 'ALL',
    resourceType: 'portal_token',
    resourceId: jti || 'unknown',
    summary: `Revoked portal session JTI ${jti}`,
  });
  return { revoked: true, jti };
}

function revokePortalInvite(state, inviteId, actor) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) throw httpError(404, 'INVITE_NOT_FOUND', `Portal invite "${inviteId}" not found`);
  enforceRegionScope(actor, invite.regionalEntity);
  invite.status = 'REVOKED';
  invite.revokedBy = actor.id;
  invite.revokedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'PORTAL_INVITE_REVOKED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: invite.regionalEntity,
    resourceType: 'portal_invite',
    resourceId: invite.id,
    summary: `Revoked portal invite ${invite.id}`,
  });
  return { id: invite.id, status: invite.status };
}

module.exports = {
  NON_WAIVABLE_CODES,
  httpError,
  assertNotFrozen,
  getFacilityOrThrow,
  enforceRegionScope,
  createFacility,
  certifyBesClassification,
  updateControlStatus,
  createPatchAssessment,
  approvePatchOrMitigation,
  createAccessRevocation,
  attestAccessRevocation,
  submitBaselineRecord,
  approveBaselineRecord,
  createCip008Incident,
  closeCip008Incident,
  createSupplyChainVendor,
  approveSupplyChainVendor,
  createTfeWaiver,
  approveTfeWaiver,
  setGovernanceFreeze,
  evaluateFacilityGate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalTokenJti,
  revokePortalInvite,
};
