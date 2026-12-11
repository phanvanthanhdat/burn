'use strict';

const {
  randomId,
  signCertificate,
  verifyActorEsigReauth,
  appendAudit,
  hashSecretPin,
  canAccessRegion,
} = require('./security');
const {
  validateVin,
  validateRxswin,
  validateUneceEMark,
  scanForDriverPii,
  evaluateTaraScenario,
  evaluateAnnex5Coverage,
  evaluateOtaIntegrity,
  computeFleetRecallExposure,
  createProgramBaselineControls,
} = require('./autosec-engine');

const NON_WAIVABLE_CODES = new Set([
  'MISSING_CSMS_CERT',
  'OPEN_RISK5_SEVERE_SAFETY_TARA',
  'OTA_ROLLBACK_UNVERIFIED',
  'OVERDUE_72H_TAA_INCIDENT',
  'CSMS-01',
  'CSMS-12',
]);

function assertNoDriverPii(payload) {
  const scan = scanForDriverPii(payload);
  if (scan.hasPii) {
    const err = new Error(`Driver/owner PII rejected from automotive compliance payload: ${scan.findings.join(', ')}`);
    err.status = 400;
    err.code = 'DRIVER_PII_BLOCKED';
    err.findings = scan.findings;
    throw err;
  }
}

function assertNotFrozen(state, region) {
  const gov = state.governance || {};
  if (gov.globalFreeze) {
    const err = new Error(`Type-approval & OTA release operations frozen globally: ${gov.globalFreezeReason || 'CSMS Freeze Active'}`);
    err.status = 423;
    err.code = 'CSMS_FREEZE_ACTIVE';
    throw err;
  }
  const r = String(region || '').toUpperCase();
  if (r && gov.regionFreezes && gov.regionFreezes[r]) {
    const err = new Error(`Region "${r}" frozen: ${gov.regionFreezes[r].reason || 'Regional Homologation Freeze'}`);
    err.status = 423;
    err.code = 'REGION_FREEZE_ACTIVE';
    throw err;
  }
}

function getProgramOrThrow(state, programId) {
  const prog = (state.programs || []).find((p) => p.id === programId);
  if (!prog) {
    const err = new Error(`Vehicle program "${programId}" not found`);
    err.status = 404;
    err.code = 'PROGRAM_NOT_FOUND';
    throw err;
  }
  return prog;
}

function createProgram(state, input, actor) {
  assertNoDriverPii(input);
  const region = String(input.region || 'EU_UNECE').toUpperCase();
  assertNotFrozen(state, region);

  const vinCheck = validateVin(input.referenceVin);
  if (!vinCheck.valid) {
    const err = new Error(vinCheck.reason);
    err.status = 400;
    err.code = 'INVALID_VIN';
    throw err;
  }
  const rxCheck = validateRxswin(input.rxswin);
  if (!rxCheck.valid) {
    const err = new Error(rxCheck.reason);
    err.status = 400;
    err.code = 'INVALID_RXSWIN';
    throw err;
  }
  const emarkCheck = validateUneceEMark(input.eMark);
  if (!emarkCheck.valid) {
    const err = new Error(emarkCheck.reason);
    err.status = 400;
    err.code = 'INVALID_EMARK';
    throw err;
  }

  const program = {
    id: input.id || randomId('prog'),
    name: String(input.name || 'Unnamed Vehicle Program').trim(),
    oemName: String(input.oemName || 'OEM Engineering').trim(),
    ecuArchitecture: String(input.ecuArchitecture || 'CENTRAL_ZONAL_SDV').trim(),
    region,
    uneceCategory: String(input.uneceCategory || 'M1').toUpperCase(),
    referenceVin: vinCheck.normalized,
    rxswin: rxCheck.normalized,
    eMark: emarkCheck.normalized,
    fleetSize: Math.max(0, Math.floor(Number(input.fleetSize || 10000))),
    perVehicleRemediationCents: Math.max(0, Math.floor(Number(input.perVehicleRemediationCents || 45000))),
    csmsCertified: false,
    csmsCertToken: null,
    csmsCertExpiresAt: null,
    csmsCertifiedBy: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.programs.push(program);
  const controls = createProgramBaselineControls(program.id, region, 'NOT_STARTED');
  state.controls.push(...controls);

  appendAudit(state, {
    action: 'PROGRAM_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: region,
    resourceType: 'program',
    resourceId: program.id,
    summary: `Registered vehicle program ${program.name} (${program.rxswin})`,
  });

  return { program, controls };
}

function updateControl(state, controlId, input, actor) {
  assertNoDriverPii(input);
  const ctrl = (state.controls || []).find((c) => c.id === controlId);
  if (!ctrl) {
    const err = new Error(`Control "${controlId}" not found`);
    err.status = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, ctrl.region);
  const status = String(input.status || '').toUpperCase();
  const allowed = new Set(['NOT_STARTED', 'IN_PROGRESS', 'PASS', 'FAIL']);
  if (!allowed.has(status)) {
    const err = new Error(`Invalid control status "${status}"`);
    err.status = 400;
    err.code = 'INVALID_CONTROL_STATUS';
    throw err;
  }
  ctrl.status = status;
  ctrl.evidenceRef = input.evidenceRef !== undefined ? String(input.evidenceRef || '') : ctrl.evidenceRef;
  ctrl.notes = input.notes !== undefined ? String(input.notes || '') : ctrl.notes;
  ctrl.updatedBy = actor ? actor.id : 'system';
  ctrl.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'CONTROL_UPDATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: ctrl.region,
    resourceType: 'control',
    resourceId: ctrl.id,
    summary: `Updated ${ctrl.code} to ${status}`,
  });

  return ctrl;
}

function certifyProgramCsms(state, programId, input, actor) {
  const prog = getProgramOrThrow(state, programId);
  assertNotFrozen(state, prog.region);

  // Dual-Control SoD: certifier cannot be the creator when enforceSoD applies
  if (prog.createdBy && actor && prog.createdBy === actor.id && actor.role !== 'ADMIN_OVERRIDE') {
    const err = new Error('Dual-Control Separation of Duties violation: CSMS certifier must differ from program author');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['CSMS_CERTIFICATE_APPROVED']);
  const validityDays = Math.min(1095, Math.max(30, Number(input.validityDays || 1095))); // UNECE R155 max 3 years
  const expiresAt = new Date(Date.now() + validityDays * 86400 * 1000).toISOString();

  const cert = signCertificate(state, 'ASCS1', {
    programId: prog.id,
    name: prog.name,
    eMark: prog.eMark,
    rxswin: prog.rxswin,
    region: prog.region,
    technicalService: String(input.technicalService || 'TUV-SUD-AUTO-CSMS'),
    esig,
    expiresAt,
  });

  prog.csmsCertified = true;
  prog.csmsCertToken = cert.token;
  prog.csmsCertKid = cert.kid;
  prog.csmsCertExpiresAt = expiresAt;
  prog.csmsCertifiedBy = actor.id;
  prog.csmsEsig = esig;

  appendAudit(state, {
    action: 'CSMS_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: prog.region,
    resourceType: 'program',
    resourceId: prog.id,
    summary: `Certified UNECE R155 CSMS for ${prog.name} (ASCS1)`,
  });

  return { program: prog, certificate: cert };
}

function createTaraThreat(state, input, actor) {
  assertNoDriverPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.region);

  const evaluation = evaluateTaraScenario(input);
  const record = {
    id: input.id || randomId('tara'),
    programId: prog.id,
    region: prog.region,
    assetName: String(input.assetName || 'Central Gateway ECU').trim(),
    damageScenario: String(input.damageScenario || '').trim(),
    threatScenario: String(input.threatScenario || '').trim(),
    r155Category: String(input.r155Category || '4.3.2').trim(),
    r155Mitigations: Array.isArray(input.r155Mitigations) ? input.r155Mitigations.map((m) => String(m).toUpperCase()) : [],
    securityControl: String(input.securityControl || '').trim(),
    evaluation,
    status: 'PENDING_REVIEW',
    approvalCertToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.taraThreats.push(record);

  appendAudit(state, {
    action: 'TARA_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: prog.region,
    resourceType: 'tara',
    resourceId: record.id,
    summary: `Recorded TARA threat ${record.assetName} (Risk ${evaluation.effectiveRiskValue}, ${evaluation.cal})`,
  });

  return record;
}

function approveTaraThreat(state, taraId, input, actor) {
  const threat = (state.taraThreats || []).find((t) => t.id === taraId);
  if (!threat) {
    const err = new Error(`TARA record "${taraId}" not found`);
    err.status = 404;
    err.code = 'TARA_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, threat.region);
  if (threat.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: TARA approver must differ from TARA author');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }

  if (input.postMitigationPotential) {
    threat.evaluation = evaluateTaraScenario({
      impact: threat.evaluation.impact,
      attackPotential: threat.evaluation.preMitigation.factors,
      postMitigationPotential: input.postMitigationPotential,
      attackVector: threat.evaluation.attackVector,
      riskTreatment: input.riskTreatment || threat.evaluation.riskTreatment,
    });
  }
  if (Array.isArray(input.r155Mitigations)) {
    threat.r155Mitigations = input.r155Mitigations.map((m) => String(m).toUpperCase());
  }

  if (threat.evaluation.blocksTypeApproval) {
    const err = new Error(
      `Cannot approve TARA with residual Risk ${threat.evaluation.effectiveRiskValue} or invalid treatment (${threat.evaluation.riskTreatment})`
    );
    err.status = 409;
    err.code = 'TARA_UNMITIGATED_HIGH_RISK';
    throw err;
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['TARA_RISK_APPROVED']);
  const cert = signCertificate(state, 'ASTA1', {
    taraId: threat.id,
    programId: threat.programId,
    assetName: threat.assetName,
    r155Category: threat.r155Category,
    cal: threat.evaluation.cal,
    residualRiskValue: threat.evaluation.effectiveRiskValue,
    esig,
  });

  threat.status = 'APPROVED';
  threat.approvedBy = actor.id;
  threat.approvedAt = new Date().toISOString();
  threat.approvalCertToken = cert.token;
  threat.esig = esig;

  appendAudit(state, {
    action: 'TARA_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: threat.region,
    resourceType: 'tara',
    resourceId: threat.id,
    summary: `Approved TARA ${threat.id} (${threat.evaluation.cal}, residual risk ${threat.evaluation.effectiveRiskValue})`,
  });

  return { tara: threat, certificate: cert };
}

function createOtaPackage(state, input, actor) {
  assertNoDriverPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.region);

  const check = evaluateOtaIntegrity({
    ...input,
    previousRxswin: input.previousRxswin || prog.rxswin,
  });

  const ota = {
    id: input.id || randomId('ota'),
    programId: prog.id,
    region: prog.region,
    ecuTarget: String(input.ecuTarget || 'ADAS_DOMAIN_CTRL').trim(),
    rxswin: String(input.rxswin || '').trim().toUpperCase(),
    previousRxswin: String(input.previousRxswin || prog.rxswin).trim().toUpperCase(),
    previousSecurityVersion: Number(input.previousSecurityVersion || 0),
    securityVersion: Number(input.securityVersion || 0),
    imageSha256: String(input.imageSha256 || '').trim().toLowerCase(),
    cryptographicSignaturePresent: Boolean(input.cryptographicSignaturePresent),
    minBatterySocPercent: Number(input.minBatterySocPercent ?? 0),
    affectsTypeApproval: Boolean(input.affectsTypeApproval),
    safetyRelevant: Boolean(input.safetyRelevant),
    requiresStandstillSafeState: Boolean(input.requiresStandstillSafeState),
    rollbackTested: Boolean(input.rollbackTested),
    userNotificationEnabled: Boolean(input.userNotificationEnabled),
    integrityCheck: check,
    status: check.passed ? 'PENDING_APPROVAL' : 'FAILED_INTEGRITY',
    releaseCertToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.otaPackages.push(ota);

  appendAudit(state, {
    action: 'OTA_PACKAGE_SUBMITTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: prog.region,
    resourceType: 'ota',
    resourceId: ota.id,
    summary: `Submitted OTA package ${ota.rxswin} for ${ota.ecuTarget} (${ota.status})`,
  });

  return ota;
}

function approveOtaPackage(state, otaId, input, actor) {
  const ota = (state.otaPackages || []).find((o) => o.id === otaId);
  if (!ota) {
    const err = new Error(`OTA package "${otaId}" not found`);
    err.status = 404;
    err.code = 'OTA_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, ota.region);
  if (ota.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: OTA release approver must differ from package submitter');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  if (!ota.integrityCheck || !ota.integrityCheck.passed) {
    const err = new Error('Cannot certify OTA package that failed UNECE R156 integrity / rollback checks');
    err.status = 409;
    err.code = 'OTA_INTEGRITY_FAILED';
    throw err;
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['RXSWIN_OTA_RELEASED']);
  const cert = signCertificate(state, 'ASOT1', {
    otaId: ota.id,
    programId: ota.programId,
    ecuTarget: ota.ecuTarget,
    rxswin: ota.rxswin,
    securityVersion: ota.securityVersion,
    imageSha256: ota.imageSha256,
    esig,
  });

  ota.status = 'APPROVED_RELEASED';
  ota.approvedBy = actor.id;
  ota.approvedAt = new Date().toISOString();
  ota.releaseCertToken = cert.token;
  ota.esig = esig;

  // Update program RXSWIN on approved release
  const prog = (state.programs || []).find((p) => p.id === ota.programId);
  if (prog) {
    prog.rxswin = ota.rxswin;
  }

  appendAudit(state, {
    action: 'OTA_RELEASE_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: ota.region,
    resourceType: 'ota',
    resourceId: ota.id,
    summary: `Approved UNECE R156 OTA release ${ota.rxswin} (ASOT1)`,
  });

  return { ota, certificate: cert };
}

function createSupplierCia(state, input, actor) {
  assertNoDriverPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.region);

  const rec = {
    id: input.id || randomId('cia'),
    programId: prog.id,
    region: prog.region,
    supplierName: String(input.supplierName || '').trim(),
    tier: String(input.tier || 'TIER_1').toUpperCase(),
    ecuSupplied: String(input.ecuSupplied || '').trim(),
    iso21434Certified: Boolean(input.iso21434Certified),
    tisaxLabel: String(input.tisaxLabel || 'AL3').toUpperCase(),
    psirtSlaHours: Number(input.psirtSlaHours || 24),
    sbomDelivered: Boolean(input.sbomDelivered),
    expiresAt: input.expiresAt || new Date(Date.now() + 365 * 86400 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    certToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  if (!rec.supplierName || !rec.ecuSupplied) {
    const err = new Error('supplierName and ecuSupplied are required');
    err.status = 400;
    err.code = 'INVALID_SUPPLIER_CIA';
    throw err;
  }

  state.supplierCias.push(rec);

  appendAudit(state, {
    action: 'SUPPLIER_CIA_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: prog.region,
    resourceType: 'supplier_cia',
    resourceId: rec.id,
    summary: `Created ISO 21434 Cl. 7 CIA for ${rec.supplierName} (${rec.ecuSupplied})`,
  });

  return rec;
}

function approveSupplierCia(state, ciaId, input, actor) {
  const rec = (state.supplierCias || []).find((c) => c.id === ciaId);
  if (!rec) {
    const err = new Error(`Supplier CIA "${ciaId}" not found`);
    err.status = 404;
    err.code = 'SUPPLIER_CIA_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, rec.region);
  if (rec.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: CIA approver must differ from creator');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  if (!rec.iso21434Certified || !rec.sbomDelivered || rec.psirtSlaHours > 72) {
    const err = new Error('Supplier CIA requires ISO 21434 capability, SBOM delivery, and <=72h PSIRT SLA');
    err.status = 409;
    err.code = 'SUPPLIER_CIA_NONCOMPLIANT';
    throw err;
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['SUPPLIER_CIA_ATTESTED']);
  const cert = signCertificate(state, 'ASCI1', {
    ciaId: rec.id,
    programId: rec.programId,
    supplierName: rec.supplierName,
    ecuSupplied: rec.ecuSupplied,
    tisaxLabel: rec.tisaxLabel,
    psirtSlaHours: rec.psirtSlaHours,
    esig,
  });

  rec.status = 'APPROVED';
  rec.approvedBy = actor.id;
  rec.approvedAt = new Date().toISOString();
  rec.certToken = cert.token;
  rec.esig = esig;

  appendAudit(state, {
    action: 'SUPPLIER_CIA_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: rec.region,
    resourceType: 'supplier_cia',
    resourceId: rec.id,
    summary: `Attested ISO 21434 Cl. 7 CIA for ${rec.supplierName} (ASCI1)`,
  });

  return { supplierCia: rec, certificate: cert };
}

function createPsirtIncident(state, input, actor) {
  assertNoDriverPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.region);

  const severity = String(input.severity || 'HIGH').toUpperCase();
  const detectedAt = input.detectedAt || new Date().toISOString();
  const taaNotifyDeadlineAt = new Date(new Date(detectedAt).getTime() + 72 * 3600 * 1000).toISOString();

  const inc = {
    id: input.id || randomId('psirt'),
    programId: prog.id,
    region: prog.region,
    cveId: String(input.cveId || 'CVE-2026-00000').trim().toUpperCase(),
    ecuAffected: String(input.ecuAffected || 'TCU_TELEMATICS').trim(),
    severity,
    cvssScore: Number(input.cvssScore || 7.5),
    activelyExploited: Boolean(input.activelyExploited),
    summary: String(input.summary || '').trim(),
    detectedAt,
    taaNotifyDeadlineAt,
    taaNotifiedAt: input.taaNotifiedAt || null,
    remediationOtaId: null,
    fleetPatchedPercent: Number(input.fleetPatchedPercent || 0),
    status: 'OPEN',
    closureCertToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.psirtIncidents.push(inc);

  appendAudit(state, {
    action: 'PSIRT_INCIDENT_OPENED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: prog.region,
    resourceType: 'psirt_incident',
    resourceId: inc.id,
    summary: `Opened ${severity} PSIRT/VSOC incident ${inc.cveId} on ${inc.ecuAffected}`,
  });

  return inc;
}

function closePsirtIncident(state, incidentId, input, actor) {
  const inc = (state.psirtIncidents || []).find((i) => i.id === incidentId);
  if (!inc) {
    const err = new Error(`PSIRT incident "${incidentId}" not found`);
    err.status = 404;
    err.code = 'INCIDENT_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, inc.region);
  if (inc.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: PSIRT closer must differ from reporter');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }

  const fleetPatchedPercent = Number(input.fleetPatchedPercent ?? inc.fleetPatchedPercent ?? 0);
  if (fleetPatchedPercent < 95) {
    const err = new Error(`UNECE R155 §7.2.2.2 closure requires >=95% fleet remediation verification (got ${fleetPatchedPercent}%)`);
    err.status = 409;
    err.code = 'INSUFFICIENT_FLEET_REMEDIATION';
    throw err;
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['PSIRT_INCIDENT_CLOSED']);
  const cert = signCertificate(state, 'ASPS1', {
    incidentId: inc.id,
    programId: inc.programId,
    cveId: inc.cveId,
    severity: inc.severity,
    fleetPatchedPercent,
    remediationOtaId: input.remediationOtaId || inc.remediationOtaId || null,
    esig,
  });

  inc.status = 'CLOSED';
  inc.fleetPatchedPercent = fleetPatchedPercent;
  inc.remediationOtaId = input.remediationOtaId || inc.remediationOtaId || null;
  inc.taaNotifiedAt = input.taaNotifiedAt || inc.taaNotifiedAt || new Date().toISOString();
  inc.closedBy = actor.id;
  inc.closedAt = new Date().toISOString();
  inc.closureCertToken = cert.token;
  inc.esig = esig;

  appendAudit(state, {
    action: 'PSIRT_INCIDENT_CLOSED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: inc.region,
    resourceType: 'psirt_incident',
    resourceId: inc.id,
    summary: `Closed PSIRT incident ${inc.cveId} with ${fleetPatchedPercent}% fleet patched (ASPS1)`,
  });

  return { incident: inc, certificate: cert };
}

function createPentest(state, input, actor) {
  assertNoDriverPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.region);

  const pt = {
    id: input.id || randomId('pt'),
    programId: prog.id,
    region: prog.region,
    labName: String(input.labName || 'Accredited ISO 17025 AutoSec Lab').trim(),
    scope: String(input.scope || 'CAN-FD, Automotive Ethernet DoIP, BLE/UWB, TCU').trim(),
    targetCal: String(input.targetCal || 'CAL4').toUpperCase(),
    fuzzingHours: Number(input.fuzzingHours || 120),
    openCriticalFindings: Number(input.openCriticalFindings || 0),
    openHighFindings: Number(input.openHighFindings || 0),
    status: 'PENDING_CERTIFICATION',
    certToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.pentests.push(pt);
  appendAudit(state, {
    action: 'PENTEST_RECORDED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: prog.region,
    resourceType: 'pentest',
    resourceId: pt.id,
    summary: `Recorded ISO 21434 Cl. 11 pentest by ${pt.labName} (${pt.fuzzingHours}h fuzzing)`,
  });
  return pt;
}

function certifyPentest(state, pentestId, input, actor) {
  const pt = (state.pentests || []).find((p) => p.id === pentestId);
  if (!pt) {
    const err = new Error(`Pentest "${pentestId}" not found`);
    err.status = 404;
    err.code = 'PENTEST_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, pt.region);
  if (pt.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: Pentest certifier must differ from submitter');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  if (pt.openCriticalFindings > 0 || pt.openHighFindings > 0) {
    const err = new Error('Cannot certify Cl. 11 Pentest while Critical or High findings remain open');
    err.status = 409;
    err.code = 'PENTEST_OPEN_FINDINGS';
    throw err;
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['PENTEST_VERIFIED']);
  const cert = signCertificate(state, 'ASPN1', {
    pentestId: pt.id,
    programId: pt.programId,
    labName: pt.labName,
    targetCal: pt.targetCal,
    fuzzingHours: pt.fuzzingHours,
    esig,
  });

  pt.status = 'CERTIFIED';
  pt.certifiedBy = actor.id;
  pt.certifiedAt = new Date().toISOString();
  pt.certToken = cert.token;
  pt.esig = esig;

  appendAudit(state, {
    action: 'PENTEST_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: pt.region,
    resourceType: 'pentest',
    resourceId: pt.id,
    summary: `Certified ISO 21434 Cl. 11 Pentest ${pt.id} (ASPN1)`,
  });

  return { pentest: pt, certificate: cert };
}

function createWaiver(state, input, actor) {
  assertNoDriverPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.region);

  const targetCode = String(input.targetCode || '').trim().toUpperCase();
  if (!targetCode) {
    const err = new Error('targetCode is required for waiver');
    err.status = 400;
    err.code = 'INVALID_WAIVER';
    throw err;
  }
  if (NON_WAIVABLE_CODES.has(targetCode)) {
    const err = new Error(`Statutory UNECE R155/R156 requirement "${targetCode}" is non-waivable`);
    err.status = 403;
    err.code = 'NON_WAIVABLE_STATUTORY_CONTROL';
    throw err;
  }

  const days = Math.min(90, Math.max(1, Number(input.durationDays || 30)));
  const waiver = {
    id: input.id || randomId('wav'),
    programId: prog.id,
    region: prog.region,
    targetCode,
    justification: String(input.justification || '').trim(),
    compensatingControl: String(input.compensatingControl || '').trim(),
    expiresAt: new Date(Date.now() + days * 86400 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    certToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  if (!waiver.justification || !waiver.compensatingControl) {
    const err = new Error('justification and compensatingControl are required');
    err.status = 400;
    err.code = 'INVALID_WAIVER';
    throw err;
  }

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'WAIVER_REQUESTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: prog.region,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Requested bounded waiver for ${targetCode} on ${prog.name}`,
  });

  return waiver;
}

function approveWaiver(state, waiverId, input, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver "${waiverId}" not found`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, waiver.region);
  if (waiver.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: Waiver approver must differ from requester');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['CYBER_WAIVER_APPROVED']);
  const cert = signCertificate(state, 'ASWA1', {
    waiverId: waiver.id,
    programId: waiver.programId,
    targetCode: waiver.targetCode,
    expiresAt: waiver.expiresAt,
    esig,
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = actor.id;
  waiver.approvedAt = new Date().toISOString();
  waiver.certToken = cert.token;
  waiver.esig = esig;

  appendAudit(state, {
    action: 'WAIVER_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: waiver.region,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Approved bounded waiver ${waiver.id} for ${waiver.targetCode} (ASWA1)`,
  });

  return { waiver, certificate: cert };
}

function setGovernanceFreeze(state, input, actor) {
  if (!state.governance) state.governance = { globalFreeze: false, globalFreezeReason: null, regionFreezes: {} };
  const scope = String(input.scope || 'GLOBAL').toUpperCase();
  const active = Boolean(input.active);
  const reason = String(input.reason || 'CSMS / Type-Approval Freeze').trim();

  if (scope === 'GLOBAL') {
    state.governance.globalFreeze = active;
    state.governance.globalFreezeReason = active ? reason : null;
  } else {
    if (!state.governance.regionFreezes) state.governance.regionFreezes = {};
    if (active) {
      state.governance.regionFreezes[scope] = { active: true, reason, setBy: actor.id, setAt: new Date().toISOString() };
    } else {
      delete state.governance.regionFreezes[scope];
    }
  }

  appendAudit(state, {
    action: active ? 'GOVERNANCE_FREEZE_ENABLED' : 'GOVERNANCE_FREEZE_RELEASED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: scope === 'GLOBAL' ? 'ALL' : scope,
    resourceType: 'governance',
    resourceId: scope,
    summary: `${active ? 'Enabled' : 'Released'} ${scope} freeze: ${reason}`,
  });

  return state.governance;
}

function evaluateProgramGate(state, programId, nowMs = Date.now()) {
  const prog = getProgramOrThrow(state, programId);
  const gov = state.governance || {};
  const frozenGlobal = Boolean(gov.globalFreeze);
  const frozenRegion = Boolean(gov.regionFreezes && gov.regionFreezes[prog.region]);

  const controls = (state.controls || []).filter((c) => c.programId === prog.id);
  const threats = (state.taraThreats || []).filter((t) => t.programId === prog.id);
  const otas = (state.otaPackages || []).filter((o) => o.programId === prog.id);
  const cias = (state.supplierCias || []).filter((c) => c.programId === prog.id);
  const incidents = (state.psirtIncidents || []).filter((i) => i.programId === prog.id);
  const pentests = (state.pentests || []).filter((p) => p.programId === prog.id);
  const activeWaivers = (state.waivers || []).filter(
    (w) => w.programId === prog.id && w.status === 'APPROVED' && new Date(w.expiresAt).getTime() > nowMs
  );
  const waivedCodes = new Set(activeWaivers.map((w) => w.targetCode));

  const blockers = [];

  if (frozenGlobal) {
    blockers.push({ code: 'GLOBAL_FREEZE_ACTIVE', severity: 'CRITICAL', message: gov.globalFreezeReason || 'Global CSMS Freeze active' });
  }
  if (frozenRegion) {
    blockers.push({ code: 'REGION_FREEZE_ACTIVE', severity: 'CRITICAL', message: gov.regionFreezes[prog.region].reason || 'Regional Freeze active' });
  }

  if (!prog.csmsCertified || !prog.csmsCertToken) {
    blockers.push({ code: 'MISSING_CSMS_CERT', severity: 'CRITICAL', message: 'UNECE R155 CSMS Certificate of Compliance (ASCS1) missing' });
  } else if (prog.csmsCertExpiresAt && new Date(prog.csmsCertExpiresAt).getTime() < nowMs) {
    blockers.push({ code: 'CSMS_CERT_EXPIRED', severity: 'CRITICAL', message: 'UNECE R155 CSMS Certificate expired' });
  }

  const failingControls = controls.filter((c) => c.status !== 'PASS' && !waivedCodes.has(c.code));
  for (const fc of failingControls) {
    blockers.push({
      code: `CONTROL_${fc.code}_NOT_PASS`,
      severity: fc.statutoryCritical ? 'CRITICAL' : 'HIGH',
      message: `${fc.code} (${fc.standard}) is ${fc.status}`,
    });
  }

  const openHighTaras = threats.filter((t) => t.status !== 'APPROVED' || (t.evaluation && t.evaluation.blocksTypeApproval));
  for (const t of openHighTaras) {
    blockers.push({
      code: 'OPEN_HIGH_RISK_TARA',
      severity: 'CRITICAL',
      message: `TARA "${t.assetName}" has residual risk ${t.evaluation.effectiveRiskValue} (${t.status})`,
    });
  }

  const failedOtas = otas.filter((o) => o.status === 'FAILED_INTEGRITY');
  for (const o of failedOtas) {
    blockers.push({
      code: 'OTA_INTEGRITY_FAILED',
      severity: 'CRITICAL',
      message: `OTA package ${o.rxswin} failed UNECE R156 integrity/rollback verification`,
    });
  }

  const openIncidents = incidents.filter((i) => i.status !== 'CLOSED' && (i.severity === 'CRITICAL' || i.severity === 'HIGH'));
  for (const inc of openIncidents) {
    const overdue = !inc.taaNotifiedAt && new Date(inc.taaNotifyDeadlineAt).getTime() < nowMs;
    blockers.push({
      code: overdue ? 'OVERDUE_72H_TAA_INCIDENT' : 'OPEN_PSIRT_INCIDENT',
      severity: 'CRITICAL',
      message: `Open ${inc.severity} PSIRT incident ${inc.cveId} on ${inc.ecuAffected}`,
    });
  }

  const nonCompliantCias = cias.filter(
    (c) => c.status !== 'APPROVED' || new Date(c.expiresAt).getTime() < nowMs
  );
  for (const c of nonCompliantCias) {
    blockers.push({
      code: 'SUPPLIER_CIA_GAP',
      severity: 'HIGH',
      message: `Tier-1/2 Supplier CIA for ${c.supplierName} is ${c.status}`,
    });
  }

  const certifiedPentest = pentests.find((p) => p.status === 'CERTIFIED');
  if (!certifiedPentest) {
    blockers.push({
      code: 'MISSING_CL11_PENTEST',
      severity: 'HIGH',
      message: 'No certified ISO/SAE 21434 Cl. 11 penetration/fuzz test (ASPN1) on file',
    });
  }

  const annex5 = evaluateAnnex5Coverage(threats);
  const exposure = computeFleetRecallExposure({
    fleetSize: prog.fleetSize,
    perVehicleRemediationCents: prog.perVehicleRemediationCents,
    regulatoryPenaltyCents: blockers.length > 0 ? 500000000 : 0, // EUR 5M UNECE/EU market-surveillance exposure
    dealerDowntimeCents: blockers.length > 0 ? prog.fleetSize * 5000 : 0,
  });

  let decision = 'PASS';
  let httpStatus = 200;
  if (frozenGlobal || frozenRegion) {
    decision = 'FROZEN';
    httpStatus = 423;
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
    httpStatus = 451;
  }

  return {
    programId: prog.id,
    name: prog.name,
    region: prog.region,
    eMark: prog.eMark,
    rxswin: prog.rxswin,
    decision,
    httpStatus,
    blockers,
    activeWaiversCount: activeWaivers.length,
    controlsSummary: {
      total: controls.length,
      passed: controls.filter((c) => c.status === 'PASS').length,
      waived: controls.filter((c) => c.status !== 'PASS' && waivedCodes.has(c.code)).length,
    },
    annex5Summary: annex5,
    financialExposure: exposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function runPostureRadar(state, actor, options = {}) {
  const nowMs = options.nowMs || Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  if (state.lastRadarRunAt && !options.ignoreCooldown) {
    const elapsed = nowMs - new Date(state.lastRadarRunAt).getTime();
    if (elapsed < cooldownMs) {
      const err = new Error('Posture Radar is rate-limited to once per 24 hours');
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      err.retryAfterSeconds = Math.ceil((cooldownMs - elapsed) / 1000);
      throw err;
    }
  }

  const programs = (state.programs || []).filter((p) => canAccessRegion(actor, p.region));
  const evaluations = programs.map((p) => evaluateProgramGate(state, p.id, nowMs));
  const summary = {
    runId: randomId('rad'),
    runAt: new Date(nowMs).toISOString(),
    totalPrograms: evaluations.length,
    passedPrograms: evaluations.filter((e) => e.decision === 'PASS').length,
    blockedPrograms: evaluations.filter((e) => e.decision === 'BLOCKED').length,
    frozenPrograms: evaluations.filter((e) => e.decision === 'FROZEN').length,
    evaluations,
  };

  const cert = signCertificate(state, 'ASPR1', {
    runId: summary.runId,
    runAt: summary.runAt,
    totalPrograms: summary.totalPrograms,
    passedPrograms: summary.passedPrograms,
    blockedPrograms: summary.blockedPrograms,
    actorId: actor ? actor.id : 'system',
  });

  state.lastRadarRunAt = summary.runAt;
  state.radarHistory = state.radarHistory || [];
  state.radarHistory.unshift({ ...summary, certToken: cert.token, kid: cert.kid });
  state.radarHistory = state.radarHistory.slice(0, 30);

  appendAudit(state, {
    action: 'POSTURE_RADAR_EXECUTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: actor ? actor.regionScope : 'ALL',
    resourceType: 'radar',
    resourceId: summary.runId,
    summary: `Executed 24h CSMS/SUMS Posture Radar (${summary.passedPrograms}/${summary.totalPrograms} PASS)`,
  });

  return { summary, certificate: cert };
}

function createPortalInvite(state, input, actor) {
  assertNoDriverPii(input);
  const allowedRoles = new Set(['TYPE_APPROVAL_TECH_SERVICE', 'TIER1_SUPPLIER', 'OEM_HOMOLOGATION_AUDITOR']);
  const partnerRole = String(input.partnerRole || 'TYPE_APPROVAL_TECH_SERVICE').toUpperCase();
  if (!allowedRoles.has(partnerRole)) {
    const err = new Error(`Invalid external portal partnerRole "${partnerRole}"`);
    err.status = 400;
    err.code = 'INVALID_PARTNER_ROLE';
    throw err;
  }
  const programIds = Array.isArray(input.programIds) ? input.programIds.filter(Boolean) : [];
  if (programIds.length === 0) {
    const err = new Error('At least one programId is required for external portal scope');
    err.status = 400;
    err.code = 'MISSING_PORTAL_SCOPE';
    throw err;
  }
  for (const pid of programIds) getProgramOrThrow(state, pid);

  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    const err = new Error('External portal PIN must be at least 6 characters');
    err.status = 400;
    err.code = 'WEAK_PORTAL_PIN';
    throw err;
  }

  const invite = {
    id: input.id || randomId('inv'),
    partnerName: String(input.partnerName || 'External Technical Service').trim(),
    partnerRole,
    programIds,
    pinHash: hashSecretPin(pin),
    status: 'ACTIVE',
    expiresAt: input.expiresAt || new Date(Date.now() + 14 * 86400 * 1000).toISOString(),
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.portalInvites.push(invite);
  appendAudit(state, {
    action: 'PORTAL_INVITE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    summary: `Issued external portal invite ${invite.id} for ${invite.partnerName} (${partnerRole})`,
  });

  return {
    id: invite.id,
    partnerName: invite.partnerName,
    partnerRole: invite.partnerRole,
    programIds: invite.programIds,
    status: invite.status,
    expiresAt: invite.expiresAt,
  };
}

module.exports = {
  NON_WAIVABLE_CODES,
  assertNoDriverPii,
  assertNotFrozen,
  getProgramOrThrow,
  createProgram,
  updateControl,
  certifyProgramCsms,
  createTaraThreat,
  approveTaraThreat,
  createOtaPackage,
  approveOtaPackage,
  createSupplierCia,
  approveSupplierCia,
  createPsirtIncident,
  closePsirtIncident,
  createPentest,
  certifyPentest,
  createWaiver,
  approveWaiver,
  setGovernanceFreeze,
  evaluateProgramGate,
  runPostureRadar,
  createPortalInvite,
};
