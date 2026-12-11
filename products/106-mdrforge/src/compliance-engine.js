'use strict';

const {
  randomId,
  sha256Hex,
  canonicalize,
  hashSecretPin,
  verifySecretPin,
  signCertificate,
  signPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  canAccessRegion,
} = require('./security');
const {
  REGULATORY_CONTROL_CATALOG,
  NON_WAIVABLE_CODES,
  validateUdiDi,
  validateBasicUdiDi,
  validateEudamedSrn,
  validateFdaSubmissionId,
  assertNoPhiLeak,
  classifyMedicalDevice,
  evaluateIso14971Risk,
  computeVigilanceClock,
  computeRegulatoryExposure,
  compileEudamedPayload,
  compileFda510kSummary,
} = require('./mdr-engine');
const { storeVaultDocument, sanitizeVaultMeta } = require('./vault-engine');

function createError(status, code, message, details) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

function assertNotFrozen(state) {
  if (state.governance && state.governance.inspectionFreeze && state.governance.inspectionFreeze.active) {
    throw createError(
      423,
      'INSPECTION_FREEZE_ACTIVE',
      `Global Notified Body / FDA Inspection Freeze is active: ${state.governance.inspectionFreeze.reason}`
    );
  }
}

function getDeviceOrThrow(state, deviceId, actor) {
  const device = (state.devices || []).find((d) => d.id === deviceId);
  if (!device) {
    throw createError(404, 'DEVICE_NOT_FOUND', `Device "${deviceId}" not found`);
  }
  if (actor && !canAccessRegion(actor, device.region)) {
    throw createError(403, 'REGION_SCOPE_FORBIDDEN', `Actor regionScope "${actor.regionScope}" cannot access "${device.region}"`);
  }
  return device;
}

function seedControlsForDevice(state, deviceId, actorId, initialStatus = 'GAP') {
  if (!Array.isArray(state.controls)) state.controls = [];
  const now = new Date().toISOString();
  const created = [];
  for (const tpl of REGULATORY_CONTROL_CATALOG) {
    const rec = {
      id: `${deviceId}__${tpl.code}`,
      deviceId,
      code: tpl.code,
      framework: tpl.framework,
      section: tpl.section,
      title: tpl.title,
      nonWaivable: tpl.nonWaivable,
      status: initialStatus,
      evidenceRef: initialStatus === 'IMPLEMENTED' ? `DOC-${tpl.code}-v1.0` : '',
      notes: initialStatus === 'IMPLEMENTED' ? 'Verified in Annex II Technical Documentation' : '',
      updatedBy: actorId || 'system',
      updatedAt: now,
    };
    state.controls.push(rec);
    created.push(rec);
  }
  return created;
}

function createDevice(state, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const name = String(input.name || '').trim();
  if (!name) throw createError(400, 'INVALID_DEVICE', 'Device trade name is required');
  const region = String(input.region || 'EU_EMEA').toUpperCase();
  if (actor && !canAccessRegion(actor, region)) {
    throw createError(403, 'REGION_SCOPE_FORBIDDEN', `Cannot create device outside regionScope "${actor.regionScope}"`);
  }

  const udiCheck = validateUdiDi(input.udiDi);
  if (!udiCheck.valid) throw createError(400, 'INVALID_UDI_DI', udiCheck.reason);

  const basicCheck = validateBasicUdiDi(input.basicUdiDi);
  if (!basicCheck.valid) throw createError(400, 'INVALID_BASIC_UDI_DI', basicCheck.reason);

  const srnCheck = validateEudamedSrn(input.eudamedSrn);
  if (!srnCheck.valid) throw createError(400, 'INVALID_EUDAMED_SRN', srnCheck.reason);

  const fdaCheck = validateFdaSubmissionId(input.fdaSubmissionId);
  if (!fdaCheck.valid) throw createError(400, 'INVALID_FDA_SUBMISSION', fdaCheck.reason);

  const classification = classifyMedicalDevice(input);
  const now = new Date().toISOString();
  const device = {
    id: input.id || randomId('dev'),
    name,
    version: String(input.version || '1.0.0').trim(),
    manufacturerName: String(input.manufacturerName || 'MedCore Devices GmbH').trim(),
    euAuthorizedRep: input.euAuthorizedRep ? String(input.euAuthorizedRep).trim() : 'EU-AR Regulatory Partners B.V.',
    prrcName: String(input.prrcName || 'Dr. Hannah Lindner (PRRC)').trim(),
    notifiedBodyId: input.notifiedBodyId ? String(input.notifiedBodyId).trim() : 'NB-0123 (TÜV SÜD)',
    emdnCode: String(input.emdnCode || 'W020501').trim().toUpperCase(),
    fdaProductCode: String(input.fdaProductCode || 'DPS').trim().toUpperCase(),
    predicateDevice: String(input.predicateDevice || 'K213490').trim(),
    region,
    udiDi: udiCheck.normalized,
    basicUdiDi: basicCheck.normalized,
    eudamedSrn: srnCheck.normalized,
    fdaSubmissionId: fdaCheck.normalized,
    affectedFieldUnits: Number(input.affectedFieldUnits || 0),
    marketHoldDays: Number(input.marketHoldDays || 0),
    classification,
    techFileStatus: 'DRAFT',
    techFileCert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.devices)) state.devices = [];
  state.devices.push(device);
  const controls = seedControlsForDevice(state, device.id, actor ? actor.id : 'system', input.initialControlStatus || 'GAP');

  appendAudit(state, {
    action: 'DEVICE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: device.region,
    resourceType: 'device',
    resourceId: device.id,
    summary: `Registered ${device.name} (${classification.euMdrClass} / ${classification.fdaClass} / IEC 62304 ${classification.iec62304Class})`,
    details: { udiDi: device.udiDi, eudamedSrn: device.eudamedSrn, fdaSubmissionId: device.fdaSubmissionId },
  });

  return { device, seededControlsCount: controls.length };
}

function updateDeviceControl(state, deviceId, code, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const device = getDeviceOrThrow(state, deviceId, actor);
  const ctrl = (state.controls || []).find(
    (c) => c.deviceId === device.id && c.code === String(code).toUpperCase()
  );
  if (!ctrl) throw createError(404, 'CONTROL_NOT_FOUND', `Control "${code}" not found for device "${deviceId}"`);

  const nextStatus = String(input.status || ctrl.status).toUpperCase();
  if (!['IMPLEMENTED', 'IN_PROGRESS', 'GAP', 'WAIVED'].includes(nextStatus)) {
    throw createError(400, 'INVALID_CONTROL_STATUS', `Invalid control status "${nextStatus}"`);
  }
  if (nextStatus === 'WAIVED') {
    if (NON_WAIVABLE_CODES.has(ctrl.code) || ctrl.nonWaivable) {
      throw createError(
        403,
        'NON_WAIVABLE_MDR_MANDATE',
        `Statutory control "${ctrl.code}" cannot be waived under EU MDR / FDA QMSR`
      );
    }
    throw createError(
      400,
      'USE_WAIVER_WORKFLOW',
      'Waivable controls must be waived through Dual-Control POST /api/waivers with PRRC/QMS E-Sign'
    );
  }

  ctrl.status = nextStatus;
  if (input.evidenceRef !== undefined) ctrl.evidenceRef = String(input.evidenceRef).trim();
  if (input.notes !== undefined) ctrl.notes = String(input.notes).trim();
  ctrl.updatedBy = actor ? actor.id : 'system';
  ctrl.updatedAt = new Date().toISOString();
  device.updatedAt = ctrl.updatedAt;

  appendAudit(state, {
    action: 'CONTROL_UPDATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: device.region,
    resourceType: 'control',
    resourceId: ctrl.id,
    summary: `Updated ${ctrl.code} on ${device.id} to ${ctrl.status}`,
  });

  return ctrl;
}

function createRiskHazard(state, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const device = getDeviceOrThrow(state, input.deviceId, actor);
  const hazardTitle = String(input.hazardTitle || '').trim();
  if (!hazardTitle) throw createError(400, 'INVALID_RISK', 'hazardTitle is required');

  const assessment = evaluateIso14971Risk(input);
  const now = new Date().toISOString();
  const risk = {
    id: input.id || randomId('rsk'),
    deviceId: device.id,
    region: device.region,
    hazardCode: String(input.hazardCode || `HZ-${Date.now().toString().slice(-4)}`).trim().toUpperCase(),
    hazardTitle,
    hazardousSituation: String(input.hazardousSituation || 'Potential clinical misdiagnosis or delayed therapy').trim(),
    harm: String(input.harm || 'Delayed clinical intervention').trim(),
    riskControlMeasure: String(input.riskControlMeasure || '').trim(),
    verificationEvidenceRef: String(input.verificationEvidenceRef || '').trim(),
    benefitRiskJustification: String(input.benefitRiskJustification || '').trim(),
    assessment,
    status: 'DRAFT',
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.risks)) state.risks = [];
  state.risks.unshift(risk);

  appendAudit(state, {
    action: 'RISK_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: device.region,
    resourceType: 'risk',
    resourceId: risk.id,
    summary: `Logged ISO 14971 hazard ${risk.hazardCode} (${assessment.preZone} -> ${assessment.postZone})`,
  });

  return risk;
}

function updateRiskHazard(state, riskId, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const risk = (state.risks || []).find((r) => r.id === riskId);
  if (!risk) throw createError(404, 'RISK_NOT_FOUND', `Risk "${riskId}" not found`);
  getDeviceOrThrow(state, risk.deviceId, actor);
  if (risk.status === 'CERTIFIED') {
    throw createError(409, 'RISK_IMMUTABLE', 'Certified ISO 14971 risk record is immutable; open a new hazard revision');
  }

  const merged = {
    preSeverity: input.preSeverity !== undefined ? input.preSeverity : risk.assessment.preSeverity,
    preProbability: input.preProbability !== undefined ? input.preProbability : risk.assessment.preProbability,
    postSeverity: input.postSeverity !== undefined ? input.postSeverity : risk.assessment.postSeverity,
    postProbability: input.postProbability !== undefined ? input.postProbability : risk.assessment.postProbability,
    mitigationVerified: input.mitigationVerified !== undefined ? input.mitigationVerified : risk.assessment.mitigationVerified,
    benefitRiskAccepted: input.benefitRiskAccepted !== undefined ? input.benefitRiskAccepted : risk.assessment.benefitRiskAccepted,
  };
  risk.assessment = evaluateIso14971Risk(merged);
  if (input.riskControlMeasure !== undefined) risk.riskControlMeasure = String(input.riskControlMeasure).trim();
  if (input.verificationEvidenceRef !== undefined) risk.verificationEvidenceRef = String(input.verificationEvidenceRef).trim();
  if (input.benefitRiskJustification !== undefined) risk.benefitRiskJustification = String(input.benefitRiskJustification).trim();
  risk.updatedBy = actor ? actor.id : 'system';
  risk.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'RISK_UPDATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: risk.region,
    resourceType: 'risk',
    resourceId: risk.id,
    summary: `Updated ISO 14971 hazard ${risk.hazardCode} residual zone=${risk.assessment.postZone}`,
  });

  return risk;
}

function certifyRiskHazard(state, riskId, input, actor) {
  assertNotFrozen(state);
  const risk = (state.risks || []).find((r) => r.id === riskId);
  if (!risk) throw createError(404, 'RISK_NOT_FOUND', `Risk "${riskId}" not found`);
  const device = getDeviceOrThrow(state, risk.deviceId, actor);

  if (risk.createdBy === actor.id) {
    throw createError(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: hazard author cannot self-certify residual risk');
  }
  if (risk.assessment.postZone === 'UNACCEPTABLE' && !risk.assessment.benefitRiskAccepted) {
    throw createError(
      409,
      'UNACCEPTABLE_RESIDUAL_RISK',
      `ISO 14971 residual risk score (${risk.assessment.postScore}) is UNACCEPTABLE without formal Benefit-Risk acceptance`
    );
  }
  if (risk.assessment.postScore < risk.assessment.preScore && !risk.assessment.mitigationVerified) {
    throw createError(
      409,
      'MITIGATION_UNVERIFIED',
      'ISO 14971 Clause 7.2 requires verified risk-control effectiveness before certifying reduced residual risk'
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'RESIDUAL_RISK_ACCEPTED', [
    'RESIDUAL_RISK_ACCEPTED',
    'PRRC_APPROVED',
    'QMS_APPROVED',
  ]);
  const recordHash = sha256Hex(canonicalize({ id: risk.id, deviceId: device.id, assessment: risk.assessment, riskControlMeasure: risk.riskControlMeasure }));
  const cert = signCertificate(state, 'MDRK1', {
    certType: 'MDRK1',
    riskId: risk.id,
    deviceId: device.id,
    hazardCode: risk.hazardCode,
    postScore: risk.assessment.postScore,
    postZone: risk.assessment.postZone,
    recordHash,
    esig,
  });

  risk.status = 'CERTIFIED';
  risk.cert = cert;
  risk.certifiedBy = actor.id;
  risk.certifiedAt = esig.signedAt;

  appendAudit(state, {
    action: 'RISK_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'risk',
    resourceId: risk.id,
    summary: `Certified ISO 14971 hazard ${risk.hazardCode} (${cert.kid})`,
  });

  return risk;
}

function createSoftwareRelease(state, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const device = getDeviceOrThrow(state, input.deviceId, actor);
  const version = String(input.version || '').trim();
  if (!version) throw createError(400, 'INVALID_SOFTWARE_RELEASE', 'Software version is required');

  const soupComponents = Array.isArray(input.soupComponents)
    ? input.soupComponents.map((s, idx) => ({
        id: s.id || `soup_${idx + 1}`,
        name: String(s.name || 'Unnamed SOUP').trim(),
        version: String(s.version || '1.0.0').trim(),
        cveId: s.cveId ? String(s.cveId).trim().toUpperCase() : null,
        criticalCveOpen: Boolean(s.criticalCveOpen),
        mitigated: Boolean(s.mitigated),
        mitigationNote: String(s.mitigationNote || '').trim(),
      }))
    : [];

  const now = new Date().toISOString();
  const rel = {
    id: input.id || randomId('swr'),
    deviceId: device.id,
    region: device.region,
    version,
    iec62304Class: device.classification.iec62304Class,
    srsRef: String(input.srsRef || `SRS-${version}`).trim(),
    architectureRef: String(input.architectureRef || `SAD-${version}`).trim(),
    sbomSha256: String(input.sbomSha256 || sha256Hex(canonicalize(soupComponents))),
    soupComponents,
    verificationPassPct: Number(input.verificationPassPct !== undefined ? input.verificationPassPct : 100),
    status: 'DRAFT',
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.softwareReleases)) state.softwareReleases = [];
  state.softwareReleases.unshift(rel);

  appendAudit(state, {
    action: 'SOFTWARE_RELEASE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: device.region,
    resourceType: 'software_release',
    resourceId: rel.id,
    summary: `Created IEC 62304 release ${rel.version} (${soupComponents.length} SOUP components)`,
  });

  return rel;
}

function updateSoftwareSoup(state, releaseId, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const rel = (state.softwareReleases || []).find((r) => r.id === releaseId);
  if (!rel) throw createError(404, 'SOFTWARE_RELEASE_NOT_FOUND', `Software release "${releaseId}" not found`);
  getDeviceOrThrow(state, rel.deviceId, actor);
  if (rel.status === 'CERTIFIED') {
    throw createError(409, 'SOFTWARE_RELEASE_IMMUTABLE', 'Certified IEC 62304 release is immutable');
  }

  const soup = (rel.soupComponents || []).find((s) => s.id === input.soupId || s.name === input.name);
  if (!soup) throw createError(404, 'SOUP_NOT_FOUND', `SOUP component "${input.soupId || input.name}" not found`);

  if (input.criticalCveOpen !== undefined) soup.criticalCveOpen = Boolean(input.criticalCveOpen);
  if (input.mitigated !== undefined) soup.mitigated = Boolean(input.mitigated);
  if (input.mitigationNote !== undefined) soup.mitigationNote = String(input.mitigationNote).trim();
  if (input.version !== undefined) soup.version = String(input.version).trim();
  rel.sbomSha256 = sha256Hex(canonicalize(rel.soupComponents));
  rel.updatedBy = actor ? actor.id : 'system';
  rel.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'SOUP_UPDATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: rel.region,
    resourceType: 'software_release',
    resourceId: rel.id,
    summary: `Updated SOUP ${soup.name} mitigated=${soup.mitigated} criticalCveOpen=${soup.criticalCveOpen}`,
  });

  return rel;
}

function certifySoftwareRelease(state, releaseId, input, actor) {
  assertNotFrozen(state);
  const rel = (state.softwareReleases || []).find((r) => r.id === releaseId);
  if (!rel) throw createError(404, 'SOFTWARE_RELEASE_NOT_FOUND', `Software release "${releaseId}" not found`);
  const device = getDeviceOrThrow(state, rel.deviceId, actor);

  if (rel.createdBy === actor.id) {
    throw createError(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: software release author cannot self-certify');
  }
  const openCritical = (rel.soupComponents || []).filter((s) => s.criticalCveOpen && !s.mitigated);
  if (openCritical.length > 0) {
    throw createError(
      409,
      'CRITICAL_SOUP_OPEN',
      `Cannot certify IEC 62304 / FDA §524B release with ${openCritical.length} unmitigated critical SOUP CVE(s)`
    );
  }
  if (rel.verificationPassPct < 100) {
    throw createError(
      409,
      'SOFTWARE_VERIFICATION_INCOMPLETE',
      `IEC 62304 verification pass rate (${rel.verificationPassPct}%) must be 100%`
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'SOFTWARE_RELEASE_APPROVED', [
    'SOFTWARE_RELEASE_APPROVED',
    'PRRC_APPROVED',
    'QMS_APPROVED',
  ]);
  const recordHash = sha256Hex(canonicalize({ id: rel.id, version: rel.version, sbomSha256: rel.sbomSha256 }));
  const cert = signCertificate(state, 'MDSP1', {
    certType: 'MDSP1',
    releaseId: rel.id,
    deviceId: device.id,
    version: rel.version,
    iec62304Class: rel.iec62304Class,
    sbomSha256: rel.sbomSha256,
    recordHash,
    esig,
  });

  rel.status = 'CERTIFIED';
  rel.cert = cert;
  rel.certifiedBy = actor.id;
  rel.certifiedAt = esig.signedAt;

  appendAudit(state, {
    action: 'SOFTWARE_RELEASE_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'software_release',
    resourceId: rel.id,
    summary: `Certified IEC 62304 release ${rel.version} (${cert.kid})`,
  });

  return rel;
}

function createVigilanceReport(state, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const device = getDeviceOrThrow(state, input.deviceId, actor);
  const summary = String(input.summary || '').trim();
  if (!summary) throw createError(400, 'INVALID_VIGILANCE', 'Incident summary is required');

  const awareAt = input.awareAt || new Date().toISOString();
  const clock = computeVigilanceClock(input.category, awareAt);
  const now = new Date().toISOString();
  const report = {
    id: input.id || randomId('vig'),
    deviceId: device.id,
    region: device.region,
    category: clock.category,
    summary,
    awareAt,
    clock,
    eudamedMirRef: String(input.eudamedMirRef || '').trim(),
    fdaMdrRef: String(input.fdaMdrRef || '').trim(),
    fscaRequired: Boolean(input.fscaRequired),
    rootCause: String(input.rootCause || '').trim(),
    capaDisposition: String(input.capaDisposition || '').trim(),
    submittedToCompetentAuthority: Boolean(input.submittedToCompetentAuthority),
    status: 'OPEN',
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.vigilanceReports)) state.vigilanceReports = [];
  state.vigilanceReports.unshift(report);

  appendAudit(state, {
    action: 'VIGILANCE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: device.region,
    resourceType: 'vigilance',
    resourceId: report.id,
    summary: `Opened Art. 87 Vigilance ${report.id} (${clock.euDeadlineDays}d EU / ${clock.fdaDeadlineDays}d FDA)`,
  });

  return report;
}

function updateVigilanceReport(state, reportId, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const report = (state.vigilanceReports || []).find((v) => v.id === reportId);
  if (!report) throw createError(404, 'VIGILANCE_NOT_FOUND', `Vigilance report "${reportId}" not found`);
  getDeviceOrThrow(state, report.deviceId, actor);
  if (report.status === 'CLOSED') {
    throw createError(409, 'VIGILANCE_IMMUTABLE', 'Closed Vigilance record is immutable');
  }

  if (input.rootCause !== undefined) report.rootCause = String(input.rootCause).trim();
  if (input.capaDisposition !== undefined) report.capaDisposition = String(input.capaDisposition).trim();
  if (input.eudamedMirRef !== undefined) report.eudamedMirRef = String(input.eudamedMirRef).trim();
  if (input.fdaMdrRef !== undefined) report.fdaMdrRef = String(input.fdaMdrRef).trim();
  if (input.fscaRequired !== undefined) report.fscaRequired = Boolean(input.fscaRequired);
  if (input.submittedToCompetentAuthority !== undefined) {
    report.submittedToCompetentAuthority = Boolean(input.submittedToCompetentAuthority);
  }
  report.clock = computeVigilanceClock(report.category, report.awareAt);
  report.updatedBy = actor ? actor.id : 'system';
  report.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'VIGILANCE_UPDATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: report.region,
    resourceType: 'vigilance',
    resourceId: report.id,
    summary: `Updated Vigilance ${report.id} submitted=${report.submittedToCompetentAuthority}`,
  });

  return report;
}

function closeVigilanceReport(state, reportId, input, actor) {
  assertNotFrozen(state);
  const report = (state.vigilanceReports || []).find((v) => v.id === reportId);
  if (!report) throw createError(404, 'VIGILANCE_NOT_FOUND', `Vigilance report "${reportId}" not found`);
  const device = getDeviceOrThrow(state, report.deviceId, actor);

  if (report.createdBy === actor.id) {
    throw createError(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: vigilance reporter cannot self-close');
  }
  if (!report.rootCause || !report.capaDisposition || !report.submittedToCompetentAuthority) {
    throw createError(
      409,
      'VIGILANCE_INVESTIGATION_REQUIRED',
      'Root cause, CAPA/FSCA disposition, and Competent Authority / FDA MDR submission are mandatory before closure'
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'VIGILANCE_CLOSED', [
    'VIGILANCE_CLOSED',
    'PRRC_APPROVED',
    'QMS_APPROVED',
  ]);
  const recordHash = sha256Hex(canonicalize({ id: report.id, rootCause: report.rootCause, capaDisposition: report.capaDisposition }));
  const cert = signCertificate(state, 'MDVG1', {
    certType: 'MDVG1',
    vigilanceId: report.id,
    deviceId: device.id,
    category: report.category,
    fscaRequired: report.fscaRequired,
    recordHash,
    esig,
  });

  report.status = 'CLOSED';
  report.cert = cert;
  report.closedBy = actor.id;
  report.closedAt = esig.signedAt;

  appendAudit(state, {
    action: 'VIGILANCE_CLOSED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'vigilance',
    resourceId: report.id,
    summary: `Closed Art. 87 Vigilance ${report.id} (${cert.kid})`,
  });

  return report;
}

function createPsur(state, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const device = getDeviceOrThrow(state, input.deviceId, actor);
  const periodLabel = String(input.periodLabel || '2026-ANNUAL').trim();
  const now = new Date().toISOString();
  const psur = {
    id: input.id || randomId('psr'),
    deviceId: device.id,
    region: device.region,
    periodLabel,
    unitsDistributed: Number(input.unitsDistributed || 0),
    complaintRatePpm: Number(input.complaintRatePpm || 0),
    benefitRiskUnchanged: input.benefitRiskUnchanged !== undefined ? Boolean(input.benefitRiskUnchanged) : true,
    pmcfSummary: String(input.pmcfSummary || 'PMCF survey confirms ongoing clinical safety & performance').trim(),
    status: 'DRAFT',
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
  };
  if (!Array.isArray(state.psurs)) state.psurs = [];
  state.psurs.unshift(psur);

  appendAudit(state, {
    action: 'PSUR_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: device.region,
    resourceType: 'psur',
    resourceId: psur.id,
    summary: `Drafted EU MDR Art. 86 PSUR ${periodLabel} for ${device.id}`,
  });

  return psur;
}

function certifyPsur(state, psurId, input, actor) {
  assertNotFrozen(state);
  const psur = (state.psurs || []).find((p) => p.id === psurId);
  if (!psur) throw createError(404, 'PSUR_NOT_FOUND', `PSUR "${psurId}" not found`);
  const device = getDeviceOrThrow(state, psur.deviceId, actor);
  if (psur.createdBy === actor.id) {
    throw createError(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: PSUR author cannot self-certify');
  }
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'PSUR_APPROVED', [
    'PSUR_APPROVED',
    'PRRC_APPROVED',
    'QMS_APPROVED',
  ]);
  const recordHash = sha256Hex(canonicalize({ id: psur.id, periodLabel: psur.periodLabel, benefitRiskUnchanged: psur.benefitRiskUnchanged }));
  const cert = signCertificate(state, 'MDPD1', {
    certType: 'MDPD1',
    psurId: psur.id,
    deviceId: device.id,
    periodLabel: psur.periodLabel,
    recordHash,
    esig,
  });
  psur.status = 'CERTIFIED';
  psur.cert = cert;
  psur.certifiedBy = actor.id;
  psur.certifiedAt = esig.signedAt;

  appendAudit(state, {
    action: 'PSUR_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'psur',
    resourceId: psur.id,
    summary: `Certified EU MDR Art. 86 PSUR ${psur.periodLabel} (${cert.kid})`,
  });

  return psur;
}

function createClinicalEvaluation(state, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const device = getDeviceOrThrow(state, input.deviceId, actor);
  const now = new Date().toISOString();
  const cer = {
    id: input.id || randomId('cer'),
    deviceId: device.id,
    region: device.region,
    cerVersion: String(input.cerVersion || 'CER-v1.0').trim(),
    predicateDevice: String(input.predicateDevice || device.predicateDevice || 'K213490').trim(),
    equivalenceEstablished: input.equivalenceEstablished !== undefined ? Boolean(input.equivalenceEstablished) : true,
    clinicalLiteratureCount: Number(input.clinicalLiteratureCount || 12),
    pmcfPlanRef: String(input.pmcfPlanRef || 'PMCF-PLAN-2026').trim(),
    status: 'DRAFT',
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
  };
  if (!Array.isArray(state.clinicalEvaluations)) state.clinicalEvaluations = [];
  state.clinicalEvaluations.unshift(cer);

  appendAudit(state, {
    action: 'CER_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    regionScope: device.region,
    resourceType: 'clinical_evaluation',
    resourceId: cer.id,
    summary: `Drafted EU MDR Art. 61 CER / FDA Predicate Evaluation ${cer.cerVersion}`,
  });

  return cer;
}

function certifyClinicalEvaluation(state, cerId, input, actor) {
  assertNotFrozen(state);
  const cer = (state.clinicalEvaluations || []).find((c) => c.id === cerId);
  if (!cer) throw createError(404, 'CER_NOT_FOUND', `Clinical evaluation "${cerId}" not found`);
  const device = getDeviceOrThrow(state, cer.deviceId, actor);
  if (cer.createdBy === actor.id) {
    throw createError(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: CER author cannot self-certify');
  }
  if (!cer.equivalenceEstablished) {
    throw createError(409, 'EQUIVALENCE_NOT_ESTABLISHED', 'Clinical equivalence / clinical investigation evidence is required');
  }
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'CER_APPROVED', [
    'CER_APPROVED',
    'PRRC_APPROVED',
    'QMS_APPROVED',
  ]);
  const recordHash = sha256Hex(canonicalize({ id: cer.id, cerVersion: cer.cerVersion, predicateDevice: cer.predicateDevice }));
  const cert = signCertificate(state, 'MDCE1', {
    certType: 'MDCE1',
    cerId: cer.id,
    deviceId: device.id,
    cerVersion: cer.cerVersion,
    predicateDevice: cer.predicateDevice,
    recordHash,
    esig,
  });
  cer.status = 'CERTIFIED';
  cer.cert = cert;
  cer.certifiedBy = actor.id;
  cer.certifiedAt = esig.signedAt;

  appendAudit(state, {
    action: 'CER_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'clinical_evaluation',
    resourceId: cer.id,
    summary: `Certified EU MDR Art. 61 CER ${cer.cerVersion} (${cert.kid})`,
  });

  return cer;
}

function createWaiverRequest(state, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const device = getDeviceOrThrow(state, input.deviceId, actor);
  const code = String(input.controlCode || '').trim().toUpperCase();
  const ctrl = (state.controls || []).find((c) => c.deviceId === device.id && c.code === code);
  if (!ctrl) throw createError(404, 'CONTROL_NOT_FOUND', `Control "${code}" not found for device "${device.id}"`);
  if (NON_WAIVABLE_CODES.has(code) || ctrl.nonWaivable) {
    throw createError(403, 'NON_WAIVABLE_MDR_MANDATE', `Statutory control "${code}" is non-waivable under EU MDR / FDA QMSR`);
  }

  const expiresInDays = Math.min(90, Math.max(1, Number(input.expiresInDays || 30)));
  const waiver = {
    id: randomId('wav'),
    deviceId: device.id,
    region: device.region,
    controlCode: code,
    justification: String(input.justification || 'Compensating risk control documented').trim(),
    compensatingControl: String(input.compensatingControl || 'Interim manual QA inspection gate').trim(),
    expiresAt: new Date(Date.now() + expiresInDays * 24 * 3600 * 1000).toISOString(),
    status: 'PENDING',
    cert: null,
    requestedBy: actor.id,
    requestedAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.unshift(waiver);

  appendAudit(state, {
    action: 'WAIVER_REQUESTED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Requested controlled waiver for ${code} on ${device.id}`,
  });

  return waiver;
}

function approveWaiver(state, waiverId, input, actor) {
  assertNotFrozen(state);
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw createError(404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
  const device = getDeviceOrThrow(state, waiver.deviceId, actor);
  if (waiver.requestedBy === actor.id) {
    throw createError(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: waiver requester cannot self-approve');
  }
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'WAIVER_APPROVED', [
    'WAIVER_APPROVED',
    'PRRC_APPROVED',
    'QMS_APPROVED',
  ]);
  const recordHash = sha256Hex(canonicalize({ id: waiver.id, controlCode: waiver.controlCode, expiresAt: waiver.expiresAt }));
  const cert = signCertificate(state, 'MDWA1', {
    certType: 'MDWA1',
    waiverId: waiver.id,
    deviceId: device.id,
    controlCode: waiver.controlCode,
    expiresAt: waiver.expiresAt,
    recordHash,
    esig,
  });
  waiver.status = 'APPROVED';
  waiver.cert = cert;
  waiver.approvedBy = actor.id;
  waiver.approvedAt = esig.signedAt;

  const ctrl = (state.controls || []).find((c) => c.deviceId === device.id && c.code === waiver.controlCode);
  if (ctrl) {
    ctrl.status = 'WAIVED';
    ctrl.updatedBy = actor.id;
    ctrl.updatedAt = esig.signedAt;
  }

  appendAudit(state, {
    action: 'WAIVER_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Approved controlled waiver ${waiver.id} for ${waiver.controlCode} (${cert.kid})`,
  });

  return waiver;
}

function revokeWaiver(state, waiverId, actor) {
  assertNotFrozen(state);
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw createError(404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
  const device = getDeviceOrThrow(state, waiver.deviceId, actor);
  waiver.status = 'REVOKED';
  waiver.revokedBy = actor.id;
  waiver.revokedAt = new Date().toISOString();

  const ctrl = (state.controls || []).find((c) => c.deviceId === device.id && c.code === waiver.controlCode);
  if (ctrl && ctrl.status === 'WAIVED') {
    ctrl.status = 'GAP';
    ctrl.updatedBy = actor.id;
    ctrl.updatedAt = waiver.revokedAt;
  }

  appendAudit(state, {
    action: 'WAIVER_REVOKED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Revoked waiver ${waiver.id} on ${device.id}`,
  });

  return waiver;
}

function evaluateDeviceReleaseGate(state, deviceId, actor) {
  const device = getDeviceOrThrow(state, deviceId, actor);
  const controls = (state.controls || []).filter((c) => c.deviceId === device.id);
  const risks = (state.risks || []).filter((r) => r.deviceId === device.id);
  const softwareReleases = (state.softwareReleases || []).filter((s) => s.deviceId === device.id);
  const vigilance = (state.vigilanceReports || []).filter((v) => v.deviceId === device.id);
  const psurs = (state.psurs || []).filter((p) => p.deviceId === device.id);
  const clinicals = (state.clinicalEvaluations || []).filter((c) => c.deviceId === device.id);

  const implementedOrWaived = controls.filter((c) => c.status === 'IMPLEMENTED' || c.status === 'WAIVED');
  const readinessPct = controls.length > 0 ? ((implementedOrWaived.length / controls.length) * 100).toFixed(2) : '0.00';

  const blockers = [];
  const missingControls = controls.filter((c) => c.status !== 'IMPLEMENTED' && c.status !== 'WAIVED');
  if (missingControls.length > 0) {
    blockers.push({
      code: 'GSPR_QMSR_CONTROLS_INCOMPLETE',
      count: missingControls.length,
      detail: `${missingControls.length} EU MDR GSPR / FDA QMSR control(s) not implemented`,
    });
  }

  const blockingRisks = risks.filter((r) => r.assessment.blocksRelease || r.status !== 'CERTIFIED');
  if (risks.length === 0) {
    blockers.push({ code: 'ISO14971_RMF_MISSING', count: 1, detail: 'No certified ISO 14971 hazard evaluation logged' });
  } else if (blockingRisks.length > 0) {
    blockers.push({
      code: 'ISO14971_RESIDUAL_RISK_BLOCKING',
      count: blockingRisks.length,
      detail: `${blockingRisks.length} ISO 14971 risk record(s) uncertified or unacceptable`,
    });
  }

  const openCriticalSoup = softwareReleases.reduce(
    (acc, r) => acc + (r.soupComponents || []).filter((s) => s.criticalCveOpen && !s.mitigated).length,
    0
  );
  if (device.classification.iec62304Class !== 'NON_SOFTWARE') {
    const certifiedSw = softwareReleases.filter((r) => r.status === 'CERTIFIED');
    if (certifiedSw.length === 0) {
      blockers.push({ code: 'IEC62304_RELEASE_UNCERTIFIED', count: 1, detail: 'No certified IEC 62304 software release' });
    }
    if (openCriticalSoup > 0) {
      blockers.push({
        code: 'FDA_524B_CRITICAL_SOUP_OPEN',
        count: openCriticalSoup,
        detail: `${openCriticalSoup} unmitigated critical SOUP CVE(s) blocking release`,
      });
    }
  }

  const openVigilance = vigilance.filter((v) => v.status !== 'CLOSED');
  const overdueVigilance = openVigilance.filter((v) => {
    const c = computeVigilanceClock(v.category, v.awareAt);
    return c.overdueEu || c.overdueFda;
  });
  if (openVigilance.length > 0) {
    blockers.push({
      code: 'OPEN_VIGILANCE_INCIDENT',
      count: openVigilance.length,
      detail: `${openVigilance.length} open EU MDR Art. 87 / FDA 21 CFR 803 vigilance report(s) (${overdueVigilance.length} overdue)`,
    });
  }

  if (device.classification.psurCadenceMonths > 0) {
    const certifiedPsur = psurs.filter((p) => p.status === 'CERTIFIED');
    if (certifiedPsur.length === 0) {
      blockers.push({ code: 'PSUR_UNCERTIFIED', count: 1, detail: 'EU MDR Art. 86 PSUR certification required for Class IIa/IIb/III' });
    }
  }

  if (clinicals.filter((c) => c.status === 'CERTIFIED').length === 0) {
    blockers.push({ code: 'CER_UNCERTIFIED', count: 1, detail: 'Certified EU MDR Art. 61 CER / FDA Predicate Evaluation required' });
  }

  const freezeActive = Boolean(
    state.governance && state.governance.inspectionFreeze && state.governance.inspectionFreeze.active
  );
  if (freezeActive) {
    blockers.push({
      code: 'INSPECTION_FREEZE_ACTIVE',
      count: 1,
      detail: state.governance.inspectionFreeze.reason,
    });
  }

  const exposure = computeRegulatoryExposure({
    unacceptableRisks: risks.filter((r) => r.assessment.blocksRelease).length,
    overdueVigilance: overdueVigilance.length,
    criticalSoupOpen: openCriticalSoup,
    missingMandatoryControls: missingControls.filter((c) => c.nonWaivable).length,
    affectedFieldUnits: device.affectedFieldUnits || 0,
    marketHoldDays: blockers.length > 0 ? device.marketHoldDays || 5 : 0,
  });

  const decision = freezeActive ? 'FROZEN' : blockers.length === 0 && device.techFileStatus === 'CERTIFIED' ? 'PASS' : 'BLOCKED';
  const eligibleForCertification = !freezeActive && blockers.length === 0;

  return {
    deviceId: device.id,
    deviceName: device.name,
    version: device.version,
    region: device.region,
    udiDi: device.udiDi,
    basicUdiDi: device.basicUdiDi,
    eudamedSrn: device.eudamedSrn,
    fdaSubmissionId: device.fdaSubmissionId,
    classification: device.classification,
    techFileStatus: device.techFileStatus,
    decision,
    eligibleForCertification,
    freezeActive,
    readinessPct,
    controlsImplemented: implementedOrWaived.length,
    controlsTotal: controls.length,
    blockers,
    exposure,
    techFileCert: device.techFileCert,
  };
}

function certifyDeviceTechFile(state, deviceId, input, actor) {
  assertNotFrozen(state);
  const device = getDeviceOrThrow(state, deviceId, actor);
  if (device.createdBy === actor.id) {
    throw createError(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: device registrant cannot self-certify Technical File');
  }
  const gate = evaluateDeviceReleaseGate(state, device.id, actor);
  if (!gate.eligibleForCertification) {
    throw createError(
      409,
      'TECH_FILE_GATE_BLOCKED',
      `Cannot certify Technical File: ${gate.blockers.map((b) => b.code).join(', ')}`,
      gate.blockers
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'TECHNICAL_FILE_RELEASED', [
    'TECHNICAL_FILE_RELEASED',
    'PRRC_APPROVED',
    'QMS_APPROVED',
  ]);
  const recordHash = sha256Hex(
    canonicalize({
      deviceId: device.id,
      version: device.version,
      udiDi: device.udiDi,
      eudamedSrn: device.eudamedSrn,
      readinessPct: gate.readinessPct,
    })
  );
  const cert = signCertificate(state, 'MDTF1', {
    certType: 'MDTF1',
    deviceId: device.id,
    deviceName: device.name,
    version: device.version,
    udiDi: device.udiDi,
    euMdrClass: device.classification.euMdrClass,
    fdaClass: device.classification.fdaClass,
    iec62304Class: device.classification.iec62304Class,
    readinessPct: gate.readinessPct,
    recordHash,
    esig,
  });

  device.techFileStatus = 'CERTIFIED';
  device.techFileCert = cert;
  device.certifiedBy = actor.id;
  device.certifiedAt = esig.signedAt;
  device.updatedAt = esig.signedAt;

  appendAudit(state, {
    action: 'TECH_FILE_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'device',
    resourceId: device.id,
    summary: `Certified EU MDR Annex II Technical File & EU DoC for ${device.name} (${cert.kid})`,
  });

  return evaluateDeviceReleaseGate(state, device.id, actor);
}

function setInspectionFreeze(state, input, actor) {
  if (!state.governance) state.governance = {};
  const active = Boolean(input.active);
  const reason = String(input.reason || (active ? 'Notified Body / FDA Inspection Freeze' : '')).trim();
  state.governance.inspectionFreeze = {
    active,
    reason,
    updatedBy: actor.id,
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: active ? 'INSPECTION_FREEZE_ENABLED' : 'INSPECTION_FREEZE_RELEASED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: 'ALL',
    resourceType: 'governance',
    resourceId: 'inspection_freeze',
    summary: active ? `Enabled Inspection Freeze: ${reason}` : 'Released Global Inspection Freeze',
  });
  return state.governance.inspectionFreeze;
}

function runPostureRadar(state, actor) {
  assertNotFrozen(state);
  if (!state.governance) state.governance = {};
  const lastRun = state.governance.lastRadarRunAt;
  if (lastRun && Date.now() - new Date(lastRun).getTime() < 24 * 3600 * 1000) {
    throw createError(429, 'RADAR_COOLDOWN_ACTIVE', 'Regulatory Posture Radar can only run once every 24 hours');
  }

  const devices = (state.devices || []).filter((d) => canAccessRegion(actor, d.region));
  const gates = devices.map((d) => evaluateDeviceReleaseGate(state, d.id, actor));
  const passed = gates.filter((g) => g.decision === 'PASS').length;
  const blocked = gates.filter((g) => g.decision !== 'PASS').length;
  const totalExposureCents = gates.reduce((acc, g) => acc + BigInt(g.exposure.totalExposureCents), 0n);

  const now = new Date().toISOString();
  const cert = signCertificate(state, 'MDPS1', {
    certType: 'MDPS1',
    evaluatedAt: now,
    totalDevices: gates.length,
    passedDevices: passed,
    blockedDevices: blocked,
    totalExposureCents: totalExposureCents.toString(),
    actorId: actor.id,
  });

  const snapshot = {
    id: randomId('rad'),
    evaluatedAt: now,
    totalDevices: gates.length,
    passedDevices: passed,
    blockedDevices: blocked,
    totalExposureCents: totalExposureCents.toString(),
    cert,
    devices: gates.map((g) => ({
      deviceId: g.deviceId,
      deviceName: g.deviceName,
      decision: g.decision,
      readinessPct: g.readinessPct,
      blockerCount: g.blockers.length,
    })),
  };

  state.governance.lastRadarRunAt = now;
  state.governance.latestPosture = snapshot;

  appendAudit(state, {
    action: 'POSTURE_RADAR_RUN',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: 'ALL',
    resourceType: 'governance',
    resourceId: snapshot.id,
    summary: `Posture Radar certified: ${passed}/${gates.length} devices PASS (${cert.kid})`,
  });

  return snapshot;
}

function createPortalInvite(state, input, actor) {
  assertNotFrozen(state);
  const deviceIds = Array.isArray(input.deviceIds) && input.deviceIds.length > 0 ? input.deviceIds : [];
  if (deviceIds.length === 0) {
    throw createError(400, 'INVALID_PORTAL_INVITE', 'At least one deviceId is required');
  }
  for (const id of deviceIds) {
    getDeviceOrThrow(state, id, actor);
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 4) throw createError(400, 'INVALID_PIN', 'Portal PIN must be at least 4 characters');
  const reviewerRole = String(input.reviewerRole || 'NOTIFIED_BODY_AUDITOR').toUpperCase();
  if (!['NOTIFIED_BODY_AUDITOR', 'FDA_CDRH_REVIEWER', 'EU_AUTHORIZED_REP'].includes(reviewerRole)) {
    throw createError(400, 'INVALID_REVIEWER_ROLE', `Unsupported reviewerRole "${reviewerRole}"`);
  }

  const invite = {
    id: input.id || randomId('minv'),
    organization: String(input.organization || 'Notified Body Reviewer').trim(),
    reviewerName: String(input.reviewerName || 'Lead Medical Device Assessor').trim(),
    reviewerRole,
    deviceIds,
    pinHash: hashSecretPin(pin),
    status: 'ACTIVE',
    activeJtis: [],
    expiresAt: input.expiresAt || new Date(Date.now() + 14 * 24 * 3600 * 1000).toISOString(),
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.unshift(invite);

  appendAudit(state, {
    action: 'PORTAL_INVITE_CREATED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: 'ALL',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    summary: `Issued Zero-Leakage ${reviewerRole} invite for ${invite.organization} (${deviceIds.join(',')})`,
  });

  const safe = { ...invite };
  delete safe.pinHash;
  return safe;
}

function loginPortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw createError(401, 'PORTAL_AUTH_FAILED', 'Invalid or revoked portal invite');
  }
  if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
    throw createError(401, 'PORTAL_INVITE_EXPIRED', 'Portal invite has expired');
  }
  if (!verifySecretPin(pin, invite.pinHash)) {
    throw createError(401, 'PORTAL_AUTH_FAILED', 'Invalid portal PIN');
  }

  const signed = signPortalToken(state, {
    inviteId: invite.id,
    organization: invite.organization,
    reviewerName: invite.reviewerName,
    reviewerRole: invite.reviewerRole,
    deviceIds: invite.deviceIds,
  });
  if (!Array.isArray(invite.activeJtis)) invite.activeJtis = [];
  invite.activeJtis.push(signed.payload.jti);

  appendAudit(state, {
    action: 'PORTAL_LOGIN',
    actorId: invite.id,
    actorRole: invite.reviewerRole,
    regionScope: 'ALL',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    summary: `External ${invite.reviewerRole} (${invite.organization}) authenticated`,
  });

  return {
    token: signed.token,
    expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
    invite: {
      id: invite.id,
      organization: invite.organization,
      reviewerName: invite.reviewerName,
      reviewerRole: invite.reviewerRole,
      deviceIds: invite.deviceIds,
    },
  };
}

function revokePortalInvite(state, inviteId, actor) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) throw createError(404, 'INVITE_NOT_FOUND', `Portal invite "${inviteId}" not found`);
  invite.status = 'REVOKED';
  invite.revokedBy = actor.id;
  invite.revokedAt = new Date().toISOString();
  if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
  for (const jti of invite.activeJtis || []) {
    if (!state.revokedJtis.includes(jti)) state.revokedJtis.push(jti);
  }
  appendAudit(state, {
    action: 'PORTAL_INVITE_REVOKED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: 'ALL',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    summary: `Revoked External Portal invite ${invite.id} and invalidated ${(invite.activeJtis || []).length} JTI(s)`,
  });
  const safe = { ...invite };
  delete safe.pinHash;
  return safe;
}

function getPortalDeviceView(state, portalCtx, requestedDeviceId) {
  const allowedIds = portalCtx.payload.deviceIds || [];
  const targetId = requestedDeviceId || allowedIds[0];
  if (!allowedIds.includes(targetId)) {
    throw createError(403, 'PORTAL_SCOPE_FORBIDDEN', `External reviewer cannot access device "${targetId}"`);
  }
  const device = (state.devices || []).find((d) => d.id === targetId);
  if (!device) throw createError(404, 'DEVICE_NOT_FOUND', `Device "${targetId}" not found`);

  const gate = evaluateDeviceReleaseGate(state, device.id, null);
  const controls = (state.controls || []).filter((c) => c.deviceId === device.id);
  const risks = (state.risks || []).filter((r) => r.deviceId === device.id);
  const softwareReleases = (state.softwareReleases || []).filter((s) => s.deviceId === device.id);
  const vigilance = (state.vigilanceReports || []).filter((v) => v.deviceId === device.id);
  const psurs = (state.psurs || []).filter((p) => p.deviceId === device.id);
  const clinicals = (state.clinicalEvaluations || []).filter((c) => c.deviceId === device.id);
  const vaultMeta = ((state.vault && state.vault.records) || [])
    .filter((r) => r.deviceId === device.id)
    .map((r) => sanitizeVaultMeta(r));
  const observations = (state.reviewerObservations || []).filter((o) => o.deviceId === device.id);

  return {
    reviewer: {
      organization: portalCtx.payload.organization,
      reviewerName: portalCtx.payload.reviewerName,
      reviewerRole: portalCtx.payload.reviewerRole,
      allowedDeviceIds: allowedIds,
    },
    gate,
    controls,
    risks,
    softwareReleases,
    vigilance,
    psurs,
    clinicals,
    vaultEvidenceMeta: vaultMeta,
    observations,
  };
}

function submitPortalObservation(state, portalCtx, input) {
  assertNoPhiLeak(input);
  const allowedIds = portalCtx.payload.deviceIds || [];
  const deviceId = input.deviceId || allowedIds[0];
  if (!allowedIds.includes(deviceId)) {
    throw createError(403, 'PORTAL_SCOPE_FORBIDDEN', `Cannot submit observation for out-of-scope device "${deviceId}"`);
  }
  const finding = String(input.finding || '').trim();
  if (!finding) throw createError(400, 'INVALID_OBSERVATION', 'Observation finding text is required');

  const obs = {
    id: randomId('obs'),
    deviceId,
    inviteId: portalCtx.payload.inviteId,
    organization: portalCtx.payload.organization,
    reviewerName: portalCtx.payload.reviewerName,
    reviewerRole: portalCtx.payload.reviewerRole,
    severity: String(input.severity || 'MINOR_NONCONFORMITY').toUpperCase(),
    clauseRef: String(input.clauseRef || 'EU MDR Annex II').trim(),
    finding,
    submittedAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.reviewerObservations)) state.reviewerObservations = [];
  state.reviewerObservations.unshift(obs);

  appendAudit(state, {
    action: 'PORTAL_OBSERVATION_SUBMITTED',
    actorId: portalCtx.payload.inviteId,
    actorRole: portalCtx.payload.reviewerRole,
    regionScope: 'ALL',
    resourceType: 'observation',
    resourceId: obs.id,
    summary: `${obs.organization} logged ${obs.severity} observation on ${deviceId}`,
  });

  return obs;
}

function getOverview(state, actor) {
  const devices = (state.devices || []).filter((d) => canAccessRegion(actor, d.region));
  const gates = devices.map((d) => evaluateDeviceReleaseGate(state, d.id, actor));
  const totalExposureCents = gates.reduce((acc, g) => acc + BigInt(g.exposure.totalExposureCents), 0n);

  return {
    product: 'MDRForge',
    version: '1.0.0',
    actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
    metrics: {
      totalDevices: gates.length,
      certifiedDevices: gates.filter((g) => g.decision === 'PASS').length,
      blockedDevices: gates.filter((g) => g.decision !== 'PASS').length,
      totalRisks: (state.risks || []).filter((r) => canAccessRegion(actor, r.region)).length,
      openVigilance: (state.vigilanceReports || []).filter(
        (v) => canAccessRegion(actor, v.region) && v.status !== 'CLOSED'
      ).length,
      vaultDocuments: ((state.vault && state.vault.records) || []).filter(
        (r) => canAccessRegion(actor, r.region) && !r.shredded
      ).length,
      totalExposureCents: totalExposureCents.toString(),
    },
    inspectionFreeze: (state.governance && state.governance.inspectionFreeze) || { active: false },
    latestPosture: (state.governance && state.governance.latestPosture) || null,
    devices: gates,
  };
}

function getCompiledEudamed(state, deviceId, actor) {
  const device = getDeviceOrThrow(state, deviceId, actor);
  return compileEudamedPayload(
    device,
    (state.controls || []).filter((c) => c.deviceId === device.id),
    (state.risks || []).filter((r) => r.deviceId === device.id),
    (state.psurs || []).filter((p) => p.deviceId === device.id),
    (state.clinicalEvaluations || []).filter((c) => c.deviceId === device.id)
  );
}

function getCompiledFda510k(state, deviceId, actor) {
  const device = getDeviceOrThrow(state, deviceId, actor);
  return compileFda510kSummary(
    device,
    (state.controls || []).filter((c) => c.deviceId === device.id),
    (state.risks || []).filter((r) => r.deviceId === device.id),
    (state.softwareReleases || []).filter((s) => s.deviceId === device.id),
    (state.clinicalEvaluations || []).filter((c) => c.deviceId === device.id)
  );
}

function storeDeviceEvidence(state, input, actor) {
  assertNotFrozen(state);
  assertNoPhiLeak(input);
  const device = getDeviceOrThrow(state, input.deviceId, actor);
  const meta = storeVaultDocument(
    state,
    {
      ...input,
      deviceId: device.id,
      region: device.region,
      isImplantable: device.classification.isImplantable,
    },
    actor
  );
  appendAudit(state, {
    action: 'VAULT_STORED',
    actorId: actor.id,
    actorRole: actor.role,
    regionScope: device.region,
    resourceType: 'vault',
    resourceId: meta.id,
    summary: `Encrypted ${meta.artifactType} (${meta.retentionYears}yr retention) for ${device.id}`,
  });
  return meta;
}

module.exports = {
  createError,
  assertNotFrozen,
  getDeviceOrThrow,
  createDevice,
  updateDeviceControl,
  createRiskHazard,
  updateRiskHazard,
  certifyRiskHazard,
  createSoftwareRelease,
  updateSoftwareSoup,
  certifySoftwareRelease,
  createVigilanceReport,
  updateVigilanceReport,
  closeVigilanceReport,
  createPsur,
  certifyPsur,
  createClinicalEvaluation,
  certifyClinicalEvaluation,
  createWaiverRequest,
  approveWaiver,
  revokeWaiver,
  evaluateDeviceReleaseGate,
  certifyDeviceTechFile,
  setInspectionFreeze,
  runPostureRadar,
  createPortalInvite,
  loginPortalInvite,
  revokePortalInvite,
  getPortalDeviceView,
  submitPortalObservation,
  getOverview,
  getCompiledEudamed,
  getCompiledFda510k,
  storeDeviceEvidence,
};
