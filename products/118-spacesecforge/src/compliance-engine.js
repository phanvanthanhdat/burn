'use strict';

const {
  VALID_JURISDICTIONS,
  VALID_ORBITAL_REGIMES,
  VALID_SEGMENT_TYPES,
  NON_WAIVABLE_CONTROL_CODES,
  MANDATORY_CONTROLS_CATALOG,
  INCIDENT_SEVERITY_HOURS,
  validateNoradCatId,
  validateCosparId,
  validateSpaceFilingId,
  classifyMissionTier,
  evaluateSpaceAssetCompliance,
  evaluateSpaceAuditCompliance,
  evaluateUplinkPackageCompliance,
  evaluateVendorCompliance,
  evaluateIncidentClock,
  calculateSpaceExposure,
} = require('./spacesec-engine');

const {
  randomId,
  hashSecretPin,
  verifySecretPin,
  signCertificate,
  signPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  canAccessJurisdiction,
} = require('./security');

function makeError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function getMissionOrThrow(state, missionId, actor) {
  const mission = (state.missions || []).find((m) => m.id === missionId);
  if (!mission) {
    throw makeError(404, 'MISSION_NOT_FOUND', `Space mission "${missionId}" not found`);
  }
  if (actor && !canAccessJurisdiction(actor, mission.jurisdiction)) {
    throw makeError(403, 'JURISDICTION_SCOPE_DENIED', `Actor scope "${actor.jurisdictionScope}" cannot access jurisdiction "${mission.jurisdiction}"`);
  }
  return mission;
}

function assertDualControl(createdBy, actor, resourceLabel) {
  if (createdBy && actor && createdBy === actor.id) {
    throw makeError(
      409,
      'SOD_VIOLATION',
      `Dual-control Separation of Duties violation: creator "${actor.id}" cannot self-approve ${resourceLabel}`
    );
  }
}

function isWaiverActiveForControl(state, missionId, controlCode) {
  const now = Date.now();
  return (state.waivers || []).some(
    (w) =>
      w.missionId === missionId &&
      w.controlCode === controlCode &&
      w.status === 'APPROVED' &&
      new Date(w.expiresAt).getTime() > now
  );
}

function evaluateMissionGate(state, missionId) {
  const mission = (state.missions || []).find((m) => m.id === missionId);
  if (!mission) {
    throw makeError(404, 'MISSION_NOT_FOUND', `Space mission "${missionId}" not found`);
  }

  const controls = (state.controls || []).filter((c) => c.missionId === missionId);
  const assets = (state.spaceAssets || []).filter((a) => a.missionId === missionId);
  const audits = (state.audits || []).filter((a) => a.missionId === missionId);
  const uplinks = (state.uplinkPackages || []).filter((u) => u.missionId === missionId);
  const incidents = (state.incidents || []).filter((i) => i.missionId === missionId);
  const vendors = (state.vendors || []).filter((v) => v.missionId === missionId);

  const blockers = [];
  const warnings = [];

  if (state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active) {
    blockers.push({
      code: 'GLOBAL_RF_UPLINK_FREEZE',
      message: state.governance.globalFreeze.reason || 'Global Orbital RF Uplink Freeze is active',
    });
  }

  if (mission.deorbit5YearCompliant === false) {
    blockers.push({
      code: 'FCC_DEORBIT_NON_COMPLIANT',
      message: 'Spacecraft mission does not meet FCC 5-year post-mission deorbit / passivation mandate',
    });
  }

  let nonCompliantControls = 0;
  for (const ctrl of controls) {
    const waived = isWaiverActiveForControl(state, missionId, ctrl.code);
    if (ctrl.status !== 'PASS' && !waived) {
      nonCompliantControls += 1;
      blockers.push({
        code: `CONTROL_INCOMPLETE:${ctrl.code}`,
        message: `Mandatory control ${ctrl.code} (${ctrl.pillar}) is ${ctrl.status}`,
      });
    }
  }
  if (controls.length < MANDATORY_CONTROLS_CATALOG.length) {
    blockers.push({
      code: 'MISSING_MANDATORY_CONTROLS',
      message: `Expected ${MANDATORY_CONTROLS_CATALOG.length} mandatory controls, found ${controls.length}`,
    });
  }

  let nonCompliantAssets = 0;
  if (assets.length === 0) {
    blockers.push({
      code: 'NO_SPACE_ASSETS_REGISTERED',
      message: 'At least one approved Spacecraft TT&C / MOC SDLS asset is required',
    });
  }
  for (const a of assets) {
    const check = evaluateSpaceAssetCompliance(a);
    if (!check.compliant || a.status !== 'APPROVED') {
      nonCompliantAssets += 1;
      blockers.push({
        code: `ASSET_NOT_CLEARED:${a.id}`,
        message: `Space/Ground asset "${a.name}" is ${a.status}${check.violations.length ? `: ${check.violations[0]}` : ''}`,
      });
    }
  }

  const approvedAudits = audits.filter((a) => a.status === 'APPROVED' && evaluateSpaceAuditCompliance(a).compliant);
  if (approvedAudits.length === 0) {
    blockers.push({
      code: 'NO_APPROVED_SDLS_AUDIT',
      message: 'At least one approved clean CCSDS SDLS / NIST IR 8401 ground-orbital audit is required',
    });
  }

  const pendingOrBadUplinks = uplinks.filter((u) => u.status !== 'APPROVED' || !evaluateUplinkPackageCompliance(u).compliant);
  if (pendingOrBadUplinks.length > 0) {
    for (const u of pendingOrBadUplinks) {
      blockers.push({
        code: `UPLINK_NOT_CLEARED:${u.id}`,
        message: `Flight software / RF uplink package "${u.title}" is ${u.status}`,
      });
    }
  }

  let overdueIncidents = 0;
  for (const inc of incidents) {
    if (inc.status !== 'CLOSED') {
      const clock = evaluateIncidentClock(inc);
      if (clock.isOverdue) {
        overdueIncidents += 1;
        blockers.push({
          code: `INCIDENT_OVERDUE:${inc.id}`,
          message: `Open ${inc.severity} incident "${inc.title}" exceeded ${clock.slaHours}h Space-ISAC/Regulator notification SLA`,
        });
      } else if (inc.severity === 'UNAUTH_TC_HIJACK' || inc.severity === 'RF_JAMMING_SPOOFING') {
        blockers.push({
          code: `CRITICAL_INCIDENT_OPEN:${inc.id}`,
          message: `Critical orbital incident "${inc.title}" (${inc.severity}) remains open`,
        });
      } else {
        warnings.push(`Open incident "${inc.title}" (${inc.severity}) within SLA window`);
      }
    }
  }

  for (const v of vendors) {
    const vCheck = evaluateVendorCompliance(v);
    if (v.status !== 'APPROVED' || !vCheck.compliant) {
      blockers.push({
        code: `VENDOR_NOT_CLEARED:${v.id}`,
        message: `Bus/Payload/GSaaS vendor "${v.name}" is ${v.status}`,
      });
    }
  }

  const exposure = calculateSpaceExposure(mission, {
    nonCompliantControls,
    nonCompliantAssets,
    overdueIncidents,
  });

  const frozen = Boolean(state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active);
  const decision = frozen ? 'FROZEN' : blockers.length === 0 ? 'PASS' : 'BLOCKED';
  const score = Math.max(
    0,
    Math.min(
      100,
      Math.round(
        100 -
          nonCompliantControls * 6 -
          nonCompliantAssets * 12 -
          overdueIncidents * 15 -
          (approvedAudits.length === 0 ? 15 : 0) -
          pendingOrBadUplinks.length * 8 -
          (frozen ? 50 : 0)
      )
    )
  );

  return {
    missionId: mission.id,
    missionName: mission.name,
    jurisdiction: mission.jurisdiction,
    decision,
    cleared: decision === 'PASS',
    frozen,
    readinessScore: score,
    blockerCount: blockers.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date().toISOString(),
  };
}

function getFleetOverview(state, actor) {
  const visibleMissions = (state.missions || []).filter((m) => !actor || canAccessJurisdiction(actor, m.jurisdiction));
  const gates = visibleMissions.map((m) => evaluateMissionGate(state, m.id));
  let clearedCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposure = 0n;
  let totalRegulatoryPenalty = 0n;
  let totalOutageSla = 0n;
  let totalSpacecraft = 0;

  for (let i = 0; i < visibleMissions.length; i += 1) {
    const m = visibleMissions[i];
    const g = gates[i];
    totalSpacecraft += Number(m.spacecraftCount || 1);
    if (g.decision === 'PASS') clearedCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposure += BigInt(g.exposure.totalExposureUsd);
    totalRegulatoryPenalty += BigInt(g.exposure.regulatoryPenaltyUsd);
    totalOutageSla += BigInt(g.exposure.transponderOutageSlaUsd);
  }

  const missionIds = new Set(visibleMissions.map((m) => m.id));
  const openIncidents = (state.incidents || []).filter((i) => missionIds.has(i.missionId) && i.status !== 'CLOSED');
  const overdueIncidents = openIncidents.filter((i) => evaluateIncidentClock(i).isOverdue);

  return {
    totalMissions: visibleMissions.length,
    totalSpacecraft,
    clearedMissions: clearedCount,
    blockedMissions: blockedCount,
    frozenMissions: frozenCount,
    openIncidents: openIncidents.length,
    overdueIncidents: overdueIncidents.length,
    globalFreeze: state.governance ? state.governance.globalFreeze : { active: false },
    financialExposure: {
      totalExposureUsd: totalExposure.toString(),
      regulatoryPenaltyUsd: totalRegulatoryPenalty.toString(),
      transponderOutageSlaUsd: totalOutageSla.toString(),
    },
    missions: gates,
    lastRadar: state.lastRadar || null,
    generatedAt: new Date().toISOString(),
  };
}

function createMission(state, input, actor) {
  const id = String(input.id || randomId('msn')).trim();
  if ((state.missions || []).some((m) => m.id === id)) {
    throw makeError(409, 'DUPLICATE_MISSION', `Space mission "${id}" already exists`);
  }
  const norad = validateNoradCatId(input.noradCatId);
  if (!norad.valid) throw makeError(400, 'INVALID_NORAD_ID', norad.reason);
  const cospar = validateCosparId(input.cosparId);
  if (!cospar.valid) throw makeError(400, 'INVALID_COSPAR_ID', cospar.reason);
  const filing = validateSpaceFilingId(input.spaceFilingId);
  if (!filing.valid) throw makeError(400, 'INVALID_SPACE_FILING_ID', filing.reason);

  const jurisdiction = String(input.jurisdiction || 'US_FCC_USSPACECOM').toUpperCase();
  if (!VALID_JURISDICTIONS.has(jurisdiction)) {
    throw makeError(400, 'INVALID_JURISDICTION', `Unsupported jurisdiction "${jurisdiction}"`);
  }
  if (actor && !canAccessJurisdiction(actor, jurisdiction)) {
    throw makeError(403, 'JURISDICTION_SCOPE_DENIED', `Actor cannot create mission in jurisdiction "${jurisdiction}"`);
  }

  const orbitalRegime = String(input.orbitalRegime || 'LEO_CONSTELLATION').toUpperCase();
  if (!VALID_ORBITAL_REGIMES.has(orbitalRegime)) {
    throw makeError(400, 'INVALID_ORBITAL_REGIME', `Unsupported orbitalRegime "${orbitalRegime}"`);
  }

  const tierInfo = classifyMissionTier({
    orbitalRegime,
    spacecraftCount: input.spacecraftCount,
    govDualUse: input.govDualUse,
  });

  const now = new Date().toISOString();
  const mission = {
    id,
    name: String(input.name || 'Unnamed Orbital Mission').trim(),
    operatorName: String(input.operatorName || 'Orbital Operations Inc.').trim(),
    noradCatId: norad.normalized,
    cosparId: cospar.normalized,
    spaceFilingId: filing.normalized,
    filingType: filing.filingType,
    jurisdiction,
    orbitalRegime,
    riskTier: tierInfo.riskTier,
    requiredSdlsLevel: tierInfo.requiredSdlsLevel,
    spacecraftCount: Math.max(1, Math.floor(Number(input.spacecraftCount || 1))),
    govDualUse: Boolean(input.govDualUse),
    deorbit5YearCompliant: input.deorbit5YearCompliant !== false,
    transponderHourlyRevenueUsd: Math.max(0, Math.floor(Number(input.transponderHourlyRevenueUsd || 18000))),
    mocLocation: String(input.mocLocation || 'Colorado Springs Primary MOC').trim(),
    certificateToken: null,
    certifiedAt: null,
    certifiedBy: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
  };

  if (!Array.isArray(state.missions)) state.missions = [];
  if (!Array.isArray(state.controls)) state.controls = [];
  state.missions.push(mission);

  const initialStatus = input.initialControlStatus === 'PASS' ? 'PASS' : 'IN_PROGRESS';
  const createdControls = [];
  for (const tpl of MANDATORY_CONTROLS_CATALOG) {
    const ctrl = {
      id: randomId('ctl'),
      missionId: mission.id,
      code: tpl.code,
      pillar: tpl.pillar,
      title: tpl.title,
      reference: tpl.reference,
      nonWaivable: tpl.nonWaivable,
      status: initialStatus,
      evidenceNote: initialStatus === 'PASS' ? 'Baseline SPD-5 / CCSDS SDLS evidence verified' : 'Pending verification',
      updatedBy: actor ? actor.id : 'system',
      updatedAt: now,
    };
    state.controls.push(ctrl);
    createdControls.push(ctrl);
  }

  appendAudit(state, {
    action: 'MISSION_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'mission',
    resourceId: mission.id,
    summary: `Registered mission "${mission.name}" (${mission.noradCatId} / ${mission.cosparId})`,
  });

  return { mission, controls: createdControls };
}

function updateControl(state, controlId, input, actor) {
  const ctrl = (state.controls || []).find((c) => c.id === controlId);
  if (!ctrl) throw makeError(404, 'CONTROL_NOT_FOUND', `Control "${controlId}" not found`);
  const mission = getMissionOrThrow(state, ctrl.missionId, actor);

  const status = String(input.status || '').toUpperCase();
  if (!['PASS', 'IN_PROGRESS', 'FAIL'].includes(status)) {
    throw makeError(400, 'INVALID_CONTROL_STATUS', `Status must be PASS, IN_PROGRESS, or FAIL`);
  }
  ctrl.status = status;
  if (input.evidenceNote !== undefined) {
    ctrl.evidenceNote = String(input.evidenceNote).trim();
  }
  ctrl.updatedBy = actor ? actor.id : 'system';
  ctrl.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'CONTROL_UPDATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'control',
    resourceId: ctrl.id,
    summary: `Control ${ctrl.code} on ${mission.id} updated to ${ctrl.status}`,
  });

  return ctrl;
}

function certifyMission(state, missionId, input, actor) {
  const mission = getMissionOrThrow(state, missionId, actor);
  assertDualControl(mission.createdBy, actor, `mission "${mission.id}"`);
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'SPACE_MISSION_RF_CLEARED', [
    'SPACE_MISSION_RF_CLEARED',
  ]);
  const gate = evaluateMissionGate(state, mission.id);
  if (gate.decision !== 'PASS') {
    throw makeError(409, 'MISSION_GATE_BLOCKED', `Cannot certify mission "${mission.id}": gate decision is ${gate.decision}`, {
      blockers: gate.blockers,
    });
  }
  const cert = signCertificate(state, 'SPMS1', {
    missionId: mission.id,
    noradCatId: mission.noradCatId,
    cosparId: mission.cosparId,
    spaceFilingId: mission.spaceFilingId,
    jurisdiction: mission.jurisdiction,
    readinessScore: gate.readinessScore,
    esig,
    issuedAt: new Date().toISOString(),
  });
  mission.certificateToken = cert.token;
  mission.certifiedAt = cert.payload.issuedAt;
  mission.certifiedBy = actor.id;

  appendAudit(state, {
    action: 'MISSION_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'mission',
    resourceId: mission.id,
    summary: `Sealed Ed25519 SPMS1 orbital RF clearance certificate for ${mission.name}`,
  });
  return { mission, certificate: cert, gate };
}

function createSpaceAsset(state, input, actor) {
  const mission = getMissionOrThrow(state, input.missionId, actor);
  const seg = String(input.segmentType || 'SPACECRAFT_TT_C').toUpperCase();
  if (!VALID_SEGMENT_TYPES.has(seg)) {
    throw makeError(400, 'INVALID_SEGMENT_TYPE', `Unsupported segmentType "${seg}"`);
  }
  const asset = {
    id: randomId('spa'),
    missionId: mission.id,
    name: String(input.name || 'Unnamed Orbital Asset').trim(),
    segmentType: seg,
    rfBand: String(input.rfBand || 'S-BAND / X-BAND').trim(),
    cryptoSuite: String(input.cryptoSuite || 'AES-256-GCM').toUpperCase(),
    sdlsAuthenticatedTc: Boolean(input.sdlsAuthenticatedTc),
    antiReplayCounterEnabled: Boolean(input.antiReplayCounterEnabled),
    mocAirGapEnforced: Boolean(input.mocAirGapEnforced),
    rfUplinkDualControl: Boolean(input.rfUplinkDualControl),
    keyRotationDays: Number(input.keyRotationDays || 30),
    goldenFswSha256: String(input.goldenFswSha256 || '').trim().toLowerCase(),
    status: 'PENDING_REVIEW',
    certificateToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
  };
  const check = evaluateSpaceAssetCompliance(asset);
  asset.complianceFindings = check.violations;
  if (!Array.isArray(state.spaceAssets)) state.spaceAssets = [];
  state.spaceAssets.unshift(asset);

  appendAudit(state, {
    action: 'SPACE_ASSET_REGISTERED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'spaceAsset',
    resourceId: asset.id,
    summary: `Registered ${asset.segmentType} "${asset.name}" (${check.compliant ? 'COMPLIANT' : 'VIOLATIONS'})`,
  });

  return { asset, compliance: check };
}

function approveSpaceAsset(state, assetId, input, actor) {
  const asset = (state.spaceAssets || []).find((a) => a.id === assetId);
  if (!asset) throw makeError(404, 'ASSET_NOT_FOUND', `Space asset "${assetId}" not found`);
  const mission = getMissionOrThrow(state, asset.missionId, actor);
  assertDualControl(asset.createdBy, actor, `space asset "${asset.id}"`);
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'CCSDS_SDLS_ASSET_APPROVED', [
    'CCSDS_SDLS_ASSET_APPROVED',
  ]);

  // Atomic candidate check BEFORE mutating stored record
  const candidate = {
    ...asset,
    ...(input.cryptoSuite !== undefined ? { cryptoSuite: String(input.cryptoSuite).toUpperCase() } : {}),
    ...(input.sdlsAuthenticatedTc !== undefined ? { sdlsAuthenticatedTc: Boolean(input.sdlsAuthenticatedTc) } : {}),
    ...(input.antiReplayCounterEnabled !== undefined ? { antiReplayCounterEnabled: Boolean(input.antiReplayCounterEnabled) } : {}),
    ...(input.mocAirGapEnforced !== undefined ? { mocAirGapEnforced: Boolean(input.mocAirGapEnforced) } : {}),
    ...(input.rfUplinkDualControl !== undefined ? { rfUplinkDualControl: Boolean(input.rfUplinkDualControl) } : {}),
    ...(input.keyRotationDays !== undefined ? { keyRotationDays: Number(input.keyRotationDays) } : {}),
    ...(input.goldenFswSha256 !== undefined ? { goldenFswSha256: String(input.goldenFswSha256).trim().toLowerCase() } : {}),
  };
  const check = evaluateSpaceAssetCompliance(candidate);
  if (!check.compliant) {
    throw makeError(409, 'SDLS_ASSET_NON_COMPLIANT', `Cannot approve space asset "${asset.name}": ${check.violations.join('; ')}`, {
      violations: check.violations,
    });
  }

  Object.assign(asset, candidate);
  asset.complianceFindings = [];
  asset.status = 'APPROVED';
  asset.approvedBy = actor.id;
  asset.approvedAt = new Date().toISOString();
  const cert = signCertificate(state, 'SPSD1', {
    assetId: asset.id,
    missionId: mission.id,
    segmentType: asset.segmentType,
    cryptoSuite: asset.cryptoSuite,
    goldenFswSha256: asset.goldenFswSha256,
    esig,
    issuedAt: asset.approvedAt,
  });
  asset.certificateToken = cert.token;

  appendAudit(state, {
    action: 'SPACE_ASSET_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'spaceAsset',
    resourceId: asset.id,
    summary: `Approved CCSDS SDLS asset "${asset.name}" and sealed SPSD1 certificate`,
  });

  return { asset, certificate: cert };
}

function createSpaceAudit(state, input, actor) {
  const mission = getMissionOrThrow(state, input.missionId, actor);
  const audit = {
    id: randomId('aud'),
    missionId: mission.id,
    title: String(input.title || 'Annual SPD-5 / CCSDS 355.0-B-2 / NIST IR 8401 Audit').trim(),
    auditFramework: String(input.auditFramework || 'NIST_IR_8401_CCSDS_SDLS').toUpperCase(),
    unauthenticatedTcPaths: Number(input.unauthenticatedTcPaths ?? 0),
    mocDirectInternetPaths: Number(input.mocDirectInternetPaths ?? 0),
    sdlsKeyCoveragePct: Number(input.sdlsKeyCoveragePct ?? 100),
    rfAnomalyDetectionEnabled: Boolean(input.rfAnomalyDetectionEnabled),
    safeModeAutonomousFallbackTested: Boolean(input.safeModeAutonomousFallbackTested),
    telemetryLogRetentionMonths: Number(input.telemetryLogRetentionMonths ?? 36),
    goldenGroundConfigSha256: String(input.goldenGroundConfigSha256 || '').trim().toLowerCase(),
    status: 'PENDING_APPROVAL',
    certificateToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
  };
  const check = evaluateSpaceAuditCompliance(audit);
  audit.complianceFindings = check.violations;
  if (!Array.isArray(state.audits)) state.audits = [];
  state.audits.unshift(audit);

  appendAudit(state, {
    action: 'SPACE_AUDIT_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'audit',
    resourceId: audit.id,
    summary: `Logged ground/orbital security audit "${audit.title}"`,
  });
  return { audit, compliance: check };
}

function approveSpaceAudit(state, auditId, input, actor) {
  const audit = (state.audits || []).find((a) => a.id === auditId);
  if (!audit) throw makeError(404, 'AUDIT_NOT_FOUND', `Audit "${auditId}" not found`);
  const mission = getMissionOrThrow(state, audit.missionId, actor);
  assertDualControl(audit.createdBy, actor, `audit "${audit.id}"`);
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'GROUND_ORBITAL_AUDIT_APPROVED', [
    'GROUND_ORBITAL_AUDIT_APPROVED',
  ]);

  const candidate = {
    ...audit,
    ...(input.unauthenticatedTcPaths !== undefined ? { unauthenticatedTcPaths: Number(input.unauthenticatedTcPaths) } : {}),
    ...(input.mocDirectInternetPaths !== undefined ? { mocDirectInternetPaths: Number(input.mocDirectInternetPaths) } : {}),
    ...(input.sdlsKeyCoveragePct !== undefined ? { sdlsKeyCoveragePct: Number(input.sdlsKeyCoveragePct) } : {}),
    ...(input.rfAnomalyDetectionEnabled !== undefined ? { rfAnomalyDetectionEnabled: Boolean(input.rfAnomalyDetectionEnabled) } : {}),
    ...(input.safeModeAutonomousFallbackTested !== undefined ? { safeModeAutonomousFallbackTested: Boolean(input.safeModeAutonomousFallbackTested) } : {}),
    ...(input.telemetryLogRetentionMonths !== undefined ? { telemetryLogRetentionMonths: Number(input.telemetryLogRetentionMonths) } : {}),
    ...(input.goldenGroundConfigSha256 !== undefined ? { goldenGroundConfigSha256: String(input.goldenGroundConfigSha256).trim().toLowerCase() } : {}),
  };
  const check = evaluateSpaceAuditCompliance(candidate);
  if (!check.compliant) {
    throw makeError(409, 'AUDIT_NON_COMPLIANT', `Cannot approve audit "${audit.title}": ${check.violations.join('; ')}`, {
      violations: check.violations,
    });
  }

  Object.assign(audit, candidate);
  audit.complianceFindings = [];
  audit.status = 'APPROVED';
  audit.approvedBy = actor.id;
  audit.approvedAt = new Date().toISOString();
  const cert = signCertificate(state, 'SPAU1', {
    auditId: audit.id,
    missionId: mission.id,
    auditFramework: audit.auditFramework,
    goldenGroundConfigSha256: audit.goldenGroundConfigSha256,
    esig,
    issuedAt: audit.approvedAt,
  });
  audit.certificateToken = cert.token;

  appendAudit(state, {
    action: 'SPACE_AUDIT_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'audit',
    resourceId: audit.id,
    summary: `Approved ground/orbital audit "${audit.title}" and sealed SPAU1 certificate`,
  });
  return { audit, certificate: cert };
}

function createUplinkPackage(state, input, actor) {
  const mission = getMissionOrThrow(state, input.missionId, actor);
  const pkg = {
    id: randomId('upl'),
    missionId: mission.id,
    title: String(input.title || 'Flight Software Signed Uplink').trim(),
    packageType: String(input.packageType || 'FSW_FIRMWARE_UPLINK').toUpperCase(),
    patchStatus: String(input.patchStatus || 'STANDARD_RELEASE').toUpperCase(),
    sdlsSignedFrameVerified: Boolean(input.sdlsSignedFrameVerified),
    dualPartitionRollbackReady: Boolean(input.dualPartitionRollbackReady),
    hardwareInLoopSimPassed: Boolean(input.hardwareInLoopSimPassed),
    cleanBuildKioskEngines: Number(input.cleanBuildKioskEngines || 0),
    goldenPayloadSha256: String(input.goldenPayloadSha256 || '').trim().toLowerCase(),
    compensatingControls: String(input.compensatingControls || '').trim(),
    status: 'PENDING_APPROVAL',
    certificateToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
  };
  const check = evaluateUplinkPackageCompliance(pkg);
  pkg.complianceFindings = check.violations;
  if (!Array.isArray(state.uplinkPackages)) state.uplinkPackages = [];
  state.uplinkPackages.unshift(pkg);

  appendAudit(state, {
    action: 'UPLINK_PACKAGE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'uplinkPackage',
    resourceId: pkg.id,
    summary: `Staged ${pkg.packageType} package "${pkg.title}"`,
  });
  return { uplinkPackage: pkg, compliance: check };
}

function approveUplinkPackage(state, uplinkId, input, actor) {
  const pkg = (state.uplinkPackages || []).find((u) => u.id === uplinkId);
  if (!pkg) throw makeError(404, 'UPLINK_NOT_FOUND', `Uplink package "${uplinkId}" not found`);
  const mission = getMissionOrThrow(state, pkg.missionId, actor);
  assertDualControl(pkg.createdBy, actor, `uplink package "${pkg.id}"`);
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'FSW_RF_UPLINK_APPROVED', [
    'FSW_RF_UPLINK_APPROVED',
  ]);

  const candidate = {
    ...pkg,
    ...(input.sdlsSignedFrameVerified !== undefined ? { sdlsSignedFrameVerified: Boolean(input.sdlsSignedFrameVerified) } : {}),
    ...(input.dualPartitionRollbackReady !== undefined ? { dualPartitionRollbackReady: Boolean(input.dualPartitionRollbackReady) } : {}),
    ...(input.hardwareInLoopSimPassed !== undefined ? { hardwareInLoopSimPassed: Boolean(input.hardwareInLoopSimPassed) } : {}),
    ...(input.cleanBuildKioskEngines !== undefined ? { cleanBuildKioskEngines: Number(input.cleanBuildKioskEngines) } : {}),
    ...(input.goldenPayloadSha256 !== undefined ? { goldenPayloadSha256: String(input.goldenPayloadSha256).trim().toLowerCase() } : {}),
    ...(input.compensatingControls !== undefined ? { compensatingControls: String(input.compensatingControls).trim() } : {}),
  };
  const check = evaluateUplinkPackageCompliance(candidate);
  if (!check.compliant) {
    throw makeError(409, 'UPLINK_NON_COMPLIANT', `Cannot approve uplink "${pkg.title}": ${check.violations.join('; ')}`, {
      violations: check.violations,
    });
  }

  Object.assign(pkg, candidate);
  pkg.complianceFindings = [];
  pkg.status = 'APPROVED';
  pkg.approvedBy = actor.id;
  pkg.approvedAt = new Date().toISOString();
  const cert = signCertificate(state, 'SPUP1', {
    uplinkId: pkg.id,
    missionId: mission.id,
    packageType: pkg.packageType,
    goldenPayloadSha256: pkg.goldenPayloadSha256,
    esig,
    issuedAt: pkg.approvedAt,
  });
  pkg.certificateToken = cert.token;

  appendAudit(state, {
    action: 'UPLINK_PACKAGE_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'uplinkPackage',
    resourceId: pkg.id,
    summary: `Approved FSW/RF uplink "${pkg.title}" and sealed SPUP1 certificate`,
  });
  return { uplinkPackage: pkg, certificate: cert };
}

function createIncident(state, input, actor) {
  const mission = getMissionOrThrow(state, input.missionId, actor);
  const severity = String(input.severity || 'RF_JAMMING_SPOOFING').toUpperCase();
  if (!INCIDENT_SEVERITY_HOURS[severity]) {
    throw makeError(400, 'INVALID_INCIDENT_SEVERITY', `Severity must be one of ${Object.keys(INCIDENT_SEVERITY_HOURS).join(', ')}`);
  }
  const now = new Date().toISOString();
  const inc = {
    id: randomId('inc'),
    missionId: mission.id,
    title: String(input.title || 'Orbital Cyber / RF Anomaly').trim(),
    severity,
    summary: String(input.summary || '').trim(),
    detectedAt: input.detectedAt || now,
    regulatorNotifiedAt: null,
    spaceIsacRef: null,
    safeModePreserved: input.safeModePreserved !== false,
    status: 'OPEN',
    closureNote: null,
    certificateToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    closedBy: null,
    closedAt: null,
  };
  if (!Array.isArray(state.incidents)) state.incidents = [];
  state.incidents.unshift(inc);

  appendAudit(state, {
    action: 'INCIDENT_OPENED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'incident',
    resourceId: inc.id,
    summary: `Opened ${inc.severity} incident "${inc.title}"`,
  });
  return { ...inc, clock: evaluateIncidentClock(inc) };
}

function notifyRegulatorForIncident(state, incidentId, input, actor) {
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) throw makeError(404, 'INCIDENT_NOT_FOUND', `Incident "${incidentId}" not found`);
  const mission = getMissionOrThrow(state, inc.missionId, actor);
  inc.regulatorNotifiedAt = input.notifiedAt || new Date().toISOString();
  inc.spaceIsacRef = String(input.spaceIsacRef || `SISAC-${Date.now().toString().slice(-6)}`).trim();

  appendAudit(state, {
    action: 'INCIDENT_REGULATOR_NOTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'incident',
    resourceId: inc.id,
    summary: `Logged Space-ISAC / Regulator notification ${inc.spaceIsacRef} for incident ${inc.id}`,
  });
  return { ...inc, clock: evaluateIncidentClock(inc) };
}

function closeIncident(state, incidentId, input, actor) {
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) throw makeError(404, 'INCIDENT_NOT_FOUND', `Incident "${incidentId}" not found`);
  const mission = getMissionOrThrow(state, inc.missionId, actor);
  assertDualControl(inc.createdBy, actor, `incident "${inc.id}"`);
  if (!inc.regulatorNotifiedAt) {
    throw makeError(409, 'REGULATOR_NOTIFICATION_REQUIRED', 'Space-ISAC / Regulator notification must be logged before closing orbital incident');
  }
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'ORBITAL_INCIDENT_CLOSED', [
    'ORBITAL_INCIDENT_CLOSED',
  ]);
  inc.status = 'CLOSED';
  inc.closureNote = String(input.closureNote || 'Root cause remediated and RF/SDLS telemetry verified nominal').trim();
  inc.safeModePreserved = input.safeModePreserved !== false;
  inc.closedBy = actor.id;
  inc.closedAt = new Date().toISOString();

  const cert = signCertificate(state, 'SPIN1', {
    incidentId: inc.id,
    missionId: mission.id,
    severity: inc.severity,
    spaceIsacRef: inc.spaceIsacRef,
    safeModePreserved: inc.safeModePreserved,
    esig,
    closedAt: inc.closedAt,
  });
  inc.certificateToken = cert.token;

  appendAudit(state, {
    action: 'INCIDENT_CLOSED',
    actorId: actor.id,
    actorRole: actor.role,
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'incident',
    resourceId: inc.id,
    summary: `Closed orbital incident "${inc.title}" and sealed SPIN1 certificate`,
  });
  return { incident: { ...inc, clock: evaluateIncidentClock(inc) }, certificate: cert };
}

function createVendor(state, input, actor, source = 'INTERNAL') {
  const mission = getMissionOrThrow(state, input.missionId, source === 'PORTAL' ? null : actor);
  const vendor = {
    id: randomId('vnd'),
    missionId: mission.id,
    name: String(input.name || 'Unnamed Space OEM / GSaaS Provider').trim(),
    vendorType: String(input.vendorType || 'SPACECRAFT_BUS_OEM').toUpperCase(),
    sbomProvided: Boolean(input.sbomProvided),
    sdlsComplianceAttested: Boolean(input.sdlsComplianceAttested),
    supplyChainProvenanceVerified: Boolean(input.supplyChainProvenanceVerified),
    breachNoticeHours: Number(input.breachNoticeHours ?? 24),
    submittedVia: source,
    status: 'PENDING_REVIEW',
    certificateToken: null,
    createdBy: actor ? actor.id : 'portal_external',
    createdAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
  };
  const check = evaluateVendorCompliance(vendor);
  vendor.complianceFindings = check.violations;
  if (!Array.isArray(state.vendors)) state.vendors = [];
  state.vendors.unshift(vendor);

  appendAudit(state, {
    action: source === 'PORTAL' ? 'PORTAL_VENDOR_SUBMITTED' : 'VENDOR_REGISTERED',
    actorId: actor ? actor.id : 'portal_external',
    actorRole: actor ? actor.role : 'EXTERNAL_PORTAL',
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'vendor',
    resourceId: vendor.id,
    summary: `Registered Space OEM/GSaaS vendor "${vendor.name}" via ${source}`,
  });
  return { vendor, compliance: check };
}

function approveVendor(state, vendorId, input, actor) {
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) throw makeError(404, 'VENDOR_NOT_FOUND', `Vendor "${vendorId}" not found`);
  const mission = getMissionOrThrow(state, vendor.missionId, actor);
  assertDualControl(vendor.createdBy, actor, `vendor "${vendor.id}"`);
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'SPACE_OEM_VENDOR_APPROVED', [
    'SPACE_OEM_VENDOR_APPROVED',
  ]);

  const candidate = {
    ...vendor,
    ...(input.sbomProvided !== undefined ? { sbomProvided: Boolean(input.sbomProvided) } : {}),
    ...(input.sdlsComplianceAttested !== undefined ? { sdlsComplianceAttested: Boolean(input.sdlsComplianceAttested) } : {}),
    ...(input.supplyChainProvenanceVerified !== undefined ? { supplyChainProvenanceVerified: Boolean(input.supplyChainProvenanceVerified) } : {}),
    ...(input.breachNoticeHours !== undefined ? { breachNoticeHours: Number(input.breachNoticeHours) } : {}),
  };
  const check = evaluateVendorCompliance(candidate);
  if (!check.compliant) {
    throw makeError(409, 'VENDOR_NON_COMPLIANT', `Cannot approve vendor "${vendor.name}": ${check.violations.join('; ')}`, {
      violations: check.violations,
    });
  }
  Object.assign(vendor, candidate);
  vendor.complianceFindings = [];
  vendor.status = 'APPROVED';
  vendor.approvedBy = actor.id;
  vendor.approvedAt = new Date().toISOString();

  const cert = signCertificate(state, 'SPVN1', {
    vendorId: vendor.id,
    missionId: mission.id,
    vendorName: vendor.name,
    vendorType: vendor.vendorType,
    esig,
    issuedAt: vendor.approvedAt,
  });
  vendor.certificateToken = cert.token;

  appendAudit(state, {
    action: 'VENDOR_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'vendor',
    resourceId: vendor.id,
    summary: `Approved Bus/Payload/GSaaS vendor "${vendor.name}" and sealed SPVN1 certificate`,
  });
  return { vendor, certificate: cert };
}

function createWaiver(state, input, actor) {
  const mission = getMissionOrThrow(state, input.missionId, actor);
  const controlCode = String(input.controlCode || '').trim().toUpperCase();
  if (NON_WAIVABLE_CONTROL_CODES.has(controlCode)) {
    throw makeError(
      403,
      'NON_WAIVABLE_STATUTORY_CONTROL',
      `Statutory space incident/forensics control "${controlCode}" cannot be waived under EU NIS2 / US FCC / Space-ISAC mandates`
    );
  }
  const ctrl = (state.controls || []).find((c) => c.missionId === mission.id && c.code === controlCode);
  if (!ctrl) {
    throw makeError(404, 'CONTROL_NOT_FOUND', `Control "${controlCode}" not found on mission "${mission.id}"`);
  }
  const compensatingControl = String(input.compensatingControl || '').trim();
  if (compensatingControl.length < 12) {
    throw makeError(400, 'COMPENSATING_CONTROL_REQUIRED', 'Compensating control justification must be at least 12 characters');
  }
  const durationDays = Math.min(90, Math.max(1, Number(input.durationDays || 30)));
  const expiresAt = new Date(Date.now() + durationDays * 86400 * 1000).toISOString();
  const waiver = {
    id: randomId('wvr'),
    missionId: mission.id,
    controlCode,
    compensatingControl,
    durationDays,
    expiresAt,
    status: 'PENDING_APPROVAL',
    certificateToken: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.unshift(waiver);

  appendAudit(state, {
    action: 'WAIVER_REQUESTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Requested ${durationDays}d compensating waiver for ${controlCode} on ${mission.id}`,
  });
  return waiver;
}

function approveWaiver(state, waiverId, input, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
  const mission = getMissionOrThrow(state, waiver.missionId, actor);
  if (NON_WAIVABLE_CONTROL_CODES.has(waiver.controlCode)) {
    throw makeError(403, 'NON_WAIVABLE_STATUTORY_CONTROL', `Control "${waiver.controlCode}" is non-waivable`);
  }
  assertDualControl(waiver.createdBy, actor, `waiver "${waiver.id}"`);
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'SPACE_COMPENSATING_WAIVER_APPROVED', [
    'SPACE_COMPENSATING_WAIVER_APPROVED',
  ]);
  waiver.status = 'APPROVED';
  waiver.approvedBy = actor.id;
  waiver.approvedAt = new Date().toISOString();

  const cert = signCertificate(state, 'SPWA1', {
    waiverId: waiver.id,
    missionId: mission.id,
    controlCode: waiver.controlCode,
    expiresAt: waiver.expiresAt,
    esig,
    issuedAt: waiver.approvedAt,
  });
  waiver.certificateToken = cert.token;

  appendAudit(state, {
    action: 'WAIVER_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Approved compensating waiver ${waiver.id} (${waiver.controlCode}) and sealed SPWA1 certificate`,
  });
  return { waiver, certificate: cert };
}

function setGlobalFreeze(state, active, reason, actor) {
  if (!state.governance) state.governance = {};
  state.governance.globalFreeze = {
    active: Boolean(active),
    reason: active ? String(reason || 'Emergency Orbital RF Uplink & Telecommand Freeze').trim() : null,
    updatedBy: actor ? actor.id : 'system',
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: active ? 'GLOBAL_FREEZE_ENABLED' : 'GLOBAL_FREEZE_LIFTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: 'ALL',
    resourceType: 'governance',
    resourceId: 'globalFreeze',
    summary: active ? `Global RF Uplink Freeze enabled: ${state.governance.globalFreeze.reason}` : 'Global RF Uplink Freeze lifted',
  });
  return state.governance.globalFreeze;
}

function runConstellationRadar(state, input, actor) {
  const force = Boolean(input && input.force);
  const now = Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  if (!force && state.lastRadar && state.lastRadar.ranAt) {
    const elapsed = now - new Date(state.lastRadar.ranAt).getTime();
    if (elapsed < cooldownMs) {
      throw makeError(429, 'RADAR_COOLDOWN_ACTIVE', 'Constellation Posture Radar has a 24h cooldown (pass force: true to override)');
    }
  }
  const overview = getFleetOverview(state, null);
  const payload = {
    radarId: randomId('rdr'),
    ranAt: new Date(now).toISOString(),
    ranBy: actor ? actor.id : 'system',
    totalMissions: overview.totalMissions,
    clearedMissions: overview.clearedMissions,
    blockedMissions: overview.blockedMissions,
    overdueIncidents: overview.overdueIncidents,
    totalExposureUsd: overview.financialExposure.totalExposureUsd,
  };
  const cert = signCertificate(state, 'SPPR1', payload);
  state.lastRadar = { ...payload, certificateToken: cert.token, kid: cert.kid };

  appendAudit(state, {
    action: 'CONSTELLATION_RADAR_RUN',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: 'ALL',
    resourceType: 'radar',
    resourceId: payload.radarId,
    summary: `Executed signed Constellation Posture Radar (${payload.clearedMissions}/${payload.totalMissions} cleared, SPPR1)`,
  });
  return { radar: state.lastRadar, certificate: cert };
}

function createPortalInvite(state, input, actor) {
  const mission = getMissionOrThrow(state, input.missionId, actor);
  const inviteCode = String(input.inviteCode || `SPACE-${randomId('INV').toUpperCase()}`).trim().toUpperCase();
  const pin = String(input.pin || '840125').trim();
  if (pin.length < 6) {
    throw makeError(400, 'INVALID_PIN', 'Portal invite PIN must be at least 6 characters');
  }
  const invite = {
    id: randomId('pinv'),
    inviteCode,
    missionId: mission.id,
    jurisdiction: mission.jurisdiction,
    recipientName: String(input.recipientName || 'FCC / ESA Space Regulator Inspector').trim(),
    recipientRole: String(input.recipientRole || 'SPACE_REGULATOR').toUpperCase(),
    pinHash: hashSecretPin(pin),
    status: 'ACTIVE',
    expiresAt: input.expiresAt || new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.unshift(invite);

  appendAudit(state, {
    action: 'PORTAL_INVITE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: mission.jurisdiction,
    resourceType: 'portalInvite',
    resourceId: invite.id,
    summary: `Created zero-leakage external portal invite ${invite.inviteCode} for ${mission.id}`,
  });

  const safe = { ...invite };
  delete safe.pinHash;
  return safe;
}

function loginPortal(state, inviteCode, pin) {
  const code = String(inviteCode || '').trim().toUpperCase();
  const invite = (state.portalInvites || []).find((i) => i.inviteCode === code);
  if (!invite || invite.status !== 'ACTIVE') {
    throw makeError(401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid or revoked portal invite');
  }
  if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
    throw makeError(401, 'INVITE_EXPIRED', 'Portal invite has expired');
  }
  if (!verifySecretPin(pin, invite.pinHash)) {
    throw makeError(401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid portal invite PIN');
  }
  const signed = signPortalToken(state, {
    inviteId: invite.id,
    inviteCode: invite.inviteCode,
    missionId: invite.missionId,
    recipientName: invite.recipientName,
    recipientRole: invite.recipientRole,
  });
  return {
    token: signed.token,
    jti: signed.payload.jti,
    missionId: invite.missionId,
    recipientName: invite.recipientName,
    recipientRole: invite.recipientRole,
    expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
  };
}

function revokePortalInviteOrJti(state, input, actor) {
  let revokedInvite = null;
  if (input.inviteId) {
    const inv = (state.portalInvites || []).find((i) => i.id === input.inviteId);
    if (!inv) throw makeError(404, 'INVITE_NOT_FOUND', `Portal invite "${input.inviteId}" not found`);
    inv.status = 'REVOKED';
    inv.revokedAt = new Date().toISOString();
    inv.revokedBy = actor ? actor.id : 'system';
    revokedInvite = inv.id;
  }
  if (input.jti) {
    if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
    if (!state.revokedJtis.includes(input.jti)) {
      state.revokedJtis.push(input.jti);
    }
  }
  appendAudit(state, {
    action: 'PORTAL_ACCESS_REVOKED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    jurisdictionScope: 'ALL',
    resourceType: 'portalInvite',
    resourceId: revokedInvite || input.jti || 'portal',
    summary: `Revoked external portal access (invite=${revokedInvite || 'none'}, jti=${input.jti || 'none'})`,
  });
  return { ok: true, revokedInvite, revokedJti: input.jti || null };
}

function getMissionDetails(state, missionId) {
  const controls = (state.controls || []).filter((c) => c.missionId === missionId);
  const spaceAssets = (state.spaceAssets || []).filter((a) => a.missionId === missionId);
  const audits = (state.audits || []).filter((a) => a.missionId === missionId);
  const uplinkPackages = (state.uplinkPackages || []).filter((u) => u.missionId === missionId);
  const incidents = (state.incidents || [])
    .filter((i) => i.missionId === missionId)
    .map((i) => ({ ...i, clock: evaluateIncidentClock(i) }));
  const vendors = (state.vendors || []).filter((v) => v.missionId === missionId);
  const waivers = (state.waivers || []).filter((w) => w.missionId === missionId);
  return { controls, spaceAssets, audits, uplinkPackages, incidents, vendors, waivers };
}

module.exports = {
  makeError,
  getMissionOrThrow,
  evaluateMissionGate,
  getFleetOverview,
  createMission,
  updateControl,
  certifyMission,
  createSpaceAsset,
  approveSpaceAsset,
  createSpaceAudit,
  approveSpaceAudit,
  createUplinkPackage,
  approveUplinkPackage,
  createIncident,
  notifyRegulatorForIncident,
  closeIncident,
  createVendor,
  approveVendor,
  createWaiver,
  approveWaiver,
  setGlobalFreeze,
  runConstellationRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInviteOrJti,
  getMissionDetails,
};
