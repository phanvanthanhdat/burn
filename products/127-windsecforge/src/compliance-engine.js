'use strict';

const {
  randomId,
  signCertificate,
  verifyActorEsigReauth,
  appendAudit,
  canAccessGridZone,
  hashSecretPin,
  verifySecretPin,
  signPortalToken,
} = require('./security');
const {
  VALID_GRID_ZONES,
  VALID_FARM_TYPES,
  VALID_NODE_ROLES,
  VALID_IEC61400_LOGICAL_NODES,
  VALID_PROTOCOLS,
  VALID_SIGNATURE_ALGS,
  VALID_INCIDENT_CATEGORIES,
  WIND_CONTROL_CATALOG,
  makeValidationError,
  assertStrictNumber,
  assertStrictBoolean,
  assertNonEmptyString,
  assertSha256Hex,
  validateEntsoEic,
  validateIec61400Id,
  validateEiaPlantCode,
  classifyNercCipImpact,
  classifyNis2EntityTier,
  evaluateTurbineNodeGate,
  evaluateFirmwareOtaGate,
  evaluateWindIncidentClock,
  calculateWindExposure,
} = require('./windsec-engine');

const VALID_CONTROL_STATUSES = new Set(['PASS', 'IN_PROGRESS', 'FAIL', 'WAIVED']);
const VALID_AUDIT_VERDICTS = new Set(['PASS', 'CONDITIONAL_PASS', 'FAIL']);
const VALID_INCIDENT_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);

function requireZoneAccess(actor, gridZone) {
  if (!canAccessGridZone(actor, gridZone)) {
    const err = new Error(`Access denied for grid zone "${gridZone}"`);
    err.status = 403;
    err.code = 'GRID_ZONE_FORBIDDEN';
    throw err;
  }
}

function getFarmOrThrow(state, farmId, actor) {
  const farm = (state.farms || []).find((f) => f.id === farmId);
  if (!farm) {
    const err = new Error(`Wind farm "${farmId}" not found`);
    err.status = 404;
    err.code = 'FARM_NOT_FOUND';
    throw err;
  }
  if (actor) requireZoneAccess(actor, farm.gridZone);
  return farm;
}

function getActiveWaiversForFarm(state, farmId, nowMs = Date.now()) {
  return (state.waivers || []).filter(
    (w) =>
      w.farmId === farmId &&
      w.status === 'APPROVED' &&
      new Date(w.expiresAt).getTime() > nowMs
  );
}

function computeFarmPosture(state, farm, nowMs = Date.now()) {
  const controls = (state.controls || []).filter((c) => c.farmId === farm.id);
  const nodes = (state.nodes || []).filter((n) => n.farmId === farm.id);
  const audits = (state.audits || [])
    .filter((a) => a.farmId === farm.id)
    .sort((a, b) => new Date(b.conductedAt || b.createdAt).getTime() - new Date(a.conductedAt || a.createdAt).getTime());
  const otaReleases = (state.otaReleases || []).filter((o) => o.farmId === farm.id);
  const incidents = (state.incidents || []).filter((i) => i.farmId === farm.id);
  const vendors = (state.vendors || []).filter((v) => v.farmId === farm.id);
  const activeWaivers = getActiveWaiversForFarm(state, farm.id, nowMs);
  const activeWaivedControls = new Set(activeWaivers.map((w) => w.controlCode));

  let passedControls = 0;
  let failedCriticalControls = 0;
  for (const c of controls) {
    const effectivePass = c.status === 'PASS' || (c.status === 'WAIVED' && activeWaivedControls.has(c.code));
    if (effectivePass) {
      passedControls += 1;
    } else if (c.critical && c.status !== 'PASS') {
      failedCriticalControls += 1;
    }
  }

  const controlScorePct = controls.length > 0 ? Math.round((passedControls / controls.length) * 100) : 0;
  const blockedNodes = nodes.filter((n) => n.gateEvaluation && n.gateEvaluation.gateStatus === 'BLOCKED');
  const unapprovedSafetyNodes = nodes.filter(
    (n) => n.gateEvaluation && n.gateEvaluation.safetyCritical && n.status !== 'APPROVED'
  );
  const unisolatedSafetyPlcCount = nodes.filter(
    (n) =>
      n.gateEvaluation &&
      n.gateEvaluation.hardBlocks.some(
        (b) => b.code === 'PITCH_YAW_SAFETY_PLC_DIRECT_INTERNET' || b.code === 'HARDWARE_OVERSPEED_INTERLOCK_BYPASSED'
      )
  ).length;

  const latestAudit = audits[0] || null;
  const latestAuditFailed = latestAudit ? latestAudit.verdict === 'FAIL' : false;
  const approvedAuditExists = audits.some((a) => a.status === 'APPROVED' && a.verdict !== 'FAIL');

  const openCriticalIncidents = incidents.filter((i) => i.status !== 'CLOSED' && i.severity === 'CRITICAL');
  const overdueIncidents = incidents.filter((i) => evaluateWindIncidentClock(i, nowMs).anyOverdue);

  const blockedOta = otaReleases.filter((o) => o.gateEvaluation && o.gateEvaluation.gateStatus === 'BLOCKED');
  const unapprovedVendors = vendors.filter((v) => v.criticalOem && v.status !== 'APPROVED');

  const blockers = [];
  if (failedCriticalControls > 0) blockers.push(`CRITICAL_CONTROLS_INCOMPLETE:${failedCriticalControls}`);
  if (blockedNodes.length > 0) blockers.push(`SAFETY_PLC_OR_HVDC_NODES_BLOCKED:${blockedNodes.length}`);
  if (unapprovedSafetyNodes.length > 0) blockers.push(`SAFETY_NODES_UNAPPROVED:${unapprovedSafetyNodes.length}`);
  if (latestAuditFailed) blockers.push('LATEST_HVDC_AUDIT_FAILED');
  if (!approvedAuditExists) blockers.push('NO_APPROVED_HVDC_SUBSTATION_AUDIT');
  if (openCriticalIncidents.length > 0) blockers.push(`OPEN_CRITICAL_INCIDENTS:${openCriticalIncidents.length}`);
  if (overdueIncidents.length > 0) blockers.push(`OVERDUE_STATUTORY_INCIDENT_CLOCK:${overdueIncidents.length}`);
  if (unapprovedVendors.length > 0) blockers.push(`CRITICAL_OEM_VENDORS_UNAPPROVED:${unapprovedVendors.length}`);

  const expiredWaiversStillMarked = controls.filter(
    (c) => c.status === 'WAIVED' && !activeWaivedControls.has(c.code)
  );
  if (expiredWaiversStillMarked.length > 0) {
    blockers.push(`EXPIRED_CONTROL_WAIVERS:${expiredWaiversStillMarked.length}`);
  }

  const exposure = calculateWindExposure({
    installedMw: farm.installedMw,
    annualTurnoverCents: BigInt(farm.annualTurnoverCents || '0'),
    capacityFactorBps: farm.capacityFactorBps || 4500,
    wholesalePriceCentsPerMwh: farm.wholesalePriceCentsPerMwh || 8500,
    outageHours: openCriticalIncidents.length > 0 ? 48 : 24,
    nercViolationDays: blockedNodes.length > 0 ? 10 : 0,
    unisolatedSafetyPlcCount,
    nis2Tier: farm.nis2Classification ? farm.nis2Classification.tier : 'ESSENTIAL_ENTITY',
    usNercApplicable: Boolean(farm.eiaPlantCode),
  });

  const readinessPct = Math.max(
    0,
    Math.min(
      100,
      controlScorePct -
        blockedNodes.length * 15 -
        (latestAuditFailed ? 25 : 0) -
        openCriticalIncidents.length * 20 -
        overdueIncidents.length * 15
    )
  );

  return {
    controlScorePct,
    readinessPct,
    passedControls,
    totalControls: controls.length,
    failedCriticalControls,
    nodeCount: nodes.length,
    blockedNodeCount: blockedNodes.length,
    unisolatedSafetyPlcCount,
    auditCount: audits.length,
    latestAuditVerdict: latestAudit ? latestAudit.verdict : 'NONE',
    latestAuditFailed,
    otaCount: otaReleases.length,
    blockedOtaCount: blockedOta.length,
    openIncidentCount: incidents.filter((i) => i.status !== 'CLOSED').length,
    overdueIncidentCount: overdueIncidents.length,
    activeWaiverCount: activeWaivers.length,
    clearanceReady: blockers.length === 0,
    blockers,
    exposure,
  };
}

function registerWindFarm(state, input, actor) {
  const name = assertNonEmptyString(input.name, 'name', 160);
  const gridZone = assertNonEmptyString(input.gridZone, 'gridZone', 64).toUpperCase();
  if (!VALID_GRID_ZONES.has(gridZone)) {
    throw makeValidationError(`Invalid gridZone "${gridZone}"`, 'INVALID_GRID_ZONE');
  }
  requireZoneAccess(actor, gridZone);

  const farmType = assertNonEmptyString(input.farmType || 'OFFSHORE_FIXED_BOTTOM', 'farmType', 64).toUpperCase();
  if (!VALID_FARM_TYPES.has(farmType)) {
    throw makeValidationError(`Invalid farmType "${farmType}"`, 'INVALID_FARM_TYPE');
  }

  const iecCheck = validateIec61400Id(input.iec61400WppId);
  if (!iecCheck.valid) {
    throw makeValidationError(iecCheck.reason, 'INVALID_IEC61400_ID');
  }
  if ((state.farms || []).some((f) => f.iec61400WppId === iecCheck.id)) {
    throw makeValidationError(`Wind farm IEC 61400-25 ID "${iecCheck.id}" already exists`, 'DUPLICATE_WPP_ID', 409);
  }

  const eicCheck = validateEntsoEic(input.entsoEicCode);
  if (!eicCheck.valid) {
    throw makeValidationError(eicCheck.reason, 'INVALID_ENTSO_EIC');
  }

  const eiaCheck = validateEiaPlantCode(input.eiaPlantCode);
  if (!eiaCheck.valid) {
    throw makeValidationError(eiaCheck.reason, 'INVALID_EIA_PLANT_CODE');
  }

  const installedMw = assertStrictNumber(input.installedMw, 'installedMw', { min: 1, max: 10000 });
  const turbineCount = assertStrictNumber(input.turbineCount, 'turbineCount', { min: 1, max: 2000, integer: true });
  const hasHvdcInterconnect =
    input.hasHvdcInterconnect === undefined
      ? farmType.startsWith('OFFSHORE')
      : assertStrictBoolean(input.hasHvdcInterconnect, 'hasHvdcInterconnect');
  const blackStartCapable =
    input.blackStartCapable === undefined ? false : assertStrictBoolean(input.blackStartCapable, 'blackStartCapable');
  const capacityFactorBps =
    input.capacityFactorBps === undefined
      ? farmType.startsWith('OFFSHORE') ? 4800 : 3600
      : assertStrictNumber(input.capacityFactorBps, 'capacityFactorBps', { min: 500, max: 9500, integer: true });
  const wholesalePriceCentsPerMwh =
    input.wholesalePriceCentsPerMwh === undefined
      ? 8500
      : assertStrictNumber(input.wholesalePriceCentsPerMwh, 'wholesalePriceCentsPerMwh', { min: 100, max: 100000, integer: true });

  const annualTurnoverCents = input.annualTurnoverCents !== undefined
    ? String(BigInt(input.annualTurnoverCents))
    : '65000000000'; // €650M default operator turnover

  const nercClassification = classifyNercCipImpact(installedMw, hasHvdcInterconnect, blackStartCapable);
  const nis2Classification = classifyNis2EntityTier(installedMw, farmType.startsWith('OFFSHORE'));

  const now = new Date().toISOString();
  const farm = {
    id: randomId('wfm'),
    name,
    gridZone,
    farmType,
    iec61400WppId: iecCheck.id,
    entsoEicCode: eicCheck.code,
    entsoEicMeta: eicCheck,
    eiaPlantCode: eiaCheck.code,
    tsoOperator: assertNonEmptyString(input.tsoOperator || 'TenneT / Energinet TSO', 'tsoOperator', 120),
    turbineOem: assertNonEmptyString(input.turbineOem || 'Vestas / Siemens Gamesa', 'turbineOem', 120),
    installedMw,
    turbineCount,
    hasHvdcInterconnect,
    blackStartCapable,
    capacityFactorBps,
    wholesalePriceCentsPerMwh,
    annualTurnoverCents,
    nercClassification,
    nis2Classification,
    status: 'ASSESSING',
    certifiedAt: null,
    certificationCert: null,
    certificationEsig: null,
    createdBy: actor.id,
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.farms)) state.farms = [];
  if (!Array.isArray(state.controls)) state.controls = [];
  state.farms.unshift(farm);

  for (const tpl of WIND_CONTROL_CATALOG) {
    state.controls.push({
      id: randomId('wct'),
      farmId: farm.id,
      gridZone: farm.gridZone,
      code: tpl.code,
      framework: tpl.framework,
      domain: tpl.domain,
      title: tpl.title,
      critical: tpl.critical,
      status: 'IN_PROGRESS',
      evidenceRef: null,
      notes: '',
      updatedBy: actor.id,
      updatedAt: now,
    });
  }

  appendAudit(state, {
    action: 'WIND_FARM_REGISTERED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: farm.gridZone,
    resourceType: 'farm',
    resourceId: farm.id,
    summary: `Registered wind farm ${farm.name} (${farm.iec61400WppId}, ${farm.installedMw} MW, EIC ${farm.entsoEicCode})`,
    details: { installedMw: farm.installedMw, turbineCount: farm.turbineCount, nercTier: nercClassification.tier },
  });

  return farm;
}

function updateControl(state, controlId, input, actor) {
  const ctrl = (state.controls || []).find((c) => c.id === controlId);
  if (!ctrl) {
    const err = new Error(`Control "${controlId}" not found`);
    err.status = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  requireZoneAccess(actor, ctrl.gridZone);
  const farm = getFarmOrThrow(state, ctrl.farmId, actor);
  if (farm.status === 'CERTIFIED') {
    throw makeValidationError('Cannot mutate controls on a CERTIFIED wind farm without re-opening assessment', 'ALREADY_FINALIZED', 409);
  }

  const nextStatus = assertNonEmptyString(input.status, 'status', 32).toUpperCase();
  if (!VALID_CONTROL_STATUSES.has(nextStatus)) {
    throw makeValidationError(`Invalid control status "${nextStatus}"`, 'INVALID_CONTROL_STATUS');
  }
  if (nextStatus === 'WAIVED') {
    const activeWaivers = getActiveWaiversForFarm(state, ctrl.farmId);
    if (!activeWaivers.some((w) => w.controlCode === ctrl.code)) {
      throw makeValidationError(
        `Control "${ctrl.code}" cannot be marked WAIVED without an active APPROVED waiver`,
        'WAIVER_REQUIRED',
        409
      );
    }
  }

  ctrl.status = nextStatus;
  if (input.evidenceRef !== undefined) ctrl.evidenceRef = input.evidenceRef ? String(input.evidenceRef).slice(0, 200) : null;
  if (input.notes !== undefined) ctrl.notes = String(input.notes).slice(0, 600);
  ctrl.updatedBy = actor.id;
  ctrl.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'WIND_CONTROL_UPDATED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: ctrl.gridZone,
    resourceType: 'control',
    resourceId: ctrl.id,
    summary: `Updated control ${ctrl.code} on ${farm.name} to ${ctrl.status}`,
    details: { farmId: ctrl.farmId, code: ctrl.code, status: ctrl.status },
  });

  return ctrl;
}

function registerTurbineNode(state, input, actor) {
  const farm = getFarmOrThrow(state, input.farmId, actor);
  const name = assertNonEmptyString(input.name, 'name', 140);
  const iecCheck = validateIec61400Id(input.iec61400NodeId);
  if (!iecCheck.valid) {
    throw makeValidationError(iecCheck.reason, 'INVALID_IEC61400_ID');
  }
  const nodeRole = assertNonEmptyString(input.nodeRole, 'nodeRole', 64).toUpperCase();
  if (!VALID_NODE_ROLES.has(nodeRole)) {
    throw makeValidationError(`Invalid nodeRole "${nodeRole}"`, 'INVALID_NODE_ROLE');
  }
  const logicalNode = assertNonEmptyString(input.logicalNode || 'WTUR', 'logicalNode', 16).toUpperCase();
  if (!VALID_IEC61400_LOGICAL_NODES.has(logicalNode)) {
    throw makeValidationError(`Invalid IEC 61400-25 logicalNode "${logicalNode}"`, 'INVALID_LOGICAL_NODE');
  }
  const protocol = assertNonEmptyString(input.protocol || 'IEC_61400_25_MMS', 'protocol', 64).toUpperCase();
  if (!VALID_PROTOCOLS.has(protocol)) {
    throw makeValidationError(`Invalid OT protocol "${protocol}"`, 'INVALID_PROTOCOL');
  }

  const safetyPlcAirGapped = assertStrictBoolean(input.safetyPlcAirGapped, 'safetyPlcAirGapped');
  const directInternetOrCellular = assertStrictBoolean(input.directInternetOrCellular, 'directInternetOrCellular');
  const hardwareOverspeedInterlockIsolated = assertStrictBoolean(
    input.hardwareOverspeedInterlockIsolated,
    'hardwareOverspeedInterlockIsolated'
  );
  const iec62351TlsOrHmacEnabled = assertStrictBoolean(input.iec62351TlsOrHmacEnabled, 'iec62351TlsOrHmacEnabled');
  const sharedOemCredentialsDisabled = assertStrictBoolean(
    input.sharedOemCredentialsDisabled,
    'sharedOemCredentialsDisabled'
  );
  const oemRemoteVpnJitOnly =
    input.oemRemoteVpnJitOnly === undefined ? true : assertStrictBoolean(input.oemRemoteVpnJitOnly, 'oemRemoteVpnJitOnly');
  const mfaEnforced =
    input.mfaEnforced === undefined ? true : assertStrictBoolean(input.mfaEnforced, 'mfaEnforced');
  const iec62443SlAchieved = assertStrictNumber(input.iec62443SlAchieved ?? 3, 'iec62443SlAchieved', {
    min: 1,
    max: 4,
    integer: true,
  });
  const openCisaKevCount = assertStrictNumber(input.openCisaKevCount ?? 0, 'openCisaKevCount', {
    min: 0,
    max: 500,
    integer: true,
  });
  const maxKevAgeDays = assertStrictNumber(input.maxKevAgeDays ?? 0, 'maxKevAgeDays', {
    min: 0,
    max: 3650,
    integer: true,
  });

  const now = new Date().toISOString();
  const node = {
    id: randomId('wnd'),
    farmId: farm.id,
    gridZone: farm.gridZone,
    name,
    iec61400NodeId: iecCheck.id,
    nodeRole,
    logicalNode,
    protocol,
    firmwareVersion: assertNonEmptyString(input.firmwareVersion || 'v4.8.2-signed', 'firmwareVersion', 64),
    safetyPlcAirGapped,
    directInternetOrCellular,
    hardwareOverspeedInterlockIsolated,
    iec62351TlsOrHmacEnabled,
    sharedOemCredentialsDisabled,
    oemRemoteVpnJitOnly,
    mfaEnforced,
    iec62443SlAchieved,
    openCisaKevCount,
    maxKevAgeDays,
    status: 'PENDING_APPROVAL',
    approvalCert: null,
    approvalEsig: null,
    createdBy: actor.id,
    createdAt: now,
  };
  node.gateEvaluation = evaluateTurbineNodeGate(node);

  if (!Array.isArray(state.nodes)) state.nodes = [];
  state.nodes.unshift(node);

  appendAudit(state, {
    action: 'TURBINE_NODE_REGISTERED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: farm.gridZone,
    resourceType: 'node',
    resourceId: node.id,
    summary: `Registered ${node.nodeRole} "${node.name}" (${node.iec61400NodeId}) — gate ${node.gateEvaluation.gateStatus}`,
    details: { farmId: farm.id, gateStatus: node.gateEvaluation.gateStatus, hardBlocks: node.gateEvaluation.hardBlocks.length },
  });

  return node;
}

function approveTurbineNode(state, nodeId, input, actor) {
  const node = (state.nodes || []).find((n) => n.id === nodeId);
  if (!node) {
    const err = new Error(`Turbine/HVDC node "${nodeId}" not found`);
    err.status = 404;
    err.code = 'NODE_NOT_FOUND';
    throw err;
  }
  requireZoneAccess(actor, node.gridZone);
  if (node.status === 'APPROVED') {
    throw makeValidationError(`Node "${nodeId}" is already approved`, 'ALREADY_FINALIZED', 409);
  }
  node.gateEvaluation = evaluateTurbineNodeGate(node);
  if (node.gateEvaluation.gateStatus === 'BLOCKED') {
    throw makeValidationError(
      `Cannot approve node "${node.name}": ${node.gateEvaluation.hardBlocks.map((b) => b.code).join(', ')}`,
      'SAFETY_PLC_GATE_BLOCKED',
      409
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['TURBINE_SAFETY_PLC_NODE_APPROVED']);
  const cert = signCertificate(state, 'WSND1', {
    nodeId: node.id,
    farmId: node.farmId,
    iec61400NodeId: node.iec61400NodeId,
    nodeRole: node.nodeRole,
    protocol: node.protocol,
    gateStatus: node.gateEvaluation.gateStatus,
    iec62443SlAchieved: node.iec62443SlAchieved,
    esig,
  });

  node.status = 'APPROVED';
  node.approvalEsig = esig;
  node.approvalCert = cert.token;
  node.approvedAt = esig.signedAt;

  appendAudit(state, {
    action: 'TURBINE_NODE_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: node.gridZone,
    resourceType: 'node',
    resourceId: node.id,
    summary: `e-Signed & approved ${node.nodeRole} "${node.name}" (WSND1)`,
    details: { kid: cert.kid, farmId: node.farmId },
  });

  return node;
}

function recordHvdcAudit(state, input, actor) {
  const farm = getFarmOrThrow(state, input.farmId, actor);
  const title = assertNonEmptyString(input.title, 'title', 160);
  const auditorOrg = assertNonEmptyString(input.auditorOrg, 'auditorOrg', 120);
  const standardScope = assertNonEmptyString(input.standardScope || 'IEC 62443-3-3 / ENTSO-E NCCS / NERC CIP', 'standardScope', 160);
  const verdict = assertNonEmptyString(input.verdict, 'verdict', 32).toUpperCase();
  if (!VALID_AUDIT_VERDICTS.has(verdict)) {
    throw makeValidationError(`Invalid audit verdict "${verdict}"`, 'INVALID_VERDICT');
  }
  const criticalFindings = assertStrictNumber(input.criticalFindings ?? 0, 'criticalFindings', { min: 0, max: 500, integer: true });
  const highFindings = assertStrictNumber(input.highFindings ?? 0, 'highFindings', { min: 0, max: 500, integer: true });
  if (criticalFindings > 0 && verdict === 'PASS') {
    throw makeValidationError('Audit with criticalFindings > 0 cannot carry verdict PASS', 'INVALID_VERDICT_FOR_FINDINGS', 409);
  }

  const now = new Date().toISOString();
  const audit = {
    id: randomId('wau'),
    farmId: farm.id,
    gridZone: farm.gridZone,
    title,
    auditorOrg,
    standardScope,
    verdict,
    criticalFindings,
    highFindings,
    conductedAt: input.conductedAt || now,
    status: 'SUBMITTED',
    approvalCert: null,
    approvalEsig: null,
    createdBy: actor.id,
    createdAt: now,
  };

  if (!Array.isArray(state.audits)) state.audits = [];
  state.audits.unshift(audit);

  appendAudit(state, {
    action: 'HVDC_AUDIT_RECORDED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: farm.gridZone,
    resourceType: 'audit',
    resourceId: audit.id,
    summary: `Recorded substation/OT audit "${audit.title}" (${audit.verdict}, ${criticalFindings} critical)`,
    details: { farmId: farm.id, verdict: audit.verdict, criticalFindings },
  });

  return audit;
}

function approveHvdcAudit(state, auditId, input, actor) {
  const audit = (state.audits || []).find((a) => a.id === auditId);
  if (!audit) {
    const err = new Error(`Audit "${auditId}" not found`);
    err.status = 404;
    err.code = 'AUDIT_NOT_FOUND';
    throw err;
  }
  requireZoneAccess(actor, audit.gridZone);
  if (audit.status === 'APPROVED') {
    throw makeValidationError(`Audit "${auditId}" is already approved`, 'ALREADY_FINALIZED', 409);
  }
  if (audit.verdict === 'FAIL') {
    throw makeValidationError('Cannot approve a FAILED HVDC/OT audit', 'AUDIT_FAILED_CANNOT_APPROVE', 409);
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['HVDC_SUBSTATION_AUDIT_APPROVED']);
  const cert = signCertificate(state, 'WSAU1', {
    auditId: audit.id,
    farmId: audit.farmId,
    title: audit.title,
    auditorOrg: audit.auditorOrg,
    verdict: audit.verdict,
    criticalFindings: audit.criticalFindings,
    esig,
  });

  audit.status = 'APPROVED';
  audit.approvalEsig = esig;
  audit.approvalCert = cert.token;
  audit.approvedAt = esig.signedAt;

  appendAudit(state, {
    action: 'HVDC_AUDIT_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: audit.gridZone,
    resourceType: 'audit',
    resourceId: audit.id,
    summary: `e-Signed & approved HVDC/OT audit "${audit.title}" (WSAU1)`,
    details: { kid: cert.kid, farmId: audit.farmId },
  });

  return audit;
}

function createFirmwareOta(state, input, actor) {
  const farm = getFarmOrThrow(state, input.farmId, actor);
  if (state.governance && state.governance.otaFreezeActive) {
    throw makeValidationError(
      `Global/Grid-Zone OTA Emergency Freeze is ACTIVE: ${state.governance.freezeReason}`,
      'OTA_FREEZE_ACTIVE',
      423
    );
  }

  const releaseVersion = assertNonEmptyString(input.releaseVersion, 'releaseVersion', 64);
  const targetNodeRole = assertNonEmptyString(input.targetNodeRole, 'targetNodeRole', 64).toUpperCase();
  if (!VALID_NODE_ROLES.has(targetNodeRole)) {
    throw makeValidationError(`Invalid targetNodeRole "${targetNodeRole}"`, 'INVALID_NODE_ROLE');
  }
  const signatureAlg = assertNonEmptyString(input.signatureAlg || 'Ed25519', 'signatureAlg', 32);
  if (!VALID_SIGNATURE_ALGS.has(signatureAlg) && input.signatureVerified === true) {
    throw makeValidationError(`Unsupported signature algorithm "${signatureAlg}"`, 'INVALID_SIGNATURE_ALG');
  }

  const firmwareSha256 = assertSha256Hex(input.firmwareSha256, 'firmwareSha256');
  const sbomSha256 = input.sbomSha256 ? assertSha256Hex(input.sbomSha256, 'sbomSha256') : '';
  const rollbackSha256 = input.rollbackSha256 ? assertSha256Hex(input.rollbackSha256, 'rollbackSha256') : '';
  const signatureVerified = assertStrictBoolean(input.signatureVerified, 'signatureVerified');
  const hilBenchPassed = assertStrictBoolean(input.hilBenchPassed, 'hilBenchPassed');
  const turbinesFeathered = assertStrictBoolean(input.turbinesFeathered, 'turbinesFeathered');
  const canaryTurbinePercent = assertStrictNumber(input.canaryTurbinePercent, 'canaryTurbinePercent', { min: 0, max: 100 });
  const windSpeedMs = assertStrictNumber(input.windSpeedMs, 'windSpeedMs', { min: 0, max: 70 });

  const now = new Date().toISOString();
  const ota = {
    id: randomId('wota'),
    farmId: farm.id,
    gridZone: farm.gridZone,
    releaseVersion,
    targetNodeRole,
    vendorName: assertNonEmptyString(input.vendorName || farm.turbineOem, 'vendorName', 120),
    signatureAlg,
    signatureVerified,
    firmwareSha256,
    sbomSha256,
    rollbackSha256,
    hilBenchPassed,
    turbinesFeathered,
    canaryTurbinePercent,
    windSpeedMs,
    status: 'STAGED',
    approvalCert: null,
    approvalEsig: null,
    deployedAt: null,
    abortedAt: null,
    createdBy: actor.id,
    createdAt: now,
  };
  ota.gateEvaluation = evaluateFirmwareOtaGate(ota);

  if (!Array.isArray(state.otaReleases)) state.otaReleases = [];
  state.otaReleases.unshift(ota);

  appendAudit(state, {
    action: 'FIRMWARE_OTA_STAGED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: farm.gridZone,
    resourceType: 'ota',
    resourceId: ota.id,
    summary: `Staged firmware OTA ${ota.releaseVersion} for ${ota.targetNodeRole} — gate ${ota.gateEvaluation.gateStatus}`,
    details: { farmId: farm.id, gateStatus: ota.gateEvaluation.gateStatus, canaryTurbinePercent },
  });

  return ota;
}

function approveFirmwareOta(state, otaId, input, actor) {
  if (state.governance && state.governance.otaFreezeActive) {
    throw makeValidationError(
      `Global/Grid-Zone OTA Emergency Freeze is ACTIVE: ${state.governance.freezeReason}`,
      'OTA_FREEZE_ACTIVE',
      423
    );
  }
  const ota = (state.otaReleases || []).find((o) => o.id === otaId);
  if (!ota) {
    const err = new Error(`Firmware OTA "${otaId}" not found`);
    err.status = 404;
    err.code = 'OTA_NOT_FOUND';
    throw err;
  }
  requireZoneAccess(actor, ota.gridZone);
  if (ota.status === 'APPROVED' || ota.status === 'DEPLOYED') {
    throw makeValidationError(`Firmware OTA "${otaId}" is already finalized`, 'ALREADY_FINALIZED', 409);
  }
  ota.gateEvaluation = evaluateFirmwareOtaGate(ota);
  if (ota.gateEvaluation.gateStatus === 'BLOCKED') {
    throw makeValidationError(
      `Cannot approve firmware OTA "${ota.releaseVersion}": ${ota.gateEvaluation.hardBlocks.map((b) => b.code).join(', ')}`,
      'OTA_GATE_BLOCKED',
      409
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['ROTOR_FIRMWARE_OTA_RELEASE_APPROVED']);
  const cert = signCertificate(state, 'WSOT1', {
    otaId: ota.id,
    farmId: ota.farmId,
    releaseVersion: ota.releaseVersion,
    targetNodeRole: ota.targetNodeRole,
    firmwareSha256: ota.firmwareSha256,
    sbomSha256: ota.sbomSha256,
    rollbackSha256: ota.rollbackSha256,
    canaryTurbinePercent: ota.canaryTurbinePercent,
    esig,
  });

  ota.status = 'APPROVED';
  ota.approvalEsig = esig;
  ota.approvalCert = cert.token;
  ota.approvedAt = esig.signedAt;

  appendAudit(state, {
    action: 'FIRMWARE_OTA_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: ota.gridZone,
    resourceType: 'ota',
    resourceId: ota.id,
    summary: `e-Signed & approved signed rotor/PLC firmware OTA ${ota.releaseVersion} (WSOT1)`,
    details: { kid: cert.kid, farmId: ota.farmId },
  });

  return ota;
}

function deployFirmwareOta(state, otaId, actor) {
  if (state.governance && state.governance.otaFreezeActive) {
    throw makeValidationError('Cannot deploy OTA while OTA Emergency Freeze is ACTIVE', 'OTA_FREEZE_ACTIVE', 423);
  }
  const ota = (state.otaReleases || []).find((o) => o.id === otaId);
  if (!ota) {
    const err = new Error(`Firmware OTA "${otaId}" not found`);
    err.status = 404;
    err.code = 'OTA_NOT_FOUND';
    throw err;
  }
  requireZoneAccess(actor, ota.gridZone);
  if (ota.status !== 'APPROVED') {
    throw makeValidationError('Only APPROVED firmware OTA packages can be deployed to canary turbines', 'OTA_NOT_APPROVED', 409);
  }
  ota.status = 'DEPLOYED';
  ota.deployedAt = new Date().toISOString();
  ota.deployedBy = actor.id;

  appendAudit(state, {
    action: 'FIRMWARE_OTA_DEPLOYED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: ota.gridZone,
    resourceType: 'ota',
    resourceId: ota.id,
    summary: `Deployed firmware OTA ${ota.releaseVersion} to ${ota.canaryTurbinePercent}% canary cohort`,
    details: { farmId: ota.farmId, canaryTurbinePercent: ota.canaryTurbinePercent },
  });

  return ota;
}

function abortFirmwareOta(state, otaId, reason, actor) {
  const ota = (state.otaReleases || []).find((o) => o.id === otaId);
  if (!ota) {
    const err = new Error(`Firmware OTA "${otaId}" not found`);
    err.status = 404;
    err.code = 'OTA_NOT_FOUND';
    throw err;
  }
  requireZoneAccess(actor, ota.gridZone);
  if (ota.status === 'ABORTED') {
    throw makeValidationError(`Firmware OTA "${otaId}" is already aborted`, 'ALREADY_FINALIZED', 409);
  }
  ota.status = 'ABORTED';
  ota.abortedAt = new Date().toISOString();
  ota.abortReason = assertNonEmptyString(reason || 'Manual emergency rollback triggered', 'reason', 300);
  ota.abortedBy = actor.id;

  appendAudit(state, {
    action: 'FIRMWARE_OTA_ABORTED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: ota.gridZone,
    resourceType: 'ota',
    resourceId: ota.id,
    summary: `Aborted & rolled back firmware OTA ${ota.releaseVersion}: ${ota.abortReason}`,
    details: { farmId: ota.farmId, rollbackSha256: ota.rollbackSha256 },
  });

  return ota;
}

function openWindIncident(state, input, actor) {
  const farm = getFarmOrThrow(state, input.farmId, actor);
  const title = assertNonEmptyString(input.title, 'title', 180);
  const category = assertNonEmptyString(input.category, 'category', 64).toUpperCase();
  if (!VALID_INCIDENT_CATEGORIES.has(category)) {
    throw makeValidationError(`Invalid incident category "${category}"`, 'INVALID_INCIDENT_CATEGORY');
  }
  const severity = assertNonEmptyString(input.severity || 'HIGH', 'severity', 32).toUpperCase();
  if (!VALID_INCIDENT_SEVERITIES.has(severity)) {
    throw makeValidationError(`Invalid severity "${severity}"`, 'INVALID_SEVERITY');
  }
  const affectedMw = assertStrictNumber(input.affectedMw ?? 0, 'affectedMw', { min: 0, max: farm.installedMw });
  const now = new Date().toISOString();

  const incident = {
    id: randomId('win'),
    farmId: farm.id,
    gridZone: farm.gridZone,
    title,
    category,
    severity,
    affectedMw,
    description: String(input.description || '').slice(0, 1000),
    detectedAt: input.detectedAt || now,
    status: 'OPEN',
    tsoNotifiedAt: null,
    nis2EarlyWarningAt: null,
    nis2NotificationAt: null,
    nercEisacFiledAt: null,
    containmentSummary: '',
    closureCert: null,
    closureEsig: null,
    closedAt: null,
    createdBy: actor.id,
    createdAt: now,
  };
  incident.clock = evaluateWindIncidentClock(incident);

  if (!Array.isArray(state.incidents)) state.incidents = [];
  state.incidents.unshift(incident);

  appendAudit(state, {
    action: 'WIND_INCIDENT_OPENED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: farm.gridZone,
    resourceType: 'incident',
    resourceId: incident.id,
    summary: `Opened ${incident.severity} ${incident.category} incident "${incident.title}" (${affectedMw} MW affected)`,
    details: { farmId: farm.id, category: incident.category, tso1hDueAt: incident.clock.tso1hDueAt },
  });

  return incident;
}

function updateWindIncident(state, incidentId, input, actor) {
  const incident = (state.incidents || []).find((i) => i.id === incidentId);
  if (!incident) {
    const err = new Error(`Incident "${incidentId}" not found`);
    err.status = 404;
    err.code = 'INCIDENT_NOT_FOUND';
    throw err;
  }
  requireZoneAccess(actor, incident.gridZone);
  if (incident.status === 'CLOSED') {
    throw makeValidationError(`Incident "${incidentId}" is already CLOSED and immutable`, 'ALREADY_FINALIZED', 409);
  }

  const now = new Date().toISOString();
  if (input.markTsoNotified === true) incident.tsoNotifiedAt = incident.tsoNotifiedAt || now;
  if (input.markNis2EarlyWarning === true) incident.nis2EarlyWarningAt = incident.nis2EarlyWarningAt || now;
  if (input.markNis2Notification === true) incident.nis2NotificationAt = incident.nis2NotificationAt || now;
  if (input.markNercEisacFiled === true) incident.nercEisacFiledAt = incident.nercEisacFiledAt || now;
  if (input.containmentSummary !== undefined) incident.containmentSummary = String(input.containmentSummary).slice(0, 1000);
  if (input.status === 'CONTAINED') incident.status = 'CONTAINED';
  incident.clock = evaluateWindIncidentClock(incident);
  incident.updatedAt = now;

  appendAudit(state, {
    action: 'WIND_INCIDENT_UPDATED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: incident.gridZone,
    resourceType: 'incident',
    resourceId: incident.id,
    summary: `Updated statutory notifications/containment for incident "${incident.title}"`,
    details: {
      tsoNotifiedAt: incident.tsoNotifiedAt,
      nis2EarlyWarningAt: incident.nis2EarlyWarningAt,
      nis2NotificationAt: incident.nis2NotificationAt,
    },
  });

  return incident;
}

function closeWindIncident(state, incidentId, input, actor) {
  const incident = (state.incidents || []).find((i) => i.id === incidentId);
  if (!incident) {
    const err = new Error(`Incident "${incidentId}" not found`);
    err.status = 404;
    err.code = 'INCIDENT_NOT_FOUND';
    throw err;
  }
  requireZoneAccess(actor, incident.gridZone);
  if (incident.status === 'CLOSED') {
    throw makeValidationError(`Incident "${incidentId}" is already CLOSED`, 'ALREADY_FINALIZED', 409);
  }
  const clock = evaluateWindIncidentClock(incident);
  if (clock.isCritical1h && !incident.tsoNotifiedAt) {
    throw makeValidationError('Critical 1h grid incident cannot close before TSO dispatch notification is logged', 'TSO_NOTIFICATION_REQUIRED', 409);
  }
  if (!incident.nis2EarlyWarningAt) {
    throw makeValidationError('Incident cannot close before EU NIS2 24h Early Warning filing is logged', 'NIS2_EARLY_WARNING_REQUIRED', 409);
  }

  const rootCause = assertNonEmptyString(input.rootCause, 'rootCause', 1000);
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['TSO_NIS2_GRID_INCIDENT_CLOSED']);
  const cert = signCertificate(state, 'WSIN1', {
    incidentId: incident.id,
    farmId: incident.farmId,
    category: incident.category,
    severity: incident.severity,
    tsoNotifiedAt: incident.tsoNotifiedAt,
    nis2EarlyWarningAt: incident.nis2EarlyWarningAt,
    rootCause,
    esig,
  });

  incident.status = 'CLOSED';
  incident.rootCause = rootCause;
  incident.closureEsig = esig;
  incident.closureCert = cert.token;
  incident.closedAt = esig.signedAt;
  incident.clock = evaluateWindIncidentClock(incident);

  appendAudit(state, {
    action: 'WIND_INCIDENT_CLOSED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: incident.gridZone,
    resourceType: 'incident',
    resourceId: incident.id,
    summary: `e-Signed & closed grid cyber incident "${incident.title}" (WSIN1)`,
    details: { kid: cert.kid, farmId: incident.farmId },
  });

  return incident;
}

function registerWindVendor(state, input, actor) {
  const farm = getFarmOrThrow(state, input.farmId, actor);
  const name = assertNonEmptyString(input.name, 'name', 140);
  const vendorType = assertNonEmptyString(input.vendorType || 'TURBINE_OEM', 'vendorType', 64).toUpperCase();
  const criticalOem = input.criticalOem === undefined ? true : assertStrictBoolean(input.criticalOem, 'criticalOem');
  const iso27001OrIec62443Certified = assertStrictBoolean(
    input.iso27001OrIec62443Certified,
    'iso27001OrIec62443Certified'
  );
  const jitVpnEnforced = assertStrictBoolean(input.jitVpnEnforced, 'jitVpnEnforced');
  const sbomDeliveryContractual = assertStrictBoolean(input.sbomDeliveryContractual, 'sbomDeliveryContractual');
  const now = new Date().toISOString();

  const vendor = {
    id: randomId('wvn'),
    farmId: farm.id,
    gridZone: farm.gridZone,
    name,
    vendorType,
    country: assertNonEmptyString(input.country || 'DK', 'country', 8).toUpperCase(),
    criticalOem,
    iso27001OrIec62443Certified,
    jitVpnEnforced,
    sbomDeliveryContractual,
    vpnExpiresAt: input.vpnExpiresAt || new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString(),
    status: 'PENDING_REVIEW',
    approvalCert: null,
    approvalEsig: null,
    createdBy: actor.id,
    createdAt: now,
  };

  if (!Array.isArray(state.vendors)) state.vendors = [];
  state.vendors.unshift(vendor);

  appendAudit(state, {
    action: 'WIND_VENDOR_REGISTERED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: farm.gridZone,
    resourceType: 'vendor',
    resourceId: vendor.id,
    summary: `Registered ${vendor.vendorType} vendor "${vendor.name}" for ${farm.name}`,
    details: { farmId: farm.id, jitVpnEnforced, sbomDeliveryContractual },
  });

  return vendor;
}

function approveWindVendor(state, vendorId, input, actor) {
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    const err = new Error(`Vendor "${vendorId}" not found`);
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  requireZoneAccess(actor, vendor.gridZone);
  if (vendor.status === 'APPROVED') {
    throw makeValidationError(`Vendor "${vendorId}" is already approved`, 'ALREADY_FINALIZED', 409);
  }
  if (!vendor.jitVpnEnforced || !vendor.sbomDeliveryContractual) {
    throw makeValidationError(
      'Critical OEM/SCADA vendor requires JIT VPN enforcement and contractual CycloneDX SBOM delivery before approval',
      'VENDOR_SCRM_BLOCKED',
      409
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['TURBINE_OEM_INTEGRATOR_APPROVED']);
  const cert = signCertificate(state, 'WSVN1', {
    vendorId: vendor.id,
    farmId: vendor.farmId,
    name: vendor.name,
    vendorType: vendor.vendorType,
    jitVpnEnforced: vendor.jitVpnEnforced,
    sbomDeliveryContractual: vendor.sbomDeliveryContractual,
    esig,
  });

  vendor.status = 'APPROVED';
  vendor.approvalEsig = esig;
  vendor.approvalCert = cert.token;
  vendor.approvedAt = esig.signedAt;

  appendAudit(state, {
    action: 'WIND_VENDOR_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: vendor.gridZone,
    resourceType: 'vendor',
    resourceId: vendor.id,
    summary: `e-Signed & approved Turbine OEM/Integrator "${vendor.name}" (WSVN1)`,
    details: { kid: cert.kid, farmId: vendor.farmId },
  });

  return vendor;
}

const NON_WAIVABLE_CONTROL_CODES = new Set([
  'IEC61400-25-02', // Pitch & Yaw Safety-PLC Hardware Air-Gap
  'IEC61400-25-03', // Independent Mechanical Overspeed Feathering Brake
  'NERC-CIP010-01', // Signed Rotor-Controller Firmware OTA Gate
]);

function requestWaiver(state, input, actor) {
  const farm = getFarmOrThrow(state, input.farmId, actor);
  const controlCode = assertNonEmptyString(input.controlCode, 'controlCode', 48).toUpperCase();
  if (NON_WAIVABLE_CONTROL_CODES.has(controlCode)) {
    throw makeValidationError(
      `Control "${controlCode}" is a hard safety/firmware invariant and cannot be waived`,
      'NON_WAIVABLE_SAFETY_CONTROL',
      409
    );
  }
  const ctrl = (state.controls || []).find((c) => c.farmId === farm.id && c.code === controlCode);
  if (!ctrl) {
    throw makeValidationError(`Control "${controlCode}" not found on farm "${farm.id}"`, 'CONTROL_NOT_FOUND', 404);
  }
  const justification = assertNonEmptyString(input.justification, 'justification', 800);
  const compensatingControl = assertNonEmptyString(input.compensatingControl, 'compensatingControl', 800);
  const durationDays = assertStrictNumber(input.durationDays ?? 30, 'durationDays', { min: 1, max: 90, integer: true });
  const now = new Date();

  const waiver = {
    id: randomId('wwv'),
    farmId: farm.id,
    gridZone: farm.gridZone,
    controlCode,
    justification,
    compensatingControl,
    durationDays,
    expiresAt: input.expiresAt || new Date(now.getTime() + durationDays * 24 * 3600 * 1000).toISOString(),
    status: 'PENDING',
    approvalCert: null,
    approvalEsig: null,
    createdBy: actor.id,
    createdAt: now.toISOString(),
  };

  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.unshift(waiver);

  appendAudit(state, {
    action: 'WIND_WAIVER_REQUESTED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: farm.gridZone,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Requested ${durationDays}-day compensating waiver for ${controlCode} on ${farm.name}`,
    details: { farmId: farm.id, controlCode, durationDays },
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
  requireZoneAccess(actor, waiver.gridZone);
  if (waiver.status === 'APPROVED') {
    throw makeValidationError(`Waiver "${waiverId}" is already approved`, 'ALREADY_FINALIZED', 409);
  }
  if (new Date(waiver.expiresAt).getTime() <= Date.now()) {
    throw makeValidationError('Cannot approve an already-expired waiver', 'WAIVER_EXPIRED', 409);
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['WIND_OT_COMPENSATING_WAIVER_APPROVED']);
  const cert = signCertificate(state, 'WSWV1', {
    waiverId: waiver.id,
    farmId: waiver.farmId,
    controlCode: waiver.controlCode,
    compensatingControl: waiver.compensatingControl,
    expiresAt: waiver.expiresAt,
    esig,
  });

  waiver.status = 'APPROVED';
  waiver.approvalEsig = esig;
  waiver.approvalCert = cert.token;
  waiver.approvedAt = esig.signedAt;

  const ctrl = (state.controls || []).find((c) => c.farmId === waiver.farmId && c.code === waiver.controlCode);
  if (ctrl && ctrl.status !== 'PASS') {
    ctrl.status = 'WAIVED';
    ctrl.updatedBy = actor.id;
    ctrl.updatedAt = esig.signedAt;
  }

  appendAudit(state, {
    action: 'WIND_WAIVER_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: waiver.gridZone,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `e-Signed & approved compensating waiver ${waiver.controlCode} (WSWV1)`,
    details: { kid: cert.kid, expiresAt: waiver.expiresAt },
  });

  return waiver;
}

function certifyWindFarm(state, farmId, input, actor) {
  const farm = getFarmOrThrow(state, farmId, actor);
  if (farm.status === 'CERTIFIED') {
    throw makeValidationError(`Wind farm "${farm.name}" is already CERTIFIED`, 'ALREADY_FINALIZED', 409);
  }
  const posture = computeFarmPosture(state, farm);
  if (!posture.clearanceReady) {
    throw makeValidationError(
      `Wind farm "${farm.name}" failed Grid Clearance Gate: ${posture.blockers.join(', ')}`,
      'GRID_CLEARANCE_GATE_BLOCKED',
      409
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning, ['WIND_FARM_GRID_CLEARANCE_CERTIFIED']);
  const cert = signCertificate(state, 'WSFC1', {
    farmId: farm.id,
    name: farm.name,
    iec61400WppId: farm.iec61400WppId,
    entsoEicCode: farm.entsoEicCode,
    eiaPlantCode: farm.eiaPlantCode,
    installedMw: farm.installedMw,
    gridZone: farm.gridZone,
    controlScorePct: posture.controlScorePct,
    nercTier: farm.nercClassification.tier,
    nis2Tier: farm.nis2Classification.tier,
    esig,
  });

  farm.status = 'CERTIFIED';
  farm.certifiedAt = esig.signedAt;
  farm.certificationEsig = esig;
  farm.certificationCert = cert.token;
  farm.updatedAt = esig.signedAt;

  appendAudit(state, {
    action: 'WIND_FARM_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: farm.gridZone,
    resourceType: 'farm',
    resourceId: farm.id,
    summary: `e-Signed & issued Grid-Clearance Certificate (WSFC1) for ${farm.name} (${farm.installedMw} MW)`,
    details: { kid: cert.kid, controlScorePct: posture.controlScorePct },
  });

  return { farm, posture, certificate: cert };
}

function setOtaEmergencyFreeze(state, active, reason, actor) {
  if (!state.governance) state.governance = { otaFreezeActive: false, freezeReason: null, updatedAt: null };
  state.governance.otaFreezeActive = Boolean(active);
  state.governance.freezeReason = active ? assertNonEmptyString(reason || 'Grid emergency OTA freeze', 'reason', 300) : null;
  state.governance.updatedBy = actor.id;
  state.governance.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: active ? 'OTA_EMERGENCY_FREEZE_ENABLED' : 'OTA_EMERGENCY_FREEZE_LIFTED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: actor.gridZone || 'ALL',
    resourceType: 'governance',
    resourceId: 'ota-freeze',
    summary: active ? `Activated Emergency OTA Freeze: ${state.governance.freezeReason}` : 'Lifted Emergency OTA Freeze',
    details: { active: state.governance.otaFreezeActive },
  });

  return state.governance;
}

function runComplianceRadar(state, actor) {
  const nowMs = Date.now();
  const findings = [];

  for (const farm of state.farms || []) {
    if (actor && !canAccessGridZone(actor, farm.gridZone)) continue;
    const posture = computeFarmPosture(state, farm, nowMs);
    for (const blocker of posture.blockers) {
      findings.push({
        severity: blocker.startsWith('OVERDUE') || blocker.startsWith('SAFETY_PLC') || blocker.startsWith('OPEN_CRITICAL') ? 'CRITICAL' : 'HIGH',
        farmId: farm.id,
        farmName: farm.name,
        gridZone: farm.gridZone,
        code: blocker,
      });
    }
  }

  for (const w of state.waivers || []) {
    if (actor && !canAccessGridZone(actor, w.gridZone)) continue;
    if (w.status === 'APPROVED') {
      const daysLeft = (new Date(w.expiresAt).getTime() - nowMs) / (24 * 3600 * 1000);
      if (daysLeft <= 0) {
        findings.push({ severity: 'HIGH', farmId: w.farmId, gridZone: w.gridZone, code: `WAIVER_EXPIRED:${w.controlCode}` });
      } else if (daysLeft <= 14) {
        findings.push({ severity: 'MEDIUM', farmId: w.farmId, gridZone: w.gridZone, code: `WAIVER_EXPIRING_SOON:${w.controlCode}` });
      }
    }
  }

  for (const v of state.vendors || []) {
    if (actor && !canAccessGridZone(actor, v.gridZone)) continue;
    const vpnDaysLeft = (new Date(v.vpnExpiresAt).getTime() - nowMs) / (24 * 3600 * 1000);
    if (vpnDaysLeft <= 14) {
      findings.push({ severity: 'MEDIUM', farmId: v.farmId, gridZone: v.gridZone, code: `VENDOR_VPN_EXPIRING:${v.name}` });
    }
  }

  const report = {
    runId: randomId('rad'),
    ranAt: new Date(nowMs).toISOString(),
    ranBy: actor ? actor.id : 'system',
    totalFindings: findings.length,
    criticalCount: findings.filter((f) => f.severity === 'CRITICAL').length,
    highCount: findings.filter((f) => f.severity === 'HIGH').length,
    mediumCount: findings.filter((f) => f.severity === 'MEDIUM').length,
    findings,
  };

  state.lastRadarRun = report;
  if (actor) {
    appendAudit(state, {
      action: 'COMPLIANCE_RADAR_EXECUTED',
      actorId: actor.id,
      actorRole: actor.role,
      gridZone: actor.gridZone || 'ALL',
      resourceType: 'radar',
      resourceId: report.runId,
      summary: `Executed Wind OT Compliance Radar: ${report.totalFindings} finding(s) (${report.criticalCount} critical)`,
      details: { criticalCount: report.criticalCount, highCount: report.highCount },
    });
  }

  return report;
}

function createPortalInvite(state, input, actor) {
  const farm = getFarmOrThrow(state, input.farmId, actor);
  const recipientName = assertNonEmptyString(input.recipientName, 'recipientName', 120);
  const recipientOrg = assertNonEmptyString(input.recipientOrg, 'recipientOrg', 120);
  const recipientRole = assertNonEmptyString(input.recipientRole || 'TSO_INSPECTOR', 'recipientRole', 64).toUpperCase();
  const pin = assertNonEmptyString(input.pin || String(Math.floor(100000 + Math.random() * 900000)), 'pin', 32);
  const ttlHours = assertStrictNumber(input.ttlHours ?? 72, 'ttlHours', { min: 1, max: 720, integer: true });
  const now = new Date();

  const invite = {
    id: randomId('wpi'),
    farmId: farm.id,
    gridZone: farm.gridZone,
    recipientName,
    recipientOrg,
    recipientRole,
    pinHash: hashSecretPin(pin),
    status: 'ACTIVE',
    expiresAt: new Date(now.getTime() + ttlHours * 3600 * 1000).toISOString(),
    acknowledgedAt: null,
    acknowledgmentCert: null,
    createdBy: actor.id,
    createdAt: now.toISOString(),
  };

  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.unshift(invite);

  const session = signPortalToken(
    state,
    { inviteId: invite.id, farmId: farm.id, gridZone: farm.gridZone, recipientOrg, recipientRole },
    ttlHours * 3600
  );

  appendAudit(state, {
    action: 'PORTAL_INVITE_CREATED',
    actorId: actor.id,
    actorRole: actor.role,
    gridZone: farm.gridZone,
    resourceType: 'portal',
    resourceId: invite.id,
    summary: `Issued Zero-Leakage TSO/OEM Portal invite for ${recipientName} (${recipientOrg}) scoped strictly to ${farm.name}`,
    details: { farmId: farm.id, recipientRole, ttlHours },
  });

  return {
    invite: sanitizePortalInvite(invite),
    pin,
    token: session.token,
    portalUrl: `/portal.html?inviteId=${encodeURIComponent(invite.id)}`,
  };
}

function sanitizePortalInvite(inv) {
  return {
    id: inv.id,
    farmId: inv.farmId,
    gridZone: inv.gridZone,
    recipientName: inv.recipientName,
    recipientOrg: inv.recipientOrg,
    recipientRole: inv.recipientRole,
    status: inv.status,
    expiresAt: inv.expiresAt,
    acknowledgedAt: inv.acknowledgedAt,
    acknowledgmentCert: inv.acknowledgmentCert,
    createdBy: inv.createdBy,
    createdAt: inv.createdAt,
  };
}

function verifyPortalPinAndIssueToken(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw makeValidationError('Portal invite is invalid or revoked', 'INVITE_INVALID', 401);
  }
  if (new Date(invite.expiresAt).getTime() < Date.now()) {
    throw makeValidationError('Portal invite has expired', 'INVITE_EXPIRED', 401);
  }
  if (!verifySecretPin(pin, invite.pinHash)) {
    throw makeValidationError('Invalid portal PIN', 'INVALID_PIN', 401);
  }
  const remSec = Math.max(300, Math.floor((new Date(invite.expiresAt).getTime() - Date.now()) / 1000));
  const session = signPortalToken(
    state,
    {
      inviteId: invite.id,
      farmId: invite.farmId,
      gridZone: invite.gridZone,
      recipientOrg: invite.recipientOrg,
      recipientRole: invite.recipientRole,
    },
    remSec
  );
  return { token: session.token, invite: sanitizePortalInvite(invite) };
}

function buildZeroLeakagePortalDossier(state, portalCtx) {
  const farm = getFarmOrThrow(state, portalCtx.invite.farmId, null);
  const posture = computeFarmPosture(state, farm);
  const controls = (state.controls || [])
    .filter((c) => c.farmId === farm.id)
    .map((c) => ({
      code: c.code,
      framework: c.framework,
      domain: c.domain,
      title: c.title,
      critical: c.critical,
      status: c.status,
      updatedAt: c.updatedAt,
    }));
  const nodes = (state.nodes || [])
    .filter((n) => n.farmId === farm.id)
    .map((n) => ({
      iec61400NodeId: n.iec61400NodeId,
      name: n.name,
      nodeRole: n.nodeRole,
      logicalNode: n.logicalNode,
      protocol: n.protocol,
      iec62443SlAchieved: n.iec62443SlAchieved,
      safetyPlcAirGapped: n.safetyPlcAirGapped,
      hardwareOverspeedInterlockIsolated: n.hardwareOverspeedInterlockIsolated,
      iec62351TlsOrHmacEnabled: n.iec62351TlsOrHmacEnabled,
      status: n.status,
      gateStatus: n.gateEvaluation ? n.gateEvaluation.gateStatus : 'UNKNOWN',
      approvalCert: n.approvalCert,
    }));
  const audits = (state.audits || [])
    .filter((a) => a.farmId === farm.id && a.status === 'APPROVED')
    .map((a) => ({
      title: a.title,
      auditorOrg: a.auditorOrg,
      standardScope: a.standardScope,
      verdict: a.verdict,
      conductedAt: a.conductedAt,
      approvalCert: a.approvalCert,
    }));
  const otaReleases = (state.otaReleases || [])
    .filter((o) => o.farmId === farm.id && (o.status === 'APPROVED' || o.status === 'DEPLOYED'))
    .map((o) => ({
      releaseVersion: o.releaseVersion,
      targetNodeRole: o.targetNodeRole,
      signatureAlg: o.signatureAlg,
      firmwareSha256: o.firmwareSha256,
      sbomSha256: o.sbomSha256,
      status: o.status,
      approvalCert: o.approvalCert,
    }));

  return {
    zeroLeakageScope: {
      inviteId: portalCtx.invite.id,
      farmId: farm.id,
      recipientOrg: portalCtx.invite.recipientOrg,
      recipientRole: portalCtx.invite.recipientRole,
      acknowledgedAt: portalCtx.invite.acknowledgedAt,
      acknowledgmentCert: portalCtx.invite.acknowledgmentCert,
    },
    farm: {
      id: farm.id,
      name: farm.name,
      gridZone: farm.gridZone,
      farmType: farm.farmType,
      iec61400WppId: farm.iec61400WppId,
      entsoEicCode: farm.entsoEicCode,
      eiaPlantCode: farm.eiaPlantCode,
      tsoOperator: farm.tsoOperator,
      turbineOem: farm.turbineOem,
      installedMw: farm.installedMw,
      turbineCount: farm.turbineCount,
      nercClassification: farm.nercClassification,
      nis2Classification: farm.nis2Classification,
      status: farm.status,
      certifiedAt: farm.certifiedAt,
      certificationCert: farm.certificationCert,
    },
    posture: {
      controlScorePct: posture.controlScorePct,
      readinessPct: posture.readinessPct,
      clearanceReady: posture.clearanceReady,
      blockers: posture.blockers,
    },
    controls,
    nodes,
    audits,
    otaReleases,
  };
}

function acknowledgePortalDossier(state, portalCtx, note) {
  const invite = portalCtx.invite;
  const farm = getFarmOrThrow(state, invite.farmId, null);
  const ackAt = new Date().toISOString();
  const cert = signCertificate(state, 'WSPA1', {
    inviteId: invite.id,
    farmId: farm.id,
    iec61400WppId: farm.iec61400WppId,
    entsoEicCode: farm.entsoEicCode,
    recipientName: invite.recipientName,
    recipientOrg: invite.recipientOrg,
    recipientRole: invite.recipientRole,
    note: String(note || 'TSO/OEM Inspector verified wind farm OT compliance dossier').slice(0, 400),
    acknowledgedAt: ackAt,
  });

  invite.acknowledgedAt = ackAt;
  invite.acknowledgmentCert = cert.token;

  appendAudit(state, {
    action: 'PORTAL_DOSSIER_ACKNOWLEDGED',
    actorId: `portal:${invite.id}`,
    actorRole: invite.recipientRole,
    gridZone: farm.gridZone,
    resourceType: 'portal',
    resourceId: invite.id,
    summary: `${invite.recipientName} (${invite.recipientOrg}) cryptographically acknowledged dossier for ${farm.name} (WSPA1)`,
    details: { farmId: farm.id, kid: cert.kid },
  });

  return {
    inviteId: invite.id,
    acknowledgedAt: ackAt,
    acknowledgmentCert: cert.token,
  };
}

function buildOverview(state, actor) {
  const farms = (state.farms || []).filter((f) => !actor || canAccessGridZone(actor, f.gridZone));
  const enrichedFarms = farms.map((f) => ({ ...f, posture: computeFarmPosture(state, f) }));
  const totalMw = enrichedFarms.reduce((acc, f) => acc + f.installedMw, 0);
  const totalTurbines = enrichedFarms.reduce((acc, f) => acc + f.turbineCount, 0);
  const certifiedCount = enrichedFarms.filter((f) => f.status === 'CERTIFIED').length;
  const blockedNodesCount = enrichedFarms.reduce((acc, f) => acc + f.posture.blockedNodeCount, 0);
  const openIncidentsCount = enrichedFarms.reduce((acc, f) => acc + f.posture.openIncidentCount, 0);
  const avgReadinessPct =
    enrichedFarms.length > 0
      ? Math.round(enrichedFarms.reduce((acc, f) => acc + f.posture.readinessPct, 0) / enrichedFarms.length)
      : 0;

  let aggregateExposureCents = 0n;
  for (const f of enrichedFarms) {
    aggregateExposureCents += BigInt(f.posture.exposure.totalExposureCents);
  }

  return {
    product: 'WindSecForge',
    version: '1.0.0',
    totalFarms: enrichedFarms.length,
    certifiedFarms: certifiedCount,
    totalInstalledMw: totalMw,
    totalTurbines,
    avgReadinessPct,
    blockedSafetyNodes: blockedNodesCount,
    openGridIncidents: openIncidentsCount,
    otaFreezeActive: Boolean(state.governance && state.governance.otaFreezeActive),
    otaFreezeReason: state.governance ? state.governance.freezeReason : null,
    aggregateExposureCents: aggregateExposureCents.toString(),
    farms: enrichedFarms,
  };
}

module.exports = {
  NON_WAIVABLE_CONTROL_CODES,
  requireZoneAccess,
  getFarmOrThrow,
  computeFarmPosture,
  registerWindFarm,
  updateControl,
  registerTurbineNode,
  approveTurbineNode,
  recordHvdcAudit,
  approveHvdcAudit,
  createFirmwareOta,
  approveFirmwareOta,
  deployFirmwareOta,
  abortFirmwareOta,
  openWindIncident,
  updateWindIncident,
  closeWindIncident,
  registerWindVendor,
  approveWindVendor,
  requestWaiver,
  approveWaiver,
  certifyWindFarm,
  setOtaEmergencyFreeze,
  runComplianceRadar,
  createPortalInvite,
  sanitizePortalInvite,
  verifyPortalPinAndIssueToken,
  buildZeroLeakagePortalDossier,
  acknowledgePortalDossier,
  buildOverview,
};
