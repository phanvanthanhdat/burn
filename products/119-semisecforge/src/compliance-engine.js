'use strict';

const {
  randomId,
  hashSecretPin,
  verifySecretPin,
  signCertificate,
  assertDualControlAndPin,
  issuePortalToken,
  appendAudit,
  canAccessJurisdiction,
} = require('./security');
const {
  VALID_JURISDICTIONS,
  VALID_FAB_TYPES,
  NON_WAIVABLE_CONTROL_CODES,
  MANDATORY_CONTROLS_CATALOG,
  INCIDENT_SEVERITY_HOURS,
  validateFabEquipmentId,
  validateSemiLotId,
  validateSiteRegistrationId,
  classifyFabTier,
  evaluateToolCompliance,
  evaluateMfeiAuditCompliance,
  evaluatePatchPackageCompliance,
  computeIncidentDeadline,
  computeFabFinancialExposure,
} = require('./semisec-engine');

function makeError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function getFabOrThrow(state, fabId) {
  const fab = (state.fabs || []).find((f) => f.id === fabId);
  if (!fab) {
    throw makeError(404, 'FAB_NOT_FOUND', `Semiconductor fab facility "${fabId}" not found`);
  }
  return fab;
}

function isWaiverActiveForControl(state, fabId, controlCode) {
  const now = Date.now();
  return (state.waivers || []).some(
    (w) =>
      w.fabId === fabId &&
      w.controlCode === controlCode &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > now)
  );
}

function evaluateFabGate(state, fabId) {
  const fab = getFabOrThrow(state, fabId);
  const blockers = [];

  if (state.governance && state.governance.globalFreeze) {
    blockers.push(`GLOBAL_FREEZE_ACTIVE:${state.governance.freezeReason || 'Cleanroom move-in freeze active'}`);
  }

  const tier = classifyFabTier(fab);
  const controls = (state.controls || []).filter((c) => c.fabId === fabId);
  const completedControls = controls.filter(
    (c) => c.status === 'IMPLEMENTED' || (!c.nonWaivable && isWaiverActiveForControl(state, fabId, c.code))
  );
  for (const ctrl of controls) {
    const waived = !ctrl.nonWaivable && isWaiverActiveForControl(state, fabId, ctrl.code);
    if (ctrl.status !== 'IMPLEMENTED' && !waived) {
      blockers.push(`CONTROL_INCOMPLETE:${ctrl.code}`);
    }
  }

  const tools = (state.tools || []).filter((t) => t.fabId === fabId);
  if (tools.length === 0) {
    blockers.push('TOOL_INVENTORY_EMPTY');
  }
  let approvedToolsCount = 0;
  for (const tool of tools) {
    const evalRes = evaluateToolCompliance(tool);
    if (tool.status !== 'APPROVED') {
      blockers.push(`TOOL_PENDING_APPROVAL:${tool.equipmentId}`);
    } else if (!evalRes.compliant) {
      blockers.push(`TOOL_NON_COMPLIANT:${tool.equipmentId}:${evalRes.issues[0]}`);
    } else {
      approvedToolsCount += 1;
    }
  }

  const mfeiAudits = (state.mfeiAudits || []).filter((a) => a.fabId === fabId);
  const approvedAudits = mfeiAudits.filter((a) => a.status === 'APPROVED' && evaluateMfeiAuditCompliance(a).compliant);
  if (approvedAudits.length === 0) {
    blockers.push('MFEI_DUAL_SCAN_AUDIT_MISSING');
  }
  for (const a of mfeiAudits) {
    if (a.status === 'PENDING_APPROVAL') {
      blockers.push(`MFEI_AUDIT_PENDING:${a.id}`);
    }
  }

  const patches = (state.patches || []).filter((p) => p.fabId === fabId);
  for (const p of patches) {
    if (p.status !== 'APPROVED') {
      blockers.push(`PATCH_PENDING_APPROVAL:${p.packageTag || p.id}`);
    } else if (!evaluatePatchPackageCompliance(p).compliant) {
      blockers.push(`PATCH_NON_COMPLIANT:${p.packageTag || p.id}`);
    }
  }

  const incidents = (state.incidents || []).filter((i) => i.fabId === fabId);
  for (const inc of incidents) {
    const dl = computeIncidentDeadline(inc);
    if (dl.overdue) {
      blockers.push(`OVERDUE_INCIDENT_NOTIFICATION:${inc.id}`);
    }
    if (
      inc.status !== 'CLOSED' &&
      (inc.severity === 'CLEANROOM_MALWARE_OUTBREAK' || inc.severity === 'SECS_GEM_RECIPE_TAMPER')
    ) {
      blockers.push(`OPEN_CRITICAL_INCIDENT:${inc.id}`);
    }
  }

  const vendors = (state.vendors || []).filter((v) => v.fabId === fabId);
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push(`VENDOR_PENDING_APPROVAL:${v.vendorName}`);
    } else if (!v.semiE187Attested || !v.mfeiCompliant || !v.sbomDelivered) {
      blockers.push(`VENDOR_NON_COMPLIANT:${v.vendorName}`);
    }
  }

  const gateStatus =
    state.governance && state.governance.globalFreeze
      ? 'FROZEN'
      : blockers.length === 0
      ? 'PASS'
      : 'BLOCKED';

  const readinessPct =
    controls.length > 0 ? Math.round((completedControls.length / controls.length) * 100) : 0;

  const exposure = computeFabFinancialExposure(fab, { blockers });

  return {
    fabId: fab.id,
    fabName: fab.name,
    siteRegistrationId: fab.siteRegistrationId,
    jurisdiction: fab.jurisdiction,
    fabType: fab.fabType,
    riskTier: tier.riskTier,
    requiredSecurityLevel: tier.requiredSecurityLevel,
    gateStatus,
    cleared: gateStatus === 'PASS',
    readinessPct,
    controlsImplemented: completedControls.length,
    controlsTotal: controls.length,
    toolsApproved: approvedToolsCount,
    toolsTotal: tools.length,
    mfeiAuditsApproved: approvedAudits.length,
    openIncidents: incidents.filter((i) => i.status !== 'CLOSED').length,
    blockers,
    financialExposure: exposure,
    evaluatedAt: new Date().toISOString(),
  };
}

function getFleetOverview(state, actor = null) {
  const fabs = (state.fabs || []).filter((f) => !actor || canAccessJurisdiction(actor, f.jurisdiction));
  const evaluations = fabs.map((f) => evaluateFabGate(state, f.id));
  const clearedCount = evaluations.filter((e) => e.gateStatus === 'PASS').length;
  const blockedCount = evaluations.filter((e) => e.gateStatus !== 'PASS').length;
  let totalWaferDowntimeUsd = 0n;
  let totalFoundryMsaPenaltyUsd = 0n;
  let totalRegulatoryFineUsd = 0n;
  let totalExposureUsd = 0n;
  for (const ev of evaluations) {
    totalWaferDowntimeUsd += BigInt(ev.financialExposure.waferDowntimeExposureUsd);
    totalFoundryMsaPenaltyUsd += BigInt(ev.financialExposure.foundryMsaPenaltyUsd);
    totalRegulatoryFineUsd += BigInt(ev.financialExposure.regulatoryFineUsd);
    totalExposureUsd += BigInt(ev.financialExposure.totalExposureUsd);
  }
  const visibleIncidents = (state.incidents || []).filter((i) => {
    const fab = (state.fabs || []).find((f) => f.id === i.fabId);
    return fab && (!actor || canAccessJurisdiction(actor, fab.jurisdiction));
  });
  return {
    totalFabs: evaluations.length,
    clearedFabs: clearedCount,
    blockedFabs: blockedCount,
    globalFreeze: Boolean(state.governance && state.governance.globalFreeze),
    freezeReason: state.governance ? state.governance.freezeReason : null,
    openIncidents: visibleIncidents.filter((i) => i.status !== 'CLOSED').length,
    overdueIncidents: visibleIncidents.filter((i) => computeIncidentDeadline(i).overdue).length,
    financialExposure: {
      waferDowntimeExposureUsd: totalWaferDowntimeUsd.toString(),
      foundryMsaPenaltyUsd: totalFoundryMsaPenaltyUsd.toString(),
      regulatoryFineUsd: totalRegulatoryFineUsd.toString(),
      totalExposureUsd: totalExposureUsd.toString(),
    },
    fabs: evaluations,
    lastRadarRunAt: state.governance ? state.governance.lastRadarRunAt : null,
  };
}

function createFab(state, input, actor) {
  const id = input.id ? String(input.id).trim() : randomId('fab');
  if ((state.fabs || []).some((f) => f.id === id)) {
    throw makeError(409, 'DUPLICATE_FAB', `Fab facility "${id}" already exists`);
  }
  const siteCheck = validateSiteRegistrationId(input.siteRegistrationId);
  if (!siteCheck.valid) {
    throw makeError(400, 'INVALID_SITE_REGISTRATION_ID', siteCheck.reason);
  }
  const lotCheck = validateSemiLotId(input.referenceLotId || 'LOT-2026-W01-0001');
  if (!lotCheck.valid) {
    throw makeError(400, 'INVALID_SEMI_LOT_ID', lotCheck.reason);
  }
  const jurisdiction = String(input.jurisdiction || 'US_CHIPS_NIST').toUpperCase();
  if (!VALID_JURISDICTIONS.has(jurisdiction)) {
    throw makeError(400, 'INVALID_JURISDICTION', `Unsupported jurisdiction "${jurisdiction}"`);
  }
  const fabType = String(input.fabType || 'LEADING_EDGE_300MM_LOGIC').toUpperCase();
  if (!VALID_FAB_TYPES.has(fabType)) {
    throw makeError(400, 'INVALID_FAB_TYPE', `Unsupported fab type "${fabType}"`);
  }

  const fab = {
    id,
    name: String(input.name || 'Unnamed 300mm Semiconductor Fab').trim(),
    operatorOrg: String(input.operatorOrg || 'Foundry Semiconductor Corp').trim(),
    siteRegistrationId: siteCheck.normalized,
    registrationType: siteCheck.registrationType,
    referenceLotId: lotCheck.normalized,
    jurisdiction,
    fabType,
    processNodeNm: Number(input.processNodeNm || 5),
    wspmCapacity: Math.max(1000, Number(input.wspmCapacity || 30000)),
    avgWaferValueUsd: Math.max(500, Number(input.avgWaferValueUsd || 9500)),
    estimatedOutageHours: Math.max(1, Number(input.estimatedOutageHours || 24)),
    chipsActFunded: Boolean(input.chipsActFunded),
    status: 'ACTIVE',
    certifiedAt: null,
    latestCertificate: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.fabs)) state.fabs = [];
  if (!Array.isArray(state.controls)) state.controls = [];
  state.fabs.push(fab);

  for (const tmpl of MANDATORY_CONTROLS_CATALOG) {
    state.controls.push({
      id: randomId('ctl'),
      fabId: fab.id,
      code: tmpl.code,
      pillar: tmpl.pillar,
      title: tmpl.title,
      reference: tmpl.reference,
      nonWaivable: Boolean(tmpl.nonWaivable),
      status: 'IN_PROGRESS',
      evidenceSummary: '',
      updatedBy: actor ? actor.id : 'system',
      updatedAt: new Date().toISOString(),
    });
  }

  appendAudit(state, {
    action: 'FAB_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'FAB',
    resourceId: fab.id,
    details: { siteRegistrationId: fab.siteRegistrationId, fabType: fab.fabType },
  });

  return { fab, gate: evaluateFabGate(state, fab.id) };
}

function updateControl(state, fabId, controlCode, input, actor) {
  const fab = getFabOrThrow(state, fabId);
  const ctrl = (state.controls || []).find(
    (c) => c.fabId === fabId && c.code.toUpperCase() === String(controlCode || '').toUpperCase()
  );
  if (!ctrl) {
    throw makeError(404, 'CONTROL_NOT_FOUND', `Control "${controlCode}" not found for fab "${fabId}"`);
  }
  const status = String(input.status || '').toUpperCase();
  const allowed = new Set(['NOT_STARTED', 'IN_PROGRESS', 'IMPLEMENTED']);
  if (!allowed.has(status)) {
    throw makeError(400, 'INVALID_CONTROL_STATUS', `Invalid control status "${status}"`);
  }
  ctrl.status = status;
  if (input.evidenceSummary !== undefined) {
    ctrl.evidenceSummary = String(input.evidenceSummary).trim();
  }
  ctrl.updatedBy = actor ? actor.id : 'system';
  ctrl.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'CONTROL_UPDATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'CONTROL',
    resourceId: ctrl.code,
    details: { status: ctrl.status },
  });

  return { control: ctrl, gate: evaluateFabGate(state, fab.id) };
}

function certifyFab(state, fabId, input, actor) {
  const fab = getFabOrThrow(state, fabId);
  if (state.governance && state.governance.globalFreeze) {
    throw makeError(423, 'GLOBAL_FREEZE_ACTIVE', 'Cannot certify semiconductor fab while global cleanroom freeze is active');
  }
  assertDualControlAndPin(actor, fab.createdBy, input.pin);
  const gate = evaluateFabGate(state, fab.id);
  if (!gate.cleared) {
    throw makeError(
      409,
      'FAB_GATE_BLOCKED',
      `Fab "${fab.id}" cannot be certified while cleanroom blockers exist: ${gate.blockers.join(', ')}`,
      { blockers: gate.blockers }
    );
  }
  const issuedAt = new Date().toISOString();
  const payload = {
    fabId: fab.id,
    fabName: fab.name,
    siteRegistrationId: fab.siteRegistrationId,
    jurisdiction: fab.jurisdiction,
    riskTier: gate.riskTier,
    controlsImplemented: gate.controlsImplemented,
    toolsApproved: gate.toolsApproved,
    mfeiAuditsApproved: gate.mfeiAuditsApproved,
    certifiedBy: actor.id,
    issuedAt,
  };
  const signed = signCertificate(state, 'SMFB1', payload);
  fab.certifiedAt = issuedAt;
  fab.latestCertificate = signed.certificate;
  if (!Array.isArray(state.certificates)) state.certificates = [];
  state.certificates.unshift({
    id: randomId('cert'),
    prefix: 'SMFB1',
    fabId: fab.id,
    resourceId: fab.id,
    kid: signed.kid,
    certificate: signed.certificate,
    issuedBy: actor.id,
    issuedAt,
  });

  appendAudit(state, {
    action: 'FAB_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'CERTIFICATE',
    resourceId: signed.kid,
    details: { prefix: 'SMFB1' },
  });

  return { fab, gate, ...signed };
}

function createFabTool(state, input, actor) {
  const fab = getFabOrThrow(state, input.fabId);
  const eqpCheck = validateFabEquipmentId(input.equipmentId);
  if (!eqpCheck.valid) {
    throw makeError(400, 'INVALID_EQPID', eqpCheck.reason);
  }
  const tool = {
    id: randomId('tool'),
    fabId: fab.id,
    equipmentId: eqpCheck.normalized,
    toolName: String(input.toolName || 'Cleanroom Wafer Process Tool').trim(),
    toolType: String(input.toolType || 'PLASMA_ETCH_CVD').toUpperCase(),
    oemVendor: String(input.oemVendor || 'ASML / Applied / Lam').trim(),
    cleanroomBay: String(input.cleanroomBay || 'BAY-A01').trim(),
    controllerOs: String(input.controllerOs || 'Windows 10 IoT Enterprise LTSC 2021').trim(),
    eolCompensatingFirewall: Boolean(input.eolCompensatingFirewall),
    hsmsCryptoSuite: String(input.hsmsCryptoSuite || 'TLS1.3-MTLS-AES256-GCM').toUpperCase(),
    hsmsPortAllowlistEnforced: Boolean(input.hsmsPortAllowlistEnforced),
    fabExternalRoutingBlocked: Boolean(input.fabExternalRoutingBlocked),
    usbPhysicalLockEnabled: Boolean(input.usbPhysicalLockEnabled),
    appAllowlistingEnabled: Boolean(input.appAllowlistingEnabled),
    siemSyslogEnabled: Boolean(input.siemSyslogEnabled),
    goldenImageSha256: String(input.goldenImageSha256 || '').trim(),
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };
  const compliance = evaluateToolCompliance(tool);
  tool.complianceSnapshot = compliance;
  if (!Array.isArray(state.tools)) state.tools = [];
  state.tools.push(tool);

  appendAudit(state, {
    action: 'TOOL_REGISTERED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'TOOL',
    resourceId: tool.id,
    details: { equipmentId: tool.equipmentId, compliant: compliance.compliant },
  });

  return { tool, compliance, gate: evaluateFabGate(state, fab.id) };
}

function approveFabTool(state, toolId, input, actor) {
  const tool = (state.tools || []).find((t) => t.id === toolId);
  if (!tool) {
    throw makeError(404, 'TOOL_NOT_FOUND', `Fab tool "${toolId}" not found`);
  }
  const fab = getFabOrThrow(state, tool.fabId);
  assertDualControlAndPin(actor, tool.createdBy, input.pin);

  // Atomic pre-mutation candidate validation
  const candidate = {
    ...tool,
    ...(input.controllerOs !== undefined ? { controllerOs: String(input.controllerOs).trim() } : {}),
    ...(input.eolCompensatingFirewall !== undefined ? { eolCompensatingFirewall: Boolean(input.eolCompensatingFirewall) } : {}),
    ...(input.hsmsCryptoSuite !== undefined ? { hsmsCryptoSuite: String(input.hsmsCryptoSuite).toUpperCase() } : {}),
    ...(input.hsmsPortAllowlistEnforced !== undefined ? { hsmsPortAllowlistEnforced: Boolean(input.hsmsPortAllowlistEnforced) } : {}),
    ...(input.fabExternalRoutingBlocked !== undefined ? { fabExternalRoutingBlocked: Boolean(input.fabExternalRoutingBlocked) } : {}),
    ...(input.usbPhysicalLockEnabled !== undefined ? { usbPhysicalLockEnabled: Boolean(input.usbPhysicalLockEnabled) } : {}),
    ...(input.appAllowlistingEnabled !== undefined ? { appAllowlistingEnabled: Boolean(input.appAllowlistingEnabled) } : {}),
    ...(input.siemSyslogEnabled !== undefined ? { siemSyslogEnabled: Boolean(input.siemSyslogEnabled) } : {}),
    ...(input.goldenImageSha256 !== undefined ? { goldenImageSha256: String(input.goldenImageSha256).trim() } : {}),
  };
  const evalRes = evaluateToolCompliance(candidate);
  if (!evalRes.compliant) {
    throw makeError(
      409,
      'TOOL_NON_COMPLIANT',
      `SEMI E187 tool compliance check failed: ${evalRes.issues.join(', ')}`,
      { issues: evalRes.issues }
    );
  }

  Object.assign(tool, candidate);
  const issuedAt = new Date().toISOString();
  const signed = signCertificate(state, 'SMTL1', {
    toolId: tool.id,
    fabId: fab.id,
    equipmentId: tool.equipmentId,
    toolType: tool.toolType,
    hsmsCryptoSuite: tool.hsmsCryptoSuite,
    goldenImageSha256: tool.goldenImageSha256,
    approvedBy: actor.id,
    issuedAt,
  });
  tool.status = 'APPROVED';
  tool.complianceSnapshot = evalRes;
  tool.approvedBy = actor.id;
  tool.approvedAt = issuedAt;
  tool.certificate = signed.certificate;

  if (!Array.isArray(state.certificates)) state.certificates = [];
  state.certificates.unshift({
    id: randomId('cert'),
    prefix: 'SMTL1',
    fabId: fab.id,
    resourceId: tool.id,
    kid: signed.kid,
    certificate: signed.certificate,
    issuedBy: actor.id,
    issuedAt,
  });

  appendAudit(state, {
    action: 'TOOL_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'TOOL',
    resourceId: tool.id,
    details: { equipmentId: tool.equipmentId, prefix: 'SMTL1' },
  });

  return { tool, ...signed, gate: evaluateFabGate(state, fab.id) };
}

function createMfeiAudit(state, input, actor) {
  const fab = getFabOrThrow(state, input.fabId);
  const audit = {
    id: randomId('mfei'),
    fabId: fab.id,
    equipmentId: input.equipmentId ? String(input.equipmentId).trim().toUpperCase() : 'CLEANROOM-BAY-WIDE',
    auditScope: String(input.auditScope || 'SEMI E188 MFEI Cleanroom Tool Move-In Scan').trim(),
    malwareScanEnginesCount: Number(input.malwareScanEnginesCount ?? 2),
    signatureAgeHours: Number(input.signatureAgeHours ?? 6),
    malwareFindingsCount: Number(input.malwareFindingsCount ?? 0),
    usbMediaSanitizedAtKiosk: Boolean(input.usbMediaSanitizedAtKiosk),
    unauthenticatedHsmsPaths: Number(input.unauthenticatedHsmsPaths ?? 0),
    fabDirectInternetPaths: Number(input.fabDirectInternetPaths ?? 0),
    forensicLogRetentionMonths: Number(input.forensicLogRetentionMonths ?? 36),
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };
  const compliance = evaluateMfeiAuditCompliance(audit);
  audit.complianceSnapshot = compliance;
  if (!Array.isArray(state.mfeiAudits)) state.mfeiAudits = [];
  state.mfeiAudits.push(audit);

  appendAudit(state, {
    action: 'MFEI_AUDIT_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'MFEI_AUDIT',
    resourceId: audit.id,
    details: { compliant: compliance.compliant },
  });

  return { audit, compliance, gate: evaluateFabGate(state, fab.id) };
}

function approveMfeiAudit(state, auditId, input, actor) {
  const audit = (state.mfeiAudits || []).find((a) => a.id === auditId);
  if (!audit) {
    throw makeError(404, 'MFEI_AUDIT_NOT_FOUND', `MFEI audit "${auditId}" not found`);
  }
  const fab = getFabOrThrow(state, audit.fabId);
  assertDualControlAndPin(actor, audit.createdBy, input.pin);

  const candidate = {
    ...audit,
    ...(input.malwareScanEnginesCount !== undefined ? { malwareScanEnginesCount: Number(input.malwareScanEnginesCount) } : {}),
    ...(input.signatureAgeHours !== undefined ? { signatureAgeHours: Number(input.signatureAgeHours) } : {}),
    ...(input.malwareFindingsCount !== undefined ? { malwareFindingsCount: Number(input.malwareFindingsCount) } : {}),
    ...(input.usbMediaSanitizedAtKiosk !== undefined ? { usbMediaSanitizedAtKiosk: Boolean(input.usbMediaSanitizedAtKiosk) } : {}),
    ...(input.unauthenticatedHsmsPaths !== undefined ? { unauthenticatedHsmsPaths: Number(input.unauthenticatedHsmsPaths) } : {}),
    ...(input.fabDirectInternetPaths !== undefined ? { fabDirectInternetPaths: Number(input.fabDirectInternetPaths) } : {}),
    ...(input.forensicLogRetentionMonths !== undefined ? { forensicLogRetentionMonths: Number(input.forensicLogRetentionMonths) } : {}),
  };
  const evalRes = evaluateMfeiAuditCompliance(candidate);
  if (!evalRes.compliant) {
    throw makeError(
      409,
      'MFEI_AUDIT_NON_COMPLIANT',
      `SEMI E188 MFEI audit check failed: ${evalRes.issues.join(', ')}`,
      { issues: evalRes.issues }
    );
  }

  Object.assign(audit, candidate);
  const issuedAt = new Date().toISOString();
  const signed = signCertificate(state, 'SMMF1', {
    auditId: audit.id,
    fabId: fab.id,
    equipmentId: audit.equipmentId,
    malwareScanEnginesCount: audit.malwareScanEnginesCount,
    signatureAgeHours: audit.signatureAgeHours,
    approvedBy: actor.id,
    issuedAt,
  });
  audit.status = 'APPROVED';
  audit.complianceSnapshot = evalRes;
  audit.approvedBy = actor.id;
  audit.approvedAt = issuedAt;
  audit.certificate = signed.certificate;

  if (!Array.isArray(state.certificates)) state.certificates = [];
  state.certificates.unshift({
    id: randomId('cert'),
    prefix: 'SMMF1',
    fabId: fab.id,
    resourceId: audit.id,
    kid: signed.kid,
    certificate: signed.certificate,
    issuedBy: actor.id,
    issuedAt,
  });

  appendAudit(state, {
    action: 'MFEI_AUDIT_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'MFEI_AUDIT',
    resourceId: audit.id,
    details: { prefix: 'SMMF1' },
  });

  return { audit, ...signed, gate: evaluateFabGate(state, fab.id) };
}

function createPatchPackage(state, input, actor) {
  const fab = getFabOrThrow(state, input.fabId);
  const pkg = {
    id: randomId('pat'),
    fabId: fab.id,
    equipmentId: String(input.equipmentId || 'FAB12-LITH-EUV01').trim().toUpperCase(),
    packageTag: String(input.packageTag || `PKG-${Date.now()}`).trim(),
    patchType: String(input.patchType || 'TOOL_FIRMWARE_UPDATE').toUpperCase(),
    signedPackageVerified: Boolean(input.signedPackageVerified),
    chamberDryRunPassed: Boolean(input.chamberDryRunPassed),
    rollbackImageReady: Boolean(input.rollbackImageReady),
    kioskScanEnginesCount: Number(input.kioskScanEnginesCount ?? 2),
    isMitigatedLegacyPatch: Boolean(input.isMitigatedLegacyPatch),
    compensatingControls: String(input.compensatingControls || '').trim(),
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };
  const compliance = evaluatePatchPackageCompliance(pkg);
  pkg.complianceSnapshot = compliance;
  if (!Array.isArray(state.patches)) state.patches = [];
  state.patches.push(pkg);

  appendAudit(state, {
    action: 'PATCH_PACKAGE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'PATCH',
    resourceId: pkg.id,
    details: { packageTag: pkg.packageTag, compliant: compliance.compliant },
  });

  return { patch: pkg, compliance, gate: evaluateFabGate(state, fab.id) };
}

function approvePatchPackage(state, patchId, input, actor) {
  const pkg = (state.patches || []).find((p) => p.id === patchId);
  if (!pkg) {
    throw makeError(404, 'PATCH_NOT_FOUND', `Patch package "${patchId}" not found`);
  }
  const fab = getFabOrThrow(state, pkg.fabId);
  assertDualControlAndPin(actor, pkg.createdBy, input.pin);

  const candidate = {
    ...pkg,
    ...(input.signedPackageVerified !== undefined ? { signedPackageVerified: Boolean(input.signedPackageVerified) } : {}),
    ...(input.chamberDryRunPassed !== undefined ? { chamberDryRunPassed: Boolean(input.chamberDryRunPassed) } : {}),
    ...(input.rollbackImageReady !== undefined ? { rollbackImageReady: Boolean(input.rollbackImageReady) } : {}),
    ...(input.kioskScanEnginesCount !== undefined ? { kioskScanEnginesCount: Number(input.kioskScanEnginesCount) } : {}),
    ...(input.isMitigatedLegacyPatch !== undefined ? { isMitigatedLegacyPatch: Boolean(input.isMitigatedLegacyPatch) } : {}),
    ...(input.compensatingControls !== undefined ? { compensatingControls: String(input.compensatingControls).trim() } : {}),
  };
  const evalRes = evaluatePatchPackageCompliance(candidate);
  if (!evalRes.compliant) {
    throw makeError(
      409,
      'PATCH_NON_COMPLIANT',
      `Cleanroom patch package gate failed: ${evalRes.issues.join(', ')}`,
      { issues: evalRes.issues }
    );
  }

  Object.assign(pkg, candidate);
  const issuedAt = new Date().toISOString();
  const signed = signCertificate(state, 'SMPT1', {
    patchId: pkg.id,
    fabId: fab.id,
    equipmentId: pkg.equipmentId,
    packageTag: pkg.packageTag,
    patchType: pkg.patchType,
    approvedBy: actor.id,
    issuedAt,
  });
  pkg.status = 'APPROVED';
  pkg.complianceSnapshot = evalRes;
  pkg.approvedBy = actor.id;
  pkg.approvedAt = issuedAt;
  pkg.certificate = signed.certificate;

  if (!Array.isArray(state.certificates)) state.certificates = [];
  state.certificates.unshift({
    id: randomId('cert'),
    prefix: 'SMPT1',
    fabId: fab.id,
    resourceId: pkg.id,
    kid: signed.kid,
    certificate: signed.certificate,
    issuedBy: actor.id,
    issuedAt,
  });

  appendAudit(state, {
    action: 'PATCH_PACKAGE_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'PATCH',
    resourceId: pkg.id,
    details: { packageTag: pkg.packageTag, prefix: 'SMPT1' },
  });

  return { patch: pkg, ...signed, gate: evaluateFabGate(state, fab.id) };
}

function createIncident(state, input, actor) {
  const fab = getFabOrThrow(state, input.fabId);
  const severity = String(input.severity || 'OEM_REMOTE_INTRUSION').toUpperCase();
  if (!INCIDENT_SEVERITY_HOURS[severity]) {
    throw makeError(400, 'INVALID_INCIDENT_SEVERITY', `Unsupported incident severity "${severity}"`);
  }
  const inc = {
    id: randomId('inc'),
    fabId: fab.id,
    equipmentId: input.equipmentId ? String(input.equipmentId).trim().toUpperCase() : null,
    severity,
    title: String(input.title || 'Cleanroom OT Security Event').trim(),
    description: String(input.description || '').trim(),
    detectedAt: input.detectedAt || new Date().toISOString(),
    regulatorNotifiedAt: null,
    regulatorReference: null,
    containmentActions: String(input.containmentActions || '').trim(),
    status: 'OPEN',
    certificate: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };
  const deadline = computeIncidentDeadline(inc);
  if (!Array.isArray(state.incidents)) state.incidents = [];
  state.incidents.unshift(inc);

  appendAudit(state, {
    action: 'INCIDENT_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'INCIDENT',
    resourceId: inc.id,
    details: { severity: inc.severity, statutoryWindowHours: deadline.statutoryWindowHours },
  });

  return { incident: { ...inc, ...deadline }, gate: evaluateFabGate(state, fab.id) };
}

function notifyRegulatorForIncident(state, incidentId, input, actor) {
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) {
    throw makeError(404, 'INCIDENT_NOT_FOUND', `Incident "${incidentId}" not found`);
  }
  const fab = getFabOrThrow(state, inc.fabId);
  inc.regulatorNotifiedAt = new Date().toISOString();
  inc.regulatorReference = String(input.regulatorReference || `FAB-CSIRT-${Date.now()}`).trim();
  inc.notifiedAuthority = String(input.notifiedAuthority || 'Fab-CSIRT / EU NIS2 / US CIRCIA').trim();
  inc.notifiedBy = actor ? actor.id : 'system';

  appendAudit(state, {
    action: 'INCIDENT_REGULATOR_NOTIFIED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'INCIDENT',
    resourceId: inc.id,
    details: { regulatorReference: inc.regulatorReference },
  });

  return { incident: { ...inc, ...computeIncidentDeadline(inc) }, gate: evaluateFabGate(state, fab.id) };
}

function closeIncident(state, incidentId, input, actor) {
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) {
    throw makeError(404, 'INCIDENT_NOT_FOUND', `Incident "${incidentId}" not found`);
  }
  const fab = getFabOrThrow(state, inc.fabId);
  assertDualControlAndPin(actor, inc.createdBy, input.pin);
  if (!inc.regulatorNotifiedAt) {
    throw makeError(409, 'REGULATOR_NOTICE_REQUIRED', 'Cannot close fab cyber incident before logging Fab-CSIRT / Regulator notice');
  }
  const rootCause = String(input.rootCause || '').trim();
  if (rootCause.length < 10) {
    throw makeError(400, 'ROOT_CAUSE_REQUIRED', 'Root cause summary (>=10 chars) is required to close incident');
  }
  const issuedAt = new Date().toISOString();
  const signed = signCertificate(state, 'SMIN1', {
    incidentId: inc.id,
    fabId: fab.id,
    severity: inc.severity,
    regulatorReference: inc.regulatorReference,
    rootCause,
    closedBy: actor.id,
    issuedAt,
  });
  inc.status = 'CLOSED';
  inc.rootCause = rootCause;
  inc.closedBy = actor.id;
  inc.closedAt = issuedAt;
  inc.certificate = signed.certificate;

  if (!Array.isArray(state.certificates)) state.certificates = [];
  state.certificates.unshift({
    id: randomId('cert'),
    prefix: 'SMIN1',
    fabId: fab.id,
    resourceId: inc.id,
    kid: signed.kid,
    certificate: signed.certificate,
    issuedBy: actor.id,
    issuedAt,
  });

  appendAudit(state, {
    action: 'INCIDENT_CLOSED',
    actorId: actor.id,
    actorRole: actor.role,
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'INCIDENT',
    resourceId: inc.id,
    details: { prefix: 'SMIN1' },
  });

  return { incident: { ...inc, ...computeIncidentDeadline(inc) }, ...signed, gate: evaluateFabGate(state, fab.id) };
}

function createVendor(state, input, actor, source = 'INTERNAL') {
  const fab = getFabOrThrow(state, input.fabId);
  const vendor = {
    id: randomId('vnd'),
    fabId: fab.id,
    vendorName: String(input.vendorName || 'Unnamed Tool OEM').trim(),
    vendorRole: String(input.vendorRole || 'LITHOGRAPHY_OEM').toUpperCase(),
    semiE187Attested: Boolean(input.semiE187Attested),
    mfeiCompliant: Boolean(input.mfeiCompliant),
    sbomDelivered: Boolean(input.sbomDelivered),
    remoteAccessZeroStanding: Boolean(input.remoteAccessZeroStanding),
    submissionSource: source,
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdBy: actor ? actor.id : 'portal_external',
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.vendors)) state.vendors = [];
  state.vendors.push(vendor);

  appendAudit(state, {
    action: 'VENDOR_REGISTERED',
    actorId: actor ? actor.id : 'portal_external',
    actorRole: actor ? actor.role : 'EXTERNAL_OEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'VENDOR',
    resourceId: vendor.id,
    details: { vendorName: vendor.vendorName, source },
  });

  return { vendor, gate: evaluateFabGate(state, fab.id) };
}

function approveVendor(state, vendorId, input, actor) {
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    throw makeError(404, 'VENDOR_NOT_FOUND', `Vendor "${vendorId}" not found`);
  }
  const fab = getFabOrThrow(state, vendor.fabId);
  assertDualControlAndPin(actor, vendor.createdBy, input.pin);

  const candidate = {
    ...vendor,
    ...(input.semiE187Attested !== undefined ? { semiE187Attested: Boolean(input.semiE187Attested) } : {}),
    ...(input.mfeiCompliant !== undefined ? { mfeiCompliant: Boolean(input.mfeiCompliant) } : {}),
    ...(input.sbomDelivered !== undefined ? { sbomDelivered: Boolean(input.sbomDelivered) } : {}),
    ...(input.remoteAccessZeroStanding !== undefined ? { remoteAccessZeroStanding: Boolean(input.remoteAccessZeroStanding) } : {}),
  };
  if (!candidate.semiE187Attested || !candidate.mfeiCompliant || !candidate.sbomDelivered) {
    throw makeError(
      409,
      'VENDOR_NON_COMPLIANT',
      'Tool OEM cannot be approved without SEMI E187 attestation, SEMI E188 MFEI compliance, and controller SBOM'
    );
  }

  Object.assign(vendor, candidate);
  const issuedAt = new Date().toISOString();
  const signed = signCertificate(state, 'SMVN1', {
    vendorId: vendor.id,
    fabId: fab.id,
    vendorName: vendor.vendorName,
    vendorRole: vendor.vendorRole,
    approvedBy: actor.id,
    issuedAt,
  });
  vendor.status = 'APPROVED';
  vendor.approvedBy = actor.id;
  vendor.approvedAt = issuedAt;
  vendor.certificate = signed.certificate;

  if (!Array.isArray(state.certificates)) state.certificates = [];
  state.certificates.unshift({
    id: randomId('cert'),
    prefix: 'SMVN1',
    fabId: fab.id,
    resourceId: vendor.id,
    kid: signed.kid,
    certificate: signed.certificate,
    issuedBy: actor.id,
    issuedAt,
  });

  appendAudit(state, {
    action: 'VENDOR_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'VENDOR',
    resourceId: vendor.id,
    details: { vendorName: vendor.vendorName, prefix: 'SMVN1' },
  });

  return { vendor, ...signed, gate: evaluateFabGate(state, fab.id) };
}

function createWaiver(state, input, actor) {
  const fab = getFabOrThrow(state, input.fabId);
  const code = String(input.controlCode || '').trim().toUpperCase();
  if (NON_WAIVABLE_CONTROL_CODES.has(code)) {
    throw makeError(
      403,
      'NON_WAIVABLE_STATUTORY_CONTROL',
      `Control "${code}" is a non-waivable statutory Fab-CSIRT / NIS2 / forensic obligation`
    );
  }
  const ctrl = (state.controls || []).find((c) => c.fabId === fab.id && c.code === code);
  if (!ctrl) {
    throw makeError(404, 'CONTROL_NOT_FOUND', `Control "${code}" not found for fab "${fab.id}"`);
  }
  const compensatingControl = String(input.compensatingControl || '').trim();
  if (compensatingControl.length < 15) {
    throw makeError(400, 'COMPENSATING_CONTROL_REQUIRED', 'Detailed compensating control (>=15 chars) is required');
  }
  const waiver = {
    id: randomId('wai'),
    fabId: fab.id,
    controlCode: code,
    reason: String(input.reason || 'Legacy semiconductor wafer-tool compensating isolation').trim(),
    compensatingControl,
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    certificate: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);

  appendAudit(state, {
    action: 'WAIVER_REQUESTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'WAIVER',
    resourceId: waiver.id,
    details: { controlCode: code },
  });

  return { waiver, gate: evaluateFabGate(state, fab.id) };
}

function approveWaiver(state, waiverId, input, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
  }
  if (NON_WAIVABLE_CONTROL_CODES.has(waiver.controlCode)) {
    throw makeError(403, 'NON_WAIVABLE_STATUTORY_CONTROL', `Control "${waiver.controlCode}" cannot be waived`);
  }
  const fab = getFabOrThrow(state, waiver.fabId);
  assertDualControlAndPin(actor, waiver.createdBy, input.pin);

  const issuedAt = new Date().toISOString();
  const signed = signCertificate(state, 'SMWA1', {
    waiverId: waiver.id,
    fabId: fab.id,
    controlCode: waiver.controlCode,
    expiresAt: waiver.expiresAt,
    approvedBy: actor.id,
    issuedAt,
  });
  waiver.status = 'APPROVED';
  waiver.approvedBy = actor.id;
  waiver.approvedAt = issuedAt;
  waiver.certificate = signed.certificate;

  if (!Array.isArray(state.certificates)) state.certificates = [];
  state.certificates.unshift({
    id: randomId('cert'),
    prefix: 'SMWA1',
    fabId: fab.id,
    resourceId: waiver.id,
    kid: signed.kid,
    certificate: signed.certificate,
    issuedBy: actor.id,
    issuedAt,
  });

  appendAudit(state, {
    action: 'WAIVER_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'WAIVER',
    resourceId: waiver.id,
    details: { controlCode: waiver.controlCode, prefix: 'SMWA1' },
  });

  return { waiver, ...signed, gate: evaluateFabGate(state, fab.id) };
}

function setGlobalFreeze(state, frozen, reason, actor) {
  if (!state.governance) state.governance = {};
  state.governance.globalFreeze = Boolean(frozen);
  state.governance.freezeReason = state.governance.globalFreeze
    ? String(reason || 'Emergency Cleanroom Tool Move-In & Patch Freeze').trim()
    : null;
  state.governance.freezeUpdatedAt = new Date().toISOString();
  state.governance.freezeUpdatedBy = actor ? actor.id : 'system';

  appendAudit(state, {
    action: state.governance.globalFreeze ? 'GLOBAL_FREEZE_ENABLED' : 'GLOBAL_FREEZE_CLEARED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    resourceType: 'GOVERNANCE',
    resourceId: 'global_freeze',
    details: { reason: state.governance.freezeReason },
  });

  return state.governance;
}

function runFabFleetRadar(state, input, actor) {
  if (!state.governance) state.governance = {};
  const force = Boolean(input && input.force);
  const lastMs = state.governance.lastRadarRunAt ? new Date(state.governance.lastRadarRunAt).getTime() : 0;
  if (!force && lastMs > 0 && Date.now() - lastMs < 24 * 3600 * 1000) {
    throw makeError(429, 'RADAR_COOLDOWN_ACTIVE', 'Fab Fleet Posture Radar has a 24h cooldown (pass force: true to override)');
  }
  const overview = getFleetOverview(state, null);
  const issuedAt = new Date().toISOString();
  const signed = signCertificate(state, 'SMPR1', {
    totalFabs: overview.totalFabs,
    clearedFabs: overview.clearedFabs,
    blockedFabs: overview.blockedFabs,
    totalExposureUsd: overview.financialExposure.totalExposureUsd,
    triggeredBy: actor ? actor.id : 'system',
    issuedAt,
  });
  state.governance.lastRadarRunAt = issuedAt;
  state.governance.lastRadarCertificate = signed.certificate;

  if (!Array.isArray(state.certificates)) state.certificates = [];
  state.certificates.unshift({
    id: randomId('cert'),
    prefix: 'SMPR1',
    fabId: 'FLEET',
    resourceId: 'fleet_radar',
    kid: signed.kid,
    certificate: signed.certificate,
    issuedBy: actor ? actor.id : 'system',
    issuedAt,
  });

  appendAudit(state, {
    action: 'POSTURE_RADAR_SEALED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    resourceType: 'RADAR',
    resourceId: signed.kid,
    details: { clearedFabs: overview.clearedFabs, blockedFabs: overview.blockedFabs, prefix: 'SMPR1' },
  });

  return { overview, ...signed };
}

function createPortalInvite(state, input, actor) {
  const fab = getFabOrThrow(state, input.fabId);
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    throw makeError(400, 'INVALID_PORTAL_PIN', 'Portal invite PIN must be at least 6 characters');
  }
  const inviteCode = String(input.inviteCode || `SEMI-${Date.now().toString(36).toUpperCase()}`).trim().toUpperCase();
  const invite = {
    id: randomId('inv'),
    inviteCode,
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    partnerName: String(input.partnerName || 'Foundry Customer / Tool OEM Partner').trim(),
    partnerRole: String(input.partnerRole || 'TOOL_OEM_ENGINEER').toUpperCase(),
    pinHash: hashSecretPin(pin),
    revoked: false,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);

  appendAudit(state, {
    action: 'PORTAL_INVITE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    fabId: fab.id,
    jurisdiction: fab.jurisdiction,
    resourceType: 'PORTAL_INVITE',
    resourceId: invite.id,
    details: { inviteCode: invite.inviteCode, partnerRole: invite.partnerRole },
  });

  return {
    id: invite.id,
    inviteCode: invite.inviteCode,
    fabId: invite.fabId,
    partnerName: invite.partnerName,
    partnerRole: invite.partnerRole,
    revoked: invite.revoked,
    createdAt: invite.createdAt,
  };
}

function loginPortal(state, inviteCode, pin) {
  const code = String(inviteCode || '').trim().toUpperCase();
  const invite = (state.portalInvites || []).find((i) => i.inviteCode === code && !i.revoked);
  if (!invite || !verifySecretPin(pin, invite.pinHash)) {
    throw makeError(401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid external portal invite code or PIN');
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    inviteCode: invite.inviteCode,
    fabId: invite.fabId,
    partnerName: invite.partnerName,
    partnerRole: invite.partnerRole,
  });

  appendAudit(state, {
    action: 'PORTAL_LOGIN_SUCCEEDED',
    actorId: invite.partnerName,
    actorRole: invite.partnerRole,
    fabId: invite.fabId,
    jurisdiction: invite.jurisdiction,
    resourceType: 'PORTAL_SESSION',
    resourceId: issued.jti,
    details: { inviteCode: invite.inviteCode },
  });

  return {
    token: issued.token,
    jti: issued.jti,
    expiresAt: issued.expiresAt,
    fabId: invite.fabId,
    partnerName: invite.partnerName,
    partnerRole: invite.partnerRole,
  };
}

function revokePortalInviteOrJti(state, input, actor) {
  if (!Array.isArray(state.revokedPortalJtis)) state.revokedPortalJtis = [];
  let revokedInviteId = null;
  let revokedJti = null;
  if (input.inviteId) {
    const inv = (state.portalInvites || []).find((i) => i.id === input.inviteId);
    if (!inv) throw makeError(404, 'INVITE_NOT_FOUND', `Portal invite "${input.inviteId}" not found`);
    inv.revoked = true;
    inv.revokedAt = new Date().toISOString();
    revokedInviteId = inv.id;
  }
  if (input.jti) {
    if (!state.revokedPortalJtis.includes(input.jti)) {
      state.revokedPortalJtis.push(input.jti);
    }
    revokedJti = input.jti;
  }
  if (!revokedInviteId && !revokedJti) {
    throw makeError(400, 'REVOKE_TARGET_REQUIRED', 'Provide inviteId or jti to revoke');
  }
  appendAudit(state, {
    action: 'PORTAL_ACCESS_REVOKED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    resourceType: 'PORTAL',
    resourceId: revokedInviteId || revokedJti,
    details: { revokedInviteId, revokedJti },
  });
  return { ok: true, revokedInviteId, revokedJti };
}

function getFabDetails(state, fabId) {
  const fab = getFabOrThrow(state, fabId);
  const gate = evaluateFabGate(state, fabId);
  return {
    fab,
    gate,
    controls: (state.controls || []).filter((c) => c.fabId === fabId),
    tools: (state.tools || []).filter((t) => t.fabId === fabId),
    mfeiAudits: (state.mfeiAudits || []).filter((a) => a.fabId === fabId),
    patches: (state.patches || []).filter((p) => p.fabId === fabId),
    incidents: (state.incidents || [])
      .filter((i) => i.fabId === fabId)
      .map((i) => ({ ...i, ...computeIncidentDeadline(i) })),
    vendors: (state.vendors || []).filter((v) => v.fabId === fabId),
    waivers: (state.waivers || []).filter((w) => w.fabId === fabId),
    certificates: (state.certificates || []).filter((c) => c.fabId === fabId),
  };
}

module.exports = {
  makeError,
  getFabOrThrow,
  evaluateFabGate,
  getFleetOverview,
  createFab,
  updateControl,
  certifyFab,
  createFabTool,
  approveFabTool,
  createMfeiAudit,
  approveMfeiAudit,
  createPatchPackage,
  approvePatchPackage,
  createIncident,
  notifyRegulatorForIncident,
  closeIncident,
  createVendor,
  approveVendor,
  createWaiver,
  approveWaiver,
  setGlobalFreeze,
  runFabFleetRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInviteOrJti,
  getFabDetails,
};
