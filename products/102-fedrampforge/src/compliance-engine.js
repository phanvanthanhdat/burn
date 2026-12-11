'use strict';

const {
  generateId,
  sha256Hex,
  canonicalStringify,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
  canAccessAgency,
} = require('./security');
const {
  FEDRAMP_BASELINES,
  CATALOG_BY_ID,
  NON_WAIVABLE_RULES,
  validateFedRampPackageId,
  categorizeFips199,
  lintPackageBoundary,
  evaluatePackageControls,
  evaluatePoamSla,
  evaluateScrImpact,
  evaluateFipsModule,
  evaluateMonthlyScanHealth,
  compileOscalConMonJson,
} = require('./fedramp-engine');

function assertNotFrozen(state) {
  if (state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active) {
    const err = new Error(
      `Global FedRAMP PMO / Agency AO Audit Freeze active: ${state.governance.globalFreeze.reason}`
    );
    err.status = 423;
    err.code = 'GLOBAL_PMO_FREEZE_ACTIVE';
    throw err;
  }
}

function assertDualControl(authorId, approverActor, actionLabel) {
  if (authorId && approverActor && String(authorId) === String(approverActor.id)) {
    const err = new Error(`Dual-Control SoD violation: ${actionLabel} cannot be approved by author (${authorId})`);
    err.status = 409;
    err.code = 'SOD_DUAL_CONTROL_VIOLATION';
    throw err;
  }
}

function findPackageOrThrow(state, packageId, actor = null) {
  const pkg = (state.packages || []).find((p) => p.id === packageId);
  if (!pkg) {
    const err = new Error(`FedRAMP package ${packageId} not found`);
    err.status = 404;
    err.code = 'PACKAGE_NOT_FOUND';
    throw err;
  }
  if (actor && !canAccessAgency(actor, pkg.agencyCode)) {
    const err = new Error(`Actor ${actor.id} (${actor.agencyScope}) cannot access agency ${pkg.agencyCode}`);
    err.status = 403;
    err.code = 'AGENCY_SCOPE_FORBIDDEN';
    throw err;
  }
  return pkg;
}

function registerPackage(state, input, actor) {
  assertNotFrozen(state);
  const agencyCode = String(input.agencyCode || 'GSA_FEDRAMP').trim().toUpperCase();
  if (!canAccessAgency(actor, agencyCode)) {
    const err = new Error(`Actor ${actor.id} cannot register package for agency ${agencyCode}`);
    err.status = 403;
    err.code = 'AGENCY_SCOPE_FORBIDDEN';
    throw err;
  }

  const fips199 = categorizeFips199(input.fips199 || {
    confidentiality: input.impactLevel || 'MODERATE',
    integrity: input.impactLevel || 'MODERATE',
    availability: input.impactLevel || 'MODERATE',
  });
  const impactLevel = String(input.impactLevel || fips199.highWaterMark).trim().toUpperCase();

  const candidate = {
    id: generateId('pkg'),
    fedrampId: String(input.fedrampId || '').trim().toUpperCase(),
    name: String(input.name || '').trim(),
    csoOrgName: String(input.csoOrgName || '').trim(),
    sponsoringAgency: String(input.sponsoringAgency || agencyCode).trim(),
    agencyCode,
    authorizationType: String(input.authorizationType || 'AGENCY_ATO').trim().toUpperCase(),
    impactLevel,
    fips199,
    regions: Array.isArray(input.regions) ? input.regions.map((r) => String(r).trim().toUpperCase()) : [],
    usPersonOnly: Boolean(input.usPersonOnly),
    threePaoOrgName: String(input.threePaoOrgName || '').trim(),
    threePaoAccreditation: String(input.threePaoAccreditation || '').trim().toUpperCase(),
    fedramp20xEnabled: Boolean(input.fedramp20xEnabled),
    ksiAutomatedFeedUrl: input.ksiAutomatedFeedUrl ? String(input.ksiAutomatedFeedUrl).trim() : null,
    status: 'IN_PROCESS',
    conmonVersion: String(input.conmonVersion || '2026.12').trim(),
    lastAnnualAssessmentAt: input.lastAnnualAssessmentAt || new Date().toISOString(),
    atoIssuedAt: null,
    atoCertificate: null,
    lastConMonCert: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!candidate.name || !candidate.csoOrgName) {
    const err = new Error('name and csoOrgName are required');
    err.status = 400;
    err.code = 'INVALID_PACKAGE_INPUT';
    throw err;
  }

  const lint = lintPackageBoundary(candidate);
  if (!lint.valid) {
    const err = new Error(lint.errors.map((e) => e.message).join('; '));
    err.status = 409;
    err.code = lint.errors[0].code;
    err.details = lint;
    throw err;
  }

  if ((state.packages || []).some((p) => p.fedrampId === candidate.fedrampId)) {
    const err = new Error(`FedRAMP Package ID ${candidate.fedrampId} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_FEDRAMP_ID';
    throw err;
  }

  if (!Array.isArray(state.packages)) state.packages = [];
  if (!state.controlStates) state.controlStates = {};
  state.packages.push(candidate);
  state.controlStates[candidate.id] = {};

  appendAudit(state, 'FEDRAMP_PACKAGE_REGISTERED', actor, {
    packageId: candidate.id,
    fedrampId: candidate.fedrampId,
    impactLevel: candidate.impactLevel,
    agencyCode: candidate.agencyCode,
  });

  return { package: candidate, lint };
}

function updateControlState(state, packageId, controlId, input, actor) {
  assertNotFrozen(state);
  const pkg = findPackageOrThrow(state, packageId, actor);
  const normControl = String(controlId || '').trim().toUpperCase();
  const catalogMeta = CATALOG_BY_ID.get(normControl);
  if (!catalogMeta) {
    const err = new Error(`NIST SP 800-53 Rev. 5 control "${normControl}" not in tracked catalog`);
    err.status = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  const status = String(input.status || 'IMPLEMENTED').trim().toUpperCase();
  const validStatuses = new Set([
    'IMPLEMENTED',
    'PARTIALLY_IMPLEMENTED',
    'PLANNED',
    'ALTERNATIVE_IMPLEMENTATION',
    'NOT_APPLICABLE',
  ]);
  if (!validStatuses.has(status)) {
    const err = new Error(`Invalid NIST 800-53 control status "${status}"`);
    err.status = 400;
    err.code = 'INVALID_CONTROL_STATUS';
    throw err;
  }
  if (!state.controlStates) state.controlStates = {};
  if (!state.controlStates[pkg.id]) state.controlStates[pkg.id] = {};
  state.controlStates[pkg.id][normControl] = {
    status,
    implementationStatement:
      input.implementationStatement !== undefined
        ? String(input.implementationStatement)
        : `Updated ${normControl} status to ${status}`,
    inheritedFrom: input.inheritedFrom || null,
    lastAssessedAt: input.lastAssessedAt || new Date().toISOString(),
    ksiAutomatedPass: input.ksiAutomatedPass !== undefined ? Boolean(input.ksiAutomatedPass) : status === 'IMPLEMENTED',
    updatedAt: new Date().toISOString(),
    updatedBy: actor.id,
  };
  const evalSummary = evaluatePackageControls(pkg, state.controlStates[pkg.id]);
  appendAudit(state, 'CONTROL_STATE_UPDATED', actor, {
    packageId: pkg.id,
    controlId: normControl,
    status,
    readinessBps: evalSummary.readinessBps,
  });
  return {
    packageId: pkg.id,
    controlId: normControl,
    record: state.controlStates[pkg.id][normControl],
    readinessBps: evalSummary.readinessBps,
    readinessPct: evalSummary.readinessPct,
  };
}

function certifyPackageAto(state, packageId, input, actor) {
  assertNotFrozen(state);
  const pkg = findPackageOrThrow(state, packageId, actor);
  assertDualControl(pkg.createdBy, actor, 'FedRAMP ATO Certification');

  const controlEval = evaluatePackageControls(pkg, (state.controlStates || {})[pkg.id] || {});
  if (controlEval.readinessBps < 9000) {
    const err = new Error(
      `FedRAMP ATO requires >= 90.00% control implementation readiness (currently ${controlEval.readinessPct}%)`
    );
    err.status = 409;
    err.code = 'ATO_READINESS_BELOW_THRESHOLD';
    throw err;
  }

  const cert = issueCertificate(state, 'FRAT1', {
    packageId: pkg.id,
    fedrampId: pkg.fedrampId,
    impactLevel: pkg.impactLevel,
    agencyCode: pkg.agencyCode,
    readinessBps: controlEval.readinessBps,
    coreCoverageBps: controlEval.coreCoverageBps,
    ksiPassBps: controlEval.ksiPassBps,
    certifiedBy: actor.id,
    aoMemoRef: String(input.aoMemoRef || `ATO-MEMO-${pkg.fedrampId}`),
  });

  pkg.status = 'AUTHORIZED';
  pkg.atoIssuedAt = new Date().toISOString();
  pkg.atoCertificate = cert.certificate;
  pkg.atoCertifiedBy = actor.id;

  appendAudit(state, 'FEDRAMP_ATO_CERTIFIED', actor, {
    packageId: pkg.id,
    fedrampId: pkg.fedrampId,
    certKid: cert.kid,
    readinessBps: controlEval.readinessBps,
  });
  return { package: pkg, certificate: cert };
}

function recordMonthlyScan(state, input, actor) {
  assertNotFrozen(state);
  const pkg = findPackageOrThrow(state, input.packageId, actor);
  const scanType = String(input.scanType || '').trim().toUpperCase();
  const validTypes = new Set(['OS_INFRA', 'WEB_APP_DAST', 'CONTAINER_IMAGE', 'DATABASE']);
  if (!validTypes.has(scanType)) {
    const err = new Error('scanType must be OS_INFRA, WEB_APP_DAST, CONTAINER_IMAGE, or DATABASE');
    err.status = 400;
    err.code = 'INVALID_SCAN_TYPE';
    throw err;
  }
  const assetsScanned = Number(input.assetsScanned || 0);
  const totalAssets = Number(input.totalAssets || 0);
  if (!Number.isInteger(assetsScanned) || !Number.isInteger(totalAssets) || totalAssets <= 0 || assetsScanned < 0 || assetsScanned > totalAssets) {
    const err = new Error('Valid integer assetsScanned (0..totalAssets) and totalAssets (>0) are required');
    err.status = 400;
    err.code = 'INVALID_SCAN_COVERAGE';
    throw err;
  }
  const assetCoverageBps = Number((BigInt(assetsScanned) * 10000n) / BigInt(totalAssets));
  const scan = {
    id: generateId('scn'),
    packageId: pkg.id,
    agencyCode: pkg.agencyCode,
    scanType,
    scannerTool: String(input.scannerTool || 'Tenable Nessus FedRAMP / Trivy').trim(),
    scannedAt: input.scannedAt || new Date().toISOString(),
    assetsScanned,
    totalAssets,
    assetCoverageBps,
    highFindings: Number(input.highFindings || 0),
    moderateFindings: Number(input.moderateFindings || 0),
    lowFindings: Number(input.lowFindings || 0),
    evidenceSha256: input.evidenceSha256 || sha256Hex(`${pkg.id}:${scanType}:${Date.now()}`),
    uploadedBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.scans)) state.scans = [];
  state.scans.push(scan);
  appendAudit(state, 'CONMON_SCAN_RECORDED', actor, {
    scanId: scan.id,
    packageId: pkg.id,
    scanType,
    assetCoverageBps,
  });
  return scan;
}

function attestMonthlyConMonPack(state, packageId, input, actor) {
  assertNotFrozen(state);
  const pkg = findPackageOrThrow(state, packageId, actor);
  const scans = (state.scans || []).filter((s) => s.packageId === pkg.id);
  const scanHealth = evaluateMonthlyScanHealth(scans);
  if (!scanHealth.healthy) {
    const err = new Error(
      `Monthly ConMon scan requirements unmet: missing=[${scanHealth.missingTypes.join(',')}] stale=[${scanHealth.staleTypes.join(',')}] lowCoverage=${scanHealth.lowCoverageTypes.length}`
    );
    err.status = 409;
    err.code = 'CONMON_SCAN_INCOMPLETE';
    err.details = scanHealth;
    throw err;
  }
  const latestScanAuthor = scans.length > 0 ? scans[scans.length - 1].uploadedBy : null;
  assertDualControl(latestScanAuthor, actor, 'Monthly ConMon Attestation');

  const poams = (state.poams || []).filter((p) => p.packageId === pkg.id);
  const deviations = (state.deviations || []).filter((d) => d.packageId === pkg.id);
  const cryptoModules = (state.cryptoModules || []).filter((c) => c.packageId === pkg.id);
  const controlEval = evaluatePackageControls(pkg, (state.controlStates || {})[pkg.id] || {});
  const oscal = compileOscalConMonJson(pkg, controlEval, poams, deviations, scans, cryptoModules);

  const period = String(input.conmonPeriod || pkg.conmonVersion || '2026-12').trim();
  const cert = issueCertificate(state, 'FRCM1', {
    packageId: pkg.id,
    fedrampId: pkg.fedrampId,
    conmonPeriod: period,
    averageScanCoverageBps: scanHealth.averageCoverageBps,
    openPoams: poams.filter((p) => p.status !== 'CLOSED').length,
    oscalSha256: oscal.sha256,
    attestedBy: actor.id,
  });

  pkg.conmonVersion = period;
  pkg.lastConMonCert = cert.certificate;
  pkg.lastConMonAttestedAt = new Date().toISOString();

  appendAudit(state, 'CONMON_PACK_ATTESTED', actor, {
    packageId: pkg.id,
    conmonPeriod: period,
    oscalSha256: oscal.sha256,
    certKid: cert.kid,
  });
  return { package: pkg, scanHealth, oscalSha256: oscal.sha256, certificate: cert };
}

function createPoamItem(state, input, actor) {
  assertNotFrozen(state);
  const pkg = findPackageOrThrow(state, input.packageId, actor);
  const controlId = String(input.controlId || 'SI-2').trim().toUpperCase();
  if (!CATALOG_BY_ID.has(controlId)) {
    const err = new Error(`Control "${controlId}" not found in NIST 800-53 Rev. 5 catalog`);
    err.status = 400;
    err.code = 'INVALID_CONTROL_ID';
    throw err;
  }
  const sla = evaluatePoamSla({
    severity: input.severity || 'MODERATE',
    detectedAt: input.detectedAt || new Date().toISOString(),
    scheduledCompletionDate: input.scheduledCompletionDate,
    isCisaKev: Boolean(input.isCisaKev),
  });
  if (sla.exceedsSlaWindow && !input.allowOverdueIntake) {
    const err = new Error(
      `Scheduled completion (${sla.scheduledCompletionDate}) exceeds statutory ${sla.slaBasis} window (${sla.statutoryDueDate})`
    );
    err.status = 409;
    err.code = 'POAM_EXCEEDS_SLA_WINDOW';
    err.details = sla;
    throw err;
  }

  let budgetCents;
  try {
    budgetCents = BigInt(input.remediationBudgetCents !== undefined ? input.remediationBudgetCents : 0);
    if (budgetCents < 0n) throw new Error('negative');
  } catch {
    const err = new Error('remediationBudgetCents must be a non-negative integer string or number');
    err.status = 400;
    err.code = 'INVALID_BUDGET_CENTS';
    throw err;
  }

  const poam = {
    id: generateId('poam'),
    packageId: pkg.id,
    agencyCode: pkg.agencyCode,
    controlId,
    cveId: input.cveId ? String(input.cveId).trim().toUpperCase() : null,
    title: String(input.title || `${controlId} Remediation Item`).trim(),
    weaknessDescription: String(input.weaknessDescription || 'Identified during monthly ConMon vulnerability scan').trim(),
    severity: sla.severity,
    isCisaKev: sla.isCisaKev,
    slaDays: sla.slaDays,
    slaBasis: sla.slaBasis,
    detectedAt: sla.detectedAt,
    statutoryDueDate: sla.statutoryDueDate,
    scheduledCompletionDate: sla.scheduledCompletionDate,
    remediationBudgetCents: budgetCents.toString(),
    status: 'OPEN',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    closedAt: null,
    closedBy: null,
    closeoutCertificate: null,
  };

  if (!Array.isArray(state.poams)) state.poams = [];
  state.poams.push(poam);
  appendAudit(state, 'POAM_CREATED', actor, {
    poamId: poam.id,
    packageId: pkg.id,
    controlId,
    severity: poam.severity,
    isCisaKev: poam.isCisaKev,
    statutoryDueDate: poam.statutoryDueDate,
  });
  return poam;
}

function closePoamItem(state, poamId, input, actor) {
  assertNotFrozen(state);
  const poam = (state.poams || []).find((p) => p.id === poamId);
  if (!poam) {
    const err = new Error(`POA&M ${poamId} not found`);
    err.status = 404;
    err.code = 'POAM_NOT_FOUND';
    throw err;
  }
  findPackageOrThrow(state, poam.packageId, actor);
  if (poam.status === 'CLOSED') {
    const err = new Error(`POA&M ${poamId} is already closed`);
    err.status = 409;
    err.code = 'POAM_ALREADY_CLOSED';
    throw err;
  }
  assertDualControl(poam.createdBy, actor, 'POA&M Closeout');
  const evidenceHash = String(input.rescanEvidenceHash || '').trim();
  if (!evidenceHash || evidenceHash.length < 16) {
    const err = new Error('rescanEvidenceHash (>=16 chars) verifying clean re-scan is required to close POA&M');
    err.status = 400;
    err.code = 'RESCAN_EVIDENCE_REQUIRED';
    throw err;
  }

  const cert = issueCertificate(state, 'FRPO1', {
    poamId: poam.id,
    packageId: poam.packageId,
    controlId: poam.controlId,
    severity: poam.severity,
    isCisaKev: poam.isCisaKev,
    rescanEvidenceHash: evidenceHash,
    closedBy: actor.id,
  });

  poam.status = 'CLOSED';
  poam.closedAt = new Date().toISOString();
  poam.closedBy = actor.id;
  poam.rescanEvidenceHash = evidenceHash;
  poam.closeoutNotes = String(input.notes || 'Verified remediated via clean ConMon re-scan').trim();
  poam.closeoutCertificate = cert.certificate;

  appendAudit(state, 'POAM_CLOSED', actor, {
    poamId: poam.id,
    packageId: poam.packageId,
    certKid: cert.kid,
  });
  return { poam, certificate: cert };
}

function createDeviationRequest(state, input, actor) {
  assertNotFrozen(state);
  const poam = (state.poams || []).find((p) => p.id === input.poamId);
  if (!poam) {
    const err = new Error(`POA&M ${input.poamId} not found`);
    err.status = 404;
    err.code = 'POAM_NOT_FOUND';
    throw err;
  }
  const pkg = findPackageOrThrow(state, poam.packageId, actor);
  const requestType = String(input.requestType || '').trim().toUpperCase();
  const validTypes = new Set(['FALSE_POSITIVE', 'OPERATIONAL_REQUIREMENT', 'RISK_ADJUSTMENT', 'VENDOR_DEPENDENCY']);
  if (!validTypes.has(requestType)) {
    const err = new Error('requestType must be FALSE_POSITIVE, OPERATIONAL_REQUIREMENT, RISK_ADJUSTMENT, or VENDOR_DEPENDENCY');
    err.status = 400;
    err.code = 'INVALID_DEVIATION_TYPE';
    throw err;
  }
  if (poam.isCisaKev && requestType !== 'FALSE_POSITIVE') {
    const err = new Error('CISA BOD 22-01 KEV findings cannot be risk-adjusted or deferred; only proven FALSE_POSITIVE is permitted');
    err.status = 409;
    err.code = 'KEV_DEVIATION_FORBIDDEN';
    throw err;
  }
  if (requestType === 'VENDOR_DEPENDENCY' && !input.vendorEtaDate) {
    const err = new Error('VENDOR_DEPENDENCY deviation request requires vendorEtaDate and compensatingControls');
    err.status = 400;
    err.code = 'VENDOR_ETA_REQUIRED';
    throw err;
  }
  const justification = String(input.justification || '').trim();
  const compensatingControls = String(input.compensatingControls || '').trim();
  if (!justification || !compensatingControls) {
    const err = new Error('justification and compensatingControls are required for FedRAMP Deviation Requests');
    err.status = 400;
    err.code = 'DEVIATION_FIELDS_REQUIRED';
    throw err;
  }

  const dr = {
    id: generateId('dr'),
    packageId: pkg.id,
    agencyCode: pkg.agencyCode,
    poamId: poam.id,
    requestType,
    adjustedSeverity: requestType === 'RISK_ADJUSTMENT' ? String(input.adjustedSeverity || 'LOW').toUpperCase() : null,
    vendorEtaDate: input.vendorEtaDate || null,
    justification,
    compensatingControls,
    status: 'PENDING_AO_APPROVAL',
    requestedBy: actor.id,
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  };
  if (!Array.isArray(state.deviations)) state.deviations = [];
  state.deviations.push(dr);
  appendAudit(state, 'DEVIATION_REQUEST_CREATED', actor, {
    deviationId: dr.id,
    poamId: poam.id,
    requestType,
  });
  return dr;
}

function approveDeviationRequest(state, deviationId, input, actor) {
  assertNotFrozen(state);
  const dr = (state.deviations || []).find((d) => d.id === deviationId);
  if (!dr) {
    const err = new Error(`Deviation Request ${deviationId} not found`);
    err.status = 404;
    err.code = 'DEVIATION_NOT_FOUND';
    throw err;
  }
  findPackageOrThrow(state, dr.packageId, actor);
  assertDualControl(dr.requestedBy, actor, 'Deviation Request Approval');

  const cert = issueCertificate(state, 'FRDR1', {
    deviationId: dr.id,
    packageId: dr.packageId,
    poamId: dr.poamId,
    requestType: dr.requestType,
    adjustedSeverity: dr.adjustedSeverity,
    approvedBy: actor.id,
  });

  dr.status = 'APPROVED';
  dr.approvedBy = actor.id;
  dr.approvedAt = new Date().toISOString();
  dr.approvalNotes = String(input.notes || 'Approved by Agency AO Liaison / ISSO').trim();
  dr.certificate = cert.certificate;

  appendAudit(state, 'DEVIATION_REQUEST_APPROVED', actor, {
    deviationId: dr.id,
    poamId: dr.poamId,
    certKid: cert.kid,
  });
  return { deviation: dr, certificate: cert };
}

function createSignificantChangeRequest(state, input, actor) {
  assertNotFrozen(state);
  const pkg = findPackageOrThrow(state, input.packageId, actor);
  const title = String(input.title || '').trim();
  const description = String(input.description || '').trim();
  if (!title || !description) {
    const err = new Error('title and description are required for Significant Change Requests');
    err.status = 400;
    err.code = 'INVALID_SCR_INPUT';
    throw err;
  }
  const impact = evaluateScrImpact(input);
  const scr = {
    id: generateId('scr'),
    packageId: pkg.id,
    agencyCode: pkg.agencyCode,
    title,
    description,
    ...impact,
    threePaoSiaRef: input.threePaoSiaRef ? String(input.threePaoSiaRef).trim() : null,
    status: impact.requiresAoPreApproval ? 'PENDING_AO_APPROVAL' : 'AUTO_NOTIFIED',
    proposedBy: actor.id,
    proposedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  };
  if (!Array.isArray(state.scrs)) state.scrs = [];
  state.scrs.push(scr);
  appendAudit(state, 'SCR_CREATED', actor, {
    scrId: scr.id,
    packageId: pkg.id,
    changeType: scr.changeType,
    siaRiskScore: scr.siaRiskScore,
    requiresAoPreApproval: scr.requiresAoPreApproval,
  });
  return scr;
}

function approveSignificantChangeRequest(state, scrId, input, actor) {
  assertNotFrozen(state);
  const scr = (state.scrs || []).find((s) => s.id === scrId);
  if (!scr) {
    const err = new Error(`Significant Change Request ${scrId} not found`);
    err.status = 404;
    err.code = 'SCR_NOT_FOUND';
    throw err;
  }
  findPackageOrThrow(state, scr.packageId, actor);
  assertDualControl(scr.proposedBy, actor, 'Significant Change Request Approval');

  const siaRef = String(input.threePaoSiaRef || scr.threePaoSiaRef || '').trim();
  if (scr.requires3paoSia && !siaRef) {
    const err = new Error('3PAO Security Impact Analysis reference (threePaoSiaRef) is mandatory for high-risk SCR approval');
    err.status = 409;
    err.code = 'THREE_PAO_SIA_REQUIRED';
    throw err;
  }

  const cert = issueCertificate(state, 'FRSC1', {
    scrId: scr.id,
    packageId: scr.packageId,
    changeType: scr.changeType,
    siaRiskScore: scr.siaRiskScore,
    threePaoSiaRef: siaRef || 'N/A',
    approvedBy: actor.id,
  });

  scr.threePaoSiaRef = siaRef || scr.threePaoSiaRef;
  scr.status = 'APPROVED';
  scr.approvedBy = actor.id;
  scr.approvedAt = new Date().toISOString();
  scr.approvalNotes = String(input.notes || 'Approved for deployment inside authorization boundary').trim();
  scr.certificate = cert.certificate;

  appendAudit(state, 'SCR_APPROVED', actor, {
    scrId: scr.id,
    packageId: scr.packageId,
    certKid: cert.kid,
  });
  return { scr, certificate: cert };
}

function registerCryptoModule(state, input, actor) {
  assertNotFrozen(state);
  const pkg = findPackageOrThrow(state, input.packageId, actor);
  const moduleName = String(input.moduleName || '').trim();
  const componentScope = String(input.componentScope || 'DATA_IN_TRANSIT').trim().toUpperCase();
  if (!moduleName) {
    const err = new Error('moduleName is required');
    err.status = 400;
    err.code = 'INVALID_CRYPTO_MODULE';
    throw err;
  }
  const evaluation = evaluateFipsModule(input);
  const rec = {
    id: generateId('crp'),
    packageId: pkg.id,
    agencyCode: pkg.agencyCode,
    moduleName,
    vendor: String(input.vendor || 'OpenSSL / AWS-LC').trim(),
    componentScope,
    cmvpNumber: evaluation.cmvpNumber,
    standard: evaluation.standard,
    securityLevel: evaluation.securityLevel,
    fipsModeEnforced: evaluation.fipsModeEnforced,
    algorithms: evaluation.algorithms,
    cmvpTransitionMipId: input.cmvpTransitionMipId || null,
    validUntil: input.validUntil || null,
    compliant: evaluation.compliant,
    errors: evaluation.errors,
    warnings: evaluation.warnings,
    status: evaluation.compliant ? 'PENDING_ATTESTATION' : 'NON_COMPLIANT',
    registeredBy: actor.id,
    registeredAt: new Date().toISOString(),
    attestedBy: null,
    attestedAt: null,
    certificate: null,
  };
  if (!Array.isArray(state.cryptoModules)) state.cryptoModules = [];
  state.cryptoModules.push(rec);
  appendAudit(state, 'CRYPTO_MODULE_REGISTERED', actor, {
    cryptoId: rec.id,
    packageId: pkg.id,
    cmvpNumber: rec.cmvpNumber,
    compliant: rec.compliant,
  });
  return rec;
}

function attestCryptoModule(state, cryptoId, actor) {
  assertNotFrozen(state);
  const rec = (state.cryptoModules || []).find((c) => c.id === cryptoId);
  if (!rec) {
    const err = new Error(`Crypto module ${cryptoId} not found`);
    err.status = 404;
    err.code = 'CRYPTO_MODULE_NOT_FOUND';
    throw err;
  }
  findPackageOrThrow(state, rec.packageId, actor);
  assertDualControl(rec.registeredBy, actor, 'FIPS 140-3 Module Attestation');
  if (!rec.compliant) {
    const err = new Error(`Cannot attest non-compliant cryptographic module ${rec.cmvpNumber}: ${rec.errors.map((e) => e.code).join(', ')}`);
    err.status = 409;
    err.code = 'CRYPTO_MODULE_NON_COMPLIANT';
    throw err;
  }
  const cert = issueCertificate(state, 'FRCR1', {
    cryptoId: rec.id,
    packageId: rec.packageId,
    cmvpNumber: rec.cmvpNumber,
    standard: rec.standard,
    securityLevel: rec.securityLevel,
    attestedBy: actor.id,
  });
  rec.status = 'ATTESTED';
  rec.attestedBy = actor.id;
  rec.attestedAt = new Date().toISOString();
  rec.certificate = cert.certificate;
  appendAudit(state, 'CRYPTO_MODULE_ATTESTED', actor, {
    cryptoId: rec.id,
    cmvpNumber: rec.cmvpNumber,
    certKid: cert.kid,
  });
  return { cryptoModule: rec, certificate: cert };
}

function createWaiver(state, input, actor) {
  assertNotFrozen(state);
  const pkg = findPackageOrThrow(state, input.packageId, actor);
  const ruleCode = String(input.ruleCode || '').trim().toUpperCase();
  if (!ruleCode) {
    const err = new Error('ruleCode is required');
    err.status = 400;
    err.code = 'INVALID_WAIVER_RULE';
    throw err;
  }
  if (NON_WAIVABLE_RULES.has(ruleCode)) {
    const err = new Error(`Statutory FedRAMP / FISMA rule "${ruleCode}" is strictly NON-WAIVABLE`);
    err.status = 403;
    err.code = 'NON_WAIVABLE_STATUTORY_VIOLATION';
    throw err;
  }
  const justification = String(input.justification || '').trim();
  if (!justification) {
    const err = new Error('justification is required');
    err.status = 400;
    err.code = 'WAIVER_JUSTIFICATION_REQUIRED';
    throw err;
  }
  const expiresAt = input.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
  const waiver = {
    id: generateId('wav'),
    packageId: pkg.id,
    agencyCode: pkg.agencyCode,
    ruleCode,
    justification,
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
  appendAudit(state, 'WAIVER_REQUESTED', actor, { waiverId: waiver.id, packageId: pkg.id, ruleCode });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  assertNotFrozen(state);
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver ${waiverId} not found`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  findPackageOrThrow(state, waiver.packageId, actor);
  assertDualControl(waiver.requestedBy, actor, 'Waiver Approval');

  const cert = issueCertificate(state, 'FRWA1', {
    waiverId: waiver.id,
    packageId: waiver.packageId,
    ruleCode: waiver.ruleCode,
    expiresAt: waiver.expiresAt,
    approvedBy: actor.id,
  });
  waiver.status = 'APPROVED';
  waiver.approvedBy = actor.id;
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = cert.certificate;
  appendAudit(state, 'WAIVER_APPROVED', actor, { waiverId: waiver.id, ruleCode: waiver.ruleCode, certKid: cert.kid });
  return { waiver, certificate: cert };
}

function toggleGlobalFreeze(state, active, reason, actor) {
  if (!state.governance) state.governance = {};
  state.governance.globalFreeze = {
    active: Boolean(active),
    reason: active ? String(reason || 'FedRAMP PMO / Agency AO Audit Hold').trim() : null,
    updatedAt: new Date().toISOString(),
    updatedBy: actor.id,
  };
  appendAudit(state, active ? 'GLOBAL_PMO_FREEZE_ENABLED' : 'GLOBAL_PMO_FREEZE_CLEARED', actor, {
    active: Boolean(active),
    reason: state.governance.globalFreeze.reason,
  });
  return state.governance.globalFreeze;
}

function evaluateFedRampGate(state, packageId, actor = null) {
  const pkg = findPackageOrThrow(state, packageId, actor);
  const frozen = Boolean(state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active);
  const blockers = [];
  const warnings = [];
  const activeWaivers = (state.waivers || []).filter(
    (w) => w.packageId === pkg.id && w.status === 'APPROVED' && Date.now() < Date.parse(w.expiresAt)
  );
  const hasWaiver = (code) => activeWaivers.some((w) => w.ruleCode === code);

  if (frozen) {
    blockers.push({
      code: 'GLOBAL_PMO_FREEZE_ACTIVE',
      message: `Global FedRAMP PMO / Agency AO Audit Freeze active: ${state.governance.globalFreeze.reason}`,
    });
  }

  const boundaryLint = lintPackageBoundary(pkg);
  for (const e of boundaryLint.errors) {
    blockers.push(e);
  }

  if (pkg.status !== 'AUTHORIZED') {
    blockers.push({
      code: 'ATO_NOT_ISSUED',
      message: `Package ${pkg.fedrampId} status is ${pkg.status}; active ATO certification (FRAT1) required`,
    });
  }

  const controlEval = evaluatePackageControls(pkg, (state.controlStates || {})[pkg.id] || {});
  if (controlEval.readinessBps < 9000) {
    blockers.push({
      code: 'CONTROL_READINESS_BELOW_90PCT',
      message: `NIST 800-53 Rev. 5 readiness (${controlEval.readinessPct}%) below 90.00% FedRAMP ConMon floor`,
    });
  }
  if (controlEval.coreCoverageBps < 10000 && !hasWaiver('ANNUAL_CORE_CONTROL_EXTENSION')) {
    blockers.push({
      code: 'CONMON_ANNUAL_ASSESSMENT_GAP',
      message: `Annual Core Control 3PAO assessment coverage is ${controlEval.coreCoveragePct}% (100% required)`,
    });
  }

  const scans = (state.scans || []).filter((s) => s.packageId === pkg.id);
  const scanHealth = evaluateMonthlyScanHealth(scans);
  if (!scanHealth.healthy && !hasWaiver('MONTHLY_SCAN_GRACE')) {
    blockers.push({
      code: 'CONMON_SCAN_INCOMPLETE',
      message: `Monthly ConMon scans incomplete/stale/under-covered (avg coverage ${scanHealth.averageCoveragePct}%)`,
    });
  }

  const poams = (state.poams || []).filter((p) => p.packageId === pkg.id);
  const deviations = (state.deviations || []).filter((d) => d.packageId === pkg.id);
  const nowMs = Date.now();
  let totalOpenBudgetCents = 0n;
  const overduePoams = [];

  for (const p of poams) {
    if (p.status === 'CLOSED') continue;
    totalOpenBudgetCents += BigInt(p.remediationBudgetCents || '0');
    const approvedDr = deviations.find((d) => d.poamId === p.id && d.status === 'APPROVED');
    const isOverdue = nowMs > Date.parse(p.statutoryDueDate);
    if (isOverdue && !approvedDr) {
      overduePoams.push(p);
    }
  }
  if (overduePoams.length > 0) {
    blockers.push({
      code: 'POAM_SLA_BREACHED',
      message: `${overduePoams.length} open POA&M item(s) breached statutory 14d/30d/90d/180d remediation SLA without approved Deviation Request`,
      poamIds: overduePoams.map((p) => p.id),
    });
  }

  const pendingScrs = (state.scrs || []).filter(
    (s) => s.packageId === pkg.id && s.requiresAoPreApproval && s.status !== 'APPROVED'
  );
  if (pendingScrs.length > 0) {
    blockers.push({
      code: 'SCR_APPROVAL_REQUIRED',
      message: `${pendingScrs.length} transformative Significant Change Request(s) pending Agency AO pre-approval`,
      scrIds: pendingScrs.map((s) => s.id),
    });
  }

  const cryptoModules = (state.cryptoModules || []).filter((c) => c.packageId === pkg.id);
  if (cryptoModules.length === 0) {
    blockers.push({
      code: 'FIPS_CRYPTO_INVENTORY_EMPTY',
      message: 'No FIPS 140-3 validated cryptographic modules registered for SC-13 compliance',
    });
  } else {
    const badCrypto = cryptoModules.filter((c) => !c.compliant);
    if (badCrypto.length > 0) {
      blockers.push({
        code: 'FIPS_140_NON_COMPLIANT',
        message: `${badCrypto.length} cryptographic module(s) failed FIPS 140-3 / SC-13 validation`,
        cryptoIds: badCrypto.map((c) => c.id),
      });
    }
    const unattested = cryptoModules.filter((c) => c.compliant && c.status !== 'ATTESTED');
    if (unattested.length > 0) {
      warnings.push({
        code: 'CRYPTO_ATTESTATION_PENDING',
        message: `${unattested.length} compliant FIPS module(s) awaiting Dual-Control attestation (FRCR1)`,
      });
    }
  }

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    packageId: pkg.id,
    fedrampId: pkg.fedrampId,
    name: pkg.name,
    impactLevel: pkg.impactLevel,
    agencyCode: pkg.agencyCode,
    decision,
    frozen,
    readinessBps: controlEval.readinessBps,
    readinessPct: controlEval.readinessPct,
    coreCoveragePct: controlEval.coreCoveragePct,
    ksiPassPct: controlEval.ksiPassPct,
    averageScanCoveragePct: scanHealth.averageCoveragePct,
    openPoamCount: poams.filter((p) => p.status !== 'CLOSED').length,
    overduePoamCount: overduePoams.length,
    totalOpenPoamBudgetCents: totalOpenBudgetCents.toString(),
    pendingScrCount: pendingScrs.length,
    cryptoModuleCount: cryptoModules.length,
    activeWaivers: activeWaivers.map((w) => ({ id: w.id, ruleCode: w.ruleCode, expiresAt: w.expiresAt })),
    blockers,
    warnings,
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, actor, options = {}) {
  assertNotFrozen(state);
  if (!state.governance) state.governance = {};
  const lastRunAt = state.governance.lastRadarRunAt;
  const cooldownMs = 24 * 3600 * 1000;
  if (lastRunAt && !options.force && Date.now() - Date.parse(lastRunAt) < cooldownMs) {
    const err = new Error(`Posture Radar 24-hour cooldown active (last run: ${lastRunAt})`);
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const packages = (state.packages || []).filter((p) => canAccessAgency(actor, p.agencyCode));
  const evaluations = packages.map((p) => evaluateFedRampGate(state, p.id, actor));
  const passing = evaluations.filter((e) => e.decision === 'PASS').length;
  const blocked = evaluations.filter((e) => e.decision !== 'PASS').length;

  const cert = issueCertificate(state, 'FRPR1', {
    totalPackages: evaluations.length,
    passingPackages: passing,
    blockedPackages: blocked,
    packageDigests: evaluations.map((e) => ({
      packageId: e.packageId,
      fedrampId: e.fedrampId,
      decision: e.decision,
      readinessBps: e.readinessBps,
      overduePoamCount: e.overduePoamCount,
    })),
    runBy: actor.id,
  });

  state.governance.lastRadarRunAt = new Date().toISOString();
  state.governance.lastRadarCertificate = cert.certificate;
  appendAudit(state, 'POSTURE_RADAR_EXECUTED', actor, {
    totalPackages: evaluations.length,
    passing,
    blocked,
    certKid: cert.kid,
  });
  return {
    executedAt: state.governance.lastRadarRunAt,
    totalPackages: evaluations.length,
    passing,
    blocked,
    evaluations,
    certificate: cert,
  };
}

function createPortalInvite(state, input, actor) {
  assertNotFrozen(state);
  const pkg = findPackageOrThrow(state, input.packageId, actor);
  const portalRole = String(input.portalRole || '3PAO_ASSESSOR').trim().toUpperCase();
  const validRoles = new Set(['3PAO_ASSESSOR', 'AGENCY_AO', 'FEDRAMP_PMO_REVIEWER']);
  if (!validRoles.has(portalRole)) {
    const err = new Error('portalRole must be 3PAO_ASSESSOR, AGENCY_AO, or FEDRAMP_PMO_REVIEWER');
    err.status = 400;
    err.code = 'INVALID_PORTAL_ROLE';
    throw err;
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    const err = new Error('Portal PIN must be at least 6 characters');
    err.status = 400;
    err.code = 'WEAK_PORTAL_PIN';
    throw err;
  }
  const invite = {
    id: input.id || generateId('pinv'),
    packageId: pkg.id,
    fedrampId: pkg.fedrampId,
    agencyCode: pkg.agencyCode,
    portalRole,
    recipientOrg: String(input.recipientOrg || pkg.threePaoOrgName || 'Accredited 3PAO').trim(),
    recipientEmail: String(input.recipientEmail || 'assessor@3pao.example.gov').trim(),
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    activeJtis: [],
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    packageId: pkg.id,
    portalRole,
  });
  return {
    id: invite.id,
    packageId: invite.packageId,
    fedrampId: invite.fedrampId,
    agencyCode: invite.agencyCode,
    portalRole: invite.portalRole,
    recipientOrg: invite.recipientOrg,
    recipientEmail: invite.recipientEmail,
    status: invite.status,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    const err = new Error('Portal invite not found or revoked');
    err.status = 401;
    err.code = 'PORTAL_INVITE_INVALID';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid portal PIN');
    err.status = 401;
    err.code = 'PORTAL_PIN_INVALID';
    throw err;
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    packageId: invite.packageId,
    agencyCode: invite.agencyCode,
    portalRole: invite.portalRole,
    recipientOrg: invite.recipientOrg,
  });
  if (!Array.isArray(invite.activeJtis)) invite.activeJtis = [];
  invite.activeJtis.push(issued.jti);
  appendAudit(state, 'PORTAL_SESSION_ISSUED', { id: invite.recipientEmail, role: invite.portalRole, agencyScope: invite.agencyCode }, {
    inviteId: invite.id,
    packageId: invite.packageId,
    jti: issued.jti,
  });
  return {
    token: issued.token,
    jti: issued.jti,
    packageId: invite.packageId,
    portalRole: invite.portalRole,
    recipientOrg: invite.recipientOrg,
  };
}

function revokePortalInvite(state, inviteId, actor) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) {
    const err = new Error(`Portal invite ${inviteId} not found`);
    err.status = 404;
    err.code = 'PORTAL_INVITE_NOT_FOUND';
    throw err;
  }
  findPackageOrThrow(state, invite.packageId, actor);
  invite.status = 'REVOKED';
  invite.revokedAt = new Date().toISOString();
  invite.revokedBy = actor.id;
  if (!state.security) state.security = {};
  if (!Array.isArray(state.security.revokedPortalJtis)) state.security.revokedPortalJtis = [];
  for (const jti of invite.activeJtis || []) {
    if (!state.security.revokedPortalJtis.includes(jti)) {
      state.security.revokedPortalJtis.push(jti);
    }
  }
  appendAudit(state, 'PORTAL_INVITE_REVOKED', actor, {
    inviteId: invite.id,
    revokedJtis: (invite.activeJtis || []).length,
  });
  return { id: invite.id, status: invite.status, revokedJtis: (invite.activeJtis || []).length };
}

function getScopedPortalSummary(state, portalPayload) {
  const pkg = findPackageOrThrow(state, portalPayload.packageId);
  const gate = evaluateFedRampGate(state, pkg.id);
  const controlEval = evaluatePackageControls(pkg, (state.controlStates || {})[pkg.id] || {});
  const poams = (state.poams || [])
    .filter((p) => p.packageId === pkg.id)
    .map((p) => ({
      id: p.id,
      controlId: p.controlId,
      cveId: p.cveId,
      title: p.title,
      severity: p.severity,
      isCisaKev: p.isCisaKev,
      statutoryDueDate: p.statutoryDueDate,
      status: p.status,
    }));
  const scrs = (state.scrs || [])
    .filter((s) => s.packageId === pkg.id)
    .map((s) => ({
      id: s.id,
      title: s.title,
      changeType: s.changeType,
      siaRiskScore: s.siaRiskScore,
      status: s.status,
      threePaoSiaRef: s.threePaoSiaRef,
    }));
  const cryptoModules = (state.cryptoModules || [])
    .filter((c) => c.packageId === pkg.id)
    .map((c) => ({
      id: c.id,
      moduleName: c.moduleName,
      cmvpNumber: c.cmvpNumber,
      standard: c.standard,
      securityLevel: c.securityLevel,
      compliant: c.compliant,
      status: c.status,
    }));
  const rfis = (state.portalRfis || []).filter((r) => r.packageId === pkg.id);

  // Zero-Leakage: never returns internal API keys, vault KEKs/ciphertexts, other packages, or internal waivers
  return {
    portalRole: portalPayload.portalRole,
    recipientOrg: portalPayload.recipientOrg,
    package: {
      id: pkg.id,
      fedrampId: pkg.fedrampId,
      name: pkg.name,
      csoOrgName: pkg.csoOrgName,
      sponsoringAgency: pkg.sponsoringAgency,
      impactLevel: pkg.impactLevel,
      fips199: pkg.fips199,
      regions: pkg.regions,
      threePaoOrgName: pkg.threePaoOrgName,
      threePaoAccreditation: pkg.threePaoAccreditation,
      fedramp20xEnabled: pkg.fedramp20xEnabled,
      status: pkg.status,
      conmonVersion: pkg.conmonVersion,
      atoIssuedAt: pkg.atoIssuedAt,
    },
    gate: {
      decision: gate.decision,
      readinessPct: gate.readinessPct,
      coreCoveragePct: gate.coreCoveragePct,
      ksiPassPct: gate.ksiPassPct,
      averageScanCoveragePct: gate.averageScanCoveragePct,
      openPoamCount: gate.openPoamCount,
      overduePoamCount: gate.overduePoamCount,
      blockers: gate.blockers,
    },
    familyBreakdown: controlEval.familyBreakdown,
    poams,
    scrs,
    cryptoModules,
    rfis,
  };
}

function submitPortalRfi(state, portalPayload, input) {
  const pkg = findPackageOrThrow(state, portalPayload.packageId);
  const subject = String(input.subject || '').trim();
  const question = String(input.question || '').trim();
  if (!subject || !question) {
    const err = new Error('subject and question are required');
    err.status = 400;
    err.code = 'INVALID_RFI_INPUT';
    throw err;
  }
  const rfi = {
    id: generateId('rfi'),
    packageId: pkg.id,
    agencyCode: pkg.agencyCode,
    inviteId: portalPayload.inviteId,
    portalRole: portalPayload.portalRole,
    recipientOrg: portalPayload.recipientOrg,
    controlId: input.controlId ? String(input.controlId).trim().toUpperCase() : null,
    subject,
    question,
    status: 'OPEN',
    submittedAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalRfis)) state.portalRfis = [];
  state.portalRfis.push(rfi);
  appendAudit(state, 'PORTAL_RFI_SUBMITTED', { id: portalPayload.recipientOrg, role: portalPayload.portalRole, agencyScope: pkg.agencyCode }, {
    rfiId: rfi.id,
    packageId: pkg.id,
    controlId: rfi.controlId,
  });
  return rfi;
}

function computeOverview(state, actor) {
  const packages = (state.packages || []).filter((p) => canAccessAgency(actor, p.agencyCode));
  const gates = packages.map((p) => evaluateFedRampGate(state, p.id, actor));
  const poams = (state.poams || []).filter((p) => canAccessAgency(actor, p.agencyCode));
  const scrs = (state.scrs || []).filter((s) => canAccessAgency(actor, s.agencyCode));
  const cryptos = (state.cryptoModules || []).filter((c) => canAccessAgency(actor, c.agencyCode));
  const deviations = (state.deviations || []).filter((d) => canAccessAgency(actor, d.agencyCode));

  let totalBudgetCents = 0n;
  for (const p of poams) {
    if (p.status !== 'CLOSED') totalBudgetCents += BigInt(p.remediationBudgetCents || '0');
  }

  return {
    product: 'FedRAMPForge',
    version: '1.0.0',
    actor: { id: actor.id, role: actor.role, agencyScope: actor.agencyScope },
    globalFreeze: (state.governance && state.governance.globalFreeze) || { active: false, reason: null },
    lastRadarRunAt: (state.governance && state.governance.lastRadarRunAt) || null,
    metrics: {
      totalPackages: packages.length,
      authorizedPackages: packages.filter((p) => p.status === 'AUTHORIZED').length,
      passingGates: gates.filter((g) => g.decision === 'PASS').length,
      blockedGates: gates.filter((g) => g.decision !== 'PASS').length,
      openPoams: poams.filter((p) => p.status !== 'CLOSED').length,
      overduePoams: gates.reduce((acc, g) => acc + g.overduePoamCount, 0),
      pendingDeviations: deviations.filter((d) => d.status !== 'APPROVED').length,
      pendingScrs: scrs.filter((s) => s.requiresAoPreApproval && s.status !== 'APPROVED').length,
      nonCompliantCrypto: cryptos.filter((c) => !c.compliant).length,
      totalOpenPoamBudgetCents: totalBudgetCents.toString(),
      vaultDocuments: ((state.vault && state.vault.documents) || []).filter((d) => canAccessAgency(actor, d.agencyCode)).length,
      auditEvents: (state.auditLog || []).length,
    },
    packages: gates,
  };
}

module.exports = {
  assertNotFrozen,
  findPackageOrThrow,
  registerPackage,
  updateControlState,
  certifyPackageAto,
  recordMonthlyScan,
  attestMonthlyConMonPack,
  createPoamItem,
  closePoamItem,
  createDeviationRequest,
  approveDeviationRequest,
  createSignificantChangeRequest,
  approveSignificantChangeRequest,
  registerCryptoModule,
  attestCryptoModule,
  createWaiver,
  approveWaiver,
  toggleGlobalFreeze,
  evaluateFedRampGate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalInvite,
  getScopedPortalSummary,
  submitPortalRfi,
  computeOverview,
};
