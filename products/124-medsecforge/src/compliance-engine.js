'use strict';

const {
  MEDSEC_CONTROLS_TEMPLATE,
  NON_WAIVABLE_CONTROLS,
  CARE_DOMAINS,
  validateFdaSubmissionId,
  validateUdiDi,
  validateMds2DocId,
  classifyDeviceLineScope,
  evaluateIomtNode,
  evaluateSbomEstarPackage,
  evaluateKevPatchAdvisory,
  computeMedWatchClocks,
  formatUsdCents,
} = require('./medsec-engine');
const { randomId } = require('./security');

function createDeviceLineWithControls(state, input, actor) {
  const fda = validateFdaSubmissionId(input.fdaSubmissionId);
  if (!fda.valid) {
    const err = new Error(`Invalid FDA Submission ID: ${fda.reason}`);
    err.status = 400;
    err.code = 'INVALID_FDA_SUBMISSION_ID';
    throw err;
  }
  const udi = validateUdiDi(input.udiDi);
  if (!udi.valid) {
    const err = new Error(`Invalid UDI-DI Identifier: ${udi.reason}`);
    err.status = 400;
    err.code = 'INVALID_UDI_DI';
    throw err;
  }
  const mds2 = validateMds2DocId(input.mds2DocId);
  if (!mds2.valid) {
    const err = new Error(`Invalid MDS2 Document ID: ${mds2.reason}`);
    err.status = 400;
    err.code = 'INVALID_MDS2_DOC_ID';
    throw err;
  }
  const careDomain = String(input.careDomain || 'ICU_INFUSION_THERAPY').toUpperCase();
  if (!CARE_DOMAINS.has(careDomain)) {
    const err = new Error(`Unsupported careDomain "${careDomain}"`);
    err.status = 400;
    err.code = 'INVALID_CARE_DOMAIN';
    throw err;
  }

  const scope = classifyDeviceLineScope({
    fdaSubmissionId: fda.normalized,
    fdaDeviceClass: input.fdaDeviceClass || fda.fdaClassDefault,
    lifeSustaining: input.lifeSustaining,
    deployedHospitalUnits: input.deployedHospitalUnits,
    estimatedDowntimeHours: input.estimatedDowntimeHours,
  });

  const deviceLineId = input.id || randomId('dev');
  const now = new Date().toISOString();
  const deviceLine = {
    id: deviceLineId,
    name: String(input.name || `${fda.normalized} Connected Medical Device`).trim(),
    manufacturerName: String(input.manufacturerName || 'Connected MedTech Systems Inc.').trim(),
    fdaSubmissionId: fda.normalized,
    fdaPathway: fda.pathway,
    fdaDeviceClass: scope.fdaDeviceClass,
    udiDi: udi.normalized,
    udiAgency: udi.agency,
    mds2DocId: mds2.normalized,
    careDomain,
    psirtLeadName: String(input.psirtLeadName || 'Product Security Officer').trim(),
    deployedHospitalUnits: Math.max(1, Number(input.deployedHospitalUnits || 250)),
    tier: scope.tier,
    isLifeSustaining: scope.isLifeSustaining,
    requiredRegimes: scope.requiredRegimes,
    financialExposure: scope.financialExposure,
    certificationStatus: 'UNCERTIFIED',
    certificateToken: null,
    certifiedAt: null,
    certifiedBy: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.deviceLines)) state.deviceLines = [];
  state.deviceLines.push(deviceLine);

  if (!Array.isArray(state.controls)) state.controls = [];
  for (const tpl of MEDSEC_CONTROLS_TEMPLATE) {
    state.controls.push({
      id: `${deviceLineId}_${tpl.code}`,
      deviceLineId,
      code: tpl.code,
      pillar: tpl.pillar,
      title: tpl.title,
      regulation: tpl.regulation,
      nonWaivable: tpl.nonWaivable,
      status: input.initialControlsPassed ? 'PASSED' : 'OPEN',
      evidenceNote: input.initialControlsPassed ? 'Verified during FDA §524B / SPDF baseline onboarding' : '',
      updatedBy: actor ? actor.id : 'system',
      updatedAt: now,
    });
  }

  return deviceLine;
}

function getActiveWaiverForControl(state, deviceLineId, controlCode) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.deviceLineId === deviceLineId &&
      w.controlCode === controlCode &&
      w.status === 'APPROVED' &&
      new Date(w.expiresAt).getTime() > now
  );
}

function isCareDomainFrozen(state, careDomain) {
  const freezes = state.freezes || {};
  if (freezes.ALL && freezes.ALL.active) return freezes.ALL;
  const key = String(careDomain || '').toUpperCase();
  if (freezes[key] && freezes[key].active) return freezes[key];
  return null;
}

function evaluateDeviceLineGate(state, deviceLineId) {
  const deviceLine = (state.deviceLines || []).find((d) => d.id === deviceLineId);
  if (!deviceLine) {
    const err = new Error(`Medical device line "${deviceLineId}" not found`);
    err.status = 404;
    err.code = 'DEVICE_LINE_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const freeze = isCareDomainFrozen(state, deviceLine.careDomain);
  if (freeze) {
    blockers.push({
      code: 'CLINICAL_DEPLOYMENT_FREEZE',
      severity: 'CRITICAL',
      message: `Medical device clinical deployment gate frozen (${freeze.scope}): ${freeze.reason}`,
    });
  }

  const controls = (state.controls || []).filter((c) => c.deviceLineId === deviceLineId);
  let controlsPassed = 0;
  for (const ctrl of controls) {
    if (ctrl.status === 'PASSED') {
      controlsPassed += 1;
      continue;
    }
    const waiver = !NON_WAIVABLE_CONTROLS.has(ctrl.code)
      ? getActiveWaiverForControl(state, deviceLineId, ctrl.code)
      : null;
    if (waiver) {
      controlsPassed += 1;
      continue;
    }
    blockers.push({
      code: `CONTROL_OPEN_${ctrl.code}`,
      severity: ctrl.nonWaivable ? 'CRITICAL' : 'HIGH',
      message: `Mandatory control ${ctrl.code} (${ctrl.title}) is ${ctrl.status}`,
    });
  }

  const nodes = (state.iomtNodes || []).filter((n) => n.deviceLineId === deviceLineId);
  if (nodes.length === 0) {
    blockers.push({
      code: 'NO_CLEARED_IOMT_NODES',
      severity: 'HIGH',
      message: 'At least one segmented, secure-boot verified Hospital IoMT node profile is required',
    });
  }
  for (const node of nodes) {
    const ev = evaluateIomtNode(node);
    if (!ev.compliant) {
      for (const issue of ev.issues) {
        blockers.push({ code: issue.code, severity: 'CRITICAL', message: `IoMT Node "${node.name}": ${issue.message}` });
      }
    }
    if (node.approvalStatus !== 'APPROVED') {
      blockers.push({
        code: 'IOMT_NODE_UNAPPROVED',
        severity: 'HIGH',
        message: `IoMT Node "${node.name}" is ${node.approvalStatus} (PSIRT / Hospital CISO dual-control required)`,
      });
    }
  }

  const sboms = (state.sbomPackages || []).filter((s) => s.deviceLineId === deviceLineId);
  const approvedSboms = sboms.filter((s) => s.approvalStatus === 'APPROVED');
  if (approvedSboms.length === 0) {
    blockers.push({
      code: 'NO_APPROVED_ESTAR_SBOM',
      severity: 'CRITICAL',
      message: 'No dual-control approved FDA §524B eSTAR SBOM & MDS2 package on file',
    });
  } else {
    const ev = evaluateSbomEstarPackage(approvedSboms[0]);
    if (!ev.compliant) {
      for (const issue of ev.issues) blockers.push({ code: issue.code, severity: 'CRITICAL', message: issue.message });
    }
  }

  const patches = (state.kevPatches || []).filter((p) => p.deviceLineId === deviceLineId);
  for (const p of patches) {
    if (p.approvalStatus !== 'APPROVED') {
      blockers.push({
        code: 'KEV_PATCH_PENDING',
        severity: p.cisaKevListed ? 'CRITICAL' : 'HIGH',
        message: `Postmarket TPLC advisory "${p.cveId}" is ${p.approvalStatus}`,
      });
    } else {
      const ev = evaluateKevPatchAdvisory(p);
      if (!ev.compliant) {
        for (const issue of ev.issues) blockers.push({ code: issue.code, severity: 'CRITICAL', message: issue.message });
      }
    }
  }

  const incidents = (state.incidents || []).filter((i) => i.deviceLineId === deviceLineId);
  for (const inc of incidents) {
    const clocks = computeMedWatchClocks(inc);
    if (inc.status !== 'CLOSED' && (inc.severity === 'CRITICAL' || inc.severity === 'HIGH' || !inc.clinicalContainmentVerified)) {
      blockers.push({
        code: 'ACTIVE_CLINICAL_CYBER_INCIDENT',
        severity: 'CRITICAL',
        message: `Active ${inc.severity} clinical cyber incident "${inc.title}" (24h H-ISAC: ${clocks.hisac24hStatus})`,
      });
    }
    if (inc.status !== 'CLOSED' && clocks.anyOverdue) {
      blockers.push({
        code: 'MEDWATCH_HISAC_DEADLINE_OVERDUE',
        severity: 'CRITICAL',
        message: `Clinical cyber incident "${inc.title}" breached statutory H-ISAC / FDA 21 CFR 803 reporting deadline`,
      });
    }
  }

  const vendors = (state.soupVendors || []).filter(
    (v) => v.deviceLineId === deviceLineId || v.deviceLineId === 'DEVICE_ALL'
  );
  for (const v of vendors) {
    if (v.approvalStatus !== 'APPROVED') {
      blockers.push({
        code: 'SOUP_VENDOR_UNAPPROVED',
        severity: 'HIGH',
        message: `SOUP / component vendor "${v.vendorName}" is ${v.approvalStatus} (PSIRT dual-control required)`,
      });
    }
    if (!v.sbomFlowDownVerified) {
      blockers.push({
        code: 'SOUP_SBOM_FLOWDOWN_MISSING',
        severity: 'CRITICAL',
        message: `SOUP / component vendor "${v.vendorName}" lacks verified CycloneDX/SPDX SBOM & CVD flow-down`,
      });
    }
  }

  let decision = 'PASS';
  if (freeze) decision = 'FROZEN';
  else if (blockers.length > 0) decision = 'BLOCKED';

  return {
    deviceLineId: deviceLine.id,
    deviceLineName: deviceLine.name,
    fdaSubmissionId: deviceLine.fdaSubmissionId,
    fdaDeviceClass: deviceLine.fdaDeviceClass,
    udiDi: deviceLine.udiDi,
    mds2DocId: deviceLine.mds2DocId,
    careDomain: deviceLine.careDomain,
    tier: deviceLine.tier,
    decision,
    frozen: Boolean(freeze),
    controlsPassed,
    controlsTotal: controls.length,
    iomtNodesCount: nodes.length,
    approvedSbomsCount: approvedSboms.length,
    openIncidentsCount: incidents.filter((i) => i.status !== 'CLOSED').length,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function buildMedSecOverview(state, actor) {
  const scope = actor && actor.careDomain ? String(actor.careDomain).toUpperCase() : 'ALL';
  const deviceLines = (state.deviceLines || []).filter(
    (d) => scope === 'ALL' || String(d.careDomain).toUpperCase() === scope
  );

  let passed = 0;
  let blocked = 0;
  let frozen = 0;
  let totalExposureCents = 0n;

  const deviceLineSummaries = deviceLines.map((d) => {
    const gate = evaluateDeviceLineGate(state, d.id);
    if (gate.decision === 'PASS') passed += 1;
    else if (gate.decision === 'FROZEN') frozen += 1;
    else blocked += 1;
    totalExposureCents += BigInt((d.financialExposure && d.financialExposure.totalExposureUsdCents) || '0');
    return { ...d, gate };
  });

  const deviceLineIds = new Set(deviceLines.map((d) => d.id));
  const iomtNodes = (state.iomtNodes || []).filter((n) => deviceLineIds.has(n.deviceLineId));
  const openIncidents = (state.incidents || []).filter(
    (i) => deviceLineIds.has(i.deviceLineId) && i.status !== 'CLOSED'
  );

  return {
    product: 'MedSecForge',
    careDomain: scope,
    totalDeviceLines: deviceLines.length,
    deviceLinesPassed: passed,
    deviceLinesBlocked: blocked,
    deviceLinesFrozen: frozen,
    totalIomtNodes: iomtNodes.length,
    openIncidentsCount: openIncidents.length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    activeFreezes: Object.values(state.freezes || {}).filter((f) => f && f.active),
    lastRadar: (state.radarRuns || [])[0] || null,
    deviceLines: deviceLineSummaries,
  };
}

module.exports = {
  createDeviceLineWithControls,
  getActiveWaiverForControl,
  isCareDomainFrozen,
  evaluateDeviceLineGate,
  buildMedSecOverview,
};
