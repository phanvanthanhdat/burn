'use strict';

const {
  PORT_CONTROLS_TEMPLATE,
  NON_WAIVABLE_CONTROLS,
  PORT_REGIONS,
  validateUnLocode,
  validateMtsaFacilityId,
  classifyPortTerminalScope,
  evaluateOtAsset,
  evaluateComplianceAudit,
  evaluateChangePatch,
  computeIncidentClocks,
  formatUsdCents,
} = require('./portsec-engine');
const { randomId } = require('./security');

function createTerminalWithControls(state, input, actor) {
  const loc = validateUnLocode(input.unLocode);
  if (!loc.valid) {
    const err = new Error(`Invalid UN/LOCODE: ${loc.reason}`);
    err.status = 400;
    err.code = 'INVALID_UN_LOCODE';
    throw err;
  }
  const fac = validateMtsaFacilityId(input.mtsaFacilityId);
  if (!fac.valid) {
    const err = new Error(`Invalid MTSA/GISIS Facility ID: ${fac.reason}`);
    err.status = 400;
    err.code = 'INVALID_FACILITY_ID';
    throw err;
  }

  const portRegion = String(input.portRegion || loc.defaultRegion || 'USCG_MTSA_PACIFIC').toUpperCase();
  if (!PORT_REGIONS.has(portRegion)) {
    const err = new Error(`Unsupported portRegion "${portRegion}"`);
    err.status = 400;
    err.code = 'INVALID_PORT_REGION';
    throw err;
  }

  const scope = classifyPortTerminalScope({
    annualTeu: input.annualTeu,
    stsCraneCount: input.stsCraneCount,
    handlesHazmatLng: input.handlesHazmatLng,
    portRegion,
    dailyBerthLossUsd: input.dailyBerthLossUsd,
    projectedOutageDays: input.projectedOutageDays,
    statutoryPenaltyDays: input.statutoryPenaltyDays,
  });

  const terminalId = input.id || randomId('term');
  const now = new Date().toISOString();
  const terminal = {
    id: terminalId,
    name: String(input.name || `${loc.normalized} Container Terminal`).trim(),
    operatorName: String(input.operatorName || 'Maritime Terminal Operator').trim(),
    unLocode: loc.normalized,
    country: loc.country,
    authority: loc.authority,
    mtsaFacilityId: fac.normalized,
    facilityScheme: fac.scheme,
    portRegion,
    cysoName: String(input.cysoName || 'Designated Facility CySO').trim(),
    annualTeu: Math.max(0, Number(input.annualTeu || 0)),
    stsCraneCount: Math.max(0, Number(input.stsCraneCount || 0)),
    handlesHazmatLng: Boolean(input.handlesHazmatLng),
    dailyBerthLossUsd: Math.max(10000, Number(input.dailyBerthLossUsd || 500000)),
    tier: scope.tier,
    requiredRegimes: scope.requiredRegimes,
    marsecLevel: String(input.marsecLevel || 'MARSEC_1').toUpperCase(),
    financialExposure: scope.financialExposure,
    certificationStatus: 'UNCERTIFIED',
    certificateToken: null,
    certifiedAt: null,
    certifiedBy: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.terminals)) state.terminals = [];
  state.terminals.push(terminal);

  if (!Array.isArray(state.controls)) state.controls = [];
  for (const tpl of PORT_CONTROLS_TEMPLATE) {
    state.controls.push({
      id: `${terminalId}_${tpl.code}`,
      terminalId,
      code: tpl.code,
      pillar: tpl.pillar,
      title: tpl.title,
      regulation: tpl.regulation,
      nonWaivable: tpl.nonWaivable,
      status: input.initialControlsPassed ? 'PASSED' : 'OPEN',
      evidenceNote: input.initialControlsPassed ? 'Verified during baseline MTSA/NIS2 onboarding' : '',
      updatedBy: actor ? actor.id : 'system',
      updatedAt: now,
    });
  }

  return terminal;
}

function getActiveWaiverForControl(state, terminalId, controlCode) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.terminalId === terminalId &&
      w.controlCode === controlCode &&
      w.status === 'APPROVED' &&
      new Date(w.expiresAt).getTime() > now
  );
}

function isRegionFrozen(state, portRegion) {
  const freezes = state.freezes || {};
  if (freezes.ALL && freezes.ALL.active) return freezes.ALL;
  const key = String(portRegion || '').toUpperCase();
  if (freezes[key] && freezes[key].active) return freezes[key];
  return null;
}

function evaluateTerminalGate(state, terminalId) {
  const terminal = (state.terminals || []).find((t) => t.id === terminalId);
  if (!terminal) {
    const err = new Error(`Port terminal "${terminalId}" not found`);
    err.status = 404;
    err.code = 'TERMINAL_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const freeze = isRegionFrozen(state, terminal.portRegion);
  if (freeze) {
    blockers.push({
      code: 'COTP_REGIONAL_FREEZE',
      severity: 'CRITICAL',
      message: `Port operations gate frozen (${freeze.scope}): ${freeze.reason}`,
    });
  }

  const controls = (state.controls || []).filter((c) => c.terminalId === terminalId);
  let controlsPassed = 0;
  for (const ctrl of controls) {
    if (ctrl.status === 'PASSED') {
      controlsPassed += 1;
      continue;
    }
    const waiver = !NON_WAIVABLE_CONTROLS.has(ctrl.code)
      ? getActiveWaiverForControl(state, terminalId, ctrl.code)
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

  const assets = (state.otAssets || []).filter((a) => a.terminalId === terminalId);
  if (assets.length === 0) {
    blockers.push({
      code: 'NO_OT_ASSETS_REGISTERED',
      severity: 'HIGH',
      message: 'At least one cleared STS crane / TOS OT asset is required under 33 CFR §101.650',
    });
  }
  for (const asset of assets) {
    const ev = evaluateOtAsset(asset);
    if (!ev.compliant) {
      for (const issue of ev.issues) {
        blockers.push({
          code: issue.code,
          severity: 'CRITICAL',
          message: `Asset "${asset.name}": ${issue.message}`,
        });
      }
    }
    if (asset.approvalStatus !== 'APPROVED') {
      blockers.push({
        code: 'OT_ASSET_UNAPPROVED',
        severity: 'HIGH',
        message: `Asset "${asset.name}" is ${asset.approvalStatus} (dual-control CySO approval required)`,
      });
    }
  }

  const audits = (state.complianceAudits || []).filter((a) => a.terminalId === terminalId);
  const approvedAudits = audits.filter((a) => a.approvalStatus === 'APPROVED');
  if (approvedAudits.length === 0) {
    blockers.push({
      code: 'NO_APPROVED_MTSA_AUDIT',
      severity: 'HIGH',
      message: 'No dual-control approved MTSA 33 CFR §101.650 assessment & cyber drill record on file',
    });
  } else {
    const latest = approvedAudits[0];
    const ev = evaluateComplianceAudit(latest);
    if (!ev.compliant) {
      for (const issue of ev.issues) {
        blockers.push({ code: issue.code, severity: 'HIGH', message: issue.message });
      }
    }
  }

  const changes = (state.changePatchItems || []).filter((c) => c.terminalId === terminalId);
  for (const ch of changes) {
    if (ch.approvalStatus !== 'APPROVED') {
      blockers.push({
        code: 'CHANGE_PATCH_PENDING',
        severity: 'MEDIUM',
        message: `Change/KEV item "${ch.title}" is ${ch.approvalStatus}`,
      });
    } else {
      const ev = evaluateChangePatch(ch);
      if (!ev.compliant) {
        for (const issue of ev.issues) {
          blockers.push({ code: issue.code, severity: 'HIGH', message: issue.message });
        }
      }
    }
  }

  const incidents = (state.incidents || []).filter((i) => i.terminalId === terminalId);
  for (const inc of incidents) {
    const clocks = computeIncidentClocks(inc);
    if (inc.status !== 'CLOSED' && (inc.severity === 'CRITICAL' || inc.severity === 'HIGH' || !inc.berthOperationsSafe)) {
      blockers.push({
        code: 'ACTIVE_PORT_CYBER_INCIDENT',
        severity: 'CRITICAL',
        message: `Active ${inc.severity} cyber incident "${inc.title}" (NRC: ${clocks.nrcStatus}, 24h CISA/NIS2: ${clocks.cisaNis24hStatus})`,
      });
    }
    if (inc.status !== 'CLOSED' && clocks.anyOverdue) {
      blockers.push({
        code: 'STATUTORY_REPORTING_OVERDUE',
        severity: 'CRITICAL',
        message: `Incident "${inc.title}" has breached statutory NRC/CISA/NIS2 notification deadline`,
      });
    }
  }

  const vendors = (state.craneVendors || []).filter(
    (v) => v.terminalId === terminalId || v.terminalId === 'TERMINAL_ALL'
  );
  for (const v of vendors) {
    if (v.approvalStatus !== 'APPROVED') {
      blockers.push({
        code: 'CRANE_VENDOR_UNAPPROVED',
        severity: 'HIGH',
        message: `Crane/TOS vendor "${v.vendorName}" submission is ${v.approvalStatus} (CySO approval required)`,
      });
    }
    if (v.restrictedOemFlag && !v.marsec1054Mitigated) {
      blockers.push({
        code: 'RESTRICTED_CRANE_OEM_UNMITIGATED',
        severity: 'CRITICAL',
        message: `Restricted Crane OEM "${v.vendorName}" lacks verified MARSEC Directive 105-4 telemetry isolation`,
      });
    }
  }

  let decision = 'PASS';
  if (freeze) {
    decision = 'FROZEN';
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
  }

  return {
    terminalId: terminal.id,
    terminalName: terminal.name,
    unLocode: terminal.unLocode,
    mtsaFacilityId: terminal.mtsaFacilityId,
    portRegion: terminal.portRegion,
    tier: terminal.tier,
    decision,
    frozen: Boolean(freeze),
    controlsPassed,
    controlsTotal: controls.length,
    assetsCount: assets.length,
    approvedAuditsCount: approvedAudits.length,
    openIncidentsCount: incidents.filter((i) => i.status !== 'CLOSED').length,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function buildFleetOverview(state, actor) {
  const scope = actor && actor.regionScope ? String(actor.regionScope).toUpperCase() : 'ALL';
  const terminals = (state.terminals || []).filter(
    (t) => scope === 'ALL' || String(t.portRegion).toUpperCase() === scope
  );

  let passed = 0;
  let blocked = 0;
  let frozen = 0;
  let totalExposureCents = 0n;

  const terminalSummaries = terminals.map((t) => {
    const gate = evaluateTerminalGate(state, t.id);
    if (gate.decision === 'PASS') passed += 1;
    else if (gate.decision === 'FROZEN') frozen += 1;
    else blocked += 1;
    totalExposureCents += BigInt((t.financialExposure && t.financialExposure.totalExposureUsdCents) || '0');
    return {
      ...t,
      gate,
    };
  });

  const terminalIds = new Set(terminals.map((t) => t.id));
  const otAssets = (state.otAssets || []).filter((a) => terminalIds.has(a.terminalId));
  const openIncidents = (state.incidents || []).filter(
    (i) => terminalIds.has(i.terminalId) && i.status !== 'CLOSED'
  );

  return {
    product: 'PortSecForge',
    regionScope: scope,
    totalTerminals: terminals.length,
    terminalsPassed: passed,
    terminalsBlocked: blocked,
    terminalsFrozen: frozen,
    totalOtAssets: otAssets.length,
    restrictedOemCranesCount: otAssets.filter((a) => a.restrictedOemCrane).length,
    openIncidentsCount: openIncidents.length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    activeFreezes: Object.values(state.freezes || {}).filter((f) => f && f.active),
    lastRadar: (state.radarRuns || [])[0] || null,
    terminals: terminalSummaries,
  };
}

module.exports = {
  createTerminalWithControls,
  getActiveWaiverForControl,
  isRegionFrozen,
  evaluateTerminalGate,
  buildFleetOverview,
};
