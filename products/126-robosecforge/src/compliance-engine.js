'use strict';

const {
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CODES,
  evaluateSafetyAssetCompliance,
  evaluateRoboAuditCompliance,
  evaluateFirmwareReleaseCompliance,
  evaluateRoboIncidentDeadlines,
  computeRoboExposure,
  formatCentsUsd,
} = require('./robosec-engine');

function getActiveWaiverForControl(state, cellId, controlCode) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.cellId === cellId &&
      w.controlCode === controlCode &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > now)
  );
}

function evaluateCellGate(state, cellId) {
  const cell = (state.cells || []).find((c) => c.id === cellId);
  if (!cell) {
    const err = new Error(`Robot cell / AMR fleet "${cellId}" not found`);
    err.status = 404;
    err.code = 'CELL_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  if (state.governance && state.governance.globalFreeze) {
    blockers.push({
      code: 'GLOBAL_PLANT_SAFETY_FREEZE',
      severity: 'CRITICAL',
      message: `Global Robotics / AMR Commissioning Freeze active: ${state.governance.freezeReason || 'MSA / EHS safety hold'}`,
    });
  }

  if (cell.status !== 'CERTIFIED') {
    blockers.push({
      code: 'CELL_CE_DOC_NOT_CERTIFIED',
      severity: 'CRITICAL',
      message: `Robot cell "${cell.name}" status is ${cell.status}; Robotics Safety Director Ed25519 RBCE1 CE-DoC certification required`,
    });
  }

  // Mandatory 12 EU 2023/1230 & ISO 10218-1/2:2025 Controls
  const controls = (state.controls || []).filter((c) => c.cellId === cellId);
  const controlMap = new Map(controls.map((c) => [c.code, c]));
  let controlsPassed = 0;

  for (const def of MANDATORY_CONTROLS) {
    const rec = controlMap.get(def.code);
    const activeWaiver = !NON_WAIVABLE_CODES.has(def.code)
      ? getActiveWaiverForControl(state, cellId, def.code)
      : null;

    if (rec && rec.status === 'IMPLEMENTED') {
      controlsPassed += 1;
    } else if (activeWaiver) {
      controlsPassed += 1;
      warnings.push({
        code: `WAIVER_ACTIVE_${def.code}`,
        message: `Control ${def.code} covered by approved compensating waiver ${activeWaiver.id} until ${activeWaiver.expiresAt}`,
      });
    } else {
      blockers.push({
        code: `CONTROL_GAP_${def.code}`,
        severity: def.nonWaivable ? 'CRITICAL' : 'HIGH',
        message: `Mandatory control ${def.code} (${def.title}) is ${rec ? rec.status : 'MISSING'}`,
      });
    }
  }

  // Safety-PLC & Robot/AMR Controller Assets
  const assets = (state.safetyAssets || []).filter((a) => a.cellId === cellId);
  if (assets.length === 0) {
    blockers.push({
      code: 'NO_SAFETY_PLC_ASSETS_REGISTERED',
      severity: 'HIGH',
      message: 'At least one Safety-PLC / STO-SLS controller asset must be registered and approved (RBPL1)',
    });
  }
  for (const asset of assets) {
    const evalRes = evaluateSafetyAssetCompliance(asset, cell);
    if (asset.status !== 'APPROVED') {
      blockers.push({
        code: 'SAFETY_PLC_UNAPPROVED',
        severity: 'HIGH',
        resourceId: asset.id,
        message: `Safety-PLC "${asset.safetyPlcId}" is ${asset.status}; dual-control RBPL1 approval required`,
      });
    } else if (!evalRes.compliant) {
      blockers.push({
        code: 'SAFETY_PLC_NON_COMPLIANT',
        severity: 'CRITICAL',
        resourceId: asset.id,
        message: `Safety-PLC "${asset.safetyPlcId}" failed compliance: ${evalRes.reasons.join('; ')}`,
      });
    }
  }

  // ISO 10218 / Notified-Body Validation & Pentest Audits
  const audits = (state.audits || []).filter((a) => a.cellId === cellId);
  const approvedAudits = audits.filter((a) => a.status === 'APPROVED' && evaluateRoboAuditCompliance(a, cell).compliant);
  if (approvedAudits.length === 0) {
    blockers.push({
      code: 'NO_APPROVED_SAFETY_AUDIT',
      severity: 'HIGH',
      message: 'At least one compliant, approved annual ISO 10218 / Notified-Body safety-cyber validation audit (RBAU1) is required',
    });
  } else {
    // Also detect regression: if the latest logged audit failed or has unresolved critical findings, block commissioning
    const latestAudit = audits[audits.length - 1];
    if (latestAudit) {
      const latestEval = evaluateRoboAuditCompliance(latestAudit, cell);
      if (!latestEval.compliant) {
        blockers.push({
          code: 'LATEST_SAFETY_AUDIT_FAILED',
          severity: 'CRITICAL',
          resourceId: latestAudit.id,
          message: `Latest safety-cyber validation audit "${latestAudit.title}" failed compliance: ${latestEval.reasons.join('; ')}`,
        });
      }
    }
  }

  // Signed Safety-PLC Firmware & AI Safety-Envelope Releases
  const fwItems = (state.firmwareReleases || []).filter((r) => r.cellId === cellId);
  for (const item of fwItems) {
    const evalRes = evaluateFirmwareReleaseCompliance(item);
    if (!evalRes.compliant) {
      blockers.push({
        code:
          item.recordType === 'AI_SAFETY_ENVELOPE_UPDATE'
            ? 'AI_ENVELOPE_NON_COMPLIANT'
            : 'SAFETY_FIRMWARE_BLOCKED',
        severity: 'CRITICAL',
        resourceId: item.id,
        message: `${item.title} failed gate: ${evalRes.reasons.join('; ')}`,
      });
    } else if (item.status !== 'APPROVED') {
      blockers.push({
        code: 'SAFETY_FIRMWARE_UNAPPROVED',
        severity: 'HIGH',
        resourceId: item.id,
        message: `${item.title} requires dual-control RBFW1 approval`,
      });
    }
  }

  // Open MSA / CRA / OSHA Safety-Cyber Incidents
  const incidents = (state.incidents || []).filter((i) => i.cellId === cellId);
  const openIncidents = incidents.filter((i) => i.status !== 'CLOSED');
  for (const inc of openIncidents) {
    const dl = evaluateRoboIncidentDeadlines(inc);
    blockers.push({
      code: 'OPEN_ROBOT_SAFETY_INCIDENT',
      severity: 'CRITICAL',
      resourceId: inc.id,
      message: `Open ${inc.incidentType} incident "${inc.title}" (24h MSA/CRA: ${dl.msaCra24hDeadlineAt}, 72h Formal: ${dl.formal72hDeadlineAt})`,
    });
  }

  // Robot OEMs, System Integrators & Notified Bodies
  const vendors = (state.vendors || []).filter((v) => v.cellId === cellId);
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'ROBOT_PARTNER_PENDING_APPROVAL',
        severity: 'HIGH',
        resourceId: v.id,
        message: `Partner "${v.name}" (${v.category}) is ${v.status}; dual-control RBVN1 approval required`,
      });
    }
  }

  const exposure = computeRoboExposure(cell, blockers.length, openIncidents.length);
  const frozen = Boolean(state.governance && state.governance.globalFreeze);
  const status = frozen ? 'FROZEN' : blockers.length === 0 ? 'PASS' : 'BLOCKED';
  const httpStatus = frozen ? 423 : blockers.length === 0 ? 200 : 451;

  return {
    cellId: cell.id,
    cellName: cell.name,
    robotCellCode: cell.robotCellCode,
    notifiedBodyId: cell.notifiedBodyId,
    robotRegion: cell.robotRegion,
    robotDomain: cell.robotDomain,
    safetyTier: cell.safetyTier,
    status,
    httpStatus,
    controlsPassed,
    controlsTotal: MANDATORY_CONTROLS.length,
    compliancePct: Math.round((controlsPassed / MANDATORY_CONTROLS.length) * 100),
    blockerCount: blockers.length,
    warningCount: warnings.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date().toISOString(),
  };
}

function computePortfolioSummary(state, regionFilter = 'ALL') {
  const scope = String(regionFilter || 'ALL').toUpperCase();
  const cells = (state.cells || []).filter(
    (c) => scope === 'ALL' || String(c.robotRegion || '').toUpperCase() === scope
  );

  const cellGates = cells.map((c) => evaluateCellGate(state, c.id));
  let passedCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalBlockers = 0;

  for (const g of cellGates) {
    if (g.status === 'PASS') passedCount += 1;
    else if (g.status === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureCents);
    totalBlockers += g.blockerCount;
  }

  const safetyAssetCount = (state.safetyAssets || []).filter(
    (a) => scope === 'ALL' || String(a.robotRegion || '').toUpperCase() === scope
  ).length;
  const firmwareCount = (state.firmwareReleases || []).filter(
    (f) => scope === 'ALL' || String(f.robotRegion || '').toUpperCase() === scope
  ).length;
  const openIncidentCount = (state.incidents || []).filter(
    (i) => i.status !== 'CLOSED' && (scope === 'ALL' || String(i.robotRegion || '').toUpperCase() === scope)
  ).length;
  const vaultCount = ((state.vault && state.vault.records) || []).filter(
    (v) => !v.shredded && (scope === 'ALL' || String(v.robotRegion || '').toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    globalFreeze: Boolean(state.governance && state.governance.globalFreeze),
    freezeReason: (state.governance && state.governance.freezeReason) || null,
    totalCells: cells.length,
    passedCells: passedCount,
    blockedCells: blockedCount,
    frozenCells: frozenCount,
    totalBlockers,
    safetyAssetCount,
    firmwareCount,
    openIncidentCount,
    vaultCount,
    totalExposureCents: totalExposureCents.toString(),
    totalExposureUsd: formatCentsUsd(totalExposureCents),
    cells: cellGates,
    generatedAt: new Date().toISOString(),
  };
}

module.exports = {
  getActiveWaiverForControl,
  evaluateCellGate,
  computePortfolioSummary,
};
