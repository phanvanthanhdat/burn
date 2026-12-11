'use strict';

const {
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CODES,
  evaluateEvseAssetCompliance,
  evaluateEvAuditCompliance,
  evaluateFirmwareOrPkiCompliance,
  evaluateEvIncidentDeadlines,
  computeEvExposure,
  formatCentsUsd,
} = require('./evsec-engine');

function getActiveWaiverForControl(state, stationId, controlCode) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.stationId === stationId &&
      w.controlCode === controlCode &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > now)
  );
}

function evaluateStationGate(state, stationId) {
  const station = (state.stations || []).find((s) => s.id === stationId);
  if (!station) {
    const err = new Error(`EV charging station "${stationId}" not found`);
    err.status = 404;
    err.code = 'STATION_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  if (state.governance && state.governance.globalFreeze) {
    blockers.push({
      code: 'GLOBAL_GRID_CYBER_FREEZE',
      severity: 'CRITICAL',
      message: `Global V2G / Charging Grid Freeze active: ${state.governance.freezeReason || 'Utility / Regulator hold'}`,
    });
  }

  if (station.status !== 'CERTIFIED') {
    blockers.push({
      code: 'STATION_NOT_CERTIFIED',
      severity: 'CRITICAL',
      message: `Station "${station.name}" status is ${station.status}; CPO Security Director Ed25519 EVST1 certification required`,
    });
  }

  // Controls check
  const controls = (state.controls || []).filter((c) => c.stationId === stationId);
  const controlMap = new Map(controls.map((c) => [c.code, c]));
  let controlsPassed = 0;

  for (const def of MANDATORY_CONTROLS) {
    const rec = controlMap.get(def.code);
    const activeWaiver = !NON_WAIVABLE_CODES.has(def.code)
      ? getActiveWaiverForControl(state, stationId, def.code)
      : null;

    if (rec && rec.status === 'IMPLEMENTED') {
      controlsPassed += 1;
    } else if (activeWaiver) {
      controlsPassed += 1;
      warnings.push({
        code: `WAIVER_ACTIVE_${def.code}`,
        message: `Control ${def.code} covered by approved waiver ${activeWaiver.id} until ${activeWaiver.expiresAt}`,
      });
    } else {
      blockers.push({
        code: `CONTROL_GAP_${def.code}`,
        severity: def.nonWaivable ? 'CRITICAL' : 'HIGH',
        message: `Mandatory control ${def.code} (${def.title}) is ${rec ? rec.status : 'MISSING'}`,
      });
    }
  }

  // EVSE / DCFC Charger Assets
  const assets = (state.evseAssets || []).filter((a) => a.stationId === stationId);
  if (assets.length === 0) {
    blockers.push({
      code: 'NO_EVSE_ASSETS_REGISTERED',
      severity: 'HIGH',
      message: 'At least one OCPP 2.0.1 Profile 3 / ISO 15118-20 EVSE charger asset must be registered and approved',
    });
  }
  for (const asset of assets) {
    const evalRes = evaluateEvseAssetCompliance(asset, station);
    if (asset.status !== 'APPROVED') {
      blockers.push({
        code: 'EVSE_ASSET_UNAPPROVED',
        severity: 'HIGH',
        resourceId: asset.id,
        message: `EVSE "${asset.evseId}" is ${asset.status}; dual-control EVSE1 approval required`,
      });
    } else if (!evalRes.compliant) {
      blockers.push({
        code: 'EVSE_ASSET_NON_COMPLIANT',
        severity: 'CRITICAL',
        resourceId: asset.id,
        message: `EVSE "${asset.evseId}" failed compliance: ${evalRes.reasons.join('; ')}`,
      });
    }
  }

  // Pentest & Physical Tamper Audits
  const audits = (state.audits || []).filter((a) => a.stationId === stationId);
  const approvedAudits = audits.filter((a) => a.status === 'APPROVED' && evaluateEvAuditCompliance(a).compliant);
  if (approvedAudits.length === 0) {
    blockers.push({
      code: 'NO_APPROVED_EV_AUDIT',
      severity: 'HIGH',
      message: 'At least one compliant, approved annual EVSE pentest / tamper audit (EVAU1) is required',
    });
  }

  // Signed Firmware OTA & PKI Cert Rotations
  const fwItems = (state.firmwarePki || []).filter((r) => r.stationId === stationId);
  for (const item of fwItems) {
    const evalRes = evaluateFirmwareOrPkiCompliance(item);
    if (!evalRes.compliant) {
      blockers.push({
        code: item.recordType === 'PKI_CERT_ROTATION' ? 'PKI_ROTATION_NON_COMPLIANT' : 'FIRMWARE_OTA_BLOCKED',
        severity: 'CRITICAL',
        resourceId: item.id,
        message: `${item.title} failed gate: ${evalRes.reasons.join('; ')}`,
      });
    } else if (item.status !== 'APPROVED') {
      blockers.push({
        code: 'FIRMWARE_OR_PKI_UNAPPROVED',
        severity: 'HIGH',
        resourceId: item.id,
        message: `${item.title} requires dual-control EVFW1 approval`,
      });
    }
  }

  // Open Grid / NIS2 / Payment Incidents
  const incidents = (state.incidents || []).filter((i) => i.stationId === stationId);
  const openIncidents = incidents.filter((i) => i.status !== 'CLOSED');
  for (const inc of openIncidents) {
    const dl = evaluateEvIncidentDeadlines(inc);
    blockers.push({
      code: 'OPEN_EV_GRID_INCIDENT',
      severity: 'CRITICAL',
      resourceId: inc.id,
      message: `Open ${inc.incidentType} incident "${inc.title}" (Utility/TSO deadline: ${dl.utilityDeadlineAt}, NIS2/CISA: ${dl.nis2CisaDeadlineAt})`,
    });
  }

  // Charger OEMs / eMSP Roaming Partners
  const vendors = (state.vendors || []).filter((v) => v.stationId === stationId);
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'EV_VENDOR_PENDING_APPROVAL',
        severity: 'HIGH',
        resourceId: v.id,
        message: `Partner "${v.name}" (${v.category}) is ${v.status}; dual-control EVVN1 approval required`,
      });
    }
  }

  const exposure = computeEvExposure(station, blockers.length, openIncidents.length);
  const frozen = Boolean(state.governance && state.governance.globalFreeze);
  const status = frozen ? 'FROZEN' : blockers.length === 0 ? 'PASS' : 'BLOCKED';
  const httpStatus = frozen ? 423 : blockers.length === 0 ? 200 : 451;

  return {
    stationId: station.id,
    stationName: station.name,
    stationRegistryId: station.stationRegistryId,
    evRegion: station.evRegion,
    evDomain: station.evDomain,
    chargerTier: station.chargerTier,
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
  const stations = (state.stations || []).filter(
    (s) => scope === 'ALL' || String(s.evRegion || '').toUpperCase() === scope
  );

  const stationGates = stations.map((s) => evaluateStationGate(state, s.id));
  let passedCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalBlockers = 0;

  for (const g of stationGates) {
    if (g.status === 'PASS') passedCount += 1;
    else if (g.status === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureCents);
    totalBlockers += g.blockerCount;
  }

  const evseCount = (state.evseAssets || []).filter(
    (a) => scope === 'ALL' || String(a.evRegion || '').toUpperCase() === scope
  ).length;
  const firmwareCount = (state.firmwarePki || []).filter(
    (f) => scope === 'ALL' || String(f.evRegion || '').toUpperCase() === scope
  ).length;
  const openIncidentCount = (state.incidents || []).filter(
    (i) => i.status !== 'CLOSED' && (scope === 'ALL' || String(i.evRegion || '').toUpperCase() === scope)
  ).length;
  const vaultCount = ((state.vault && state.vault.records) || []).filter(
    (v) => !v.shredded && (scope === 'ALL' || String(v.evRegion || '').toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    globalFreeze: Boolean(state.governance && state.governance.globalFreeze),
    freezeReason: (state.governance && state.governance.freezeReason) || null,
    totalStations: stations.length,
    passedStations: passedCount,
    blockedStations: blockedCount,
    frozenStations: frozenCount,
    totalBlockers,
    evseCount,
    firmwareCount,
    openIncidentCount,
    vaultCount,
    totalExposureCents: totalExposureCents.toString(),
    totalExposureUsd: formatCentsUsd(totalExposureCents),
    stations: stationGates,
    generatedAt: new Date().toISOString(),
  };
}

module.exports = {
  getActiveWaiverForControl,
  evaluateStationGate,
  computePortfolioSummary,
};
