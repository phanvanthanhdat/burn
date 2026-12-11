'use strict';

const {
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CODES,
  evaluateBessUnitCompliance,
  evaluateCommissioningAuditCompliance,
  evaluateFirmwareOrInterlockCompliance,
  evaluateBessIncidentDeadlines,
  computeBessExposure,
  formatCentsUsd,
} = require('./bess-engine');

function getActiveWaiverForControl(state, siteId, controlCode) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.siteId === siteId &&
      w.controlCode === controlCode &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > now)
  );
}

function evaluateSiteGate(state, siteId) {
  const site = (state.sites || []).find((s) => s.id === siteId);
  if (!site) {
    const err = new Error(`BESS facility site "${siteId}" not found`);
    err.status = 404;
    err.code = 'SITE_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  if (state.governance && state.governance.globalFreeze) {
    blockers.push({
      code: 'GLOBAL_BESS_EMERGENCY_FREEZE',
      severity: 'CRITICAL',
      message: `Global BESS Energization / Fire-Safety Freeze active: ${state.governance.freezeReason || 'AHJ / Utility hold'}`,
    });
  }

  if (site.quarantined) {
    blockers.push({
      code: 'SITE_EMERGENCY_DISCONNECT_QUARANTINE',
      severity: 'CRITICAL',
      message: `Per-Site Fire-Department Emergency Disconnect Quarantine active: ${site.quarantineReason || 'Local AHJ / Thermal Isolation Hold'}`,
    });
  }

  if (site.status !== 'CERTIFIED') {
    blockers.push({
      code: 'SITE_NOT_CERTIFIED',
      severity: 'CRITICAL',
      message: `BESS site "${site.name}" status is ${site.status}; BESS Safety Director Ed25519 BSST1 certification required`,
    });
  }

  // 12 Mandatory NFPA 855 / UL 9540A / IEEE 1547 Controls
  const controls = (state.controls || []).filter((c) => c.siteId === siteId);
  const controlMap = new Map(controls.map((c) => [c.code, c]));
  let controlsPassed = 0;

  for (const def of MANDATORY_CONTROLS) {
    const rec = controlMap.get(def.code);
    const activeWaiver = !NON_WAIVABLE_CODES.has(def.code)
      ? getActiveWaiverForControl(state, siteId, def.code)
      : null;

    if (rec && rec.status === 'IMPLEMENTED') {
      controlsPassed += 1;
    } else if (activeWaiver) {
      controlsPassed += 1;
      warnings.push({
        code: `WAIVER_ACTIVE_${def.code}`,
        message: `Control ${def.code} covered by approved alternative-engineering waiver ${activeWaiver.id} until ${activeWaiver.expiresAt}`,
      });
    } else {
      blockers.push({
        code: `CONTROL_GAP_${def.code}`,
        severity: def.nonWaivable ? 'CRITICAL' : 'HIGH',
        message: `Mandatory control ${def.code} (${def.title}) is ${rec ? rec.status : 'MISSING'}`,
      });
    }
  }

  // BESS Container / Inverter / BMS Blocks
  const units = (state.bessUnits || []).filter((u) => u.siteId === siteId);
  if (units.length === 0) {
    blockers.push({
      code: 'NO_BESS_UNITS_REGISTERED',
      severity: 'HIGH',
      message: 'At least one UL 9540A / IEEE 1547-2018 BESS container/inverter block must be registered and approved',
    });
  }
  for (const unit of units) {
    const evalRes = evaluateBessUnitCompliance(unit, site);
    if (unit.status !== 'APPROVED') {
      blockers.push({
        code: 'BESS_UNIT_UNAPPROVED',
        severity: 'HIGH',
        resourceId: unit.id,
        message: `BESS unit "${unit.unitTag}" is ${unit.status}; dual-control BSUN1 approval required`,
      });
    } else if (!evalRes.compliant) {
      blockers.push({
        code: 'BESS_UNIT_NON_COMPLIANT',
        severity: 'CRITICAL',
        resourceId: unit.id,
        message: `BESS unit "${unit.unitTag}" failed NFPA 855/IEEE 1547 check: ${evalRes.reasons.join('; ')}`,
      });
    }
  }

  // AHJ Fire Inspection, HMA & OT Pentest Audits
  const audits = (state.audits || []).filter((a) => a.siteId === siteId);
  const approvedAudits = audits.filter((a) => a.status === 'APPROVED' && evaluateCommissioningAuditCompliance(a).compliant);
  if (approvedAudits.length === 0) {
    blockers.push({
      code: 'NO_APPROVED_AHJ_AUDIT',
      severity: 'HIGH',
      message: 'At least one compliant, approved annual AHJ Fire/HMA & OT commissioning audit (BSAU1) is required',
    });
  }

  // Signed BMS/Inverter OTA & Thermal Safety Interlock Tests
  const fwItems = (state.firmwareInterlocks || []).filter((r) => r.siteId === siteId);
  for (const item of fwItems) {
    const evalRes = evaluateFirmwareOrInterlockCompliance(item);
    if (!evalRes.compliant) {
      blockers.push({
        code:
          item.recordType === 'THERMAL_SAFETY_INTERLOCK_TEST'
            ? 'THERMAL_INTERLOCK_NON_COMPLIANT'
            : 'BMS_FIRMWARE_OTA_BLOCKED',
        severity: 'CRITICAL',
        resourceId: item.id,
        message: `${item.title} failed gate: ${evalRes.reasons.join('; ')}`,
      });
    } else if (item.status !== 'APPROVED') {
      blockers.push({
        code: 'FIRMWARE_OR_INTERLOCK_UNAPPROVED',
        severity: 'HIGH',
        resourceId: item.id,
        message: `${item.title} requires dual-control BSFW1 approval`,
      });
    }
  }

  // Open Thermal Runaway / Off-Gas / Inverter Cyber Incidents
  const incidents = (state.incidents || []).filter((i) => i.siteId === siteId);
  const openIncidents = incidents.filter((i) => i.status !== 'CLOSED');
  for (const inc of openIncidents) {
    const dl = evaluateBessIncidentDeadlines(inc);
    blockers.push({
      code: 'OPEN_BESS_SAFETY_CYBER_INCIDENT',
      severity: 'CRITICAL',
      resourceId: inc.id,
      message: `Open ${inc.incidentType} incident "${inc.title}" (AHJ Fire deadline: ${dl.ahjFireDeadlineAt}, DOE/NIS2: ${dl.doeNis2DeadlineAt})`,
    });
  }

  // BESS OEMs / Inverter Vendors / EPC Contractors
  const vendors = (state.vendors || []).filter((v) => v.siteId === siteId);
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'BESS_VENDOR_PENDING_APPROVAL',
        severity: 'HIGH',
        resourceId: v.id,
        message: `OEM/EPC partner "${v.name}" (${v.category}) is ${v.status}; dual-control BSVN1 approval required`,
      });
    }
  }

  const exposure = computeBessExposure(site, blockers.length, openIncidents.length);
  const frozen = Boolean((state.governance && state.governance.globalFreeze) || site.quarantined);
  const status = frozen ? 'FROZEN' : blockers.length === 0 ? 'PASS' : 'BLOCKED';
  const httpStatus = frozen ? 423 : blockers.length === 0 ? 200 : 451;

  return {
    siteId: site.id,
    siteName: site.name,
    interconnectionId: site.interconnectionId,
    ahjPermitId: site.ahjPermitId,
    bessRegion: site.bessRegion,
    bessDomain: site.bessDomain,
    chemistryTier: site.chemistryTier,
    capacityMwh: site.capacityMwh,
    powerMw: site.powerMw,
    quarantined: Boolean(site.quarantined),
    quarantineReason: site.quarantineReason || null,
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
  const sites = (state.sites || []).filter(
    (s) => scope === 'ALL' || String(s.bessRegion || '').toUpperCase() === scope
  );

  const siteGates = sites.map((s) => evaluateSiteGate(state, s.id));
  let passedCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalBlockers = 0;
  let totalCapacityMwh = 0;

  for (const g of siteGates) {
    if (g.status === 'PASS') passedCount += 1;
    else if (g.status === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureCents);
    totalBlockers += g.blockerCount;
    totalCapacityMwh += Number(g.capacityMwh || 0);
  }

  const unitCount = (state.bessUnits || []).filter(
    (u) => scope === 'ALL' || String(u.bessRegion || '').toUpperCase() === scope
  ).length;
  const firmwareInterlockCount = (state.firmwareInterlocks || []).filter(
    (f) => scope === 'ALL' || String(f.bessRegion || '').toUpperCase() === scope
  ).length;
  const openIncidentCount = (state.incidents || []).filter(
    (i) => i.status !== 'CLOSED' && (scope === 'ALL' || String(i.bessRegion || '').toUpperCase() === scope)
  ).length;
  const vaultCount = ((state.vault && state.vault.records) || []).filter(
    (v) => !v.shredded && (scope === 'ALL' || String(v.bessRegion || '').toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    globalFreeze: Boolean(state.governance && state.governance.globalFreeze),
    freezeReason: (state.governance && state.governance.freezeReason) || null,
    totalSites: sites.length,
    passedSites: passedCount,
    blockedSites: blockedCount,
    frozenSites: frozenCount,
    totalCapacityMwh,
    totalBlockers,
    unitCount,
    firmwareInterlockCount,
    openIncidentCount,
    vaultCount,
    totalExposureCents: totalExposureCents.toString(),
    totalExposureUsd: formatCentsUsd(totalExposureCents),
    sites: siteGates,
    generatedAt: new Date().toISOString(),
  };
}

module.exports = {
  getActiveWaiverForControl,
  evaluateSiteGate,
  computePortfolioSummary,
};
