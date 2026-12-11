'use strict';

const {
  GISTM_CONSEQUENCE_CLASSES,
  NON_WAIVABLE_CONTROLS,
  evaluateAhsFleetZone,
  evaluateSensorTelemetry,
  computeFinancialExposure,
} = require('./minesec-engine');

function getActiveWaiversForSite(state, siteId, nowMs = Date.now()) {
  return (state.waivers || []).filter(
    (w) =>
      w.siteId === siteId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || Date.parse(w.expiresAt) > nowMs)
  );
}

function evaluateSiteReadiness(state, siteId, nowMs = Date.now()) {
  const site = (state.sites || []).find((s) => s.id === siteId);
  if (!site) {
    const err = new Error(`Mine site "${siteId}" not found`);
    err.status = 404;
    err.code = 'SITE_NOT_FOUND';
    throw err;
  }

  const gistmSpec = GISTM_CONSEQUENCE_CLASSES[site.gistmClass] || GISTM_CONSEQUENCE_CLASSES.HIGH;
  const blockers = [];
  const warnings = [];

  if (site.frozen) {
    blockers.push({
      code: 'OPERATIONAL_FREEZE_ACTIVE',
      severity: 'CRITICAL',
      message: `Site operations frozen: ${site.freezeReason || 'Executive safety/OT halt'}`,
    });
  }

  const activeWaivers = getActiveWaiversForSite(state, siteId, nowMs);
  const waivedControlCodes = new Set(activeWaivers.map((w) => w.controlCode));

  let totalWeight = 0;
  let earnedWeight = 0;
  for (const ctrl of site.controls || []) {
    const w = Number(ctrl.weight || 8);
    totalWeight += w;
    const isWaived = !NON_WAIVABLE_CONTROLS.has(ctrl.code) && waivedControlCodes.has(ctrl.code);
    if (ctrl.status === 'PASS') {
      earnedWeight += w;
    } else if (isWaived) {
      earnedWeight += Math.floor(w * 0.8);
      warnings.push({
        code: `WAIVER_ACTIVE_${ctrl.code}`,
        message: `Control ${ctrl.code} covered by time-bounded waiver`,
      });
    } else {
      blockers.push({
        code: `CONTROL_FAILED_${ctrl.code}`,
        severity: ctrl.nonWaivable ? 'CRITICAL' : 'HIGH',
        message: `Mandatory control ${ctrl.code} (${ctrl.framework}) is ${ctrl.status}`,
      });
    }
  }

  // GISTM ITRB Requirement for HIGH / VERY_HIGH / EXTREME
  if (gistmSpec.itrbRequired && !site.itrbActive) {
    blockers.push({
      code: 'GISTM_ITRB_REQUIRED',
      severity: 'CRITICAL',
      message: `GISTM ${site.gistmClass} TSF requires an active Independent Tailings Review Board (ITRB)`,
    });
  }

  // Autonomous Haulage Fleet Zones check
  const fleets = (state.fleetZones || []).filter((f) => f.siteId === siteId);
  if (fleets.length === 0) {
    blockers.push({
      code: 'NO_AHS_FLEET_ZONE_REGISTERED',
      severity: 'HIGH',
      message: 'No Autonomous Haulage / Dispatch OT Zone registered for site',
    });
  } else {
    for (const fleet of fleets) {
      const evalRes = evaluateAhsFleetZone(fleet);
      if (fleet.status !== 'APPROVED') {
        blockers.push({
          code: 'AHS_FLEET_UNAPPROVED',
          severity: 'CRITICAL',
          message: `Autonomous fleet zone ${fleet.ahsFleetId} is ${fleet.status} (Dual-Control MSFL1 approval required)`,
        });
      } else if (!evalRes.compliant) {
        blockers.push({
          code: 'AHS_OVERRIDE_AIRGAP_DRIFT',
          severity: 'CRITICAL',
          message: `Autonomous fleet zone ${fleet.ahsFleetId} drifted: ${evalRes.issues.join('; ')}`,
        });
      }
    }
  }

  // Piezometer / TSF Telemetry Integrity Ledger check
  const checks = (state.telemetryChecks || []).filter((t) => t.siteId === siteId);
  let openRedTarpCount = 0;
  if (checks.length === 0) {
    blockers.push({
      code: 'NO_PIEZOMETER_TELEMETRY_VERIFIED',
      severity: 'CRITICAL',
      message: 'No verified GISTM piezometer/geotechnical telemetry baseline on file',
    });
  } else {
    const approvedChecks = checks.filter((t) => t.status === 'APPROVED');
    if (approvedChecks.length === 0) {
      blockers.push({
        code: 'TELEMETRY_UNAPPROVED',
        severity: 'CRITICAL',
        message: 'No dual-control EoR-approved piezometer telemetry verification (MSTL1) on file',
      });
    }
    for (const tc of checks) {
      const evalT = evaluateSensorTelemetry(tc);
      if (evalT.tamperSuspected) {
        blockers.push({
          code: 'TELEMETRY_TAMPER_BLOCK',
          severity: 'CRITICAL',
          message: `Telemetry tamper/flatline suspected on sensor ${tc.sensorId}: ${evalT.issues.join('; ')}`,
        });
      }
      if (evalT.computedTarp === 'RED' || evalT.computedTarp === 'EMERGENCY_EVAC') {
        openRedTarpCount++;
        blockers.push({
          code: `TARP_${evalT.computedTarp}_BLOCK`,
          severity: 'CRITICAL',
          message: `Active TARP ${evalT.computedTarp} alert on sensor ${tc.sensorId} (${tc.readingValue} ${evalT.unit})`,
        });
      } else if (evalT.computedTarp === 'AMBER') {
        warnings.push({
          code: 'TARP_AMBER_ADVISORY',
          message: `Sensor ${tc.sensorId} is at TARP AMBER (${tc.readingValue} ${evalT.unit})`,
        });
      }
    }
  }

  // EoR / ITRB Dam Safety Audits check
  const audits = (state.audits || []).filter((a) => a.siteId === siteId);
  const approvedAudits = audits.filter((a) => a.status === 'APPROVED' && Number(a.openCriticalFindings || 0) === 0);
  if (approvedAudits.length === 0) {
    blockers.push({
      code: 'EOR_AUDIT_NOT_CLEARED',
      severity: 'HIGH',
      message: 'No cleared EoR/ITRB Dam Safety & OT Audit (MSAU1) with zero open critical findings',
    });
  } else {
    const latestAudit = approvedAudits[approvedAudits.length - 1];
    if (latestAudit.nextDueAt && Date.parse(latestAudit.nextDueAt) < nowMs) {
      blockers.push({
        code: 'EOR_AUDIT_OVERDUE',
        severity: 'CRITICAL',
        message: `EoR/ITRB Dam Safety Review overdue since ${latestAudit.nextDueAt}`,
      });
    }
  }

  // Open critical/unreported incidents check
  const incidents = (state.incidents || []).filter((i) => i.siteId === siteId && i.status !== 'CLOSED');
  let openCriticalIncidents = 0;
  for (const inc of incidents) {
    openCriticalIncidents++;
    if (inc.initialNoticeDueAt && !inc.initialNotifiedAt && Date.parse(inc.initialNoticeDueAt) < nowMs) {
      blockers.push({
        code: 'INCIDENT_STATUTORY_NOTICE_OVERDUE',
        severity: 'CRITICAL',
        message: `Incident ${inc.id} (${inc.type}) missed statutory notification deadline (${inc.initialNoticeDueAt})`,
      });
    } else if (inc.severity === 'CRITICAL' || inc.type === 'MSHA_IMPOUNDMENT_EMERGENCY' || inc.type === 'AHS_COLLISION_OR_ASTOP_FAILURE') {
      blockers.push({
        code: 'OPEN_CRITICAL_INCIDENT',
        severity: 'CRITICAL',
        message: `Open critical mine safety/OT incident ${inc.id} (${inc.type}) requires closure & MSIN1 sign-off`,
      });
    } else {
      warnings.push({
        code: 'OPEN_NONCRITICAL_INCIDENT',
        message: `Open incident ${inc.id} (${inc.type}) currently under investigation`,
      });
    }
  }

  // Contractors / EoR / OEM Vendors check
  const vendors = (state.vendors || []).filter((v) => v.siteId === siteId);
  for (const v of vendors) {
    if (v.status === 'PENDING_REVIEW' || v.status === 'REJECTED') {
      blockers.push({
        code: 'CONTRACTOR_PENDING_OR_REJECTED',
        severity: 'HIGH',
        message: `Contractor "${v.vendorName}" (${v.roleType}) is ${v.status} and requires dual-control MSVN1 clearance`,
      });
    } else if (v.uncontrolledRemoteAccess === true) {
      blockers.push({
        code: 'CONTRACTOR_UNCONTROLLED_REMOTE_ACCESS',
        severity: 'CRITICAL',
        message: `Contractor "${v.vendorName}" has direct remote OT access without jump-host air-gap`,
      });
    }
  }

  const controlScore = totalWeight > 0 ? Math.round((earnedWeight / totalWeight) * 100) : 0;
  const penalty = Math.min(controlScore, blockers.length * 10);
  const readinessScore = Math.max(0, controlScore - penalty);

  const gateStatus = site.frozen ? 'FROZEN' : blockers.length === 0 ? 'PASS' : 'BLOCKED';
  const exposure = computeFinancialExposure(site, blockers.length, openRedTarpCount, openCriticalIncidents);

  return {
    siteId: site.id,
    siteName: site.name,
    mshaMineId: site.mshaMineId,
    tsfId: site.tsfId,
    gistmClass: site.gistmClass,
    commodity: site.commodity,
    region: site.region,
    gateStatus,
    frozen: Boolean(site.frozen),
    certified: Boolean(site.certification && site.certification.token),
    readinessScore,
    controlScore,
    blockersCount: blockers.length,
    warningsCount: warnings.length,
    blockers,
    warnings,
    exposure,
    gistmRequirements: {
      dsrIntervalYears: gistmSpec.dsrIntervalYears,
      itrbRequired: gistmSpec.itrbRequired,
      eprpAnnualDrillRequired: gistmSpec.eprpAnnualDrillRequired,
      minSafetyFactor: gistmSpec.minSafetyFactor,
    },
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function runComplianceRadar(state, regionScope = 'ALL', nowMs = Date.now()) {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const sites = (state.sites || []).filter(
    (s) => scope === 'ALL' || String(s.region || '').toUpperCase() === scope
  );
  const siteEvaluations = sites.map((s) => evaluateSiteReadiness(state, s.id, nowMs));
  const alerts = [];

  for (const ev of siteEvaluations) {
    for (const b of ev.blockers) {
      alerts.push({
        siteId: ev.siteId,
        siteName: ev.siteName,
        mshaMineId: ev.mshaMineId,
        tsfId: ev.tsfId,
        severity: b.severity,
        code: b.code,
        message: b.message,
      });
    }
  }

  let totalExposureCents = 0n;
  for (const ev of siteEvaluations) {
    totalExposureCents += BigInt(ev.exposure.totalExposureCents);
  }

  return {
    ranAt: new Date(nowMs).toISOString(),
    regionScope: scope,
    totalSites: siteEvaluations.length,
    passedSites: siteEvaluations.filter((e) => e.gateStatus === 'PASS').length,
    blockedSites: siteEvaluations.filter((e) => e.gateStatus === 'BLOCKED').length,
    frozenSites: siteEvaluations.filter((e) => e.gateStatus === 'FROZEN').length,
    alertCount: alerts.length,
    totalExposureCents: totalExposureCents.toString(),
    alerts,
    evaluations: siteEvaluations,
  };
}

module.exports = {
  getActiveWaiversForSite,
  evaluateSiteReadiness,
  runComplianceRadar,
};
