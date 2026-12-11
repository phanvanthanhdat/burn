'use strict';

const {
  evaluateCbsSystem,
  evaluateSeaTrialRecord,
  evaluateRemoteSessionOrPatch,
  evaluateMaritimeIncident,
  calculateMaritimeExposure,
  formatUsdCents,
} = require('./marsec-engine');
const { signCertificate } = require('./security');

function evaluateVesselGate(state, vesselId, nowMs = Date.now()) {
  const vessel = (state.vessels || []).find((v) => v.id === vesselId);
  if (!vessel) {
    const err = new Error(`Vessel "${vesselId}" not found`);
    err.status = 404;
    err.code = 'VESSEL_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  // Active Condition-of-Class (CoC) dispensations that temporarily waive specific codes
  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.vesselId === vesselId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > nowMs)
  );
  const expiredWaivers = (state.waivers || []).filter(
    (w) =>
      w.vesselId === vesselId &&
      w.status === 'APPROVED' &&
      w.expiresAt &&
      new Date(w.expiresAt).getTime() <= nowMs
  );
  const waivedCodes = new Set(activeWaivers.map((w) => String(w.waivedRef || '').toUpperCase()));

  for (const ew of expiredWaivers) {
    blockers.push({
      code: 'EXPIRED_COC_DISPENSATION',
      ref: ew.id,
      message: `Class Condition-of-Class dispensation "${ew.id}" (${ew.waivedRef}) expired on ${ew.expiresAt}`,
    });
  }

  // 1. IACS UR E26 5-function controls
  const controls = (state.controls || []).filter((c) => c.vesselId === vesselId);
  const failingControls = controls.filter(
    (c) => c.mandatory && c.status !== 'VERIFIED' && !waivedCodes.has(String(c.code).toUpperCase())
  );
  for (const fc of failingControls) {
    blockers.push({
      code: 'E26_CONTROL_GAP',
      ref: fc.code,
      message: `Mandatory control ${fc.code} (${fc.func}) is ${fc.status}: ${fc.title}`,
    });
  }

  // 2. IACS UR E27 CBS Equipment Registry
  const cbsList = (state.cbsSystems || []).filter((s) => s.vesselId === vesselId);
  if (vessel.isE26Mandatory && cbsList.length === 0) {
    blockers.push({
      code: 'NO_E27_CBS_REGISTERED',
      ref: vesselId,
      message: 'IACS UR E26 vessel has zero registered Computer-Based Systems (CBS)',
    });
  }
  for (const cbs of cbsList) {
    const evalCbs = evaluateCbsSystem(cbs);
    if (!evalCbs.compliant && !waivedCodes.has(String(cbs.id).toUpperCase())) {
      blockers.push({
        code: 'E27_CBS_NON_COMPLIANT',
        ref: cbs.id,
        message: `CBS "${cbs.name}" (${cbs.systemCategory}): ${evalCbs.blockers.join('; ')}`,
      });
    }
  }

  // 3. Shipyard Commissioning / FAT / HAT / Sea-Trial Gate
  const trials = (state.seaTrials || []).filter((t) => t.vesselId === vesselId);
  if (vessel.isE26Mandatory && trials.length === 0) {
    blockers.push({
      code: 'NO_SEATRIAL_RECORD',
      ref: vesselId,
      message: 'No Shipyard FAT/HAT/Sea-Trial commissioning verification recorded',
    });
  }
  for (const tr of trials) {
    const evalTr = evaluateSeaTrialRecord(tr);
    if (!evalTr.ready && !waivedCodes.has(String(tr.id).toUpperCase())) {
      blockers.push({
        code: 'SHIPYARD_SEATRIAL_BLOCKED',
        ref: tr.id,
        message: `${evalTr.stage} "${tr.title}": ${evalTr.blockers.join('; ')}`,
      });
    }
  }

  // 4. OEM Remote Maintenance Sessions & OT Patch SLAs
  const remotes = (state.remoteSessions || []).filter((r) => r.vesselId === vesselId);
  for (const rm of remotes) {
    const evalRm = evaluateRemoteSessionOrPatch(rm, nowMs);
    if (!evalRm.compliant && !waivedCodes.has(String(rm.id).toUpperCase())) {
      blockers.push({
        code: evalRm.kind === 'OT_PATCH' ? 'OT_PATCH_SLA_BREACH' : 'REMOTE_MAINTENANCE_VIOLATION',
        ref: rm.id,
        message: evalRm.blockers.join('; '),
      });
    }
  }

  // 5. 24h Flag-State / USCG & 72h Class Cyber Incidents
  const incidents = (state.incidents || []).filter((i) => i.vesselId === vesselId);
  let overdueIncidentCount = 0;
  for (const inc of incidents) {
    const evalInc = evaluateMaritimeIncident(inc, nowMs);
    if (evalInc.flagOverdue || evalInc.classOverdue) overdueIncidentCount += 1;
    if (evalInc.blockers.length > 0) {
      blockers.push({
        code: 'MARITIME_INCIDENT_BLOCKER',
        ref: inc.id,
        message: evalInc.blockers.join('; '),
      });
    }
  }

  // 6. Marine OEM & Shipyard Supply-Chain UR E27 Vendors
  const oems = (state.oemVendors || []).filter((o) => o.vesselId === vesselId || o.vesselId === 'FLEET');
  for (const oem of oems) {
    if (oem.status !== 'APPROVED') {
      blockers.push({
        code: 'MARINE_OEM_UNAPPROVED',
        ref: oem.id,
        message: `Marine OEM / Integrator "${oem.vendorName}" is ${oem.status} (UR E27 supply-chain approval required)`,
      });
    } else if (!oem.signedFirmwarePolicy || !oem.psirt72hSla) {
      warnings.push(`OEM "${oem.vendorName}" missing recommended PSIRT 72h SLA or signed firmware attestation`);
    }
  }

  // 7. Governance Sailing / Shipyard Delivery Freeze
  const vesselFreeze = (state.freezes || []).find(
    (f) => f.active && (f.vesselId === vesselId || f.vesselId === 'ALL')
  );

  let decision = 'PASS';
  if (vesselFreeze) {
    decision = 'FROZEN';
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
  }

  const verifiedControlsCount = controls.filter((c) => c.status === 'VERIFIED').length;
  const controlScorePct = controls.length > 0 ? Math.round((verifiedControlsCount / controls.length) * 100) : 100;

  const exposure = calculateMaritimeExposure(vessel, {
    blockerCount: blockers.length,
    overdueIncidentCount,
  });

  return {
    vesselId: vessel.id,
    vesselName: vessel.name,
    imoNumber: vessel.imoNumber,
    mmsi: vessel.mmsi,
    classSociety: vessel.classSociety,
    flagState: vessel.flagState,
    complianceTier: vessel.complianceTier,
    decision,
    frozen: Boolean(vesselFreeze),
    freezeReason: vesselFreeze ? vesselFreeze.reason : null,
    controlScorePct,
    controlsVerified: verifiedControlsCount,
    controlsTotal: controls.length,
    cbsTotal: cbsList.length,
    activeWaiversCount: activeWaivers.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function buildFleetOverview(state, actor) {
  const scope = actor && actor.classScope ? String(actor.classScope).toUpperCase() : 'ALL';
  const vessels = (state.vessels || []).filter(
    (v) => scope === 'ALL' || String(v.classSociety).toUpperCase() === scope
  );

  const gates = vessels.map((v) => evaluateVesselGate(state, v.id));
  let passCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalCbs = 0;

  for (const g of gates) {
    if (g.decision === 'PASS') passCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureUsdCents);
    totalCbs += g.cbsTotal;
  }

  const openIncidents = (state.incidents || []).filter(
    (i) =>
      i.status !== 'CLOSED' &&
      (scope === 'ALL' || String(i.classSociety).toUpperCase() === scope)
  ).length;

  const pendingOems = (state.oemVendors || []).filter(
    (o) =>
      o.status !== 'APPROVED' &&
      (scope === 'ALL' || String(o.classSociety).toUpperCase() === scope)
  ).length;

  return {
    classScope: scope,
    totalVessels: vessels.length,
    vesselsPassed: passCount,
    vesselsBlocked: blockedCount,
    vesselsFrozen: frozenCount,
    totalCbsSystems: totalCbs,
    openIncidents,
    pendingOemVendors: pendingOems,
    vaultRecords: ((state.vault && state.vault.records) || []).filter(
      (r) => !r.shredded && (scope === 'ALL' || String(r.classSociety).toUpperCase() === scope)
    ).length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    fleetGates: gates,
    generatedAt: new Date().toISOString(),
  };
}

function runFleetRadar(state, actor, nowMs = Date.now()) {
  const overview = buildFleetOverview(state, actor);
  const alerts = [];

  for (const gate of overview.fleetGates) {
    for (const b of gate.blockers) {
      alerts.push({
        severity: b.code.includes('INCIDENT') || b.code.includes('SEATRIAL') ? 'CRITICAL' : 'HIGH',
        vesselId: gate.vesselId,
        imoNumber: gate.imoNumber,
        classSociety: gate.classSociety,
        code: b.code,
        ref: b.ref,
        message: b.message,
      });
    }
  }

  const payload = {
    type: 'MARSEC_FLEET_POSTURE_RADAR',
    classScope: overview.classScope,
    totalVessels: overview.totalVessels,
    vesselsPassed: overview.vesselsPassed,
    vesselsBlocked: overview.vesselsBlocked,
    vesselsFrozen: overview.vesselsFrozen,
    alertsCount: alerts.length,
    totalExposureUsdCents: overview.totalExposureUsdCents,
    totalExposureFormatted: overview.totalExposureFormatted,
    runBy: actor ? actor.id : 'system',
    runAt: new Date(nowMs).toISOString(),
  };

  const cert = signCertificate(state, 'MSPR1', payload);

  const report = {
    ...payload,
    alerts,
    certificate: cert.token,
    kid: cert.kid,
  };

  if (!Array.isArray(state.radarRuns)) state.radarRuns = [];
  state.radarRuns.unshift(report);
  state.radarRuns = state.radarRuns.slice(0, 50);

  return report;
}

module.exports = {
  evaluateVesselGate,
  buildFleetOverview,
  runFleetRadar,
};
