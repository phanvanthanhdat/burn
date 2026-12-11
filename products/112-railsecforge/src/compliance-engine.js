'use strict';

const {
  evaluateZoneConduit,
  evaluateIsaRelease,
  evaluateMaintenanceOrPatch,
  evaluateRailIncident,
  calculateRailExposure,
  formatEurCents,
} = require('./railsec-engine');
const { signCertificate } = require('./security');

const NON_WAIVABLE_CODES = new Set(['TS50701-SI-1', 'TS50701-DR-3']);

function evaluateSucGate(state, sucId, nowMs = Date.now()) {
  const suc = (state.sucs || []).find((s) => s.id === sucId);
  if (!suc) {
    const err = new Error(`Railway SuC "${sucId}" not found`);
    err.status = 404;
    err.code = 'SUC_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.sucId === sucId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > nowMs)
  );
  const expiredWaivers = (state.waivers || []).filter(
    (w) =>
      w.sucId === sucId &&
      w.status === 'APPROVED' &&
      w.expiresAt &&
      new Date(w.expiresAt).getTime() <= nowMs
  );
  const waivedCodes = new Set(activeWaivers.map((w) => String(w.waivedRef || '').toUpperCase()));

  for (const ew of expiredWaivers) {
    blockers.push({
      code: 'EXPIRED_ISA_DISPENSATION',
      ref: ew.id,
      message: `ISA dispensation waiver "${ew.id}" (${ew.waivedRef}) expired on ${ew.expiresAt}`,
    });
  }

  // 1. CENELEC TS 50701 Controls
  const controls = (state.controls || []).filter((c) => c.sucId === sucId);
  const failingControls = controls.filter(
    (c) => c.mandatory && c.status !== 'VERIFIED' && !waivedCodes.has(String(c.code).toUpperCase())
  );
  for (const fc of failingControls) {
    blockers.push({
      code: 'TS50701_CONTROL_GAP',
      ref: fc.code,
      message: `Mandatory control ${fc.code} (${fc.pillar}) is ${fc.status}: ${fc.title}`,
    });
  }

  // 2. IEC 62443-4-2 Zones & Conduits (SL-T vs SL-A)
  const zones = (state.zones || []).filter((z) => z.sucId === sucId);
  if (suc.isSilCritical && zones.length === 0) {
    blockers.push({
      code: 'NO_ZONES_REGISTERED',
      ref: sucId,
      message: 'SIL-3/SIL-4 railway SuC has zero registered IEC 62443 zones/conduits',
    });
  }
  for (const z of zones) {
    const evalZone = evaluateZoneConduit(z);
    if (!evalZone.compliant && !waivedCodes.has(String(z.id).toUpperCase())) {
      blockers.push({
        code: 'ZONE_CONDUIT_SLA_DEFICIT',
        ref: z.id,
        message: `Zone "${z.name}" (${z.zoneType}): ${evalZone.blockers.join('; ')}`,
      });
    }
  }

  // 3. ETCS / CBTC ISA Software & Wayside Release Gate
  const releases = (state.isaReleases || []).filter((r) => r.sucId === sucId);
  if (suc.isSilCritical && releases.length === 0) {
    blockers.push({
      code: 'NO_ISA_RELEASE_RECORD',
      ref: sucId,
      message: 'No CENELEC TS 50701 V-model FAT/SAT/ISA Security Case release recorded',
    });
  }
  for (const rel of releases) {
    const evalRel = evaluateIsaRelease(rel);
    if (!evalRel.ready && !waivedCodes.has(String(rel.id).toUpperCase())) {
      blockers.push({
        code: 'ISA_RELEASE_BLOCKED',
        ref: rel.id,
        message: `${evalRel.stage} "${rel.title}": ${evalRel.blockers.join('; ')}`,
      });
    }
  }

  // 4. Depot/Wayside Remote Maintenance Sessions & Rail OT Patch SLAs
  const maintList = (state.maintenanceItems || []).filter((m) => m.sucId === sucId);
  for (const m of maintList) {
    const evalM = evaluateMaintenanceOrPatch(m, nowMs);
    if (!evalM.compliant && !waivedCodes.has(String(m.id).toUpperCase())) {
      blockers.push({
        code: evalM.kind === 'RAIL_OT_PATCH' ? 'RAIL_OT_PATCH_SLA_BREACH' : 'DEPOT_MAINTENANCE_VIOLATION',
        ref: m.id,
        message: evalM.blockers.join('; '),
      });
    }
  }

  // 5. 24h NIS2 Rail CSIRT & 72h ERA/NSA Cyber Incidents
  const incidents = (state.incidents || []).filter((i) => i.sucId === sucId);
  let overdueIncidentCount = 0;
  for (const inc of incidents) {
    const evalInc = evaluateRailIncident(inc, nowMs);
    if (evalInc.csirtOverdue || evalInc.eraOverdue) overdueIncidentCount += 1;
    if (evalInc.blockers.length > 0) {
      blockers.push({
        code: 'RAIL_INCIDENT_BLOCKER',
        ref: inc.id,
        message: evalInc.blockers.join('; '),
      });
    }
  }

  // 6. Signalling / Rolling-Stock OEM Supply-Chain (IEC 62443-4-1)
  const oems = (state.oemSuppliers || []).filter((o) => o.sucId === sucId || o.sucId === 'CORRIDOR_ALL');
  for (const oem of oems) {
    if (oem.status !== 'APPROVED') {
      blockers.push({
        code: 'SIGNALLING_OEM_UNAPPROVED',
        ref: oem.id,
        message: `Signalling / Rolling-Stock OEM "${oem.supplierName}" is ${oem.status} (IEC 62443-4-1 approval required)`,
      });
    } else if (!oem.signedFirmwarePolicy || !oem.psirt72hSla) {
      warnings.push(`OEM "${oem.supplierName}" missing recommended PSIRT 72h SLA or signed firmware attestation`);
    }
  }

  // 7. Governance Corridor / Revenue-Service Freeze
  const sucFreeze = (state.freezes || []).find(
    (f) => f.active && (f.sucId === sucId || f.sucId === 'ALL')
  );

  let decision = 'PASS';
  if (sucFreeze) {
    decision = 'FROZEN';
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
  }

  const verifiedControlsCount = controls.filter((c) => c.status === 'VERIFIED').length;
  const controlScorePct = controls.length > 0 ? Math.round((verifiedControlsCount / controls.length) * 100) : 100;

  const exposure = calculateRailExposure(suc, {
    blockerCount: blockers.length,
    overdueIncidentCount,
  });

  return {
    sucId: suc.id,
    sucName: suc.name,
    uicEvn: suc.uicEvn,
    rinfCorridorId: suc.rinfCorridorId,
    assessorBody: suc.assessorBody,
    nationalAuthority: suc.nationalAuthority,
    railDomain: suc.railDomain,
    safetyIntegrityLevel: suc.safetyIntegrityLevel,
    targetSlT: suc.targetSlT,
    complianceTier: suc.complianceTier,
    decision,
    frozen: Boolean(sucFreeze),
    freezeReason: sucFreeze ? sucFreeze.reason : null,
    controlScorePct,
    controlsVerified: verifiedControlsCount,
    controlsTotal: controls.length,
    zonesTotal: zones.length,
    activeWaiversCount: activeWaivers.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function buildCorridorOverview(state, actor) {
  const scope = actor && actor.assessorScope ? String(actor.assessorScope).toUpperCase() : 'ALL';
  const sucs = (state.sucs || []).filter(
    (s) => scope === 'ALL' || String(s.assessorBody).toUpperCase() === scope
  );

  const gates = sucs.map((s) => evaluateSucGate(state, s.id));
  let passCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalZones = 0;

  for (const g of gates) {
    if (g.decision === 'PASS') passCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureEurCents);
    totalZones += g.zonesTotal;
  }

  const openIncidents = (state.incidents || []).filter(
    (i) =>
      i.status !== 'CLOSED' &&
      (scope === 'ALL' || String(i.assessorBody).toUpperCase() === scope)
  ).length;

  const pendingOems = (state.oemSuppliers || []).filter(
    (o) =>
      o.status !== 'APPROVED' &&
      (scope === 'ALL' || String(o.assessorBody).toUpperCase() === scope)
  ).length;

  return {
    assessorScope: scope,
    totalSucs: sucs.length,
    sucsPassed: passCount,
    sucsBlocked: blockedCount,
    sucsFrozen: frozenCount,
    totalZones,
    openIncidents,
    pendingOemSuppliers: pendingOems,
    vaultRecords: ((state.vault && state.vault.records) || []).filter(
      (r) => !r.shredded && (scope === 'ALL' || String(r.assessorBody).toUpperCase() === scope)
    ).length,
    totalExposureEurCents: totalExposureCents.toString(),
    totalExposureFormatted: formatEurCents(totalExposureCents),
    corridorGates: gates,
    generatedAt: new Date().toISOString(),
  };
}

function runCorridorRadar(state, actor, nowMs = Date.now()) {
  const overview = buildCorridorOverview(state, actor);
  const alerts = [];

  for (const gate of overview.corridorGates) {
    for (const b of gate.blockers) {
      alerts.push({
        severity: b.code.includes('INCIDENT') || b.code.includes('ISA_RELEASE') ? 'CRITICAL' : 'HIGH',
        sucId: gate.sucId,
        uicEvn: gate.uicEvn,
        rinfCorridorId: gate.rinfCorridorId,
        assessorBody: gate.assessorBody,
        code: b.code,
        ref: b.ref,
        message: b.message,
      });
    }
  }

  const payload = {
    type: 'RAILSEC_CORRIDOR_POSTURE_RADAR',
    assessorScope: overview.assessorScope,
    totalSucs: overview.totalSucs,
    sucsPassed: overview.sucsPassed,
    sucsBlocked: overview.sucsBlocked,
    sucsFrozen: overview.sucsFrozen,
    alertsCount: alerts.length,
    totalExposureEurCents: overview.totalExposureEurCents,
    totalExposureFormatted: overview.totalExposureFormatted,
    runBy: actor ? actor.id : 'system',
    runAt: new Date(nowMs).toISOString(),
  };

  const cert = signCertificate(state, 'RSPR1', payload);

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
  NON_WAIVABLE_CODES,
  evaluateSucGate,
  buildCorridorOverview,
  runCorridorRadar,
};
