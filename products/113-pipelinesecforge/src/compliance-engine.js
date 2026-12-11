'use strict';

const {
  evaluateCcsSystem,
  evaluateCapAssessment,
  evaluateOtAccessOrPatch,
  evaluatePipelineIncident,
  calculatePipelineExposure,
  formatUsdCents,
} = require('./pipesec-engine');
const { signCertificate } = require('./security');

// Statutory TSA SD-02E / SD-01D non-waivable controls: CCRP Island-Mode Disconnect & 24h CISA Incident Reporting
const NON_WAIVABLE_CODES = new Set(['TSA-CCRP-1', 'TSA-CCRP-2']);

function evaluateCorridorGate(state, corridorId, nowMs = Date.now()) {
  const corridor = (state.corridors || []).find((c) => c.id === corridorId);
  if (!corridor) {
    const err = new Error(`Pipeline corridor "${corridorId}" not found`);
    err.status = 404;
    err.code = 'CORRIDOR_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.corridorId === corridorId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > nowMs)
  );
  const expiredWaivers = (state.waivers || []).filter(
    (w) =>
      w.corridorId === corridorId &&
      w.status === 'APPROVED' &&
      w.expiresAt &&
      new Date(w.expiresAt).getTime() <= nowMs
  );
  const waivedCodes = new Set(activeWaivers.map((w) => String(w.waivedRef || '').toUpperCase()));

  for (const ew of expiredWaivers) {
    blockers.push({
      code: 'EXPIRED_TSA_ALT_MEASURE',
      ref: ew.id,
      message: `TSA Alternative Measure "${ew.id}" (${ew.waivedRef}) expired on ${ew.expiresAt}`,
    });
  }

  // 1. TSA SD Pipeline-2021-02E & API 1164 Mandatory Controls
  const controls = (state.controls || []).filter((c) => c.corridorId === corridorId);
  const failingControls = controls.filter(
    (c) => c.mandatory && c.status !== 'VERIFIED' && !waivedCodes.has(String(c.code).toUpperCase())
  );
  for (const fc of failingControls) {
    blockers.push({
      code: 'TSA_SD02E_CONTROL_GAP',
      ref: fc.code,
      message: `Mandatory control ${fc.code} (${fc.pillar}) is ${fc.status}: ${fc.title}`,
    });
  }

  // 2. Critical Cyber Systems (CCS) & API 1164 Segmentation / MFA Gate
  const ccsList = (state.ccsSystems || []).filter((s) => s.corridorId === corridorId);
  if (corridor.tsaDesignatedCritical && ccsList.length === 0) {
    blockers.push({
      code: 'NO_CCS_REGISTERED',
      ref: corridorId,
      message: 'TSA-designated critical pipeline corridor has zero registered Critical Cyber Systems (CCS)',
    });
  }
  for (const ccs of ccsList) {
    const ev = evaluateCcsSystem(ccs);
    if (!ev.compliant && !waivedCodes.has(String(ccs.id).toUpperCase())) {
      blockers.push({
        code: 'CCS_SEGMENTATION_ACP_GAP',
        ref: ccs.id,
        message: `CCS "${ccs.name}" (${ccs.assetType}): ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 3. Rolling CAP 1/3 Annual Audits & CCRP Manual Island-Mode Drills
  const assessments = (state.assessments || []).filter((a) => a.corridorId === corridorId);
  if (corridor.tsaDesignatedCritical && assessments.length === 0) {
    blockers.push({
      code: 'NO_CAP_CCRP_RECORD',
      ref: corridorId,
      message: 'No TSA CAP 1/3 annual audit or CCRP manual island-mode drill recorded',
    });
  }
  for (const asm of assessments) {
    const ev = evaluateCapAssessment(asm);
    if (!ev.ready && !waivedCodes.has(String(asm.id).toUpperCase())) {
      blockers.push({
        code: 'CAP_CCRP_GATE_BLOCKED',
        ref: asm.id,
        message: `${ev.stage} "${asm.title}": ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 4. Vendor SCADA Remote Sessions & Pipeline OT Patch SLAs
  const accessItems = (state.otAccessItems || []).filter((m) => m.corridorId === corridorId);
  for (const item of accessItems) {
    const ev = evaluateOtAccessOrPatch(item, nowMs);
    if (!ev.compliant && !waivedCodes.has(String(item.id).toUpperCase())) {
      blockers.push({
        code: ev.kind === 'PIPELINE_OT_PATCH' ? 'PIPELINE_OT_PATCH_SLA_BREACH' : 'VENDOR_REMOTE_ACCESS_VIOLATION',
        ref: item.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 5. 24-Hour CISA & TSA Cybersecurity Coordinator Incident Studio
  const incidents = (state.incidents || []).filter((i) => i.corridorId === corridorId);
  let overdueIncidentCount = 0;
  for (const inc of incidents) {
    const ev = evaluatePipelineIncident(inc, nowMs);
    if (ev.cisaOverdue || ev.tsaCoordOverdue) overdueIncidentCount += 1;
    if (ev.blockers.length > 0) {
      blockers.push({
        code: 'PIPELINE_INCIDENT_BLOCKER',
        ref: inc.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 6. SCADA / Pipeline OT Vendors (API 1164 Supply-Chain)
  const vendors = (state.scadaVendors || []).filter(
    (v) => v.corridorId === corridorId || v.corridorId === 'CORRIDOR_ALL'
  );
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'SCADA_VENDOR_UNAPPROVED',
        ref: v.id,
        message: `SCADA / OT Vendor "${v.vendorName}" is ${v.status} (Pipeline CISO approval required)`,
      });
    } else if (!v.signedFirmwarePolicy || !v.cisa24hAdvisorySla) {
      warnings.push(`Vendor "${v.vendorName}" missing recommended 24h CISA/PSIRT advisory SLA or signed firmware attestation`);
    }
  }

  // 7. Governance Corridor Dispatch / SCADA Release Freeze
  const corridorFreeze = (state.freezes || []).find(
    (f) => f.active && (f.corridorId === corridorId || f.corridorId === 'ALL')
  );

  let decision = 'PASS';
  if (corridorFreeze) {
    decision = 'FROZEN';
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
  }

  const verifiedControlsCount = controls.filter((c) => c.status === 'VERIFIED').length;
  const controlScorePct = controls.length > 0 ? Math.round((verifiedControlsCount / controls.length) * 100) : 100;

  const exposure = calculatePipelineExposure(corridor, {
    blockerCount: blockers.length,
    overdueIncidentCount,
  });

  return {
    corridorId: corridor.id,
    corridorName: corridor.name,
    phmsaOpid: corridor.phmsaOpid,
    api1164ZoneId: corridor.api1164ZoneId,
    tsaRegion: corridor.tsaRegion,
    leadRegulator: corridor.leadRegulator,
    pipelineDomain: corridor.pipelineDomain,
    cfrPart: corridor.cfrPart,
    complianceTier: corridor.complianceTier,
    decision,
    frozen: Boolean(corridorFreeze),
    freezeReason: corridorFreeze ? corridorFreeze.reason : null,
    controlScorePct,
    controlsVerified: verifiedControlsCount,
    controlsTotal: controls.length,
    ccsTotal: ccsList.length,
    activeWaiversCount: activeWaivers.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function buildFleetOverview(state, actor) {
  const scope = actor && actor.regionScope ? String(actor.regionScope).toUpperCase() : 'ALL';
  const corridors = (state.corridors || []).filter(
    (c) => scope === 'ALL' || String(c.tsaRegion).toUpperCase() === scope
  );

  const gates = corridors.map((c) => evaluateCorridorGate(state, c.id));
  let passCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalCcs = 0;

  for (const g of gates) {
    if (g.decision === 'PASS') passCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureUsdCents);
    totalCcs += g.ccsTotal;
  }

  const openIncidents = (state.incidents || []).filter(
    (i) =>
      i.status !== 'CLOSED' &&
      (scope === 'ALL' || String(i.tsaRegion).toUpperCase() === scope)
  ).length;

  const pendingVendors = (state.scadaVendors || []).filter(
    (v) =>
      v.status !== 'APPROVED' &&
      (scope === 'ALL' || String(v.tsaRegion).toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    totalCorridors: corridors.length,
    corridorsPassed: passCount,
    corridorsBlocked: blockedCount,
    corridorsFrozen: frozenCount,
    totalCcsSystems: totalCcs,
    openIncidents,
    pendingScadaVendors: pendingVendors,
    vaultRecords: ((state.vault && state.vault.records) || []).filter(
      (r) => !r.shredded && (scope === 'ALL' || String(r.tsaRegion).toUpperCase() === scope)
    ).length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    corridorGates: gates,
    generatedAt: new Date().toISOString(),
  };
}

function runCorridorRadar(state, actor, nowMs = Date.now()) {
  const overview = buildFleetOverview(state, actor);
  const alerts = [];

  for (const gate of overview.corridorGates) {
    for (const b of gate.blockers) {
      alerts.push({
        severity: b.code.includes('INCIDENT') || b.code.includes('CAP_CCRP') ? 'CRITICAL' : 'HIGH',
        corridorId: gate.corridorId,
        phmsaOpid: gate.phmsaOpid,
        api1164ZoneId: gate.api1164ZoneId,
        tsaRegion: gate.tsaRegion,
        code: b.code,
        ref: b.ref,
        message: b.message,
      });
    }
  }

  const payload = {
    type: 'PIPESEC_CORRIDOR_POSTURE_RADAR',
    regionScope: overview.regionScope,
    totalCorridors: overview.totalCorridors,
    corridorsPassed: overview.corridorsPassed,
    corridorsBlocked: overview.corridorsBlocked,
    corridorsFrozen: overview.corridorsFrozen,
    alertsCount: alerts.length,
    totalExposureUsdCents: overview.totalExposureUsdCents,
    totalExposureFormatted: overview.totalExposureFormatted,
    runBy: actor ? actor.id : 'system',
    runAt: new Date(nowMs).toISOString(),
  };

  const cert = signCertificate(state, 'PSPR1', payload);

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
  evaluateCorridorGate,
  buildFleetOverview,
  runCorridorRadar,
};
