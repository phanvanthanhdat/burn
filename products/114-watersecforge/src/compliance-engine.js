'use strict';

const {
  evaluateWaterOtAsset,
  evaluateSanitarySurveyOrRra,
  evaluateOtAccessOrPatch,
  evaluateWaterIncident,
  calculateWaterExposure,
  formatUsdCents,
} = require('./watersec-engine');
const { signCertificate } = require('./security');

// Statutory non-waivable controls: 24h CISA/EPA/WaterISAC Incident Reporting & Manual Island-Mode Safe Water Operations
const NON_WAIVABLE_CODES = new Set(['EPA-INC-1', 'EPA-INC-2']);

function evaluateUtilityGate(state, utilityId, nowMs = Date.now()) {
  const utility = (state.utilities || []).find((u) => u.id === utilityId);
  if (!utility) {
    const err = new Error(`Water utility "${utilityId}" not found`);
    err.status = 404;
    err.code = 'UTILITY_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.utilityId === utilityId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > nowMs)
  );
  const expiredWaivers = (state.waivers || []).filter(
    (w) =>
      w.utilityId === utilityId &&
      w.status === 'APPROVED' &&
      w.expiresAt &&
      new Date(w.expiresAt).getTime() <= nowMs
  );
  const waivedCodes = new Set(activeWaivers.map((w) => String(w.waivedRef || '').toUpperCase()));

  for (const ew of expiredWaivers) {
    blockers.push({
      code: 'EXPIRED_EPA_COMPLIANCE_SCHEDULE',
      ref: ew.id,
      message: `EPA Compliance Schedule / Waiver "${ew.id}" (${ew.waivedRef}) expired on ${ew.expiresAt}`,
    });
  }

  // 1. EPA AWIA §2013, 8-Category Sanitary Survey & CISA Water Sector Controls
  const controls = (state.controls || []).filter((c) => c.utilityId === utilityId);
  const failingControls = controls.filter(
    (c) => c.mandatory && c.status !== 'VERIFIED' && !waivedCodes.has(String(c.code).toUpperCase())
  );
  for (const fc of failingControls) {
    blockers.push({
      code: 'EPA_AWIA_CONTROL_GAP',
      ref: fc.code,
      message: `Mandatory control ${fc.code} (${fc.pillar}) is ${fc.status}: ${fc.title}`,
    });
  }

  // 2. Chemical-Dosing PLCs & Water OT SCADA Assets
  const otAssets = (state.otAssets || []).filter((a) => a.utilityId === utilityId);
  if (utility.awiaMandatory && otAssets.length === 0) {
    blockers.push({
      code: 'NO_WATER_OT_ASSETS_REGISTERED',
      ref: utilityId,
      message: 'AWIA/NIS2-regulated water utility has zero registered SCADA / Chemical-Dosing PLC assets',
    });
  }
  for (const asset of otAssets) {
    const ev = evaluateWaterOtAsset(asset);
    if (!ev.compliant && !waivedCodes.has(String(asset.id).toUpperCase())) {
      blockers.push({
        code: 'WATER_OT_ASSET_INTERLOCK_GAP',
        ref: asset.id,
        message: `Water OT Asset "${asset.name}" (${asset.assetType}): ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 3. AWIA 5-Year RRA / 6-Month ERP & EPA 8-Category Sanitary Surveys
  const surveys = (state.surveys || []).filter((s) => s.utilityId === utilityId);
  if (utility.awiaMandatory && surveys.length === 0) {
    blockers.push({
      code: 'NO_RRA_SANITARY_SURVEY_RECORD',
      ref: utilityId,
      message: 'No AWIA §2013 5-year RRA/ERP certification or EPA Sanitary Survey recorded',
    });
  }
  for (const srv of surveys) {
    const ev = evaluateSanitarySurveyOrRra(srv);
    if (!ev.ready && !waivedCodes.has(String(srv.id).toUpperCase())) {
      blockers.push({
        code: 'RRA_SANITARY_SURVEY_BLOCKED',
        ref: srv.id,
        message: `${ev.stage} "${srv.title}": ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 4. Water SCADA Integrator Remote Sessions & CISA KEV / Water OT Patch SLAs
  const accessItems = (state.otAccessItems || []).filter((m) => m.utilityId === utilityId);
  for (const item of accessItems) {
    const ev = evaluateOtAccessOrPatch(item, nowMs);
    if (!ev.compliant && !waivedCodes.has(String(item.id).toUpperCase())) {
      blockers.push({
        code: ev.kind === 'WATER_OT_PATCH' ? 'WATER_OT_PATCH_SLA_BREACH' : 'INTEGRATOR_REMOTE_ACCESS_VIOLATION',
        ref: item.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 5. 24-Hour CISA / EPA / WaterISAC & EU NIS2 Cyber Incident Studio
  const incidents = (state.incidents || []).filter((i) => i.utilityId === utilityId);
  let overdueIncidentCount = 0;
  for (const inc of incidents) {
    const ev = evaluateWaterIncident(inc, nowMs);
    if (ev.cisaWaterIsacOverdue || ev.epaPrimacyOverdue) overdueIncidentCount += 1;
    if (ev.blockers.length > 0) {
      blockers.push({
        code: 'WATER_CYBER_INCIDENT_BLOCKER',
        ref: inc.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 6. Water SCADA Integrators & Telemetry Vendors
  const integrators = (state.scadaIntegrators || []).filter(
    (v) => v.utilityId === utilityId || v.utilityId === 'UTILITY_ALL'
  );
  for (const v of integrators) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'SCADA_INTEGRATOR_UNAPPROVED',
        ref: v.id,
        message: `Water SCADA Integrator "${v.vendorName}" is ${v.status} (Utility CISO approval required)`,
      });
    } else if (!v.signedFirmwarePolicy || !v.waterIsac24hSla) {
      warnings.push(`Integrator "${v.vendorName}" missing recommended 24h WaterISAC/CISA advisory SLA or signed firmware attestation`);
    }
  }

  // 7. Governance SCADA / Chemical-Dosing Change Freeze
  const utilityFreeze = (state.freezes || []).find(
    (f) => f.active && (f.utilityId === utilityId || f.utilityId === 'ALL')
  );

  let decision = 'PASS';
  if (utilityFreeze) {
    decision = 'FROZEN';
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
  }

  const verifiedControlsCount = controls.filter((c) => c.status === 'VERIFIED').length;
  const controlScorePct = controls.length > 0 ? Math.round((verifiedControlsCount / controls.length) * 100) : 100;

  const exposure = calculateWaterExposure(utility, {
    blockerCount: blockers.length,
    overdueIncidentCount,
  });

  return {
    utilityId: utility.id,
    utilityName: utility.name,
    pwsid: utility.pwsid,
    npdesPermitId: utility.npdesPermitId,
    epaRegion: utility.epaRegion,
    leadRegulator: utility.leadRegulator,
    utilityDomain: utility.utilityDomain,
    statuteRef: utility.statuteRef,
    awiaTier: utility.awiaTier,
    populationServed: utility.populationServed,
    decision,
    frozen: Boolean(utilityFreeze),
    freezeReason: utilityFreeze ? utilityFreeze.reason : null,
    controlScorePct,
    controlsVerified: verifiedControlsCount,
    controlsTotal: controls.length,
    otAssetsTotal: otAssets.length,
    activeWaiversCount: activeWaivers.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function buildDistrictOverview(state, actor) {
  const scope = actor && actor.regionScope ? String(actor.regionScope).toUpperCase() : 'ALL';
  const utilities = (state.utilities || []).filter(
    (u) => scope === 'ALL' || String(u.epaRegion).toUpperCase() === scope
  );

  const gates = utilities.map((u) => evaluateUtilityGate(state, u.id));
  let passCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalOtAssets = 0;
  let totalPopulationServed = 0;

  for (const g of gates) {
    if (g.decision === 'PASS') passCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureUsdCents);
    totalOtAssets += g.otAssetsTotal;
    totalPopulationServed += Number(g.populationServed || 0);
  }

  const openIncidents = (state.incidents || []).filter(
    (i) =>
      i.status !== 'CLOSED' &&
      (scope === 'ALL' || String(i.epaRegion).toUpperCase() === scope)
  ).length;

  const pendingIntegrators = (state.scadaIntegrators || []).filter(
    (v) =>
      v.status !== 'APPROVED' &&
      (scope === 'ALL' || String(v.epaRegion).toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    totalUtilities: utilities.length,
    utilitiesPassed: passCount,
    utilitiesBlocked: blockedCount,
    utilitiesFrozen: frozenCount,
    totalOtAssets,
    totalPopulationServed,
    openIncidents,
    pendingScadaIntegrators: pendingIntegrators,
    vaultRecords: ((state.vault && state.vault.records) || []).filter(
      (r) => !r.shredded && (scope === 'ALL' || String(r.epaRegion).toUpperCase() === scope)
    ).length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    utilityGates: gates,
    generatedAt: new Date().toISOString(),
  };
}

function runUtilityRadar(state, actor, nowMs = Date.now()) {
  const overview = buildDistrictOverview(state, actor);
  const alerts = [];

  for (const gate of overview.utilityGates) {
    for (const b of gate.blockers) {
      alerts.push({
        severity:
          b.code.includes('INCIDENT') || b.code.includes('INTERLOCK') || b.code.includes('SURVEY')
            ? 'CRITICAL'
            : 'HIGH',
        utilityId: gate.utilityId,
        pwsid: gate.pwsid,
        npdesPermitId: gate.npdesPermitId,
        epaRegion: gate.epaRegion,
        code: b.code,
        ref: b.ref,
        message: b.message,
      });
    }
  }

  const payload = {
    type: 'WATERSEC_UTILITY_POSTURE_RADAR',
    regionScope: overview.regionScope,
    totalUtilities: overview.totalUtilities,
    utilitiesPassed: overview.utilitiesPassed,
    utilitiesBlocked: overview.utilitiesBlocked,
    utilitiesFrozen: overview.utilitiesFrozen,
    alertsCount: alerts.length,
    totalExposureUsdCents: overview.totalExposureUsdCents,
    totalExposureFormatted: overview.totalExposureFormatted,
    runBy: actor ? actor.id : 'system',
    runAt: new Date(nowMs).toISOString(),
  };

  const cert = signCertificate(state, 'WSPR1', payload);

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
  evaluateUtilityGate,
  buildDistrictOverview,
  runUtilityRadar,
};
