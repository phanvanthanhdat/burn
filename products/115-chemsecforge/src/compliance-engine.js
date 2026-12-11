'use strict';

const {
  evaluateSisAsset,
  evaluatePhaOrSspReview,
  evaluateMocOrPatchItem,
  evaluateChemIncident,
  calculateChemExposure,
  formatUsdCents,
} = require('./chemsec-engine');
const { signCertificate } = require('./security');

// Statutory non-waivable controls: 15m NRC / 24h CISA Incident Reporting & Hardwired ESD Manual Safe-State
const NON_WAIVABLE_CODES = new Set(['CHEM-INC-1', 'CHEM-INC-2']);

function evaluateFacilityGate(state, facilityId, nowMs = Date.now()) {
  const facility = (state.facilities || []).find((f) => f.id === facilityId);
  if (!facility) {
    const err = new Error(`Chemical facility "${facilityId}" not found`);
    err.status = 404;
    err.code = 'FACILITY_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.facilityId === facilityId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > nowMs)
  );
  const expiredWaivers = (state.waivers || []).filter(
    (w) =>
      w.facilityId === facilityId &&
      w.status === 'APPROVED' &&
      w.expiresAt &&
      new Date(w.expiresAt).getTime() <= nowMs
  );
  const waivedCodes = new Set(activeWaivers.map((w) => String(w.waivedRef || '').toUpperCase()));

  for (const ew of expiredWaivers) {
    blockers.push({
      code: 'EXPIRED_CFATS_RMP_WAIVER',
      ref: ew.id,
      message: `DHS CFATS / EPA RMP Remediation Schedule Waiver "${ew.id}" (${ew.waivedRef}) expired on ${ew.expiresAt}`,
    });
  }

  // 1. 12 Mandatory DHS CFATS RBPS 8/12, EPA RMP & IEC 61511 Controls
  const controls = (state.controls || []).filter((c) => c.facilityId === facilityId);
  const failingControls = controls.filter(
    (c) => c.mandatory && c.status !== 'VERIFIED' && !waivedCodes.has(String(c.code).toUpperCase())
  );
  for (const fc of failingControls) {
    blockers.push({
      code: 'CFATS_RMP_CONTROL_GAP',
      ref: fc.code,
      message: `Mandatory control ${fc.code} (${fc.pillar}) is ${fc.status}: ${fc.title}`,
    });
  }

  // 2. IEC 61511 Safety PLCs & BPCS/DCS OT Assets
  const sisAssets = (state.sisAssets || []).filter((a) => a.facilityId === facilityId);
  if (facility.cfatsMandatory && sisAssets.length === 0) {
    blockers.push({
      code: 'NO_SIS_OT_ASSETS_REGISTERED',
      ref: facilityId,
      message: 'CFATS/RMP/Seveso-regulated chemical facility has zero registered IEC 61511 SIS / BPCS OT assets',
    });
  }
  for (const asset of sisAssets) {
    const ev = evaluateSisAsset(asset);
    if (!ev.compliant && !waivedCodes.has(String(asset.id).toUpperCase())) {
      blockers.push({
        code: 'SIS_AIRGAP_KEYSWITCH_GAP',
        ref: asset.id,
        message: `SIS/OT Asset "${asset.name}" (${ev.silLevel}): ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 3. 5-Year EPA RMP Cyber-PHA, CFATS SSP & Hardwired ESD Drills
  const phaReviews = (state.phaReviews || []).filter((r) => r.facilityId === facilityId);
  if (facility.cfatsMandatory && phaReviews.length === 0) {
    blockers.push({
      code: 'NO_PHA_SSP_REVIEW_RECORD',
      ref: facilityId,
      message: 'No 5-year EPA RMP Cyber-PHA, CFATS SSP RBPS-8 inspection, or Hardwired ESD drill recorded',
    });
  }
  for (const rev of phaReviews) {
    const ev = evaluatePhaOrSspReview(rev);
    if (!ev.ready && !waivedCodes.has(String(rev.id).toUpperCase())) {
      blockers.push({
        code: 'PHA_SSP_ESD_GATE_BLOCKED',
        ref: rev.id,
        message: `${ev.stage} "${rev.title}": ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 4. SIS/DCS Management-of-Change (MOC) Maintenance Windows & CISA KEV OT Patch SLAs
  const mocItems = (state.mocPatchItems || []).filter((m) => m.facilityId === facilityId);
  for (const item of mocItems) {
    const ev = evaluateMocOrPatchItem(item, nowMs);
    if (!ev.compliant && !waivedCodes.has(String(item.id).toUpperCase())) {
      blockers.push({
        code: ev.kind === 'CHEM_OT_PATCH' ? 'CHEM_OT_PATCH_SLA_BREACH' : 'SIS_MOC_ACCESS_VIOLATION',
        ref: item.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 5. 15-Minute NRC/EPA & 24-Hour DHS CISA CFATS Cyber Incident Studio
  const incidents = (state.incidents || []).filter((i) => i.facilityId === facilityId);
  let overdueIncidentCount = 0;
  for (const inc of incidents) {
    const ev = evaluateChemIncident(inc, nowMs);
    if (ev.nrc15MinOverdue || ev.cisaCfats24hOverdue) overdueIncidentCount += 1;
    if (ev.blockers.length > 0) {
      blockers.push({
        code: 'CHEM_CYBER_INCIDENT_BLOCKER',
        ref: inc.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 6. SIS / DCS Integrators & Safety PLC Vendors
  const vendors = (state.sisVendors || []).filter(
    (v) => v.facilityId === facilityId || v.facilityId === 'FACILITY_ALL'
  );
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'SIS_VENDOR_UNAPPROVED',
        ref: v.id,
        message: `SIS/DCS Integrator "${v.vendorName}" is ${v.status} (Plant CISO / Process Safety Director approval required)`,
      });
    } else if (!v.rbps12PersonnelVetted || !v.signedFirmwarePolicy) {
      warnings.push(`Vendor "${v.vendorName}" missing recommended RBPS 12 Personnel Surety or signed safety firmware attestation`);
    }
  }

  // 7. Governance Reactor / SIS Logic Change Freeze
  const facilityFreeze = (state.freezes || []).find(
    (f) => f.active && (f.facilityId === facilityId || f.facilityId === 'ALL')
  );

  let decision = 'PASS';
  if (facilityFreeze) {
    decision = 'FROZEN';
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
  }

  const verifiedControlsCount = controls.filter((c) => c.status === 'VERIFIED').length;
  const controlScorePct = controls.length > 0 ? Math.round((verifiedControlsCount / controls.length) * 100) : 100;

  const exposure = calculateChemExposure(facility, {
    blockerCount: blockers.length,
    overdueIncidentCount,
  });

  return {
    facilityId: facility.id,
    facilityName: facility.name,
    epaRmpId: facility.epaRmpId,
    epaRmpFormatted: facility.epaRmpFormatted,
    primaryCoiCas: facility.primaryCoiCas,
    primaryCoiName: facility.primaryCoiName,
    coiQuantityLbs: facility.coiQuantityLbs,
    chemRegion: facility.chemRegion,
    leadRegulator: facility.leadRegulator,
    facilityDomain: facility.facilityDomain,
    statuteRef: facility.statuteRef,
    cfatsTier: facility.cfatsTier,
    rmpProgramLevel: facility.rmpProgramLevel,
    sisSilLevel: facility.sisSilLevel,
    decision,
    frozen: Boolean(facilityFreeze),
    freezeReason: facilityFreeze ? facilityFreeze.reason : null,
    controlScorePct,
    controlsVerified: verifiedControlsCount,
    controlsTotal: controls.length,
    sisAssetsTotal: sisAssets.length,
    activeWaiversCount: activeWaivers.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function buildComplexOverview(state, actor) {
  const scope = actor && actor.regionScope ? String(actor.regionScope).toUpperCase() : 'ALL';
  const facilities = (state.facilities || []).filter(
    (f) => scope === 'ALL' || String(f.chemRegion).toUpperCase() === scope
  );

  const gates = facilities.map((f) => evaluateFacilityGate(state, f.id));
  let passCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalSisAssets = 0;
  let totalCoiLbs = 0;

  for (const g of gates) {
    if (g.decision === 'PASS') passCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureUsdCents);
    totalSisAssets += g.sisAssetsTotal;
    totalCoiLbs += Number(g.coiQuantityLbs || 0);
  }

  const openIncidents = (state.incidents || []).filter(
    (i) =>
      i.status !== 'CLOSED' &&
      (scope === 'ALL' || String(i.chemRegion).toUpperCase() === scope)
  ).length;

  const pendingVendors = (state.sisVendors || []).filter(
    (v) =>
      v.status !== 'APPROVED' &&
      (scope === 'ALL' || String(v.chemRegion).toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    totalFacilities: facilities.length,
    facilitiesPassed: passCount,
    facilitiesBlocked: blockedCount,
    facilitiesFrozen: frozenCount,
    totalSisAssets,
    totalCoiLbs,
    openIncidents,
    pendingSisVendors: pendingVendors,
    vaultRecords: ((state.vault && state.vault.records) || []).filter(
      (r) => !r.shredded && (scope === 'ALL' || String(r.chemRegion).toUpperCase() === scope)
    ).length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    facilityGates: gates,
    generatedAt: new Date().toISOString(),
  };
}

function runFacilityRadar(state, actor, nowMs = Date.now()) {
  const overview = buildComplexOverview(state, actor);
  const alerts = [];

  for (const gate of overview.facilityGates) {
    for (const b of gate.blockers) {
      alerts.push({
        severity:
          b.code.includes('INCIDENT') || b.code.includes('KEYSWITCH') || b.code.includes('PHA')
            ? 'CRITICAL'
            : 'HIGH',
        facilityId: gate.facilityId,
        epaRmpId: gate.epaRmpId,
        primaryCoiCas: gate.primaryCoiCas,
        chemRegion: gate.chemRegion,
        code: b.code,
        ref: b.ref,
        message: b.message,
      });
    }
  }

  const payload = {
    type: 'CHEMSEC_COMPLEX_POSTURE_RADAR',
    regionScope: overview.regionScope,
    totalFacilities: overview.totalFacilities,
    facilitiesPassed: overview.facilitiesPassed,
    facilitiesBlocked: overview.facilitiesBlocked,
    facilitiesFrozen: overview.facilitiesFrozen,
    alertsCount: alerts.length,
    totalExposureUsdCents: overview.totalExposureUsdCents,
    totalExposureFormatted: overview.totalExposureFormatted,
    runBy: actor ? actor.id : 'system',
    runAt: new Date(nowMs).toISOString(),
  };

  const cert = signCertificate(state, 'CSPR1', payload);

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
  evaluateFacilityGate,
  buildComplexOverview,
  runFacilityRadar,
};
