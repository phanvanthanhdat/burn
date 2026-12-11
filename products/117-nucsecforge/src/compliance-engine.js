'use strict';

const {
  evaluateCdaAsset,
  evaluateCspAudit,
  evaluatePmmdOrChangeItem,
  evaluateNuclearIncident,
  calculateNuclearExposure,
  formatUsdCents,
} = require('./nucsec-engine');
const { signCertificate } = require('./security');

// Statutory non-waivable nuclear safety/reporting controls:
// NUC-INC-1: US NRC 10 CFR 73.77 1h/4h/8h Cyber Attack Reporting
// NUC-INC-2: SSEP Manual Reactor Trip / Safe-Shutdown Continuity & 10 CFR 73.21 SGI Protection
const NON_WAIVABLE_CODES = new Set(['NUC-INC-1', 'NUC-INC-2']);

function evaluateFacilityGate(state, facilityId, nowMs = Date.now()) {
  const facility = (state.facilities || []).find((f) => f.id === facilityId);
  if (!facility) {
    const err = new Error(`Nuclear facility "${facilityId}" not found`);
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
      code: 'EXPIRED_NUCLEAR_WAIVER',
      ref: ew.id,
      message: `Temporary Compensating-Measure Waiver "${ew.id}" (${ew.waivedRef}) expired on ${ew.expiresAt}`,
    });
  }

  // 1. 12 Mandatory US NRC 10 CFR 73.54 / RG 5.71 & IAEA NSS-17 / IEC 62645 Controls
  const controls = (state.controls || []).filter((c) => c.facilityId === facilityId);
  const failingControls = controls.filter(
    (c) => c.mandatory && c.status !== 'VERIFIED' && !waivedCodes.has(String(c.code).toUpperCase())
  );
  for (const fc of failingControls) {
    blockers.push({
      code: 'NUC_CONTROL_GAP',
      ref: fc.code,
      message: `Mandatory control ${fc.code} (${fc.pillar}) is ${fc.status}: ${fc.title}`,
    });
  }

  // 2. Critical Digital Assets (CDAs) & 5-Level DCSA Data-Diode Isolation
  const cdas = (state.cdaAssets || []).filter((a) => a.facilityId === facilityId);
  if (facility.regulatoryMandatory && cdas.length === 0) {
    blockers.push({
      code: 'NO_CDAS_REGISTERED',
      ref: facilityId,
      message: 'Regulated nuclear site has zero registered Level 3/4 Critical Digital Assets (CDAs)',
    });
  }
  for (const cda of cdas) {
    const ev = evaluateCdaAsset(cda);
    if (!ev.compliant && !waivedCodes.has(String(cda.id).toUpperCase())) {
      blockers.push({
        code: !cda.hardwareDataDiodeEnforced || !cda.zeroInboundConnectivity
          ? 'DCSA_DATA_DIODE_VIOLATION'
          : 'CDA_HARDENING_GAP',
        ref: cda.id,
        message: `CDA "${cda.name}" (${ev.dcsaLevel} / ${ev.ssepFunction}): ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 3. NRC Triennial / NEI 08-09 CSP / IAEA IPPAS / PMMD Kiosk Audits
  const audits = (state.cspAudits || []).filter((r) => r.facilityId === facilityId);
  if (facility.regulatoryMandatory && audits.length === 0) {
    blockers.push({
      code: 'NO_CSP_AUDIT_RECORD',
      ref: facilityId,
      message: 'No NRC Triennial, NEI 08-09 CSP, IAEA IPPAS, or SSEP manual-fallback inspection recorded',
    });
  }
  for (const aud of audits) {
    const ev = evaluateCspAudit(aud);
    if (!ev.ready && !waivedCodes.has(String(aud.id).toUpperCase())) {
      blockers.push({
        code: 'CSP_INSPECTION_GATE_BLOCKED',
        ref: aud.id,
        message: `${ev.stage} "${aud.title}": ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 4. PMMD Dual-Kiosk Transfers & CSIA / CDA Vulnerability Remediation SLAs
  const pmmdItems = (state.pmmdChangeItems || []).filter((m) => m.facilityId === facilityId);
  for (const item of pmmdItems) {
    const ev = evaluatePmmdOrChangeItem(item, nowMs);
    if (!ev.compliant && !waivedCodes.has(String(item.id).toUpperCase())) {
      blockers.push({
        code: ev.kind === 'CDA_CSIA_PATCH' ? 'CDA_CSIA_PATCH_SLA_BREACH' : 'PMMD_KIOSK_GATE_VIOLATION',
        ref: item.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 5. US NRC 10 CFR 73.77 1-Hour / 4-Hour / 8-Hour Cyber Attack & Event Studio
  const incidents = (state.incidents || []).filter((i) => i.facilityId === facilityId);
  let overdueIncidentCount = 0;
  for (const inc of incidents) {
    const ev = evaluateNuclearIncident(inc, nowMs);
    if (ev.nrcClockOverdue) overdueIncidentCount += 1;
    if (ev.blockers.length > 0) {
      blockers.push({
        code: 'NRC_7377_INCIDENT_BLOCKER',
        ref: inc.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 6. Class 1E Safety I&C & Digital Vendor Supply-Chain Vetting (10 CFR Part 21)
  const vendors = (state.class1eVendors || []).filter(
    (v) => v.facilityId === facilityId || v.facilityId === 'FACILITY_ALL'
  );
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'CLASS1E_VENDOR_UNAPPROVED',
        ref: v.id,
        message: `Class 1E / Digital I&C Vendor "${v.vendorName}" is ${v.status} (Nuclear Cyber Director / Plant Security Manager approval required)`,
      });
    } else if (v.suppliesClass1E && !v.nrc10Cfr21Compliant) {
      blockers.push({
        code: 'PART21_DEFECT_REPORTING_MISSING',
        ref: v.id,
        message: `Class 1E Vendor "${v.vendorName}" lacks mandatory 10 CFR Part 21 safety-defect reporting program`,
      });
    } else if (!v.cfatCyberTested || !v.signedFirmwareSbom || !v.foreignControlCleared) {
      warnings.push(`Vendor "${v.vendorName}" missing recommended CFAT cyber test, signed firmware SBOM, or FOCI clearance`);
    }
  }

  // 7. Governance Reactor / Refueling Outage Cyber Change Freeze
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

  const exposure = calculateNuclearExposure(facility, {
    blockerCount: blockers.length,
    overdueIncidentCount,
  });

  return {
    facilityId: facility.id,
    facilityName: facility.name,
    nrcDocket: facility.nrcDocket,
    nrcDocketFormatted: facility.nrcDocketFormatted,
    iaeaPrisId: facility.iaeaPrisId,
    licenseNumber: facility.licenseNumber,
    nuclearRegion: facility.nuclearRegion,
    leadRegulator: facility.leadRegulator,
    facilityDomain: facility.facilityDomain,
    statuteRef: facility.statuteRef,
    cspTier: facility.cspTier,
    reactorUnitsCount: facility.reactorUnitsCount,
    ratedThermalMw: facility.ratedThermalMw,
    dcsaLevel4AirGapPct: facility.dcsaLevel4AirGapPct,
    pmmdScanCompliancePct: facility.pmmdScanCompliancePct,
    decision,
    frozen: Boolean(facilityFreeze),
    freezeReason: facilityFreeze ? facilityFreeze.reason : null,
    controlScorePct,
    controlsVerified: verifiedControlsCount,
    controlsTotal: controls.length,
    cdaAssetsTotal: cdas.length,
    activeWaiversCount: activeWaivers.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function buildFleetOverview(state, actor) {
  const scope = actor && actor.regionScope ? String(actor.regionScope).toUpperCase() : 'ALL';
  const facilities = (state.facilities || []).filter(
    (f) => scope === 'ALL' || String(f.nuclearRegion).toUpperCase() === scope
  );

  const gates = facilities.map((f) => evaluateFacilityGate(state, f.id));
  let passCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalCdaAssets = 0;
  let totalReactorUnits = 0;

  for (const g of gates) {
    if (g.decision === 'PASS') passCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureUsdCents);
    totalCdaAssets += g.cdaAssetsTotal;
    totalReactorUnits += Number(g.reactorUnitsCount || 0);
  }

  const openIncidents = (state.incidents || []).filter(
    (i) =>
      i.status !== 'CLOSED' &&
      (scope === 'ALL' || String(i.nuclearRegion).toUpperCase() === scope)
  ).length;

  const pendingVendors = (state.class1eVendors || []).filter(
    (v) =>
      v.status !== 'APPROVED' &&
      (scope === 'ALL' || String(v.nuclearRegion).toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    totalFacilities: facilities.length,
    facilitiesPassed: passCount,
    facilitiesBlocked: blockedCount,
    facilitiesFrozen: frozenCount,
    totalCdaAssets,
    totalReactorUnits,
    openIncidents,
    pendingClass1eVendors: pendingVendors,
    vaultRecords: ((state.vault && state.vault.records) || []).filter(
      (r) => !r.shredded && (scope === 'ALL' || String(r.nuclearRegion).toUpperCase() === scope)
    ).length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    facilityGates: gates,
    generatedAt: new Date().toISOString(),
  };
}

function runFleetRadar(state, actor, nowMs = Date.now()) {
  const overview = buildFleetOverview(state, actor);
  const alerts = [];

  for (const gate of overview.facilityGates) {
    for (const b of gate.blockers) {
      alerts.push({
        severity:
          b.code.includes('INCIDENT') || b.code.includes('DIODE') || b.code.includes('PMMD')
            ? 'CRITICAL'
            : 'HIGH',
        facilityId: gate.facilityId,
        nrcDocket: gate.nrcDocket,
        iaeaPrisId: gate.iaeaPrisId,
        nuclearRegion: gate.nuclearRegion,
        code: b.code,
        ref: b.ref,
        message: b.message,
      });
    }
  }

  const payload = {
    type: 'NUCSEC_FLEET_POSTURE_RADAR',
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

  const cert = signCertificate(state, 'NSPR1', payload);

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
  buildFleetOverview,
  runFleetRadar,
};
