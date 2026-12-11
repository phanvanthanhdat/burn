'use strict';

const {
  evaluateLabOtAsset,
  evaluateBioriskAudit,
  evaluateDnaOrderOrPatch,
  evaluateBioIncident,
  calculateBioExposure,
  formatUsdCents,
} = require('./biosec-engine');
const { signCertificate } = require('./security');

// Statutory non-waivable biosecurity & biosafety controls:
// BIO-INC-1: Immediate CDC/USDA FSAP Form 3 Theft, Loss, or Release Reporting (42 CFR §73.19)
// BIO-INC-2: Emergency BSL-3/4 Containment Lock-Down & Effluent Sterilization Safety Continuity (§73.12)
const NON_WAIVABLE_CODES = new Set(['BIO-INC-1', 'BIO-INC-2']);

function evaluateFacilityGate(state, facilityId, nowMs = Date.now()) {
  const facility = (state.facilities || []).find((f) => f.id === facilityId);
  if (!facility) {
    const err = new Error(`Biosecurity facility "${facilityId}" not found`);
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
      code: 'EXPIRED_BIORISK_WAIVER',
      ref: ew.id,
      message: `Biorisk Compensating Waiver "${ew.id}" (${ew.waivedRef}) expired on ${ew.expiresAt}`,
    });
  }

  // 1. 12 Mandatory CDC/USDA 42 CFR Part 73 / HHS DNA Screening / ISO 35001 Controls
  const controls = (state.controls || []).filter((c) => c.facilityId === facilityId);
  const failingControls = controls.filter(
    (c) => c.mandatory && c.status !== 'VERIFIED' && !waivedCodes.has(String(c.code).toUpperCase())
  );
  for (const fc of failingControls) {
    blockers.push({
      code: 'BIO_CONTROL_GAP',
      ref: fc.code,
      message: `Mandatory control ${fc.code} (${fc.pillar}) is ${fc.status}: ${fc.title}`,
    });
  }

  // 2. Bioreactor SCADA, Negative-Pressure HVAC/HEPA BMS, DNA Synthesizers & Dual-Custody Freezer PACS
  const labOtAssets = (state.labOtAssets || []).filter((a) => a.facilityId === facilityId);
  if (facility.regulatoryMandatory && labOtAssets.length === 0) {
    blockers.push({
      code: 'NO_LAB_OT_ASSETS_REGISTERED',
      ref: facilityId,
      message: 'Regulated BSL-3/4 or DNA-synthesis facility has zero registered containment OT / PACS assets',
    });
  }
  for (const asset of labOtAssets) {
    const ev = evaluateLabOtAsset(asset);
    if (!ev.compliant && !waivedCodes.has(String(asset.id).toUpperCase())) {
      blockers.push({
        code: asset.tier1AgentAsset && !asset.dualCustodyBiometricEnforced
          ? 'FSAP_DUAL_CUSTODY_VIOLATION'
          : 'LAB_OT_AIRGAP_VIOLATION',
        ref: asset.id,
        message: `Lab OT Asset "${asset.name}" (${ev.assetClass}): ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 3. FSAP Triennial Inspections, Semiannual Vial Inventories & BSL Containment Recertifications
  const audits = (state.bioriskAudits || []).filter((r) => r.facilityId === facilityId);
  if (facility.regulatoryMandatory && audits.length === 0) {
    blockers.push({
      code: 'NO_BIORISK_AUDIT_RECORD',
      ref: facilityId,
      message: 'No CDC/USDA FSAP inspection, semiannual select-agent vial inventory, or ISO 35001 audit recorded',
    });
  }
  for (const aud of audits) {
    const ev = evaluateBioriskAudit(aud);
    if (!ev.ready && !waivedCodes.has(String(aud.id).toUpperCase())) {
      blockers.push({
        code: 'FSAP_INSPECTION_GATE_BLOCKED',
        ref: aud.id,
        message: `${ev.stage} "${aud.title}": ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 4. HHS DNA Synthesis Sequence-of-Concern Screening Orders & Lab OT CISA KEV Patch SLAs
  const dnaPatches = (state.dnaPatchItems || []).filter((m) => m.facilityId === facilityId);
  for (const item of dnaPatches) {
    const ev = evaluateDnaOrderOrPatch(item, nowMs);
    if (!ev.compliant && !waivedCodes.has(String(item.id).toUpperCase())) {
      blockers.push({
        code: ev.kind === 'LAB_OT_KEV_PATCH' ? 'LAB_OT_KEV_PATCH_SLA_BREACH' : 'HHS_DNA_SCREENING_HOLD',
        ref: item.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 5. Immediate FSAP Form 3 Theft/Loss/Release & FBI WMD Biosecurity Incidents
  const incidents = (state.incidents || []).filter((i) => i.facilityId === facilityId);
  let overdueIncidentCount = 0;
  for (const inc of incidents) {
    const ev = evaluateBioIncident(inc, nowMs);
    if (ev.fsapClockOverdue) overdueIncidentCount += 1;
    if (ev.blockers.length > 0) {
      blockers.push({
        code: 'FSAP_FORM3_INCIDENT_BLOCKER',
        ref: inc.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 6. Bioreactor / DNA Synthesizer / BSL HVAC OEM & Reagent Supplier Vetting
  const vendors = (state.bioVendors || []).filter(
    (v) => v.facilityId === facilityId || v.facilityId === 'FACILITY_ALL'
  );
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'BIO_SUPPLIER_UNAPPROVED',
        ref: v.id,
        message: `Bio-Equipment / DNA Supplier "${v.vendorName}" is ${v.status} (RO / BSO approval required)`,
      });
    } else if (v.suppliesDnaSynthesizers && !v.hhsScreeningCompliant) {
      blockers.push({
        code: 'HHS_DNA_VENDOR_ATTESTATION_MISSING',
        ref: v.id,
        message: `DNA Synthesizer Vendor "${v.vendorName}" lacks mandatory HHS / IGSC sequence-screening compliance attestation`,
      });
    } else if (!v.signedFirmwareSbom || !v.noCloudTelemetryCertified) {
      warnings.push(`Vendor "${v.vendorName}" missing recommended signed firmware SBOM or zero-cloud-telemetry certification`);
    }
  }

  // 7. Governance CDC/USDA FSAP Suspension or Biorisk Operational Freeze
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

  const exposure = calculateBioExposure(facility, {
    blockerCount: blockers.length,
    overdueIncidentCount,
  });

  return {
    facilityId: facility.id,
    facilityName: facility.name,
    fsapEntityId: facility.fsapEntityId,
    cliaIsoLabId: facility.cliaIsoLabId,
    primaryPathogenTaxId: facility.primaryPathogenTaxId,
    primaryPathogenName: facility.primaryPathogenName,
    bioRegion: facility.bioRegion,
    leadRegulator: facility.leadRegulator,
    labDomain: facility.labDomain,
    statuteRef: facility.statuteRef,
    bioriskTier: facility.bioriskTier,
    activeContainmentSuites: facility.activeContainmentSuites,
    tier1AgentCount: facility.tier1AgentCount,
    dnaSynthesizerCount: facility.dnaSynthesizerCount,
    decision,
    frozen: Boolean(facilityFreeze),
    freezeReason: facilityFreeze ? facilityFreeze.reason : null,
    controlScorePct,
    controlsVerified: verifiedControlsCount,
    controlsTotal: controls.length,
    labOtAssetsTotal: labOtAssets.length,
    activeWaiversCount: activeWaivers.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function buildBioOverview(state, actor) {
  const scope = actor && actor.regionScope ? String(actor.regionScope).toUpperCase() : 'ALL';
  const facilities = (state.facilities || []).filter(
    (f) => scope === 'ALL' || String(f.bioRegion).toUpperCase() === scope
  );

  const gates = facilities.map((f) => evaluateFacilityGate(state, f.id));
  let passCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalLabOtAssets = 0;
  let totalContainmentSuites = 0;

  for (const g of gates) {
    if (g.decision === 'PASS') passCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureUsdCents);
    totalLabOtAssets += g.labOtAssetsTotal;
    totalContainmentSuites += Number(g.activeContainmentSuites || 0);
  }

  const openIncidents = (state.incidents || []).filter(
    (i) =>
      i.status !== 'CLOSED' &&
      (scope === 'ALL' || String(i.bioRegion).toUpperCase() === scope)
  ).length;

  const pendingVendors = (state.bioVendors || []).filter(
    (v) =>
      v.status !== 'APPROVED' &&
      (scope === 'ALL' || String(v.bioRegion).toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    totalFacilities: facilities.length,
    facilitiesPassed: passCount,
    facilitiesBlocked: blockedCount,
    facilitiesFrozen: frozenCount,
    totalLabOtAssets,
    totalContainmentSuites,
    openIncidents,
    pendingBioVendors: pendingVendors,
    vaultRecords: ((state.vault && state.vault.records) || []).filter(
      (r) => !r.shredded && (scope === 'ALL' || String(r.bioRegion).toUpperCase() === scope)
    ).length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    facilityGates: gates,
    generatedAt: new Date().toISOString(),
  };
}

function runBioRadar(state, actor, nowMs = Date.now()) {
  const overview = buildBioOverview(state, actor);
  const alerts = [];

  for (const gate of overview.facilityGates) {
    for (const b of gate.blockers) {
      alerts.push({
        severity:
          b.code.includes('INCIDENT') || b.code.includes('DUAL_CUSTODY') || b.code.includes('DNA_SCREENING')
            ? 'CRITICAL'
            : 'HIGH',
        facilityId: gate.facilityId,
        fsapEntityId: gate.fsapEntityId,
        cliaIsoLabId: gate.cliaIsoLabId,
        bioRegion: gate.bioRegion,
        code: b.code,
        ref: b.ref,
        message: b.message,
      });
    }
  }

  const payload = {
    type: 'BIOSEC_BIORISK_POSTURE_RADAR',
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

  const cert = signCertificate(state, 'BSPR1', payload);
  const runRecord = {
    id: `rad_${nowMs.toString(36)}`,
    ...payload,
    alerts,
    certificate: cert.token,
    kid: cert.kid,
  };
  if (!Array.isArray(state.radarRuns)) state.radarRuns = [];
  state.radarRuns.unshift(runRecord);
  state.radarRuns = state.radarRuns.slice(0, 50);
  state.lastRadarRunAt = payload.runAt;
  return runRecord;
}

module.exports = {
  NON_WAIVABLE_CODES,
  evaluateFacilityGate,
  buildBioOverview,
  runBioRadar,
};
