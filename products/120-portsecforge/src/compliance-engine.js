'use strict';

const {
  evaluateOtAsset,
  evaluateCspAudit,
  evaluateRemoteOrPatchItem,
  evaluatePortIncident,
  calculatePortExposure,
  formatUsdCents,
} = require('./portsec-engine');
const { signCertificate } = require('./security');

// Statutory non-waivable maritime port safety/reporting controls:
// PORT-INC-1: Immediate USCG National Response Center (NRC) / 24h EU NIS2 Cyber Incident Reporting
// PORT-INC-2: COTP Safe Berth/Crane Emergency-Stop Continuity & 49 CFR Part 1520 SSI Protection
const NON_WAIVABLE_CODES = new Set(['PORT-INC-1', 'PORT-INC-2']);

function evaluateTerminalGate(state, terminalId, nowMs = Date.now()) {
  const terminal = (state.terminals || []).find((t) => t.id === terminalId);
  if (!terminal) {
    const err = new Error(`Maritime port terminal "${terminalId}" not found`);
    err.status = 404;
    err.code = 'TERMINAL_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.terminalId === terminalId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > nowMs)
  );
  const expiredWaivers = (state.waivers || []).filter(
    (w) =>
      w.terminalId === terminalId &&
      w.status === 'APPROVED' &&
      w.expiresAt &&
      new Date(w.expiresAt).getTime() <= nowMs
  );
  const waivedCodes = new Set(activeWaivers.map((w) => String(w.waivedRef || '').toUpperCase()));

  for (const ew of expiredWaivers) {
    blockers.push({
      code: 'EXPIRED_MTSA_WAIVER',
      ref: ew.id,
      message: `MTSA Alternative Security Program Waiver "${ew.id}" (${ew.waivedRef}) expired on ${ew.expiresAt}`,
    });
  }

  // 1. 12 Mandatory USCG 33 CFR Part 101 Subpart F / MARSEC 105-4 / ISPS Controls
  const controls = (state.controls || []).filter((c) => c.terminalId === terminalId);
  const failingControls = controls.filter(
    (c) => c.mandatory && c.status !== 'VERIFIED' && !waivedCodes.has(String(c.code).toUpperCase())
  );
  for (const fc of failingControls) {
    blockers.push({
      code: 'PORT_CONTROL_GAP',
      ref: fc.code,
      message: `Mandatory control ${fc.code} (${fc.pillar}) is ${fc.status}: ${fc.title}`,
    });
  }

  // 2. STS/RTG Cranes, TOS & Gate OT Assets (MARSEC Directive 105-4 Isolation)
  const otAssets = (state.otAssets || []).filter((a) => a.terminalId === terminalId);
  if (terminal.regulatoryMandatory && otAssets.length === 0) {
    blockers.push({
      code: 'NO_OT_ASSETS_REGISTERED',
      ref: terminalId,
      message: 'Regulated MTSA/ISPS port terminal has zero registered STS/RTG crane or TOS OT assets',
    });
  }
  for (const asset of otAssets) {
    const ev = evaluateOtAsset(asset);
    if (!ev.compliant && !waivedCodes.has(String(asset.id).toUpperCase())) {
      blockers.push({
        code: asset.foreignManufacturedCrane && (!asset.cellularModemIsolated || !asset.oemRemoteAccessDisabled)
          ? 'MARSEC_105_4_CRANE_VIOLATION'
          : 'PORT_OT_ISOLATION_GAP',
        ref: asset.id,
        message: `OT Asset "${asset.name}" (${ev.assetClass}): ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 3. MTSA CSP Audits, MARSEC 105-4 Inspections & Biannual Cyber Drills
  const audits = (state.cspAudits || []).filter((r) => r.terminalId === terminalId);
  if (terminal.regulatoryMandatory && audits.length === 0) {
    blockers.push({
      code: 'NO_CSP_AUDIT_RECORD',
      ref: terminalId,
      message: 'No USCG MTSA CSP audit, MARSEC 105-4 inspection, or biannual cyber drill recorded',
    });
  }
  for (const aud of audits) {
    const ev = evaluateCspAudit(aud);
    if (!ev.ready && !waivedCodes.has(String(aud.id).toUpperCase())) {
      blockers.push({
        code: 'MTSA_INSPECTION_GATE_BLOCKED',
        ref: aud.id,
        message: `${ev.stage} "${aud.title}": ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 4. Crane OEM Remote-Access Sessions & CISA KEV / Critical OT Patch SLAs
  const remotePatches = (state.remotePatchItems || []).filter((m) => m.terminalId === terminalId);
  for (const item of remotePatches) {
    const ev = evaluateRemoteOrPatchItem(item, nowMs);
    if (!ev.compliant && !waivedCodes.has(String(item.id).toUpperCase())) {
      blockers.push({
        code: ev.kind === 'KEV_OT_PATCH' ? 'KEV_OT_PATCH_SLA_BREACH' : 'CRANE_REMOTE_ACCESS_VIOLATION',
        ref: item.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 5. Immediate USCG NRC / 24h EU NIS2 Maritime Port Cyber Incidents
  const incidents = (state.incidents || []).filter((i) => i.terminalId === terminalId);
  let overdueIncidentCount = 0;
  for (const inc of incidents) {
    const ev = evaluatePortIncident(inc, nowMs);
    if (ev.nrcClockOverdue) overdueIncidentCount += 1;
    if (ev.blockers.length > 0) {
      blockers.push({
        code: 'USCG_NRC_INCIDENT_BLOCKER',
        ref: inc.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 6. Crane OEM & TOS Integrator Supply-Chain Vetting
  const vendors = (state.craneVendors || []).filter(
    (v) => v.terminalId === terminalId || v.terminalId === 'TERMINAL_ALL'
  );
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'CRANE_OEM_VENDOR_UNAPPROVED',
        ref: v.id,
        message: `Crane/TOS Vendor "${v.vendorName}" is ${v.status} (Port CySO / FSO approval required)`,
      });
    } else if (v.suppliesStsCranes && !v.marsec1054Attested) {
      blockers.push({
        code: 'MARSEC_105_4_VENDOR_ATTESTATION_MISSING',
        ref: v.id,
        message: `STS Crane Vendor "${v.vendorName}" lacks mandatory USCG MARSEC Directive 105-4 cellular/remote-access attestation`,
      });
    } else if (!v.signedFirmwareSbom || !v.noBackdoorModemCertified) {
      warnings.push(`Vendor "${v.vendorName}" missing recommended signed firmware SBOM or no-modem certification`);
    }
  }

  // 7. Governance USCG Captain of the Port (COTP) Maritime Security Freeze
  const terminalFreeze = (state.freezes || []).find(
    (f) => f.active && (f.terminalId === terminalId || f.terminalId === 'ALL')
  );

  let decision = 'PASS';
  if (terminalFreeze) {
    decision = 'FROZEN';
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
  }

  const verifiedControlsCount = controls.filter((c) => c.status === 'VERIFIED').length;
  const controlScorePct = controls.length > 0 ? Math.round((verifiedControlsCount / controls.length) * 100) : 100;

  const exposure = calculatePortExposure(terminal, {
    blockerCount: blockers.length,
    overdueIncidentCount,
  });

  return {
    terminalId: terminal.id,
    terminalName: terminal.name,
    unLocode: terminal.unLocode,
    imoGisisId: terminal.imoGisisId,
    uscgFspId: terminal.uscgFspId,
    portRegion: terminal.portRegion,
    leadRegulator: terminal.leadRegulator,
    terminalDomain: terminal.terminalDomain,
    statuteRef: terminal.statuteRef,
    cspTier: terminal.cspTier,
    activeBerths: terminal.activeBerths,
    stsCraneCount: terminal.stsCraneCount,
    foreignManufacturedCranes: terminal.foreignManufacturedCranes,
    decision,
    frozen: Boolean(terminalFreeze),
    freezeReason: terminalFreeze ? terminalFreeze.reason : null,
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

function buildPortOverview(state, actor) {
  const scope = actor && actor.regionScope ? String(actor.regionScope).toUpperCase() : 'ALL';
  const terminals = (state.terminals || []).filter(
    (t) => scope === 'ALL' || String(t.portRegion).toUpperCase() === scope
  );

  const gates = terminals.map((t) => evaluateTerminalGate(state, t.id));
  let passCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalOtAssets = 0;
  let totalStsCranes = 0;

  for (const g of gates) {
    if (g.decision === 'PASS') passCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureUsdCents);
    totalOtAssets += g.otAssetsTotal;
    totalStsCranes += Number(g.stsCraneCount || 0);
  }

  const openIncidents = (state.incidents || []).filter(
    (i) =>
      i.status !== 'CLOSED' &&
      (scope === 'ALL' || String(i.portRegion).toUpperCase() === scope)
  ).length;

  const pendingVendors = (state.craneVendors || []).filter(
    (v) =>
      v.status !== 'APPROVED' &&
      (scope === 'ALL' || String(v.portRegion).toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    totalTerminals: terminals.length,
    terminalsPassed: passCount,
    terminalsBlocked: blockedCount,
    terminalsFrozen: frozenCount,
    totalOtAssets,
    totalStsCranes,
    openIncidents,
    pendingCraneVendors: pendingVendors,
    vaultRecords: ((state.vault && state.vault.records) || []).filter(
      (r) => !r.shredded && (scope === 'ALL' || String(r.portRegion).toUpperCase() === scope)
    ).length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    terminalGates: gates,
    generatedAt: new Date().toISOString(),
  };
}

function runPortRadar(state, actor, nowMs = Date.now()) {
  const overview = buildPortOverview(state, actor);
  const alerts = [];

  for (const gate of overview.terminalGates) {
    for (const b of gate.blockers) {
      alerts.push({
        severity:
          b.code.includes('INCIDENT') || b.code.includes('MARSEC_105_4') || b.code.includes('REMOTE_ACCESS')
            ? 'CRITICAL'
            : 'HIGH',
        terminalId: gate.terminalId,
        unLocode: gate.unLocode,
        imoGisisId: gate.imoGisisId,
        portRegion: gate.portRegion,
        code: b.code,
        ref: b.ref,
        message: b.message,
      });
    }
  }

  const payload = {
    type: 'PORTSEC_FLEET_POSTURE_RADAR',
    regionScope: overview.regionScope,
    totalTerminals: overview.totalTerminals,
    terminalsPassed: overview.terminalsPassed,
    terminalsBlocked: overview.terminalsBlocked,
    terminalsFrozen: overview.terminalsFrozen,
    alertsCount: alerts.length,
    totalExposureUsdCents: overview.totalExposureUsdCents,
    totalExposureFormatted: overview.totalExposureFormatted,
    runBy: actor ? actor.id : 'system',
    runAt: new Date(nowMs).toISOString(),
  };

  const cert = signCertificate(state, 'PTPR1', payload);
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
  evaluateTerminalGate,
  buildPortOverview,
  runPortRadar,
};
