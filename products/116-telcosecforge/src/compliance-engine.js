'use strict';

const {
  evaluateNetworkNode,
  evaluateComplianceAudit,
  evaluateChangeOrPatchItem,
  evaluateTelcoIncident,
  calculateTelcoExposure,
  formatUsdCents,
} = require('./telcosec-engine');
const { signCertificate } = require('./security');

// Statutory non-waivable controls: 24h Ofcom/NIS2 & 7-Day FCC CPNI Breach Reporting + Emergency 999/112/911 & Lawful Interception Resilience
const NON_WAIVABLE_CODES = new Set(['TELCO-INC-1', 'TELCO-INC-2']);

function evaluateNetworkGate(state, networkId, nowMs = Date.now()) {
  const network = (state.networks || []).find((n) => n.id === networkId);
  if (!network) {
    const err = new Error(`Telecom network "${networkId}" not found`);
    err.status = 404;
    err.code = 'NETWORK_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.networkId === networkId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > nowMs)
  );
  const expiredWaivers = (state.waivers || []).filter(
    (w) =>
      w.networkId === networkId &&
      w.status === 'APPROVED' &&
      w.expiresAt &&
      new Date(w.expiresAt).getTime() <= nowMs
  );
  const waivedCodes = new Set(activeWaivers.map((w) => String(w.waivedRef || '').toUpperCase()));

  for (const ew of expiredWaivers) {
    blockers.push({
      code: 'EXPIRED_TELCO_WAIVER',
      ref: ew.id,
      message: `UK TSA / EU 5G / FCC Remediation Schedule Waiver "${ew.id}" (${ew.waivedRef}) expired on ${ew.expiresAt}`,
    });
  }

  // 1. 12 Mandatory UK TSA 2021, EU 5G Toolbox / NIS2 & US FCC CPNI / BGP RPKI Controls
  const controls = (state.controls || []).filter((c) => c.networkId === networkId);
  const failingControls = controls.filter(
    (c) => c.mandatory && c.status !== 'VERIFIED' && !waivedCodes.has(String(c.code).toUpperCase())
  );
  for (const fc of failingControls) {
    blockers.push({
      code: 'TELCO_CONTROL_GAP',
      ref: fc.code,
      message: `Mandatory control ${fc.code} (${fc.pillar}) is ${fc.status}: ${fc.title}`,
    });
  }

  // 2. Network Elements (5GC / BGP Border Routers / SS7-Diameter-SEPP / RAN)
  const nodes = (state.networkNodes || []).filter((a) => a.networkId === networkId);
  if (network.regulatoryMandatory && nodes.length === 0) {
    blockers.push({
      code: 'NO_NETWORK_NODES_REGISTERED',
      ref: networkId,
      message: 'Regulated telecom network has zero registered 5GC / BGP Border / Signaling Firewall nodes',
    });
  }
  for (const node of nodes) {
    const ev = evaluateNetworkNode(node);
    if (!ev.compliant && !waivedCodes.has(String(node.id).toUpperCase())) {
      blockers.push({
        code: ev.hrvVendorFlag ? 'HRV_CORE_BAN_VIOLATION' : 'NETWORK_NODE_SECURITY_GAP',
        ref: node.id,
        message: `Node "${node.name}" (${ev.networkPlane}): ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 3. UK TSA / EU 5G HRV 35% Cap / BGP RPKI MANRS / SS7 Pen-Test Audits
  const audits = (state.complianceAudits || []).filter((r) => r.networkId === networkId);
  if (network.regulatoryMandatory && audits.length === 0) {
    blockers.push({
      code: 'NO_TELCO_AUDIT_RECORD',
      ref: networkId,
      message: 'No UK TSA CoP, EU 5G HRV 35% cap, BGP RPKI MANRS, or SS7/Diameter pen-test audit recorded',
    });
  }
  for (const aud of audits) {
    const ev = evaluateComplianceAudit(aud);
    if (!ev.ready && !waivedCodes.has(String(aud.id).toUpperCase())) {
      blockers.push({
        code: 'HRV_RPKI_AUDIT_GATE_BLOCKED',
        ref: aud.id,
        message: `${ev.stage} "${aud.title}": ${ev.blockers.join('; ')}`,
      });
    }
  }

  // 4. Core/BGP Change Windows & 14-Day Edge / 30-Day Core CVE Patch SLAs
  const changeItems = (state.changePatchItems || []).filter((m) => m.networkId === networkId);
  for (const item of changeItems) {
    const ev = evaluateChangeOrPatchItem(item, nowMs);
    if (!ev.compliant && !waivedCodes.has(String(item.id).toUpperCase())) {
      blockers.push({
        code: ev.kind === 'TELCO_CVE_PATCH' ? 'TELCO_CVE_PATCH_SLA_BREACH' : 'BGP_CORE_CHANGE_VIOLATION',
        ref: item.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 5. 24-Hour Ofcom/NIS2 & 7-Day US FCC CPNI Breach Studio
  const incidents = (state.incidents || []).filter((i) => i.networkId === networkId);
  let overdueIncidentCount = 0;
  for (const inc of incidents) {
    const ev = evaluateTelcoIncident(inc, nowMs);
    if (ev.ofcomNis224hOverdue || ev.fccCpni7dOverdue) overdueIncidentCount += 1;
    if (ev.blockers.length > 0) {
      blockers.push({
        code: 'TELCO_CYBER_INCIDENT_BLOCKER',
        ref: inc.id,
        message: ev.blockers.join('; '),
      });
    }
  }

  // 6. RAN / Core Equipment Vendors & HRV Supply-Chain Vetting
  const vendors = (state.ranCoreVendors || []).filter(
    (v) => v.networkId === networkId || v.networkId === 'NETWORK_ALL'
  );
  for (const v of vendors) {
    if (v.status !== 'APPROVED') {
      blockers.push({
        code: 'RAN_CORE_VENDOR_UNAPPROVED',
        ref: v.id,
        message: `RAN/Core Equipment Vendor "${v.vendorName}" is ${v.status} (Telco CISO / Network Security Director approval required)`,
      });
    } else if (v.isHighRiskVendor && v.deployedInCore) {
      blockers.push({
        code: 'HRV_VENDOR_IN_CORE_BLOCKER',
        ref: v.id,
        message: `Designated High-Risk Vendor "${v.vendorName}" deployed in Core Network (0% HRV Core Ban)`,
      });
    } else if (!v.fccCoveredListCleared || !v.signedFirmwareSbom) {
      warnings.push(`Vendor "${v.vendorName}" missing recommended FCC Covered List attestation or signed firmware SBOM`);
    }
  }

  // 7. Governance BGP / Core Network Change Freeze
  const networkFreeze = (state.freezes || []).find(
    (f) => f.active && (f.networkId === networkId || f.networkId === 'ALL')
  );

  let decision = 'PASS';
  if (networkFreeze) {
    decision = 'FROZEN';
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
  }

  const verifiedControlsCount = controls.filter((c) => c.status === 'VERIFIED').length;
  const controlScorePct = controls.length > 0 ? Math.round((verifiedControlsCount / controls.length) * 100) : 100;

  const exposure = calculateTelcoExposure(network, {
    blockerCount: blockers.length,
    overdueIncidentCount,
  });

  return {
    networkId: network.id,
    networkName: network.name,
    asn: network.asn,
    plmnId: network.plmnId,
    regulatorId: network.regulatorId,
    regulatorIdFormatted: network.regulatorIdFormatted,
    telcoRegion: network.telcoRegion,
    leadRegulator: network.leadRegulator,
    networkDomain: network.networkDomain,
    statuteRef: network.statuteRef,
    tsaTier: network.tsaTier,
    hrvCoreSharePct: network.hrvCoreSharePct,
    hrvRanSharePct: network.hrvRanSharePct,
    rpkiRoaCoveragePct: network.rpkiRoaCoveragePct,
    subscriberCount: network.subscriberCount,
    decision,
    frozen: Boolean(networkFreeze),
    freezeReason: networkFreeze ? networkFreeze.reason : null,
    controlScorePct,
    controlsVerified: verifiedControlsCount,
    controlsTotal: controls.length,
    networkNodesTotal: nodes.length,
    activeWaiversCount: activeWaivers.length,
    blockers,
    warnings,
    exposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function buildCarrierOverview(state, actor) {
  const scope = actor && actor.regionScope ? String(actor.regionScope).toUpperCase() : 'ALL';
  const networks = (state.networks || []).filter(
    (n) => scope === 'ALL' || String(n.telcoRegion).toUpperCase() === scope
  );

  const gates = networks.map((n) => evaluateNetworkGate(state, n.id));
  let passCount = 0;
  let blockedCount = 0;
  let frozenCount = 0;
  let totalExposureCents = 0n;
  let totalNetworkNodes = 0;
  let totalSubscribers = 0;

  for (const g of gates) {
    if (g.decision === 'PASS') passCount += 1;
    else if (g.decision === 'FROZEN') frozenCount += 1;
    else blockedCount += 1;
    totalExposureCents += BigInt(g.exposure.totalExposureUsdCents);
    totalNetworkNodes += g.networkNodesTotal;
    totalSubscribers += Number(g.subscriberCount || 0);
  }

  const openIncidents = (state.incidents || []).filter(
    (i) =>
      i.status !== 'CLOSED' &&
      (scope === 'ALL' || String(i.telcoRegion).toUpperCase() === scope)
  ).length;

  const pendingVendors = (state.ranCoreVendors || []).filter(
    (v) =>
      v.status !== 'APPROVED' &&
      (scope === 'ALL' || String(v.telcoRegion).toUpperCase() === scope)
  ).length;

  return {
    regionScope: scope,
    totalNetworks: networks.length,
    networksPassed: passCount,
    networksBlocked: blockedCount,
    networksFrozen: frozenCount,
    totalNetworkNodes,
    totalSubscribers,
    openIncidents,
    pendingRanCoreVendors: pendingVendors,
    vaultRecords: ((state.vault && state.vault.records) || []).filter(
      (r) => !r.shredded && (scope === 'ALL' || String(r.telcoRegion).toUpperCase() === scope)
    ).length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    networkGates: gates,
    generatedAt: new Date().toISOString(),
  };
}

function runCarrierRadar(state, actor, nowMs = Date.now()) {
  const overview = buildCarrierOverview(state, actor);
  const alerts = [];

  for (const gate of overview.networkGates) {
    for (const b of gate.blockers) {
      alerts.push({
        severity:
          b.code.includes('INCIDENT') || b.code.includes('HRV') || b.code.includes('RPKI')
            ? 'CRITICAL'
            : 'HIGH',
        networkId: gate.networkId,
        asn: gate.asn,
        plmnId: gate.plmnId,
        telcoRegion: gate.telcoRegion,
        code: b.code,
        ref: b.ref,
        message: b.message,
      });
    }
  }

  const payload = {
    type: 'TELCOSEC_CARRIER_POSTURE_RADAR',
    regionScope: overview.regionScope,
    totalNetworks: overview.totalNetworks,
    networksPassed: overview.networksPassed,
    networksBlocked: overview.networksBlocked,
    networksFrozen: overview.networksFrozen,
    alertsCount: alerts.length,
    totalExposureUsdCents: overview.totalExposureUsdCents,
    totalExposureFormatted: overview.totalExposureFormatted,
    runBy: actor ? actor.id : 'system',
    runAt: new Date(nowMs).toISOString(),
  };

  const cert = signCertificate(state, 'TSPR1', payload);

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
  evaluateNetworkGate,
  buildCarrierOverview,
  runCarrierRadar,
};
