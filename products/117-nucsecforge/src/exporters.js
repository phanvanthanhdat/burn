'use strict';

const { evaluateFacilityGate } = require('./compliance-engine');
const { evaluateCdaAsset, evaluateCspAudit } = require('./nucsec-engine');
const { getJwksDocument, verifyAuditChain } = require('./security');

// OWASP CSV Formula Injection Neutralizer
function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildNuclearDossierBundle(state, facilityId) {
  const facility = (state.facilities || []).find((f) => f.id === facilityId);
  if (!facility) {
    const err = new Error(`Nuclear facility "${facilityId}" not found`);
    err.status = 404;
    err.code = 'FACILITY_NOT_FOUND';
    throw err;
  }

  const gate = evaluateFacilityGate(state, facilityId);
  const controls = (state.controls || []).filter((c) => c.facilityId === facilityId);
  const cdaAssets = (state.cdaAssets || [])
    .filter((a) => a.facilityId === facilityId)
    .map((a) => ({
      ...a,
      evaluation: evaluateCdaAsset(a),
    }));
  const cspAudits = (state.cspAudits || [])
    .filter((r) => r.facilityId === facilityId)
    .map((r) => ({
      ...r,
      evaluation: evaluateCspAudit(r),
    }));
  const pmmdChangeItems = (state.pmmdChangeItems || []).filter((m) => m.facilityId === facilityId);
  const incidents = (state.incidents || []).filter((i) => i.facilityId === facilityId);
  const class1eVendors = (state.class1eVendors || []).filter(
    (v) => v.facilityId === facilityId || v.facilityId === 'FACILITY_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.facilityId === facilityId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.facilityId === facilityId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      sgiProtected: Boolean(r.sgiProtected),
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'nucsecforge.nrc7354-iaea-csp-dossier/v1',
    standards: facility.requiredRegimes,
    generatedAt: new Date().toISOString(),
    facility,
    gate,
    controls,
    cdaAssets,
    cspAudits,
    pmmdChangeItems,
    incidents,
    class1eVendors,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportNuclearDossierHtml(state, facilityId) {
  const bundle = buildNuclearDossierBundle(state, facilityId);
  const f = bundle.facility;
  const g = bundle.gate;
  const cdaRows = bundle.cdaAssets
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.name)}</td><td>${escapeHtml(a.dcsaLevel)}</td><td>${escapeHtml(
          a.ssepFunction
        )}</td><td>${escapeHtml(a.vendorName || '')}</td><td>${escapeHtml(
          a.hardwareDataDiodeEnforced ? 'UNIDIRECTIONAL DIODE' : 'NO DATA DIODE'
        )}</td><td>${escapeHtml(
          a.physicalKeySwitchLocked ? 'KEY-SWITCH LOCKED' : 'UNLOCKED'
        )}</td><td>${escapeHtml(a.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length === 0
      ? '<li>None — Nuclear facility cleared under US NRC 10 CFR 73.54 / RG 5.71 &amp; IAEA NSS-17 / IEC 62645 CSP gate.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>US NRC 10 CFR 73.54 &amp; IAEA NSS-17 Cyber Security Dossier — ${escapeHtml(f.name)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
  h1 { margin: 0 0 4px 0; font-size: 22px; }
  .meta { color: #475569; font-size: 13px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 10px; text-align: left; }
  th { background: #f1f5f9; }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-weight: 700; font-size: 12px; background: #e2e8f0; }
</style>
</head>
<body>
  <h1>US NRC 10 CFR 73.54 / RG 5.71 &amp; IAEA NSS-17 / IEC 62645 Nuclear Cyber Security Dossier</h1>
  <div class="meta">
    Facility: <strong>${escapeHtml(f.name)}</strong> (${escapeHtml(f.id)}) |
    NRC Docket: <strong>${escapeHtml(f.nrcDocketFormatted || f.nrcDocket)}</strong> |
    IAEA PRIS ID: <strong>${escapeHtml(f.iaeaPrisId)}</strong> |
    License: <strong>${escapeHtml(f.licenseNumber)}</strong> |
    Region: <strong>${escapeHtml(f.nuclearRegion)}</strong> |
    Decision: <span class="badge">${escapeHtml(g.decision)}</span>
  </div>
  <p><strong>CSP Tier:</strong> ${escapeHtml(f.cspTier)} |
     <strong>Reactor Units / Thermal Power:</strong> ${escapeHtml(f.reactorUnitsCount)} unit(s) / ${escapeHtml(f.ratedThermalMw)} MWth |
     <strong>DCSA Level 4 Air-Gap:</strong> ${escapeHtml(f.dcsaLevel4AirGapPct)}% |
     <strong>PMMD Dual-Kiosk Compliance:</strong> ${escapeHtml(f.pmmdScanCompliancePct)}% |
     <strong>Controls Verified:</strong> ${escapeHtml(g.controlsVerified)}/${escapeHtml(g.controlsTotal)} (${escapeHtml(g.controlScorePct)}%) |
     <strong>Estimated Outage &amp; NRC Civil Penalty Exposure:</strong> ${escapeHtml(g.exposure.totalExposureFormatted)}</p>
  <h2>Critical Digital Assets (CDAs) &amp; 5-Level DCSA Isolation Matrix</h2>
  <table>
    <thead><tr><th>CDA Name</th><th>DCSA Level</th><th>SSEP Function</th><th>Vendor</th><th>Data Diode</th><th>Key-Switch</th><th>Status</th></tr></thead>
    <tbody>${cdaRows}</tbody>
  </table>
  <h2>Open Gate Blockers</h2>
  <ul>${blockerItems}</ul>
  <p style="font-size:12px;color:#64748b;">Audit Chain: ${escapeHtml(
    bundle.auditChainVerification.valid ? 'VALID' : 'BROKEN'
  )} (${escapeHtml(bundle.auditChainVerification.count)} entries) | Generated ${escapeHtml(bundle.generatedAt)}</p>
</body>
</html>`;
}

function exportCdaAssetsCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const facilitiesById = new Map((state.facilities || []).map((f) => [f.id, f]));
  const rows = [
    [
      'CDA_ID',
      'FACILITY_ID',
      'FACILITY_NAME',
      'NRC_DOCKET',
      'IAEA_PRIS_ID',
      'NUCLEAR_REGION',
      'CDA_NAME',
      'DCSA_LEVEL',
      'SSEP_FUNCTION',
      'VENDOR_NAME',
      'HARDWARE_DATA_DIODE',
      'ZERO_INBOUND_CONNECTIVITY',
      'PHYSICAL_KEY_SWITCH_LOCKED',
      'USB_PORTS_BLOCKED',
      'PMMD_DUAL_KIOSK',
      'APPROVAL_STATUS',
      'FIRMWARE_SHA256',
    ],
  ];

  for (const a of state.cdaAssets || []) {
    const fac = facilitiesById.get(a.facilityId);
    const region = (fac && fac.nuclearRegion) || a.nuclearRegion || 'US_NRC_REGION_I';
    if (scope !== 'ALL' && String(region).toUpperCase() !== scope) continue;
    rows.push([
      a.id,
      a.facilityId,
      fac ? fac.name : '',
      fac ? fac.nrcDocket : '',
      fac ? fac.iaeaPrisId : '',
      region,
      a.name,
      a.dcsaLevel,
      a.ssepFunction,
      a.vendorName || '',
      a.hardwareDataDiodeEnforced ? 'YES' : 'NO',
      a.zeroInboundConnectivity ? 'YES' : 'NO',
      a.physicalKeySwitchLocked ? 'YES' : 'NO',
      a.usbPortsPhysicallyBlocked ? 'YES' : 'NO',
      a.pmmdDualKioskEnforced ? 'YES' : 'NO',
      a.approvalStatus,
      a.firmwareSha256 || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

function exportIncidentsCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const rows = [
    [
      'INCIDENT_ID',
      'FACILITY_ID',
      'NUCLEAR_REGION',
      'CATEGORY',
      'NOTIFICATION_TIER',
      'SEVERITY',
      'STATUS',
      'DETECTED_AT',
      'NRC_OPS_CENTER_NOTIFIED_AT',
      'SSEP_SAFE_SHUTDOWN_VERIFIED',
      'SUMMARY',
    ],
  ];

  for (const inc of state.incidents || []) {
    if (scope !== 'ALL' && String(inc.nuclearRegion || '').toUpperCase() !== scope) continue;
    rows.push([
      inc.id,
      inc.facilityId,
      inc.nuclearRegion,
      inc.category,
      inc.notificationTier,
      inc.severity,
      inc.status,
      inc.detectedAt,
      inc.nrcOpsCenterNotifiedAt || '',
      inc.ssepSafeShutdownVerified ? 'YES' : 'NO',
      inc.summary || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

module.exports = {
  csvCell,
  escapeHtml,
  buildNuclearDossierBundle,
  exportNuclearDossierHtml,
  exportCdaAssetsCsv,
  exportIncidentsCsv,
};
