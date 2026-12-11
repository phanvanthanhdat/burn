'use strict';

const { evaluateFacilityGate } = require('./compliance-engine');
const { evaluateLabOtAsset, evaluateBioriskAudit } = require('./biosec-engine');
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

function buildBioDossierBundle(state, facilityId) {
  const facility = (state.facilities || []).find((f) => f.id === facilityId);
  if (!facility) {
    const err = new Error(`Biosecurity facility "${facilityId}" not found`);
    err.status = 404;
    err.code = 'FACILITY_NOT_FOUND';
    throw err;
  }

  const gate = evaluateFacilityGate(state, facilityId);
  const controls = (state.controls || []).filter((c) => c.facilityId === facilityId);
  const labOtAssets = (state.labOtAssets || [])
    .filter((a) => a.facilityId === facilityId)
    .map((a) => ({
      ...a,
      evaluation: evaluateLabOtAsset(a),
    }));
  const bioriskAudits = (state.bioriskAudits || [])
    .filter((r) => r.facilityId === facilityId)
    .map((r) => ({
      ...r,
      evaluation: evaluateBioriskAudit(r),
    }));
  const dnaPatchItems = (state.dnaPatchItems || []).filter((m) => m.facilityId === facilityId);
  const incidents = (state.incidents || []).filter((i) => i.facilityId === facilityId);
  const bioVendors = (state.bioVendors || []).filter(
    (v) => v.facilityId === facilityId || v.facilityId === 'FACILITY_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.facilityId === facilityId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.facilityId === facilityId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      fsapRestricted: Boolean(r.fsapRestricted),
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'biosecforge.fsap-iso35001-biorisk-dossier/v1',
    standards: facility.requiredRegimes,
    generatedAt: new Date().toISOString(),
    facility,
    gate,
    controls,
    labOtAssets,
    bioriskAudits,
    dnaPatchItems,
    incidents,
    bioVendors,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportBioDossierHtml(state, facilityId) {
  const bundle = buildBioDossierBundle(state, facilityId);
  const f = bundle.facility;
  const g = bundle.gate;
  const assetRows = bundle.labOtAssets
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.name)}</td><td>${escapeHtml(a.assetClass)}</td><td>${escapeHtml(
          a.vendorName || ''
        )}</td><td>${escapeHtml(
          a.dualCustodyBiometricEnforced ? 'DUAL-CUSTODY PACS' : 'SINGLE-ACCESS'
        )}</td><td>${escapeHtml(
          a.otAirGapSegmented ? 'OT AIR-GAP' : 'UNSEGMENTED'
        )}</td><td>${escapeHtml(a.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length === 0
      ? '<li>None — High-containment biosecurity facility cleared under CDC/USDA 42 CFR Part 73, HHS DNA Screening &amp; ISO 35001 gate.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>CDC/USDA FSAP 42 CFR Part 73 &amp; ISO 35001 Biorisk Dossier — ${escapeHtml(f.name)}</title>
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
  <h1>CDC/USDA FSAP (42 CFR Part 73), HHS DNA Screening &amp; ISO 35001 Biorisk Dossier</h1>
  <div class="meta">
    Facility: <strong>${escapeHtml(f.name)}</strong> (${escapeHtml(f.id)}) |
    FSAP Entity ID: <strong>${escapeHtml(f.fsapEntityId)}</strong> |
    CLIA/ISO Lab ID: <strong>${escapeHtml(f.cliaIsoLabId)}</strong> |
    Primary Pathogen: <strong>${escapeHtml(f.primaryPathogenName)} (${escapeHtml(f.primaryPathogenTaxId)})</strong> |
    Region: <strong>${escapeHtml(f.bioRegion)}</strong> |
    Decision: <span class="badge">${escapeHtml(g.decision)}</span>
  </div>
  <p><strong>Biorisk Tier:</strong> ${escapeHtml(f.bioriskTier)} |
     <strong>Containment Suites / Tier-1 Agents:</strong> ${escapeHtml(f.activeContainmentSuites)} suite(s) / ${escapeHtml(f.tier1AgentCount)} Tier-1 BSAT |
     <strong>Controls Verified:</strong> ${escapeHtml(g.controlsVerified)}/${escapeHtml(g.controlsTotal)} (${escapeHtml(g.controlScorePct)}%) |
     <strong>Estimated Batch Quarantine &amp; 42 CFR §73.21 Civil Penalty Exposure:</strong> ${escapeHtml(g.exposure.totalExposureFormatted)}</p>
  <h2>BSL Bioreactor, HVAC/HEPA BMS, Synthesizer &amp; Freezer PACS OT Isolation Matrix</h2>
  <table>
    <thead><tr><th>Lab OT Asset</th><th>Asset Class</th><th>OEM Vendor</th><th>Dual-Custody PACS</th><th>OT Air-Gap</th><th>Status</th></tr></thead>
    <tbody>${assetRows}</tbody>
  </table>
  <h2>Open Biorisk Gate Blockers</h2>
  <ul>${blockerItems}</ul>
  <p style="font-size:12px;color:#64748b;">Audit Chain: ${escapeHtml(
    bundle.auditChainVerification.valid ? 'VALID' : 'BROKEN'
  )} (${escapeHtml(bundle.auditChainVerification.count)} entries) | Generated ${escapeHtml(bundle.generatedAt)}</p>
</body>
</html>`;
}

function exportLabOtAssetsCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const facById = new Map((state.facilities || []).map((f) => [f.id, f]));
  const rows = [
    [
      'ASSET_ID',
      'FACILITY_ID',
      'FACILITY_NAME',
      'FSAP_ENTITY_ID',
      'CLIA_ISO_LAB_ID',
      'BIO_REGION',
      'ASSET_NAME',
      'ASSET_CLASS',
      'VENDOR_NAME',
      'TIER1_AGENT_ASSET',
      'DUAL_CUSTODY_BIOMETRIC',
      'OT_AIRGAP_SEGMENTED',
      'OUTBOUND_TELEMETRY_BLOCKED',
      'MFA_ENFORCED',
      'PLC_RUN_SWITCH_LOCKED',
      'USB_PORTS_LOCKED',
      'APPROVAL_STATUS',
      'FIRMWARE_SHA256',
    ],
  ];

  for (const a of state.labOtAssets || []) {
    const fac = facById.get(a.facilityId);
    const region = (fac && fac.bioRegion) || a.bioRegion || 'US_CDC_FSAP';
    if (scope !== 'ALL' && String(region).toUpperCase() !== scope) continue;
    rows.push([
      a.id,
      a.facilityId,
      fac ? fac.name : '',
      fac ? fac.fsapEntityId : '',
      fac ? fac.cliaIsoLabId : '',
      region,
      a.name,
      a.assetClass,
      a.vendorName || '',
      a.tier1AgentAsset ? 'YES' : 'NO',
      a.dualCustodyBiometricEnforced ? 'YES' : 'NO',
      a.otAirGapSegmented ? 'YES' : 'NO',
      a.outboundTelemetryBlocked ? 'YES' : 'NO',
      a.mfaEnforced ? 'YES' : 'NO',
      a.plcRunSwitchLocked ? 'YES' : 'NO',
      a.usbPortsLocked ? 'YES' : 'NO',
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
      'BIO_REGION',
      'CATEGORY',
      'NOTIFICATION_TIER',
      'SEVERITY',
      'STATUS',
      'DETECTED_AT',
      'REGULATOR_NOTIFIED_AT',
      'FSAP_FORM3_NUMBER',
      'CONTAINMENT_LOCKDOWN_VERIFIED',
      'SUMMARY',
    ],
  ];

  for (const inc of state.incidents || []) {
    if (scope !== 'ALL' && String(inc.bioRegion || '').toUpperCase() !== scope) continue;
    rows.push([
      inc.id,
      inc.facilityId,
      inc.bioRegion,
      inc.category,
      inc.notificationTier,
      inc.severity,
      inc.status,
      inc.detectedAt,
      inc.regulatorNotifiedAt || '',
      inc.fsapForm3Number || '',
      inc.containmentLockdownVerified ? 'YES' : 'NO',
      inc.summary || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

module.exports = {
  csvCell,
  escapeHtml,
  buildBioDossierBundle,
  exportBioDossierHtml,
  exportLabOtAssetsCsv,
  exportIncidentsCsv,
};
