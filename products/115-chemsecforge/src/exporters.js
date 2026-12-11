'use strict';

const { evaluateFacilityGate } = require('./compliance-engine');
const { evaluateSisAsset, evaluatePhaOrSspReview } = require('./chemsec-engine');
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

function buildCfatsRmpDossierBundle(state, facilityId) {
  const facility = (state.facilities || []).find((f) => f.id === facilityId);
  if (!facility) {
    const err = new Error(`Chemical facility "${facilityId}" not found`);
    err.status = 404;
    err.code = 'FACILITY_NOT_FOUND';
    throw err;
  }

  const gate = evaluateFacilityGate(state, facilityId);
  const controls = (state.controls || []).filter((c) => c.facilityId === facilityId);
  const sisAssets = (state.sisAssets || [])
    .filter((a) => a.facilityId === facilityId)
    .map((a) => ({
      ...a,
      evaluation: evaluateSisAsset(a),
    }));
  const phaReviews = (state.phaReviews || [])
    .filter((r) => r.facilityId === facilityId)
    .map((r) => ({
      ...r,
      evaluation: evaluatePhaOrSspReview(r),
    }));
  const mocPatchItems = (state.mocPatchItems || []).filter((m) => m.facilityId === facilityId);
  const incidents = (state.incidents || []).filter((i) => i.facilityId === facilityId);
  const sisVendors = (state.sisVendors || []).filter(
    (v) => v.facilityId === facilityId || v.facilityId === 'FACILITY_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.facilityId === facilityId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.facilityId === facilityId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      cviProtected: Boolean(r.cviProtected),
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'chemsecforge.cfats-rmp-sis-dossier/v1',
    standards: facility.requiredRegimes,
    generatedAt: new Date().toISOString(),
    facility,
    gate,
    controls,
    sisAssets,
    phaReviews,
    mocPatchItems,
    incidents,
    sisVendors,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportCfatsRmpDossierHtml(state, facilityId) {
  const bundle = buildCfatsRmpDossierBundle(state, facilityId);
  const f = bundle.facility;
  const g = bundle.gate;
  const assetRows = bundle.sisAssets
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.name)}</td><td>${escapeHtml(a.silLevel)}</td><td>L${escapeHtml(
          a.purdueLevel
        )}</td><td>${escapeHtml(a.bpcsSisAirGapped ? 'AIR-GAPPED' : 'SHARED BPCS/SIS')}</td><td>${escapeHtml(
          a.safetyPlcKeySwitchRunLocked ? 'KEY-SWITCH RUN LOCKED' : 'PROGRAM/REMOTE EXPOSED'
        )}</td><td>${escapeHtml(a.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length === 0
      ? '<li>None — Chemical facility cleared under DHS CISA CFATS RBPS 8/12, EPA RMP 40 CFR Part 68 &amp; IEC 61511 SIS gate.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>DHS CFATS / EPA RMP &amp; IEC 61511 SIS Dossier — ${escapeHtml(f.name)}</title>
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
  <h1>DHS CISA CFATS RBPS 8/12, EPA RMP &amp; IEC 61511 SIS Cyber Dossier (CVI)</h1>
  <div class="meta">
    Facility: <strong>${escapeHtml(f.name)}</strong> (${escapeHtml(f.id)}) |
    EPA RMP ID: <strong>${escapeHtml(f.epaRmpFormatted || f.epaRmpId)}</strong> |
    Primary COI CAS: <strong>${escapeHtml(f.primaryCoiCas)} (${escapeHtml(f.primaryCoiName)})</strong> |
    Region: <strong>${escapeHtml(f.chemRegion)}</strong> |
    Decision: <span class="badge">${escapeHtml(g.decision)}</span>
  </div>
  <p><strong>CFATS / Seveso Tier:</strong> ${escapeHtml(f.cfatsTier)} |
     <strong>RMP Program:</strong> ${escapeHtml(f.rmpProgramLevel)} |
     <strong>COI Inventory:</strong> ${escapeHtml(f.coiQuantityLbs)} lbs |
     <strong>Controls Verified:</strong> ${escapeHtml(g.controlsVerified)}/${escapeHtml(g.controlsTotal)} (${escapeHtml(g.controlScorePct)}%) |
     <strong>Estimated Shutdown &amp; CAA/CFATS Exposure:</strong> ${escapeHtml(g.exposure.totalExposureFormatted)}</p>
  <h2>IEC 61511 Safety PLCs &amp; BPCS/DCS OT Assets</h2>
  <table>
    <thead><tr><th>SIS / OT Asset</th><th>SIL</th><th>Purdue</th><th>BPCS/SIS Air-Gap</th><th>Safety PLC Key-Switch</th><th>Status</th></tr></thead>
    <tbody>${assetRows}</tbody>
  </table>
  <h2>Open Gate Blockers</h2>
  <ul>${blockerItems}</ul>
  <p style="font-size:12px;color:#64748b;">Audit Chain: ${escapeHtml(
    bundle.auditChainVerification.valid ? 'VALID' : 'BROKEN'
  )} (${escapeHtml(bundle.auditChainVerification.count)} entries) | Generated ${escapeHtml(bundle.generatedAt)}</p>
</body>
</html>`;
}

function exportSisAssetsCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const facilitiesById = new Map((state.facilities || []).map((f) => [f.id, f]));
  const rows = [
    [
      'ASSET_ID',
      'FACILITY_ID',
      'FACILITY_NAME',
      'EPA_RMP_ID',
      'PRIMARY_COI_CAS',
      'CHEM_REGION',
      'ASSET_NAME',
      'ASSET_TYPE',
      'VENDOR_NAME',
      'SIL_LEVEL',
      'PURDUE_LEVEL',
      'BPCS_SIS_AIRGAPPED',
      'KEY_SWITCH_RUN_LOCKED',
      'NO_DIRECT_INTERNET',
      'DIODE_OR_DMZ',
      'PHISHING_RESISTANT_MFA',
      'PASSIVE_OT_DPI',
      'APPROVAL_STATUS',
      'FIRMWARE_SHA256',
    ],
  ];

  for (const a of state.sisAssets || []) {
    const fac = facilitiesById.get(a.facilityId);
    const region = (fac && fac.chemRegion) || a.chemRegion || 'US_DHS_CFATS_GULF_COAST';
    if (scope !== 'ALL' && String(region).toUpperCase() !== scope) continue;
    rows.push([
      a.id,
      a.facilityId,
      fac ? fac.name : '',
      fac ? fac.epaRmpFormatted || fac.epaRmpId : '',
      fac ? fac.primaryCoiCas : '',
      region,
      a.name,
      a.assetType,
      a.vendorName || '',
      a.silLevel || 'SIL_3',
      `L${a.purdueLevel}`,
      a.bpcsSisAirGapped ? 'YES' : 'NO',
      a.safetyPlcKeySwitchRunLocked ? 'YES' : 'NO',
      a.noDirectInternetExposure ? 'YES' : 'NO',
      a.unidirectionalDiodeOrDmz ? 'YES' : 'NO',
      a.phishingResistantMfa ? 'YES' : 'NO',
      a.passiveOtDpiActive ? 'YES' : 'NO',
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
      'CHEM_REGION',
      'CATEGORY',
      'SEVERITY',
      'STATUS',
      'TOXIC_RELEASE_OR_ESD_TRIP',
      'DETECTED_AT',
      'NRC_EPA_15MIN_NOTIFIED_AT',
      'CISA_CFATS_24H_NOTIFIED_AT',
      'HARDWIRED_ESD_SAFESTATE_VERIFIED',
      'SUMMARY',
    ],
  ];

  for (const inc of state.incidents || []) {
    if (scope !== 'ALL' && String(inc.chemRegion || '').toUpperCase() !== scope) continue;
    rows.push([
      inc.id,
      inc.facilityId,
      inc.chemRegion,
      inc.category,
      inc.severity,
      inc.status,
      inc.involvesToxicReleaseOrEsdTrip ? 'YES' : 'NO',
      inc.detectedAt,
      inc.nrcEpaNotifiedAt || '',
      inc.cisaCfatsNotifiedAt || '',
      inc.hardwiredEsdSafeStateVerified ? 'YES' : 'NO',
      inc.summary || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

module.exports = {
  csvCell,
  escapeHtml,
  buildCfatsRmpDossierBundle,
  exportCfatsRmpDossierHtml,
  exportSisAssetsCsv,
  exportIncidentsCsv,
};
