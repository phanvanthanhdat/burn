'use strict';

const { evaluateUtilityGate } = require('./compliance-engine');
const { evaluateWaterOtAsset, evaluateSanitarySurveyOrRra } = require('./watersec-engine');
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

function buildEpaSanitaryDossierBundle(state, utilityId) {
  const utility = (state.utilities || []).find((u) => u.id === utilityId);
  if (!utility) {
    const err = new Error(`Water utility "${utilityId}" not found`);
    err.status = 404;
    err.code = 'UTILITY_NOT_FOUND';
    throw err;
  }

  const gate = evaluateUtilityGate(state, utilityId);
  const controls = (state.controls || []).filter((c) => c.utilityId === utilityId);
  const otAssets = (state.otAssets || [])
    .filter((a) => a.utilityId === utilityId)
    .map((a) => ({
      ...a,
      evaluation: evaluateWaterOtAsset(a),
    }));
  const surveys = (state.surveys || [])
    .filter((s) => s.utilityId === utilityId)
    .map((s) => ({
      ...s,
      evaluation: evaluateSanitarySurveyOrRra(s),
    }));
  const otAccessItems = (state.otAccessItems || []).filter((m) => m.utilityId === utilityId);
  const incidents = (state.incidents || []).filter((i) => i.utilityId === utilityId);
  const scadaIntegrators = (state.scadaIntegrators || []).filter(
    (v) => v.utilityId === utilityId || v.utilityId === 'UTILITY_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.utilityId === utilityId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.utilityId === utilityId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'watersecforge.epa-awia-sanitary-dossier/v1',
    standards: utility.requiredRegimes,
    generatedAt: new Date().toISOString(),
    utility,
    gate,
    controls,
    otAssets,
    surveys,
    otAccessItems,
    incidents,
    scadaIntegrators,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportEpaDossierHtml(state, utilityId) {
  const bundle = buildEpaSanitaryDossierBundle(state, utilityId);
  const u = bundle.utility;
  const g = bundle.gate;
  const assetRows = bundle.otAssets
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.name)}</td><td>${escapeHtml(a.assetType)}</td><td>L${escapeHtml(
          a.purdueLevel
        )}</td><td>${escapeHtml(
          a.controlsChemicalDosing
            ? a.hardwareDosingInterlockVerified
              ? 'HARDWIRED OK'
              : 'MISSING INTERLOCK'
            : 'N/A'
        )}</td><td>${escapeHtml(a.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length === 0
      ? '<li>None — Water utility cleared under US EPA AWIA §2013, Sanitary Survey &amp; EU NIS2/CER gate.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>EPA AWIA §2013 &amp; Sanitary Survey Dossier — ${escapeHtml(u.name)}</title>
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
  <h1>US EPA AWIA §2013 / SDWA Sanitary Survey Cyber Dossier</h1>
  <div class="meta">
    Utility: <strong>${escapeHtml(u.name)}</strong> (${escapeHtml(u.id)}) |
    EPA PWSID: <strong>${escapeHtml(u.pwsid)}</strong> |
    NPDES Permit: <strong>${escapeHtml(u.npdesPermitId || 'N/A')}</strong> |
    EPA Region: <strong>${escapeHtml(u.epaRegion)}</strong> |
    Decision: <span class="badge">${escapeHtml(g.decision)}</span>
  </div>
  <p><strong>AWIA Tier:</strong> ${escapeHtml(u.awiaTier)} |
     <strong>Population Served:</strong> ${escapeHtml(u.populationServed)} |
     <strong>Daily Flow:</strong> ${escapeHtml(u.dailyFlowMgd)} ${escapeHtml(u.flowUnit)} |
     <strong>Controls Verified:</strong> ${escapeHtml(g.controlsVerified)}/${escapeHtml(g.controlsTotal)} (${escapeHtml(g.controlScorePct)}%) |
     <strong>Estimated BWA &amp; SDWA Civil Penalty Exposure:</strong> ${escapeHtml(g.exposure.totalExposureFormatted)}</p>
  <h2>Chemical-Dosing PLCs &amp; Water SCADA OT Assets</h2>
  <table>
    <thead><tr><th>OT Asset</th><th>Type</th><th>Purdue</th><th>Chem-Dosing Interlock</th><th>Status</th></tr></thead>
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

function exportOtAssetsCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const utilitiesById = new Map((state.utilities || []).map((u) => [u.id, u]));
  const rows = [
    [
      'ASSET_ID',
      'UTILITY_ID',
      'UTILITY_NAME',
      'EPA_PWSID',
      'NPDES_PERMIT_ID',
      'EPA_REGION',
      'ASSET_NAME',
      'ASSET_TYPE',
      'VENDOR_NAME',
      'PURDUE_LEVEL',
      'NO_DIRECT_INTERNET',
      'DEFAULT_CREDS_ELIMINATED',
      'CHEM_DOSING_PLC',
      'HARDWIRED_INTERLOCK',
      'PHISHING_RESISTANT_MFA',
      'PASSIVE_OT_IDS',
      'APPROVAL_STATUS',
      'FIRMWARE_SHA256',
    ],
  ];

  for (const a of state.otAssets || []) {
    const util = utilitiesById.get(a.utilityId);
    const region = (util && util.epaRegion) || a.epaRegion || 'EPA_REGION_4_SOUTHEAST';
    if (scope !== 'ALL' && String(region).toUpperCase() !== scope) continue;
    rows.push([
      a.id,
      a.utilityId,
      util ? util.name : '',
      util ? util.pwsid : '',
      util ? util.npdesPermitId || '' : '',
      region,
      a.name,
      a.assetType,
      a.vendorName || '',
      `L${a.purdueLevel}`,
      a.noDirectInternetExposure ? 'YES' : 'NO',
      a.defaultCredentialsEliminated ? 'YES' : 'NO',
      a.controlsChemicalDosing ? 'YES' : 'NO',
      a.hardwareDosingInterlockVerified ? 'YES' : 'NO',
      a.phishingResistantMfa ? 'YES' : 'NO',
      a.passiveOtMonitoringActive ? 'YES' : 'NO',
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
      'UTILITY_ID',
      'EPA_REGION',
      'CATEGORY',
      'SEVERITY',
      'STATUS',
      'DETECTED_AT',
      'CISA_WATERISAC_24H_NOTIFIED_AT',
      'EPA_PRIMACY_NOTIFIED_AT',
      'MANUAL_SAFE_WATER_VERIFIED',
      'SUMMARY',
    ],
  ];

  for (const inc of state.incidents || []) {
    if (scope !== 'ALL' && String(inc.epaRegion || '').toUpperCase() !== scope) continue;
    rows.push([
      inc.id,
      inc.utilityId,
      inc.epaRegion,
      inc.category,
      inc.severity,
      inc.status,
      inc.detectedAt,
      inc.cisaWaterIsacNotifiedAt || '',
      inc.epaPrimacyNotifiedAt || '',
      inc.manualFallbackSafeWaterVerified ? 'YES' : 'NO',
      inc.summary || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

module.exports = {
  csvCell,
  escapeHtml,
  buildEpaSanitaryDossierBundle,
  exportEpaDossierHtml,
  exportOtAssetsCsv,
  exportIncidentsCsv,
};
