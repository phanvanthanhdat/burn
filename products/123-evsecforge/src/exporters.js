'use strict';

const { evaluateStationGate, computePortfolioSummary } = require('./compliance-engine');
const { canAccessEvRegion, verifyAuditChain, getJwksDocument } = require('./security');
const { sanitizeVaultMeta } = require('./vault-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function neutralizeFormulaCell(val) {
  const s = val === null || val === undefined ? '' : String(val);
  const trimmed = s.replace(/\r?\n/g, ' ');
  if (/^[=+\-@\t\r]/.test(trimmed)) {
    return `'${trimmed}`;
  }
  return trimmed;
}

function escapeCsvCell(val) {
  const safe = neutralizeFormulaCell(val);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function buildBomCsvBuffer(headers, rows) {
  const lines = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(','));
  }
  const body = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
  return Buffer.concat([UTF8_BOM, body]);
}

function escapeHtml(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportStationsCsv(state, actor) {
  const stations = (state.stations || []).filter((s) => canAccessEvRegion(actor, s.evRegion));
  const headers = [
    'STATION_ID',
    'STATION_NAME',
    'REGISTRY_ID',
    'EV_REGION',
    'EV_DOMAIN',
    'CHARGER_TIER',
    'STATUS',
    'GATE_STATUS',
    'CONTROLS_PASSED',
    'OPEN_BLOCKERS',
    'EXPOSURE_USD',
  ];
  const rows = stations.map((s) => {
    const g = evaluateStationGate(state, s.id);
    return [
      s.id,
      s.name,
      s.stationRegistryId,
      s.evRegion,
      s.evDomain,
      s.chargerTier,
      s.status,
      g.status,
      `${g.controlsPassed}/${g.controlsTotal}`,
      g.blockerCount,
      g.exposure.totalExposureUsd,
    ];
  });
  return buildBomCsvBuffer(headers, rows);
}

function exportEvseAssetsCsv(state, actor) {
  const assets = (state.evseAssets || []).filter((a) => canAccessEvRegion(actor, a.evRegion));
  const headers = [
    'ASSET_ID',
    'STATION_ID',
    'EVSE_ID',
    'CHARGER_NAME',
    'OCPP_PROFILE',
    'TLS_VERSION',
    'ISO15118_PKI',
    'TPM2_HSM',
    'UPTIME_PCT',
    'STATUS',
  ];
  const rows = assets.map((a) => [
    a.id,
    a.stationId,
    a.evseId,
    a.name,
    a.ocppSecurityProfile,
    a.tlsVersion,
    a.iso15118PkiValid ? 'VALID' : 'INVALID',
    a.tpm2HsmEnabled ? 'YES' : 'NO',
    `${(Number(a.uptimeBps || 0) / 100).toFixed(2)}%`,
    a.status,
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportFirmwarePkiCsv(state, actor) {
  const items = (state.firmwarePki || []).filter((f) => canAccessEvRegion(actor, f.evRegion));
  const headers = [
    'RECORD_ID',
    'STATION_ID',
    'RECORD_TYPE',
    'TITLE',
    'FIRMWARE_VERSION',
    'KEY_ALGORITHM',
    'CANARY_PCT',
    'CVE_SEVERITY',
    'STATUS',
  ];
  const rows = items.map((f) => [
    f.id,
    f.stationId,
    f.recordType,
    f.title,
    f.firmwareVersion || '',
    f.keyAlgorithm || '',
    f.canaryRolloutPct || '',
    f.cveSeverity || '',
    f.status,
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportIncidentsCsv(state, actor) {
  const items = (state.incidents || []).filter((i) => canAccessEvRegion(actor, i.evRegion));
  const headers = [
    'INCIDENT_ID',
    'STATION_ID',
    'INCIDENT_TYPE',
    'TITLE',
    'EV_REGION',
    'STATUS',
    'DETECTED_AT',
    'UTILITY_DEADLINE_AT',
    'NIS2_CISA_DEADLINE_AT',
  ];
  const rows = items.map((i) => [
    i.id,
    i.stationId,
    i.incidentType,
    i.title,
    i.evRegion,
    i.status,
    i.detectedAt,
    i.utilityDeadlineAt || '',
    i.nis2CisaDeadlineAt || '',
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function buildRegulatoryDossierJson(state, actor, stationId) {
  const scope = actor && actor.regionScope ? actor.regionScope : 'ALL';
  const stations = (state.stations || []).filter(
    (s) => (!stationId || s.id === stationId) && canAccessEvRegion(actor, s.evRegion)
  );
  const gates = stations.map((s) => evaluateStationGate(state, s.id));
  const summary = computePortfolioSummary(state, scope);
  const auditIntegrity = verifyAuditChain(state.auditLog || []);
  const jwks = getJwksDocument(state);
  const vaultRecords = ((state.vault && state.vault.records) || [])
    .filter((v) => (!stationId || v.stationId === stationId) && canAccessEvRegion(actor, v.evRegion))
    .map(sanitizeVaultMeta);

  return {
    schema: 'evsecforge.iso15118-ocpp-nevi-afir-dossier/v1',
    generatedAt: new Date().toISOString(),
    generatedBy: actor ? { id: actor.id, name: actor.name, role: actor.role, regionScope: scope } : null,
    summary,
    stations: stations.map((s) => ({
      ...s,
      gate: gates.find((g) => g.stationId === s.id),
    })),
    evseAssets: (state.evseAssets || []).filter(
      (a) => (!stationId || a.stationId === stationId) && canAccessEvRegion(actor, a.evRegion)
    ),
    audits: (state.audits || []).filter(
      (a) => (!stationId || a.stationId === stationId) && canAccessEvRegion(actor, a.evRegion)
    ),
    firmwarePki: (state.firmwarePki || []).filter(
      (f) => (!stationId || f.stationId === stationId) && canAccessEvRegion(actor, f.evRegion)
    ),
    incidents: (state.incidents || []).filter(
      (i) => (!stationId || i.stationId === stationId) && canAccessEvRegion(actor, i.evRegion)
    ),
    vendors: (state.vendors || []).filter(
      (v) => (!stationId || v.stationId === stationId) && canAccessEvRegion(actor, v.evRegion)
    ),
    waivers: (state.waivers || []).filter(
      (w) => (!stationId || w.stationId === stationId) && canAccessEvRegion(actor, w.evRegion)
    ),
    vaultRecords,
    auditChain: auditIntegrity,
    jwks,
  };
}

function exportDossierHtml(state, actor, stationId) {
  const dossier = buildRegulatoryDossierJson(state, actor, stationId);
  const stRows = dossier.stations
    .map(
      (s) => `<tr>
        <td>${escapeHtml(s.name)}</td>
        <td>${escapeHtml(s.stationRegistryId)}</td>
        <td>${escapeHtml(s.chargerTier)}</td>
        <td>${escapeHtml(s.evRegion)}</td>
        <td><strong>${escapeHtml(s.gate.status)}</strong></td>
        <td>${escapeHtml(`${s.gate.controlsPassed}/${s.gate.controlsTotal}`)}</td>
        <td>${escapeHtml(s.gate.exposure.totalExposureUsd)}</td>
      </tr>`
    )
    .join('');

  const evseRows = dossier.evseAssets
    .map(
      (a) => `<tr>
        <td>${escapeHtml(a.evseId)}</td>
        <td>${escapeHtml(a.name)}</td>
        <td>Profile ${escapeHtml(a.ocppSecurityProfile)} (${escapeHtml(a.tlsVersion)})</td>
        <td>${a.iso15118PkiValid ? 'VALID' : 'INVALID'}</td>
        <td>${escapeHtml(`${(Number(a.uptimeBps || 0) / 100).toFixed(2)}%`)}</td>
        <td>${escapeHtml(a.status)}</td>
      </tr>`
    )
    .join('');

  const incRows = dossier.incidents
    .map(
      (i) => `<tr>
        <td>${escapeHtml(i.title)}</td>
        <td>${escapeHtml(i.incidentType)}</td>
        <td>${escapeHtml(i.status)}</td>
        <td>${escapeHtml(i.detectedAt)}</td>
        <td>${escapeHtml(i.nis2CisaDeadlineAt || 'N/A')}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>EVSecForge — ISO 15118-20, OCPP 2.0.1, US NEVI &amp; EU AFIR Compliance Dossier</title>
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }
  h1, h2 { color: #0c4a6e; border-bottom: 2px solid #0ea5e9; padding-bottom: 4px; }
  .meta { background: #f0f9ff; border: 1px solid #bae6fd; padding: 12px 16px; border-radius: 8px; margin-bottom: 18px; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 22px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; }
  th { background: #f1f5f9; }
</style>
</head>
<body>
  <h1>EVSecForge — ISO 15118-20 Plug&amp;Charge, OCPP 2.0.1 Profile 3 &amp; NEVI/AFIR Regulatory Dossier</h1>
  <div class="meta">
    <div><strong>Schema:</strong> ${escapeHtml(dossier.schema)}</div>
    <div><strong>Generated At:</strong> ${escapeHtml(dossier.generatedAt)}</div>
    <div><strong>Region Scope:</strong> ${escapeHtml(dossier.summary.regionScope)}</div>
    <div><strong>Audit Chain Verified:</strong> ${dossier.auditChain.valid ? 'VALID' : 'BROKEN'} (${escapeHtml(dossier.auditChain.count)} entries)</div>
    <div><strong>Total Exposure:</strong> ${escapeHtml(dossier.summary.totalExposureUsd)}</div>
  </div>
  <h2>1. Registered Fast-Charging &amp; V2G Stations</h2>
  <table>
    <thead><tr><th>Station</th><th>Registry ID</th><th>Tier</th><th>Region</th><th>Gate</th><th>Controls</th><th>Exposure</th></tr></thead>
    <tbody>${stRows || '<tr><td colspan="7">No stations in scope</td></tr>'}</tbody>
  </table>
  <h2>2. OCPP 2.0.1 Profile 3 / ISO 15118-20 EVSE Chargers</h2>
  <table>
    <thead><tr><th>EVSE ID</th><th>Charger</th><th>OCPP / TLS</th><th>Plug&amp;Charge PKI</th><th>Uptime</th><th>Status</th></tr></thead>
    <tbody>${evseRows || '<tr><td colspan="6">No EVSE chargers in scope</td></tr>'}</tbody>
  </table>
  <h2>3. Grid / NIS2 Energy &amp; Payment Incidents</h2>
  <table>
    <thead><tr><th>Incident</th><th>Type</th><th>Status</th><th>Detected At</th><th>NIS2/CISA Deadline</th></tr></thead>
    <tbody>${incRows || '<tr><td colspan="5">No incidents recorded</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  neutralizeFormulaCell,
  buildBomCsvBuffer,
  escapeHtml,
  exportStationsCsv,
  exportEvseAssetsCsv,
  exportFirmwarePkiCsv,
  exportIncidentsCsv,
  buildRegulatoryDossierJson,
  exportDossierHtml,
};
