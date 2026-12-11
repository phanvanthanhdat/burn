'use strict';

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function neutralizeCsvCell(value) {
  let str = String(value == null ? '' : value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function toBomCsvBuffer(headers, rows) {
  const lines = [
    headers.map(neutralizeCsvCell).join(','),
    ...rows.map((row) => row.map(neutralizeCsvCell).join(',')),
  ];
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  return Buffer.concat([bom, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function buildRegulatoryDossierJson(state, mission, gate, details) {
  return {
    schema: 'spacesecforge.spd5-ccsds-eu-space-dossier/v1',
    generatedAt: new Date().toISOString(),
    framework: ['US SPD-5', 'NIST IR 8401', 'NIST IR 8270', 'CCSDS 355.0-B-2 SDLS', 'EU Space Act / NIS2', 'US FCC 47 CFR Part 25'],
    mission: {
      id: mission.id,
      name: mission.name,
      operatorName: mission.operatorName,
      noradCatId: mission.noradCatId,
      cosparId: mission.cosparId,
      spaceFilingId: mission.spaceFilingId,
      jurisdiction: mission.jurisdiction,
      orbitalRegime: mission.orbitalRegime,
      riskTier: mission.riskTier,
      spacecraftCount: mission.spacecraftCount,
      deorbit5YearCompliant: mission.deorbit5YearCompliant,
      certificateToken: mission.certificateToken || null,
    },
    gateEvaluation: gate,
    controls: details.controls,
    spaceAssets: details.spaceAssets,
    audits: details.audits,
    uplinkPackages: details.uplinkPackages,
    incidents: details.incidents,
    vendors: details.vendors,
    waivers: details.waivers,
    auditChainHead: state.auditLog && state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].hash : 'GENESIS',
  };
}

function buildPrintableHtmlDossier(dossier) {
  const m = dossier.mission;
  const g = dossier.gateEvaluation;
  const assetRows = (dossier.spaceAssets || [])
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.id)}</td><td>${escapeHtml(a.name)}</td><td>${escapeHtml(a.segmentType)}</td><td>${escapeHtml(a.cryptoSuite)}</td><td>${escapeHtml(a.sdlsAuthenticatedTc ? 'YES' : 'NO')}</td><td>${escapeHtml(a.status)}</td></tr>`
    )
    .join('');

  const controlRows = (dossier.controls || [])
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.code)}</td><td>${escapeHtml(c.pillar)}</td><td>${escapeHtml(c.title)}</td><td>${escapeHtml(c.status)}</td></tr>`
    )
    .join('');

  const incidentRows = (dossier.incidents || [])
    .map(
      (i) =>
        `<tr><td>${escapeHtml(i.id)}</td><td>${escapeHtml(i.title)}</td><td>${escapeHtml(i.severity)}</td><td>${escapeHtml(i.status)}</td><td>${escapeHtml(i.clock ? i.clock.deadlineAt : '')}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SpaceSecForge Regulatory Dossier - ${escapeHtml(m.name)}</title>
<style>
  body { font-family: Arial, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
  h1, h2 { color: #0c4a6e; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  .meta { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; background: #f8fafc; padding: 12px; border: 1px solid #e2e8f0; }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 4px; font-weight: bold; background: #e0f2fe; color: #0369a1; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
</style>
</head>
<body>
  <h1>SpaceSecForge SPD-5 / CCSDS 355.0-B-2 / EU Space Act Dossier</h1>
  <div class="meta">
    <div><strong>Mission:</strong> ${escapeHtml(m.name)}</div>
    <div><strong>Operator:</strong> ${escapeHtml(m.operatorName)}</div>
    <div><strong>Gate Decision:</strong> <span class="badge">${escapeHtml(g.decision)}</span></div>
    <div><strong>NORAD SATCAT:</strong> ${escapeHtml(m.noradCatId)}</div>
    <div><strong>COSPAR ID:</strong> ${escapeHtml(m.cosparId)}</div>
    <div><strong>ITU/FCC Filing:</strong> ${escapeHtml(m.spaceFilingId)}</div>
    <div><strong>Jurisdiction:</strong> ${escapeHtml(m.jurisdiction)}</div>
    <div><strong>Orbital Regime:</strong> ${escapeHtml(m.orbitalRegime)}</div>
    <div><strong>Total Financial Exposure (USD):</strong> $${escapeHtml(g.exposure.totalExposureUsd)}</div>
  </div>
  <h2>1. Mandatory SPD-5 / CCSDS SDLS Controls</h2>
  <table>
    <thead><tr><th>Code</th><th>Pillar</th><th>Control</th><th>Status</th></tr></thead>
    <tbody>${controlRows}</tbody>
  </table>
  <h2>2. Spacecraft &amp; Ground-Segment SDLS Assets</h2>
  <table>
    <thead><tr><th>ID</th><th>Asset Name</th><th>Segment</th><th>Crypto Suite</th><th>Auth TC</th><th>Status</th></tr></thead>
    <tbody>${assetRows}</tbody>
  </table>
  <h2>3. Space-ISAC / NIS2 / FCC Orbital Incidents</h2>
  <table>
    <thead><tr><th>ID</th><th>Incident</th><th>Severity</th><th>Status</th><th>Statutory Deadline</th></tr></thead>
    <tbody>${incidentRows}</tbody>
  </table>
  <p><small>Schema: ${escapeHtml(dossier.schema)} | Audit Chain Head: ${escapeHtml(dossier.auditChainHead)} | Generated: ${escapeHtml(dossier.generatedAt)}</small></p>
</body>
</html>`;
}

function exportSpaceAssetsCsv(state, missionId) {
  const assets = (state.spaceAssets || []).filter((a) => !missionId || a.missionId === missionId);
  const headers = [
    'ASSET_ID',
    'MISSION_ID',
    'NAME',
    'SEGMENT_TYPE',
    'CRYPTO_SUITE',
    'SDLS_AUTH_TC',
    'ANTI_REPLAY',
    'MOC_AIRGAP',
    'KEY_ROTATION_DAYS',
    'STATUS',
    'CERT_PREFIX',
  ];
  const rows = assets.map((a) => [
    a.id,
    a.missionId,
    a.name,
    a.segmentType,
    a.cryptoSuite,
    a.sdlsAuthenticatedTc ? 'YES' : 'NO',
    a.antiReplayCounterEnabled ? 'YES' : 'NO',
    a.mocAirGapEnforced ? 'YES' : 'NO',
    a.keyRotationDays,
    a.status,
    a.certificateToken ? 'SPSD1' : '',
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportIncidentsCsv(state, missionId) {
  const incidents = (state.incidents || []).filter((i) => !missionId || i.missionId === missionId);
  const headers = [
    'INCIDENT_ID',
    'MISSION_ID',
    'TITLE',
    'SEVERITY',
    'STATUS',
    'DETECTED_AT',
    'REGULATOR_NOTIFIED_AT',
    'SPACE_ISAC_REF',
    'SAFE_MODE_PRESERVED',
  ];
  const rows = incidents.map((i) => [
    i.id,
    i.missionId,
    i.title,
    i.severity,
    i.status,
    i.detectedAt,
    i.regulatorNotifiedAt || '',
    i.spaceIsacRef || '',
    i.safeModePreserved ? 'YES' : 'NO',
  ]);
  return toBomCsvBuffer(headers, rows);
}

module.exports = {
  escapeHtml,
  neutralizeCsvCell,
  toBomCsvBuffer,
  buildRegulatoryDossierJson,
  buildPrintableHtmlDossier,
  exportSpaceAssetsCsv,
  exportIncidentsCsv,
};
