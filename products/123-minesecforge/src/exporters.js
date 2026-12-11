'use strict';

const { sanitizeCsvCell, escapeHtml } = require('./security');
const { evaluateSiteReadiness } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function toBomCsv(headers, rows) {
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(sanitizeCsvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportSitesCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const sites = (state.sites || []).filter(
    (s) => scope === 'ALL' || String(s.region || '').toUpperCase() === scope
  );
  const headers = [
    'SITE_ID',
    'SITE_NAME',
    'MSHA_MINE_ID',
    'ICOLD_TSF_ID',
    'GISTM_CLASS',
    'COMMODITY',
    'REGION',
    'EOR_FIRM',
    'ITRB_ACTIVE',
    'GATE_STATUS',
    'READINESS_SCORE',
    'TOTAL_EXPOSURE_USD',
  ];
  const rows = sites.map((s) => {
    const ev = evaluateSiteReadiness(state, s.id);
    return [
      s.id,
      s.name,
      s.mshaMineId,
      s.tsfId,
      s.gistmClass,
      s.commodity,
      s.region,
      s.eorFirm,
      s.itrbActive ? 'YES' : 'NO',
      ev.gateStatus,
      ev.readinessScore,
      ev.exposure.totalExposureUsd,
    ];
  });
  return toBomCsv(headers, rows);
}

function exportFleetsCsv(state, siteId) {
  const fleets = (state.fleetZones || []).filter((f) => !siteId || f.siteId === siteId);
  const headers = [
    'ZONE_ID',
    'SITE_ID',
    'AHS_FLEET_ID',
    'OEM_VENDOR',
    'TRUCK_COUNT',
    'SL_TARGET',
    'SL_ACHIEVED',
    'ASTOP_AIRGAPPED',
    'REMOTE_OVERRIDE_DISABLED',
    'IT_OT_DMZ',
    'FIRMWARE_SIGNED',
    'STATUS',
    'CERT_KID',
  ];
  const rows = fleets.map((f) => [
    f.id,
    f.siteId,
    f.ahsFleetId,
    f.oemVendor,
    f.truckCount,
    f.slTarget,
    f.slAchieved,
    f.aStopAirGapped ? 'TRUE' : 'FALSE',
    f.remoteOverrideDisabled ? 'TRUE' : 'FALSE',
    f.itOtDmzEnforced ? 'TRUE' : 'FALSE',
    f.firmwareSigned ? 'TRUE' : 'FALSE',
    f.status,
    f.certificate ? f.certificate.kid : '',
  ]);
  return toBomCsv(headers, rows);
}

function exportTelemetryCsv(state, siteId) {
  const checks = (state.telemetryChecks || []).filter((t) => !siteId || t.siteId === siteId);
  const headers = [
    'CHECK_ID',
    'SITE_ID',
    'SENSOR_ID',
    'SENSOR_TYPE',
    'READING_VALUE',
    'AMBER_THRESHOLD',
    'RED_THRESHOLD',
    'TARP_LEVEL',
    'SIGNATURE_VALID',
    'FLATLINE_DETECTED',
    'STATUS',
    'RECORDED_AT',
  ];
  const rows = checks.map((t) => [
    t.id,
    t.siteId,
    t.sensorId,
    t.sensorType,
    t.readingValue,
    t.amberThreshold,
    t.redThreshold,
    t.tarpLevel,
    t.sensorSignatureValid ? 'VALID' : 'TAMPERED',
    t.flatlineDetected ? 'YES' : 'NO',
    t.status,
    t.recordedAt,
  ]);
  return toBomCsv(headers, rows);
}

function buildDossierJson(state, siteId, certObj) {
  const site = (state.sites || []).find((s) => s.id === siteId);
  if (!site) {
    const err = new Error(`Mine site "${siteId}" not found`);
    err.status = 404;
    err.code = 'SITE_NOT_FOUND';
    throw err;
  }
  const evaluation = evaluateSiteReadiness(state, siteId);
  const fleetZones = (state.fleetZones || []).filter((f) => f.siteId === siteId);
  const telemetryChecks = (state.telemetryChecks || []).filter((t) => t.siteId === siteId);
  const audits = (state.audits || []).filter((a) => a.siteId === siteId);
  const incidents = (state.incidents || []).filter((i) => i.siteId === siteId);
  const vendors = (state.vendors || []).filter((v) => v.siteId === siteId);
  const waivers = (state.waivers || []).filter((w) => w.siteId === siteId);

  return {
    schema: 'MineSecForge.GISTM.MSHA.IEC62443.Dossier/v1',
    generatedAt: new Date().toISOString(),
    site: {
      id: site.id,
      name: site.name,
      mshaMineId: site.mshaMineId,
      tsfId: site.tsfId,
      gistmClass: site.gistmClass,
      commodity: site.commodity,
      region: site.region,
      eorFirm: site.eorFirm,
      itrbActive: site.itrbActive,
      frozen: Boolean(site.frozen),
    },
    evaluation,
    controls: site.controls,
    fleetZones,
    telemetryChecks,
    audits,
    incidents,
    vendors,
    waivers,
    receiptCertificate: certObj || null,
  };
}

function buildDossierHtml(dossier) {
  const s = dossier.site;
  const ev = dossier.evaluation;
  const ctrlRows = (dossier.controls || [])
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.code)}</td><td>${escapeHtml(c.framework)}</td><td>${escapeHtml(c.title)}</td><td>${escapeHtml(c.status)}</td><td>${c.nonWaivable ? 'STATUTORY' : 'STANDARD'}</td></tr>`
    )
    .join('');

  const fleetRows = (dossier.fleetZones || [])
    .map(
      (f) =>
        `<tr><td>${escapeHtml(f.ahsFleetId)}</td><td>${escapeHtml(f.oemVendor)}</td><td>${escapeHtml(f.truckCount)}</td><td>SL-${escapeHtml(f.slAchieved)} / SL-${escapeHtml(f.slTarget)}</td><td>${f.aStopAirGapped && f.remoteOverrideDisabled ? 'AIR-GAPPED' : 'EXPOSED'}</td><td>${escapeHtml(f.status)}</td></tr>`
    )
    .join('');

  const telRows = (dossier.telemetryChecks || [])
    .map(
      (t) =>
        `<tr><td>${escapeHtml(t.sensorId)}</td><td>${escapeHtml(t.sensorType)}</td><td>${escapeHtml(t.readingValue)}</td><td>${escapeHtml(t.tarpLevel)}</td><td>${t.sensorSignatureValid ? 'VERIFIED' : 'TAMPER'}</td><td>${escapeHtml(t.status)}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>MineSecForge Compliance Dossier — ${escapeHtml(s.name)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
  h1, h2 { color: #0f172a; border-bottom: 2px solid #cbd5e1; padding-bottom: 4px; }
  .meta { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; background: #f8fafc; padding: 12px; border: 1px solid #cbd5e1; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #e2e8f0; }
  .badge { font-weight: 700; padding: 2px 8px; border-radius: 4px; background: #dbeafe; }
  .cert { font-family: monospace; font-size: 11px; word-break: break-all; background: #f1f5f9; padding: 8px; border: 1px solid #94a3b8; }
</style>
</head>
<body>
  <h1>MineSecForge — GISTM / MSHA 30 CFR / IEC 62443 Executive Compliance Dossier</h1>
  <div class="meta">
    <div><strong>Mine Site:</strong> ${escapeHtml(s.name)}</div>
    <div><strong>MSHA Mine ID:</strong> ${escapeHtml(s.mshaMineId)}</div>
    <div><strong>ICOLD TSF ID:</strong> ${escapeHtml(s.tsfId)}</div>
    <div><strong>GISTM Consequence:</strong> ${escapeHtml(s.gistmClass)}</div>
    <div><strong>Commodity / Region:</strong> ${escapeHtml(s.commodity)} / ${escapeHtml(s.region)}</div>
    <div><strong>Gate Status:</strong> <span class="badge">${escapeHtml(ev.gateStatus)} (${escapeHtml(ev.readinessScore)}/100)</span></div>
    <div><strong>Engineer of Record:</strong> ${escapeHtml(s.eorFirm)}</div>
    <div><strong>MSHA / Curtailment Exposure:</strong> ${escapeHtml(ev.exposure.totalExposureUsd)}</div>
    <div><strong>Generated:</strong> ${escapeHtml(dossier.generatedAt)}</div>
  </div>
  <h2>1. Mandatory GISTM / MSHA / IEC 62443 Controls</h2>
  <table><thead><tr><th>Code</th><th>Framework</th><th>Control</th><th>Status</th><th>Tier</th></tr></thead><tbody>${ctrlRows}</tbody></table>
  <h2>2. Autonomous Haulage & Fleet OT Air-Gap Zones</h2>
  <table><thead><tr><th>AHS Fleet ID</th><th>OEM</th><th>Trucks</th><th>IEC 62443 SL</th><th>A-Stop Interlock</th><th>Status</th></tr></thead><tbody>${fleetRows}</tbody></table>
  <h2>3. Piezometer & TSF Geotechnical Telemetry Integrity</h2>
  <table><thead><tr><th>Sensor ID</th><th>Type</th><th>Reading</th><th>TARP</th><th>Crypto Integrity</th><th>Status</th></tr></thead><tbody>${telRows}</tbody></table>
  <h2>4. Ed25519 Signed Dossier Receipt (MSPR1)</h2>
  <div class="cert">${escapeHtml(dossier.receiptCertificate ? dossier.receiptCertificate.token : 'UNSIGNED_PREVIEW')}</div>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  toBomCsv,
  exportSitesCsv,
  exportFleetsCsv,
  exportTelemetryCsv,
  buildDossierJson,
  buildDossierHtml,
};
