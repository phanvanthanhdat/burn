'use strict';

const crypto = require('node:crypto');
const { escapeHtml, neutralizeCsvCell } = require('./security');
const { computeFacilityReadiness } = require('./compliance-engine');
const { formatEurCents } = require('./dcsec-engine');

function buildA4DossierHtml(state, facilityId) {
  const facility = (state.facilities || []).find((f) => f.id === facilityId);
  if (!facility) {
    const err = new Error(`Facility "${facilityId}" not found`);
    err.status = 404;
    err.code = 'FACILITY_NOT_FOUND';
    throw err;
  }
  const readiness = computeFacilityReadiness(state, facilityId);
  const controls = (state.controls || []).filter((c) => c.facilityId === facilityId);
  const subsystems = (state.subsystems || []).filter((s) => s.facilityId === facilityId);
  const certs = (state.certificates || []).filter((c) => c.payload && c.payload.facilityId === facilityId).slice(0, 10);

  const css = [
    '@page { size: A4; margin: 16mm; }',
    'body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: #0f172a; line-height: 1.45; font-size: 11px; margin: 0; padding: 20px; }',
    'h1 { font-size: 18px; margin: 0 0 4px 0; color: #0b1220; }',
    'h2 { font-size: 13px; margin: 16px 0 6px 0; border-bottom: 1px solid #cbd5e1; padding-bottom: 3px; color: #1e293b; }',
    '.meta { color: #475569; margin-bottom: 12px; }',
    '.kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 10px 0; }',
    '.kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px; background: #f8fafc; }',
    '.kpi strong { display: block; font-size: 15px; color: #0f172a; }',
    'table { width: 100%; border-collapse: collapse; margin-top: 6px; }',
    'th, td { border: 1px solid #cbd5e1; padding: 5px 6px; text-align: left; vertical-align: top; }',
    'th { background: #f1f5f9; font-weight: 600; }',
    '.badge-pass { color: #166534; font-weight: 700; }',
    '.badge-fail { color: #991b1b; font-weight: 700; }',
    'code { font-family: ui-monospace, Consolas, monospace; font-size: 10px; word-break: break-all; }',
  ].join('\n');

  const styleHash = crypto.createHash('sha256').update(css, 'utf8').digest('base64');
  const cspHeader = `default-src 'none'; style-src 'sha256-${styleHash}'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'`;

  const controlRows = controls
    .map(
      (c) =>
        `<tr><td><code>${escapeHtml(c.id)}</code></td><td>${escapeHtml(c.framework)}</td><td>${escapeHtml(c.title)}</td><td class="${c.status === 'PASS' ? 'badge-pass' : 'badge-fail'}">${escapeHtml(c.status)}</td><td>${c.nonWaivable ? 'YES' : 'NO'}</td></tr>`
    )
    .join('');

  const subRows = subsystems
    .map(
      (s) =>
        `<tr><td><code>${escapeHtml(s.controllerId)}</code></td><td>${escapeHtml(s.subsystemType)}</td><td>${escapeHtml(s.protocol)}</td><td>${escapeHtml((s.lastEvaluation && s.lastEvaluation.securityLevelAchieved) || 'N/A')}</td><td class="${s.lastEvaluation && s.lastEvaluation.gateDecision === 'PASS' ? 'badge-pass' : 'badge-fail'}">${escapeHtml((s.lastEvaluation && s.lastEvaluation.gateDecision) || 'PENDING')}</td></tr>`
    )
    .join('');

  const certRows = certs
    .map(
      (c) =>
        `<tr><td><code>${escapeHtml(c.certType)}</code></td><td><code>${escapeHtml(c.kid)}</code></td><td>${escapeHtml(c.issuedAt)}</td><td><code>${escapeHtml(c.digestSha256.slice(0, 24))}...</code></td></tr>`
    )
    .join('');

  const eed = readiness.eedSummary;
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DCSecForge Regulatory Compliance Dossier - ${escapeHtml(facility.name)}</title>
<style>${css}</style>
</head>
<body>
<h1>DCSecForge Data Center OT &amp; EU EED Compliance Dossier</h1>
<div class="meta">
  Facility: <strong>${escapeHtml(facility.name)}</strong> (${escapeHtml(facility.operatorName)}) |
  EED ID: <code>${escapeHtml(facility.eedFacilityId)}</code> |
  PeeringDB: <code>${escapeHtml(facility.peeringDbId)}</code> |
  Tier: <strong>${escapeHtml(facility.tier)}</strong> / ${escapeHtml(facility.en50600Class)} |
  Generated: ${escapeHtml(new Date().toISOString())}
</div>
<div class="kpi-grid">
  <div class="kpi"><span>Readiness Score</span><strong>${escapeHtml(readiness.score)}/100 (${escapeHtml(readiness.grade)})</strong></div>
  <div class="kpi"><span>NIS2 Classification</span><strong>${escapeHtml(readiness.scope.nis2EntityType)}</strong></div>
  <div class="kpi"><span>EU EED PUE / REF</span><strong>${eed ? `${escapeHtml(eed.pueFormatted)} / ${escapeHtml(eed.refPercentFormatted)}%` : 'N/A'}</strong></div>
  <div class="kpi"><span>Open Risk Exposure</span><strong>${escapeHtml(formatEurCents(readiness.aggregateExposureEurCents))}</strong></div>
</div>
<h2>1. BMS / EPMS / Liquid-Cooling CDU OT Subsystems (Zero-Leakage Redacted)</h2>
<table>
  <thead><tr><th>Controller ID</th><th>Type</th><th>Protocol</th><th>IEC 62443 SL</th><th>Gate</th></tr></thead>
  <tbody>${subRows || '<tr><td colspan="5">No subsystems registered</td></tr>'}</tbody>
</table>
<h2>2. 18-Control EN 50600 / IEC 62443 / EU NIS2 / EU EED Matrix</h2>
<table>
  <thead><tr><th>Control</th><th>Framework</th><th>Requirement</th><th>Status</th><th>Non-Waivable</th></tr></thead>
  <tbody>${controlRows}</tbody>
</table>
<h2>3. Ed25519 Cryptographic Attestation Receipts (Offline JWKS Verifiable)</h2>
<table>
  <thead><tr><th>Type</th><th>Key ID (kid)</th><th>Issued At</th><th>SHA-256 Digest</th></tr></thead>
  <tbody>${certRows || '<tr><td colspan="4">No certificates issued</td></tr>'}</tbody>
</table>
</body>
</html>`;

  return { html, cspHeader, styleHash };
}

function buildControlsCsv(state, facilityId) {
  const rows = [['FacilityId', 'ControlId', 'Framework', 'Domain', 'Title', 'Weight', 'NonWaivable', 'Status', 'Owner', 'EvidenceRef', 'Notes']];
  const controls = (state.controls || []).filter((c) => !facilityId || c.facilityId === facilityId);
  for (const c of controls) {
    rows.push([
      c.facilityId,
      c.id,
      c.framework,
      c.domain,
      c.title,
      c.weight,
      c.nonWaivable ? 'YES' : 'NO',
      c.status,
      c.owner || '',
      c.evidenceRef || '',
      c.notes || '',
    ]);
  }
  return rows.map((r) => r.map((cell) => neutralizeCsvCell(cell)).join(',')).join('\r\n');
}

function buildEedCsv(state, facilityId) {
  const rows = [['FacilityId', 'EedFacilityId', 'ReportingPeriod', 'InstalledItPowerKw', 'PUE', 'PueTarget', 'WUE_L_per_kWh', 'REF_Pct', 'ERF_Pct', 'Status', 'ExposureEurCents']];
  const reports = (state.eedReports || []).filter((e) => !facilityId || e.facilityId === facilityId);
  for (const e of reports) {
    const fac = (state.facilities || []).find((f) => f.id === e.facilityId) || {};
    const m = e.metrics || {};
    rows.push([
      e.facilityId,
      fac.eedFacilityId || '',
      e.reportingPeriod,
      m.installedItPowerKw ?? e.installedItPowerKw,
      m.pueFormatted || '',
      m.pueTargetFormatted || '',
      m.wueLitersPerKwhFormatted || '',
      m.refPercentFormatted || '',
      m.erfPercentFormatted || '',
      m.eedStatus || '',
      m.statutoryNonComplianceExposureEurCents || '0',
    ]);
  }
  return rows.map((r) => r.map((cell) => neutralizeCsvCell(cell)).join(',')).join('\r\n');
}

module.exports = {
  buildA4DossierHtml,
  buildControlsCsv,
  buildEedCsv,
};
