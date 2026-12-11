'use strict';

const crypto = require('node:crypto');
const { evaluateInverterOtGate } = require('./solarsec-engine');
const { computePlantReadiness } = require('./compliance-engine');

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * OWASP CSV Formula Injection Neutralization + RFC 4180 quoting
 */
function csvCell(value) {
  let s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    s = `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const r of rows) {
    lines.push(r.map(csvCell).join(','));
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

function buildControlsCsv(state, plantId) {
  const controls = (state.controls || []).filter((c) => !plantId || c.plantId === plantId);
  const headers = ['Plant ID', 'Control ID', 'Domain', 'Framework', 'Title', 'Severity', 'Non-Waivable', 'Status', 'Owner', 'Evidence Ref', 'Last Reviewed'];
  const rows = controls.map((c) => [
    c.plantId,
    c.id,
    c.domain,
    c.framework,
    c.title,
    c.severity,
    c.nonWaivable ? 'YES' : 'NO',
    c.status,
    c.owner,
    c.evidenceRef,
    c.lastReviewedAt,
  ]);
  return buildCsv(headers, rows);
}

function buildInverterGateCsv(state, plantId) {
  const assets = (state.inverters || []).filter((i) => !plantId || i.plantId === plantId);
  const headers = [
    'Plant ID',
    'Asset ID',
    'Name',
    'Type',
    'OEM',
    'AC MW',
    'SunSpec Models',
    'Gate Decision',
    'Risk Score',
    'Hard Blocks',
    'UL 2941 Listed',
  ];
  const rows = assets.map((a) => {
    const gate = evaluateInverterOtGate(a);
    return [
      a.plantId,
      a.id,
      a.name,
      a.assetType,
      a.oemVendor,
      a.singleCredentialBlastRadiusMw,
      (a.sunspecModels || []).join(';'),
      gate.decision,
      gate.riskScore,
      gate.hardBlocks.map((hb) => hb.code).join(';') || 'NONE',
      a.ul2941Certified ? 'YES' : 'NO',
    ];
  });
  return buildCsv(headers, rows);
}

function buildIncidentsCsv(state, plantId) {
  const incidents = (state.incidents || []).filter((inc) => !plantId || inc.plantId === plantId);
  const headers = [
    'Incident ID',
    'Plant ID',
    'Title',
    'Severity',
    'Status',
    'Curtailed MW',
    'Unserved MWh',
    'Total USD Exposure',
    'EU NIS2 Ceiling (EUR)',
    '1h TSO Deadline',
    '4h DOE OE-417 Deadline',
    '24h EU NCCS Deadline',
  ];
  const rows = incidents.map((inc) => [
    inc.id,
    inc.plantId,
    inc.title,
    inc.severity,
    inc.status,
    inc.curtailedCapacityMw,
    inc.exposure ? inc.exposure.unservedMwh : '0',
    inc.exposure ? inc.exposure.totalUsdExposureFormatted : '$0.00',
    inc.exposure ? inc.exposure.euNis2ReserveCeilingFormatted : '€0.00',
    inc.exposure && inc.exposure.statutoryDeadlines ? inc.exposure.statutoryDeadlines.tsoControlRoom1h : '',
    inc.exposure && inc.exposure.statutoryDeadlines ? inc.exposure.statutoryDeadlines.doeOe417AndEisac4h : '',
    inc.exposure && inc.exposure.statutoryDeadlines ? inc.exposure.statutoryDeadlines.euNccsEarlyWarning24h : '',
  ]);
  return buildCsv(headers, rows);
}

/**
 * Printable A4 HTML Regulatory Dossier with dynamic SHA-256 CSP style hash (zero unsafe-inline)
 */
function buildA4DossierHtml(state, plantId) {
  const plant = (state.plants || []).find((p) => p.id === plantId);
  if (!plant) {
    const err = new Error(`Plant not found: ${plantId}`);
    err.status = 404;
    err.code = 'PLANT_NOT_FOUND';
    throw err;
  }
  const readiness = computePlantReadiness(state, plantId);
  const controls = (state.controls || []).filter((c) => c.plantId === plantId);
  const inverters = (state.inverters || []).filter((i) => i.plantId === plantId);
  const certs = (state.certificates || []).filter((c) => c.plantId === plantId).slice(0, 8);

  const css = `
    @page { size: A4; margin: 16mm; }
    body { font-family: 'Segoe UI', Arial, sans-serif; color: #0f172a; margin: 0; padding: 20px; background: #ffffff; line-height: 1.45; }
    .header { border-bottom: 3px solid #d97706; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
    .title { font-size: 20px; font-weight: 700; color: #0f172a; margin: 0; }
    .subtitle { font-size: 12px; color: #475569; margin: 4px 0 0; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; }
    .badge-pass { background: #dcfce7; color: #166534; }
    .badge-block { background: #fee2e2; color: #991b1b; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
    .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
    .card-label { font-size: 10px; text-transform: uppercase; color: #64748b; }
    .card-val { font-size: 18px; font-weight: 700; color: #0f172a; margin-top: 2px; }
    h2 { font-size: 14px; border-left: 4px solid #d97706; padding-left: 8px; margin: 18px 0 8px; color: #0f172a; }
    table { width: 100%; border-collapse: collapse; font-size: 11px; margin-bottom: 14px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; font-weight: 700; }
    .mono { font-family: Consolas, monospace; font-size: 10px; word-break: break-all; }
    .footer { margin-top: 22px; border-top: 1px solid #cbd5e1; padding-top: 8px; font-size: 10px; color: #64748b; display: flex; justify-content: space-between; }
  `;

  const styleHash = crypto.createHash('sha256').update(css, 'utf8').digest('base64');
  const cspHeader = `default-src 'none'; style-src 'sha256-${styleHash}'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`;

  const invRows = inverters
    .map((inv) => {
      const g = evaluateInverterOtGate(inv);
      return `<tr>
        <td>${escapeHtml(inv.name)}</td>
        <td>${escapeHtml(inv.assetType)}</td>
        <td>${escapeHtml(inv.oemVendor)}</td>
        <td>${escapeHtml(inv.singleCredentialBlastRadiusMw)} MW</td>
        <td><span class="badge ${g.decision === 'ALLOW' ? 'badge-pass' : 'badge-block'}">${escapeHtml(g.decision)}</span></td>
        <td>${escapeHtml(g.hardBlocks.map((hb) => hb.code).join(', ') || 'NONE')}</td>
      </tr>`;
    })
    .join('');

  const ctrlRows = controls
    .map(
      (c) => `<tr>
        <td class="mono">${escapeHtml(c.id)}</td>
        <td>${escapeHtml(c.framework)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td>${c.nonWaivable ? 'NON-WAIVABLE' : escapeHtml(c.severity)}</td>
        <td>${escapeHtml(c.status)}</td>
      </tr>`
    )
    .join('');

  const certRows = certs
    .map(
      (ct) => `<tr>
        <td class="mono">${escapeHtml(ct.certType)}</td>
        <td class="mono">${escapeHtml(ct.kid)}</td>
        <td>${escapeHtml(ct.summary)}</td>
        <td class="mono">${escapeHtml(ct.digestSha256.slice(0, 24))}…</td>
      </tr>`
    )
    .join('');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SolarSecForge Regulatory Dossier — ${escapeHtml(plant.name)}</title>
  <style>${css}</style>
</head>
<body>
  <div class="header">
    <div>
      <p class="title">SolarSecForge — Solar PV / IBR / DER Cybersecurity Compliance Dossier</p>
      <p class="subtitle">Plant: ${escapeHtml(plant.name)} | EIA: ${escapeHtml(plant.eiaPlantCode)} | NCR: ${escapeHtml(plant.nercNcrId || 'N/A')} | EIC: ${escapeHtml(plant.entsoeEicCode || 'N/A')}</p>
    </div>
    <div>
      <span class="badge ${readiness.certificationReady ? 'badge-pass' : 'badge-block'}">${readiness.certificationReady ? 'CERTIFICATION READY' : 'ACTION REQUIRED'}</span>
    </div>
  </div>

  <div class="grid">
    <div class="card"><div class="card-label">Overall Score</div><div class="card-val">${escapeHtml(readiness.overallScore)}%</div></div>
    <div class="card"><div class="card-label">AC / DC Capacity</div><div class="card-val">${escapeHtml(plant.acCapacityMw)} / ${escapeHtml(plant.dcCapacityMw)} MW</div></div>
    <div class="card"><div class="card-label">Controls Passed</div><div class="card-val">${escapeHtml(readiness.passedControls)} / ${escapeHtml(readiness.totalControls)}</div></div>
    <div class="card"><div class="card-label">IEEE 2030.5 PKI</div><div class="card-val">${escapeHtml(readiness.pkiMetrics.compliancePct)}%</div></div>
  </div>

  <h2>1. Regulatory Classification & Scope</h2>
  <p><strong>Criticality Tier:</strong> ${escapeHtml(plant.scope.criticalityTier)} &nbsp;|&nbsp; <strong>Frameworks:</strong> ${escapeHtml(plant.scope.applicableFrameworks.join('; '))}</p>

  <h2>2. Inverter / PPC / Fleet Gateway Isolation Gate</h2>
  <table>
    <thead><tr><th>Asset</th><th>Type</th><th>OEM</th><th>Blast Radius</th><th>Decision</th><th>Hard Blocks</th></tr></thead>
    <tbody>${invRows || '<tr><td colspan="6">No assets registered</td></tr>'}</tbody>
  </table>

  <h2>3. 18-Control Compliance Matrix (IEEE 1547.3 / UL 2941 / NERC CIP / EU NCCS)</h2>
  <table>
    <thead><tr><th>ID</th><th>Framework</th><th>Control</th><th>Tier</th><th>Status</th></tr></thead>
    <tbody>${ctrlRows}</tbody>
  </table>

  <h2>4. Signed Ed25519 Attestation Certificates (JWKS Offline Verifiable)</h2>
  <table>
    <thead><tr><th>Type</th><th>Key ID</th><th>Summary</th><th>SHA-256 Digest</th></tr></thead>
    <tbody>${certRows || '<tr><td colspan="4">No certificates issued yet</td></tr>'}</tbody>
  </table>

  <div class="footer">
    <span>Generated by SolarSecForge v1.0.0 — Zero-Dependency Self-Hosted Solar/IBR OT Studio</span>
    <span>Generated At: ${escapeHtml(new Date().toISOString())}</span>
  </div>
</body>
</html>`;

  return { html, cspHeader, styleHash };
}

module.exports = {
  escapeHtml,
  csvCell,
  buildControlsCsv,
  buildInverterGateCsv,
  buildIncidentsCsv,
  buildA4DossierHtml,
};
