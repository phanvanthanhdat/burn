'use strict';

const crypto = require('node:crypto');
const { computeFarmPosture } = require('./compliance-engine');

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * RFC 4180 CSV escaping + OWASP CSV formula injection neutralization.
 * Neutralizes cells starting with =, +, -, @, \t, \r, \n even after leading whitespace/newlines.
 */
function csvCell(value) {
  let str = String(value ?? '');
  if (/^[\s\r\n]*[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function exportFarmControlsCsv(state, farm) {
  const controls = (state.controls || []).filter((c) => c.farmId === farm.id);
  const header = ['FarmID', 'WPP_ID', 'EIC', 'ControlCode', 'Framework', 'Domain', 'Critical', 'Status', 'Title', 'EvidenceRef', 'Notes', 'UpdatedAt'];
  const rows = [header.map(csvCell).join(',')];
  for (const c of controls) {
    rows.push(
      [
        farm.id,
        farm.iec61400WppId,
        farm.entsoEicCode,
        c.code,
        c.framework,
        c.domain,
        c.critical ? 'YES' : 'NO',
        c.status,
        c.title,
        c.evidenceRef || '',
        c.notes || '',
        c.updatedAt || '',
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return `${rows.join('\r\n')}\r\n`;
}

function exportEntsoENccsJson(state, farm) {
  const posture = computeFarmPosture(state, farm);
  const controls = (state.controls || []).filter((c) => c.farmId === farm.id);
  const nodes = (state.nodes || []).filter((n) => n.farmId === farm.id);
  const audits = (state.audits || []).filter((a) => a.farmId === farm.id);
  const otaReleases = (state.otaReleases || []).filter((o) => o.farmId === farm.id);
  const incidents = (state.incidents || []).filter((i) => i.farmId === farm.id);

  return {
    schema: 'urn:windsecforge:entso-e-nccs:eu-2024-1366:v1',
    generatedAt: new Date().toISOString(),
    farm: {
      id: farm.id,
      name: farm.name,
      iec61400WppId: farm.iec61400WppId,
      entsoEicCode: farm.entsoEicCode,
      eiaPlantCode: farm.eiaPlantCode,
      gridZone: farm.gridZone,
      farmType: farm.farmType,
      installedMw: farm.installedMw,
      turbineCount: farm.turbineCount,
      tsoOperator: farm.tsoOperator,
      turbineOem: farm.turbineOem,
      nis2Classification: farm.nis2Classification,
      nercClassification: farm.nercClassification,
      status: farm.status,
      certifiedAt: farm.certifiedAt,
      certificationCert: farm.certificationCert,
    },
    posture,
    controls,
    nodes,
    audits,
    otaReleases,
    incidents,
  };
}

function exportAuditNdjson(auditLog) {
  return `${(auditLog || []).map((row) => JSON.stringify(row)).join('\n')}\n`;
}

const DOSSIER_CSS = `
  @page { size: A4; margin: 16mm; }
  body { font-family: "Segoe UI", system-ui, -apple-system, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; line-height: 1.45; }
  header { border-bottom: 3px solid #0284c7; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  h1 { margin: 0; font-size: 22px; color: #0c4a6e; }
  h2 { margin: 20px 0 8px; font-size: 15px; color: #0369a1; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  .meta { font-size: 12px; color: #475569; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 12px 0; }
  .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .card .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; }
  .card .val { font-size: 16px; font-weight: 700; color: #0f172a; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #e0f2fe; color: #0c4a6e; font-weight: 600; }
  .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: 700; }
  .pass { background: #dcfce7; color: #166534; }
  .fail { background: #fee2e2; color: #991b1b; }
  .warn { background: #fef3c7; color: #92400e; }
  code { font-family: Consolas, monospace; font-size: 11px; word-break: break-all; background: #f1f5f9; padding: 2px 4px; border-radius: 3px; }
`;

function renderFarmDossierHtml(state, farm) {
  const posture = computeFarmPosture(state, farm);
  const controls = (state.controls || []).filter((c) => c.farmId === farm.id);
  const nodes = (state.nodes || []).filter((n) => n.farmId === farm.id);
  const audits = (state.audits || []).filter((a) => a.farmId === farm.id);
  const styleHash = crypto.createHash('sha256').update(DOSSIER_CSS, 'utf8').digest('base64');
  const cspHeader = `default-src 'none'; style-src 'sha256-${styleHash}'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;

  const controlRows = controls
    .map((c) => {
      const cls = c.status === 'PASS' ? 'pass' : c.status === 'FAIL' ? 'fail' : 'warn';
      return `<tr><td><code>${escapeHtml(c.code)}</code></td><td>${escapeHtml(c.framework)}</td><td>${escapeHtml(c.title)}</td><td><span class="badge ${cls}">${escapeHtml(c.status)}</span></td><td>${escapeHtml(c.evidenceRef || '—')}</td></tr>`;
    })
    .join('');

  const nodeRows = nodes
    .map((n) => {
      const gs = n.gateEvaluation ? n.gateEvaluation.gateStatus : 'UNKNOWN';
      const cls = gs === 'PASS' ? 'pass' : gs === 'BLOCKED' ? 'fail' : 'warn';
      return `<tr><td><code>${escapeHtml(n.iec61400NodeId)}</code></td><td>${escapeHtml(n.name)}</td><td>${escapeHtml(n.nodeRole)}</td><td>${escapeHtml(n.protocol)}</td><td>SL-${escapeHtml(n.iec62443SlAchieved)}</td><td><span class="badge ${cls}">${escapeHtml(gs)}</span></td><td>${escapeHtml(n.status)}</td></tr>`;
    })
    .join('');

  const auditRows = audits
    .map((a) => {
      const cls = a.verdict === 'PASS' ? 'pass' : a.verdict === 'FAIL' ? 'fail' : 'warn';
      return `<tr><td>${escapeHtml(a.title)}</td><td>${escapeHtml(a.auditorOrg)}</td><td><span class="badge ${cls}">${escapeHtml(a.verdict)}</span></td><td>${escapeHtml(a.criticalFindings)}</td><td>${escapeHtml(a.status)}</td></tr>`;
    })
    .join('');

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WindSecForge Regulatory Dossier — ${escapeHtml(farm.name)}</title>
<style>${DOSSIER_CSS}</style>
</head>
<body>
<header>
  <div>
    <h1>WindSecForge OT Compliance &amp; Grid-Clearance Dossier</h1>
    <div class="meta">${escapeHtml(farm.name)} &bull; WPP: <code>${escapeHtml(farm.iec61400WppId)}</code> &bull; ENTSO-E EIC: <code>${escapeHtml(farm.entsoEicCode)}</code>${farm.eiaPlantCode ? ` &bull; EIA: <code>${escapeHtml(farm.eiaPlantCode)}</code>` : ''}</div>
  </div>
  <div class="meta">Generated ${escapeHtml(new Date().toISOString())}<br>Status: <strong>${escapeHtml(farm.status)}</strong></div>
</header>

<div class="grid">
  <div class="card"><div class="lbl">Installed Capacity</div><div class="val">${escapeHtml(farm.installedMw)} MW (${escapeHtml(farm.turbineCount)} WTGs)</div></div>
  <div class="card"><div class="lbl">OT Readiness Score</div><div class="val">${escapeHtml(posture.readinessPct)}% (${escapeHtml(posture.passedControls)}/${escapeHtml(posture.totalControls)})</div></div>
  <div class="card"><div class="lbl">NIS2 / NERC Classification</div><div class="val">${escapeHtml(farm.nis2Classification.tier)} / ${escapeHtml(farm.nercClassification.tier)}</div></div>
  <div class="card"><div class="lbl">Modeled Statutory Exposure</div><div class="val">${escapeHtml(posture.exposure.totalExposureFormatted)}</div></div>
</div>

<h2>1. Cryptographic Grid-Clearance Certificate (Ed25519 WSFC1)</h2>
<p>${farm.certificationCert ? `<code>${escapeHtml(farm.certificationCert)}</code>` : 'Not yet certified — resolve blockers: ' + escapeHtml(posture.blockers.join(', ') || 'None')}</p>

<h2>2. Turbine Pitch/Yaw Safety-PLC &amp; HVDC Substation Nodes (${nodes.length})</h2>
<table>
  <thead><tr><th>IEC 61400-25 ID</th><th>Asset Name</th><th>Role</th><th>Protocol</th><th>IEC 62443</th><th>Gate</th><th>Status</th></tr></thead>
  <tbody>${nodeRows || '<tr><td colspan="7">No OT nodes registered</td></tr>'}</tbody>
</table>

<h2>3. HVDC Substation &amp; IEC 62443 Audits (${audits.length})</h2>
<table>
  <thead><tr><th>Audit Title</th><th>Assessor</th><th>Verdict</th><th>Critical Findings</th><th>Approval</th></tr></thead>
  <tbody>${auditRows || '<tr><td colspan="5">No audits recorded</td></tr>'}</tbody>
</table>

<h2>4. IEC 61400-25 / EU NIS2 / ENTSO-E NCCS / NERC CIP Control Matrix (${controls.length})</h2>
<table>
  <thead><tr><th>Code</th><th>Framework</th><th>Control Requirement</th><th>Status</th><th>Evidence Reference</th></tr></thead>
  <tbody>${controlRows}</tbody>
</table>
</body>
</html>`;

  return { html, cspHeader };
}

module.exports = {
  escapeHtml,
  csvCell,
  exportFarmControlsCsv,
  exportEntsoENccsJson,
  exportAuditNdjson,
  renderFarmDossierHtml,
};
