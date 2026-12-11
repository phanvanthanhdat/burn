'use strict';

const { buildBomCsv, escapeHtml } = require('./security');

function exportRunsCsv(store) {
  const headers = [
    'Export Number',
    'Run ID',
    'Blueprint ID',
    'Tenant ID',
    'Format',
    'Row Count',
    'Size Bytes',
    'Unmasked PII',
    'Redacted Fields',
    'Cert ID',
    'Created By',
    'Created At',
    'Notes',
  ];
  const rows = store.state.exportRuns.map((r) => [
    r.exportNumber,
    r.id,
    r.blueprintId,
    r.tenantId,
    r.format,
    r.rowCount,
    r.sizeBytes,
    r.unmaskedPii ? 'YES' : 'NO',
    r.redactedFieldCount || 0,
    r.certificate ? r.certificate.certId : '',
    r.createdBy,
    r.createdAt,
    r.internalNotes || '',
  ]);
  return buildBomCsv(headers, rows);
}

function exportLinksCsv(store) {
  const headers = [
    'Link ID',
    'Export Number',
    'Tenant ID',
    'Status',
    'Downloads',
    'Max Downloads',
    'Watermark',
    'Recipient',
    'Expires At',
  ];
  const rows = store.state.downloadLinks.map((l) => [
    l.id,
    l.exportNumber,
    l.tenantId,
    l.status,
    l.downloadCount,
    l.maxDownloads,
    l.watermarkTag,
    l.recipientEmail || '',
    l.expiresAt,
  ]);
  return buildBomCsv(headers, rows);
}

function exportAuditCsv(store) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'Resource Type', 'Resource ID', 'Hash'];
  const rows = store.state.auditLog.map((a) => [
    a.seq,
    a.timestamp,
    a.action,
    a.actor,
    a.resourceType,
    a.resourceId,
    a.hash,
  ]);
  return buildBomCsv(headers, rows);
}

function buildGovernancePackHtml(store) {
  const latestPosture = store.state.postureCerts[store.state.postureCerts.length - 1] || null;
  const auditCheck = store.verifyAuditChain();
  const runsRows = store.state.exportRuns
    .slice(-25)
    .reverse()
    .map(
      (r) => `<tr>
        <td>${escapeHtml(r.exportNumber)}</td>
        <td>${escapeHtml(r.blueprintName)}</td>
        <td>${escapeHtml(r.tenantId)}</td>
        <td>${escapeHtml(r.format.toUpperCase())}</td>
        <td>${escapeHtml(r.rowCount)}</td>
        <td>${escapeHtml(r.unmaskedPii ? 'Waiver Unmasked' : `${r.redactedFieldCount} masked`)}</td>
        <td>${escapeHtml(r.internalNotes || '')}</td>
      </tr>`
    )
    .join('\n');

  const bpRows = store.state.blueprints
    .map(
      (b) => `<tr>
        <td>${escapeHtml(b.id)}</td>
        <td>${escapeHtml(b.name)}</td>
        <td>v${escapeHtml(b.version)}</td>
        <td>${escapeHtml(b.datasetKey)}</td>
        <td>${escapeHtml(b.piiColumnCount)}</td>
        <td>${escapeHtml(b.maxRows)}</td>
      </tr>`
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ExportForge — SOC2 / GDPR Data Export Governance Pack</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; }
  h1 { color: #0284c7; margin-bottom: 4px; }
  .sub { color: #475569; font-size: 13px; margin-bottom: 18px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 20px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; }
  .kpi-label { font-size: 11px; text-transform: uppercase; color: #64748b; }
  .kpi-val { font-size: 18px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 18px; }
  th { background: #f8fafc; border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; }
  td { border: 1px solid #e2e8f0; padding: 6px 8px; }
  @media print { body { margin: 12mm; } }
</style>
</head>
<body>
  <h1>${escapeHtml(store.state.workspaceName)} — Data Export Governance Pack</h1>
  <div class="sub">Generated ${escapeHtml(new Date().toISOString())} · Audit Chain: ${auditCheck.valid ? 'VERIFIED INTACT' : 'BROKEN'} (${escapeHtml(auditCheck.totalEntries)} entries)</div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Posture Score</div><div class="kpi-val">${escapeHtml(latestPosture ? latestPosture.payload.postureScore : 100)} / 100</div></div>
    <div class="kpi"><div class="kpi-label">Report Blueprints</div><div class="kpi-val">${escapeHtml(store.state.blueprints.length)}</div></div>
    <div class="kpi"><div class="kpi-label">Export Runs</div><div class="kpi-val">${escapeHtml(store.state.exportRuns.length)}</div></div>
    <div class="kpi"><div class="kpi-label">Active Schedules</div><div class="kpi-val">${escapeHtml(store.state.schedules.filter((s) => !s.paused).length)}</div></div>
  </div>
  <h2>Declarative Report Blueprints</h2>
  <table>
    <thead><tr><th>ID</th><th>Name</th><th>Version</th><th>Dataset</th><th>PII Columns</th><th>Max Rows</th></tr></thead>
    <tbody>${bpRows}</tbody>
  </table>
  <h2>Recent Export Runs (Ed25519 EXPR1 Sealed)</h2>
  <table>
    <thead><tr><th>Export #</th><th>Blueprint</th><th>Tenant</th><th>Format</th><th>Rows</th><th>PII Masking</th><th>Notes</th></tr></thead>
    <tbody>${runsRows}</tbody>
  </table>
</body>
</html>`;
}

function buildPrometheusMetrics(store) {
  const latestPosture = store.state.postureCerts[store.state.postureCerts.length - 1] || null;
  const activeLinks = store.state.downloadLinks.filter((l) => l.status === 'active').length;
  const totalDownloads = store.state.downloadLinks.reduce((acc, l) => acc + (l.downloadCount || 0), 0);
  const activeWaivers = store.state.waivers.filter((w) => w.status === 'approved').length;
  const lines = [
    '# HELP exportforge_posture_score Current workspace data-export governance posture score (0-100)',
    '# TYPE exportforge_posture_score gauge',
    `exportforge_posture_score ${latestPosture ? latestPosture.payload.postureScore : 100}`,
    '# HELP exportforge_blueprints_total Total configured report blueprints',
    '# TYPE exportforge_blueprints_total gauge',
    `exportforge_blueprints_total ${store.state.blueprints.length}`,
    '# HELP exportforge_runs_total Total completed data export runs',
    '# TYPE exportforge_runs_total counter',
    `exportforge_runs_total ${store.state.exportRuns.length}`,
    '# HELP exportforge_download_links_active Active expiring download links',
    '# TYPE exportforge_download_links_active gauge',
    `exportforge_download_links_active ${activeLinks}`,
    '# HELP exportforge_downloads_total Total authorized file downloads',
    '# TYPE exportforge_downloads_total counter',
    `exportforge_downloads_total ${totalDownloads}`,
    '# HELP exportforge_waivers_active Approved active PII/volume exception waivers',
    '# TYPE exportforge_waivers_active gauge',
    `exportforge_waivers_active ${activeWaivers}`,
    '# HELP exportforge_workspace_frozen Workspace export freeze status (1=frozen, 0=active)',
    '# TYPE exportforge_workspace_frozen gauge',
    `exportforge_workspace_frozen ${store.state.workspaceFreeze.frozen ? 1 : 0}`,
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(store) {
  return {
    exportedAt: new Date().toISOString(),
    workspaceName: store.state.workspaceName,
    jwks: store.getJwks(),
    auditVerification: store.verifyAuditChain(),
    blueprints: store.state.blueprints.map((b) => ({
      id: b.id,
      name: b.name,
      version: b.version,
      blueprintVersionSha256: b.blueprintVersionSha256,
      datasetKey: b.datasetKey,
      piiColumnCount: b.piiColumnCount,
    })),
    exportRuns: store.state.exportRuns.map((r) => ({
      id: r.id,
      exportNumber: r.exportNumber,
      blueprintId: r.blueprintId,
      tenantId: r.tenantId,
      format: r.format,
      rowCount: r.rowCount,
      payloadSha256: r.payloadSha256,
      unmaskedPii: r.unmaskedPii,
      certificate: r.certificate,
    })),
    waivers: store.state.waivers,
    postureCerts: store.state.postureCerts.slice(-5),
    auditLog: store.state.auditLog,
  };
}

module.exports = {
  exportRunsCsv,
  exportLinksCsv,
  exportAuditCsv,
  buildGovernancePackHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
};
