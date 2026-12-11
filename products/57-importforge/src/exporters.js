'use strict';

const { csvSafeCell, escapeHtml } = require('./security');
const { computeWorkspacePosture } = require('./radar-engine');

function exportSessionsCsv(store) {
  const header = [
    'Session ID',
    'Blueprint',
    'Domain',
    'Customer ID',
    'Customer Name',
    'Source Filename',
    'Status',
    'Total Rows',
    'Valid Rows',
    'Quarantined Rows',
    'Error Rate %',
    'Transforms Applied',
    'Commit ID',
    'Rollback ID',
    'Created At',
  ].map(csvSafeCell).join(',');

  const lines = (store.state.sessions || []).map((s) => [
    s.id,
    s.blueprintKey,
    s.domain,
    s.customerId,
    s.customerName,
    s.sourceFilename,
    s.status,
    s.totalRows,
    s.validCount,
    s.quarantineCount,
    s.errorRatePct,
    s.totalTransformsApplied,
    s.commitId || '',
    s.rollbackId || '',
    s.createdAt,
  ].map(csvSafeCell).join(','));

  return `\uFEFF${[header, ...lines].join('\r\n')}\r\n`;
}

function exportQuarantineCsv(session) {
  const header = [
    'Row Number',
    'Error Codes',
    'Error Messages',
    'Suggestions',
    'Raw JSON',
  ].map(csvSafeCell).join(',');

  const lines = (session.quarantineRows || []).map((q) => [
    q.rowNumber,
    q.errors.map((e) => e.code).join('; '),
    q.errors.map((e) => `${e.column}: ${e.message}`).join(' | '),
    q.errors.map((e) => e.suggestion || '').filter(Boolean).join(' | '),
    JSON.stringify(q.raw || {}),
  ].map(csvSafeCell).join(','));

  return `\uFEFF${[header, ...lines].join('\r\n')}\r\n`;
}

function exportCommitsCsv(store) {
  const header = [
    'Commit ID',
    'Session ID',
    'Blueprint',
    'Customer ID',
    'Status',
    'Committed Rows',
    'Quarantined Rows',
    'Error Rate %',
    'Commit Manifest SHA-256',
    'Cert ID',
    'Committed At',
    'Rolled Back At',
  ].map(csvSafeCell).join(',');

  const lines = (store.state.commits || []).map((c) => [
    c.id,
    c.sessionId,
    c.blueprintKey,
    c.customerId,
    c.status,
    c.committedRowCount,
    c.quarantinedRowCount,
    c.errorRatePct,
    c.commitManifestSha256,
    c.certificate?.id || '',
    c.committedAt,
    c.rolledBackAt || '',
  ].map(csvSafeCell).join(','));

  return `\uFEFF${[header, ...lines].join('\r\n')}\r\n`;
}

function renderGovernancePackHtml(store) {
  const posture = computeWorkspacePosture(store);
  const auditStatus = store.verifyAuditChain();
  const bpRows = (store.state.blueprints || []).map((b) => `
    <tr>
      <td><code>${escapeHtml(b.blueprintKey)}</code></td>
      <td>${escapeHtml(b.name)}</td>
      <td>${escapeHtml(b.domain)}</td>
      <td>v${escapeHtml(b.version)}</td>
      <td>${escapeHtml(b.columns.length)}</td>
      <td>${escapeHtml(b.maxErrorRatePct)}%</td>
      <td>${b.frozen ? 'FROZEN' : 'ACTIVE'}</td>
    </tr>
  `).join('');

  const commitRows = (store.state.commits || []).slice(-25).map((c) => `
    <tr>
      <td><code>${escapeHtml(c.id)}</code></td>
      <td><code>${escapeHtml(c.blueprintKey)}</code></td>
      <td>${escapeHtml(c.customerName)}</td>
      <td>${escapeHtml(c.status)}</td>
      <td>${escapeHtml(c.committedRowCount)}</td>
      <td>${escapeHtml(c.quarantinedRowCount)}</td>
      <td><code>${escapeHtml((c.commitManifestSha256 || '').slice(0, 16))}...</code></td>
      <td>${escapeHtml(c.committedAt)}</td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>ImportForge Governance Pack — ${escapeHtml(store.state.workspace.name)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.45; margin: 0; padding: 24px; }
  h1, h2 { color: #0f172a; margin-top: 24px; }
  .meta { color: #475569; font-size: 13px; margin-bottom: 16px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi-val { font-size: 22px; font-weight: 700; color: #0f172a; }
  .kpi-lbl { font-size: 12px; color: #475569; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
</style>
</head>
<body>
  <h1>ImportForge — Customer Data Onboarding Governance Pack</h1>
  <div class="meta">
    Workspace: <strong>${escapeHtml(store.state.workspace.name)}</strong> (${escapeHtml(store.state.workspace.slug)}) ·
    Generated: ${escapeHtml(new Date().toISOString())} ·
    Audit Chain: <strong>${auditStatus.valid ? 'INTACT' : 'BROKEN'}</strong> (${escapeHtml(auditStatus.totalEntries)} entries)
  </div>
  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-val">${escapeHtml(posture.postureScore)} / 100 (${escapeHtml(posture.grade)})</div><div class="kpi-lbl">Posture Score</div></div>
    <div class="kpi"><div class="kpi-val">${escapeHtml(posture.blueprintCount)}</div><div class="kpi-lbl">Active Blueprints</div></div>
    <div class="kpi"><div class="kpi-val">${escapeHtml(posture.totalCommittedRows)}</div><div class="kpi-lbl">Committed Rows</div></div>
    <div class="kpi"><div class="kpi-val">${escapeHtml(posture.rollbackCount)}</div><div class="kpi-lbl">Atomic Rollbacks</div></div>
  </div>
  <h2>Import Blueprint Registry</h2>
  <table>
    <thead><tr><th>Key</th><th>Name</th><th>Domain</th><th>Version</th><th>Columns</th><th>Max Err %</th><th>Status</th></tr></thead>
    <tbody>${bpRows || '<tr><td colspan="7">No blueprints</td></tr>'}</tbody>
  </table>
  <h2>Recent Certified Commits &amp; Rollbacks</h2>
  <table>
    <thead><tr><th>Commit ID</th><th>Blueprint</th><th>Customer</th><th>Status</th><th>Valid</th><th>Quarantined</th><th>Manifest Hash</th><th>Committed At</th></tr></thead>
    <tbody>${commitRows || '<tr><td colspan="8">No commits</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

function renderPrometheusMetrics(store) {
  const posture = computeWorkspacePosture(store);
  const lines = [
    '# HELP importforge_posture_score Workspace import governance posture score (0-100)',
    '# TYPE importforge_posture_score gauge',
    `importforge_posture_score ${posture.postureScore}`,
    '# HELP importforge_blueprints_total Total registered import blueprints',
    '# TYPE importforge_blueprints_total gauge',
    `importforge_blueprints_total ${posture.blueprintCount}`,
    '# HELP importforge_sessions_total Total customer import sessions',
    '# TYPE importforge_sessions_total counter',
    `importforge_sessions_total ${posture.sessionCount}`,
    '# HELP importforge_commits_active Total active committed imports',
    '# TYPE importforge_commits_active gauge',
    `importforge_commits_active ${posture.activeCommitCount}`,
    '# HELP importforge_rollbacks_total Total atomic import rollbacks',
    '# TYPE importforge_rollbacks_total counter',
    `importforge_rollbacks_total ${posture.rollbackCount}`,
    '# HELP importforge_committed_rows_total Total committed customer data rows',
    '# TYPE importforge_committed_rows_total counter',
    `importforge_committed_rows_total ${posture.totalCommittedRows}`,
    '# HELP importforge_quarantined_rows_total Total quarantined rows across sessions',
    '# TYPE importforge_quarantined_rows_total gauge',
    `importforge_quarantined_rows_total ${posture.totalQuarantinedRows}`,
    '# HELP importforge_workspace_frozen Whether global workspace import freeze is active (1=frozen, 0=active)',
    '# TYPE importforge_workspace_frozen gauge',
    `importforge_workspace_frozen ${posture.workspaceFrozen ? 1 : 0}`,
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  exportSessionsCsv,
  exportQuarantineCsv,
  exportCommitsCsv,
  renderGovernancePackHtml,
  renderPrometheusMetrics,
};
