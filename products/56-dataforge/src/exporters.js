'use strict';

const { csvSafeCell, escapeHtml } = require('./security');
const { getWorkspaceSummary } = require('./radar-engine');

const UTF8_BOM = '\uFEFF';

function exportCsv(store, kind = 'contracts') {
  let headers = [];
  let rows = [];

  if (kind === 'contracts') {
    headers = [
      'datasetKey',
      'name',
      'domain',
      'tier',
      'version',
      'ownerEmail',
      'freshnessSlaMinutes',
      'status',
      'healthScore',
      'rowCount',
      'psiScore',
      'contractVersionSha256',
    ];
    rows = (store.state.contracts || []).map((c) => [
      c.datasetKey,
      c.name,
      c.domain,
      c.tier,
      c.version,
      c.ownerEmail,
      c.freshnessSlaMinutes,
      c.latestHealth?.status || 'UNKNOWN',
      c.latestHealth?.healthScore ?? 100,
      c.latestHealth?.rowCount ?? '',
      c.latestHealth?.psiScore ?? '',
      c.contractVersionSha256,
    ]);
  } else if (kind === 'runs') {
    headers = [
      'runId',
      'datasetKey',
      'domain',
      'status',
      'healthScore',
      'rowCount',
      'freshnessLagMinutes',
      'psiScore',
      'zScore',
      'breakingSchemaDrift',
      'evaluatedAt',
      'certId',
    ];
    rows = (store.state.qualityRuns || []).map((r) => [
      r.id,
      r.datasetKey,
      r.domain,
      r.status,
      r.healthScore,
      r.rowCount ?? '',
      r.freshnessLagMinutes ?? '',
      r.psiScore ?? '',
      r.zScore ?? '',
      r.breakingSchemaDrift,
      r.evaluatedAt,
      r.certificate?.certId || '',
    ]);
  } else if (kind === 'incidents') {
    headers = [
      'incidentId',
      'datasetKey',
      'domain',
      'severity',
      'category',
      'status',
      'title',
      'occurrences',
      'blastRadiusArrUsd',
      'openedAt',
      'resolvedAt',
    ];
    rows = (store.state.incidents || []).map((i) => [
      i.id,
      i.datasetKey,
      i.domain,
      i.severity,
      i.category,
      i.status,
      i.title,
      i.occurrences,
      ((i.blastRadiusSnapshot?.totalCustomerImpactArrCents || 0) / 100).toFixed(2),
      i.openedAt,
      i.resolvedAt || '',
    ]);
  } else if (kind === 'waivers') {
    headers = [
      'waiverId',
      'datasetKey',
      'waiverType',
      'status',
      'ticketRef',
      'requestedBy',
      'approvedBy',
      'expiresAt',
      'contractVersionSha256',
    ];
    rows = (store.state.waivers || []).map((w) => [
      w.id,
      w.datasetKey,
      w.waiverType,
      w.status,
      w.ticketRef,
      w.requestedBy,
      w.approvedBy || '',
      w.expiresAt,
      w.contractVersionSha256,
    ]);
  } else {
    const err = new Error(`Unsupported CSV export kind "${kind}"`);
    err.statusCode = 400;
    err.code = 'INVALID_EXPORT_KIND';
    throw err;
  }

  const lines = [
    headers.map(csvSafeCell).join(','),
    ...rows.map((row) => row.map(csvSafeCell).join(',')),
  ];
  return `${UTF8_BOM}${lines.join('\r\n')}\r\n`;
}

function renderGovernancePackHtml(store) {
  const summary = getWorkspaceSummary(store);
  const audit = store.verifyAuditChain();
  const contractsRows = (store.state.contracts || [])
    .map(
      (c) => `<tr>
        <td><strong>${escapeHtml(c.datasetKey)}</strong><br><small>${escapeHtml(c.name)}</small></td>
        <td>${escapeHtml(c.domain)}</td>
        <td>${escapeHtml(c.tier.toUpperCase())}</td>
        <td>v${escapeHtml(c.version)}</td>
        <td>${escapeHtml(c.freshnessSlaMinutes)}m</td>
        <td>${escapeHtml(c.latestHealth?.status || 'UNKNOWN')} (${escapeHtml(c.latestHealth?.healthScore ?? 100)}%)</td>
        <td><code>${escapeHtml(c.contractVersionSha256.slice(0, 14))}…</code></td>
      </tr>`
    )
    .join('\n');

  const incidentRows = (store.state.incidents || [])
    .slice(0, 20)
    .map(
      (i) => `<tr>
        <td><code>${escapeHtml(i.id)}</code></td>
        <td>${escapeHtml(i.datasetKey)}</td>
        <td>${escapeHtml(i.severity.toUpperCase())}</td>
        <td>${escapeHtml(i.status)}</td>
        <td>${escapeHtml(i.title)}</td>
        <td>$${escapeHtml(((i.blastRadiusSnapshot?.totalCustomerImpactArrCents || 0) / 100).toLocaleString('en-US'))}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>DataForge — Data Quality &amp; Contract Governance Pack</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-pack">
  <main class="pack-sheet">
    <header class="pack-header">
      <h1>DataForge — Executive Data Reliability &amp; Contract Governance Pack</h1>
      <p>Workspace: <strong>${escapeHtml(summary.workspaceName)}</strong> (${escapeHtml(summary.workspaceSlug)}) · Generated: ${escapeHtml(summary.evaluatedAt)}</p>
    </header>
    <section class="pack-kpis">
      <div class="kpi-box"><span>Data Contracts</span><strong>${escapeHtml(summary.totalContracts)}</strong></div>
      <div class="kpi-box"><span>Avg Health Score</span><strong>${escapeHtml(summary.avgHealthScore)}%</strong></div>
      <div class="kpi-box"><span>Open Incidents</span><strong>${escapeHtml(summary.openIncidents)}</strong></div>
      <div class="kpi-box"><span>Protected Downstream ARR</span><strong>$${escapeHtml((summary.totalProtectedArrCents / 100).toLocaleString('en-US'))}</strong></div>
      <div class="kpi-box"><span>Audit Chain Integrity</span><strong>${audit.valid ? 'VERIFIED' : 'TAMPERED'} (${escapeHtml(audit.totalEntries)})</strong></div>
    </section>
    <section>
      <h2>Active ODCS Data Contracts</h2>
      <table class="pack-table">
        <thead><tr><th>Dataset</th><th>Domain</th><th>Tier</th><th>Ver</th><th>SLA</th><th>Health</th><th>SHA-256</th></tr></thead>
        <tbody>${contractsRows}</tbody>
      </table>
    </section>
    <section>
      <h2>Recent Data Quality Incidents &amp; Blast Radius</h2>
      <table class="pack-table">
        <thead><tr><th>ID</th><th>Dataset</th><th>Severity</th><th>Status</th><th>Summary</th><th>ARR at Risk</th></tr></thead>
        <tbody>${incidentRows || '<tr><td colspan="6">No incidents recorded.</td></tr>'}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

function renderPrometheusMetrics(store) {
  const s = getWorkspaceSummary(store);
  const audit = store.verifyAuditChain();
  const lines = [
    '# HELP dataforge_contracts_total Total registered ODCS data contracts',
    '# TYPE dataforge_contracts_total gauge',
    `dataforge_contracts_total ${s.totalContracts}`,
    '# HELP dataforge_datasets_healthy Number of datasets in PASS/UNKNOWN state',
    '# TYPE dataforge_datasets_healthy gauge',
    `dataforge_datasets_healthy ${s.healthyCount}`,
    '# HELP dataforge_datasets_failing Number of datasets currently failing quality checks',
    '# TYPE dataforge_datasets_failing gauge',
    `dataforge_datasets_failing ${s.failingCount}`,
    '# HELP dataforge_datasets_stale Number of datasets currently breaching freshness SLA',
    '# TYPE dataforge_datasets_stale gauge',
    `dataforge_datasets_stale ${s.staleCount}`,
    '# HELP dataforge_open_incidents Open data quality incidents',
    '# TYPE dataforge_open_incidents gauge',
    `dataforge_open_incidents ${s.openIncidents}`,
    '# HELP dataforge_active_waivers Active approved dual-control contract waivers',
    '# TYPE dataforge_active_waivers gauge',
    `dataforge_active_waivers ${s.activeWaivers}`,
    '# HELP dataforge_workspace_health_score Average workspace data health score (0-100)',
    '# TYPE dataforge_workspace_health_score gauge',
    `dataforge_workspace_health_score ${s.avgHealthScore}`,
    '# HELP dataforge_protected_arr_cents Downstream customer ARR tracked across lineage graph in cents',
    '# TYPE dataforge_protected_arr_cents gauge',
    `dataforge_protected_arr_cents ${s.totalProtectedArrCents}`,
    '# HELP dataforge_workspace_frozen Global workspace pipeline freeze indicator (1=frozen)',
    '# TYPE dataforge_workspace_frozen gauge',
    `dataforge_workspace_frozen ${s.frozen ? 1 : 0}`,
    '# HELP dataforge_audit_chain_valid SHA-256 audit log integrity (1=valid)',
    '# TYPE dataforge_audit_chain_valid gauge',
    `dataforge_audit_chain_valid ${audit.valid ? 1 : 0}`,
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  UTF8_BOM,
  exportCsv,
  renderGovernancePackHtml,
  renderPrometheusMetrics,
};
