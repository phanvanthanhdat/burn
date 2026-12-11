'use strict';

const { csvSafeCell, escapeHtml } = require('./security');
const { computeFreshnessRadar } = require('./radar-engine');

function exportRunbooksCsv(store) {
  const radar = computeFreshnessRadar(store);
  const header = [
    'Runbook ID',
    'Slug',
    'Title',
    'Service',
    'Category',
    'Environments',
    'Severities',
    'Version',
    'Version SHA-256',
    'Owner Email',
    'Safety Score',
    'Freshness Status',
    'Days Until Due',
    'Last Verified At',
    'Next Review Due',
  ].map(csvSafeCell);

  const rows = radar.items.map((item) =>
    [
      item.runbookId,
      item.slug,
      item.title,
      item.serviceName,
      item.category,
      (item.environments || []).join('|'),
      (item.severityLevels || []).join('|'),
      `v${item.currentVersion}`,
      item.currentVersionSha256,
      item.ownerEmail,
      item.safetyScore,
      item.freshnessStatus,
      item.daysUntilDue,
      item.lastVerifiedAt || '',
      item.nextReviewDueAt || '',
    ].map(csvSafeCell)
  );

  return `\uFEFF${[header.join(','), ...rows.map((r) => r.join(','))].join('\r\n')}\r\n`;
}

function exportExecutionsCsv(store) {
  const header = [
    'Execution ID',
    'Incident ID',
    'Incident Title',
    'Runbook Slug',
    'Runbook Version',
    'Version SHA-256',
    'Service',
    'Environment',
    'Severity',
    'Mode',
    'Status',
    'Duration (sec)',
    'Rollback Triggered',
    'Dual-Control Steps',
    'Started By',
    'Started At',
    'Completed At',
    'Certificate ID',
  ].map(csvSafeCell);

  const rows = (store.state.executions || []).map((e) => {
    const dualCount = (e.steps || []).filter((s) => s.requiresDualControl && s.approvalCertId).length;
    return [
      e.id,
      e.incidentId,
      e.incidentTitle,
      e.runbookSlug,
      `v${e.runbookVersion}`,
      e.runbookVersionSha256,
      e.serviceName,
      e.environment,
      e.severity,
      e.mode,
      e.status,
      e.totalDurationSec,
      e.rollbackTriggered ? 'YES' : 'NO',
      dualCount,
      e.startedBy,
      e.startedAt,
      e.completedAt || '',
      e.certificateId || '',
    ].map(csvSafeCell);
  });

  return `\uFEFF${[header.join(','), ...rows.map((r) => r.join(','))].join('\r\n')}\r\n`;
}

function exportExecutionPostmortemMarkdown(store, executionId) {
  const exec = (store.state.executions || []).find((e) => e.id === executionId);
  if (!exec) return null;
  const cert = (store.state.certificates || []).find((c) => c.certId === exec.certificateId);

  const lines = [
    `# Post-Incident Runbook Execution Report — ${exec.incidentId}`,
    '',
    `- **Organization:** ${store.state.workspace.organizationName}`,
    `- **Incident Title:** ${exec.incidentTitle}`,
    `- **Service:** ${exec.serviceName} (\`${exec.serviceSlug}\`)`,
    `- **Environment / Severity:** \`${exec.environment.toUpperCase()}\` / \`${exec.severity.toUpperCase()}\``,
    `- **Runbook:** ${exec.runbookTitle} (\`${exec.runbookSlug}\` v${exec.runbookVersion})`,
    `- **Version Lock SHA-256:** \`${exec.runbookVersionSha256}\``,
    `- **Outcome:** \`${exec.status}\` | **Total Duration:** ${exec.totalDurationSec}s | **Rollback Triggered:** ${exec.rollbackTriggered ? 'Yes' : 'No'}`,
    `- **Started By / At:** ${exec.startedBy} at ${exec.startedAt}`,
    `- **Completed By / At:** ${exec.completedBy || 'In Progress'} at ${exec.completedAt || 'N/A'}`,
    `- **Ed25519 Execution Certificate:** ${cert ? `\`${cert.certId}\` (kid: \`${cert.kid}\`)` : 'Pending completion'}`,
    '',
    '## Step-by-Step Execution Ledger',
    '',
    '| # | Step | Kind | Blast Radius | Dual Control | Status | Operator | Duration |',
    '|---|---|---|---|---|---|---|---|',
  ];

  for (const s of exec.steps || []) {
    lines.push(
      `| ${s.order} | ${s.title} (\`${s.stepId}\`) | ${s.kind} | ${s.blastRadius} | ${
        s.requiresDualControl ? (s.approvalCertId ? `Approved (\`${s.approvalCertId}\`)` : 'Required') : 'No'
      } | ${s.status} | ${s.executedBy || '-'} | ${s.durationSec}s |`
    );
  }

  lines.push('', '## Chronological Timeline', '');
  for (const ev of exec.timeline || []) {
    lines.push(`- **${ev.timestamp}** — \`${ev.event}\` (${ev.actor}): ${ev.detail}`);
  }
  lines.push('');
  return lines.join('\n');
}

function exportAuditPackHtml(store) {
  const radar = computeFreshnessRadar(store);
  const auditChain = store.verifyAuditChain();
  const ws = store.state.workspace;

  const svcRows = radar.coverageMatrix
    .map(
      (s) =>
        `<tr><td>${escapeHtml(s.name)}</td><td>${escapeHtml(s.tier.toUpperCase())}</td><td>${escapeHtml(
          s.team
        )}</td><td>${s.freshRunbooks}/${s.totalRunbooks}</td><td>${escapeHtml(s.coverageStatus)}</td></tr>`
    )
    .join('');

  const execRows = (store.state.executions || [])
    .slice(0, 20)
    .map(
      (e) =>
        `<tr><td>${escapeHtml(e.incidentId)}</td><td>${escapeHtml(e.runbookSlug)} v${escapeHtml(
          e.runbookVersion
        )}</td><td>${escapeHtml(e.environment)}</td><td>${escapeHtml(e.status)}</td><td>${escapeHtml(
          e.totalDurationSec
        )}s</td><td><code>${escapeHtml(e.certificateId || 'pending')}</code></td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>RunbookForge SOC2/DORA Incident Readiness Audit Pack — ${escapeHtml(ws.organizationName)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }
  h1 { font-size: 20px; border-bottom: 2px solid #0f172a; padding-bottom: 8px; }
  h2 { font-size: 15px; margin-top: 22px; color: #1e293b; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .kpi .label { font-size: 11px; text-transform: uppercase; color: #64748b; }
  .kpi .val { font-size: 20px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
  code { font-family: Consolas, monospace; font-size: 11px; }
  .footer { margin-top: 24px; font-size: 11px; color: #475569; border-top: 1px solid #cbd5e1; padding-top: 8px; }
</style>
</head>
<body>
  <h1>RunbookForge Incident Readiness &amp; Execution Evidence Pack</h1>
  <p><strong>Organization:</strong> ${escapeHtml(ws.organizationName)} | <strong>Frameworks:</strong> ${escapeHtml(
    (ws.complianceFrameworks || []).join(', ')
  )} | <strong>Generated:</strong> ${escapeHtml(radar.evaluatedAt)}</p>
  <div class="kpi-grid">
    <div class="kpi"><div class="label">Readiness Score</div><div class="val">${escapeHtml(
      radar.readinessScore
    )}/100 (${escapeHtml(radar.grade)})</div></div>
    <div class="kpi"><div class="label">Fresh Runbooks</div><div class="val">${escapeHtml(
      radar.freshPct
    )}%</div></div>
    <div class="kpi"><div class="label">Completed Executions</div><div class="val">${escapeHtml(
      radar.completedExecutionsCount
    )}</div></div>
    <div class="kpi"><div class="label">Audit Chain Integrity</div><div class="val">${
      auditChain.valid ? 'VERIFIED' : 'TAMPERED'
    }</div></div>
  </div>
  <h2>1. Service Runbook Coverage Matrix</h2>
  <table>
    <thead><tr><th>Service</th><th>Tier</th><th>Team</th><th>Fresh/Total</th><th>Status</th></tr></thead>
    <tbody>${svcRows}</tbody>
  </table>
  <h2>2. Signed Runbook Execution Ledger (Ed25519 RFEX1)</h2>
  <table>
    <thead><tr><th>Incident</th><th>Runbook</th><th>Env</th><th>Outcome</th><th>Duration</th><th>Certificate</th></tr></thead>
    <tbody>${execRows}</tbody>
  </table>
  <div class="footer">
    Audit Chain Entries: ${escapeHtml(auditChain.total)} | Head Hash: <code>${escapeHtml(
    auditChain.headHash
  )}</code> | Active Ed25519 KID: <code>${escapeHtml(store.state.signingKeys.activeKid)}</code>
  </div>
</body>
</html>`;
}

function exportPrometheusMetrics(store) {
  const radar = computeFreshnessRadar(store);
  const auditChain = store.verifyAuditChain();
  const lines = [
    '# HELP runbookforge_readiness_score Overall incident runbook readiness score (0-100)',
    '# TYPE runbookforge_readiness_score gauge',
    `runbookforge_readiness_score ${radar.readinessScore}`,
    '# HELP runbookforge_runbooks_total Published runbooks by freshness status',
    '# TYPE runbookforge_runbooks_total gauge',
    `runbookforge_runbooks_total{status="fresh"} ${radar.counts.fresh}`,
    `runbookforge_runbooks_total{status="expiring_soon"} ${radar.counts.expiring_soon}`,
    `runbookforge_runbooks_total{status="stale"} ${radar.counts.stale}`,
    `runbookforge_runbooks_total{status="critically_stale"} ${radar.counts.critically_stale}`,
    '# HELP runbookforge_active_executions Active in-progress incident runbook executions',
    '# TYPE runbookforge_active_executions gauge',
    `runbookforge_active_executions ${radar.activeExecutionsCount}`,
    '# HELP runbookforge_pending_approvals Pending break-glass dual-control approvals',
    '# TYPE runbookforge_pending_approvals gauge',
    `runbookforge_pending_approvals ${radar.pendingApprovalsCount}`,
    '# HELP runbookforge_avg_execution_duration_seconds Average completed runbook execution duration',
    '# TYPE runbookforge_avg_execution_duration_seconds gauge',
    `runbookforge_avg_execution_duration_seconds ${radar.avgExecutionDurationSec}`,
    '# HELP runbookforge_audit_chain_valid SHA-256 tamper-evident audit chain validity (1=valid, 0=invalid)',
    '# TYPE runbookforge_audit_chain_valid gauge',
    `runbookforge_audit_chain_valid ${auditChain.valid ? 1 : 0}`,
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  exportRunbooksCsv,
  exportExecutionsCsv,
  exportExecutionPostmortemMarkdown,
  exportAuditPackHtml,
  exportPrometheusMetrics,
};
