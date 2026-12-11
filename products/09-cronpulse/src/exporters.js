import { csvCell, escapeHtml, sha256Hex } from './security.js';
import { verifyAuditChain } from './audit-chain.js';
import { computeWorkspaceMetrics } from './monitor-evaluator.js';

const STATUS_BADGE_COLORS = {
  up: '#10b981',
  running: '#3b82f6',
  late: '#f59e0b',
  anomaly: '#f97316',
  degraded: '#f59e0b',
  down: '#ef4444',
  paused: '#64748b',
  maintenance: '#8b5cf6',
  pending: '#64748b'
};

/**
 * Generates a crisp zero-dependency Shields-style SVG badge for README/dashboards.
 */
export function renderStatusBadgeSvg(label, status) {
  const safeLabel = escapeHtml(String(label || 'cronpulse').slice(0, 48));
  const rawStatus = String(status || 'unknown').toLowerCase();
  const safeStatus = escapeHtml(rawStatus.toUpperCase());
  const color = STATUS_BADGE_COLORS[rawStatus] || '#64748b';

  const leftW = Math.max(60, safeLabel.length * 6.8 + 18);
  const rightW = Math.max(54, safeStatus.length * 7.2 + 18);
  const totalW = Math.round(leftW + rightW);

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="20" role="img" aria-label="${safeLabel}: ${safeStatus}">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="${totalW}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="${Math.round(leftW)}" height="20" fill="#1e293b"/>
    <rect x="${Math.round(leftW)}" width="${Math.round(rightW)}" height="20" fill="${color}"/>
    <rect width="${totalW}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text x="${Math.round(leftW / 2)}" y="14">${safeLabel}</text>
    <text x="${Math.round(leftW + rightW / 2)}" y="14" font-weight="bold">${safeStatus}</text>
  </g>
</svg>`;
}

function promEscape(val) {
  return String(val ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

const STATUS_NUMERIC = {
  up: 1,
  running: 1,
  late: 0.5,
  anomaly: 0.5,
  degraded: 0.5,
  maintenance: 1,
  paused: -1,
  pending: -1,
  down: 0
};

/**
 * Generates Prometheus text exposition format metrics.
 */
export function renderPrometheusMetrics(store) {
  const monitors = store.listMonitors();
  const metrics = computeWorkspaceMetrics(store);
  const lines = [
    '# HELP cronpulse_monitors_total Total number of configured scheduled job monitors',
    '# TYPE cronpulse_monitors_total gauge',
    `cronpulse_monitors_total ${metrics.totalMonitors}`,
    '# HELP cronpulse_incidents_open Number of currently open incidents',
    '# TYPE cronpulse_incidents_open gauge',
    `cronpulse_incidents_open ${metrics.openIncidents}`,
    '# HELP cronpulse_runs_total Total recorded job runs by outcome',
    '# TYPE cronpulse_runs_total counter',
    `cronpulse_runs_total{outcome="success"} ${metrics.successfulRuns - metrics.anomalyRuns}`,
    `cronpulse_runs_total{outcome="anomaly"} ${metrics.anomalyRuns}`,
    `cronpulse_runs_total{outcome="failed"} ${metrics.failedRuns}`,
    '# HELP cronpulse_success_rate_percent Overall job execution success rate percentage',
    '# TYPE cronpulse_success_rate_percent gauge',
    `cronpulse_success_rate_percent ${metrics.successRatePct}`,
    '# HELP cronpulse_monitor_status Monitor health status (1=up/running, 0.5=late/anomaly/degraded, 0=down, -1=paused/pending)',
    '# TYPE cronpulse_monitor_status gauge',
    '# HELP cronpulse_monitor_last_duration_ms Last observed execution duration in milliseconds',
    '# TYPE cronpulse_monitor_last_duration_ms gauge',
    '# HELP cronpulse_monitor_p95_duration_ms Rolling p95 baseline duration in milliseconds',
    '# TYPE cronpulse_monitor_p95_duration_ms gauge'
  ];

  for (const m of monitors) {
    const labels = `monitor="${promEscape(m.slug)}",environment="${promEscape(m.environment)}"`;
    const statusVal = m.paused ? -1 : (STATUS_NUMERIC[m.status] ?? 0);
    lines.push(`cronpulse_monitor_status{${labels}} ${statusVal}`);
    lines.push(`cronpulse_monitor_last_duration_ms{${labels}} ${Number(m.lastDurationMs || 0)}`);
    lines.push(`cronpulse_monitor_p95_duration_ms{${labels}} ${Number(m.baselineStats?.p95Ms || 0)}`);
  }

  return `${lines.join('\n')}\n`;
}

/**
 * Exports run history as UTF-8 BOM CSV with formula-injection neutralization.
 */
export function exportRunsCsv(store, monitorId = null) {
  const monitorsById = new Map(store.listMonitors().map((m) => [m.id, m]));
  const runs = monitorId ? store.listRunsForMonitor(monitorId, 500) : store.listAllRuns(1000);
  const header = ['Run ID', 'Monitor', 'Environment', 'Status', 'Exit Code', 'Duration (ms)', 'Started At', 'Finished At', 'Host', 'Anomalies', 'Output Preview'];
  const rows = [header.map(csvCell).join(',')];

  for (const r of runs) {
    const mon = monitorsById.get(r.monitorId);
    const anomalyTypes = (r.anomalies || []).map((a) => a.type).join('; ');
    rows.push([
      r.id,
      mon ? mon.name : r.monitorId,
      mon ? mon.environment : '',
      r.status,
      r.exitCode ?? '',
      r.durationMs ?? '',
      r.startedAt || '',
      r.finishedAt || '',
      r.host || '',
      anomalyTypes,
      String(r.output || '').replace(/\r?\n/g, ' ').slice(0, 200)
    ].map(csvCell).join(','));
  }

  return `\uFEFF${rows.join('\r\n')}\r\n`;
}

/**
 * Exports incident ledger as UTF-8 BOM CSV with formula-injection neutralization.
 */
export function exportIncidentsCsv(store) {
  const incidents = store.listIncidents();
  const header = ['Incident ID', 'Monitor', 'Environment', 'Type', 'Severity', 'Status', 'Opened At', 'Resolved At', 'MTTR (sec)', 'Summary'];
  const rows = [header.map(csvCell).join(',')];

  for (const inc of incidents) {
    rows.push([
      inc.id,
      inc.monitorName,
      inc.environment,
      inc.type,
      inc.severity,
      inc.status,
      inc.openedAt,
      inc.resolvedAt || '',
      inc.mttrSec ?? '',
      inc.summary
    ].map(csvCell).join(','));
  }

  return `\uFEFF${rows.join('\r\n')}\r\n`;
}

/**
 * Generates an XSS-safe printable A4 Scheduled Job Reliability & Compliance Report HTML.
 */
export function exportComplianceReportHtml(store) {
  const monitors = store.listMonitors();
  const incidents = store.listIncidents().slice(0, 30);
  const metrics = computeWorkspaceMetrics(store);
  const auditCheck = verifyAuditChain(store.listAuditEntries());
  const generatedAt = new Date().toISOString();

  const monitorRows = monitors.map((m) => `
    <tr>
      <td><strong>${escapeHtml(m.name)}</strong><br><small>${escapeHtml(m.slug)}</small></td>
      <td>${escapeHtml(m.environment)}</td>
      <td><code>${escapeHtml(m.scheduleType === 'interval' ? `every ${m.intervalSec}s` : m.cronExpression)}</code><br><small>${escapeHtml(m.timezone || 'UTC')}</small></td>
      <td><span class="badge badge-${escapeHtml(m.paused ? 'paused' : m.status)}">${escapeHtml((m.paused ? 'paused' : m.status).toUpperCase())}</span></td>
      <td>${escapeHtml(m.lastDurationMs ?? '-')} ms</td>
      <td>${escapeHtml(m.baselineStats?.p95Ms ?? '-')} ms</td>
      <td>${escapeHtml(m.lastPingAt || 'Never')}</td>
    </tr>
  `).join('');

  const incidentRows = incidents.length
    ? incidents.map((i) => `
      <tr>
        <td><code>${escapeHtml(i.id)}</code></td>
        <td>${escapeHtml(i.monitorName)}</td>
        <td>${escapeHtml(i.type)}</td>
        <td>${escapeHtml(i.severity.toUpperCase())}</td>
        <td>${escapeHtml(i.status.toUpperCase())}</td>
        <td>${escapeHtml(i.mttrSec != null ? `${i.mttrSec}s` : 'Open')}</td>
        <td>${escapeHtml(i.summary)}</td>
      </tr>
    `).join('')
    : '<tr><td colspan="7" style="text-align:center;color:#64748b;">No incidents recorded.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>CronPulse Reliability & Compliance Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; line-height: 1.5; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 20px; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
    .kpi .label { font-size: 12px; color: #475569; text-transform: uppercase; }
    .kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 24px; font-size: 13px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; }
    .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; color: #fff; background: #64748b; }
    .badge-up, .badge-running { background: #059669; }
    .badge-down { background: #dc2626; }
    .badge-anomaly, .badge-late, .badge-degraded { background: #d97706; }
    .stamp { background: #f1f5f9; border: 1px solid #94a3b8; border-radius: 6px; padding: 12px; font-size: 12px; }
    @media print { body { margin: 12mm; } }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1 style="margin:0;">CronPulse — Scheduled Job Reliability Report</h1>
      <p style="margin:4px 0 0;color:#475569;">Automated Dead-Man's-Switch, Runtime Anomaly & Incident Compliance Attestation</p>
    </div>
    <div style="text-align:right;font-size:12px;">
      <div><strong>Generated:</strong> ${escapeHtml(generatedAt)}</div>
      <div><strong>Audit Chain:</strong> ${auditCheck.valid ? 'VERIFIED' : 'TAMPERED'} (${auditCheck.checked} entries)</div>
    </div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="label">Total Monitors</div><div class="val">${metrics.totalMonitors}</div></div>
    <div class="kpi"><div class="label">Execution Success Rate</div><div class="val">${metrics.successRatePct}%</div></div>
    <div class="kpi"><div class="label">Open Incidents</div><div class="val">${metrics.openIncidents}</div></div>
    <div class="kpi"><div class="label">Average MTTR</div><div class="val">${metrics.avgMttrSec}s</div></div>
  </div>
  <h2>Monitored Scheduled Jobs</h2>
  <table>
    <thead><tr><th>Monitor</th><th>Env</th><th>Schedule</th><th>Status</th><th>Last Duration</th><th>p95 Baseline</th><th>Last Check-In</th></tr></thead>
    <tbody>${monitorRows}</tbody>
  </table>
  <h2>Recent Incidents & Anomalies</h2>
  <table>
    <thead><tr><th>ID</th><th>Monitor</th><th>Type</th><th>Severity</th><th>Status</th><th>MTTR</th><th>Summary</th></tr></thead>
    <tbody>${incidentRows}</tbody>
  </table>
  <div class="stamp">
    <strong>Cryptographic Audit Head Hash (SHA-256):</strong> <code>${escapeHtml(auditCheck.headHash)}</code>
  </div>
</body>
</html>`;
}

/**
 * Generates a self-contained forensic audit bundle with integrity digest.
 */
export function exportForensicBundle(store) {
  const auditEntries = store.listAuditEntries();
  const auditVerification = verifyAuditChain(auditEntries);
  const payload = {
    schema: 'cronpulse.forensic.v1',
    exportedAt: new Date().toISOString(),
    metrics: computeWorkspaceMetrics(store),
    monitors: store.listMonitors().map(({ pingKey, ...safe }) => ({
      ...safe,
      pingKeyPreview: `${String(pingKey || '').slice(0, 12)}...`
    })),
    incidents: store.listIncidents(),
    maintenanceWindows: store.listMaintenanceWindows(),
    auditVerification,
    auditEntries
  };
  const bundleDigestSha256 = sha256Hex(JSON.stringify(payload));
  return { ...payload, bundleDigestSha256 };
}
