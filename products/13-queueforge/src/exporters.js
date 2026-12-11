import { computeMetrics } from './queue-engine.js';
import { verifyAuditChain } from './security.js';

function escapeCsvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  // Neutralize spreadsheet formula injection (CWE-1236)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
    return `"${str.replace(/"/g, '""')}"`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportJobsCsv(jobs = []) {
  const headers = [
    'id',
    'queue',
    'name',
    'tenantId',
    'status',
    'priority',
    'attempts',
    'maxAttempts',
    'workflowId',
    'nodeId',
    'durationMs',
    'createdAt',
    'availableAt',
    'completedAt',
    'deadAt',
    'lastError'
  ];
  const lines = [headers.join(',')];
  for (const j of jobs) {
    const row = [
      j.id,
      j.queue,
      j.name,
      j.tenantId,
      j.status,
      j.priority,
      j.attempts,
      j.maxAttempts,
      j.workflowId || '',
      j.nodeId || '',
      j.durationMs ?? '',
      j.createdAt || '',
      j.availableAt || '',
      j.completedAt || '',
      j.deadAt || '',
      j.lastError || ''
    ].map(escapeCsvCell);
    lines.push(row.join(','));
  }
  // Prepend raw UTF-8 BOM (EF BB BF) for Excel compatibility
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function exportOperationsReportHtml(state) {
  const metrics = computeMetrics(state);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const deadJobs = (state.jobs || []).filter((j) => j.status === 'dead').slice(0, 25);

  const queueRows = metrics.queues
    .map(
      (q) => `<tr>
        <td><strong>${escapeHtml(q.name)}</strong></td>
        <td>${q.paused ? 'PAUSED' : 'ACTIVE'}</td>
        <td>${q.counts.queued + q.counts.delayed}</td>
        <td>${q.counts.active} / ${q.maxConcurrency}</td>
        <td>${q.counts.completed}</td>
        <td>${q.counts.dead}</td>
        <td>${q.p95Ms} ms</td>
        <td>${q.successRate}%</td>
      </tr>`
    )
    .join('');

  const dlqRows = deadJobs.length > 0
    ? deadJobs
        .map(
          (j) => `<tr>
            <td><code>${escapeHtml(j.id)}</code></td>
            <td>${escapeHtml(j.queue)}</td>
            <td>${escapeHtml(j.name)}</td>
            <td>${j.attempts}/${j.maxAttempts}</td>
            <td>${escapeHtml(j.lastError || '')}</td>
          </tr>`
        )
        .join('')
    : '<tr><td colspan="5">Zero dead-letter jobs. All queues healthy.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>QueueForge Reliability &amp; Operations Report</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }
  header { border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: baseline; }
  h1 { margin: 0; font-size: 22px; }
  h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.05em; color: #334155; margin-top: 24px; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; background: #f8fafc; }
  .kpi .label { font-size: 11px; text-transform: uppercase; color: #64748b; }
  .kpi .val { font-size: 20px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 10px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; }
  th { background: #f1f5f9; font-weight: 600; }
  .badge-ok { color: #065f46; background: #d1fae5; padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 12px; }
  .badge-err { color: #991b1b; background: #fee2e2; padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 12px; }
  footer { margin-top: 28px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 10px; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>QueueForge — Operations &amp; Reliability Report</h1>
      <div>Generated: ${escapeHtml(metrics.ts)} | Zero-Redis Job Queue &amp; DAG Orchestrator</div>
    </div>
    <div>Audit Chain: <span class="${auditCheck.valid ? 'badge-ok' : 'badge-err'}">${auditCheck.valid ? 'VERIFIED SHA-256' : 'TAMPER DETECTED'}</span></div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="label">Total Jobs</div><div class="val">${metrics.totals.jobs}</div></div>
    <div class="kpi"><div class="label">Completed</div><div class="val">${metrics.totals.byStatus.completed}</div></div>
    <div class="kpi"><div class="label">Dead-Letter (DLQ)</div><div class="val">${metrics.totals.byStatus.dead}</div></div>
    <div class="kpi"><div class="label">Global p95 Latency</div><div class="val">${metrics.totals.p95LatencyMs} ms</div></div>
  </section>

  <h2>Queue Reliability Breakdown</h2>
  <table>
    <thead>
      <tr><th>Queue</th><th>State</th><th>Backlog</th><th>Active / Cap</th><th>Completed</th><th>DLQ</th><th>p95</th><th>Success</th></tr>
    </thead>
    <tbody>${queueRows}</tbody>
  </table>

  <h2>Dead-Letter Queue Snapshot (Top 25)</h2>
  <table>
    <thead>
      <tr><th>Job ID</th><th>Queue</th><th>Name</th><th>Attempts</th><th>Last Error</th></tr>
    </thead>
    <tbody>${dlqRows}</tbody>
  </table>

  <footer>
    Audit Log Entries: ${auditCheck.totalEntries} | Chain Head: <code>${escapeHtml(auditCheck.headHash || 'N/A')}</code> | Generated by QueueForge v1.0.0
  </footer>
</body>
</html>`;
}

function promLabel(val) {
  return String(val ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

export function exportPrometheusMetrics(state) {
  const m = computeMetrics(state);
  const lines = [
    '# HELP queueforge_jobs_total Total jobs by queue and status',
    '# TYPE queueforge_jobs_total gauge'
  ];
  for (const q of m.queues) {
    for (const [status, count] of Object.entries(q.counts)) {
      lines.push(`queueforge_jobs_total{queue="${promLabel(q.name)}",status="${promLabel(status)}"} ${count}`);
    }
  }
  lines.push('# HELP queueforge_queue_p95_latency_ms p95 job execution latency in milliseconds');
  lines.push('# TYPE queueforge_queue_p95_latency_ms gauge');
  for (const q of m.queues) {
    lines.push(`queueforge_queue_p95_latency_ms{queue="${promLabel(q.name)}"} ${q.p95Ms}`);
  }
  lines.push('# HELP queueforge_workflows_total Total DAG workflows by status');
  lines.push('# TYPE queueforge_workflows_total gauge');
  for (const [status, count] of Object.entries(m.totals.workflowsByStatus)) {
    lines.push(`queueforge_workflows_total{status="${promLabel(status)}"} ${count}`);
  }
  lines.push('# HELP queueforge_workers_online Active worker nodes seen in last 120s');
  lines.push('# TYPE queueforge_workers_online gauge');
  lines.push(`queueforge_workers_online ${m.totals.workersOnline}`);
  lines.push('# HELP queueforge_audit_entries_total Total tamper-evident audit entries');
  lines.push('# TYPE queueforge_audit_entries_total counter');
  lines.push(`queueforge_audit_entries_total ${(state.auditLog || []).length}`);
  return `${lines.join('\n')}\n`;
}

export function exportForensicBundle(state) {
  const metrics = computeMetrics(state);
  const auditVerification = verifyAuditChain(state.auditLog || []);
  return {
    bundleType: 'queueforge-forensic-bundle',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    auditVerification,
    metrics,
    dlqSnapshot: (state.jobs || []).filter((j) => j.status === 'dead'),
    workflows: (state.workflows || []).map((w) => ({
      id: w.id,
      name: w.name,
      tenantId: w.tenantId,
      status: w.status,
      failurePolicy: w.failurePolicy,
      createdAt: w.createdAt,
      completedAt: w.completedAt,
      nodes: w.nodes.map((n) => ({ id: n.id, queue: n.queue, status: n.status, jobId: n.jobId, attempts: n.attempts, lastError: n.lastError }))
    })),
    schedules: state.schedules || [],
    auditLog: state.auditLog || []
  };
}
