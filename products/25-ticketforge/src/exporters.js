'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { computeWorkspaceAnalytics } = require('./analytics-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function exportTicketsCsvBuffer(state, workspaceId) {
  const tickets = state.tickets.filter((t) => t.workspaceId === workspaceId);
  const agentMap = new Map(state.agents.map((a) => [a.id, a.name]));
  const headers = [
    'Number',
    'Subject',
    'Status',
    'Priority',
    'Queue',
    'Channel',
    'Assignee',
    'CustomerName',
    'CustomerEmail',
    'CustomerCompany',
    'CustomerTier',
    'Tags',
    'FRTStatus',
    'FRTBusinessMinutes',
    'FRTTargetMinutes',
    'ResolutionStatus',
    'ResolutionBusinessMinutes',
    'ResolutionTargetMinutes',
    'CSATRating',
    'CreatedAt',
    'UpdatedAt'
  ];

  const rows = [headers.map(csvSafeCell).join(',')];
  for (const t of tickets) {
    rows.push(
      [
        t.number,
        t.subject,
        t.status,
        t.priority,
        t.queue,
        t.channel,
        agentMap.get(t.assigneeId) || 'Unassigned',
        t.customer?.name || '',
        t.customer?.email || '',
        t.customer?.company || '',
        t.customerTier || 'standard',
        (t.tags || []).join('; '),
        t.sla?.frtStatus || '',
        t.sla?.firstResponseBusinessMinutes ?? '',
        t.sla?.frtTargetMinutes ?? '',
        t.sla?.resolutionStatus || '',
        t.sla?.resolutionBusinessMinutes ?? '',
        t.sla?.resolutionTargetMinutes ?? '',
        t.csat?.rating ?? '',
        t.createdAt,
        t.updatedAt
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(rows.join('\r\n'), 'utf8')]);
}

function exportAuditCsvBuffer(state, workspaceId) {
  const entries = (state.auditLog || []).filter((e) => !workspaceId || e.workspaceId === workspaceId);
  const headers = ['Seq', 'Id', 'Timestamp', 'WorkspaceId', 'Actor', 'Action', 'ResourceType', 'ResourceId', 'Details', 'Hash'];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const e of entries) {
    rows.push(
      [
        e.seq,
        e.id,
        e.ts,
        e.workspaceId || '',
        e.actor,
        e.action,
        e.resourceType,
        e.resourceId || '',
        JSON.stringify(e.details || {}),
        e.hash
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(rows.join('\r\n'), 'utf8')]);
}

function renderExecutiveSlaReportHtml(state, workspace) {
  const analytics = computeWorkspaceAnalytics(state, workspace.id);
  const auditProof = verifyAuditChain(state.auditLog || []);
  const tickets = state.tickets.filter((t) => t.workspaceId === workspace.id);
  const agentMap = new Map(state.agents.map((a) => [a.id, a.name]));

  const agentRows = analytics.agentLeaderboard
    .map(
      (a) => `<tr>
      <td>${escapeHtml(a.name)}</td>
      <td>${escapeHtml(a.email)}</td>
      <td>${a.totalAssigned}</td>
      <td>${a.activeOpen}</td>
      <td>${a.solved}</td>
      <td>${a.avgFrtMinutes}m</td>
      <td>${a.csatAverage ? `${a.csatAverage}/5` : '—'}</td>
    </tr>`
    )
    .join('');

  const ticketRows = tickets
    .slice(-25)
    .reverse()
    .map(
      (t) => `<tr>
      <td><strong>${escapeHtml(t.number)}</strong></td>
      <td>${escapeHtml(t.subject)}</td>
      <td>${escapeHtml(t.customer?.company || t.customer?.email || '')}</td>
      <td>${escapeHtml(t.priority)}</td>
      <td>${escapeHtml(t.status)}</td>
      <td>${escapeHtml(agentMap.get(t.assigneeId) || 'Unassigned')}</td>
      <td>${escapeHtml(t.sla?.frtStatus || '—')}</td>
      <td>${escapeHtml(t.sla?.resolutionStatus || '—')}</td>
      <td>${t.csat ? `${t.csat.rating}★` : '—'}</td>
    </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>TicketForge SLA & Support Performance Report — ${escapeHtml(workspace.name)}</title>
  <style>
    @page { size: A4; margin: 16mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 20px; }
    h1 { margin: 0 0 4px; font-size: 20px; }
    .sub { color: #475569; font-size: 12px; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
    .kpi-label { font-size: 11px; text-transform: uppercase; color: #64748b; }
    .kpi-val { font-size: 20px; font-weight: 700; margin-top: 4px; }
    h2 { font-size: 14px; margin: 20px 0 8px; text-transform: uppercase; letter-spacing: .04em; color: #334155; }
    table { width: 100%; border-collapse: collapse; font-size: 11px; margin-bottom: 16px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; font-weight: 600; }
    .proof { border: 1px solid #0f766e; background: #f0fdfa; padding: 10px 12px; border-radius: 6px; font-size: 11px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10px; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>Executive Support &amp; SLA Compliance Report</h1>
      <div class="sub">Workspace: <strong>${escapeHtml(workspace.name)}</strong> (${escapeHtml(workspace.slug)})</div>
    </div>
    <div class="sub" style="text-align:right">
      <div>Generated: ${escapeHtml(analytics.generatedAt)}</div>
      <div>Engine: TicketForge Self-Hosted Pro</div>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Total Tickets</div><div class="kpi-val">${analytics.totals.tickets}</div></div>
    <div class="kpi"><div class="kpi-label">FRT SLA Compliance</div><div class="kpi-val">${analytics.sla.frtCompliancePct}%</div></div>
    <div class="kpi"><div class="kpi-label">Resolution Compliance</div><div class="kpi-val">${analytics.sla.resolutionCompliancePct}%</div></div>
    <div class="kpi"><div class="kpi-label">CSAT Positive / Deflection</div><div class="kpi-val">${analytics.csat.positivePct}% / ${analytics.knowledgeBase.deflectionRatePct}%</div></div>
  </div>

  <h2>Agent Leaderboard (Jain Fairness Index: ${analytics.fairnessIndex})</h2>
  <table>
    <thead><tr><th>Agent</th><th>Email</th><th>Assigned</th><th>Active</th><th>Solved</th><th>Avg FRT</th><th>CSAT</th></tr></thead>
    <tbody>${agentRows || '<tr><td colspan="7">No agents</td></tr>'}</tbody>
  </table>

  <h2>Recent Ticket &amp; SLA Ledger</h2>
  <table>
    <thead><tr><th>#</th><th>Subject</th><th>Account</th><th>Priority</th><th>Status</th><th>Assignee</th><th>FRT SLA</th><th>Res SLA</th><th>CSAT</th></tr></thead>
    <tbody>${ticketRows || '<tr><td colspan="9">No tickets</td></tr>'}</tbody>
  </table>

  <div class="proof">
    <strong>Cryptographic Audit Integrity:</strong>
    Chain Valid = <strong>${auditProof.valid ? 'VERIFIED' : 'TAMPERED'}</strong> |
    Entries Verified = ${auditProof.checked} |
    Head SHA-256 = <code>${escapeHtml(auditProof.headHash || 'N/A')}</code>
  </div>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const lines = [];
  lines.push('# HELP ticketforge_tickets_total Total tickets by workspace and status');
  lines.push('# TYPE ticketforge_tickets_total gauge');

  const statusCounts = new Map();
  let frtBreaches = 0;
  let resBreaches = 0;
  let csatSum = 0;
  let csatCount = 0;

  for (const t of state.tickets || []) {
    const k = `${t.workspaceId}|${t.status}`;
    statusCounts.set(k, (statusCounts.get(k) || 0) + 1);
    if (t.sla?.frtStatus === 'breached') frtBreaches += 1;
    if (t.sla?.resolutionStatus === 'breached') resBreaches += 1;
    if (t.csat && Number.isInteger(t.csat.rating)) {
      csatSum += t.csat.rating;
      csatCount += 1;
    }
  }

  for (const [key, count] of statusCounts.entries()) {
    const [ws, st] = key.split('|');
    lines.push(`ticketforge_tickets_total{workspace="${ws}",status="${st}"} ${count}`);
  }

  lines.push('# HELP ticketforge_sla_breaches_total Total SLA breaches by metric');
  lines.push('# TYPE ticketforge_sla_breaches_total gauge');
  lines.push(`ticketforge_sla_breaches_total{metric="frt"} ${frtBreaches}`);
  lines.push(`ticketforge_sla_breaches_total{metric="resolution"} ${resBreaches}`);

  lines.push('# HELP ticketforge_csat_average Average CSAT rating (1-5)');
  lines.push('# TYPE ticketforge_csat_average gauge');
  lines.push(`ticketforge_csat_average ${csatCount > 0 ? (csatSum / csatCount).toFixed(2) : 0}`);

  const totalDeflections = (state.kbArticles || []).reduce((acc, a) => acc + (Number(a.deflectedCount) || 0), 0);
  lines.push('# HELP ticketforge_kb_deflections_total Total self-service ticket deflections');
  lines.push('# TYPE ticketforge_kb_deflections_total counter');
  lines.push(`ticketforge_kb_deflections_total ${totalDeflections}`);

  const delivered = (state.webhookDeliveries || []).filter((d) => d.status === 'delivered').length;
  const failed = (state.webhookDeliveries || []).filter((d) => d.status === 'failed').length;
  lines.push('# HELP ticketforge_webhooks_total Outbound webhook deliveries by status');
  lines.push('# TYPE ticketforge_webhooks_total counter');
  lines.push(`ticketforge_webhooks_total{status="delivered"} ${delivered}`);
  lines.push(`ticketforge_webhooks_total{status="failed"} ${failed}`);

  const nowMs = Date.now();
  let activeCollisions = 0;
  for (const list of Object.values(state.presence || {})) {
    const alive = (list || []).filter((p) => p.expiresAtMs > nowMs);
    if (alive.length >= 2) activeCollisions += 1;
  }
  lines.push('# HELP ticketforge_active_collisions Active tickets with 2+ concurrent agents');
  lines.push('# TYPE ticketforge_active_collisions gauge');
  lines.push(`ticketforge_active_collisions ${activeCollisions}`);

  lines.push('# HELP ticketforge_audit_entries_total Total SHA-256 hash-chained audit entries');
  lines.push('# TYPE ticketforge_audit_entries_total counter');
  lines.push(`ticketforge_audit_entries_total ${(state.auditLog || []).length}`);

  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state, workspace) {
  const analytics = computeWorkspaceAnalytics(state, workspace.id);
  const auditEntries = (state.auditLog || []).filter((e) => !e.workspaceId || e.workspaceId === workspace.id);
  const fullChainVerification = verifyAuditChain(state.auditLog || []);
  const tickets = state.tickets.filter((t) => t.workspaceId === workspace.id);
  const slaPolicies = state.slaPolicies.filter((p) => p.workspaceId === workspace.id);

  return {
    schema: 'ticketforge.forensic.v1',
    exportedAt: new Date().toISOString(),
    workspace: {
      id: workspace.id,
      slug: workspace.slug,
      name: workspace.name,
      ticketPrefix: workspace.ticketPrefix
    },
    auditVerification: fullChainVerification,
    analytics,
    slaPolicies,
    ticketsCount: tickets.length,
    tickets,
    auditEntries
  };
}

module.exports = {
  exportTicketsCsvBuffer,
  exportAuditCsvBuffer,
  renderExecutiveSlaReportHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
