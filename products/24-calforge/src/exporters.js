import { escapeHtml, verifyAuditChain } from './security.js';
import { computeWorkspaceAnalytics } from './analytics-engine.js';

const FORMULA_PREFIX = /^[\s]*[=+\-@\t\r]/;

export function csvCell(value) {
  let str = String(value ?? '');
  if (FORMULA_PREFIX.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

export function exportBookingsCsvBuffer(state, workspaceId = null) {
  const bookings = workspaceId
    ? state.bookings.filter((b) => b.workspaceId === workspaceId)
    : state.bookings;

  const headers = [
    'Booking ID',
    'Workspace',
    'Event Type',
    'Mode',
    'Status',
    'Attendance',
    'Start (UTC)',
    'End (UTC)',
    'Invitee Name',
    'Invitee Email',
    'Invitee Timezone',
    'Hosts',
    'Price (Cents)',
    'Currency',
    'Payment Status',
    'Location',
    'Notes',
    'Cancel Reason',
    'Created At'
  ];

  const rows = [headers.map(csvCell).join(',')];
  for (const b of bookings) {
    const ws = state.workspaces.find((w) => w.id === b.workspaceId);
    const et = state.eventTypes.find((e) => e.id === b.eventTypeId);
    const hostNames = (b.hostIds || [b.hostId])
      .map((id) => state.hosts.find((h) => h.id === id)?.name || id)
      .join(' + ');
    rows.push(
      [
        b.id,
        ws?.name || b.workspaceId,
        et?.title || b.eventTypeId,
        et?.assignmentMode || 'solo',
        b.status,
        b.attendanceStatus || 'scheduled',
        b.startAt,
        b.endAt,
        b.inviteeName,
        b.inviteeEmail,
        b.inviteeTimeZone,
        hostNames,
        b.priceCents || 0,
        b.currency || 'USD',
        b.paymentStatus || 'free',
        b.locationValue || '',
        b.notes || '',
        b.cancelReason || '',
        b.createdAt
      ]
        .map(csvCell)
        .join(',')
    );
  }

  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  return Buffer.concat([bom, Buffer.from(rows.join('\r\n') + '\r\n', 'utf8')]);
}

export function exportUtilizationCsvBuffer(state, workspaceId = null) {
  const analytics = computeWorkspaceAnalytics(state, workspaceId);
  const headers = [
    'Host ID',
    'Host Name',
    'Host Email',
    'Timezone',
    'Weight',
    'Total Bookings',
    'Active Bookings',
    'Completed',
    'No Show',
    'Cancelled',
    'Minutes Booked',
    'Target Share %',
    'Actual Share %',
    'Normalized Load'
  ];

  const rows = [headers.map(csvCell).join(',')];
  for (const h of analytics.hosts) {
    rows.push(
      [
        h.hostId,
        h.name,
        h.email,
        h.timeZone,
        h.weight,
        h.totalBookings,
        h.activeBookings,
        h.completed,
        h.noShow,
        h.cancelled,
        h.minutesBooked,
        h.targetSharePct,
        h.actualSharePct,
        h.normalizedLoad
      ]
        .map(csvCell)
        .join(',')
    );
  }

  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  return Buffer.concat([bom, Buffer.from(rows.join('\r\n') + '\r\n', 'utf8')]);
}

export function renderExecutiveReportHtml(state, workspaceId = null) {
  const ws = workspaceId ? state.workspaces.find((w) => w.id === workspaceId) : null;
  const analytics = computeWorkspaceAnalytics(state, workspaceId);
  const audit = verifyAuditChain(state.auditLog);
  const bookings = (workspaceId
    ? state.bookings.filter((b) => b.workspaceId === workspaceId)
    : state.bookings
  ).slice(-25).reverse();

  const fmtUsd = (cents) => `$${(Number(cents || 0) / 100).toFixed(2)}`;

  const hostRows = analytics.hosts
    .map(
      (h) => `<tr>
        <td><strong>${escapeHtml(h.name)}</strong><br><span class="muted">${escapeHtml(h.timeZone)}</span></td>
        <td>${escapeHtml(String(h.weight))}</td>
        <td>${escapeHtml(String(h.activeBookings))}</td>
        <td>${escapeHtml(String(h.completed))} / ${escapeHtml(String(h.noShow))}</td>
        <td>${escapeHtml(String(h.minutesBooked))}m</td>
        <td>${escapeHtml(String(h.targetSharePct))}% vs ${escapeHtml(String(h.actualSharePct))}%</td>
      </tr>`
    )
    .join('');

  const bookingRows = bookings
    .map((b) => {
      const et = state.eventTypes.find((e) => e.id === b.eventTypeId);
      const hosts = (b.hostIds || [b.hostId])
        .map((id) => state.hosts.find((h) => h.id === id)?.name || id)
        .join(', ');
      return `<tr>
        <td><code>${escapeHtml(b.id)}</code></td>
        <td>${escapeHtml(et?.title || b.eventTypeId)}</td>
        <td>${escapeHtml(b.inviteeName)}<br><span class="muted">${escapeHtml(b.inviteeEmail)}</span></td>
        <td>${escapeHtml(hosts)}</td>
        <td>${escapeHtml(b.startAt)}</td>
        <td><span class="badge badge-${escapeHtml(b.status)}">${escapeHtml(b.status)}</span></td>
      </tr>`;
    })
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CalForge Executive Scheduling & Utilization Report</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; font-size: 13px; line-height: 1.5; }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #4f46e5; padding-bottom: 12px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 22px; color: #1e1b4b; }
  h2 { font-size: 15px; margin: 22px 0 8px; color: #312e81; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
  .muted { color: #64748b; font-size: 11px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 16px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
  .kpi-label { font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi-val { font-size: 19px; font-weight: 700; color: #0f172a; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
  th, td { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; color: #334155; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
  .badge-confirmed { background: #dcfce7; color: #166534; }
  .badge-pending { background: #fef9c3; color: #854d0e; }
  .badge-cancelled, .badge-declined { background: #fee2e2; color: #991b1b; }
  .footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>CalForge — Executive Scheduling &amp; Utilization Report</h1>
      <div class="muted">Scope: ${escapeHtml(ws ? `${ws.name} (${ws.slug})` : 'All Workspaces')} • Generated ${escapeHtml(new Date().toISOString())}</div>
    </div>
    <div style="text-align:right">
      <div><strong>Audit Chain:</strong> ${audit.valid ? 'VERIFIED' : 'TAMPER DETECTED'}</div>
      <div class="muted">${escapeHtml(String(audit.checked))} events • Head ${escapeHtml(String(audit.headHash || '').slice(0, 14))}...</div>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Active Bookings</div><div class="kpi-val">${escapeHtml(String(analytics.summary.activeBookings))}</div></div>
    <div class="kpi"><div class="kpi-label">RR Fairness Index</div><div class="kpi-val">${escapeHtml(String(analytics.summary.roundRobinFairnessIndex))}</div></div>
    <div class="kpi"><div class="kpi-label">No-Show Rate</div><div class="kpi-val">${escapeHtml(String(analytics.summary.noShowRatePct))}%</div></div>
    <div class="kpi"><div class="kpi-label">Gross Revenue</div><div class="kpi-val">${escapeHtml(fmtUsd(analytics.summary.grossRevenueCents))}</div></div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Routing Submissions</div><div class="kpi-val">${escapeHtml(String(analytics.funnel.routingSubmissions))}</div></div>
    <div class="kpi"><div class="kpi-label">Qualified Leads</div><div class="kpi-val">${escapeHtml(String(analytics.funnel.qualifiedLeads))} (${escapeHtml(String(analytics.funnel.qualificationRatePct))}%)</div></div>
    <div class="kpi"><div class="kpi-label">Cancellation Rate</div><div class="kpi-val">${escapeHtml(String(analytics.summary.cancellationRatePct))}%</div></div>
    <div class="kpi"><div class="kpi-label">Total Booked Time</div><div class="kpi-val">${escapeHtml(String(analytics.summary.totalBookedMinutes))}m</div></div>
  </div>

  <h2>Team Host Utilization &amp; Round-Robin Fairness</h2>
  <table>
    <thead><tr><th>Host</th><th>Weight</th><th>Active</th><th>Done / No-Show</th><th>Booked Time</th><th>Target vs Actual Share</th></tr></thead>
    <tbody>${hostRows || '<tr><td colspan="6">No hosts configured</td></tr>'}</tbody>
  </table>

  <h2>Recent Bookings Ledger</h2>
  <table>
    <thead><tr><th>ID</th><th>Event Type</th><th>Invitee</th><th>Host(s)</th><th>Start (UTC)</th><th>Status</th></tr></thead>
    <tbody>${bookingRows || '<tr><td colspan="6">No bookings recorded</td></tr>'}</tbody>
  </table>

  <div class="footer">
    <div>CalForge Self-Hosted Scheduling Studio • Zero-Leakage Printable Report</div>
    <div>Fairness Index: ${escapeHtml(String(analytics.summary.roundRobinFairnessIndex))} | Audit Valid: ${escapeHtml(String(audit.valid))}</div>
  </div>
</body>
</html>`;
}

export function renderPrometheusMetrics(state) {
  const analytics = computeWorkspaceAnalytics(state, null);
  const audit = verifyAuditChain(state.auditLog);
  const deliveredWh = state.webhookDeliveries.filter((d) => d.status === 'delivered').length;
  const failedWh = state.webhookDeliveries.filter((d) => d.status !== 'delivered').length;

  const lines = [
    '# HELP calforge_workspaces_total Total workspaces',
    '# TYPE calforge_workspaces_total gauge',
    `calforge_workspaces_total ${state.workspaces.length}`,
    '# HELP calforge_hosts_total Total hosts',
    '# TYPE calforge_hosts_total gauge',
    `calforge_hosts_total ${state.hosts.length}`,
    '# HELP calforge_event_types_total Total event types',
    '# TYPE calforge_event_types_total gauge',
    `calforge_event_types_total ${state.eventTypes.length}`,
    '# HELP calforge_bookings_total Bookings by status',
    '# TYPE calforge_bookings_total gauge',
    `calforge_bookings_total{status="confirmed"} ${analytics.summary.confirmed}`,
    `calforge_bookings_total{status="pending"} ${analytics.summary.pending}`,
    `calforge_bookings_total{status="cancelled"} ${analytics.summary.cancelled}`,
    `calforge_bookings_total{status="declined"} ${analytics.summary.declined}`,
    '# HELP calforge_round_robin_fairness_index Jain fairness index for host loads (0-1)',
    '# TYPE calforge_round_robin_fairness_index gauge',
    `calforge_round_robin_fairness_index ${analytics.summary.roundRobinFairnessIndex}`,
    '# HELP calforge_routing_submissions_total Total lead routing submissions',
    '# TYPE calforge_routing_submissions_total counter',
    `calforge_routing_submissions_total ${analytics.funnel.routingSubmissions}`,
    '# HELP calforge_active_slot_holds Active temporary slot holds',
    '# TYPE calforge_active_slot_holds gauge',
    `calforge_active_slot_holds ${analytics.summary.activeHolds}`,
    '# HELP calforge_webhook_deliveries_total Webhook deliveries by outcome',
    '# TYPE calforge_webhook_deliveries_total counter',
    `calforge_webhook_deliveries_total{status="delivered"} ${deliveredWh}`,
    `calforge_webhook_deliveries_total{status="failed"} ${failedWh}`,
    '# HELP calforge_audit_chain_valid Audit chain integrity status (1=valid, 0=invalid)',
    '# TYPE calforge_audit_chain_valid gauge',
    `calforge_audit_chain_valid ${audit.valid ? 1 : 0}`
  ];

  return `${lines.join('\n')}\n`;
}

export function buildForensicBundle(state, workspaceId = null) {
  const analytics = computeWorkspaceAnalytics(state, workspaceId);
  const audit = verifyAuditChain(state.auditLog);
  const filterWs = (arr) => (workspaceId ? arr.filter((x) => x.workspaceId === workspaceId) : arr);

  return {
    product: 'CalForge',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    workspaceScope: workspaceId || 'ALL',
    auditVerification: audit,
    analytics,
    workspaces: workspaceId ? state.workspaces.filter((w) => w.id === workspaceId) : state.workspaces,
    hosts: filterWs(state.hosts),
    eventTypes: filterWs(state.eventTypes),
    routingForms: filterWs(state.routingForms),
    bookings: filterWs(state.bookings).map((b) => ({ ...b })),
    routingSubmissions: filterWs(state.routingSubmissions),
    webhookDeliveries: filterWs(state.webhookDeliveries).slice(-100),
    auditLog: workspaceId
      ? state.auditLog.filter((a) => !a.workspaceId || a.workspaceId === workspaceId)
      : state.auditLog
  };
}
