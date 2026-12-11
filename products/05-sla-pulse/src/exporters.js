import { escapeHtml, sanitizeCsvCell, sanitizeHexColor } from './security.js';

const UTF8_BOM = '\uFEFF';

/**
 * Generates a crisp shields.io-style embeddable SVG status badge for a client status page.
 */
export function generateStatusBadgeSvg({ label = 'status', status = 'OPERATIONAL', uptimePct = null }) {
  const statusMap = {
    OPERATIONAL: { text: uptimePct !== null ? `operational · ${Number(uptimePct).toFixed(2)}%` : 'operational', color: '#10b981' },
    DEGRADED: { text: 'degraded performance', color: '#f59e0b' },
    OUTAGE: { text: 'major outage', color: '#ef4444' },
    MAINTENANCE: { text: 'maintenance', color: '#3b82f6' }
  };
  const info = statusMap[status] || statusMap.OPERATIONAL;
  const leftText = String(label || 'status').slice(0, 32);
  const rightText = info.text;

  const leftW = Math.max(54, leftText.length * 6.8 + 16);
  const rightW = Math.max(76, rightText.length * 6.4 + 18);
  const totalW = Math.round(leftW + rightW);
  const lx = Math.round(leftW / 2);
  const rx = Math.round(leftW + rightW / 2);

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="22" role="img" aria-label="${escapeHtml(leftText)}: ${escapeHtml(rightText)}">
  <title>${escapeHtml(leftText)}: ${escapeHtml(rightText)}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#fff" stop-opacity=".12"/>
    <stop offset="1" stop-opacity=".12"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="${totalW}" height="22" rx="4" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="${Math.round(leftW)}" height="22" fill="#1e293b"/>
    <rect x="${Math.round(leftW)}" width="${Math.round(rightW)}" height="22" fill="${info.color}"/>
    <rect width="${totalW}" height="22" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="600">
    <text x="${lx}" y="15">${escapeHtml(leftText)}</text>
    <text x="${rx}" y="15">${escapeHtml(rightText)}</text>
  </g>
</svg>`;
}

/**
 * Exports checks to Excel-safe UTF-8 BOM CSV (neutralizes formula injection).
 */
export function exportChecksCsv(checks, monitorMap = new Map()) {
  const headers = ['Check ID', 'Checked At', 'Monitor ID', 'Monitor Name', 'Status', 'HTTP Code', 'Latency (ms)', 'SSL Days Left', 'Error'];
  const rows = [headers.map(sanitizeCsvCell).join(',')];
  for (const c of checks) {
    const mon = monitorMap.get(c.monitorId);
    rows.push([
      c.id,
      c.checkedAt,
      c.monitorId,
      mon ? mon.name : c.monitorId,
      c.status,
      c.statusCode ?? '',
      c.latencyMs ?? 0,
      c.ssl?.daysRemaining ?? '',
      c.error || ''
    ].map(sanitizeCsvCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

/**
 * Exports incidents to Excel-safe UTF-8 BOM CSV.
 */
export function exportIncidentsCsv(incidents, clientMap = new Map(), monitorMap = new Map()) {
  const headers = ['Incident ID', 'Client', 'Monitor', 'Title', 'Status', 'Impact', 'Started At', 'Resolved At', 'Duration (min)', 'Excluded From SLA'];
  const rows = [headers.map(sanitizeCsvCell).join(',')];
  for (const inc of incidents) {
    const client = clientMap.get(inc.clientId);
    const mon = monitorMap.get(inc.monitorId);
    const durMin = inc.resolvedAt
      ? Math.round(((Date.parse(inc.resolvedAt) - Date.parse(inc.startedAt)) / 60000) * 10) / 10
      : Math.round(((Date.now() - Date.parse(inc.startedAt)) / 60000) * 10) / 10;
    rows.push([
      inc.id,
      client ? client.name : inc.clientId,
      mon ? mon.name : inc.monitorId,
      inc.title,
      inc.status,
      inc.impact,
      inc.startedAt,
      inc.resolvedAt || 'ONGOING',
      durMin,
      inc.excludedFromSla ? 'YES' : 'NO'
    ].map(sanitizeCsvCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

/**
 * Generates a white-label, print/PDF-ready A4 Monthly SLA Compliance Certificate & Credit Statement HTML.
 */
export function generateSlaReportHtml({ client, report, monitors = [], incidents = [], maintenanceWindows = [] }) {
  const brandColor = sanitizeHexColor(client.primaryColor, '#2563eb');
  const statusBadge = report.slaBreached
    ? `<span style="background:#fee2e2;color:#b91c1c;padding:4px 12px;border-radius:999px;font-weight:700;font-size:12px;">SLA BREACHED — CREDIT DUE</span>`
    : `<span style="background:#dcfce7;color:#15803d;padding:4px 12px;border-radius:999px;font-weight:700;font-size:12px;">SLA COMPLIANT — $0.00 CREDIT</span>`;

  const monitorRows = monitors.map((m) => `
    <tr>
      <td><strong>${escapeHtml(m.name)}</strong><div style="color:#64748b;font-size:11px;">${escapeHtml(m.type)} · ${escapeHtml(m.url || 'Heartbeat Ping')}</div></td>
      <td>${escapeHtml(m.currentStatus || 'UNKNOWN')}</td>
      <td>${m.lastLatencyMs != null ? `${m.lastLatencyMs} ms` : '—'}</td>
      <td>${m.sslDaysRemaining != null ? `${m.sslDaysRemaining} days` : 'N/A'}</td>
    </tr>
  `).join('') || '<tr><td colspan="4" style="text-align:center;color:#64748b;">No monitors configured</td></tr>';

  const incidentRows = incidents.map((inc) => {
    const durMin = inc.resolvedAt
      ? ((Date.parse(inc.resolvedAt) - Date.parse(inc.startedAt)) / 60000).toFixed(1)
      : 'Ongoing';
    return `
      <tr>
        <td><strong>${escapeHtml(inc.title)}</strong></td>
        <td>${escapeHtml(inc.impact)}</td>
        <td>${escapeHtml(inc.status)}</td>
        <td>${escapeHtml(inc.startedAt.slice(0, 16).replace('T', ' '))} UTC</td>
        <td>${escapeHtml(String(durMin))} min</td>
        <td>${inc.excludedFromSla ? 'Excluded' : 'Counted'}</td>
      </tr>
    `;
  }).join('') || '<tr><td colspan="6" style="text-align:center;color:#15803d;font-weight:600;">Zero SLA-impacting incidents recorded during this period.</td></tr>';

  const maintSummary = maintenanceWindows.length > 0
    ? `<p style="font-size:12px;color:#475569;margin-top:8px;"><strong>Scheduled Maintenance Exclusions:</strong> ${maintenanceWindows.length} window(s) — ${report.excludedMaintenanceMinutes} minutes excluded from SLA downtime per retainer agreement.</p>`
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>SLA Compliance Report — ${escapeHtml(client.name)}</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; }
    .sheet { max-width: 900px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 36px 40px; box-shadow: 0 8px 30px rgba(15,23,42,.06); }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 3px solid ${brandColor}; padding-bottom: 18px; margin-bottom: 24px; }
    .brand { font-size: 22px; font-weight: 800; color: ${brandColor}; letter-spacing: -0.02em; }
    .sub { color: #64748b; font-size: 13px; margin-top: 4px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 24px; }
    .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; background: #f8fafc; }
    .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; font-weight: 600; }
    .kpi-val { font-size: 22px; font-weight: 800; color: #0f172a; margin-top: 4px; }
    .kpi-sub { font-size: 11px; color: #64748b; margin-top: 2px; }
    h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.05em; color: #334155; margin: 24px 0 10px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th { text-align: left; padding: 9px 10px; background: #f1f5f9; color: #334155; font-size: 11px; text-transform: uppercase; }
    td { padding: 9px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    .credit-box { margin-top: 20px; padding: 16px 20px; border-radius: 8px; background: ${report.slaBreached ? '#fef2f2' : '#f0fdf4'}; border: 1px solid ${report.slaBreached ? '#fecaca' : '#bbf7d0'}; display: flex; justify-content: space-between; align-items: center; }
    .cert { margin-top: 26px; padding-top: 14px; border-top: 1px dashed #cbd5e1; font-size: 11px; color: #64748b; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
    .print-bar { max-width: 900px; margin: 0 auto 14px; text-align: right; }
    .btn { background: ${brandColor}; color: #fff; border: 0; padding: 8px 16px; border-radius: 6px; font-weight: 600; cursor: pointer; }
    @media print { body { background: #fff; padding: 0; } .sheet { border: 0; box-shadow: none; padding: 16px; } .print-bar { display: none; } }
  </style>
</head>
<body>
  <div class="print-bar"><button class="btn" onclick="window.print()">Print / Save PDF</button></div>
  <div class="sheet">
    <div class="header">
      <div>
        <div class="brand">${escapeHtml(client.logoText || client.name)}</div>
        <div class="sub">Official Monthly SLA Compliance &amp; Uptime Verification Report</div>
        <div class="sub">Period: ${escapeHtml(report.periodStart.slice(0, 10))} to ${escapeHtml(report.periodEnd.slice(0, 10))} (${report.periodDays} days)</div>
      </div>
      <div style="text-align:right;">
        ${statusBadge}
        <div class="sub" style="margin-top:8px;">Contract Target: <strong>${report.slaTargetPct}%</strong></div>
        <div class="sub">Retainer: <strong>$${report.retainerMonthlyUsd.toLocaleString('en-US', { minimumFractionDigits: 2 })}/mo</strong></div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Achieved Uptime</div>
        <div class="kpi-val" style="color:${report.slaBreached ? '#dc2626' : '#059669'};">${report.achievedUptimePct.toFixed(3)}%</div>
        <div class="kpi-sub">Target: ${report.slaTargetPct}%</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Effective Downtime</div>
        <div class="kpi-val">${report.effectiveDowntimeMinutes} min</div>
        <div class="kpi-sub">Budget: ${report.allowedDowntimeMinutes} min</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Error Budget Left</div>
        <div class="kpi-val">${report.errorBudgetRemainingPct}%</div>
        <div class="kpi-sub">${report.remainingBudgetMinutes} min remaining</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">P95 Latency / MTTR</div>
        <div class="kpi-val">${report.p95LatencyMs} ms</div>
        <div class="kpi-sub">MTTR: ${report.mttrMinutes} min (${report.totalChecks} checks)</div>
      </div>
    </div>

    <div class="credit-box">
      <div>
        <div style="font-size:12px;text-transform:uppercase;color:#475569;font-weight:700;">Contract SLA Credit Assessment</div>
        <div style="font-size:14px;margin-top:4px;">${escapeHtml(report.creditTierLabel)} (${report.creditPct}% of monthly retainer)</div>
      </div>
      <div style="font-size:24px;font-weight:800;color:${report.slaBreached ? '#b91c1c' : '#15803d'};">
        $${report.creditAmountUsd.toLocaleString('en-US', { minimumFractionDigits: 2 })}
      </div>
    </div>

    ${maintSummary}

    <h2>Monitored Services (${monitors.length})</h2>
    <table>
      <thead><tr><th>Monitor</th><th>Current Status</th><th>Last Latency</th><th>SSL Expiry</th></tr></thead>
      <tbody>${monitorRows}</tbody>
    </table>

    <h2>Incident Log (${incidents.length})</h2>
    <table>
      <thead><tr><th>Incident</th><th>Impact</th><th>Status</th><th>Started</th><th>Duration</th><th>SLA</th></tr></thead>
      <tbody>${incidentRows}</tbody>
    </table>

    <div class="cert">
      <strong>SHA-256 TAMPER-EVIDENT CERTIFICATE HASH:</strong> ${escapeHtml(report.certificateHash)}<br/>
      Generated at ${escapeHtml(new Date().toISOString())} · Verified by SLAPulse Compliance Engine
    </div>
  </div>
</body>
</html>`;
}

/**
 * Generates Prometheus / OpenMetrics scrape text.
 */
export function exportPrometheusMetrics({ clients, monitors, incidents, reportsByClientId }) {
  const lines = [
    '# HELP slapulse_monitor_up Monitor health status (1=UP, 0.5=DEGRADED, 0=DOWN)',
    '# TYPE slapulse_monitor_up gauge'
  ];

  const statusVal = (s) => (s === 'UP' ? 1 : s === 'DEGRADED' ? 0.5 : 0);
  const esc = (v) => String(v ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');

  for (const m of monitors) {
    lines.push(`slapulse_monitor_up{monitor_id="${esc(m.id)}",client_id="${esc(m.clientId)}",name="${esc(m.name)}",type="${esc(m.type)}"} ${statusVal(m.currentStatus)}`);
  }

  lines.push('# HELP slapulse_monitor_latency_ms Last measured probe latency in milliseconds');
  lines.push('# TYPE slapulse_monitor_latency_ms gauge');
  for (const m of monitors) {
    lines.push(`slapulse_monitor_latency_ms{monitor_id="${esc(m.id)}",client_id="${esc(m.clientId)}"} ${Number(m.lastLatencyMs) || 0}`);
  }

  lines.push('# HELP slapulse_ssl_days_remaining Days remaining until TLS certificate expiry');
  lines.push('# TYPE slapulse_ssl_days_remaining gauge');
  for (const m of monitors) {
    if (m.sslDaysRemaining !== null && m.sslDaysRemaining !== undefined) {
      lines.push(`slapulse_ssl_days_remaining{monitor_id="${esc(m.id)}",client_id="${esc(m.clientId)}"} ${Number(m.sslDaysRemaining)}`);
    }
  }

  lines.push('# HELP slapulse_client_sla_uptime_pct Achieved 30-day SLA uptime percentage per client');
  lines.push('# TYPE slapulse_client_sla_uptime_pct gauge');
  lines.push('# HELP slapulse_client_error_budget_remaining_pct Remaining SLA error budget percentage');
  lines.push('# TYPE slapulse_client_error_budget_remaining_pct gauge');
  lines.push('# HELP slapulse_client_sla_credit_usd Estimated SLA credit obligation in USD');
  lines.push('# TYPE slapulse_client_sla_credit_usd gauge');

  for (const c of clients) {
    const r = reportsByClientId.get(c.id);
    if (!r) continue;
    lines.push(`slapulse_client_sla_uptime_pct{client_id="${esc(c.id)}",slug="${esc(c.slug)}"} ${r.achievedUptimePct}`);
    lines.push(`slapulse_client_error_budget_remaining_pct{client_id="${esc(c.id)}",slug="${esc(c.slug)}"} ${r.errorBudgetRemainingPct}`);
    lines.push(`slapulse_client_sla_credit_usd{client_id="${esc(c.id)}",slug="${esc(c.slug)}"} ${r.creditAmountUsd}`);
  }

  const openIncidents = incidents.filter((i) => i.status !== 'RESOLVED').length;
  lines.push('# HELP slapulse_incidents_open Total number of currently open incidents');
  lines.push('# TYPE slapulse_incidents_open gauge');
  lines.push(`slapulse_incidents_open ${openIncidents}`);

  return lines.join('\n') + '\n';
}
