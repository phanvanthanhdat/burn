import { sha256Hex, verifyAuditChain } from './security.js';
import { escapeHtml } from './template-engine.js';
import { computeAnalytics } from './orchestrator.js';

export function csvSafeCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

export function exportDeliveriesCsvBuffer(state) {
  const headers = [
    'DeliveryId',
    'TriggerId',
    'WorkflowKey',
    'TopicKey',
    'TemplateKey',
    'TemplateVersion',
    'Locale',
    'SubscriberId',
    'Channel',
    'Status',
    'ProviderName',
    'FailoverUsed',
    'LatencyMs',
    'RetryCount',
    'SuppressedReason',
    'LastError',
    'DigestId',
    'CreatedAt',
    'DeliveredAt'
  ];

  const rows = [headers.map(csvSafeCell).join(',')];
  for (const d of state.deliveries || []) {
    rows.push(
      [
        d.id,
        d.triggerId,
        d.workflowKey,
        d.topicKey,
        d.templateKey,
        d.templateVersion ?? '',
        d.locale || 'en',
        d.subscriberId,
        d.channel,
        d.status,
        d.providerName || '',
        d.failoverUsed ? 'true' : 'false',
        d.latencyMs ?? '',
        d.retryCount ?? 0,
        d.suppressedReason || '',
        d.lastError || '',
        d.digestId || '',
        d.createdAt || '',
        d.deliveredAt || ''
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  const csvText = `${rows.join('\r\n')}\r\n`;
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(csvText, 'utf8')]);
}

export function exportAnalyticsReportHtml(state) {
  const analytics = computeAnalytics(state);
  const auditCheck = verifyAuditChain(state.auditLogs);
  const s = analytics.summary;

  const channelRows = analytics.channelBreakdown
    .map(
      (c) =>
        `<tr><td><strong>${escapeHtml(c.channel)}</strong></td><td>${c.total}</td><td>${c.delivered}</td><td>${c.suppressed}</td><td>${c.deferred}</td><td>${c.dlq}</td><td>${c.avgLatencyMs} ms</td></tr>`
    )
    .join('');

  const providerRows = analytics.providersHealth
    .map(
      (p) =>
        `<tr><td>${escapeHtml(p.name)}</td><td>${escapeHtml(p.channel)}</td><td>P${p.priority}</td><td>${escapeHtml(p.mode)}</td><td><strong>${escapeHtml(p.circuitState.toUpperCase())}</strong></td><td>${p.stats.sent}</td><td>${p.stats.failed}</td><td>${p.stats.failovers || 0}</td></tr>`
    )
    .join('');

  const deliveryRows = (state.deliveries || [])
    .slice(0, 35)
    .map(
      (d) =>
        `<tr><td class="mono">${escapeHtml(d.id)}</td><td>${escapeHtml(d.workflowKey)}</td><td>${escapeHtml(d.subscriberId)}</td><td>${escapeHtml(d.channel)}</td><td><strong>${escapeHtml(d.status.toUpperCase())}</strong></td><td>${escapeHtml(d.providerName || '-')}</td><td>${escapeHtml(d.suppressedReason || d.lastError || '-')}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>NotifyForge — Multi-Channel Delivery &amp; Compliance Executive Report</title>
<style>
  @page { size: A4; margin: 14mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; line-height: 1.45; max-width: 880px; margin: 0 auto; padding: 24px; }
  header { border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  h1 { font-size: 20px; margin: 0; }
  h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 22px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; }
  .kpi { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; }
  .kpi .label { font-size: 10px; text-transform: uppercase; color: #64748b; }
  .kpi .val { font-size: 19px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 11px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 7px; text-align: left; word-break: break-word; }
  th { background: #f1f5f9; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  footer { margin-top: 24px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>NotifyForge &mdash; Notification Delivery &amp; Preference Compliance Report</h1>
      <div style="font-size:12px;color:#475569;">Generated: ${escapeHtml(new Date().toISOString())}</div>
    </div>
    <div style="font-size:11px;text-align:right;">
      Audit Chain: <strong>${auditCheck.valid ? 'VERIFIED' : 'TAMPERED'}</strong> (${auditCheck.count} entries)<br />
      Head: <span class="mono">${escapeHtml(auditCheck.headHash.slice(0, 16))}...</span>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="label">Delivery Success Rate</div><div class="val">${s.deliverySuccessRatePct}%</div></div>
    <div class="kpi"><div class="label">Delivered / DLQ</div><div class="val">${s.delivered} / ${s.dlq}</div></div>
    <div class="kpi"><div class="label">Digest Noise Reduction</div><div class="val">${s.digestCompressionPct}%</div></div>
    <div class="kpi"><div class="label">In-App Read Rate</div><div class="val">${s.inboxReadRatePct}%</div></div>
  </section>

  <h2>Channel Delivery Breakdown</h2>
  <table>
    <thead><tr><th>Channel</th><th>Total</th><th>Delivered</th><th>Suppressed</th><th>Deferred</th><th>DLQ</th><th>Avg Latency</th></tr></thead>
    <tbody>${channelRows || '<tr><td colspan="7">No deliveries recorded</td></tr>'}</tbody>
  </table>

  <h2>Provider Priority &amp; Circuit Breaker Health</h2>
  <table>
    <thead><tr><th>Provider</th><th>Channel</th><th>Priority</th><th>Mode</th><th>Circuit</th><th>Sent</th><th>Failed</th><th>Failovers</th></tr></thead>
    <tbody>${providerRows || '<tr><td colspan="8">No providers configured</td></tr>'}</tbody>
  </table>

  <h2>Recent Delivery Ledger (Latest 35)</h2>
  <table>
    <thead><tr><th>Delivery ID</th><th>Workflow</th><th>Subscriber</th><th>Channel</th><th>Status</th><th>Provider</th><th>Notes / Error</th></tr></thead>
    <tbody>${deliveryRows || '<tr><td colspan="7">No deliveries recorded</td></tr>'}</tbody>
  </table>

  <footer>
    NotifyForge Self-Hosted Multi-Channel Notification Orchestrator &bull; RFC 8058 One-Click Unsubscribe Compliant &bull; SHA-256 Tamper-Evident Audit Chain
  </footer>
</body>
</html>`;
}

export function exportPrometheusMetrics(state) {
  const analytics = computeAnalytics(state);
  const auditCheck = verifyAuditChain(state.auditLogs);
  const s = analytics.summary;

  const lines = [
    '# HELP notifyforge_triggers_total Total notification workflow triggers processed',
    '# TYPE notifyforge_triggers_total counter',
    `notifyforge_triggers_total ${s.totalTriggers}`,
    '# HELP notifyforge_deliveries_total Total deliveries by status',
    '# TYPE notifyforge_deliveries_total gauge'
  ];

  for (const [status, count] of Object.entries(analytics.statusCounts)) {
    lines.push(`notifyforge_deliveries_total{status="${status}"} ${count}`);
  }

  lines.push(
    '# HELP notifyforge_delivery_success_rate_percent Percentage of attempted deliveries succeeded',
    '# TYPE notifyforge_delivery_success_rate_percent gauge',
    `notifyforge_delivery_success_rate_percent ${s.deliverySuccessRatePct}`,
    '# HELP notifyforge_failovers_total Total automatic provider failovers succeeded',
    '# TYPE notifyforge_failovers_total counter',
    `notifyforge_failovers_total ${s.failoverCount}`,
    '# HELP notifyforge_dlq_size Current Dead-Letter Queue size',
    '# TYPE notifyforge_dlq_size gauge',
    `notifyforge_dlq_size ${s.dlq}`,
    '# HELP notifyforge_digests_pending Pending digest batches awaiting flush',
    '# TYPE notifyforge_digests_pending gauge',
    `notifyforge_digests_pending ${s.pendingDigests}`,
    '# HELP notifyforge_digest_events_compressed_total Events compressed into flushed digests',
    '# TYPE notifyforge_digest_events_compressed_total counter',
    `notifyforge_digest_events_compressed_total ${s.digestEventsCompressed}`,
    '# HELP notifyforge_inbox_unread_total Unread in-app inbox notifications',
    '# TYPE notifyforge_inbox_unread_total gauge',
    `notifyforge_inbox_unread_total ${s.inboxUnread}`,
    '# HELP notifyforge_provider_circuit_open Provider circuit breaker open indicator (1=open, 0=closed)',
    '# TYPE notifyforge_provider_circuit_open gauge'
  );

  for (const p of analytics.providersHealth) {
    const safeName = String(p.name).replace(/"/g, '\\"');
    lines.push(`notifyforge_provider_circuit_open{provider="${safeName}",channel="${p.channel}"} ${p.circuitState === 'open' ? 1 : 0}`);
  }

  lines.push(
    '# HELP notifyforge_audit_chain_valid Tamper-evident SHA-256 audit chain integrity (1=valid, 0=tampered)',
    '# TYPE notifyforge_audit_chain_valid gauge',
    `notifyforge_audit_chain_valid ${auditCheck.valid ? 1 : 0}`,
    ''
  );
  return lines.join('\n');
}

export function exportForensicBundle(state) {
  const analytics = computeAnalytics(state);
  const auditVerification = verifyAuditChain(state.auditLogs);
  const sanitizedProviders = (state.providers || []).map((p) => ({
    id: p.id,
    name: p.name,
    channel: p.channel,
    priority: p.priority,
    mode: p.mode || p.type,
    enabled: p.enabled !== false,
    endpointUrl: p.endpointUrl || null,
    circuitBreaker: p.circuitBreaker || null,
    stats: p.stats || null
  }));

  const body = {
    schemaVersion: 'notifyforge.forensic.v1',
    exportedAt: new Date().toISOString(),
    auditVerification,
    analytics,
    workflows: (state.workflows || []).map((w) => ({
      key: w.key,
      name: w.name,
      topicKey: w.topicKey,
      channels: w.channels,
      critical: Boolean(w.critical),
      enabled: w.enabled !== false
    })),
    providers: sanitizedProviders,
    auditLogs: state.auditLogs || []
  };

  const bundleSha256 = sha256Hex(JSON.stringify(body));
  return { ...body, bundleSha256 };
}
