import { verifyTenantChain } from './merkle-chain.js';
import { escapeHtml, csvSafeCell } from './security.js';
import { formatCefLine } from './siem-streamer.js';

function promLabel(val) {
  return String(val ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

export function renderPrometheusMetrics(store) {
  const tenants = store.listTenants();
  const streams = store.listSiemStreams();
  const deliveries = store.listSiemDeliveries(500);
  const holds = store.listLegalHolds();
  const lines = [
    '# HELP auditledger_tenants_total Total number of configured B2B tenants',
    '# TYPE auditledger_tenants_total gauge',
    `auditledger_tenants_total ${tenants.length}`,
    '# HELP auditledger_events_total Total tamper-evident audit events stored per tenant',
    '# TYPE auditledger_events_total gauge'
  ];

  let totalRedactions = 0;
  let totalCheckpoints = 0;
  for (const t of tenants) {
    const events = store.listTenantEventsRaw(t.id);
    const checkpoints = store.listCheckpoints(t.id);
    totalCheckpoints += checkpoints.length;
    const redactions = events.reduce((acc, ev) => acc + (ev.redactedFields?.length || 0), 0);
    totalRedactions += redactions;
    const check = verifyTenantChain(events, t.chainBasePrevHash || null);

    lines.push(`auditledger_events_total{tenant="${promLabel(t.id)}"} ${events.length}`);
    lines.push(`auditledger_chain_valid{tenant="${promLabel(t.id)}"} ${check.valid ? 1 : 0}`);
    lines.push(`auditledger_merkle_checkpoints_total{tenant="${promLabel(t.id)}"} ${checkpoints.length}`);
  }

  lines.push('# HELP auditledger_pii_redactions_total Total PII/secret fields scrubbed before persistence');
  lines.push('# TYPE auditledger_pii_redactions_total counter');
  lines.push(`auditledger_pii_redactions_total ${totalRedactions}`);

  lines.push('# HELP auditledger_checkpoints_all_total Total Merkle root checkpoints anchored');
  lines.push('# TYPE auditledger_checkpoints_all_total gauge');
  lines.push(`auditledger_checkpoints_all_total ${totalCheckpoints}`);

  lines.push('# HELP auditledger_active_legal_holds_total Active immutable legal holds');
  lines.push('# TYPE auditledger_active_legal_holds_total gauge');
  lines.push(`auditledger_active_legal_holds_total ${holds.filter((h) => h.active).length}`);

  lines.push('# HELP auditledger_siem_streams_total Configured SIEM streaming channels');
  lines.push('# TYPE auditledger_siem_streams_total gauge');
  lines.push(`auditledger_siem_streams_total ${streams.length}`);

  const delivered = deliveries.filter((d) => d.status === 'delivered').length;
  const failed = deliveries.filter((d) => d.status !== 'delivered').length;
  lines.push('# HELP auditledger_siem_deliveries_total SIEM delivery counts by outcome');
  lines.push('# TYPE auditledger_siem_deliveries_total counter');
  lines.push(`auditledger_siem_deliveries_total{status="delivered"} ${delivered}`);
  lines.push(`auditledger_siem_deliveries_total{status="failed_or_blocked"} ${failed}`);

  return `${lines.join('\n')}\n`;
}

export function exportEventsCsv(events) {
  const header = [
    'seq',
    'event_id',
    'tenant_id',
    'occurred_at',
    'action',
    'category',
    'severity',
    'outcome',
    'actor_id',
    'actor_email',
    'actor_role',
    'target_type',
    'target_id',
    'target_name',
    'ip_address',
    'changes_count',
    'redacted_fields',
    'entry_hash'
  ];

  const rows = [header.join(',')];
  for (const ev of events) {
    rows.push([
      csvSafeCell(ev.seq),
      csvSafeCell(ev.id),
      csvSafeCell(ev.tenantId),
      csvSafeCell(ev.occurredAt),
      csvSafeCell(ev.action),
      csvSafeCell(ev.category),
      csvSafeCell(ev.severity),
      csvSafeCell(ev.outcome),
      csvSafeCell(ev.actor?.id || ''),
      csvSafeCell(ev.actor?.email || ''),
      csvSafeCell(ev.actor?.role || ''),
      csvSafeCell(ev.target?.type || ''),
      csvSafeCell(ev.target?.id || ''),
      csvSafeCell(ev.target?.name || ''),
      csvSafeCell(ev.context?.ip || ''),
      csvSafeCell(Array.isArray(ev.changes) ? ev.changes.length : 0),
      csvSafeCell((ev.redactedFields || []).join('; ')),
      csvSafeCell(ev.entryHash)
    ].join(','));
  }

  return `\uFEFF${rows.join('\r\n')}\r\n`;
}

export function exportEventsNdjson(events, { format = 'json' } = {}) {
  if (format === 'cef') {
    return `${events.map((ev) => formatCefLine(ev)).join('\n')}\n`;
  }
  return `${events.map((ev) => JSON.stringify(ev)).join('\n')}\n`;
}

export function exportSoc2ReportHtml(store, tenantId = null) {
  const tenants = tenantId
    ? [store.findTenantById(tenantId)].filter(Boolean)
    : store.listTenants();

  const generatedAt = new Date().toISOString();
  const rowsHtml = tenants.map((t) => {
    const events = store.listTenantEventsRaw(t.id);
    const check = verifyTenantChain(events, t.chainBasePrevHash || null);
    const checkpoints = store.listCheckpoints(t.id);
    const latestCp = checkpoints[0] || null;
    const holds = store.listLegalHolds({ tenantId: t.id }).filter((h) => h.active);
    const piiCount = events.reduce((acc, ev) => acc + (ev.redactedFields?.length || 0), 0);

    return `
      <tr>
        <td><strong>${escapeHtml(t.name)}</strong><br/><span class="mono muted">${escapeHtml(t.id)}</span></td>
        <td class="mono">${events.length}</td>
        <td><span class="badge ${check.valid ? 'ok' : 'bad'}">${check.valid ? 'VERIFIED' : 'TAMPERED'}</span></td>
        <td class="mono">${escapeHtml(String(t.retentionDays))}d (${holds.length} hold${holds.length === 1 ? '' : 's'})</td>
        <td class="mono">${piiCount} fields</td>
        <td class="mono small">${latestCp ? escapeHtml(latestCp.merkleRoot.slice(0, 24) + '...') : 'No checkpoint'}</td>
      </tr>`;
  }).join('');

  const recentEvents = store.queryEvents({ tenantId, limit: 25 }).events;
  const eventRowsHtml = recentEvents.map((ev) => `
    <tr>
      <td class="mono">#${escapeHtml(String(ev.seq))}</td>
      <td class="mono">${escapeHtml(ev.occurredAt)}</td>
      <td class="mono">${escapeHtml(ev.tenantId)}</td>
      <td><strong>${escapeHtml(ev.action)}</strong></td>
      <td>${escapeHtml(ev.actor?.email || ev.actor?.id || '-')}</td>
      <td class="mono">${escapeHtml(`${ev.target?.type || '-'}:${ev.target?.id || '-'}`)}</td>
      <td class="mono small">${escapeHtml(String(ev.entryHash || '').slice(0, 18))}...</td>
    </tr>`).join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>AuditLedger — SOC2 Type II / ISO 27001 Cryptographic Audit Evidence Report</title>
  <style>
    @page { size: A4; margin: 16mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 20px; }
    h1 { margin: 0 0 6px 0; font-size: 20px; }
    h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.06em; color: #334155; margin: 22px 0 8px 0; }
    .muted { color: #64748b; font-size: 12px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
    .small { font-size: 11px; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; }
    th, td { border: 1px solid #cbd5e1; padding: 7px 9px; text-align: left; vertical-align: top; font-size: 12px; }
    th { background: #f8fafc; font-weight: 600; color: #1e293b; }
    .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; }
    .badge.ok { background: #dcfce7; color: #166534; }
    .badge.bad { background: #fee2e2; color: #991b1b; }
    .footer { margin-top: 28px; border-top: 1px solid #e2e8f0; padding-top: 10px; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>AuditLedger — Tamper-Evident Audit Evidence Certificate</h1>
      <div class="muted">SOC2 CC6.1 / CC7.2 &amp; ISO 27001 A.12.4 Cryptographic Integrity Attestation</div>
    </div>
    <div style="text-align:right;">
      <div class="mono"><strong>Generated:</strong> ${escapeHtml(generatedAt)}</div>
      <div class="mono"><strong>Scope:</strong> ${escapeHtml(tenantId || 'All Tenants')}</div>
    </div>
  </div>

  <h2>1. Tenant Hash-Chain &amp; Merkle Root Verification Summary</h2>
  <table>
    <thead>
      <tr>
        <th>Tenant</th>
        <th>Events</th>
        <th>SHA-256 Chain</th>
        <th>Retention &amp; Legal Holds</th>
        <th>PII Scrubbed</th>
        <th>Latest Merkle Root</th>
      </tr>
    </thead>
    <tbody>
      ${rowsHtml || '<tr><td colspan="6">No tenants in scope.</td></tr>'}
    </tbody>
  </table>

  <h2>2. Recent Verified Audit Trail Sample (Newest 25 Events)</h2>
  <table>
    <thead>
      <tr>
        <th>Seq</th>
        <th>Timestamp (UTC)</th>
        <th>Tenant</th>
        <th>Action</th>
        <th>Actor</th>
        <th>Target</th>
        <th>Entry SHA-256</th>
      </tr>
    </thead>
    <tbody>
      ${eventRowsHtml || '<tr><td colspan="7">No events recorded.</td></tr>'}
    </tbody>
  </table>

  <div class="footer">
    <span>AuditLedger Enterprise v1.0 · SHA-256 Chain + RFC 6962 Domain-Separated Merkle Tree</span>
    <span>Self-Hosted Compliance Artifact</span>
  </div>
</body>
</html>`;
}

export function exportForensicBundle(store, tenantId = null) {
  const tenants = tenantId
    ? [store.findTenantById(tenantId)].filter(Boolean)
    : store.listTenants();

  const tenantBundles = tenants.map((t) => {
    const events = store.listTenantEventsRaw(t.id);
    const verification = verifyTenantChain(events, t.chainBasePrevHash || null);
    const checkpoints = store.listCheckpoints(t.id);
    const legalHolds = store.listLegalHolds({ tenantId: t.id });
    return {
      tenant: t,
      verification,
      checkpoints,
      legalHolds,
      events
    };
  });

  return {
    bundleVersion: '1.0',
    product: 'AuditLedger',
    generatedAt: new Date().toISOString(),
    scopeTenantId: tenantId || '*',
    tenants: tenantBundles
  };
}
