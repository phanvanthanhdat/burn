import { escapeHtml, sanitizeCsvCell } from './security.js';

const UTF8_BOM = '\uFEFF';

export function exportLedgerCsv(entries) {
  const headers = [
    'Seq',
    'Entry ID',
    'Timestamp (UTC)',
    'Tenant ID',
    'Type',
    'Amount (Credits)',
    'Debit Account',
    'Credit Account',
    'Reference',
    'Idempotency Key',
    'Description',
    'SHA-256 Hash'
  ];

  const rows = [headers.map(sanitizeCsvCell).join(',')];
  for (const e of entries) {
    const debitAcct = (e.postings || []).find((p) => p.side === 'debit')?.account || '';
    const creditAcct = (e.postings || []).find((p) => p.side === 'credit')?.account || '';
    rows.push(
      [
        e.seq,
        e.id,
        e.createdAt,
        e.tenantId,
        e.type,
        e.amountCredits,
        debitAcct,
        creditAcct,
        e.reference || '',
        e.idempotencyKey || '',
        e.description || '',
        e.hash
      ]
        .map(sanitizeCsvCell)
        .join(',')
    );
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

export function exportUsageCsv(events) {
  const headers = [
    'Event ID',
    'Timestamp (UTC)',
    'Month',
    'Tenant ID',
    'Metric',
    'Quantity',
    'Rated Credits',
    'Ledger Entry ID',
    'Idempotency Key'
  ];
  const rows = [headers.map(sanitizeCsvCell).join(',')];
  for (const ev of events) {
    rows.push(
      [
        ev.id,
        ev.timestamp,
        ev.monthBucket,
        ev.tenantId,
        ev.metric,
        ev.quantity,
        ev.credits,
        ev.ledgerEntryId || '',
        ev.idempotencyKey || ''
      ]
        .map(sanitizeCsvCell)
        .join(',')
    );
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

export function exportStatementHtml({ tenant, plan, wallet, usage, ledgerEntries, verification, brandingName = 'RateShield' }) {
  const generatedAt = new Date().toISOString();
  const metricRows = (usage.byMetric || [])
    .map(
      (m) => `<tr>
        <td><code>${escapeHtml(m.metric)}</code></td>
        <td class="num">${escapeHtml(m.eventCount.toLocaleString('en-US'))}</td>
        <td class="num">${escapeHtml(m.quantity.toLocaleString('en-US'))}</td>
        <td class="num"><strong>${escapeHtml(m.credits.toFixed(4))}</strong></td>
      </tr>`
    )
    .join('');

  const entryRows = (ledgerEntries || [])
    .slice(0, 40)
    .map(
      (e) => `<tr>
        <td>#${escapeHtml(e.seq)}</td>
        <td>${escapeHtml(e.createdAt.replace('T', ' ').slice(0, 19))}</td>
        <td><span class="tag">${escapeHtml(e.type)}</span></td>
        <td class="num">${escapeHtml(Number(e.amountCredits).toFixed(4))}</td>
        <td>${escapeHtml(e.description)}</td>
        <td><code class="hash">${escapeHtml((e.hash || '').slice(0, 14))}…</code></td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(brandingName)} — Usage & Credit Statement (${escapeHtml(tenant.name)})</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 28px; background: #fff; font-size: 13px; line-height: 1.45; }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 20px; }
  .brand { font-size: 20px; font-weight: 800; letter-spacing: -0.02em; }
  .sub { color: #475569; font-size: 12px; margin-top: 4px; }
  .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; background: ${verification.valid ? '#dcfce7; color: #166534;' : '#fee2e2; color: #991b1b;'} }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 22px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: #64748b; }
  .kpi-val { font-size: 19px; font-weight: 800; margin-top: 4px; color: #0f172a; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; color: #334155; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin-top: 22px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 7px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #475569; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .tag { display: inline-block; background: #e2e8f0; padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: 600; }
  .hash { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: #475569; }
  .proof { margin-top: 24px; padding: 12px; background: #f8fafc; border: 1px dashed #94a3b8; border-radius: 6px; font-size: 11px; color: #334155; }
  @media print { .no-print { display: none; } body { padding: 0; } }
</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="brand">${escapeHtml(brandingName)} — Usage &amp; Credit Statement</div>
      <div class="sub">Tenant: <strong>${escapeHtml(tenant.name)}</strong> (<code>${escapeHtml(tenant.id)}</code>) &middot; Plan: <strong>${escapeHtml(plan?.name || 'Custom')}</strong></div>
      <div class="sub">Generated: ${escapeHtml(generatedAt)}</div>
    </div>
    <div style="text-align:right">
      <div class="badge">${verification.valid ? 'DOUBLE-ENTRY LEDGER VERIFIED' : 'LEDGER VERIFICATION ALERT'}</div>
      <div class="sub" style="margin-top:6px"><button class="no-print" onclick="window.print()" style="padding:5px 10px;cursor:pointer;">Print / Save A4 PDF</button></div>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Available Balance</div>
      <div class="kpi-val">${escapeHtml(wallet.availableCredits.toFixed(2))} cr</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Reserved (In-Flight)</div>
      <div class="kpi-val">${escapeHtml(wallet.reservedCredits.toFixed(2))} cr</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Lifetime Granted</div>
      <div class="kpi-val">${escapeHtml(wallet.lifetimeGrantedCredits.toFixed(2))} cr</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Lifetime Consumed</div>
      <div class="kpi-val">${escapeHtml(wallet.lifetimeConsumedCredits.toFixed(2))} cr</div>
    </div>
  </div>

  <h2>Metered Usage Breakdown</h2>
  <table>
    <thead><tr><th>Metric</th><th class="num">Events</th><th class="num">Total Quantity</th><th class="num">Credits Charged</th></tr></thead>
    <tbody>${metricRows || '<tr><td colspan="4" style="color:#64748b">No metered usage events recorded yet.</td></tr>'}</tbody>
  </table>

  <h2>Double-Entry Credit Ledger (Latest Entries)</h2>
  <table>
    <thead><tr><th>Seq</th><th>Timestamp (UTC)</th><th>Type</th><th class="num">Credits</th><th>Description</th><th>SHA-256 Proof</th></tr></thead>
    <tbody>${entryRows || '<tr><td colspan="6" style="color:#64748b">No ledger entries recorded.</td></tr>'}</tbody>
  </table>

  <div class="proof">
    <strong>Cryptographic Reconciliation Proof:</strong>
    Ledger Head Hash: <code class="hash">${escapeHtml(verification.headHash)}</code> &middot;
    Entries Verified: <strong>${escapeHtml(verification.entryCount)}</strong> &middot;
    Global Trial Balance Net Drift: <strong>${escapeHtml(verification.trialBalanceNetMicro)} micro-credits</strong> &middot;
    Overage Policy: <strong>${escapeHtml(wallet.overagePolicy)}</strong>
  </div>
</body>
</html>`;
}

export function exportPrometheusMetrics(store) {
  const stats = store.getOverviewStats();
  const lines = [
    '# HELP rateshield_checks_total Total rate-limit policy evaluations',
    '# TYPE rateshield_checks_total counter',
    `rateshield_checks_total{decision="allowed"} ${stats.decisions.allowed}`,
    `rateshield_checks_total{decision="blocked"} ${stats.decisions.blocked}`,
    '# HELP rateshield_tenants_total Total registered tenants',
    '# TYPE rateshield_tenants_total gauge',
    `rateshield_tenants_total ${stats.counts.tenants}`,
    '# HELP rateshield_policies_total Active rate-limit policies',
    '# TYPE rateshield_policies_total gauge',
    `rateshield_policies_total ${stats.counts.policies}`,
    '# HELP rateshield_credits_available_total Total prepaid credits available across all wallets',
    '# TYPE rateshield_credits_available_total gauge',
    `rateshield_credits_available_total ${stats.credits.totalAvailable}`,
    '# HELP rateshield_credits_reserved_total Total credits currently held in active reservations',
    '# TYPE rateshield_credits_reserved_total gauge',
    `rateshield_credits_reserved_total ${stats.credits.totalReserved}`,
    '# HELP rateshield_credits_consumed_total Lifetime credits consumed across all tenants',
    '# TYPE rateshield_credits_consumed_total counter',
    `rateshield_credits_consumed_total ${stats.credits.totalConsumed}`,
    '# HELP rateshield_metering_events_total Total usage metering events ingested',
    '# TYPE rateshield_metering_events_total counter',
    `rateshield_metering_events_total ${stats.counts.usageEvents}`,
    '# HELP rateshield_ledger_entries_total Total double-entry ledger records',
    '# TYPE rateshield_ledger_entries_total counter',
    `rateshield_ledger_entries_total ${stats.counts.ledgerEntries}`,
    '# HELP rateshield_webhooks_delivered_total Outbound webhook deliveries by status',
    '# TYPE rateshield_webhooks_delivered_total counter',
    `rateshield_webhooks_delivered_total{status="delivered"} ${stats.webhooks.delivered}`,
    `rateshield_webhooks_delivered_total{status="failed"} ${stats.webhooks.failed}`,
    `rateshield_webhooks_delivered_total{status="blocked_ssrf"} ${stats.webhooks.blockedSsrf}`
  ];

  for (const m of stats.usageByMetric || []) {
    const safeMetric = String(m.metric).replace(/[^a-zA-Z0-9_]/g, '_');
    lines.push(`rateshield_metric_credits_total{metric="${safeMetric}"} ${m.credits}`);
  }

  return lines.join('\n') + '\n';
}

export function exportForensicBundle(store) {
  const ledgerVerification = store.walletEngine.verifyIntegrity();
  const auditVerification = store.verifyAuditChain();
  return {
    bundleVersion: '1.0',
    product: 'RateShield',
    exportedAt: new Date().toISOString(),
    overview: store.getOverviewStats(),
    integrity: {
      ledger: ledgerVerification,
      auditTrail: auditVerification
    },
    plans: store.listPlans(),
    tenants: store.listTenants(),
    policies: store.listPolicies(),
    pricingRules: store.meteringEngine.listPricingRules(),
    wallets: store.listTenants().map((t) => store.walletEngine.getWalletSummary(t.id)),
    ledgerEntries: store.walletEngine.entries,
    usageSummary: store.meteringEngine.aggregateUsage(),
    auditLog: store.auditLog
  };
}
