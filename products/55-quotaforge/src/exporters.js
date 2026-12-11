'use strict';

const { csvSafeCell, escapeHtml } = require('./security');
const { resolveTenantEntitlements } = require('./entitlement-engine');
const { computeQuotaRadar } = require('./radar-engine');

const UTF8_BOM = '\uFEFF';

function exportEntitlementsCsv(store) {
  const headers = [
    'Tenant ID',
    'Company',
    'Plan',
    'Status',
    'Feature Key',
    'Type',
    'Enabled',
    'Limit',
    'Used',
    'Remaining',
    'Utilization %',
    'Overage Mode',
    'Estimated Overage ($)',
    'Active Override',
  ];
  const rows = [headers.map(csvSafeCell).join(',')];

  for (const cust of store.state.customers) {
    const resolved = resolveTenantEntitlements(store, cust.tenantId);
    for (const ent of Object.values(resolved.entitlements)) {
      const limitStr = ent.type === 'boolean' ? 'N/A' : (ent.unlimited ? 'UNLIMITED' : String(ent.limit ?? 0));
      const remStr = ent.type === 'boolean' ? 'N/A' : (ent.unlimited ? 'UNLIMITED' : String(ent.remaining ?? 0));
      const ovStr = ent.appliedOverrides.length > 0
        ? ent.appliedOverrides.map((o) => o.contractRef).join('; ')
        : '';
      rows.push([
        cust.tenantId,
        cust.companyName,
        `${cust.planKey} v${cust.planVersion}`,
        cust.status,
        ent.featureKey,
        ent.type,
        ent.enabled ? 'TRUE' : 'FALSE',
        limitStr,
        String(ent.used),
        remStr,
        `${ent.utilizationPct}%`,
        ent.overageMode || 'N/A',
        (Number(ent.estimatedOverageCents || 0) / 100).toFixed(2),
        ovStr,
      ].map(csvSafeCell).join(','));
    }
  }

  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

function exportOverridesCsv(store) {
  const headers = [
    'Override ID',
    'Tenant ID',
    'Contract Ref',
    'Title',
    'Type',
    'Status',
    'Requested By',
    'Approved By',
    'Starts At',
    'Expires At',
    'Certificate ID',
    'Payload SHA-256',
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const ov of store.state.overrides) {
    rows.push([
      ov.id,
      ov.tenantId,
      ov.contractRef,
      ov.title,
      ov.overrideType,
      ov.status,
      ov.requestedBy,
      ov.approvedBy || '',
      ov.startsAt,
      ov.expiresAt,
      ov.certificateId || '',
      ov.overridePayloadSha256,
    ].map(csvSafeCell).join(','));
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

function exportEntitlementPackHtml(store) {
  const radar = computeQuotaRadar(store);
  const ws = store.state.workspace;
  const formatUsd = (cents) => `$${(Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

  const planRows = store.state.plans
    .slice()
    .sort((a, b) => a.tierRank - b.tierRank)
    .map((p) => `
      <tr>
        <td><strong>${escapeHtml(p.name)}</strong> (<code>${escapeHtml(p.key)}</code> v${escapeHtml(p.version)})</td>
        <td>${escapeHtml(p.extendsPlanKey || '—')}</td>
        <td>${escapeHtml(formatUsd(p.monthlyPriceCents))}/mo</td>
        <td>${escapeHtml(formatUsd(p.annualPriceCents))}/yr</td>
        <td><code>${escapeHtml((p.matrixVersionSha256 || '').slice(0, 16))}</code></td>
      </tr>
    `).join('');

  const customerRows = store.state.customers.map((c) => {
    const res = resolveTenantEntitlements(store, c.tenantId);
    const overList = Object.values(res.entitlements).filter((e) => e.used > (e.limit ?? Infinity)).length;
    return `
      <tr>
        <td><strong>${escapeHtml(c.companyName)}</strong> (<code>${escapeHtml(c.tenantId)}</code>)</td>
        <td>${escapeHtml(c.planKey)} v${escapeHtml(c.planVersion)}</td>
        <td>${escapeHtml(c.status)}</td>
        <td>${escapeHtml(formatUsd(c.mrrCents))}</td>
        <td>${escapeHtml(res.activeOverrideCount)}</td>
        <td>${escapeHtml(overList)}</td>
      </tr>
    `;
  }).join('');

  const overrideRows = store.state.overrides.map((ov) => `
    <tr>
      <td><code>${escapeHtml(ov.contractRef)}</code></td>
      <td>${escapeHtml(ov.tenantId)}</td>
      <td>${escapeHtml(ov.title)}</td>
      <td>${escapeHtml(ov.status)}</td>
      <td>${escapeHtml(ov.requestedBy)}</td>
      <td>${escapeHtml(ov.approvedBy || 'Pending')}</td>
      <td>${escapeHtml(ov.expiresAt.slice(0, 10))}</td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>QuotaForge Entitlement Governance Pack — ${escapeHtml(ws.organizationName)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }
    h1, h2 { color: #0f172a; margin-bottom: 8px; }
    .meta { color: #475569; font-size: 13px; margin-bottom: 24px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
    .kpi-label { font-size: 11px; text-transform: uppercase; color: #64748b; }
    .kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 24px; font-size: 13px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }
    th { background: #f1f5f9; font-weight: 600; }
    code { background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12px; }
    @media print { body { margin: 12mm; } }
  </style>
</head>
<body>
  <h1>Entitlement &amp; Commercial Plan Governance Pack</h1>
  <div class="meta">
    Organization: <strong>${escapeHtml(ws.organizationName)}</strong> &middot;
    Workspace: <strong>${escapeHtml(ws.name)}</strong> &middot;
    Generated: <strong>${escapeHtml(radar.evaluatedAt)}</strong> &middot;
    Posture Score: <strong>${escapeHtml(radar.postureScore)}/100</strong>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Active Customers</div><div class="kpi-val">${escapeHtml(radar.summary.totalCustomers)}</div></div>
    <div class="kpi"><div class="kpi-label">Tracked MRR</div><div class="kpi-val">${escapeHtml(formatUsd(radar.summary.totalMrrCents))}</div></div>
    <div class="kpi"><div class="kpi-label">Expansion Signals</div><div class="kpi-val">${escapeHtml(radar.summary.expansionSignalsCount)}</div></div>
    <div class="kpi"><div class="kpi-label">Active Overrides</div><div class="kpi-val">${escapeHtml(radar.summary.activeOverrides)}</div></div>
  </div>

  <h2>1. Versioned SaaS Plan Matrix</h2>
  <table>
    <thead><tr><th>Plan</th><th>Inherits From</th><th>Monthly</th><th>Annual</th><th>Matrix SHA-256</th></tr></thead>
    <tbody>${planRows || '<tr><td colspan="5">No plans configured</td></tr>'}</tbody>
  </table>

  <h2>2. Customer Subscriptions &amp; Entitlement Posture</h2>
  <table>
    <thead><tr><th>Customer</th><th>Plan</th><th>Status</th><th>MRR</th><th>Active Overrides</th><th>Over-Limit Meters</th></tr></thead>
    <tbody>${customerRows || '<tr><td colspan="6">No customers registered</td></tr>'}</tbody>
  </table>

  <h2>3. Enterprise Custom-Contract Override Ledger</h2>
  <table>
    <thead><tr><th>Contract Ref</th><th>Tenant</th><th>Title</th><th>Status</th><th>Requested By</th><th>Approved By</th><th>Expires</th></tr></thead>
    <tbody>${overrideRows || '<tr><td colspan="7">No overrides recorded</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

function formatPrometheusMetrics(store) {
  const radar = computeQuotaRadar(store);
  const c = store.state.metricsCounters || {};
  const lines = [
    '# HELP quotaforge_posture_score Workspace entitlement governance posture score (0-100)',
    '# TYPE quotaforge_posture_score gauge',
    `quotaforge_posture_score ${radar.postureScore}`,
    '# HELP quotaforge_customers_total Total registered B2B SaaS customer tenants',
    '# TYPE quotaforge_customers_total gauge',
    `quotaforge_customers_total ${radar.summary.totalCustomers}`,
    '# HELP quotaforge_active_seats_total Total active named seats allocated across all tenants',
    '# TYPE quotaforge_active_seats_total gauge',
    `quotaforge_active_seats_total ${radar.summary.totalActiveSeats}`,
    '# HELP quotaforge_active_overrides Total approved non-expired enterprise overrides',
    '# TYPE quotaforge_active_overrides gauge',
    `quotaforge_active_overrides ${radar.summary.activeOverrides}`,
    '# HELP quotaforge_pending_overrides Pending dual-control custom-contract overrides',
    '# TYPE quotaforge_pending_overrides gauge',
    `quotaforge_pending_overrides ${radar.summary.pendingOverrides}`,
    '# HELP quotaforge_expansion_signals Hot PLG expansion signals (>=80% utilization)',
    '# TYPE quotaforge_expansion_signals gauge',
    `quotaforge_expansion_signals ${radar.summary.expansionSignalsCount}`,
    '# HELP quotaforge_mrr_cents Tracked active MRR in integer cents',
    '# TYPE quotaforge_mrr_cents gauge',
    `quotaforge_mrr_cents ${radar.summary.totalMrrCents}`,
    '# HELP quotaforge_overage_revenue_cents Estimated accrued overage revenue in integer cents',
    '# TYPE quotaforge_overage_revenue_cents gauge',
    `quotaforge_overage_revenue_cents ${radar.summary.totalEstimatedOverageCents}`,
    '# HELP quotaforge_checks_total Total entitlement check evaluations',
    '# TYPE quotaforge_checks_total counter',
    `quotaforge_checks_total ${Number(c.checksTotal || 0)}`,
    '# HELP quotaforge_consumes_total Total metered usage consumptions',
    '# TYPE quotaforge_consumes_total counter',
    `quotaforge_consumes_total ${Number(c.consumesTotal || 0)}`,
    '# HELP quotaforge_hard_blocks_total Total hard quota/feature blocks enforced',
    '# TYPE quotaforge_hard_blocks_total counter',
    `quotaforge_hard_blocks_total ${Number(c.hardBlocksTotal || 0)}`,
    '# HELP quotaforge_global_freeze Whether workspace entitlement freeze is active (1=frozen, 0=normal)',
    '# TYPE quotaforge_global_freeze gauge',
    `quotaforge_global_freeze ${radar.globalEntitlementFreeze ? 1 : 0}`,
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  exportEntitlementsCsv,
  exportOverridesCsv,
  exportEntitlementPackHtml,
  formatPrometheusMetrics,
};
