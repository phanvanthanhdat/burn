'use strict';

const {
  escapeHtml,
  csvSafeCell,
  formatCents,
  formatMinutes,
  minutesToHours,
  verifyAuditChain
} = require('./security');
const { computePeriodBurn, getActivePeriod } = require('./retainer-engine');
const { computeBurnForecast, computePortfolioAnalytics } = require('./forecast-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  const body = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
  return Buffer.concat([UTF8_BOM, body]);
}

function exportTimeEntriesCsv(state, options = {}) {
  const includeInternal = Boolean(options.includeInternal);
  const retainerId = options.retainerId || null;
  const periodId = options.periodId || null;
  const retainerMap = new Map((state.retainers || []).map((r) => [r.id, r]));

  const entries = (state.timeEntries || []).filter((e) => {
    if (retainerId && e.retainerId !== retainerId) return false;
    if (periodId && e.periodId !== periodId) return false;
    if (!includeInternal && (!e.billable || e.status === 'voided')) return false;
    return true;
  });

  const headers = includeInternal
    ? [
        'Entry ID', 'Client', 'Retainer', 'Period ID', 'Work Date', 'Member', 'Role',
        'Category', 'Billable', 'Duration (min)', 'Duration (hrs)', 'Status',
        'Description', 'Internal Cost (cents)', 'Standard Value (cents)', 'Internal Note'
      ]
    : [
        'Entry ID', 'Client', 'Retainer', 'Period ID', 'Work Date', 'Member', 'Role',
        'Category', 'Billable', 'Duration (min)', 'Duration (hrs)', 'Status', 'Description'
      ];

  const rows = entries.map((e) => {
    const r = retainerMap.get(e.retainerId);
    const base = [
      e.id,
      r ? r.clientName : '',
      r ? r.name : '',
      e.periodId,
      e.workDate,
      e.memberName,
      e.roleName,
      e.taskCategory,
      e.billable ? 'YES' : 'NO',
      e.durationMinutes,
      minutesToHours(e.durationMinutes),
      e.status,
      e.description
    ];
    if (includeInternal) {
      base.push(e.internalCostCents, e.standardValueCents, e.internalNote || '');
    }
    return base;
  });

  return toBomCsvBuffer(headers, rows);
}

function exportRetainersProfitabilityCsv(state, nowMs = Date.now()) {
  const analytics = computePortfolioAnalytics(state, nowMs);
  const headers = [
    'Retainer ID', 'Client', 'Retainer', 'Status', 'Period', 'Currency',
    'Included (min)', 'Billable (min)', 'Non-Billable (min)', 'Burn %', 'Pacing',
    'Monthly Fee (cents)', 'Overage Revenue (cents)', 'Total Revenue (cents)',
    'Internal Cost (cents)', 'Gross Profit (cents)', 'Gross Margin %', 'Effective Hourly Rate (cents)'
  ];
  const rows = analytics.byClient.map((c) => [
    c.retainerId,
    c.clientName,
    c.retainerName,
    c.status,
    c.periodLabel,
    c.currency,
    c.includedCapacityMinutes,
    c.billableMinutes,
    c.nonBillableMinutes,
    c.burnPctOfIncluded,
    c.pacingStatus,
    c.monthlyFeeCents,
    c.overageRevenueCents,
    c.totalRevenueCents,
    c.internalCostCents,
    c.grossProfitCents,
    c.grossMarginPct,
    c.effectiveHourlyRateCents
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportOveragesCsv(state, includeInternal = false) {
  const retainerMap = new Map((state.retainers || []).map((r) => [r.id, r]));
  const headers = includeInternal
    ? [
        'Overage ID', 'Client', 'Retainer', 'Period', 'Status', 'Requested (min)', 'Requested (hrs)',
        'Rate/hr (cents)', 'Estimated Total (cents)', 'Currency', 'Reason',
        'Decided By', 'PO Number', 'Certificate ID', 'Created At', 'Decided At', 'Internal Note'
      ]
    : [
        'Overage ID', 'Client', 'Retainer', 'Period', 'Status', 'Requested (min)', 'Requested (hrs)',
        'Rate/hr (cents)', 'Estimated Total (cents)', 'Currency', 'Reason',
        'Decided By', 'PO Number', 'Certificate ID', 'Created At', 'Decided At'
      ];

  const rows = (state.overageRequests || []).map((o) => {
    const r = retainerMap.get(o.retainerId);
    const base = [
      o.id,
      r ? r.clientName : '',
      r ? r.name : '',
      o.periodLabel,
      o.status,
      o.requestedMinutes,
      minutesToHours(o.requestedMinutes),
      o.rateCentsPerHour,
      o.estimatedTotalCents,
      o.currency,
      o.reason,
      o.decidedByName || '',
      o.poNumber || '',
      o.approvalCertificate?.claims?.certificateId || '',
      o.createdAt,
      o.decidedAt || ''
    ];
    if (includeInternal) base.push(o.internalNote || '');
    return base;
  });

  return toBomCsvBuffer(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'ID', 'Timestamp', 'Actor', 'Action', 'Resource Type', 'Resource ID', 'Prev Hash', 'Hash'];
  const rows = (state.auditLog || []).map((a) => [
    a.seq, a.id, a.ts, a.actor, a.action, a.resourceType, a.resourceId || '', a.prevHash, a.hash
  ]);
  return toBomCsvBuffer(headers, rows);
}

function renderClientStatementHtml(state, retainer, period, nowMs = Date.now()) {
  const burn = computePeriodBurn(state, retainer, period);
  const forecast = computeBurnForecast(retainer, period, burn, nowMs);
  const entries = (state.timeEntries || []).filter(
    (e) => e.periodId === period.id && e.status !== 'voided' && e.billable
  );
  const overages = (state.overageRequests || []).filter((o) => o.periodId === period.id);

  const entryRows = entries
    .map(
      (e) => `<tr>
        <td>${escapeHtml(e.workDate)}</td>
        <td>${escapeHtml(e.memberName)} <span class="muted">(${escapeHtml(e.roleName)})</span></td>
        <td><span class="tag">${escapeHtml(e.taskCategory)}</span></td>
        <td>${escapeHtml(e.description)}</td>
        <td class="num">${escapeHtml(formatMinutes(e.durationMinutes))}</td>
      </tr>`
    )
    .join('');

  const overageRows = overages
    .map(
      (o) => `<tr>
        <td>${escapeHtml(o.id)}</td>
        <td>${escapeHtml(o.reason)}</td>
        <td>${escapeHtml(o.status.toUpperCase())}</td>
        <td class="num">${escapeHtml(formatMinutes(o.requestedMinutes))}</td>
        <td class="num">${escapeHtml(formatCents(o.estimatedTotalCents, o.currency))}</td>
        <td>${escapeHtml(o.decidedByName || '—')}${o.poNumber ? ` (PO: ${escapeHtml(o.poNumber)})` : ''}</td>
      </tr>`
    )
    .join('');

  const certHtml = period.statementCertificate
    ? `<div class="cert-box">
        <strong>Cryptographic Ed25519 Statement Seal (RFMSC1)</strong><br/>
        Key ID: <code>${escapeHtml(period.statementCertificate.kid)}</code> &bull;
        SHA-256 Digest: <code>${escapeHtml(period.statementCertificate.contentHash)}</code><br/>
        <span class="muted">Verify offline using <code>/.well-known/retainerforge-keys.json</code></span>
      </div>`
    : `<div class="cert-box">
        <strong>Live Open Period Statement</strong> &bull;
        Pacing: <strong>${escapeHtml(forecast.pacingStatus.toUpperCase())}</strong> &bull;
        Burn: <strong>${escapeHtml(String(burn.burnPctOfIncluded))}%</strong>
      </div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Retainer Statement — ${escapeHtml(retainer.clientName)} (${escapeHtml(period.label)})</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 20px; }
  .brand { font-size: 20px; font-weight: 800; letter-spacing: -0.02em; }
  .muted { color: #64748b; font-size: 12px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 600; }
  .kpi .val { font-size: 20px; font-weight: 700; margin-top: 4px; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; color: #334155; margin: 22px 0 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 8px 6px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 700; color: #334155; }
  .num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .tag { display: inline-block; padding: 2px 6px; border-radius: 4px; background: #e0f2fe; color: #0369a1; font-size: 11px; font-weight: 600; }
  .cert-box { margin-top: 20px; padding: 12px 14px; border: 1px solid #cbd5e1; border-left: 4px solid #0284c7; border-radius: 6px; background: #f8fafc; font-size: 12px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="brand">${escapeHtml(state.workspace.name)}</div>
      <div class="muted">Client Retainer Hours &amp; Billing Statement (Zero-Leakage Client Copy)</div>
    </div>
    <div style="text-align:right">
      <div><strong>${escapeHtml(retainer.clientName)}</strong></div>
      <div class="muted">${escapeHtml(retainer.name)}</div>
      <div class="muted">Period ${escapeHtml(period.label)} (${escapeHtml(period.status.toUpperCase())})</div>
    </div>
  </div>

  <div class="grid">
    <div class="kpi"><div class="lbl">Base + Rollover In</div><div class="val">${escapeHtml(formatMinutes(burn.includedCapacityMinutes))}</div><div class="muted">Base ${escapeHtml(formatMinutes(burn.baseMinutes))} + Rollover ${escapeHtml(formatMinutes(burn.rolloverInMinutes))}</div></div>
    <div class="kpi"><div class="lbl">Billable Burned</div><div class="val">${escapeHtml(formatMinutes(burn.billableMinutes))}</div><div class="muted">${escapeHtml(String(burn.burnPctOfIncluded))}% of included capacity</div></div>
    <div class="kpi"><div class="lbl">Approved Overage</div><div class="val">${escapeHtml(formatMinutes(burn.approvedOverageMinutes))}</div><div class="muted">Consumed: ${escapeHtml(formatMinutes(burn.overageConsumedMinutes))}</div></div>
    <div class="kpi"><div class="lbl">Period Total</div><div class="val">${escapeHtml(formatCents(burn.totalRevenueCents, retainer.currency))}</div><div class="muted">Retainer ${escapeHtml(formatCents(burn.monthlyFeeCents, retainer.currency))} + Overage ${escapeHtml(formatCents(burn.overageRevenueCents, retainer.currency))}</div></div>
  </div>

  <h2>Itemized Billable Work Ledger (${entries.length} entries)</h2>
  <table>
    <thead><tr><th>Date</th><th>Team Member</th><th>Category</th><th>Work Summary</th><th class="num">Duration</th></tr></thead>
    <tbody>${entryRows || '<tr><td colspan="5" class="muted">No billable entries logged in this period.</td></tr>'}</tbody>
  </table>

  <h2>Overage Pre-Approvals (${overages.length})</h2>
  <table>
    <thead><tr><th>ID</th><th>Scope / Reason</th><th>Status</th><th class="num">Hours</th><th class="num">Amount</th><th>Approval</th></tr></thead>
    <tbody>${overageRows || '<tr><td colspan="6" class="muted">No overage pre-approval requests in this period.</td></tr>'}</tbody>
  </table>

  ${certHtml}
</body>
</html>`;
}

function renderExecutiveReportHtml(state, nowMs = Date.now()) {
  const analytics = computePortfolioAnalytics(state, nowMs);
  const s = analytics.summary;
  const auditCheck = verifyAuditChain(state.auditLog);

  const clientRows = analytics.byClient
    .map(
      (c) => `<tr>
        <td><strong>${escapeHtml(c.clientName)}</strong><br/><span class="muted">${escapeHtml(c.retainerName)}</span></td>
        <td>${escapeHtml(c.periodLabel)}</td>
        <td class="num">${escapeHtml(formatMinutes(c.billableMinutes))} / ${escapeHtml(formatMinutes(c.includedCapacityMinutes))} (${escapeHtml(String(c.burnPctOfIncluded))}%)</td>
        <td>${escapeHtml(c.pacingStatus.toUpperCase())}</td>
        <td class="num">${escapeHtml(formatCents(c.totalRevenueCents, c.currency))}</td>
        <td class="num">${escapeHtml(formatCents(c.internalCostCents, c.currency))}</td>
        <td class="num">${escapeHtml(formatCents(c.grossProfitCents, c.currency))} (${escapeHtml(String(c.grossMarginPct))}%)</td>
        <td class="num">${escapeHtml(formatCents(c.effectiveHourlyRateCents, c.currency))}/hr</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Executive Retainer Profitability Report — ${escapeHtml(state.workspace.name)}</title>
<style>
  @page { size: A4 landscape; margin: 14mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; }
  .header { display: flex; justify-content: space-between; border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; }
  .brand { font-size: 20px; font-weight: 800; }
  .muted { color: #64748b; font-size: 12px; }
  .grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 18px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 600; }
  .kpi .val { font-size: 18px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 8px 6px; text-align: left; }
  th { background: #f1f5f9; font-weight: 700; }
  .num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .footer { margin-top: 18px; font-size: 11px; color: #475569; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="brand">${escapeHtml(state.workspace.name)} — Executive Retainer P&amp;L</div>
      <div class="muted">CONFIDENTIAL INTERNAL AGENCY REPORT &bull; Generated ${escapeHtml(analytics.asOf)}</div>
    </div>
    <div class="muted" style="text-align:right">
      Audit Chain: <strong>${auditCheck.valid ? 'VERIFIED' : 'TAMPERED'}</strong> (${auditCheck.checked} entries)<br/>
      Team Jain Fairness: <strong>${escapeHtml(String(s.teamFairnessIndex))}</strong>
    </div>
  </div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Active Retainer MRR</div><div class="val">${escapeHtml(formatCents(s.totalMrrCents))}</div></div>
    <div class="kpi"><div class="lbl">Overage Revenue</div><div class="val">${escapeHtml(formatCents(s.totalOverageRevenueCents))}</div></div>
    <div class="kpi"><div class="lbl">Internal Delivery Cost</div><div class="val">${escapeHtml(formatCents(s.totalInternalCostCents))}</div></div>
    <div class="kpi"><div class="lbl">Blended Gross Margin</div><div class="val">${escapeHtml(String(s.blendedGrossMarginPct))}%</div></div>
    <div class="kpi"><div class="lbl">Blended EHR</div><div class="val">${escapeHtml(formatCents(s.blendedEffectiveHourlyRateCents))}/hr</div></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Client / Retainer</th><th>Period</th><th class="num">Burn</th><th>Pacing</th>
        <th class="num">Revenue</th><th class="num">Internal Cost</th><th class="num">Gross Profit</th><th class="num">EHR</th>
      </tr>
    </thead>
    <tbody>${clientRows}</tbody>
  </table>
  <div class="footer">RetainerForge Self-Hosted Agency Retainer Ledger &bull; Exact Integer-Minute &amp; Integer-Cent Accounting</div>
</body>
</html>`;
}

function renderPrometheusMetrics(state, nowMs = Date.now()) {
  const analytics = computePortfolioAnalytics(state, nowMs);
  const s = analytics.summary;
  const activeTimers = (state.activeTimers || []).length;
  const auditCount = (state.auditLog || []).length;
  const webhooksDelivered = (state.webhookDeliveries || []).filter((d) => d.status === 'delivered').length;
  const webhooksFailed = (state.webhookDeliveries || []).filter((d) => d.status !== 'delivered').length;

  const lines = [
    '# HELP retainerforge_retainers_active Active retainer contracts',
    '# TYPE retainerforge_retainers_active gauge',
    `retainerforge_retainers_active ${s.activeRetainerCount}`,
    '# HELP retainerforge_mrr_cents Active monthly retainer recurring revenue in cents',
    '# TYPE retainerforge_mrr_cents gauge',
    `retainerforge_mrr_cents ${s.totalMrrCents}`,
    '# HELP retainerforge_overage_revenue_cents Current-period billable overage revenue in cents',
    '# TYPE retainerforge_overage_revenue_cents gauge',
    `retainerforge_overage_revenue_cents ${s.totalOverageRevenueCents}`,
    '# HELP retainerforge_blended_gross_margin_pct Blended agency gross margin percentage',
    '# TYPE retainerforge_blended_gross_margin_pct gauge',
    `retainerforge_blended_gross_margin_pct ${s.blendedGrossMarginPct}`,
    '# HELP retainerforge_billable_minutes_current Current-period billable minutes logged',
    '# TYPE retainerforge_billable_minutes_current gauge',
    `retainerforge_billable_minutes_current ${s.totalBillableMinutes}`,
    '# HELP retainerforge_hot_burn_retainers Retainers burning above pace or >= 90%',
    '# TYPE retainerforge_hot_burn_retainers gauge',
    `retainerforge_hot_burn_retainers ${s.hotBurnCount}`,
    '# HELP retainerforge_exhausted_retainers Retainers at or above 100% included hours',
    '# TYPE retainerforge_exhausted_retainers gauge',
    `retainerforge_exhausted_retainers ${s.exhaustedCount}`,
    '# HELP retainerforge_overages_pending Pending client overage pre-approval requests',
    '# TYPE retainerforge_overages_pending gauge',
    `retainerforge_overages_pending ${s.pendingOverageCount}`,
    '# HELP retainerforge_overages_approved Approved client overage pre-approval requests',
    '# TYPE retainerforge_overages_approved counter',
    `retainerforge_overages_approved ${s.approvedOverageCount}`,
    '# HELP retainerforge_active_timers Currently running live timers',
    '# TYPE retainerforge_active_timers gauge',
    `retainerforge_active_timers ${activeTimers}`,
    '# HELP retainerforge_team_fairness_index Jain fairness index across team workload',
    '# TYPE retainerforge_team_fairness_index gauge',
    `retainerforge_team_fairness_index ${s.teamFairnessIndex}`,
    '# HELP retainerforge_webhooks_delivered_total Successful webhook deliveries',
    '# TYPE retainerforge_webhooks_delivered_total counter',
    `retainerforge_webhooks_delivered_total ${webhooksDelivered}`,
    '# HELP retainerforge_webhooks_failed_total Failed or blocked webhook deliveries',
    '# TYPE retainerforge_webhooks_failed_total counter',
    `retainerforge_webhooks_failed_total ${webhooksFailed}`,
    '# HELP retainerforge_audit_entries_total Entries in tamper-evident SHA-256 audit chain',
    '# TYPE retainerforge_audit_entries_total counter',
    `retainerforge_audit_entries_total ${auditCount}`
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state, nowMs = Date.now()) {
  const auditVerification = verifyAuditChain(state.auditLog);
  const analytics = computePortfolioAnalytics(state, nowMs);
  return {
    schema: 'retainerforge.forensic-bundle.v1',
    exportedAt: new Date(nowMs).toISOString(),
    workspace: {
      id: state.workspace.id,
      name: state.workspace.name,
      slug: state.workspace.slug
    },
    auditVerification,
    jwks: {
      keys: (state.signingKeys || []).map((k) => k.publicJwk)
    },
    portfolioSummary: analytics.summary,
    retainers: (state.retainers || []).map((r) => {
      const { pinHash, ...safe } = r;
      return safe;
    }),
    periods: state.periods || [],
    timeEntries: state.timeEntries || [],
    overageRequests: (state.overageRequests || []).map((o) => {
      const { approvalToken, ...safe } = o;
      return safe;
    }),
    auditLog: state.auditLog || []
  };
}

module.exports = {
  UTF8_BOM,
  exportTimeEntriesCsv,
  exportRetainersProfitabilityCsv,
  exportOveragesCsv,
  exportAuditCsv,
  renderClientStatementHtml,
  renderExecutiveReportHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
