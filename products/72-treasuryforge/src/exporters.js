'use strict';

const { summarizeCashPosition } = require('./cash-ledger-engine');
const { analyzeConcentration } = require('./concentration-engine');
const { build13WeekForecast, buildScenarioMatrix } = require('./forecast-engine');
const { evaluateCovenants } = require('./covenant-engine');
const { verifyAuditChain } = require('./security');

function csvSafeCell(val) {
  let str = val === null || val === undefined ? '' : String(val);
  // Neutralize Excel/Sheets formula injection (+, -, =, @, \t, \r)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    str = `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildCsv(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

function formatUsd(cents) {
  const neg = cents < 0;
  const abs = Math.abs(Number(cents || 0));
  const dollars = Math.floor(abs / 100).toLocaleString('en-US');
  const rem = String(abs % 100).padStart(2, '0');
  return `${neg ? '-' : ''}$${dollars}.${rem}`;
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportCashPositionCsv(state, entityId = null) {
  const pos = summarizeCashPosition(state, entityId);
  const headers = [
    'Account ID',
    'Entity ID',
    'Account Name',
    'Institution',
    'Charter ID',
    'Type',
    'Insurance Scheme',
    'Currency',
    'Native Balance (Cents)',
    'USD Equivalent (Cents)',
    'USD Formatted',
    'Yield (bps)',
    'Annual Yield USD',
    'Restricted',
    'Frozen',
  ];
  const rows = pos.accounts.map((a) => [
    a.id,
    a.entityId,
    a.name,
    a.institutionName,
    a.charterId,
    a.accountType,
    a.insuranceScheme,
    a.currency,
    a.balanceCents,
    a.usdEquivalentCents,
    formatUsd(a.usdEquivalentCents),
    a.yieldBps,
    formatUsd(a.annualYieldUsdCents),
    a.restricted ? 'YES' : 'NO',
    a.frozen ? 'YES' : 'NO',
  ]);
  return buildCsv(headers, rows);
}

function exportForecastCsv(state, entityId = null, scenario = 'BASE') {
  const fc = build13WeekForecast(state, { entityId, scenario });
  const headers = [
    'Week',
    'Start Date',
    'End Date',
    'Scenario',
    'Opening Cash USD',
    'Inflows USD',
    'Outflows USD',
    'Net Cash Flow USD',
    'Closing Cash USD',
  ];
  const rows = fc.weeks.map((w) => [
    w.label,
    w.weekStart,
    w.weekEnd,
    fc.scenario,
    formatUsd(w.openingCashCents),
    formatUsd(w.inflowsCents),
    formatUsd(w.outflowsCents),
    formatUsd(w.netCashFlowCents),
    formatUsd(w.closingCashCents),
  ]);
  return buildCsv(headers, rows);
}

function exportCovenantsCsv(state, entityId = null) {
  const cov = evaluateCovenants(state, entityId);
  const headers = [
    'Covenant ID',
    'Entity ID',
    'Facility ID',
    'Lender',
    'Covenant Name',
    'Metric',
    'Unit',
    'Threshold',
    'Actual',
    'Headroom',
    'Status',
    'Waiver ID',
  ];
  const rows = cov.covenants.map((c) => [
    c.id,
    c.entityId,
    c.facilityId,
    c.lenderName,
    c.name,
    c.metric,
    c.unit,
    c.thresholdValue,
    c.actualValue,
    c.headroom,
    c.status,
    c.waiverId || '',
  ]);
  return buildCsv(headers, rows);
}

function exportBoardPackHtml(state, entityId = null) {
  const pos = summarizeCashPosition(state, entityId);
  const conc = analyzeConcentration(state, entityId);
  const fc = build13WeekForecast(state, { entityId, scenario: 'BASE' });
  const scenarios = buildScenarioMatrix(state, entityId);
  const cov = evaluateCovenants(state, entityId);
  const audit = verifyAuditChain(state.auditLog || []);
  const entityName = entityId
    ? ((state.entities || []).find((e) => e.id === entityId)?.name || entityId)
    : 'Consolidated Group';

  const expRows = conc.exposures
    .map(
      (e) =>
        `<tr><td>${escapeHtml(e.institutionName)}</td><td>${escapeHtml(e.entityId)}</td><td>${escapeHtml(formatUsd(e.totalUsdCents))}</td><td>${escapeHtml(formatUsd(e.insuredUsdCents))}</td><td>${escapeHtml(formatUsd(e.uninsuredUsdCents))}</td><td>${escapeHtml((e.portfolioShareBps / 100).toFixed(2))}%</td><td><strong>${escapeHtml(e.status)}</strong></td></tr>`
    )
    .join('');

  const covRows = cov.covenants
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.name)}</td><td>${escapeHtml(c.lenderName)}</td><td>${escapeHtml(c.metric)}</td><td>${escapeHtml(String(c.thresholdValue))}</td><td>${escapeHtml(String(c.actualValue))}</td><td><strong>${escapeHtml(c.status)}</strong></td></tr>`
    )
    .join('');

  const wkRows = fc.weeks
    .map(
      (w) =>
        `<tr><td>${escapeHtml(w.label)}</td><td>${escapeHtml(w.weekStart)}</td><td>${escapeHtml(formatUsd(w.openingCashCents))}</td><td>${escapeHtml(formatUsd(w.inflowsCents))}</td><td>${escapeHtml(formatUsd(w.outflowsCents))}</td><td>${escapeHtml(formatUsd(w.closingCashCents))}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TreasuryForge Board &amp; Lender Pack — ${escapeHtml(entityName)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }
  h1, h2 { color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 4px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi-label { font-size: 11px; color: #475569; text-transform: uppercase; }
  .kpi-val { font-size: 18px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 22px; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #e2e8f0; }
  .meta { font-size: 12px; color: #475569; }
</style>
</head>
<body>
  <h1>TreasuryForge Executive Board &amp; Lender Pack</h1>
  <p class="meta">Entity: <strong>${escapeHtml(entityName)}</strong> | Generated: ${escapeHtml(new Date().toISOString())} | Audit Chain: ${audit.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(String(audit.count))} entries)</p>
  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Total Consolidated Cash</div><div class="kpi-val">${escapeHtml(formatUsd(pos.totalUsdCents))}</div></div>
    <div class="kpi"><div class="kpi-label">FDIC/SIPC Insured Ratio</div><div class="kpi-val">${escapeHtml((conc.insuredRatioBps / 100).toFixed(2))}%</div></div>
    <div class="kpi"><div class="kpi-label">Weighted Yield</div><div class="kpi-val">${escapeHtml((pos.weightedAverageYieldBps / 100).toFixed(2))}%</div></div>
    <div class="kpi"><div class="kpi-label">Base Runway</div><div class="kpi-val">${escapeHtml(fc.runwayMonths >= 999 ? 'Default Alive' : `${fc.runwayMonths} mo`)}</div></div>
  </div>
  <h2>1. Bank Counterparty &amp; FDIC/SIPC Concentration</h2>
  <table><thead><tr><th>Institution</th><th>Entity</th><th>Total USD</th><th>Insured</th><th>Uninsured</th><th>Share</th><th>Status</th></tr></thead><tbody>${expRows}</tbody></table>
  <h2>2. Debt Covenant Compliance Matrix (${escapeHtml(cov.overallStatus)})</h2>
  <table><thead><tr><th>Covenant</th><th>Lender</th><th>Metric</th><th>Threshold</th><th>Actual</th><th>Status</th></tr></thead><tbody>${covRows}</tbody></table>
  <h2>3. 13-Week Direct Cash-Flow Forecast (Base Scenario)</h2>
  <p class="meta">Downside Runway: ${escapeHtml(String(scenarios.DOWNSIDE_CHURN.runwayMonths))} mo | Severe Shock Runway: ${escapeHtml(String(scenarios.SEVERE_SHOCK.runwayMonths))} mo</p>
  <table><thead><tr><th>Week</th><th>Start</th><th>Opening</th><th>Inflows</th><th>Outflows</th><th>Closing</th></tr></thead><tbody>${wkRows}</tbody></table>
</body>
</html>`;
}

function buildPrometheusMetrics(state) {
  const pos = summarizeCashPosition(state, null);
  const conc = analyzeConcentration(state, null);
  const cov = evaluateCovenants(state, null);
  const fc = build13WeekForecast(state, { entityId: null, scenario: 'BASE' });
  const lines = [
    '# HELP treasuryforge_total_cash_usd_cents Total consolidated cash across all entities in USD cents',
    '# TYPE treasuryforge_total_cash_usd_cents gauge',
    `treasuryforge_total_cash_usd_cents ${pos.totalUsdCents}`,
    '# HELP treasuryforge_uninsured_cash_usd_cents Total uninsured cash exposure in USD cents',
    '# TYPE treasuryforge_uninsured_cash_usd_cents gauge',
    `treasuryforge_uninsured_cash_usd_cents ${conc.totalUninsuredUsdCents}`,
    '# HELP treasuryforge_insured_ratio_bps Insured or sovereign cash ratio in basis points',
    '# TYPE treasuryforge_insured_ratio_bps gauge',
    `treasuryforge_insured_ratio_bps ${conc.insuredRatioBps}`,
    '# HELP treasuryforge_weighted_yield_bps Portfolio weighted average yield in basis points',
    '# TYPE treasuryforge_weighted_yield_bps gauge',
    `treasuryforge_weighted_yield_bps ${pos.weightedAverageYieldBps}`,
    '# HELP treasuryforge_covenant_breaches_total Active unwaived debt covenant breaches',
    '# TYPE treasuryforge_covenant_breaches_total gauge',
    `treasuryforge_covenant_breaches_total ${cov.breachCount}`,
    '# HELP treasuryforge_runway_months Estimated base-case cash runway in months',
    '# TYPE treasuryforge_runway_months gauge',
    `treasuryforge_runway_months ${fc.runwayMonths}`,
    '# HELP treasuryforge_audit_events_total Tamper-evident audit log entry count',
    '# TYPE treasuryforge_audit_events_total counter',
    `treasuryforge_audit_events_total ${(state.auditLog || []).length}`,
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  csvSafeCell,
  exportCashPositionCsv,
  exportForecastCsv,
  exportCovenantsCsv,
  exportBoardPackHtml,
  buildPrometheusMetrics,
};
