'use strict';

const {
  MICROS_PER_USD,
  csvSafeCell,
  escapeHtml,
  formatMicrosUsd
} = require('./security');
const { resolveItemAllocations, computeAllocationReport, computeTenantUnitEconomics } = require('./allocation-engine');
const { evaluateAllBudgets } = require('./anomaly-engine');

const UTF8_BOM = '\uFEFF';

function microsToDecimalStr(micros) {
  return (Math.trunc(Number(micros) || 0) / MICROS_PER_USD).toFixed(6);
}

/**
 * UTF-8 BOM Formula-Safe FOCUS 1.0 Normalized Cost CSV.
 */
function exportFocusCsv(state, { costCenter = null, tenantId = null } = {}) {
  let items = resolveItemAllocations(state);
  if (costCenter) items = items.filter((i) => i.effectiveCostCenter === costCenter);
  if (tenantId) items = items.filter((i) => i.effectiveTenantId === tenantId);

  const headers = [
    'ChargePeriodStart',
    'ProviderName',
    'ServiceName',
    'ServiceCategory',
    'WorkloadKind',
    'ResourceId',
    'ResourceName',
    'RegionName',
    'CostCenter',
    'TenantId',
    'AiModel',
    'BilledCostUSD',
    'EffectiveCostUSD',
    'PricingQuantity',
    'PricingUnit',
    'Tags'
  ];

  const lines = [headers.map(csvSafeCell).join(',')];
  for (const item of items) {
    lines.push([
      item.chargeDate,
      item.provider,
      item.serviceName,
      item.serviceCategory,
      item.workloadKind,
      item.resourceId,
      item.resourceName,
      item.region,
      item.effectiveCostCenter,
      item.effectiveTenantId || '',
      item.aiModel || '',
      microsToDecimalStr(item.billedCostMicros),
      microsToDecimalStr(item.effectiveCostMicros),
      item.pricingQuantity,
      item.pricingUnit,
      JSON.stringify(item.tags || {})
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

/**
 * UTF-8 BOM Formula-Safe Per-Tenant Unit Economics & Gross Margin CSV.
 */
function exportMarginsCsv(state) {
  const report = computeTenantUnitEconomics(state);
  const headers = [
    'TenantId',
    'TenantName',
    'PlanTier',
    'MRR_USD',
    'DirectCOGS_USD',
    'CloudCOGS_USD',
    'AiCOGS_USD',
    'SharedCOGS_USD',
    'TotalCOGS_USD',
    'GrossMargin_USD',
    'GrossMarginPct',
    'MarginStatus',
    'ActiveUsers',
    'CostPerUser_USD'
  ];
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const t of report.tenants) {
    lines.push([
      t.tenantId,
      t.tenantName,
      t.planTier,
      microsToDecimalStr(t.mrrMicros),
      microsToDecimalStr(t.directCogsMicros),
      microsToDecimalStr(t.cloudCogsMicros),
      microsToDecimalStr(t.aiCogsMicros),
      microsToDecimalStr(t.sharedCogsMicros),
      microsToDecimalStr(t.totalCogsMicros),
      microsToDecimalStr(t.grossMarginMicros),
      t.grossMarginPct,
      t.marginStatus,
      t.activeUsers,
      microsToDecimalStr(t.costPerUserMicros)
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

/**
 * UTF-8 BOM Formula-Safe Rightsizing & Verified Savings Ledger CSV.
 */
function exportSavingsCsv(state) {
  const headers = [
    'SavingsId',
    'Title',
    'Category',
    'Provider',
    'CostCenter',
    'Status',
    'EstMonthlyUSD',
    'RealizedMonthlyUSD',
    'RealizedAnnualUSD',
    'Implementer',
    'Verifier',
    'CertificateId'
  ];
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const s of state.savings || []) {
    lines.push([
      s.id,
      s.title,
      s.category,
      s.provider,
      s.costCenter,
      s.status,
      microsToDecimalStr(s.estimatedMonthlySavingsMicros),
      microsToDecimalStr(s.realizedMonthlySavingsMicros),
      microsToDecimalStr(s.realizedAnnualSavingsMicros),
      s.implementerEmail || '',
      s.verifierEmail || '',
      s.savingsCertificate ? s.savingsCertificate.certId : ''
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

/**
 * Executive Printable A4 CFO FinOps Board Pack HTML.
 * Strictly escapes every dynamic field with escapeHtml() against XSS.
 */
function exportBoardPackHtml(store) {
  const state = store.state;
  const alloc = computeAllocationReport(state);
  const margins = computeTenantUnitEconomics(state);
  const budgets = evaluateAllBudgets(state);
  const audit = store.verifyAuditChain();
  const verifiedAnnualMicros = (state.savings || [])
    .filter((s) => s.status === 'VERIFIED')
    .reduce((acc, s) => acc + s.realizedAnnualSavingsMicros, 0);

  const costCenterRows = alloc.costCenters.map((c) => `
    <tr>
      <td>${escapeHtml(c.costCenter)}</td>
      <td class="num">${escapeHtml(formatMicrosUsd(c.directMicros))}</td>
      <td class="num">${escapeHtml(formatMicrosUsd(c.sharedAllocatedMicros))}</td>
      <td class="num"><strong>${escapeHtml(formatMicrosUsd(c.fullyLoadedMicros))}</strong></td>
      <td class="num">${escapeHtml(String(c.shareOfTotalPct))}%</td>
    </tr>
  `).join('');

  const tenantRows = margins.tenants.map((t) => `
    <tr>
      <td>${escapeHtml(t.tenantName)} <small>(${escapeHtml(t.planTier)})</small></td>
      <td class="num">${escapeHtml(formatMicrosUsd(t.mrrMicros))}</td>
      <td class="num">${escapeHtml(formatMicrosUsd(t.aiCogsMicros))}</td>
      <td class="num">${escapeHtml(formatMicrosUsd(t.totalCogsMicros))}</td>
      <td class="num"><strong>${escapeHtml(String(t.grossMarginPct))}%</strong></td>
      <td><span class="badge badge-${escapeHtml(t.marginStatus.toLowerCase())}">${escapeHtml(t.marginStatus)}</span></td>
    </tr>
  `).join('');

  const anomalyRows = (state.anomalies || []).slice(0, 10).map((a) => `
    <tr>
      <td>${escapeHtml(a.chargeDate)}</td>
      <td>${escapeHtml(a.scopeType)}: ${escapeHtml(a.scopeKey)}</td>
      <td class="num">${escapeHtml(formatMicrosUsd(a.actualMicros))}</td>
      <td class="num">+${escapeHtml(String(a.pctIncrease))}% (Z=${escapeHtml(String(a.zScore))})</td>
      <td><span class="badge badge-${escapeHtml(a.severity.toLowerCase())}">${escapeHtml(a.severity)}</span></td>
      <td>${escapeHtml(a.status)}</td>
    </tr>
  `).join('') || '<tr><td colspan="6">No active anomalies recorded.</td></tr>';

  const budgetRows = budgets.map((b) => `
    <tr>
      <td>${escapeHtml(b.name)}</td>
      <td>${escapeHtml(b.scopeType)}: ${escapeHtml(b.scopeKey)}</td>
      <td class="num">${escapeHtml(formatMicrosUsd(b.actualMicros))} / ${escapeHtml(formatMicrosUsd(b.limitMicros))}</td>
      <td class="num">${escapeHtml(String(b.utilizationPct))}%</td>
      <td>${escapeHtml(b.killSwitchState)}</td>
    </tr>
  `).join('') || '<tr><td colspan="5">No budgets configured.</td></tr>';

  const savingsRows = (state.savings || []).map((s) => `
    <tr>
      <td>${escapeHtml(s.title)}</td>
      <td>${escapeHtml(s.category)}</td>
      <td class="num">${escapeHtml(formatMicrosUsd(s.estimatedAnnualSavingsMicros))}</td>
      <td class="num">${escapeHtml(formatMicrosUsd(s.realizedAnnualSavingsMicros))}</td>
      <td>${escapeHtml(s.status)}</td>
      <td><code>${escapeHtml(s.savingsCertificate ? s.savingsCertificate.certId : '—')}</code></td>
    </tr>
  `).join('') || '<tr><td colspan="6">No savings initiatives recorded.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>FinOpsForge CFO Board Pack — ${escapeHtml(state.workspace.name)}</title>
  <style>
    @page { size: A4; margin: 16mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #ffffff; font-size: 12px; line-height: 1.5; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; }
    h1 { margin: 0 0 4px 0; font-size: 20px; }
    h2 { margin: 20px 0 8px 0; font-size: 14px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; color: #1e293b; }
    .meta { text-align: right; color: #475569; font-size: 11px; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 16px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
    .kpi-label { font-size: 10px; text-transform: uppercase; letter-spacing: 0.04em; color: #475569; }
    .kpi-val { font-size: 16px; font-weight: 700; margin-top: 4px; color: #0f172a; }
    table { width: 100%; border-collapse: collapse; margin-top: 6px; font-size: 11px; }
    th, td { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; font-weight: 600; color: #334155; }
    .num { text-align: right; font-variant-numeric: tabular-nums; }
    .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 10px; font-weight: 600; }
    .badge-healthy { background: #dcfce7; color: #166534; }
    .badge-watch, .badge-medium, .badge-high { background: #fef3c7; color: #92400e; }
    .badge-underwater, .badge-critical { background: #fee2e2; color: #991b1b; }
    .footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 10px; color: #475569; display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>FinOpsForge — CFO Cloud &amp; AI FinOps Board Pack</h1>
      <div>Workspace: <strong>${escapeHtml(state.workspace.name)}</strong> | Fiscal Period: <strong>${escapeHtml(state.workspace.fiscalMonth || 'Current')}</strong></div>
    </div>
    <div class="meta">
      <div>Generated: ${escapeHtml(new Date().toISOString())}</div>
      <div>Standard: FOCUS 1.0 Exact Micro-Dollar Ledger</div>
      <div>Audit Chain: ${audit.valid ? 'VERIFIED' : 'TAMPERED'} (${escapeHtml(String(audit.count || 0))} entries)</div>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Total Cloud + AI Spend</div><div class="kpi-val">${escapeHtml(formatMicrosUsd(alloc.totalMicros))}</div></div>
    <div class="kpi"><div class="kpi-label">AI Workload Share</div><div class="kpi-val">${escapeHtml(formatMicrosUsd(alloc.aiMicros))} (${escapeHtml(String(alloc.aiSharePct))}%)</div></div>
    <div class="kpi"><div class="kpi-label">Portfolio Gross Margin</div><div class="kpi-val">${escapeHtml(String(margins.portfolioGrossMarginPct))}%</div></div>
    <div class="kpi"><div class="kpi-label">Verified Annual Savings</div><div class="kpi-val">${escapeHtml(formatMicrosUsd(verifiedAnnualMicros))}</div></div>
  </div>

  <h2>1. Fully-Loaded Cost Center Allocation (Reconciliation Drift: ${escapeHtml(String(alloc.reconciliationDriftMicros))} micros)</h2>
  <table>
    <thead><tr><th>Cost Center</th><th class="num">Direct Spend</th><th class="num">Shared Reallocation</th><th class="num">Fully-Loaded Spend</th><th class="num">Share</th></tr></thead>
    <tbody>${costCenterRows}</tbody>
  </table>

  <h2>2. Per-Tenant Unit Economics &amp; Gross Margin (${escapeHtml(String(margins.underwaterCount))} Underwater)</h2>
  <table>
    <thead><tr><th>Tenant</th><th class="num">MRR</th><th class="num">AI COGS</th><th class="num">Total COGS</th><th class="num">Gross Margin</th><th>Status</th></tr></thead>
    <tbody>${tenantRows}</tbody>
  </table>

  <h2>3. Budgets &amp; Kill-Switch Guardrails</h2>
  <table>
    <thead><tr><th>Budget</th><th>Scope</th><th class="num">Actual / Limit</th><th class="num">Utilization</th><th>Kill-Switch State</th></tr></thead>
    <tbody>${budgetRows}</tbody>
  </table>

  <h2>4. Cost Anomalies Detected</h2>
  <table>
    <thead><tr><th>Date</th><th>Scope</th><th class="num">Actual</th><th class="num">Variance</th><th>Severity</th><th>Status</th></tr></thead>
    <tbody>${anomalyRows}</tbody>
  </table>

  <h2>5. Rightsizing &amp; Ed25519 Verified Savings Ledger</h2>
  <table>
    <thead><tr><th>Initiative</th><th>Category</th><th class="num">Est. Annual</th><th class="num">Verified Annual</th><th>Status</th><th>Ed25519 Cert</th></tr></thead>
    <tbody>${savingsRows}</tbody>
  </table>

  <div class="footer">
    <div>FinOpsForge Self-Hosted Enterprise Studio | Active Ed25519 JWKS kid: <code>${escapeHtml(state.signingKeys.activeKid)}</code></div>
    <div>Audit Head SHA-256: <code>${escapeHtml(String(audit.headHash || '').slice(0, 24))}...</code></div>
  </div>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  exportFocusCsv,
  exportMarginsCsv,
  exportSavingsCsv,
  exportBoardPackHtml
};
