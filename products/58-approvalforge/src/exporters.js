'use strict';

const { buildBomCsv, escapeHtml } = require('./security');
const { computeBudgetSummary } = require('./budget-engine');
const { computeWorkspacePosture } = require('./radar-engine');

function formatUsd(cents) {
  const sign = Number(cents) < 0 ? '-' : '';
  const abs = Math.abs(Number(cents) || 0);
  return `${sign}$${(abs / 100).toFixed(2)}`;
}

function exportPurchaseOrdersCsv(store) {
  const headers = [
    'po_number',
    'requisition_id',
    'department',
    'cost_center',
    'fiscal_period',
    'vendor_id',
    'vendor_name',
    'total_cents',
    'total_usd',
    'status',
    'afpo1_kid',
    'issued_at',
    'notes',
  ];
  const rows = (store.state.purchaseOrders || []).map((po) => [
    po.poNumber,
    po.requisitionId,
    po.department,
    po.costCenter,
    po.fiscalPeriod,
    po.vendorId,
    po.vendorName,
    po.totalCents,
    formatUsd(po.totalCents),
    po.status,
    po.certificate?.kid || '',
    po.issuedAt,
    po.notes || '',
  ]);
  return buildBomCsv(headers, rows);
}

function exportMatchesCsv(store) {
  const headers = [
    'match_id',
    'po_number',
    'invoice_id',
    'invoice_number',
    'vendor_id',
    'po_total_cents',
    'invoiced_total_cents',
    'variance_cents',
    'variance_pct',
    'status',
    'afmt1_kid',
    'matched_at',
  ];
  const rows = (store.state.matches || []).map((m) => [
    m.id,
    m.poNumber,
    m.invoiceId,
    m.invoiceNumber,
    m.vendorId,
    m.poTotalCents,
    m.invoicedTotalCents,
    m.totalVarianceCents,
    m.totalVariancePct,
    m.status,
    m.certificate?.kid || '',
    m.matchedAt,
  ]);
  return buildBomCsv(headers, rows);
}

function exportBudgetsCsv(store) {
  const headers = [
    'budget_id',
    'department',
    'cost_center',
    'fiscal_period',
    'allocated_cents',
    'encumbered_cents',
    'spent_cents',
    'available_cents',
    'utilization_pct',
    'health',
    'frozen',
  ];
  const rows = (store.state.budgets || []).map((b) => {
    const s = computeBudgetSummary(store, b);
    return [
      s.id,
      s.department,
      s.costCenter,
      s.fiscalPeriod,
      s.allocatedCents,
      s.encumberedCents,
      s.spentCents,
      s.availableCents,
      s.utilizationPct,
      s.health,
      s.frozen ? 'true' : 'false',
    ];
  });
  return buildBomCsv(headers, rows);
}

function renderAuditPackHtml(store) {
  const posture = computeWorkspacePosture(store);
  const auditCheck = store.verifyAuditChain();
  const budgets = (store.state.budgets || []).map((b) => computeBudgetSummary(store, b));

  const budgetRows = budgets
    .map(
      (b) =>
        `<tr><td>${escapeHtml(b.department)}</td><td>${escapeHtml(b.costCenter)}</td><td>${escapeHtml(b.fiscalPeriod)}</td><td>${escapeHtml(formatUsd(b.allocatedCents))}</td><td>${escapeHtml(formatUsd(b.encumberedCents))}</td><td>${escapeHtml(formatUsd(b.spentCents))}</td><td>${escapeHtml(formatUsd(b.availableCents))}</td><td>${escapeHtml(b.health)}</td></tr>`,
    )
    .join('\n');

  const poRows = (store.state.purchaseOrders || [])
    .map(
      (po) =>
        `<tr><td>${escapeHtml(po.poNumber)}</td><td>${escapeHtml(po.vendorName)}</td><td>${escapeHtml(po.costCenter)}</td><td>${escapeHtml(formatUsd(po.totalCents))}</td><td>${escapeHtml(po.status)}</td><td>${escapeHtml(po.notes || '')}</td></tr>`,
    )
    .join('\n');

  const matchRows = (store.state.matches || [])
    .map(
      (m) =>
        `<tr><td>${escapeHtml(m.id)}</td><td>${escapeHtml(m.poNumber)}</td><td>${escapeHtml(m.invoiceNumber)}</td><td>${escapeHtml(formatUsd(m.invoicedTotalCents))}</td><td>${escapeHtml(formatUsd(m.totalVarianceCents))}</td><td>${escapeHtml(m.status)}</td></tr>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>ApprovalForge SOX & Procurement Audit Pack</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; color: #111827; margin: 28px; line-height: 1.45; }
    h1 { font-size: 22px; margin-bottom: 4px; }
    h2 { font-size: 15px; margin-top: 22px; border-bottom: 1px solid #d1d5db; padding-bottom: 4px; }
    .meta { color: #4b5563; font-size: 13px; margin-bottom: 16px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 14px 0; }
    .kpi { border: 1px solid #d1d5db; border-radius: 6px; padding: 10px; }
    .kpi-label { font-size: 11px; color: #6b7280; text-transform: uppercase; }
    .kpi-val { font-size: 18px; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
    th, td { border: 1px solid #d1d5db; padding: 6px 8px; text-align: left; }
    th { background: #f3f4f6; }
  </style>
</head>
<body>
  <h1>ApprovalForge — SOX &amp; SOC2 Spend Governance Audit Pack</h1>
  <div class="meta">Workspace: ${escapeHtml(store.state.workspaceName)} | Generated: ${escapeHtml(new Date().toISOString())} | Audit Chain: ${auditCheck.valid ? 'VERIFIED INTACT' : 'BROKEN'} (${escapeHtml(auditCheck.totalEntries || 0)} entries)</div>
  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Posture Score</div><div class="kpi-val">${escapeHtml(posture.postureScore)}/100 (${escapeHtml(posture.grade)})</div></div>
    <div class="kpi"><div class="kpi-label">Total Allocated</div><div class="kpi-val">${escapeHtml(formatUsd(posture.totalAllocatedCents))}</div></div>
    <div class="kpi"><div class="kpi-label">Encumbered + Spent</div><div class="kpi-val">${escapeHtml(formatUsd(posture.totalEncumberedCents + posture.totalSpentCents))}</div></div>
    <div class="kpi"><div class="kpi-label">3-Way Clean Rate</div><div class="kpi-val">${escapeHtml(posture.cleanMatchRatePct)}%</div></div>
  </div>
  <h2>Department Budget Encumbrance</h2>
  <table>
    <thead><tr><th>Department</th><th>Cost Center</th><th>Period</th><th>Allocated</th><th>Encumbered</th><th>Spent</th><th>Available</th><th>Health</th></tr></thead>
    <tbody>${budgetRows}</tbody>
  </table>
  <h2>Issued Purchase Orders (Ed25519 AFPO1 Sealed)</h2>
  <table>
    <thead><tr><th>PO Number</th><th>Vendor</th><th>Cost Center</th><th>Total</th><th>Status</th><th>Notes</th></tr></thead>
    <tbody>${poRows}</tbody>
  </table>
  <h2>3-Way PO-Receipt-Invoice Matches (AFMT1)</h2>
  <table>
    <thead><tr><th>Match ID</th><th>PO Number</th><th>Invoice #</th><th>Invoiced</th><th>Variance</th><th>Status</th></tr></thead>
    <tbody>${matchRows}</tbody>
  </table>
</body>
</html>`;
}

function renderPrometheusMetrics(store) {
  const posture = computeWorkspacePosture(store);
  const lines = [
    '# HELP approvalforge_posture_score Workspace spend governance posture score (0-100)',
    '# TYPE approvalforge_posture_score gauge',
    `approvalforge_posture_score ${posture.postureScore}`,
    '# HELP approvalforge_allocated_cents Total allocated budget across cost centers in cents',
    '# TYPE approvalforge_allocated_cents gauge',
    `approvalforge_allocated_cents ${posture.totalAllocatedCents}`,
    '# HELP approvalforge_encumbered_cents Total encumbered PO/requisition spend in cents',
    '# TYPE approvalforge_encumbered_cents gauge',
    `approvalforge_encumbered_cents ${posture.totalEncumberedCents}`,
    '# HELP approvalforge_spent_cents Total 3-way matched cleared spend in cents',
    '# TYPE approvalforge_spent_cents gauge',
    `approvalforge_spent_cents ${posture.totalSpentCents}`,
    '# HELP approvalforge_variance_holds_open Current open 3-way match variance holds',
    '# TYPE approvalforge_variance_holds_open gauge',
    `approvalforge_variance_holds_open ${posture.openVarianceHolds}`,
    '# HELP approvalforge_purchase_orders_active Total non-voided purchase orders',
    '# TYPE approvalforge_purchase_orders_active gauge',
    `approvalforge_purchase_orders_active ${posture.issuedPos}`,
    '# HELP approvalforge_workspace_frozen Global spend freeze flag (1=frozen, 0=active)',
    '# TYPE approvalforge_workspace_frozen gauge',
    `approvalforge_workspace_frozen ${posture.workspaceFrozen ? 1 : 0}`,
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  exportPurchaseOrdersCsv,
  exportMatchesCsv,
  exportBudgetsCsv,
  renderAuditPackHtml,
  renderPrometheusMetrics,
};
