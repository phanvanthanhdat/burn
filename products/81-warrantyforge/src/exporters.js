'use strict';

const { computeLotHealth } = require('./policy-engine');
const { computeReserveRollForward, evaluateWarrantyGate } = require('./reserve-engine');
const { computeRmaMetrics } = require('./rma-engine');
const { verifyAuditChain } = require('./security');

const UTF8_BOM = '\uFEFF';

function sanitizeFormulaCell(value) {
  const str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    return `'${str}`;
  }
  return str;
}

function toCsvCell(value) {
  const safe = sanitizeFormulaCell(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function toCsvLine(cells) {
  return cells.map((c) => toCsvCell(c)).join(',');
}

function formatCents(cents) {
  const n = Number(cents || 0);
  const sign = n < 0 ? '-' : '';
  const abs = Math.abs(n);
  return `${sign}$${(abs / 100).toFixed(2)}`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportClaimsCsv(state) {
  const header = [
    'claim_id',
    'rma_number',
    'serial_number',
    'sku',
    'lot_code',
    'customer_id',
    'period_key',
    'accounting_type',
    'status',
    'failure_code',
    'symptom_description',
    'fraud_score',
    'fraud_tier',
    'ntf_found',
    'root_cause',
    'disposition',
    'gross_cost_cents',
    'deductible_cents',
    'net_payout_cents',
    'vendor_recovery_id',
    'certified_by',
    'certificate_kid',
  ];
  const lines = [toCsvLine(header)];
  for (const c of state.claims || []) {
    lines.push(
      toCsvLine([
        c.id,
        c.rmaNumber,
        c.serialNumber,
        c.sku,
        c.lotCode || '',
        c.customerId,
        c.periodKey,
        c.accountingType,
        c.status,
        c.failureCode,
        c.symptomDescription,
        c.fraud?.score ?? 0,
        c.fraud?.riskTier || 'LOW',
        c.inspection ? Boolean(c.inspection.ntfFound) : false,
        c.inspection?.rootCause || '',
        c.disposition || '',
        c.approvedCostCents || 0,
        c.customerDeductibleCents || 0,
        c.netPayoutCents || 0,
        c.vendorRecoveryId || '',
        c.certifiedBy || '',
        c.certificate?.kid || '',
      ])
    );
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportReserveJeCsv(state, periodKey = '2026-Q3') {
  const rf = computeReserveRollForward(state, periodKey);
  const header = [
    'period_key',
    'je_code',
    'description',
    'debit_account',
    'credit_account',
    'amount_cents',
    'amount_usd',
    'period_status',
  ];
  const lines = [toCsvLine(header)];
  for (const je of rf.journalEntries) {
    lines.push(
      toCsvLine([
        rf.periodKey,
        je.jeCode,
        je.description,
        je.debitAccount,
        je.creditAccount,
        je.amountCents,
        formatCents(je.amountCents),
        rf.status,
      ])
    );
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportSerialsCsv(state) {
  const header = [
    'serial_number',
    'sku',
    'product_name',
    'lot_code',
    'supplier_id',
    'customer_id',
    'country',
    'region',
    'policy_id',
    'extended_policy_id',
    'sale_price_cents',
    'shipped_at',
    'warranty_expiry_at',
    'status',
  ];
  const lines = [toCsvLine(header)];
  for (const s of state.serials || []) {
    lines.push(
      toCsvLine([
        s.serialNumber,
        s.sku,
        s.productName,
        s.lotCode,
        s.supplierId,
        s.customerId,
        s.country,
        s.region,
        s.policyId,
        s.extendedPolicyId || '',
        s.salePriceCents,
        s.shippedAt,
        s.warrantyExpiryAt,
        s.status,
      ])
    );
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportAuditPackHtml(state, periodKey = '2026-Q3') {
  const rf = computeReserveRollForward(state, periodKey);
  const gate = evaluateWarrantyGate(state, periodKey);
  const metrics = computeRmaMetrics(state);
  const lots = computeLotHealth(state, { maxPeriodKey: periodKey });
  const auditCheck = verifyAuditChain(state.auditLog || []);

  const jeRows = rf.journalEntries
    .map(
      (je) => `<tr>
        <td>${escapeHtml(je.jeCode)}</td>
        <td>${escapeHtml(je.description)}</td>
        <td>${escapeHtml(je.debitAccount)}</td>
        <td>${escapeHtml(je.creditAccount)}</td>
        <td class="num">${escapeHtml(formatCents(je.amountCents))}</td>
      </tr>`
    )
    .join('');

  const lotRows = lots
    .map(
      (l) => `<tr>
        <td>${escapeHtml(l.lotCode)}</td>
        <td>${escapeHtml(l.sku)}</td>
        <td>${escapeHtml(l.supplierName)}</td>
        <td class="num">${escapeHtml(l.shippedUnits)}</td>
        <td class="num">${escapeHtml(l.failedUnits)}</td>
        <td class="num">${escapeHtml((l.failureRateBps / 100).toFixed(2))}%</td>
        <td>${escapeHtml(l.severity)}</td>
      </tr>`
    )
    .join('');

  const claimRows = (state.claims || [])
    .slice(0, 30)
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.rmaNumber)}</td>
        <td>${escapeHtml(c.serialNumber)}</td>
        <td>${escapeHtml(c.failureCode)}</td>
        <td>${escapeHtml(c.symptomDescription)}</td>
        <td>${escapeHtml(c.status)}</td>
        <td class="num">${escapeHtml(c.fraud?.score ?? 0)}</td>
        <td class="num">${escapeHtml(formatCents(c.netPayoutCents))}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>WarrantyForge ASC 460 &amp; RMA Audit Dossier — ${escapeHtml(periodKey)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-doc">
  <main class="audit-pack">
    <header class="pack-header">
      <h1>WarrantyForge — ASC 460-10 / IAS 37 Warranty Reserve &amp; Quality Audit Dossier</h1>
      <p>Period: <strong>${escapeHtml(rf.periodKey)}</strong> | Gate: <strong>${escapeHtml(gate.status)}</strong> | Audit Chain: <strong>${auditCheck.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(auditCheck.count)} events)</strong></p>
    </header>

    <section class="pack-section">
      <h2>1. ASC 460-10-50-4 Tabular Warranty Reserve Roll-Forward</h2>
      <table class="data-table">
        <tbody>
          <tr><td>Opening Gross Warranty Liability</td><td class="num">${escapeHtml(formatCents(rf.openingReserveCents))}</td></tr>
          <tr><td>+ Current Period Assurance Provision (${escapeHtml(rf.shippedAssuranceUnits)} units)</td><td class="num">${escapeHtml(formatCents(rf.currentPeriodProvisionCents))}</td></tr>
          <tr><td>- Certified RMA Settlements (${escapeHtml(rf.certifiedClaimCount)} claims)</td><td class="num">${escapeHtml(formatCents(-rf.settlementsCents))}</td></tr>
          <tr><td>+/- Actuarial Change in Estimate &amp; Epidemic Lot Surcharge</td><td class="num">${escapeHtml(formatCents(rf.changeInEstimateCents))}</td></tr>
          <tr><th>Ending Gross Warranty Liability (ASC 460)</th><th class="num">${escapeHtml(formatCents(rf.endingReserveCents))}</th></tr>
          <tr><td>Supplier Vendor Recovery Receivable (Gross Presentation)</td><td class="num">${escapeHtml(formatCents(rf.vendorRecoveryReceivableCents))}</td></tr>
          <tr><td>Net Economic Warranty Exposure</td><td class="num">${escapeHtml(formatCents(rf.netEconomicExposureCents))}</td></tr>
          <tr><td>ASC 606 Extended Service Deferred Revenue Sold</td><td class="num">${escapeHtml(formatCents(rf.asc606Extended.deferredSoldCents))}</td></tr>
        </tbody>
      </table>
    </section>

    <section class="pack-section">
      <h2>2. Balanced Double-Entry Journal Entries (Debits = Credits = ${escapeHtml(formatCents(rf.totalDebitsCents))})</h2>
      <table class="data-table">
        <thead><tr><th>JE Code</th><th>Description</th><th>Debit</th><th>Credit</th><th class="num">Amount</th></tr></thead>
        <tbody>${jeRows || '<tr><td colspan="5">No entries for period</td></tr>'}</tbody>
      </table>
    </section>

    <section class="pack-section">
      <h2>3. Manufacturing Lot Epidemic &amp; Quality Health (NTF Rate: ${escapeHtml((metrics.ntfRateBps / 100).toFixed(2))}%)</h2>
      <table class="data-table">
        <thead><tr><th>Lot Code</th><th>SKU</th><th>Supplier</th><th class="num">Shipped</th><th class="num">Failed</th><th class="num">Failure Rate</th><th>Severity</th></tr></thead>
        <tbody>${lotRows || '<tr><td colspan="7">No lots registered</td></tr>'}</tbody>
      </table>
    </section>

    <section class="pack-section">
      <h2>4. RMA Claim Adjudication Register</h2>
      <table class="data-table">
        <thead><tr><th>RMA #</th><th>Serial</th><th>Failure Code</th><th>Symptom</th><th>Status</th><th class="num">Fraud</th><th class="num">Net Payout</th></tr></thead>
        <tbody>${claimRows || '<tr><td colspan="7">No RMA claims</td></tr>'}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  sanitizeFormulaCell,
  toCsvCell,
  escapeHtml,
  exportClaimsCsv,
  exportReserveJeCsv,
  exportSerialsCsv,
  exportAuditPackHtml,
};
