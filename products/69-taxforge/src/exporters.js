'use strict';

const { csvEscape, escapeHtml, verifyAuditChain } = require('./security');
const { listAllNexusStatuses } = require('./nexus-engine');
const { listReturns } = require('./filing-engine');
const { listExemptions } = require('./exemption-engine');
const { evaluateComplianceGate } = require('./governance-engine');

function fmtUsd(cents) {
  return `$${(Number(cents || 0) / 100).toFixed(2)}`;
}

function exportNexusSummaryCsv(state) {
  const rows = listAllNexusStatuses(state);
  const headers = [
    'Jurisdiction',
    'Name',
    'Region',
    'Status',
    'SaaS_Taxable',
    'Operator',
    'Threshold_USD',
    'Tx_Threshold',
    'Gross_Sales_USD',
    'Tx_Count',
    'Progress_Pct',
    'Registered',
    'Permit_Number',
    'Tax_Collected_USD',
    'Expected_Tax_USD',
    'Total_Exposure_USD',
  ];
  const lines = [headers.join(',')];
  for (const r of rows) {
    lines.push(
      [
        r.code,
        r.name,
        r.region,
        r.status,
        r.saasTaxable ? 'YES' : 'NO',
        r.operator,
        (r.thresholdCents / 100).toFixed(2),
        r.txThreshold === null ? 'N/A' : r.txThreshold,
        (r.grossSalesCents / 100).toFixed(2),
        r.nexusRelevantTxCount,
        (r.effectivePctBps / 100).toFixed(2),
        r.isRegistered ? 'YES' : 'NO',
        r.registration ? r.registration.permitNumber : '',
        (r.taxCollectedCents / 100).toFixed(2),
        (r.expectedTaxCents / 100).toFixed(2),
        (r.totalExposureCents / 100).toFixed(2),
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

function exportTransactionsCsv(state) {
  const headers = [
    'Transaction_ID',
    'External_Invoice_ID',
    'Period',
    'Occurred_At',
    'Customer_Name',
    'Buyer_Country',
    'Buyer_State',
    'Buyer_Type',
    'Jurisdiction',
    'Treatment',
    'Amount_USD',
    'Taxable_Base_USD',
    'Rate_Pct',
    'Expected_Tax_USD',
    'Tax_Collected_USD',
    'Variance_USD',
    'Reverse_Charge',
    'Tax_ID',
    'Exemption_Cert_ID',
  ];
  const lines = [headers.join(',')];
  for (const t of state.transactions) {
    lines.push(
      [
        t.id,
        t.externalInvoiceId || '',
        t.periodKey,
        t.occurredAt,
        t.customerName,
        t.buyerCountry,
        t.buyerState || '',
        t.buyerType,
        t.jurisdictionCode,
        t.treatment,
        (t.amountCents / 100).toFixed(2),
        (t.taxableBaseCents / 100).toFixed(2),
        (t.rateBps / 100).toFixed(2),
        (t.expectedTaxCents / 100).toFixed(2),
        (t.taxCollectedCents / 100).toFixed(2),
        (t.varianceCents / 100).toFixed(2),
        t.reverseCharge ? 'YES' : 'NO',
        t.taxId || '',
        t.exemptionCertId || '',
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

function exportAuditPackHtml(state) {
  const nexus = listAllNexusStatuses(state).filter((n) => n.grossSalesCents > 0 || n.isRegistered || n.hasPhysicalNexus);
  const returns = listReturns(state);
  const exemptions = listExemptions(state);
  const gate = evaluateComplianceGate(state);
  const audit = verifyAuditChain(state);

  const nexusRows = nexus
    .map(
      (n) => `<tr>
        <td>${escapeHtml(n.code)}</td>
        <td>${escapeHtml(n.name)}</td>
        <td>${escapeHtml(n.status)}</td>
        <td>${escapeHtml(fmtUsd(n.grossSalesCents))}</td>
        <td>${escapeHtml((n.effectivePctBps / 100).toFixed(1))}%</td>
        <td>${escapeHtml(fmtUsd(n.taxCollectedCents))}</td>
        <td>${escapeHtml(fmtUsd(n.totalExposureCents))}</td>
      </tr>`
    )
    .join('\n');

  const returnRows = returns
    .map(
      (r) => `<tr>
        <td>${escapeHtml(r.id)}</td>
        <td>${escapeHtml(r.jurisdictionCode)}</td>
        <td>${escapeHtml(r.periodKey)}</td>
        <td>${escapeHtml(r.effectiveStatus)}</td>
        <td>${escapeHtml(fmtUsd(r.grossSalesCents))}</td>
        <td>${escapeHtml(fmtUsd(r.taxCollectedCents))}</td>
        <td>${escapeHtml(r.filingCertId || '-')}</td>
      </tr>`
    )
    .join('\n');

  const exRows = exemptions
    .map(
      (e) => `<tr>
        <td>${escapeHtml(e.id)}</td>
        <td>${escapeHtml(e.customerName)}</td>
        <td>${escapeHtml(e.jurisdictionCode)}</td>
        <td>${escapeHtml(e.formType)}</td>
        <td>${escapeHtml(e.effectiveStatus)}</td>
        <td>${escapeHtml(e.expiresAt || 'No Expiry')}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TaxForge A4 Indirect Tax &amp; Economic Nexus Audit Dossier</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="a4-pack">
  <main class="a4-container">
    <header class="a4-header">
      <h1>TaxForge — Global SaaS VAT/GST &amp; US Economic Nexus Audit Pack</h1>
      <p>Workspace: <strong>${escapeHtml(state.workspace.name)}</strong> | Generated: ${escapeHtml(new Date().toISOString())}</p>
      <p>Compliance Gate: <strong>${escapeHtml(gate.decision)}</strong> (Blockers: ${gate.blockerCount}, Warnings: ${gate.warningCount}) | Audit Chain: <strong>${audit.valid ? 'VERIFIED' : 'TAMPERED'}</strong> (${escapeHtml(audit.headHash.slice(0, 16))}...)</p>
    </header>

    <section class="a4-section">
      <h2>1. Economic Nexus &amp; Exposure Summary</h2>
      <table class="data-table">
        <thead>
          <tr><th>Code</th><th>Jurisdiction</th><th>Status</th><th>Gross Sales</th><th>Threshold %</th><th>Tax Collected</th><th>Total Exposure</th></tr>
        </thead>
        <tbody>${nexusRows}</tbody>
      </table>
    </section>

    <section class="a4-section">
      <h2>2. Tax Filings &amp; Dual-Control Certifications (TXFL1)</h2>
      <table class="data-table">
        <thead>
          <tr><th>Return ID</th><th>Jurisdiction</th><th>Period</th><th>Status</th><th>Gross Sales</th><th>Tax Collected</th><th>Ed25519 Cert</th></tr>
        </thead>
        <tbody>${returnRows}</tbody>
      </table>
    </section>

    <section class="a4-section">
      <h2>3. Verified Exemption Certificates (TXEX1)</h2>
      <table class="data-table">
        <thead>
          <tr><th>ID</th><th>Customer</th><th>Jurisdiction</th><th>Form</th><th>Status</th><th>Expires</th></tr>
        </thead>
        <tbody>${exRows}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

function exportPrometheusMetrics(state) {
  const nexus = listAllNexusStatuses(state);
  const gate = evaluateComplianceGate(state);
  const returns = listReturns(state);
  const exceeded = nexus.filter((n) => n.status === 'THRESHOLD_EXCEEDED_UNREGISTERED').length;
  const approaching = nexus.filter((n) => n.status === 'APPROACHING_80').length;
  const registered = nexus.filter((n) => n.isRegistered).length;
  const totalExposureCents = nexus.reduce((s, n) => s + n.totalExposureCents, 0);
  const totalCollectedCents = state.transactions.reduce((s, t) => s + t.taxCollectedCents, 0);

  return [
    '# HELP taxforge_nexus_unregistered_exceeded Number of jurisdictions exceeding nexus without registration',
    '# TYPE taxforge_nexus_unregistered_exceeded gauge',
    `taxforge_nexus_unregistered_exceeded ${exceeded}`,
    '# HELP taxforge_nexus_approaching_80 Number of jurisdictions at 80-99.9% of nexus threshold',
    '# TYPE taxforge_nexus_approaching_80 gauge',
    `taxforge_nexus_approaching_80 ${approaching}`,
    '# HELP taxforge_jurisdictions_registered Active registered tax jurisdictions',
    '# TYPE taxforge_jurisdictions_registered gauge',
    `taxforge_jurisdictions_registered ${registered}`,
    '# HELP taxforge_total_exposure_cents Estimated uncollected tax + penalty exposure in cents',
    '# TYPE taxforge_total_exposure_cents gauge',
    `taxforge_total_exposure_cents ${totalExposureCents}`,
    '# HELP taxforge_total_collected_cents Total sales/VAT/GST collected in cents',
    '# TYPE taxforge_total_collected_cents counter',
    `taxforge_total_collected_cents ${totalCollectedCents}`,
    '# HELP taxforge_returns_total Total prepared tax returns',
    '# TYPE taxforge_returns_total gauge',
    `taxforge_returns_total ${returns.length}`,
    '# HELP taxforge_gate_allow 1 if compliance gate is ALLOW else 0',
    '# TYPE taxforge_gate_allow gauge',
    `taxforge_gate_allow ${gate.decision === 'ALLOW' ? 1 : 0}`,
    '',
  ].join('\n');
}

module.exports = {
  exportNexusSummaryCsv,
  exportTransactionsCsv,
  exportAuditPackHtml,
  exportPrometheusMetrics,
};
