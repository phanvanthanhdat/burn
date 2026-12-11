'use strict';

const {
  buildUtf8BomCsvBuffer,
  escapeHtml,
  formatUsdCents,
  verifyAuditChain,
} = require('./security');
const { getContractorTaxStatus, compute1099Summary } = require('./tax-engine');

function exportContractorsCsv(state, contractors) {
  const headers = [
    'Contractor ID', 'Legal Name', 'Country', 'Entity Type', 'US Person',
    'Tax Form Status', 'Withholding Rate (bps)', 'Misclass Score', 'Misclass Risk Tier',
    'Determination', 'Annual Spend (USD)', 'Status',
  ];
  const rows = (contractors || state.contractors || []).map((c) => {
    const ts = getContractorTaxStatus(c);
    return [
      c.id,
      c.legalName,
      c.country,
      c.entityType,
      c.isUsPerson ? 'YES' : 'NO',
      ts.status,
      ts.withholdingRateBps,
      c.misclassScore ?? '',
      c.misclassRiskTier || 'UNSCORED',
      c.misclassDetermination || '',
      formatUsdCents(c.annualContractValueCents || 0),
      c.status || 'ACTIVE',
    ];
  });
  return buildUtf8BomCsvBuffer(headers, rows);
}

function exportPayoutsCsv(state, invoices) {
  const headers = [
    'Invoice ID', 'Contractor ID', 'Contractor Name', 'Country', 'Period',
    'Milestone', 'Currency', 'Amount Minor', 'FX Micro-USD Rate',
    'Gross USD', 'Withholding (bps)', 'Withheld USD', 'Net USD', 'Status', 'Batch ID',
  ];
  const rows = (invoices || state.invoices || []).map((inv) => [
    inv.id,
    inv.contractorId,
    inv.contractorName,
    inv.country,
    inv.period,
    inv.milestoneTitle,
    inv.currency,
    inv.amountMinor,
    inv.fxMicroUsdRate,
    formatUsdCents(inv.grossUsdCents),
    inv.withholdingRateBps,
    formatUsdCents(inv.withheldUsdCents),
    formatUsdCents(inv.netUsdCents),
    inv.status,
    inv.batchId || '',
  ]);
  return buildUtf8BomCsvBuffer(headers, rows);
}

function export1099NecCsv(state, taxYear = 2026) {
  const summary = compute1099Summary(state, taxYear);
  const headers = [
    'Tax Year', 'Form', 'Contractor ID', 'Legal Name', 'TIN (Masked)',
    'TIN Status', 'Box 1 Nonemployee Comp (USD)', 'Box 4 Federal Tax Withheld (USD)',
    'Filing Required', 'Certified', 'Cert ID',
  ];
  const rows = summary.filings1099Nec.map((f) => [
    f.taxYear,
    f.form,
    f.contractorId,
    f.legalName,
    f.tinMasked,
    f.tinStatus,
    formatUsdCents(f.box1NonemployeeCompCents),
    formatUsdCents(f.box4FederalTaxWithheldCents),
    f.filingRequired ? 'YES' : 'NO',
    f.certified ? 'YES' : 'NO',
    f.certificate ? f.certificate.certId : '',
  ]);
  return buildUtf8BomCsvBuffer(headers, rows);
}

function exportWithholdingJeCsv(state) {
  const headers = ['JE ID', 'Batch ID', 'Period', 'Account Code', 'Account Name', 'Debit USD', 'Credit USD', 'Posted At'];
  const rows = [];
  for (const je of state.journalEntries || []) {
    for (const line of je.lines || []) {
      rows.push([
        je.id,
        je.batchId,
        je.period,
        line.accountCode,
        line.accountName,
        formatUsdCents(line.debitCents),
        formatUsdCents(line.creditCents),
        je.postedAt,
      ]);
    }
  }
  return buildUtf8BomCsvBuffer(headers, rows);
}

function renderAuditDossierHtml(state, taxYear = 2026) {
  const summary1099 = compute1099Summary(state, taxYear);
  const chain = verifyAuditChain(state.auditLog || []);
  const contractorRows = (state.contractors || []).map((c) => {
    const ts = getContractorTaxStatus(c);
    return `<tr>
      <td>${escapeHtml(c.id)}</td>
      <td>${escapeHtml(c.legalName)}</td>
      <td>${escapeHtml(c.country)}</td>
      <td>${escapeHtml(ts.status)}</td>
      <td>${escapeHtml(ts.withholdingRateBps)} bps</td>
      <td>${escapeHtml(c.misclassDetermination || 'UNSCORED')} (${escapeHtml(c.misclassScore ?? 0)}/100)</td>
      <td>${escapeHtml(formatUsdCents(c.annualContractValueCents || 0))}</td>
    </tr>`;
  }).join('\n');

  const filingRows = summary1099.filings1099Nec.map((f) => `<tr>
    <td>${escapeHtml(f.form)}</td>
    <td>${escapeHtml(f.legalName)}</td>
    <td>${escapeHtml(f.tinMasked)}</td>
    <td>${escapeHtml(formatUsdCents(f.box1NonemployeeCompCents))}</td>
    <td>${escapeHtml(formatUsdCents(f.box4FederalTaxWithheldCents))}</td>
    <td>${f.filingRequired ? 'REPORTABLE' : 'BELOW $600'}</td>
    <td>${f.certified ? escapeHtml(f.certificate.certId) : 'PENDING'}</td>
  </tr>`).join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PayrollForge Global Contractor &amp; IRS 1099-NEC Compliance Dossier (${escapeHtml(taxYear)})</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body class="dossier-body">
  <main class="dossier-sheet">
    <header class="dossier-header">
      <h1>PayrollForge — Global Contractor &amp; IRS/IR35 Compliance Audit Dossier</h1>
      <p>Organization: <strong>${escapeHtml(state.organization?.name || 'Acme Labs Inc.')}</strong> | Tax Year: <strong>${escapeHtml(taxYear)}</strong> | Audit Chain: <strong>${chain.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(chain.count || 0)} entries)</strong></p>
      <p>Generated: ${escapeHtml(new Date().toISOString())}</p>
    </header>
    <section>
      <h2>1. Global Contractor Tax &amp; Misclassification Matrix</h2>
      <table class="dossier-table">
        <thead><tr><th>ID</th><th>Legal Name</th><th>Country</th><th>Tax Status</th><th>Withholding</th><th>Misclass Determination</th><th>Annual Spend</th></tr></thead>
        <tbody>${contractorRows}</tbody>
      </table>
    </section>
    <section>
      <h2>2. IRS Form 1099-NEC &amp; §3406 Backup Withholding Schedule (${escapeHtml(taxYear)})</h2>
      <p>Reportable 1099-NEC Contractors: <strong>${escapeHtml(summary1099.total1099ReportableCount)}</strong> | Total Box 1: <strong>${escapeHtml(formatUsdCents(summary1099.total1099Box1Cents))}</strong> | Total Box 4 Withheld: <strong>${escapeHtml(formatUsdCents(summary1099.total1099Box4WithheldCents))}</strong></p>
      <table class="dossier-table">
        <thead><tr><th>Form</th><th>Legal Name</th><th>TIN</th><th>Box 1 Comp</th><th>Box 4 Withheld</th><th>Threshold</th><th>Cert ID</th></tr></thead>
        <tbody>${filingRows}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const contractors = state.contractors || [];
  const criticalCount = contractors.filter((c) => c.misclassRiskTier === 'CRITICAL').length;
  const batches = state.payoutBatches || [];
  const certifiedBatches = batches.filter((b) => b.status === 'CERTIFIED').length;
  const totalGross = (state.invoices || []).reduce((s, i) => s + Number(i.grossUsdCents || 0), 0);
  const totalWithheld = (state.invoices || []).reduce((s, i) => s + Number(i.withheldUsdCents || 0), 0);
  const openDisputes = (state.disputes || []).filter((d) => d.status === 'OPEN').length;
  const vaultDocs = ((state.vault && state.vault.documents) || []).filter((d) => !d.shredded).length;

  return [
    '# HELP payrollforge_contractors_total Total active global contractors',
    '# TYPE payrollforge_contractors_total gauge',
    `payrollforge_contractors_total ${contractors.length}`,
    '# HELP payrollforge_misclass_critical_total Contractors with CRITICAL misclassification / INSIDE_IR35 risk',
    '# TYPE payrollforge_misclass_critical_total gauge',
    `payrollforge_misclass_critical_total ${criticalCount}`,
    '# HELP payrollforge_payout_batches_certified_total Certified Dual-Control payout batches',
    '# TYPE payrollforge_payout_batches_certified_total counter',
    `payrollforge_payout_batches_certified_total ${certifiedBatches}`,
    '# HELP payrollforge_gross_payouts_usd_cents Total gross contractor invoices in USD cents',
    '# TYPE payrollforge_gross_payouts_usd_cents gauge',
    `payrollforge_gross_payouts_usd_cents ${totalGross}`,
    '# HELP payrollforge_tax_withheld_usd_cents Total IRS §3406 / Chapter 3 tax withheld in USD cents',
    '# TYPE payrollforge_tax_withheld_usd_cents gauge',
    `payrollforge_tax_withheld_usd_cents ${totalWithheld}`,
    '# HELP payrollforge_open_disputes_total Open contractor payment disputes',
    '# TYPE payrollforge_open_disputes_total gauge',
    `payrollforge_open_disputes_total ${openDisputes}`,
    '# HELP payrollforge_vault_active_documents Active encrypted tax documents in 7-year vault',
    '# TYPE payrollforge_vault_active_documents gauge',
    `payrollforge_vault_active_documents ${vaultDocs}`,
    '',
  ].join('\n');
}

module.exports = {
  exportContractorsCsv,
  exportPayoutsCsv,
  export1099NecCsv,
  exportWithholdingJeCsv,
  renderAuditDossierHtml,
  renderPrometheusMetrics,
};
