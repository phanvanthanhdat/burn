'use strict';

const { computeEliminationAndNetting, computePortfolioSummary } = require('./tp-engine');
const { computeCbcrSummary } = require('./entity-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function sanitizeCsvCell(raw) {
  let str = raw === null || raw === undefined ? '' : String(raw);
  // Neutralize Excel/CSV formula injection prefixes (=, +, -, @, \t, \r)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    str = `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildCsvBuffer(headers, rows) {
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(sanitizeCsvCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function escapeHtml(raw) {
  return String(raw === null || raw === undefined ? '' : raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtUsd(cents) {
  const n = Number(cents || 0);
  const sign = n < 0 ? '-' : '';
  return `${sign}$${(Math.abs(n) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function fmtBps(bps) {
  return `${(Number(bps || 0) / 100).toFixed(2)}%`;
}

function exportTransactionsCsv(state, period = null, entityScope = null) {
  const txs = (state.transactions || []).filter((t) => {
    if (period && t.period !== period) return false;
    if (entityScope && !entityScope.includes(t.providerEntityId) && !entityScope.includes(t.recipientEntityId)) return false;
    return true;
  });
  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));
  const headers = [
    'TransactionId',
    'Period',
    'ProviderEntity',
    'RecipientEntity',
    'TxType',
    'OecdMethod',
    'Currency',
    'BaseUsdCents',
    'BilledUsdCents',
    'WhtUsdCents',
    'NetCashPayableUsdCents',
    'ActualPliBps',
    'BenchmarkQ1Bps',
    'BenchmarkMedianBps',
    'BenchmarkQ3Bps',
    'Verdict',
    'MedianAdjustmentUsdCents',
    'EliminationDriftUsdCents',
    'Description',
  ];
  const rows = txs.map((t) => [
    t.id,
    t.period,
    entityMap.get(t.providerEntityId)?.name || t.providerEntityId,
    entityMap.get(t.recipientEntityId)?.name || t.recipientEntityId,
    t.txType,
    t.method,
    t.currency,
    t.baseUsdCents,
    t.billedUsdCents,
    t.whtUsdCents,
    t.netCashPayableUsdCents,
    t.actualPliBps,
    t.benchmarkEval.q1Bps,
    t.benchmarkEval.medianBps,
    t.benchmarkEval.q3Bps,
    t.benchmarkEval.verdict,
    t.benchmarkEval.medianAdjustmentUsdCents,
    t.eliminationDriftUsdCents,
    t.description,
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportEliminationsCsv(state, period, entityScope = null) {
  const elim = computeEliminationAndNetting(state, period, entityScope);
  const headers = [
    'JEId',
    'Period',
    'TxId',
    'Category',
    'DebitAccount',
    'CreditAccount',
    'DebitUsdCents',
    'CreditUsdCents',
    'Balanced',
  ];
  const rows = elim.journalEntries.map((je) => [
    je.jeId,
    period,
    je.txId,
    je.category,
    je.debitAccount,
    je.creditAccount,
    je.debitUsdCents,
    je.creditUsdCents,
    je.balanced ? 'TRUE' : 'FALSE',
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportCbcrCsv(state, period, entityScope = null) {
  const cbcr = computeCbcrSummary(state, period, entityScope);
  const headers = [
    'Period',
    'Country',
    'CountryName',
    'Regime',
    'Entities',
    'Headcount',
    'ThirdPartyRevenueUsdCents',
    'RelatedPartyRevenueUsdCents',
    'RelatedPartyExpenseUsdCents',
    'TotalRevenueUsdCents',
    'TangibleAssetsUsdCents',
    'IncomeTaxPaidUsdCents',
    'LocalFileRequired',
  ];
  const rows = cbcr.jurisdictions.map((j) => [
    cbcr.period,
    j.country,
    j.countryName,
    j.regime,
    j.entityNames.join(' | '),
    j.headcount,
    j.thirdPartyRevenueUsdCents,
    j.relatedPartyRevenueUsdCents,
    j.relatedPartyExpenseUsdCents,
    j.totalRevenueUsdCents,
    j.tangibleAssetsUsdCents,
    j.incomeTaxPaidUsdCents,
    j.localFileRequired ? 'YES' : 'NO',
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportLocalFileHtml(state, period, entityScope = null) {
  const elim = computeEliminationAndNetting(state, period, entityScope);
  const cbcr = computeCbcrSummary(state, period, entityScope);
  const lf = (state.localFiles || []).find((x) => x.period === period);
  const txs = (state.transactions || []).filter((t) => {
    if (t.period !== period) return false;
    if (entityScope && !entityScope.includes(t.providerEntityId) && !entityScope.includes(t.recipientEntityId)) return false;
    return true;
  });
  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));

  const txRowsHtml = txs
    .map(
      (t) => `<tr>
        <td>${escapeHtml(t.id)}</td>
        <td>${escapeHtml(entityMap.get(t.providerEntityId)?.name || t.providerEntityId)} &rarr; ${escapeHtml(entityMap.get(t.recipientEntityId)?.name || t.recipientEntityId)}</td>
        <td>${escapeHtml(t.method)}</td>
        <td>${escapeHtml(fmtUsd(t.billedUsdCents))}</td>
        <td>${escapeHtml(fmtBps(t.actualPliBps))}</td>
        <td>[${escapeHtml(fmtBps(t.benchmarkEval.q1Bps))} &ndash; ${escapeHtml(fmtBps(t.benchmarkEval.q3Bps))}]</td>
        <td>${escapeHtml(t.benchmarkEval.verdict)}</td>
        <td>${escapeHtml(t.description)}</td>
      </tr>`
    )
    .join('');

  const jeRowsHtml = elim.journalEntries
    .map(
      (je) => `<tr>
        <td>${escapeHtml(je.jeId)}</td>
        <td>${escapeHtml(je.category)}</td>
        <td>${escapeHtml(je.debitAccount)}</td>
        <td>${escapeHtml(je.creditAccount)}</td>
        <td>${escapeHtml(fmtUsd(je.debitUsdCents))}</td>
        <td>${escapeHtml(fmtUsd(je.creditUsdCents))}</td>
        <td>${je.balanced ? 'BALANCED' : 'DRIFT'}</td>
      </tr>`
    )
    .join('');

  const cbcrRowsHtml = cbcr.jurisdictions
    .map(
      (j) => `<tr>
        <td>${escapeHtml(j.country)} (${escapeHtml(j.countryName)})</td>
        <td>${escapeHtml(j.regime)}</td>
        <td>${escapeHtml(j.headcount)}</td>
        <td>${escapeHtml(fmtUsd(j.thirdPartyRevenueUsdCents))}</td>
        <td>${escapeHtml(fmtUsd(j.relatedPartyRevenueUsdCents))}</td>
        <td>${escapeHtml(fmtUsd(j.incomeTaxPaidUsdCents))}</td>
        <td>${j.localFileRequired ? 'REQUIRED' : 'EXEMPT'}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TransferForge OECD BEPS Action 13 Local File &amp; Elimination Pack — ${escapeHtml(period)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-pack">
  <main class="pack-sheet">
    <h1>OECD BEPS Action 13 Local File &amp; Consolidation Elimination Evidence Pack</h1>
    <p><strong>Fiscal Period:</strong> ${escapeHtml(period)} | <strong>Status:</strong> ${escapeHtml(lf ? lf.status : 'DRAFT')} | <strong>Zero-Drift Balance:</strong> ${elim.zeroDrift ? 'VERIFIED' : 'IMBALANCE'}</p>
    <p><strong>Gross Intercompany Volume:</strong> ${escapeHtml(fmtUsd(elim.totalGrossVolumeUsdCents))} | <strong>Net Wire Settlements:</strong> ${escapeHtml(fmtUsd(elim.totalNetSettlementUsdCents))} | <strong>WHT Accrued:</strong> ${escapeHtml(fmtUsd(elim.totalWhtUsdCents))}</p>
    ${lf && lf.certificate ? `<p><strong>Ed25519 TPLC1 Seal KID:</strong> <code>${escapeHtml(lf.certificate.kid)}</code> | <strong>Dossier SHA-256:</strong> <code>${escapeHtml(lf.dossierSha256)}</code></p>` : ''}

    <h2>1. Controlled Intercompany Transactions &amp; Arm's-Length IQR Evaluation</h2>
    <table>
      <thead>
        <tr><th>Tx ID</th><th>Counterparties</th><th>OECD Method</th><th>Billed (USD)</th><th>Actual PLI</th><th>Benchmark IQR</th><th>Verdict</th><th>Description</th></tr>
      </thead>
      <tbody>${txRowsHtml}</tbody>
    </table>

    <h2>2. Balanced Consolidation Elimination Journal Entries</h2>
    <table>
      <thead>
        <tr><th>JE ID</th><th>Category</th><th>Debit Account</th><th>Credit Account</th><th>Debit</th><th>Credit</th><th>Check</th></tr>
      </thead>
      <tbody>${jeRowsHtml}</tbody>
    </table>

    <h2>3. Country-by-Country Reporting (CbCR — OECD BEPS Action 13 Table 1)</h2>
    <table>
      <thead>
        <tr><th>Jurisdiction</th><th>Statutory Regime</th><th>FTEs</th><th>3rd-Party Revenue</th><th>Related-Party Revenue</th><th>CIT Paid</th><th>Local File</th></tr>
      </thead>
      <tbody>${cbcrRowsHtml}</tbody>
    </table>
  </main>
</body>
</html>`;
}

function buildPrometheusMetrics(state) {
  const summary = computePortfolioSummary(state);
  const lines = [
    '# HELP transferforge_entities_total Registered corporate group legal entities',
    '# TYPE transferforge_entities_total gauge',
    `transferforge_entities_total ${summary.entityCount}`,
    '# HELP transferforge_agreements_total Active intercompany agreements',
    '# TYPE transferforge_agreements_total gauge',
    `transferforge_agreements_total ${summary.agreementCount}`,
    '# HELP transferforge_transactions_total Recorded intercompany transactions',
    '# TYPE transferforge_transactions_total gauge',
    `transferforge_transactions_total ${summary.transactionCount}`,
    '# HELP transferforge_out_of_range_transactions_total Out-of-IQR intercompany transactions',
    '# TYPE transferforge_out_of_range_transactions_total gauge',
    `transferforge_out_of_range_transactions_total ${summary.outOfRangeCount}`,
    '# HELP transferforge_compliance_score_bps Transfer pricing arm-length compliance score in basis points',
    '# TYPE transferforge_compliance_score_bps gauge',
    `transferforge_compliance_score_bps ${summary.complianceScoreBps}`,
    '# HELP transferforge_gross_volume_usd_cents Total intercompany transaction volume in USD cents',
    '# TYPE transferforge_gross_volume_usd_cents gauge',
    `transferforge_gross_volume_usd_cents ${summary.totalGrossVolumeUsdCents}`,
    '# HELP transferforge_tax_exposure_usd_cents Estimated primary tax adjustment exposure in USD cents',
    '# TYPE transferforge_tax_exposure_usd_cents gauge',
    `transferforge_tax_exposure_usd_cents ${summary.totalTaxExposureUsdCents}`,
    '# HELP transferforge_penalty_exposure_usd_cents Estimated statutory valuation penalty exposure in USD cents',
    '# TYPE transferforge_penalty_exposure_usd_cents gauge',
    `transferforge_penalty_exposure_usd_cents ${summary.totalPenaltyExposureUsdCents}`,
    '# HELP transferforge_audit_freeze_active Global tax audit freeze status (1=active, 0=inactive)',
    '# TYPE transferforge_audit_freeze_active gauge',
    `transferforge_audit_freeze_active ${summary.globalAuditFreeze ? 1 : 0}`,
    '# HELP transferforge_audit_log_entries_total Total tamper-evident SHA-256 audit log entries',
    '# TYPE transferforge_audit_log_entries_total counter',
    `transferforge_audit_log_entries_total ${(state.auditLog || []).length}`,
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  exportTransactionsCsv,
  exportEliminationsCsv,
  exportCbcrCsv,
  exportLocalFileHtml,
  buildPrometheusMetrics,
};
