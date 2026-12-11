'use strict';

const { compileFootnoteDisclosures, generateJournalEntriesForPeriod } = require('./ledger-engine');
const { verifyAuditChain, getJwks } = require('./security');

const UTF8_BOM = '\uFEFF';

function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  // Neutralize CSV/Excel formula injection (=, +, -, @, TAB, CR)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtMoney(cents) {
  const neg = cents < 0;
  const abs = Math.abs(Number(cents || 0));
  return `${neg ? '-' : ''}$${(abs / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function buildSchedulesCsv(state, entityId = null) {
  const header = [
    'EntityId',
    'LeaseId',
    'ContractCode',
    'LeaseName',
    'Standard',
    'Classification',
    'Period',
    'PeriodYm',
    'CashPaymentCents',
    'BeginningLiabilityCents',
    'InterestExpenseCents',
    'LiabilityReductionCents',
    'EndingLiabilityCents',
    'ShortTermLiabilityCents',
    'LongTermLiabilityCents',
    'BeginningRouAssetCents',
    'RouAmortizationCents',
    'EndingRouAssetCents',
    'TotalLeaseExpenseCents',
  ];
  const lines = [header.map(csvCell).join(',')];
  const leases = (state.leases || []).filter((l) => !entityId || l.entityId === entityId);
  for (const lease of leases) {
    for (const r of lease.schedule) {
      lines.push(
        [
          lease.entityId,
          lease.id,
          lease.contractCode,
          lease.name,
          lease.standard,
          lease.classification,
          r.period,
          r.periodYm,
          r.cashPaymentCents,
          r.beginningLiabilityCents,
          r.interestExpenseCents,
          r.liabilityReductionCents,
          r.endingLiabilityCents,
          r.shortTermLiabilityCents,
          r.longTermLiabilityCents,
          r.beginningRouAssetCents,
          r.rouAmortizationCents,
          r.endingRouAssetCents,
          r.totalLeaseExpenseCents,
        ]
          .map(csvCell)
          .join(',')
      );
    }
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function buildJournalEntriesCsv(state, entityId, periodYm) {
  const batch = generateJournalEntriesForPeriod(state, entityId, periodYm);
  const header = [
    'EntityId',
    'PeriodYm',
    'JournalEntryId',
    'ContractCode',
    'EntryType',
    'GLAccount',
    'AccountName',
    'DebitCents',
    'CreditCents',
    'Memo',
  ];
  const lines = [header.map(csvCell).join(',')];
  for (const je of batch.entries) {
    for (const line of je.lines) {
      lines.push(
        [
          je.entityId,
          je.periodYm,
          je.id,
          je.contractCode,
          je.entryType,
          line.account,
          line.accountName,
          line.debitCents,
          line.creditCents,
          line.memo,
        ]
          .map(csvCell)
          .join(',')
      );
    }
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function buildMaturityFootnoteCsv(state, entityId, asOfPeriodYm) {
  const fn = compileFootnoteDisclosures(state, entityId, asOfPeriodYm);
  const rows = [
    ['Section', 'Metric', 'AmountCents', 'Formatted'],
    ['LeaseCost', 'Operating Lease Cost', fn.leaseCostSummary.operatingLeaseCostCents, fmtMoney(fn.leaseCostSummary.operatingLeaseCostCents)],
    ['LeaseCost', 'Finance Lease ROU Amortization', fn.leaseCostSummary.financeRouAmortizationCostCents, fmtMoney(fn.leaseCostSummary.financeRouAmortizationCostCents)],
    ['LeaseCost', 'Finance Lease Interest Cost', fn.leaseCostSummary.financeInterestCostCents, fmtMoney(fn.leaseCostSummary.financeInterestCostCents)],
    ['LeaseCost', 'Short-Term / Low-Value Lease Cost', fn.leaseCostSummary.shortTermLowValueCostCents, fmtMoney(fn.leaseCostSummary.shortTermLowValueCostCents)],
    ['BalanceSheet', 'Total ROU Assets', fn.balanceSheetSummary.totalRouAssetCents, fmtMoney(fn.balanceSheetSummary.totalRouAssetCents)],
    ['BalanceSheet', 'Short-Term Lease Liability', fn.balanceSheetSummary.totalShortTermLiabilityCents, fmtMoney(fn.balanceSheetSummary.totalShortTermLiabilityCents)],
    ['BalanceSheet', 'Long-Term Lease Liability', fn.balanceSheetSummary.totalLongTermLiabilityCents, fmtMoney(fn.balanceSheetSummary.totalLongTermLiabilityCents)],
    ['BalanceSheet', 'Total Lease Liability', fn.balanceSheetSummary.totalLeaseLiabilityCents, fmtMoney(fn.balanceSheetSummary.totalLeaseLiabilityCents)],
    ['Maturity', 'Year 1', fn.maturityAnalysis.year1Cents, fmtMoney(fn.maturityAnalysis.year1Cents)],
    ['Maturity', 'Year 2', fn.maturityAnalysis.year2Cents, fmtMoney(fn.maturityAnalysis.year2Cents)],
    ['Maturity', 'Year 3', fn.maturityAnalysis.year3Cents, fmtMoney(fn.maturityAnalysis.year3Cents)],
    ['Maturity', 'Year 4', fn.maturityAnalysis.year4Cents, fmtMoney(fn.maturityAnalysis.year4Cents)],
    ['Maturity', 'Year 5', fn.maturityAnalysis.year5Cents, fmtMoney(fn.maturityAnalysis.year5Cents)],
    ['Maturity', 'Thereafter', fn.maturityAnalysis.thereafterCents, fmtMoney(fn.maturityAnalysis.thereafterCents)],
    ['Maturity', 'Total Undiscounted Lease Payments', fn.maturityAnalysis.totalUndiscountedFuturePaymentsCents, fmtMoney(fn.maturityAnalysis.totalUndiscountedFuturePaymentsCents)],
    ['Maturity', 'Less: Imputed Interest', -fn.maturityAnalysis.lessImputedInterestCents, fmtMoney(-fn.maturityAnalysis.lessImputedInterestCents)],
    ['Maturity', 'Reconciled Present Value Lease Liability', fn.maturityAnalysis.reconciledLeaseLiabilityCents, fmtMoney(fn.maturityAnalysis.reconciledLeaseLiabilityCents)],
  ];
  return UTF8_BOM + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function buildAuditPackHtml(state, entityId, asOfPeriodYm) {
  const fn = compileFootnoteDisclosures(state, entityId, asOfPeriodYm);
  const leases = (state.leases || []).filter((l) => l.entityId === entityId);
  const chain = verifyAuditChain(state.auditLog || []);
  const leaseRowsHtml = leases
    .map(
      (l) => `<tr>
        <td>${escapeHtml(l.contractCode)}</td>
        <td>${escapeHtml(l.name)}</td>
        <td>${escapeHtml(l.lessorName)}</td>
        <td>${escapeHtml(l.standard)}</td>
        <td>${escapeHtml(l.classification)}</td>
        <td>${escapeHtml((l.ibrBps / 100).toFixed(2))}%</td>
        <td>${escapeHtml(fmtMoney(l.initialRouAssetCents))}</td>
        <td>${escapeHtml(fmtMoney(l.initialLiabilityCents))}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>LeaseForge ASC 842 / IFRS 16 Footnote Pack - ${escapeHtml(fn.entityName)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="a4-print-body">
  <main class="a4-sheet">
    <h1>ASC 842 / IFRS 16 Lease Accounting Audit Workpaper Pack</h1>
    <p><strong>Entity:</strong> ${escapeHtml(fn.entityName)} (${escapeHtml(fn.entityId)}) | <strong>As-Of Period:</strong> ${escapeHtml(fn.asOfPeriodYm)} | <strong>Standard:</strong> ${escapeHtml(fn.standard)}</p>
    <p><strong>Audit Chain Integrity:</strong> ${chain.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(chain.count)} entries) | <strong>Maturity Reconciliation:</strong> ${fn.maturityAnalysis.reconcilesExactToBalanceSheet ? 'EXACT ZERO-DRIFT' : 'VARIANCE'}</p>
    <h2>1. Balance Sheet &amp; Lease Cost Disclosure</h2>
    <table class="a4-table">
      <thead><tr><th>Disclosure Metric</th><th>Amount (${escapeHtml(fn.currency)})</th></tr></thead>
      <tbody>
        <tr><td>Operating ROU Assets</td><td>${escapeHtml(fmtMoney(fn.balanceSheetSummary.operatingRouAssetCents))}</td></tr>
        <tr><td>Finance ROU Assets</td><td>${escapeHtml(fmtMoney(fn.balanceSheetSummary.financeRouAssetCents))}</td></tr>
        <tr><td>Total Short-Term Lease Liability</td><td>${escapeHtml(fmtMoney(fn.balanceSheetSummary.totalShortTermLiabilityCents))}</td></tr>
        <tr><td>Total Long-Term Lease Liability</td><td>${escapeHtml(fmtMoney(fn.balanceSheetSummary.totalLongTermLiabilityCents))}</td></tr>
        <tr><td>Total Lease Liability</td><td>${escapeHtml(fmtMoney(fn.balanceSheetSummary.totalLeaseLiabilityCents))}</td></tr>
        <tr><td>Weighted-Average Remaining Term</td><td>${escapeHtml(fn.weightedAverages.combinedRemainingTermMonths)} months</td></tr>
        <tr><td>Weighted-Average Discount Rate (IBR)</td><td>${escapeHtml((fn.weightedAverages.combinedDiscountRateBps / 100).toFixed(2))}%</td></tr>
      </tbody>
    </table>
    <h2>2. 5-Year Undiscounted Lease Liability Maturity Analysis</h2>
    <table class="a4-table">
      <thead><tr><th>Maturity Horizon</th><th>Undiscounted Cash Flows</th></tr></thead>
      <tbody>
        <tr><td>Year 1</td><td>${escapeHtml(fmtMoney(fn.maturityAnalysis.year1Cents))}</td></tr>
        <tr><td>Year 2</td><td>${escapeHtml(fmtMoney(fn.maturityAnalysis.year2Cents))}</td></tr>
        <tr><td>Year 3</td><td>${escapeHtml(fmtMoney(fn.maturityAnalysis.year3Cents))}</td></tr>
        <tr><td>Year 4</td><td>${escapeHtml(fmtMoney(fn.maturityAnalysis.year4Cents))}</td></tr>
        <tr><td>Year 5</td><td>${escapeHtml(fmtMoney(fn.maturityAnalysis.year5Cents))}</td></tr>
        <tr><td>Thereafter</td><td>${escapeHtml(fmtMoney(fn.maturityAnalysis.thereafterCents))}</td></tr>
        <tr><td><strong>Total Undiscounted Lease Payments</strong></td><td><strong>${escapeHtml(fmtMoney(fn.maturityAnalysis.totalUndiscountedFuturePaymentsCents))}</strong></td></tr>
        <tr><td>Less: Imputed Interest</td><td>${escapeHtml(fmtMoney(-fn.maturityAnalysis.lessImputedInterestCents))}</td></tr>
        <tr><td><strong>Total Present Value Lease Liability</strong></td><td><strong>${escapeHtml(fmtMoney(fn.maturityAnalysis.reconciledLeaseLiabilityCents))}</strong></td></tr>
      </tbody>
    </table>
    <h2>3. Lease Portfolio Schedule</h2>
    <table class="a4-table">
      <thead><tr><th>Code</th><th>Name</th><th>Lessor</th><th>Std</th><th>Class</th><th>IBR</th><th>Initial ROU</th><th>Initial Liab</th></tr></thead>
      <tbody>${leaseRowsHtml}</tbody>
    </table>
  </main>
</body>
</html>`;
}

function buildSingleLeaseWorkpaperHtml(lease) {
  const rowsHtml = lease.schedule
    .map(
      (r) => `<tr>
        <td>${escapeHtml(r.period)}</td>
        <td>${escapeHtml(r.periodYm)}</td>
        <td>${escapeHtml(fmtMoney(r.cashPaymentCents))}</td>
        <td>${escapeHtml(fmtMoney(r.interestExpenseCents))}</td>
        <td>${escapeHtml(fmtMoney(r.endingLiabilityCents))}</td>
        <td>${escapeHtml(fmtMoney(r.rouAmortizationCents))}</td>
        <td>${escapeHtml(fmtMoney(r.endingRouAssetCents))}</td>
        <td>${escapeHtml(fmtMoney(r.totalLeaseExpenseCents))}</td>
      </tr>`
    )
    .join('\n');
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Lease Workpaper - ${escapeHtml(lease.contractCode)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="a4-print-body">
  <main class="a4-sheet">
    <h1>Lease Amortization Workpaper: ${escapeHtml(lease.contractCode)} — ${escapeHtml(lease.name)}</h1>
    <p><strong>Lessor:</strong> ${escapeHtml(lease.lessorName)} | <strong>Standard:</strong> ${escapeHtml(lease.standard)} | <strong>Classification:</strong> ${escapeHtml(lease.classification)} | <strong>IBR:</strong> ${escapeHtml((lease.ibrBps / 100).toFixed(2))}% | <strong>Version:</strong> v${escapeHtml(lease.version)}</p>
    <p><strong>Schedule SHA-256:</strong> ${escapeHtml(lease.scheduleSha256 || '')}</p>
    <table class="a4-table">
      <thead><tr><th>#</th><th>Period</th><th>Payment</th><th>Interest</th><th>Ending Liab</th><th>ROU Amort</th><th>Ending ROU</th><th>Total Expense</th></tr></thead>
      <tbody>${rowsHtml}</tbody>
    </table>
  </main>
</body>
</html>`;
}

function buildForensicJson(state) {
  return {
    exportedAt: new Date().toISOString(),
    product: 'LeaseForge',
    version: '1.0.0',
    jwks: getJwks(state),
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    entities: state.entities || [],
    leaseCount: (state.leases || []).length,
    leases: state.leases || [],
    periodCloses: state.periodCloses || [],
    waivers: state.waivers || [],
    radarHistory: state.radarHistory || [],
    auditLog: state.auditLog || [],
  };
}

function buildPrometheusMetrics(state) {
  const leases = state.leases || [];
  const activeLeases = leases.filter((l) => l.status === 'ACTIVE').length;
  const lockedCloses = (state.periodCloses || []).filter((c) => c.status === 'LOCKED').length;
  const pendingMods = leases.reduce(
    (s, l) => s + (l.modifications || []).filter((m) => m.status === 'PENDING_APPROVAL').length,
    0
  );
  const totalInitialLiab = leases.reduce((s, l) => s + Number(l.initialLiabilityCents || 0), 0);
  const totalInitialRou = leases.reduce((s, l) => s + Number(l.initialRouAssetCents || 0), 0);
  const lines = [
    '# HELP leaseforge_entities_total Total registered legal entities',
    '# TYPE leaseforge_entities_total gauge',
    `leaseforge_entities_total ${(state.entities || []).length}`,
    '# HELP leaseforge_leases_total Total leases tracked',
    '# TYPE leaseforge_leases_total gauge',
    `leaseforge_leases_total ${leases.length}`,
    '# HELP leaseforge_leases_active Active leases count',
    '# TYPE leaseforge_leases_active gauge',
    `leaseforge_leases_active ${activeLeases}`,
    '# HELP leaseforge_period_closes_locked Locked dual-control period closes',
    '# TYPE leaseforge_period_closes_locked gauge',
    `leaseforge_period_closes_locked ${lockedCloses}`,
    '# HELP leaseforge_pending_modifications Pending material lease modifications',
    '# TYPE leaseforge_pending_modifications gauge',
    `leaseforge_pending_modifications ${pendingMods}`,
    '# HELP leaseforge_initial_liability_cents Sum of initial lease liabilities in cents',
    '# TYPE leaseforge_initial_liability_cents gauge',
    `leaseforge_initial_liability_cents ${totalInitialLiab}`,
    '# HELP leaseforge_initial_rou_cents Sum of initial ROU assets in cents',
    '# TYPE leaseforge_initial_rou_cents gauge',
    `leaseforge_initial_rou_cents ${totalInitialRou}`,
    '# HELP leaseforge_audit_log_entries Total tamper-evident audit entries',
    '# TYPE leaseforge_audit_log_entries counter',
    `leaseforge_audit_log_entries ${(state.auditLog || []).length}`,
  ];
  return lines.join('\n') + '\n';
}

module.exports = {
  buildSchedulesCsv,
  buildJournalEntriesCsv,
  buildMaturityFootnoteCsv,
  buildAuditPackHtml,
  buildSingleLeaseWorkpaperHtml,
  buildForensicJson,
  buildPrometheusMetrics,
};
