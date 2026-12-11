'use strict';

const { verifyAuditChain, nowIso } = require('./security');
const { getTrialBalance } = require('./accounting-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function csvCell(val) {
  let s = val === null || val === undefined ? '' : String(val);
  if (/^[\s]*[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildCsvBuffer(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(lines.join('\r\n') + '\r\n', 'utf8')]);
}

function exportPayrollRegisterCsv(state, period) {
  const headers = [
    'Period',
    'PayrollRunId',
    'RepId',
    'RepName',
    'RepEmail',
    'PlanCode',
    'QuotaUSD',
    'CreditedAcvUSD',
    'AttainmentPct',
    'GrossCommissionUSD',
    'AdjustmentsUSD',
    'ClawbacksUSD',
    'DrawAdvanceUSD',
    'DrawRecoveryUSD',
    'NetPayoutUSD',
    'CertId'
  ];
  const stmts = state.statements.filter((s) => !period || s.period === period);
  const rows = stmts.map((s) => [
    s.period,
    s.payrollRunId,
    s.repId,
    s.repName,
    s.repEmail,
    s.planCode,
    (s.quotaCents / 100).toFixed(2),
    (s.creditedAcvCents / 100).toFixed(2),
    (s.attainmentBps / 100).toFixed(2),
    (s.grossCommissionCents / 100).toFixed(2),
    (s.disputeAdjustmentCents / 100).toFixed(2),
    (s.periodClawbackCents / 100).toFixed(2),
    (s.drawAdvanceCents / 100).toFixed(2),
    (s.drawRecoveryCents / 100).toFixed(2),
    (s.netPayoutCents / 100).toFixed(2),
    s.certId
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportAsc606JournalCsv(state, period) {
  const headers = ['JournalId', 'Period', 'Type', 'ReferenceId', 'AccountCode', 'AccountName', 'DebitUSD', 'CreditUSD', 'Memo'];
  const rows = [];
  for (const je of state.journalEntries) {
    if (period && je.period !== period) continue;
    for (const line of je.lines) {
      rows.push([
        je.id,
        je.period,
        je.type,
        je.referenceId,
        line.accountCode,
        line.accountName,
        (line.debitCents / 100).toFixed(2),
        (line.creditCents / 100).toFixed(2),
        je.memo
      ]);
    }
  }
  return buildCsvBuffer(headers, rows);
}

function exportDealsLedgerCsv(state, period) {
  const headers = [
    'DealId',
    'Period',
    'CloseDate',
    'CustomerName',
    'AcvUSD',
    'TermMonths',
    'Status',
    'RepName',
    'Role',
    'SplitPct',
    'CreditedAcvUSD',
    'TotalCommissionUSD'
  ];
  const rows = [];
  for (const deal of state.deals) {
    if (period && deal.period !== period) continue;
    for (const a of deal.allocations) {
      rows.push([
        deal.id,
        deal.period,
        deal.closeDate,
        deal.customerName,
        (deal.acvCents / 100).toFixed(2),
        deal.termMonths,
        deal.status,
        a.repName,
        a.role,
        (a.splitBps / 100).toFixed(2),
        (a.creditedAcvCents / 100).toFixed(2),
        (a.totalCommissionCents / 100).toFixed(2)
      ]);
    }
  }
  return buildCsvBuffer(headers, rows);
}

function escapeHtml(str) {
  return String(str === null || str === undefined ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function usd(cents) {
  return `$${(Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function exportExecutiveAuditPackHtml(state, period) {
  const targetPeriod = period || (state.payrollRuns[state.payrollRuns.length - 1] && state.payrollRuns[state.payrollRuns.length - 1].period) || nowIso().slice(0, 7);
  const tb = getTrialBalance(state);
  const audit = verifyAuditChain(state.auditLog);
  const runs = state.payrollRuns.filter((r) => !period || r.period === period);
  const stmts = state.statements.filter((s) => !period || s.period === period);

  const runRows = runs.map((r) => `
    <tr>
      <td>${escapeHtml(r.id)}</td>
      <td>${escapeHtml(r.period)}</td>
      <td>${escapeHtml(r.status)}</td>
      <td>${escapeHtml(r.preparedBy)}</td>
      <td>${escapeHtml(r.approvedBy || 'Pending')}</td>
      <td>${escapeHtml(usd(r.totalGrossCommissionCents))}</td>
      <td>${escapeHtml(usd(r.totalNetPayoutCents))}</td>
      <td>${escapeHtml(r.certId || '—')}</td>
    </tr>`).join('');

  const stmtRows = stmts.map((s) => `
    <tr>
      <td>${escapeHtml(s.repName)}</td>
      <td>${escapeHtml(s.planCode)}</td>
      <td>${escapeHtml(usd(s.creditedAcvCents))}</td>
      <td>${escapeHtml((s.attainmentBps / 100).toFixed(1) + '%')}</td>
      <td>${escapeHtml(usd(s.grossCommissionCents))}</td>
      <td>${escapeHtml(usd(s.periodClawbackCents))}</td>
      <td>${escapeHtml(usd(s.netPayoutCents))}</td>
    </tr>`).join('');

  const tbRows = tb.accounts.map((a) => `
    <tr>
      <td>${escapeHtml(a.accountCode)}</td>
      <td>${escapeHtml(a.accountName)}</td>
      <td>${escapeHtml(usd(a.debitCents))}</td>
      <td>${escapeHtml(usd(a.creditCents))}</td>
      <td>${escapeHtml(usd(a.netBalanceCents))}</td>
    </tr>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>CommishForge Executive Payroll &amp; ASC 606 Audit Pack — ${escapeHtml(targetPeriod)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-pack">
  <main class="pack-sheet">
    <header class="pack-header">
      <h1>${escapeHtml(state.workspace.companyName)}</h1>
      <p class="pack-subtitle">Executive Sales Commission Payroll &amp; ASC 606 Audit Pack — Period ${escapeHtml(targetPeriod)}</p>
      <p class="pack-meta">Generated: ${escapeHtml(nowIso())} | Audit Chain: ${audit.valid ? 'VERIFIED' : 'TAMPERED'} (${escapeHtml(audit.totalEntries || 0)} entries) | ASC 606 Trial Balance: ${tb.balanced ? 'BALANCED (0 drift)' : 'OUT OF BALANCE'}</p>
    </header>
    <section class="pack-section">
      <h2>1. Payroll Runs &amp; Dual-Control Approvals</h2>
      <table class="data-table">
        <thead><tr><th>Run ID</th><th>Period</th><th>Status</th><th>Prepared By</th><th>Approved By</th><th>Gross Comm</th><th>Net Payout</th><th>CMPL1 Cert</th></tr></thead>
        <tbody>${runRows || '<tr><td colspan="8">No payroll runs in period</td></tr>'}</tbody>
      </table>
    </section>
    <section class="pack-section">
      <h2>2. Rep Commission Statements</h2>
      <table class="data-table">
        <thead><tr><th>Sales Rep</th><th>Plan</th><th>Credited ACV</th><th>Attainment</th><th>Gross Comm</th><th>Clawbacks</th><th>Net Payout</th></tr></thead>
        <tbody>${stmtRows || '<tr><td colspan="7">No statements in period</td></tr>'}</tbody>
      </table>
    </section>
    <section class="pack-section">
      <h2>3. ASC 606 Commission Capitalization Trial Balance</h2>
      <table class="data-table">
        <thead><tr><th>Account</th><th>Name</th><th>Total Debits</th><th>Total Credits</th><th>Net Balance</th></tr></thead>
        <tbody>${tbRows || '<tr><td colspan="5">No journal entries</td></tr>'}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

function exportPrometheusMetrics(state) {
  const tb = getTrialBalance(state);
  const openDisputes = state.disputes.filter((d) => d.status === 'open' || d.status === 'under_review').length;
  const totalAcv = state.deals.reduce((acc, d) => acc + d.acvCents, 0);
  const totalComm = state.deals.reduce((acc, d) => acc + d.totalCommissionCents, 0);
  const lines = [
    '# HELP commishforge_reps_total Total sales reps',
    '# TYPE commishforge_reps_total gauge',
    `commishforge_reps_total ${state.reps.length}`,
    '# HELP commishforge_deals_total Total booked deals',
    '# TYPE commishforge_deals_total counter',
    `commishforge_deals_total ${state.deals.length}`,
    '# HELP commishforge_booked_acv_cents Total booked ACV in integer cents',
    '# TYPE commishforge_booked_acv_cents counter',
    `commishforge_booked_acv_cents ${totalAcv}`,
    '# HELP commishforge_earned_commission_cents Total earned commission in integer cents',
    '# TYPE commishforge_earned_commission_cents counter',
    `commishforge_earned_commission_cents ${totalComm}`,
    '# HELP commishforge_open_disputes Open commission disputes',
    '# TYPE commishforge_open_disputes gauge',
    `commishforge_open_disputes ${openDisputes}`,
    '# HELP commishforge_asc606_balanced Whether ASC 606 double-entry trial balance is zero-drift (1=balanced)',
    '# TYPE commishforge_asc606_balanced gauge',
    `commishforge_asc606_balanced ${tb.balanced ? 1 : 0}`,
    '# HELP commishforge_audit_entries_total Total SHA-256 hash-chained audit entries',
    '# TYPE commishforge_audit_entries_total counter',
    `commishforge_audit_entries_total ${state.auditLog.length}`
  ];
  return lines.join('\n') + '\n';
}

function exportForensicBundle(state) {
  return {
    exportedAt: nowIso(),
    companyName: state.workspace.companyName,
    auditVerification: verifyAuditChain(state.auditLog),
    asc606TrialBalance: getTrialBalance(state),
    counts: {
      plans: state.plans.length,
      reps: state.reps.length,
      deals: state.deals.length,
      clawbacks: state.clawbacks.length,
      payrollRuns: state.payrollRuns.length,
      statements: state.statements.length,
      disputes: state.disputes.length,
      waivers: state.waivers.length,
      certificates: state.certificates.length
    },
    certificates: state.certificates,
    auditLog: state.auditLog
  };
}

module.exports = {
  exportPayrollRegisterCsv,
  exportAsc606JournalCsv,
  exportDealsLedgerCsv,
  exportExecutiveAuditPackHtml,
  exportPrometheusMetrics,
  exportForensicBundle
};
