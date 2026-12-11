'use strict';

const { sha256Hex, canAccessState } = require('./security');
const { evaluateProjectIraPwa } = require('./ira-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function csvCell(value) {
  let s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildBomCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  const body = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
  return Buffer.concat([UTF8_BOM, body]);
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtUsd(centsStr) {
  const val = BigInt(centsStr || '0');
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const whole = abs / 100n;
  const frac = (abs % 100n).toString().padStart(2, '0');
  return `${neg ? '-' : ''}$${whole.toLocaleString('en-US')}.${frac}`;
}

function fmtHours(hoursHStr) {
  const val = BigInt(hoursHStr || '0');
  const whole = val / 100n;
  const frac = (val % 100n).toString().padStart(2, '0');
  return `${whole}.${frac}`;
}

function exportPayrollsCsv(state, actor) {
  const payrolls = (state.payrolls || []).filter((p) => canAccessState(actor, p.stateCode));
  const headers = [
    'Payroll ID',
    'Payroll #',
    'Project Code',
    'State',
    'Regime',
    'Subcontractor',
    'Week Ending',
    'Status',
    'No Work Performed',
    'Total Hours',
    'Apprentice Hours',
    'Paid Gross Cash',
    'Paid Fringe Trust',
    'Total Underpayment',
    'Restitution Cured',
    'Cert Prefix',
  ];
  const rows = payrolls.map((p) => [
    p.id,
    p.payrollNumber,
    p.projectCode,
    p.stateCode,
    p.regimeCode,
    p.subcontractorName,
    p.weekEndingDate,
    p.status,
    p.noWorkPerformed ? 'YES' : 'NO',
    fmtHours(p.totals?.totalHoursH),
    fmtHours(p.totals?.apprenticeHoursH),
    fmtUsd(p.totals?.totalPaidCashCents),
    fmtUsd(p.totals?.totalPaidFringeTrustCents),
    fmtUsd(p.totals?.totalUnderpaymentCents),
    p.restitution?.cured ? 'YES' : 'NO',
    p.certificate?.prefix || 'NONE',
  ]);
  return buildBomCsv(headers, rows);
}

function exportIraApprenticeshipCsv(state, actor) {
  const projects = (state.projects || []).filter((p) => canAccessState(actor, p.stateCode));
  const headers = [
    'Project Code',
    'Project Name',
    'State',
    'Regime',
    'Total Hours',
    'Apprentice Hours',
    'Actual Ratio (bps)',
    'Target Ratio (bps)',
    'Shortfall Hours',
    'Valid GFE',
    'Effective IRS Penalty',
    'Overall IRA Compliant',
  ];
  const rows = projects.map((p) => {
    const ira = evaluateProjectIraPwa(state, p.id);
    return [
      p.projectCode,
      p.name,
      p.stateCode,
      p.regimeCode,
      fmtHours(ira.totalHoursH),
      fmtHours(ira.apprenticeHoursH),
      ira.actualRatioBps,
      ira.targetRatioBps,
      fmtHours(ira.shortfallHoursH),
      ira.projectHasValidGfe ? 'YES' : 'NO',
      fmtUsd(ira.effectivePenaltyCents),
      ira.overallIraCompliant ? 'PASS' : 'AT_RISK',
    ];
  });
  return buildBomCsv(headers, rows);
}

function exportJournalEntriesCsv(state, actor) {
  const payrolls = (state.payrolls || []).filter((p) => canAccessState(actor, p.stateCode));
  const headers = [
    'Payroll ID',
    'Project Code',
    'State',
    'Week Ending',
    'Account Code',
    'Account Name',
    'Debit (USD)',
    'Credit (USD)',
  ];
  const rows = [];
  for (const p of payrolls) {
    for (const je of p.journalEntries || []) {
      rows.push([
        p.id,
        p.projectCode,
        p.stateCode,
        p.weekEndingDate,
        je.accountCode,
        je.accountName,
        fmtUsd(je.debitCents),
        fmtUsd(je.creditCents),
      ]);
    }
  }
  return buildBomCsv(headers, rows);
}

function exportWh347TextDossier(state, payroll) {
  const lines = [
    '========================================================================',
    'U.S. DEPARTMENT OF LABOR — FORM WH-347 CERTIFIED PAYROLL DOSSIER',
    'PrevailForge Cryptographic Statutory Filing Package (29 CFR §5.5)',
    '========================================================================',
    `Payroll ID         : ${payroll.id} (Payroll #${payroll.payrollNumber})`,
    `Project            : ${payroll.projectCode} (${payroll.stateCode} / ${payroll.regimeCode})`,
    `Subcontractor      : ${payroll.subcontractorName} (${payroll.subcontractorId})`,
    `Wage Determination : ${payroll.wdNumber} Mod ${payroll.wdModNumber}`,
    `Week Ending Date   : ${payroll.weekEndingDate}`,
    `Status             : ${payroll.status}`,
    `No Work Performed  : ${payroll.noWorkPerformed ? 'YES (Statement of Non-Performance)' : 'NO'}`,
    '------------------------------------------------------------------------',
    'WORKER CLASSIFICATION & WAGE BREAKDOWN:',
  ];

  if (payroll.noWorkPerformed) {
    lines.push('  [No covered construction work performed during this payroll week.]');
  } else {
    for (const l of payroll.lines || []) {
      lines.push(
        `  * ${l.workerName} (${l.workerId}) | Craft: ${l.craftCode}${l.isApprentice ? ` [APP ${l.apprenticeRegId || 'UNREG'}]` : ' [JW]'}`
      );
      lines.push(
        `    Hours: ST=${fmtHours(l.straightHoursH)} OT=${fmtHours(l.otHoursH)} DT=${fmtHours(l.dtHoursH)} | Req Base=${fmtUsd(l.requiredBaseRateCents)} Fringe=${fmtUsd(l.requiredFringeRateCents)} | Paid Base=${fmtUsd(l.paidBaseRateCents)} Fringe=${fmtUsd(l.paidBonaFideFringeCents)} CashInLieu=${fmtUsd(l.paidCashInLieuCents)} | Underpayment=${fmtUsd(l.totalUnderpaymentCents)}`
      );
    }
  }

  lines.push('------------------------------------------------------------------------');
  lines.push(`Total Hours        : ${fmtHours(payroll.totals?.totalHoursH)} (Apprentice: ${fmtHours(payroll.totals?.apprenticeHoursH)})`);
  lines.push(`Gross Cash Paid    : ${fmtUsd(payroll.totals?.totalPaidCashCents)}`);
  lines.push(`Bona Fide Fringe   : ${fmtUsd(payroll.totals?.totalPaidFringeTrustCents)}`);
  lines.push(`Total Shortfall    : ${fmtUsd(payroll.totals?.totalUnderpaymentCents)} (Cured: ${payroll.restitution?.cured ? 'YES' : 'NO'})`);
  lines.push('------------------------------------------------------------------------');
  lines.push('COPELAND ANTI-KICKBACK STATEMENT OF COMPLIANCE (29 CFR §3.3):');
  lines.push(`  Signed           : ${payroll.statementOfComplianceSigned ? 'YES' : 'NO'}`);
  lines.push(`  Signer           : ${payroll.signerName} (${payroll.signerTitle})`);
  lines.push(`  Certified By     : ${payroll.certifiedBy || 'PENDING DUAL-CONTROL CERTIFICATION'}`);
  lines.push(`  Ed25519 Cert     : ${payroll.certificate?.token || 'NOT_YET_CERTIFIED'}`);
  lines.push('========================================================================');

  const body = lines.join('\n');
  const digest = sha256Hex(body);
  return `${body}\nDOSSIER-SHA256: ${digest}\n`;
}

function exportAuditPackHtml(state, actor) {
  const projects = (state.projects || []).filter((p) => canAccessState(actor, p.stateCode));
  const payrolls = (state.payrolls || []).filter((p) => canAccessState(actor, p.stateCode));

  const projectRows = projects
    .map((p) => {
      const ira = evaluateProjectIraPwa(state, p.id);
      return `<tr>
        <td>${escapeHtml(p.projectCode)}</td>
        <td>${escapeHtml(p.name)}</td>
        <td>${escapeHtml(p.stateCode)}</td>
        <td>${escapeHtml(p.regimeCode)}</td>
        <td>${escapeHtml(fmtHours(ira.totalHoursH))}</td>
        <td>${escapeHtml(`${(ira.actualRatioBps / 100).toFixed(2)}% / ${(ira.targetRatioBps / 100).toFixed(2)}%`)}</td>
        <td>${escapeHtml(ira.overallIraCompliant ? 'COMPLIANT' : 'AT RISK')}</td>
      </tr>`;
    })
    .join('');

  const payrollRows = payrolls
    .map(
      (p) => `<tr>
        <td>${escapeHtml(p.id)}</td>
        <td>${escapeHtml(p.projectCode)}</td>
        <td>${escapeHtml(p.subcontractorName)}</td>
        <td>${escapeHtml(p.weekEndingDate)}</td>
        <td>${escapeHtml(p.status)}</td>
        <td>${escapeHtml(fmtHours(p.totals?.totalHoursH))}</td>
        <td>${escapeHtml(fmtUsd(p.totals?.totalUnderpaymentCents))}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PrevailForge — DOL &amp; IRS PWA Audit Dossier</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 28px; }
  h1 { margin: 0 0 4px 0; font-size: 20px; }
  p.sub { margin: 0 0 20px 0; color: #475569; font-size: 13px; }
  h2 { font-size: 15px; margin-top: 24px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 10px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
</style>
</head>
<body>
  <h1>PrevailForge — Statutory Prevailing Wage &amp; IRA PWA Audit Pack</h1>
  <p class="sub">Generated ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(actor?.stateScope || 'ALL')} | Freeze: ${state.governance?.auditFreezeActive ? 'ACTIVE' : 'CLEAR'}</p>
  <h2>1. Projects &amp; IRA 15% Apprenticeship Readiness</h2>
  <table>
    <thead><tr><th>Code</th><th>Project</th><th>State</th><th>Regime</th><th>Total Hours</th><th>Apprentice Ratio</th><th>Posture</th></tr></thead>
    <tbody>${projectRows}</tbody>
  </table>
  <h2>2. Certified Payroll Register (WH-347)</h2>
  <table>
    <thead><tr><th>Payroll ID</th><th>Project</th><th>Subcontractor</th><th>Week Ending</th><th>Status</th><th>Hours</th><th>Shortfall</th></tr></thead>
    <tbody>${payrollRows}</tbody>
  </table>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const projects = state.projects || [];
  const payrolls = state.payrolls || [];
  let totalHoursH = 0n;
  let apprenticeHoursH = 0n;
  let uncuredShortfallCents = 0n;
  let certifiedPayrolls = 0;

  for (const p of payrolls) {
    totalHoursH += BigInt(p.totals?.totalHoursH || '0');
    apprenticeHoursH += BigInt(p.totals?.apprenticeHoursH || '0');
    if (p.status === 'CERTIFIED') certifiedPayrolls += 1;
    if (BigInt(p.totals?.totalUnderpaymentCents || '0') > 0n && !p.restitution?.cured) {
      uncuredShortfallCents += BigInt(p.totals.totalUnderpaymentCents);
    }
  }

  const ratioPct = totalHoursH > 0n ? Number((apprenticeHoursH * 10000n) / totalHoursH) / 100 : 0;

  return [
    '# HELP prevailforge_projects_total Total tracked prevailing wage projects',
    '# TYPE prevailforge_projects_total gauge',
    `prevailforge_projects_total ${projects.length}`,
    '# HELP prevailforge_payrolls_total Total weekly WH-347 certified payrolls',
    '# TYPE prevailforge_payrolls_total gauge',
    `prevailforge_payrolls_total ${payrolls.length}`,
    '# HELP prevailforge_payrolls_certified_total Dual-Control certified WH-347 payrolls',
    '# TYPE prevailforge_payrolls_certified_total gauge',
    `prevailforge_payrolls_certified_total ${certifiedPayrolls}`,
    '# HELP prevailforge_ira_apprenticeship_ratio_percent Portfolio IRA apprenticeship labor-hour ratio percent',
    '# TYPE prevailforge_ira_apprenticeship_ratio_percent gauge',
    `prevailforge_ira_apprenticeship_ratio_percent ${ratioPct.toFixed(2)}`,
    '# HELP prevailforge_uncured_wage_shortfall_cents Total uncured prevailing wage shortfall in integer cents',
    '# TYPE prevailforge_uncured_wage_shortfall_cents gauge',
    `prevailforge_uncured_wage_shortfall_cents ${uncuredShortfallCents.toString()}`,
    '# HELP prevailforge_audit_freeze_active Global DOL/IRS audit freeze status (1=active, 0=clear)',
    '# TYPE prevailforge_audit_freeze_active gauge',
    `prevailforge_audit_freeze_active ${state.governance?.auditFreezeActive ? 1 : 0}`,
    '',
  ].join('\n');
}

module.exports = {
  exportPayrollsCsv,
  exportIraApprenticeshipCsv,
  exportJournalEntriesCsv,
  exportWh347TextDossier,
  exportAuditPackHtml,
  renderPrometheusMetrics,
};
