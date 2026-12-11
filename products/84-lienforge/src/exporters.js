'use strict';

const { sha256Hex, canAccessState } = require('./security');
const { evaluateDrawReadiness } = require('./draw-engine');

const UTF8_BOM = '\uFEFF';

function formatCents(val) {
  const n = BigInt(val ?? 0);
  const neg = n < 0n;
  const abs = neg ? -n : n;
  const dollars = abs / 100n;
  const cents = String(abs % 100n).padStart(2, '0');
  return `${neg ? '-' : ''}$${dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')}.${cents}`;
}

function escapeCsvCell(raw) {
  let s = raw === null || raw === undefined ? '' : String(raw);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildCsv(headers, rows) {
  const lines = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(','));
  }
  return `${UTF8_BOM}${lines.join('\r\n')}\r\n`;
}

function exportProjectsCsv(state, actor = null) {
  const headers = [
    'Project ID',
    'Project Code',
    'Project Name',
    'State',
    'Owner',
    'Lender',
    'General Contractor',
    'Contract Sum (Cents)',
    'Default Retainage (bps)',
    'Start Date',
    'Status',
  ];
  const rows = (state.projects || [])
    .filter((p) => !actor || canAccessState(actor, p.stateCode))
    .map((p) => [
    p.id,
    p.projectCode,
    p.name,
    p.stateCode,
    p.ownerName,
    p.lenderName,
    p.generalContractor,
    p.contractSumCents,
    p.defaultRetainageBps,
    p.startDate,
    p.status,
  ]);
  return buildCsv(headers, rows);
}

function exportPayAppsCsv(state, actor = null) {
  const headers = [
    'Pay App ID',
    'Project ID',
    'Subcontract ID',
    'Vendor Name',
    'Role',
    'State',
    'Draw #',
    'Through Date',
    'Scheduled Value (Cents)',
    'Completed This Period (Cents)',
    'Stored Materials (Cents)',
    'Retainage This Period (Cents)',
    'Current Payment Due (Cents)',
    'Payment Cleared',
    'Sworn Statement Ref',
    'Status',
  ];
  const rows = (state.payApps || [])
    .filter((pa) => !actor || canAccessState(actor, pa.stateCode))
    .map((pa) => [
    pa.id,
    pa.projectId,
    pa.subcontractId,
    pa.vendorName,
    pa.role,
    pa.stateCode,
    pa.drawNumber,
    pa.throughDate,
    pa.scheduledValueCents,
    pa.workCompletedThisPeriodCents,
    pa.storedMaterialsCents,
    pa.retainageThisPeriodCents,
    pa.currentPaymentDueCents,
    pa.paymentCleared ? 'YES' : 'NO',
    pa.swornStatementRef || '',
    pa.status,
  ]);
  return buildCsv(headers, rows);
}

function exportWaiversCsv(state, actor = null) {
  const headers = [
    'Waiver ID',
    'Project ID',
    'Subcontract ID',
    'Vendor Name',
    'State',
    'Draw #',
    'Waiver Type',
    'Statutory Form Code',
    'Through Date',
    'Waiver Amount (Cents)',
    'Signer Name',
    'Notary Commission ID',
    'Status',
    'Certificate KID',
  ];
  const rows = (state.waivers || [])
    .filter((w) => !actor || canAccessState(actor, w.stateCode))
    .map((w) => [
    w.id,
    w.projectId,
    w.subcontractId,
    w.vendorName,
    w.stateCode,
    w.drawNumber,
    w.waiverType,
    w.formCode,
    w.throughDate,
    w.waiverAmountCents,
    w.signerName,
    w.notaryCommissionId || '',
    w.status,
    w.certificate?.kid || '',
  ]);
  return buildCsv(headers, rows);
}

function exportJournalEntriesCsv(state, actor = null) {
  const headers = [
    'Draw ID',
    'Project Code',
    'State',
    'Draw #',
    'Draw Status',
    'Account Code',
    'Account Name',
    'Debit (Cents)',
    'Credit (Cents)',
    'Memo',
  ];
  const rows = [];
  for (const d of (state.draws || []).filter((x) => !actor || canAccessState(actor, x.stateCode))) {
    for (const l of d.journalEntries?.lines || []) {
      rows.push([
        d.id,
        d.projectCode,
        d.stateCode,
        d.drawNumber,
        d.status,
        l.accountCode,
        l.accountName,
        l.debitCents,
        l.creditCents,
        l.memo,
      ]);
    }
  }
  return buildCsv(headers, rows);
}

function exportDrawDossierText(state, drawId) {
  const draw = (state.draws || []).find((d) => d.id === drawId);
  if (!draw) {
    const err = new Error('Draw package not found');
    err.status = 404;
    err.code = 'DRAW_NOT_FOUND';
    throw err;
  }
  const project = (state.projects || []).find((p) => p.id === draw.projectId);
  const evalRes = evaluateDrawReadiness(state, draw.projectId, draw.drawNumber);
  const payApps = (state.payApps || []).filter((pa) => pa.projectId === draw.projectId && pa.drawNumber === draw.drawNumber);
  const waivers = (state.waivers || []).filter((w) => w.projectId === draw.projectId && w.drawNumber === draw.drawNumber);

  const lines = [
    '================================================================================',
    'LIENFORGE — AIA G702/G703 SWORN STATEMENT & LENDER DRAW COMPLIANCE DOSSIER',
    '================================================================================',
    `DRAW ID          : ${draw.id}`,
    `PROJECT CODE     : ${draw.projectCode} (${project?.name || ''})`,
    `JURISDICTION     : ${draw.stateCode}`,
    `OWNER / LENDER   : ${project?.ownerName || ''} / ${project?.lenderName || ''}`,
    `GENERAL CONTRACT : ${project?.generalContractor || ''}`,
    `DRAW NUMBER      : #${draw.drawNumber}`,
    `DRAW STATUS      : ${draw.status}`,
    `READINESS GATE   : ${evalRes.decision}`,
    `LFDR1 CERT KID   : ${draw.certificate?.kid || 'UNSEALED'}`,
    '--------------------------------------------------------------------------------',
    '1. AIA G702 PROGRESS BILLING & RETAINAGE SUMMARY',
    `   Gross Billed This Period : ${formatCents(draw.totals?.grossBilledCents)}`,
    `   Retainage Withheld       : ${formatCents(draw.totals?.retainageWithheldCents)}`,
    `   Net Disbursement Payable : ${formatCents(draw.totals?.netDisbursementCents)}`,
    '--------------------------------------------------------------------------------',
    '2. SUBCONTRACTOR PAY APPLICATIONS & STATUTORY LIEN WAIVERS',
  ];

  for (const pa of payApps) {
    const w = waivers.find((x) => x.payAppId === pa.id);
    lines.push(
      `   - [${pa.role}] ${pa.vendorName} | Due: ${formatCents(pa.currentPaymentDueCents)} | Waiver: ${w ? `${w.waiverType} (${w.formCode}) [${w.status}]` : 'MISSING'}`
    );
  }

  lines.push('--------------------------------------------------------------------------------');
  lines.push('3. BALANCED CONSTRUCTION AP & RETAINAGE GAAP JOURNAL ENTRIES');
  for (const je of draw.journalEntries?.lines || []) {
    lines.push(
      `   ${je.accountCode} ${je.accountName.padEnd(42, ' ')} | DR ${formatCents(je.debitCents).padStart(14, ' ')} | CR ${formatCents(je.creditCents).padStart(14, ' ')}`
    );
  }
  lines.push(
    `   TOTAL BALANCED: ${draw.journalEntries?.balanced ? 'YES' : 'NO'} | DR ${formatCents(draw.journalEntries?.totalDebitsCents)} === CR ${formatCents(draw.journalEntries?.totalCreditsCents)}`
  );
  lines.push('================================================================================');

  const text = `${lines.join('\n')}\n`;
  return { text, sha256: sha256Hex(text), draw };
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportAuditPackHtml(state, actor = null) {
  const projects = (state.projects || []).filter((p) => !actor || canAccessState(actor, p.stateCode));
  const draws = (state.draws || []).filter((d) => !actor || canAccessState(actor, d.stateCode));
  const waivers = (state.waivers || []).filter((w) => !actor || canAccessState(actor, w.stateCode));
  const liens = (state.lienClaims || []).filter((l) => !actor || canAccessState(actor, l.stateCode));

  const projectRows = projects
    .map(
      (p) =>
        `<tr><td>${escapeHtml(p.projectCode)}</td><td>${escapeHtml(p.name)}</td><td>${escapeHtml(p.stateCode)}</td><td>${escapeHtml(p.ownerName)}</td><td>${escapeHtml(p.lenderName)}</td><td>${escapeHtml(formatCents(p.contractSumCents))}</td><td>${escapeHtml(p.defaultRetainageBps)} bps</td></tr>`
    )
    .join('');

  const drawRows = draws
    .map(
      (d) =>
        `<tr><td>${escapeHtml(d.projectCode)}</td><td>#${escapeHtml(d.drawNumber)}</td><td>${escapeHtml(d.stateCode)}</td><td>${escapeHtml(formatCents(d.totals?.grossBilledCents))}</td><td>${escapeHtml(formatCents(d.totals?.retainageWithheldCents))}</td><td>${escapeHtml(formatCents(d.totals?.netDisbursementCents))}</td><td>${escapeHtml(d.status)}</td><td>${escapeHtml(d.certificate?.kid || '-')}</td></tr>`
    )
    .join('');

  const waiverRows = waivers
    .map(
      (w) =>
        `<tr><td>${escapeHtml(w.vendorName)}</td><td>${escapeHtml(w.stateCode)}</td><td>#${escapeHtml(w.drawNumber)}</td><td>${escapeHtml(w.waiverType)}</td><td>${escapeHtml(w.formCode)}</td><td>${escapeHtml(formatCents(w.waiverAmountCents))}</td><td>${escapeHtml(w.status)}</td></tr>`
    )
    .join('');

  const lienRows = liens
    .map(
      (l) =>
        `<tr><td>${escapeHtml(l.projectCode)}</td><td>${escapeHtml(l.claimantName)}</td><td>${escapeHtml(l.instrumentNumber)}</td><td>${escapeHtml(formatCents(l.claimAmountCents))}</td><td>${escapeHtml(l.status)}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LienForge — Lender Draw &amp; Mechanics Lien Compliance Pack</title>
<style>
  body { font-family: Arial, sans-serif; margin: 24px; color: #0f172a; font-size: 12px; }
  h1 { font-size: 20px; border-bottom: 2px solid #0f172a; padding-bottom: 8px; }
  h2 { font-size: 14px; margin-top: 20px; color: #1e293b; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
  .meta { color: #475569; margin-bottom: 16px; }
</style>
</head>
<body>
  <h1>LienForge — A4 Lender Draw &amp; Statutory Mechanics Lien Audit Pack</h1>
  <div class="meta">Generated: ${escapeHtml(new Date().toISOString())} | Projects: ${projects.length} | Draws: ${draws.length} | Waivers: ${waivers.length} | Audit Freeze: ${escapeHtml(state.governance?.auditFreezeActive ? 'ACTIVE' : 'OFF')}</div>

  <h2>1. Active Construction Projects</h2>
  <table><thead><tr><th>Code</th><th>Project</th><th>State</th><th>Owner</th><th>Lender</th><th>Contract Sum</th><th>Retainage</th></tr></thead><tbody>${projectRows}</tbody></table>

  <h2>2. Lender Draw Packages &amp; LFDR1 Certifications</h2>
  <table><thead><tr><th>Project</th><th>Draw</th><th>State</th><th>Gross Billed</th><th>Retainage</th><th>Net Draw</th><th>Status</th><th>KID</th></tr></thead><tbody>${drawRows}</tbody></table>

  <h2>3. Statutory Mechanics Lien Waivers</h2>
  <table><thead><tr><th>Vendor</th><th>State</th><th>Draw</th><th>Type</th><th>Statutory Form</th><th>Amount</th><th>Status</th></tr></thead><tbody>${waiverRows}</tbody></table>

  <h2>4. Mechanics Lien Claims &amp; Stop Notices</h2>
  <table><thead><tr><th>Project</th><th>Claimant</th><th>Instrument #</th><th>Amount</th><th>Status</th></tr></thead><tbody>${lienRows}</tbody></table>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  formatCents,
  exportProjectsCsv,
  exportPayAppsCsv,
  exportWaiversCsv,
  exportJournalEntriesCsv,
  exportDrawDossierText,
  exportAuditPackHtml,
};
