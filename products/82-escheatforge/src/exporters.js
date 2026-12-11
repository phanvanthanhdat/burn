'use strict';

const { evaluateItemDormancy } = require('./jurisdiction-engine');
const { computePortfolioMetrics } = require('./property-engine');
const { evaluateEscheatGate, generateNaupaII } = require('./filing-engine');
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
  return `${sign}$${(Math.abs(n) / 100).toFixed(2)}`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportItemsCsv(state) {
  const header = [
    'item_id',
    'external_ref',
    'property_type',
    'owner_name',
    'owner_state',
    'reporting_state',
    'priority_rule',
    'amount_cents',
    'amount_usd',
    'last_activity_date',
    'dormancy_date',
    'filing_deadline',
    'cycle_key',
    'computed_status',
    'dd_required',
    'dd_certified_required',
    'dd_sent',
    'penalty_exposure_cents',
    'interest_exposure_cents',
    'description',
  ];
  const lines = [toCsvLine(header)];
  for (const it of state.items || []) {
    const ev = evaluateItemDormancy(state, it);
    lines.push(
      toCsvLine([
        it.id,
        it.externalRef,
        it.propertyType,
        it.ownerName,
        it.ownerState || '',
        ev.reportingState,
        ev.priorityRule,
        it.amountCents,
        formatCents(it.amountCents),
        it.lastActivityDate,
        ev.dormancyDate || '',
        ev.filingDeadlineAt || '',
        ev.cycleKey || '',
        ev.computedStatus,
        ev.ddRequired,
        ev.ddCertifiedRequired,
        ev.ddSent,
        ev.penaltyExposureCents || 0,
        ev.interestExposureCents || 0,
        it.description,
      ])
    );
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportFilingsJeCsv(state) {
  const header = [
    'filing_id',
    'state_code',
    'cycle_key',
    'status',
    'je_code',
    'description',
    'debit_account',
    'credit_account',
    'amount_cents',
    'amount_usd',
  ];
  const lines = [toCsvLine(header)];
  for (const f of state.filings || []) {
    for (const je of f.journalEntries || []) {
      lines.push(
        toCsvLine([
          f.id,
          f.stateCode,
          f.cycleKey,
          f.status,
          je.jeCode,
          je.description,
          je.debitAccount,
          je.creditAccount,
          je.amountCents,
          formatCents(je.amountCents),
        ])
      );
    }
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportDueDiligenceCsv(state) {
  const header = [
    'notice_id',
    'item_id',
    'reporting_state',
    'cycle_key',
    'mail_class',
    'tracking_number',
    'sent_at',
    'rpo_returned',
    'dispatched_by',
    'certified_by',
    'certificate_kid',
  ];
  const lines = [toCsvLine(header)];
  for (const n of state.dueDiligenceNotices || []) {
    lines.push(
      toCsvLine([
        n.id,
        n.itemId,
        n.reportingState,
        n.cycleKey,
        n.mailClass,
        n.trackingNumber,
        n.sentAt,
        Boolean(n.rpoReturned),
        n.dispatchedBy,
        n.certifiedBy || '',
        n.certificate?.kid || '',
      ])
    );
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportNaupaFile(state, filingId) {
  const filing = (state.filings || []).find((f) => f.id === filingId);
  if (!filing) {
    const err = new Error('Filing not found');
    err.status = 404;
    err.code = 'FILING_NOT_FOUND';
    throw err;
  }
  return generateNaupaII(state, filing);
}

function exportAuditPackHtml(state, cycleKey = '2026-FALL') {
  const gate = evaluateEscheatGate(state, cycleKey);
  const metrics = computePortfolioMetrics(state);
  const auditCheck = verifyAuditChain(state.auditLog || []);

  const filingRows = (state.filings || [])
    .map(
      (f) => `<tr>
        <td>${escapeHtml(f.stateCode)}</td>
        <td>${escapeHtml(f.cycleKey)}</td>
        <td>${escapeHtml(f.negativeReport ? 'NEGATIVE ($0)' : 'POSITIVE')}</td>
        <td class="num">${escapeHtml(f.itemIds.length)}</td>
        <td class="num">${escapeHtml(formatCents(f.totalRemittanceCents))}</td>
        <td>${escapeHtml(f.status)}</td>
        <td>${escapeHtml(f.naupaSummary?.sha256?.slice(0, 16) || '')}</td>
      </tr>`
    )
    .join('');

  const itemRows = (state.items || [])
    .slice(0, 35)
    .map((it) => {
      const ev = evaluateItemDormancy(state, it);
      return `<tr>
        <td>${escapeHtml(it.externalRef)}</td>
        <td>${escapeHtml(it.propertyType)}</td>
        <td>${escapeHtml(it.ownerName)}</td>
        <td>${escapeHtml(ev.reportingState)}</td>
        <td>${escapeHtml(ev.computedStatus)}</td>
        <td class="num">${escapeHtml(formatCents(it.amountCents))}</td>
        <td>${escapeHtml(it.description)}</td>
      </tr>`;
    })
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>EscheatForge RUUPA &amp; NAUPA II Audit Dossier — ${escapeHtml(cycleKey)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-doc">
  <main class="audit-pack">
    <header class="pack-header">
      <h1>EscheatForge — RUUPA Unclaimed Property &amp; NAUPA II Audit Dossier</h1>
      <p>Holder: <strong>${escapeHtml(state.holder?.legalName || '')}</strong> (Domicile: ${escapeHtml(state.holder?.domicileState || 'DE')}) | Cycle: <strong>${escapeHtml(cycleKey)}</strong> | Gate: <strong>${escapeHtml(gate.status)}</strong> | Audit Chain: <strong>${auditCheck.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(auditCheck.count)} events)</strong></p>
    </header>

    <section class="pack-section">
      <h2>1. Portfolio Exposure &amp; Statutory Penalty Summary</h2>
      <table class="data-table">
        <tbody>
          <tr><td>Total Open Unclaimed Property Liability</td><td class="num">${escapeHtml(formatCents(metrics.totalOpenCents))}</td></tr>
          <tr><td>Ready to Escheat (Dormant &amp; DD Cleared)</td><td class="num">${escapeHtml(formatCents(metrics.readyToEscheatCents))}</td></tr>
          <tr><td>Overdue Unremitted Principal</td><td class="num">${escapeHtml(formatCents(metrics.overdueCents))}</td></tr>
          <tr><td>Estimated Statutory Interest Exposure</td><td class="num">${escapeHtml(formatCents(metrics.interestExposureCents))}</td></tr>
          <tr><td>Estimated Statutory Late Penalty Exposure</td><td class="num">${escapeHtml(formatCents(metrics.penaltyExposureCents))}</td></tr>
          <tr><td>Total Remitted to State Treasuries</td><td class="num">${escapeHtml(formatCents(metrics.remittedCents))}</td></tr>
          <tr><td>Owner Reactivated / Reissued (Saved from Escheat)</td><td class="num">${escapeHtml(formatCents(metrics.reactivatedCents))}</td></tr>
        </tbody>
      </table>
    </section>

    <section class="pack-section">
      <h2>2. State NAUPA II Filings &amp; Remittances</h2>
      <table class="data-table">
        <thead><tr><th>State</th><th>Cycle</th><th>Type</th><th class="num">Items</th><th class="num">Total Remitted</th><th>Status</th><th>NAUPA SHA-256</th></tr></thead>
        <tbody>${filingRows || '<tr><td colspan="7">No filings recorded</td></tr>'}</tbody>
      </table>
    </section>

    <section class="pack-section">
      <h2>3. Unclaimed Property Dormancy Ledger</h2>
      <table class="data-table">
        <thead><tr><th>Ref</th><th>NAUPA</th><th>Owner</th><th>State</th><th>Status</th><th class="num">Amount</th><th>Description</th></tr></thead>
        <tbody>${itemRows || '<tr><td colspan="7">No items</td></tr>'}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

module.exports = {
  exportItemsCsv,
  exportFilingsJeCsv,
  exportDueDiligenceCsv,
  exportNaupaFile,
  exportAuditPackHtml,
};
