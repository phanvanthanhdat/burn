'use strict';

const { canAccessRegion } = require('./security');

const UTF8_BOM = '\uFEFF';

function sanitizeCsvCell(val) {
  let s = val === null || val === undefined ? '' : String(val);
  // Neutralize Excel/Sheets formula injection (+, -, =, @, tab, CR)
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildCsv(headers, rows) {
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const r of rows) {
    lines.push(r.map(sanitizeCsvCell).join(','));
  }
  return `${UTF8_BOM}${lines.join('\r\n')}\r\n`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtUsd(cents) {
  const n = Number(cents || 0);
  const neg = n < 0 ? '-' : '';
  return `${neg}$${(Math.abs(n) / 100).toFixed(2)}`;
}

function exportInvoicesCsv(state, actor) {
  const headers = [
    'Invoice ID',
    'Invoice Number',
    'Issued Date',
    'SCAC',
    'Carrier',
    'Mode',
    'Region',
    'Cost Center',
    'PRO Number',
    'BOL Number',
    'Billed Cents',
    'Audited Payable Cents',
    'Overcharge Cents',
    'DIM Var Cents',
    'NMFC Var Cents',
    'FSC Var Cents',
    'Accessorial Var Cents',
    'D&D Var Cents',
    'GSR Refund Cents',
    'Short-Pay Applied',
    'Certified',
    'Status',
  ];
  const rows = (state.invoices || [])
    .filter((inv) => canAccessRegion(actor, inv.regionCode))
    .map((inv) => [
      inv.id,
      inv.invoiceNumber,
      inv.invoiceIssuedDate,
      inv.scac,
      inv.carrierName,
      inv.mode,
      inv.regionCode,
      inv.costCenter,
      inv.proNumber || '',
      inv.bolNumber || '',
      inv.billedTotalCents,
      inv.auditedPayableCents,
      inv.overchargeCents,
      inv.varianceBreakdown?.dimWeightVarianceCents || 0,
      inv.varianceBreakdown?.nmfcReclassVarianceCents || 0,
      inv.varianceBreakdown?.fscVarianceCents || 0,
      inv.varianceBreakdown?.accessorialVarianceCents || 0,
      inv.varianceBreakdown?.detentionDemurrageVarianceCents || 0,
      inv.varianceBreakdown?.gsrLateRefundCents || 0,
      inv.shortPayApplied ? 'YES' : 'NO',
      inv.certified ? 'YES' : 'NO',
      inv.status,
    ]);
  return buildCsv(headers, rows);
}

function exportClaimsCsv(state, actor) {
  const headers = [
    'Claim ID',
    'Claim Number',
    'Claim Type',
    'Citation',
    'SCAC',
    'Carrier',
    'Region',
    'PRO/BOL',
    'Trigger Date',
    'Filing Deadline',
    'Days Remaining',
    'Claimed Cents',
    'Recoverable Cap Cents',
    'Recovered Cents',
    'Status',
    'Credit Memo Ref',
  ];
  const rows = (state.claims || [])
    .filter((c) => canAccessRegion(actor, c.regionCode))
    .map((c) => [
      c.id,
      c.claimNumber,
      c.claimType,
      c.citation,
      c.scac,
      c.carrierName,
      c.regionCode,
      c.proNumber || c.bolNumber || c.trackingNumber || '',
      c.triggerDate,
      c.filingDeadlineDate,
      c.daysRemaining,
      c.claimedAmountCents,
      c.recoverableCapCents,
      c.recoveredAmountCents,
      c.status,
      c.carrierCreditMemoRef || '',
    ]);
  return buildCsv(headers, rows);
}

function exportJournalEntriesCsv(state, actor) {
  const headers = [
    'JE ID',
    'Period',
    'Ref Type',
    'Ref ID',
    'Region',
    'Account',
    'Cost Center',
    'Debit Cents',
    'Credit Cents',
    'Balanced',
    'Memo',
  ];
  const rows = [];
  for (const je of state.journalEntries || []) {
    if (!canAccessRegion(actor, je.regionCode)) continue;
    for (const line of je.lines || []) {
      rows.push([
        je.id,
        je.periodKey,
        je.refType,
        je.refId,
        je.regionCode,
        line.account,
        line.costCenter,
        line.debitCents,
        line.creditCents,
        je.balanced ? 'YES' : 'NO',
        line.memo,
      ]);
    }
  }
  return buildCsv(headers, rows);
}

function exportCarrierScorecardCsv(state, actor) {
  const headers = [
    'Carrier ID',
    'SCAC',
    'Carrier Name',
    'Mode',
    'Region',
    'Invoices Audited',
    'Clean Invoices',
    'Billing Accuracy %',
    'Total Billed Cents',
    'Total Overcharge Cents',
    'Total Recovered Cents',
  ];
  const rows = (state.rateCards || [])
    .filter((rc) => canAccessRegion(actor, rc.regionCode))
    .map((rc) => {
      const invs = (state.invoices || []).filter((i) => i.carrierId === rc.id);
      const clms = (state.claims || []).filter((c) => c.carrierId === rc.id);
      const clean = invs.filter((i) => i.overchargeCents === 0 && i.status !== 'BLOCKED_OSRA_INVALID').length;
      const billed = invs.reduce((a, i) => a + i.billedTotalCents, 0);
      const over = invs.reduce((a, i) => a + i.overchargeCents, 0);
      const rec = clms.reduce((a, c) => a + c.recoveredAmountCents, 0);
      const accPct = invs.length > 0 ? ((clean * 100) / invs.length).toFixed(2) : '100.00';
      return [rc.id, rc.scac, rc.carrierName, rc.mode, rc.regionCode, invs.length, clean, accPct, billed, over, rec];
    });
  return buildCsv(headers, rows);
}

function exportClaimDossierText(state, claim) {
  const invoice = claim.invoiceId ? (state.invoices || []).find((i) => i.id === claim.invoiceId) : null;
  const shipment = claim.shipmentId ? (state.shipments || []).find((s) => s.id === claim.shipmentId) : null;
  const lines = [
    '====================================================================',
    'FREIGHTFORGE FORMAL CARRIER CLAIM & STATUTORY DEMAND DOSSIER',
    '====================================================================',
    `Claim Number         : ${claim.claimNumber}`,
    `Claim ID             : ${claim.id}`,
    `Claim Category       : ${claim.claimType}`,
    `Statutory Authority  : ${claim.citation}`,
    `Carrier              : ${claim.carrierName} (SCAC: ${claim.scac})`,
    `Region               : ${claim.regionCode}`,
    `PRO / BOL / Tracking : ${claim.proNumber || 'N/A'} / ${claim.bolNumber || 'N/A'} / ${claim.trackingNumber || 'N/A'}`,
    `Trigger Date         : ${claim.triggerDate}`,
    `Statutory Deadline   : ${claim.filingDeadlineDate}`,
    `Carrier Ack SLA      : ${claim.carrierAckDeadlineDate}`,
    `Disposition SLA      : ${claim.carrierDispositionDeadlineDate}`,
    `Claimed Demand       : ${fmtUsd(claim.claimedAmountCents)} (${claim.claimedAmountCents} cents)`,
    `Recoverable Cap      : ${fmtUsd(claim.recoverableCapCents)}`,
    `Recovered To Date    : ${fmtUsd(claim.recoveredAmountCents)}`,
    `Status               : ${claim.status}`,
    `Reason               : ${claim.reason}`,
    '--------------------------------------------------------------------',
  ];
  if (shipment) {
    lines.push(
      `Shipment Route       : ${shipment.origin} -> ${shipment.destination} (${shipment.mode} / ${shipment.serviceLevel})`,
      `Actual Weight / Dims : ${shipment.actualWeightLbs} lbs | ${shipment.dimensionsIn.length}x${shipment.dimensionsIn.width}x${shipment.dimensionsIn.height} in`,
      `True NMFC Class      : Class ${shipment.trueNmfcClass} (${shipment.trueDensityPcf} PCF)`
    );
  }
  if (invoice) {
    lines.push(
      `Invoice Reference    : ${invoice.invoiceNumber} (Billed: ${fmtUsd(invoice.billedTotalCents)}, Audited Payable: ${fmtUsd(invoice.auditedPayableCents)}, Overcharge: ${fmtUsd(invoice.overchargeCents)})`
    );
  }
  if (claim.claimCertificate) {
    lines.push(`Ed25519 Certificate  : ${claim.claimCertificate}`);
  }
  lines.push('====================================================================');
  return lines.join('\n') + '\n';
}

function exportAuditPackHtml(state, actor) {
  const invoices = (state.invoices || []).filter((i) => canAccessRegion(actor, i.regionCode));
  const claims = (state.claims || []).filter((c) => canAccessRegion(actor, c.regionCode));
  const totalBilled = invoices.reduce((a, i) => a + i.billedTotalCents, 0);
  const totalOver = invoices.reduce((a, i) => a + i.overchargeCents, 0);
  const totalRec = claims.reduce((a, c) => a + c.recoveredAmountCents, 0);

  const invoiceRows = invoices
    .map(
      (i) => `<tr>
      <td>${escapeHtml(i.invoiceNumber)}</td>
      <td>${escapeHtml(i.scac)} (${escapeHtml(i.mode)})</td>
      <td>${escapeHtml(i.regionCode)}</td>
      <td>${escapeHtml(fmtUsd(i.billedTotalCents))}</td>
      <td>${escapeHtml(fmtUsd(i.auditedPayableCents))}</td>
      <td>${escapeHtml(fmtUsd(i.overchargeCents))}</td>
      <td>${escapeHtml(i.status)}</td>
    </tr>`
    )
    .join('\n');

  const claimRows = claims
    .map(
      (c) => `<tr>
      <td>${escapeHtml(c.claimNumber)}</td>
      <td>${escapeHtml(c.claimType)}</td>
      <td>${escapeHtml(c.scac)}</td>
      <td>${escapeHtml(c.filingDeadlineDate)}</td>
      <td>${escapeHtml(fmtUsd(c.claimedAmountCents))}</td>
      <td>${escapeHtml(fmtUsd(c.recoveredAmountCents))}</td>
      <td>${escapeHtml(c.status)}</td>
    </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>FreightForge Executive Freight Audit &amp; Recovery Pack</title>
  <style>
    body{font-family:system-ui,sans-serif;margin:28px;color:#0f172a;background:#fff}
    h1{margin:0 0 6px;font-size:22px;color:#0f172a}
    .meta{color:#475569;font-size:12px;margin-bottom:18px}
    .kpis{display:flex;gap:14px;margin-bottom:20px}
    .kpi{flex:1;border:1px solid #cbd5e1;border-radius:8px;padding:12px}
    .kpi .lbl{font-size:11px;color:#64748b;text-transform:uppercase}
    .kpi .val{font-size:18px;font-weight:700;margin-top:4px}
    table{width:100%;border-collapse:collapse;margin-bottom:20px;font-size:12px}
    th,td{border:1px solid #cbd5e1;padding:7px 9px;text-align:left}
    th{background:#f1f5f9}
    @media print{body{margin:12mm}}
  </style>
</head>
<body>
  <h1>FreightForge — Executive Freight Audit &amp; Carrier Recovery Pack</h1>
  <div class="meta">Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(actor?.regionScope || 'GLOBAL')} | Zero-Gainshare Self-Hosted Edition</div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Audited Spend</div><div class="val">${escapeHtml(fmtUsd(totalBilled))}</div></div>
    <div class="kpi"><div class="lbl">Overcharges Caught</div><div class="val">${escapeHtml(fmtUsd(totalOver))}</div></div>
    <div class="kpi"><div class="lbl">Carrier Credits Recovered</div><div class="val">${escapeHtml(fmtUsd(totalRec))}</div></div>
    <div class="kpi"><div class="lbl">Audited Invoices</div><div class="val">${escapeHtml(String(invoices.length))}</div></div>
  </div>
  <h2>Audited Freight Invoices &amp; Short-Pay Variance Ledger</h2>
  <table>
    <thead><tr><th>Invoice</th><th>Carrier</th><th>Region</th><th>Billed</th><th>Audited Payable</th><th>Overcharge</th><th>Status</th></tr></thead>
    <tbody>${invoiceRows}</tbody>
  </table>
  <h2>Active Carmack, GSR, Overcharge &amp; OSRA Claims</h2>
  <table>
    <thead><tr><th>Claim #</th><th>Type</th><th>SCAC</th><th>Deadline</th><th>Claimed</th><th>Recovered</th><th>Status</th></tr></thead>
    <tbody>${claimRows}</tbody>
  </table>
</body>
</html>`;
}

module.exports = {
  sanitizeCsvCell,
  escapeHtml,
  exportInvoicesCsv,
  exportClaimsCsv,
  exportJournalEntriesCsv,
  exportCarrierScorecardCsv,
  exportClaimDossierText,
  exportAuditPackHtml,
};
