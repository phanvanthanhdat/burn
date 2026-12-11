'use strict';

const { sha256Hex } = require('./security');
const { computeMassBalance } = require('./traceability-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function sanitizeCsvCell(val) {
  let s = val === null || val === undefined ? '' : String(val);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    s = `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildBomCsvBuffer(headers, rows) {
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(sanitizeCsvCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatCentsUsd(centsStr) {
  const n = BigInt(centsStr || '0');
  const neg = n < 0n;
  const abs = neg ? -n : n;
  const dollars = abs / 100n;
  const rem = (abs % 100n).toString().padStart(2, '0');
  return `${neg ? '-' : ''}$${dollars.toString()}.${rem}`;
}

function exportRecallsCsv(state) {
  const headers = [
    'RecallId',
    'RecallCode',
    'SKU',
    'ProductName',
    'Region',
    'Authority',
    'Class',
    'EffectivenessLevel',
    'Status',
    'MassBalanceBps',
    'EffectivenessBps',
    'UnaccountedUnits',
    'LiabilityUSD',
  ];
  const rows = (state.recalls || []).map((r) => {
    const mb = computeMassBalance(state, r.id);
    return [
      r.id,
      r.recallCode,
      r.sku,
      r.productName,
      r.region,
      r.authority,
      r.recallClass,
      r.effectivenessLevel,
      r.status,
      mb.massBalanceBps,
      mb.effectivenessResponseBps,
      mb.unaccountedUnits,
      formatCentsUsd(mb.estimatedProductLiabilityCents),
    ];
  });
  return buildBomCsvBuffer(headers, rows);
}

function exportShipmentsCsv(state) {
  const headers = [
    'ShipmentId',
    'RecallId',
    'LotNumber',
    'SKU',
    'Region',
    'DistributorId',
    'DistributorName',
    'ShippedUnits',
    'NoticeStatus',
    'ResponseStatus',
    'ReturnedUnits',
    'DestroyedUnits',
    'CorrectedUnits',
    'SoldToEndUserUnits',
    'SubRecallSent',
    'FollowUpCount',
  ];
  const rows = (state.shipments || []).map((s) => [
    s.id,
    s.recallId,
    s.lotNumber,
    s.sku,
    s.region,
    s.distributorId,
    s.distributorName,
    s.shippedUnits,
    s.noticeStatus,
    s.responseStatus,
    s.returnedUnits,
    s.destroyedUnits,
    s.correctedUnits,
    s.soldToEndUserUnits,
    s.subRecallSent ? 'YES' : 'NO',
    (s.followUpAttempts || []).length,
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportFilingsCsv(state) {
  const headers = [
    'FilingId',
    'RecallCode',
    'Region',
    'Authority',
    'FilingType',
    'AgencyCaseRef',
    'DueAt',
    'SubmittedAt',
    'Overdue',
    'Status',
    'CertifiedBy',
  ];
  const rows = (state.filings || []).map((f) => [
    f.id,
    f.recallCode,
    f.region,
    f.authority,
    f.filingType,
    f.agencyCaseRef,
    f.dueAt,
    f.submittedAt,
    f.isOverdue ? 'YES' : 'NO',
    f.status,
    f.certifiedBy || '',
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportAgencyDossierText(state, recallId) {
  const recall = (state.recalls || []).find((r) => r.id === recallId);
  if (!recall) {
    const err = new Error('Recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }
  const lots = (state.lots || []).filter((l) => l.recallId === recall.id);
  const shipments = (state.shipments || []).filter((s) => s.recallId === recall.id);
  const filings = (state.filings || []).filter((f) => f.recallId === recall.id);
  const mb = computeMassBalance(state, recall.id);

  const lines = [
    '=== RECALLFORGE STATUTORY REGULATORY DOSSIER (FDA 21 CFR 7.46 / CPSC 15(b) / EU SAFETY GATE) ===',
    `RECALL_CODE: ${recall.recallCode}`,
    `AUTHORITY: ${recall.authority} (${recall.statute})`,
    `CLASSIFICATION: ${recall.recallClass} | HHE_SCORE: ${recall.hhe.hheRiskScore}/100`,
    `PRODUCT: ${recall.sku} — ${recall.productName}`,
    `DEFECT_SUMMARY: ${recall.defectSummary}`,
    `STRATEGY: DEPTH=${recall.recallDepth} | LEVEL=${recall.effectivenessLevel} | PRESS_RELEASE=${recall.publicPressRelease} | SLA_HOURS=${recall.agencyReportSlaHours}`,
    `STATUS: ${recall.status} | LAUNCHED_AT=${recall.launchedAt || 'PENDING'}`,
    `MASS_BALANCE: MANUFACTURED=${mb.totalManufacturedUnits} | QUARANTINED=${mb.quarantinedInPlantUnits} | ACCOUNTED=${mb.accountedTotalUnits} | UNACCOUNTED=${mb.unaccountedUnits} | RATIO_BPS=${mb.massBalanceBps}`,
    `EFFECTIVENESS: RESPONDED=${mb.respondedCount}/${mb.shipmentCount} | RATIO_BPS=${mb.effectivenessResponseBps}`,
    '--- AFFECTED LOTS ---',
    ...lots.map(
      (l) =>
        `LOT ${l.lotNumber} | PLANT=${l.manufacturingPlant} | MFG=${l.manufacturedUnits} | QUAR=${l.quarantinedInPlantUnits} | SHIPPED=${l.shippedUnits}`
    ),
    '--- CONSIGNEE EFFECTIVENESS RECORDS ---',
    ...shipments.map(
      (s) =>
        `SHIPMENT ${s.id} | DIST=${s.distributorName} (${s.distributorId}) | SHIPPED=${s.shippedUnits} | STATUS=${s.responseStatus} | RET=${s.returnedUnits} | DEST=${s.destroyedUnits} | CORR=${s.correctedUnits} | END_USER=${s.soldToEndUserUnits} | SUB_RECALL=${s.subRecallSent}`
    ),
    '--- CERTIFIED AGENCY FILINGS ---',
    ...filings.map(
      (f) =>
        `FILING ${f.id} | ${f.authority} | REF=${f.agencyCaseRef} | STATUS=${f.status} | DUE=${f.dueAt} | OVERDUE=${f.isOverdue}`
    ),
  ];
  const content = `${lines.join('\r\n')}\r\n`;
  return { content, sha256: sha256Hex(content), recallCode: recall.recallCode };
}

function exportAuditPackHtml(state, options = {}) {
  const regionFilter = options.region ? String(options.region).trim().toUpperCase() : null;
  const recalls = (state.recalls || []).filter((r) => !regionFilter || r.region === regionFilter);

  const recallRows = recalls
    .map((r) => {
      const mb = computeMassBalance(state, r.id);
      return `<tr>
        <td>${escapeHtml(r.recallCode)}</td>
        <td>${escapeHtml(r.sku)} — ${escapeHtml(r.productName)}</td>
        <td>${escapeHtml(r.region)} / ${escapeHtml(r.authority)}</td>
        <td>${escapeHtml(r.recallClass)}</td>
        <td>${escapeHtml(r.effectivenessLevel)}</td>
        <td>${escapeHtml(r.status)}</td>
        <td>${escapeHtml(String((mb.massBalanceBps / 100).toFixed(2)))}%</td>
        <td>${escapeHtml(String((mb.effectivenessResponseBps / 100).toFixed(2)))}%</td>
        <td>${escapeHtml(formatCentsUsd(mb.estimatedProductLiabilityCents))}</td>
      </tr>`;
    })
    .join('\n');

  const filingRows = (state.filings || [])
    .filter((f) => !regionFilter || f.region === regionFilter)
    .map(
      (f) => `<tr>
        <td>${escapeHtml(f.recallCode)}</td>
        <td>${escapeHtml(f.authority)}</td>
        <td>${escapeHtml(f.agencyCaseRef)}</td>
        <td>${escapeHtml(f.dueAt)}</td>
        <td>${escapeHtml(f.status)}</td>
        <td>${escapeHtml(f.certifiedBy || 'Pending')}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>RecallForge — A4 Product Recall &amp; FSCA Regulatory Audit Pack</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-pack">
  <header class="print-header">
    <h1>RecallForge — Product Recall &amp; FSCA Regulatory Audit Pack</h1>
    <p>Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(regionFilter || 'GLOBAL')} | Global Hold: ${escapeHtml(state.governance?.globalFreeze ? 'ACTIVE' : 'CLEAR')}</p>
  </header>
  <section class="card">
    <h2>Recall &amp; Mass-Balance Ledger</h2>
    <table class="data-table">
      <thead>
        <tr><th>Code</th><th>Product</th><th>Authority</th><th>Class</th><th>Level</th><th>Status</th><th>Mass Balance</th><th>Effectiveness</th><th>Liability</th></tr>
      </thead>
      <tbody>${recallRows}</tbody>
    </table>
  </section>
  <section class="card">
    <h2>Statutory Regulatory Filings (FDA / CPSC / EU Safety Gate)</h2>
    <table class="data-table">
      <thead>
        <tr><th>Recall</th><th>Authority</th><th>Case Ref</th><th>Statutory Due</th><th>Status</th><th>Certified By</th></tr>
      </thead>
      <tbody>${filingRows}</tbody>
    </table>
  </section>
</body>
</html>`;
}

module.exports = {
  exportRecallsCsv,
  exportShipmentsCsv,
  exportFilingsCsv,
  exportAgencyDossierText,
  exportAuditPackHtml,
};
