'use strict';

const { canAccessMemberState } = require('./security');
const { compileUnsoldGoodsDisclosure } = require('./espr-engine');

const UTF8_BOM = '\uFEFF';

function sanitizeCsvCell(val) {
  let str = val === null || val === undefined ? '' : String(val);
  // Neutralize Excel/Calc CSV formula injection (=, +, -, @, tab, CR)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildCsv(headers, rows) {
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(sanitizeCsvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportPassportsCsv(state, actor) {
  const headers = [
    'Passport ID',
    'EU Registry URI',
    'GTIN-14',
    'Granularity',
    'SKU',
    'Product Name',
    'Product Group',
    'Member State',
    'Status',
    'Repairability Index',
    'Grade',
    'Recycled Content %',
    'Carbon Footprint (kgCO2e)',
    'GS1 Digital Link',
  ];
  const rows = [];
  for (const dpp of state.passports || []) {
    if (!canAccessMemberState(actor, dpp.memberState)) continue;
    const prod = (state.products || []).find((p) => p.id === dpp.productId);
    const asm = (state.assessments || []).find((a) => a.id === dpp.assessmentId);
    rows.push([
      dpp.id,
      dpp.euRegistryUri,
      dpp.gtin14,
      dpp.granularity,
      prod?.sku || '',
      prod?.name || '',
      dpp.productGroup,
      dpp.memberState,
      dpp.status,
      asm?.repairability?.indexDisplay || '',
      asm?.repairability?.grade || '',
      asm?.circularity?.recycledContentPct || '',
      asm?.circularity?.cradleToGateKgCo2e || '',
      dpp.digitalLinkUri,
    ]);
  }
  return buildCsv(headers, rows);
}

function exportUnsoldGoodsCsv(state, actor, reportingYear = 2026) {
  const year = Number(reportingYear) || 2026;
  const headers = [
    'Event ID',
    'Operator ID',
    'Member State',
    'Event Date',
    'Product Group',
    'Units',
    'Total Mass (g)',
    'Total Fair Value (EUR cents)',
    'Treatment Outcome',
    'Annex VII Ban Applicable',
    'Derogation Reason',
    'Compliance Status',
    'Recipient Partner',
  ];
  const rows = [];
  for (const e of state.unsoldEvents || []) {
    if (!canAccessMemberState(actor, e.memberState)) continue;
    if (Number(e.reportingYear) !== year) continue;
    rows.push([
      e.id,
      e.operatorId,
      e.memberState,
      e.eventDate,
      e.productGroup,
      e.units,
      e.totalMassGrams,
      e.totalValueEurCents,
      e.treatmentOutcome,
      e.annexVIIBanApplicable ? 'YES' : 'NO',
      e.derogationReason || '',
      e.complianceStatus,
      e.recipientPartner,
    ]);
  }
  return buildCsv(headers, rows);
}

function exportAuditPackHtml(state, actor, reportingYear = 2026) {
  const year = Number(reportingYear) || 2026;
  const ops = (state.operators || []).filter((o) => canAccessMemberState(actor, o.memberState));
  const opIds = new Set(ops.map((o) => o.id));
  const passports = (state.passports || []).filter((p) => opIds.has(p.operatorId));

  const passportRowsHtml = passports
    .map((dpp) => {
      const prod = (state.products || []).find((p) => p.id === dpp.productId);
      const asm = (state.assessments || []).find((a) => a.id === dpp.assessmentId);
      return `<tr>
        <td>${escapeHtml(dpp.euRegistryUri)}</td>
        <td>${escapeHtml(prod?.sku || '')} — ${escapeHtml(prod?.name || '')}</td>
        <td>${escapeHtml(dpp.gtin14)}</td>
        <td>${escapeHtml(dpp.productGroup)}</td>
        <td>${escapeHtml(asm?.repairability?.indexDisplay || 'N/A')} (${escapeHtml(asm?.repairability?.grade || '-')})</td>
        <td>${escapeHtml(asm?.circularity?.recycledContentPct || 'N/A')}</td>
        <td>${escapeHtml(dpp.status)}</td>
      </tr>`;
    })
    .join('\n');

  const operatorSummaryHtml = ops
    .map((op) => {
      const disc = compileUnsoldGoodsDisclosure(state.unsoldEvents || [], {
        operatorId: op.id,
        reportingYear: year,
      });
      return `<tr>
        <td>${escapeHtml(op.legalName)}</td>
        <td>${escapeHtml(op.eori)}</td>
        <td>${escapeHtml(op.memberState)}</td>
        <td>${escapeHtml(op.companySize)}</td>
        <td>${escapeHtml(disc.totalUnits)}</td>
        <td>${escapeHtml(disc.totalMassKg)} kg</td>
        <td>${escapeHtml(disc.circularDiversionRatePct)}</td>
        <td>${escapeHtml(disc.compliant ? 'COMPLIANT' : 'NON-COMPLIANT')}</td>
      </tr>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>DPPForge — EU ESPR (EU 2024/1781) Compliance Dossier ${escapeHtml(year)}</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body class="print-dossier">
  <main class="dossier-container">
    <h1>EU ESPR (Regulation EU 2024/1781) Digital Product Passport &amp; Art. 24 Compliance Dossier</h1>
    <p>Reporting Year: <strong>${escapeHtml(year)}</strong> | Generated: <strong>${escapeHtml(new Date().toISOString())}</strong></p>

    <h2>1. Economic Operators &amp; Chapter VI Unsold-Goods Summary</h2>
    <table class="data-table">
      <thead>
        <tr>
          <th>Operator</th>
          <th>EORI</th>
          <th>Member State</th>
          <th>Size Tier</th>
          <th>Unsold Units</th>
          <th>Mass (kg)</th>
          <th>Circular Diversion</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        ${operatorSummaryHtml}
      </tbody>
    </table>

    <h2>2. Sealed Digital Product Passports (Art. 9–13)</h2>
    <table class="data-table">
      <thead>
        <tr>
          <th>EU Registry URI</th>
          <th>Product SKU</th>
          <th>GTIN-14</th>
          <th>ESPR Group</th>
          <th>Repairability</th>
          <th>Recycled %</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        ${passportRowsHtml}
      </tbody>
    </table>
  </main>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  sanitizeCsvCell,
  escapeHtml,
  exportPassportsCsv,
  exportUnsoldGoodsCsv,
  exportAuditPackHtml,
};
