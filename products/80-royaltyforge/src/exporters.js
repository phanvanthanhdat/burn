'use strict';

const { getLicensorWhtProfile } = require('./agreement-engine');
const { evaluateRoyaltyGate } = require('./settlement-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatUsd(cents) {
  const num = Number(cents || 0) / 100;
  return `$${num.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function exportStatementsCsv(state, visibleLicensorIds = null) {
  const headers = [
    'StatementId',
    'AgreementId',
    'AgreementTitle',
    'LicensorId',
    'LicensorName',
    'Period',
    'Status',
    'Currency',
    'GrossSalesCents',
    'CappedDeductionsCents',
    'NetReceiptsCents',
    'GrossRoyaltyCents',
    'ReserveHeldCents',
    'ReserveReleasedCents',
    'TotalRecoupedCents',
    'MgShortfallCents',
    'WhtRateBps',
    'WhtWithheldCents',
    'NetPayableCents',
    'PreparedBy',
    'CertifiedBy',
  ];
  const stmts = (state.statements || []).filter(
    (s) => !visibleLicensorIds || visibleLicensorIds.has(s.licensorId)
  );
  const rows = stmts.map((s) => [
    s.id,
    s.agreementId,
    s.agreementTitle,
    s.licensorId,
    s.licensorName,
    s.period,
    s.status,
    s.currency,
    s.grossSalesCents,
    s.cappedDeductionsCents,
    s.netReceiptsCents,
    s.grossRoyaltyCents,
    s.reserveHeldCents,
    s.reserveReleasedCents,
    s.totalRecoupedCents,
    s.mgShortfallCents,
    s.whtRateBps,
    s.whtWithheldCents,
    s.netPayableCents,
    s.preparedBy,
    s.certifiedBy || '',
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportSalesCsv(state, visibleLicensorIds = null) {
  const headers = [
    'SaleId',
    'ExternalSaleId',
    'AgreementId',
    'LicensorId',
    'Period',
    'SaleDate',
    'SKU',
    'Country',
    'Channel',
    'SourceCurrency',
    'FxRateMicros',
    'UnitsSold',
    'GrossSalesCents',
    'CappedDeductionsCents',
    'DeductionTrimmedCents',
    'NetReceiptsCents',
    'ComplianceFlags',
  ];
  const sales = (state.salesEvents || []).filter(
    (s) => !visibleLicensorIds || visibleLicensorIds.has(s.licensorId)
  );
  const rows = sales.map((s) => [
    s.id,
    s.externalSaleId,
    s.agreementId,
    s.licensorId,
    s.period,
    s.saleDate,
    s.sku,
    s.country,
    s.channel,
    s.sourceCurrency,
    s.fxRateMicros,
    s.unitsSold,
    s.grossSalesCents,
    s.cappedDeductionsCents,
    s.deductionCapTrimmedCents || 0,
    s.netReceiptsCents,
    (s.complianceFlags || []).join(';'),
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportRecoupmentCsv(state, visibleLicensorIds = null) {
  const headers = [
    'AgreementId',
    'Title',
    'LicensorId',
    'LicensorName',
    'IpType',
    'Status',
    'CrossCollateralGroup',
    'AdvanceCents',
    'UnrecoupedAdvanceCents',
    'RecoupedToDateCents',
    'MinimumGuaranteeCents',
    'RecoupmentRateBps',
    'WhtRateBps',
  ];
  const agrs = (state.agreements || []).filter(
    (a) => !visibleLicensorIds || visibleLicensorIds.has(a.licensorId)
  );
  const rows = agrs.map((a) => {
    const lic = (state.licensors || []).find((l) => l.id === a.licensorId);
    const wht = lic ? getLicensorWhtProfile(lic) : { whtRateBps: 3000 };
    const recouped = Math.max(0, Number(a.advanceCents || 0) - Number(a.unrecoupedAdvanceCents || 0));
    return [
      a.id,
      a.title,
      a.licensorId,
      lic ? lic.legalName : a.licensorId,
      a.ipType,
      a.status,
      a.crossCollateralGroupId || '',
      a.advanceCents,
      a.unrecoupedAdvanceCents,
      recouped,
      a.minimumGuaranteeCents,
      a.recoupmentRateBps,
      wht.whtRateBps,
    ];
  });
  return buildBomCsvBuffer(headers, rows);
}

function exportJournalEntriesCsv(state, visibleLicensorIds = null) {
  const headers = [
    'StatementId',
    'AgreementId',
    'Period',
    'Status',
    'Currency',
    'AccountCode',
    'AccountName',
    'Side',
    'AmountCents',
    'Memo',
  ];
  const stmts = (state.statements || []).filter(
    (s) => !visibleLicensorIds || visibleLicensorIds.has(s.licensorId)
  );
  const rows = [];
  for (const s of stmts) {
    const je = s.journalEntry;
    if (!je || !Array.isArray(je.lines)) continue;
    for (const line of je.lines) {
      rows.push([
        s.id,
        s.agreementId,
        s.period,
        s.status,
        s.currency,
        line.accountCode,
        line.accountName,
        line.side,
        line.amountCents,
        line.memo,
      ]);
    }
  }
  return buildBomCsvBuffer(headers, rows);
}

function renderAuditDossierHtml(state, visibleLicensorIds = null) {
  const gate = evaluateRoyaltyGate(state);
  const licensors = (state.licensors || []).filter(
    (l) => !visibleLicensorIds || visibleLicensorIds.has(l.id)
  );
  const agreements = (state.agreements || []).filter(
    (a) => !visibleLicensorIds || visibleLicensorIds.has(a.licensorId)
  );
  const statements = (state.statements || []).filter(
    (s) => !visibleLicensorIds || visibleLicensorIds.has(s.licensorId)
  );

  const totalEarned = statements.reduce((acc, s) => acc + Number(s.grossRoyaltyCents || 0), 0);
  const totalRecouped = statements.reduce((acc, s) => acc + Number(s.totalRecoupedCents || 0), 0);
  const totalPayable = statements.reduce((acc, s) => acc + Number(s.netPayableCents || 0), 0);
  const totalUnrecouped = agreements.reduce((acc, a) => acc + Number(a.unrecoupedAdvanceCents || 0), 0);

  const stmtRows = statements.map((s) => `
    <tr>
      <td>${escapeHtml(s.id)}</td>
      <td>${escapeHtml(s.licensorName)}</td>
      <td>${escapeHtml(s.agreementTitle)}</td>
      <td>${escapeHtml(s.period)}</td>
      <td>${escapeHtml(s.status)}</td>
      <td>${escapeHtml(formatUsd(s.grossRoyaltyCents))}</td>
      <td>${escapeHtml(formatUsd(s.totalRecoupedCents))}</td>
      <td>${escapeHtml(formatUsd(s.whtWithheldCents))}</td>
      <td>${escapeHtml(formatUsd(s.netPayableCents))}</td>
    </tr>`).join('');

  const agrRows = agreements.map((a) => `
    <tr>
      <td>${escapeHtml(a.id)}</td>
      <td>${escapeHtml(a.title)}</td>
      <td>${escapeHtml(a.ipType)}</td>
      <td>${escapeHtml(a.tierMode)} / ${escapeHtml(a.calculationBasis)}</td>
      <td>${escapeHtml(formatUsd(a.advanceCents))}</td>
      <td>${escapeHtml(formatUsd(a.unrecoupedAdvanceCents))}</td>
      <td>${escapeHtml(formatUsd(a.minimumGuaranteeCents))}</td>
      <td>${escapeHtml(a.status)}</td>
    </tr>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>RoyaltyForge — IP Licensing &amp; Royalty Audit Dossier (A4)</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="dossier-body">
  <div class="dossier-page">
    <header class="dossier-header">
      <h1>RoyaltyForge — Executive IP Royalty &amp; ASC 606 Audit Dossier</h1>
      <p>Generated: ${escapeHtml(new Date().toISOString())} | Payout Gate: <strong>${escapeHtml(gate.decision)}</strong> (${escapeHtml(gate.blockerCount)} blockers)</p>
    </header>
    <section class="dossier-kpis">
      <div class="kpi-card"><span>Licensors</span><strong>${escapeHtml(licensors.length)}</strong></div>
      <div class="kpi-card"><span>Active IP Agreements</span><strong>${escapeHtml(agreements.length)}</strong></div>
      <div class="kpi-card"><span>Total Royalty Earned</span><strong>${escapeHtml(formatUsd(totalEarned))}</strong></div>
      <div class="kpi-card"><span>Advances Recouped</span><strong>${escapeHtml(formatUsd(totalRecouped))}</strong></div>
      <div class="kpi-card"><span>Unrecouped Balance</span><strong>${escapeHtml(formatUsd(totalUnrecouped))}</strong></div>
      <div class="kpi-card"><span>Net Payable</span><strong>${escapeHtml(formatUsd(totalPayable))}</strong></div>
    </section>
    <h2>IP Licensing Agreements &amp; Recoupment Ledger</h2>
    <table>
      <thead><tr><th>ID</th><th>Agreement</th><th>IP Type</th><th>Structure</th><th>Advance</th><th>Unrecouped</th><th>Min Guarantee</th><th>Status</th></tr></thead>
      <tbody>${agrRows}</tbody>
    </table>
    <h2>Royalty Statements &amp; Withholding Summary</h2>
    <table>
      <thead><tr><th>ID</th><th>Licensor</th><th>Agreement</th><th>Period</th><th>Status</th><th>Gross Royalty</th><th>Recouped</th><th>WHT</th><th>Net Payable</th></tr></thead>
      <tbody>${stmtRows}</tbody>
    </table>
  </div>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const gate = evaluateRoyaltyGate(state);
  const licensorCount = (state.licensors || []).length;
  const agreementCount = (state.agreements || []).length;
  const certifiedAgreements = (state.agreements || []).filter((a) => a.status === 'ACTIVE').length;
  const salesCount = (state.salesEvents || []).length;
  const statementCount = (state.statements || []).length;
  const certifiedStatements = (state.statements || []).filter((s) => s.status === 'CERTIFIED').length;
  const openDisputes = (state.disputes || []).filter((d) => d.status === 'OPEN').length;
  const unrecoupedCents = (state.agreements || []).reduce((acc, a) => acc + Number(a.unrecoupedAdvanceCents || 0), 0);
  const netPayableCents = (state.statements || []).reduce((acc, s) => acc + Number(s.netPayableCents || 0), 0);
  const auditCount = (state.auditLog || []).length;

  return [
    '# HELP royaltyforge_licensors_total Total registered IP licensors',
    '# TYPE royaltyforge_licensors_total gauge',
    `royaltyforge_licensors_total ${licensorCount}`,
    '# HELP royaltyforge_agreements_total Total IP licensing agreements',
    '# TYPE royaltyforge_agreements_total gauge',
    `royaltyforge_agreements_total ${agreementCount}`,
    '# HELP royaltyforge_agreements_certified_total Certified active IP licensing agreements',
    '# TYPE royaltyforge_agreements_certified_total gauge',
    `royaltyforge_agreements_certified_total ${certifiedAgreements}`,
    '# HELP royaltyforge_sales_events_total Total ingested royalty sales events',
    '# TYPE royaltyforge_sales_events_total counter',
    `royaltyforge_sales_events_total ${salesCount}`,
    '# HELP royaltyforge_statements_total Total royalty statements',
    '# TYPE royaltyforge_statements_total gauge',
    `royaltyforge_statements_total ${statementCount}`,
    `royaltyforge_statements_certified_total ${certifiedStatements}`,
    '# HELP royaltyforge_open_disputes_total Open licensor royalty disputes',
    '# TYPE royaltyforge_open_disputes_total gauge',
    `royaltyforge_open_disputes_total ${openDisputes}`,
    '# HELP royaltyforge_unrecouped_advance_cents Total unrecouped prepaid royalty advances in cents',
    '# TYPE royaltyforge_unrecouped_advance_cents gauge',
    `royaltyforge_unrecouped_advance_cents ${unrecoupedCents}`,
    '# HELP royaltyforge_net_payable_cents Total net payable royalties in cents',
    '# TYPE royaltyforge_net_payable_cents gauge',
    `royaltyforge_net_payable_cents ${netPayableCents}`,
    '# HELP royaltyforge_gate_cleared Compliance payout gate status (1=ALLOW, 0=BLOCK)',
    '# TYPE royaltyforge_gate_cleared gauge',
    `royaltyforge_gate_cleared ${gate.cleared ? 1 : 0}`,
    '# HELP royaltyforge_audit_events_total Tamper-evident audit chain entries',
    '# TYPE royaltyforge_audit_events_total counter',
    `royaltyforge_audit_events_total ${auditCount}`,
    '',
  ].join('\n');
}

module.exports = {
  csvCell,
  exportStatementsCsv,
  exportSalesCsv,
  exportRecoupmentCsv,
  exportJournalEntriesCsv,
  renderAuditDossierHtml,
  renderPrometheusMetrics,
};
