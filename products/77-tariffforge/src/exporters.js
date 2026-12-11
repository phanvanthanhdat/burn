'use strict';

const { computePortfolioSummary, evaluateCustomsGate } = require('./governance-engine');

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

function fmtPctBps(bps) {
  return `${(Number(bps || 0) / 100).toFixed(2)}%`;
}

function exportClassificationsCsv(state, importerScope = null) {
  const impMap = new Map((state.importers || []).map((i) => [i.id, i]));
  const skus = (state.skus || []).filter((s) => !importerScope || importerScope.includes(s.importerId));
  const headers = [
    'SkuId',
    'SkuCode',
    'ProductName',
    'Importer',
    'HsCode',
    'OriginCountry',
    'MfnDutyBps',
    'UsSection301Bps',
    'UsSection232Bps',
    'AdCvdBps',
    'CbamScope',
    'EmbeddedCo2eKgPerUnit',
    'PgaFlags',
    'PgaClearances',
    'BindingRulingRef',
    'Status',
    'ClassifiedBy',
    'ApprovedBy',
    'GriJustification',
  ];
  const rows = skus.map((s) => [
    s.id,
    s.skuCode,
    s.productName,
    impMap.get(s.importerId)?.name || s.importerId,
    s.hsCode,
    s.originCountry,
    s.mfnDutyBps,
    s.usSection301Bps,
    s.usSection232Bps,
    s.adCvdBps,
    s.cbamScope ? 'TRUE' : 'FALSE',
    s.embeddedCo2eKgPerUnit || 0,
    (s.pgaFlags || []).join(' | '),
    (s.pgaClearances || []).join(' | '),
    s.bindingRulingRef || '',
    s.status,
    s.classifiedBy,
    s.approvedBy || '',
    s.griJustification,
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportOriginCertsCsv(state, importerScope = null) {
  const impMap = new Map((state.importers || []).map((i) => [i.id, i]));
  const certs = (state.originCertificates || []).filter((c) => !importerScope || importerScope.includes(c.importerId));
  const headers = [
    'OriginCertId',
    'Importer',
    'SkuCode',
    'HsCode',
    'FtaCode',
    'ExportCountry',
    'ImportCountry',
    'RvcMethod',
    'SelectedRvcBps',
    'RequiredRvcBps',
    'TariffShiftRule',
    'TariffShiftPassed',
    'CircumventionFlag',
    'Qualifies',
    'Status',
    'ValidFrom',
    'ValidUntil',
    'PreparedBy',
    'ApprovedBy',
    'CertKid',
  ];
  const rows = certs.map((c) => [
    c.id,
    impMap.get(c.importerId)?.name || c.importerId,
    c.skuCode,
    c.hsCode,
    c.ftaCode,
    c.exportCountry,
    c.importCountry,
    c.evaluation?.method || '',
    c.evaluation?.selectedRvcBps || 0,
    c.evaluation?.requiredRvcBps || 0,
    c.evaluation?.shiftRule || '',
    c.evaluation?.tariffShiftPassed ? 'TRUE' : 'FALSE',
    c.evaluation?.circumventionFlag ? 'TRUE' : 'FALSE',
    c.evaluation?.qualifies ? 'TRUE' : 'FALSE',
    c.status,
    c.validFrom,
    c.validUntil,
    c.preparedBy,
    c.approvedBy || '',
    c.certificate?.kid || '',
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportLandedCostCsv(state, importerScope = null) {
  const impMap = new Map((state.importers || []).map((i) => [i.id, i]));
  const shipments = (state.shipments || []).filter((s) => !importerScope || importerScope.includes(s.importerId));
  const headers = [
    'ShipmentId',
    'EntryNumber',
    'Importer',
    'SkuCode',
    'HsCode',
    'OriginCountry',
    'DestCountry',
    'PortOfEntry',
    'ValuationBasis',
    'Quantity',
    'GoodsValueCents',
    'CifValueCents',
    'FtaCode',
    'BaseDutyCents',
    'Section301DutyCents',
    'Section232DutyCents',
    'AdCvdDutyCents',
    'MpfCents',
    'HmfCents',
    'CbamCents',
    'ImportVatCents',
    'TotalLandedCostCents',
    'FtaDutySavingsCents',
    'Status',
    'CertKid',
  ];
  const rows = shipments.map((s) => {
    const sim = s.simulation || {};
    const b = sim.breakdownCents || {};
    return [
      s.id,
      s.entryNumber,
      impMap.get(s.importerId)?.name || s.importerId,
      s.skuCode || '',
      s.hsCode || '',
      s.originCountry,
      s.destCountry,
      s.portOfEntry,
      sim.valuationBasis || '',
      sim.quantity || 0,
      sim.goodsValueCents || 0,
      sim.cifValueCents || 0,
      sim.ftaCode || '',
      b.baseDutyCents || 0,
      b.section301DutyCents || 0,
      b.section232DutyCents || 0,
      b.adCvdDutyCents || 0,
      b.mpfCents || 0,
      b.hmfCents || 0,
      b.cbamCents || 0,
      b.importVatCents || 0,
      b.totalLandedCostCents || 0,
      b.ftaDutySavingsCents || 0,
      s.status,
      s.certificate?.kid || '',
    ];
  });
  return buildCsvBuffer(headers, rows);
}

function exportCustomsDossierHtml(state, importerId = null, importerScope = null) {
  const summary = computePortfolioSummary(state, importerId, importerScope);
  const gate = evaluateCustomsGate(state, { importerId: importerId || undefined });
  const filterFn = (id) => {
    if (importerId && id !== importerId) return false;
    if (importerScope && !importerScope.includes(id)) return false;
    return true;
  };
  const skus = (state.skus || []).filter((s) => filterFn(s.importerId));
  const certs = (state.originCertificates || []).filter((c) => filterFn(c.importerId));
  const shipments = (state.shipments || []).filter((s) => filterFn(s.importerId));

  const skuRows = skus
    .map(
      (s) =>
        `<tr><td>${escapeHtml(s.skuCode)}</td><td>${escapeHtml(s.productName)}</td><td>${escapeHtml(s.hsCode)}</td><td>${escapeHtml(s.originCountry)}</td><td>${escapeHtml(fmtPctBps(s.mfnDutyBps))}</td><td>${escapeHtml(fmtPctBps(s.usSection301Bps))}</td><td>${escapeHtml(s.cbamScope ? 'CBAM' : 'No')}</td><td>${escapeHtml(s.status)}</td></tr>`
    )
    .join('\n');

  const certRows = certs
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.id)}</td><td>${escapeHtml(c.skuCode)}</td><td>${escapeHtml(c.ftaCode)}</td><td>${escapeHtml(c.exportCountry)} &rarr; ${escapeHtml(c.importCountry)}</td><td>${escapeHtml(fmtPctBps(c.evaluation?.selectedRvcBps))}</td><td>${escapeHtml(c.validUntil)}</td><td>${escapeHtml(c.status)}</td></tr>`
    )
    .join('\n');

  const shipRows = shipments
    .map((s) => {
      const b = (s.simulation && s.simulation.breakdownCents) || {};
      return `<tr><td>${escapeHtml(s.entryNumber)}</td><td>${escapeHtml(s.skuCode)}</td><td>${escapeHtml(s.originCountry)} &rarr; ${escapeHtml(s.destCountry)}</td><td>${escapeHtml(fmtUsd(b.totalDutyCents))}</td><td>${escapeHtml(fmtUsd(b.cbamCents))}</td><td>${escapeHtml(fmtUsd(b.totalLandedCostCents))}</td><td>${escapeHtml(s.status)}</td></tr>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TariffForge — CBP 19 CFR §163 &amp; EU CBAM Trade Compliance Audit Dossier</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-dossier">
  <div class="dossier-page">
    <header class="dossier-header">
      <h1>TariffForge Trade Compliance &amp; Customs Audit Dossier</h1>
      <p>CBP 19 CFR §163 Recordkeeping • FTA Rules of Origin (USMCA / EVFTA / RCEP) • Section 301/232 &amp; EU CBAM</p>
      <p>Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(importerId || 'ALL_IMPORTERS')} | Gate Decision: <strong>${escapeHtml(gate.decision)}</strong></p>
    </header>

    <section class="dossier-section">
      <h2>1. Executive Customs Readiness Summary</h2>
      <table>
        <tbody>
          <tr><th>Compliance Readiness Score</th><td>${escapeHtml(summary.readinessScore)} / 100</td><th>Approved / Pending SKUs</th><td>${escapeHtml(summary.approvedSkus)} / ${escapeHtml(summary.pendingSkus)}</td></tr>
          <tr><th>Certified FTA Origin Certs (TFCO1)</th><td>${escapeHtml(summary.certifiedOriginCerts)}</td><th>Total Duty Exposure</th><td>${escapeHtml(fmtUsd(summary.totalDutyExposureCents))}</td></tr>
          <tr><th>Total FTA Duty Savings</th><td>${escapeHtml(fmtUsd(summary.totalFtaSavingsCents))}</td><th>EU CBAM Carbon Liability</th><td>${escapeHtml(fmtUsd(summary.totalCbamLiabilityCents))}</td></tr>
        </tbody>
      </table>
    </section>

    <section class="dossier-section">
      <h2>2. Master HS/HTS Classification Schedule</h2>
      <table>
        <thead><tr><th>SKU</th><th>Product</th><th>HS/HTS</th><th>Origin</th><th>MFN</th><th>Sec 301</th><th>CBAM</th><th>Status</th></tr></thead>
        <tbody>${skuRows}</tbody>
      </table>
    </section>

    <section class="dossier-section">
      <h2>3. FTA Rules-of-Origin &amp; RVC Certificates (TFCO1)</h2>
      <table>
        <thead><tr><th>Cert ID</th><th>SKU</th><th>FTA</th><th>Corridor</th><th>RVC</th><th>Valid Until</th><th>Status</th></tr></thead>
        <tbody>${certRows}</tbody>
      </table>
    </section>

    <section class="dossier-section">
      <h2>4. Landed-Cost &amp; Customs Valuation Entries (TFLC1)</h2>
      <table>
        <thead><tr><th>Entry #</th><th>SKU</th><th>Corridor</th><th>Total Duty</th><th>CBAM</th><th>Total Landed</th><th>Status</th></tr></thead>
        <tbody>${shipRows}</tbody>
      </table>
    </section>
  </div>
</body>
</html>`;
}

module.exports = {
  exportClassificationsCsv,
  exportOriginCertsCsv,
  exportLandedCostCsv,
  exportCustomsDossierHtml,
};
