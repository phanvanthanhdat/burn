'use strict';

const { sha256Hex, canAccessRegion } = require('./security');
const { evaluateProductCompliance, computeOecd5StepScore } = require('./form-sd-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function csvCell(val) {
  let str = val === null || val === undefined ? '' : String(val);
  // Neutralize Excel / Google Sheets formula injection
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    str = `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildBomCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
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

function exportSmeltersCsv(state) {
  const headers = [
    'Smelter_CID',
    'Smelter_Name',
    'Mineral',
    'Country_Code',
    'RMAP_Status',
    'Covered_Country',
    'CAHRA_Area',
    'UFLPA_Presumption',
    'Verification_Status',
    'Cert_Prefix',
  ];
  const rows = (state.smelters || []).map((s) => [
    s.cid,
    s.name,
    s.mineral,
    s.countryCode,
    s.rmapStatus,
    s.coveredCountry ? 'YES' : 'NO',
    s.cahraArea ? 'YES' : 'NO',
    s.uflpaPresumption ? 'YES' : 'NO',
    s.status,
    s.certificate ? s.certificate.prefix : '',
  ]);
  return buildBomCsv(headers, rows);
}

function exportDeclarationsCsv(state, actor) {
  const headers = [
    'Declaration_ID',
    'Supplier_Code',
    'Supplier_Name',
    'Region',
    'Reporting_Year',
    'Template',
    'Version',
    'Revision',
    'Status',
    'Recycled_Bps',
    'DRC_Exposed',
    'UFLPA_Risk',
    'Smelter_Count',
    'Signatory',
  ];
  const filtered = (state.declarations || []).filter((d) => canAccessRegion(actor, d.regionCode));
  const rows = filtered.map((d) => [
    d.id,
    d.supplierCode,
    d.supplierName,
    d.regionCode,
    d.reportingYear,
    d.templateType,
    d.templateVersion,
    d.revision,
    d.status,
    d.recycledBps,
    d.drcCoveredCountrySourcing ? 'YES' : 'NO',
    d.uflpaRiskDetected ? 'YES' : 'NO',
    (d.smelterCids || []).length,
    d.signatoryName,
  ]);
  return buildBomCsv(headers, rows);
}

function exportBomRollupCsv(state, actor, reportingYear = 2026) {
  const headers = [
    'Product_SKU',
    'Product_Name',
    'Region',
    'Regime',
    'UFLPA_Sector',
    'Reporting_Year',
    'Gate_Status',
    'SEC_Determination',
    'Mineral_Mass_Grams',
    'Coverage_Bps',
    'RMAP_Conformant_Bps',
    'Recycled_Scrap_Bps',
    'Blocker_Codes',
  ];
  const filtered = (state.products || []).filter((p) => canAccessRegion(actor, p.regionCode));
  const rows = filtered.map((p) => {
    const ev = evaluateProductCompliance(state, p, reportingYear);
    return [
      ev.sku,
      ev.name,
      ev.regionCode,
      ev.regime,
      ev.uflpaSector,
      ev.reportingYear,
      ev.gateStatus,
      ev.rollup.secDetermination,
      ev.rollup.totalMineralMassGrams,
      ev.rollup.coverageBps,
      ev.rollup.rmapConformantBps,
      ev.rollup.recycledScrapBps,
      ev.blockers.map((b) => b.code).join('|'),
    ];
  });
  return buildBomCsv(headers, rows);
}

function exportJournalEntriesCsv(state) {
  const headers = [
    'JE_ID',
    'Date',
    'Reporting_Year',
    'Account_Code',
    'Account_Name',
    'Debit_Cents',
    'Credit_Cents',
    'Memo',
  ];
  const rows = (state.journalEntries || []).map((je) => [
    je.jeId,
    je.date,
    je.reportingYear,
    je.accountCode,
    je.accountName,
    je.debitCents,
    je.creditCents,
    je.memo,
  ]);
  return buildBomCsv(headers, rows);
}

function exportFormSdDossierText(state, actor, reportingYear = 2026) {
  const yr = Number(reportingYear);
  const filing = (state.formSdFilings || []).find((f) => Number(f.reportingYear) === yr);
  const scorecard = computeOecd5StepScore(state, yr, actor);
  const smelters = state.smelters || [];

  const lines = [
    '================================================================================',
    'UNITED STATES SECURITIES AND EXCHANGE COMMISSION — FORM SD SPECIALIZED DISCLOSURE',
    'Dodd-Frank Wall Street Reform and Consumer Protection Act Section 1502 (17 CFR 240.13p-1)',
    'EU Conflict Minerals Regulation (EU) 2017/821 & US UFLPA (P.L. 117-78) Evidence Pack',
    '================================================================================',
    `Reporting Year:          ${yr}`,
    `Issuer Name:             ${filing ? filing.issuerName : 'ConflictForge Enterprise Issuer'}`,
    `SEC CIK:                 ${filing ? filing.cik : 'PENDING'}`,
    `Filing Status:           ${filing ? filing.status : 'OPEN_IN_PROGRESS'}`,
    `CFSD1 Seal Certificate:  ${filing && filing.certificate ? filing.certificate.token : 'UNSEALED_DRAFT'}`,
    `OECD 5-Step Readiness:   ${scorecard.scorePct}%`,
    '',
    '--- ITEM 1.01: REASONABLE COUNTRY OF ORIGIN INQUIRY (RCOI) SUMMARY ---',
    `Products Evaluated:      ${scorecard.productsEvaluated} (PASS: ${scorecard.productsPassingGate} | BLOCKED: ${scorecard.productsBlockedGate})`,
    `Certified Declarations:  ${scorecard.declarationsCertified} / ${scorecard.declarationsTotal}`,
    `Open 90-Day CAPs:        ${scorecard.openCaps}`,
    '',
    '--- ITEM 1.02: PRODUCT BOM MINERAL ROLL-UP & DETERMINATION ---',
  ];

  for (const ev of scorecard.evaluations) {
    lines.push(
      `  * ${ev.sku} [${ev.regionCode}/${ev.regime}] -> ${ev.gateStatus} | ${ev.rollup.secDetermination} | Coverage: ${ev.rollup.coverageBps} bps | RMAP: ${ev.rollup.rmapConformantBps} bps | Recycled: ${ev.rollup.recycledScrapBps} bps`
    );
  }

  lines.push('', '--- RMI SMELTER OR REFINER (SOR) REGISTRY SUMMARY ---');
  for (const s of smelters) {
    lines.push(
      `  * ${s.cid} | ${s.mineral.padEnd(10)} | ${s.countryCode.padEnd(6)} | ${s.rmapStatus.padEnd(20)} | ${s.name}`
    );
  }

  const bodyWithoutDigest = lines.join('\n');
  const digest = sha256Hex(bodyWithoutDigest);
  return `${bodyWithoutDigest}\n\nSHA-256 Dossier Integrity Digest: ${digest}\n`;
}

function exportAuditPackHtml(state, actor, reportingYear = 2026) {
  const yr = Number(reportingYear);
  const scorecard = computeOecd5StepScore(state, yr, actor);
  const filing = (state.formSdFilings || []).find((f) => Number(f.reportingYear) === yr);
  const smelters = state.smelters || [];

  const productRows = scorecard.evaluations
    .map(
      (ev) => `<tr>
        <td>${escapeHtml(ev.sku)}</td>
        <td>${escapeHtml(ev.name)}</td>
        <td>${escapeHtml(ev.regionCode)}</td>
        <td>${escapeHtml(ev.uflpaSector)}</td>
        <td>${escapeHtml(ev.gateStatus)}</td>
        <td>${escapeHtml(ev.rollup.secDetermination)}</td>
        <td>${escapeHtml(ev.rollup.coverageBps)} bps</td>
        <td>${escapeHtml(ev.rollup.rmapConformantBps)} bps</td>
      </tr>`
    )
    .join('\n');

  const smelterRows = smelters
    .map(
      (s) => `<tr>
        <td>${escapeHtml(s.cid)}</td>
        <td>${escapeHtml(s.name)}</td>
        <td>${escapeHtml(s.mineral)}</td>
        <td>${escapeHtml(s.countryCode)}</td>
        <td>${escapeHtml(s.rmapStatus)}</td>
        <td>${escapeHtml(s.status)}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>ConflictForge SEC Form SD &amp; UFLPA Audit Pack — FY${escapeHtml(yr)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-pack">
  <main class="pack-sheet">
    <h1>ConflictForge — SEC Form SD, EU 2017/821 &amp; UFLPA Audit Pack (FY${escapeHtml(yr)})</h1>
    <p>Issuer: ${escapeHtml(filing ? filing.issuerName : 'ConflictForge Enterprise')} | Filing Status: ${escapeHtml(filing ? filing.status : 'OPEN')} | OECD 5-Step Score: ${escapeHtml(scorecard.scorePct)}%</p>
    <h2>Product BOM Mineral Roll-Up &amp; Compliance Gate</h2>
    <table>
      <thead>
        <tr><th>SKU</th><th>Product</th><th>Region</th><th>UFLPA Sector</th><th>Gate</th><th>Determination</th><th>Coverage</th><th>RMAP</th></tr>
      </thead>
      <tbody>${productRows}</tbody>
    </table>
    <h2>RMI Smelter / Refiner (SOR) Registry</h2>
    <table>
      <thead>
        <tr><th>CID</th><th>Smelter Name</th><th>Mineral</th><th>Country</th><th>RMAP Status</th><th>Verification</th></tr>
      </thead>
      <tbody>${smelterRows}</tbody>
    </table>
  </main>
</body>
</html>`;
}

function exportPrometheusMetrics(state) {
  const sm = state.smelters || [];
  const decls = state.declarations || [];
  const caps = state.caps || [];
  const scorecard = computeOecd5StepScore(state, 2026);
  const lines = [
    '# HELP conflictforge_products_total Total registered in-scope products',
    '# TYPE conflictforge_products_total gauge',
    `conflictforge_products_total ${(state.products || []).length}`,
    '# HELP conflictforge_products_gate_blocked Products currently blocked at supply-chain release gate',
    '# TYPE conflictforge_products_gate_blocked gauge',
    `conflictforge_products_gate_blocked ${scorecard.productsBlockedGate}`,
    '# HELP conflictforge_smelters_rmap_conformant Verified RMAP conformant smelters',
    '# TYPE conflictforge_smelters_rmap_conformant gauge',
    `conflictforge_smelters_rmap_conformant ${sm.filter((s) => s.rmapStatus === 'RMAP_CONFORMANT').length}`,
    '# HELP conflictforge_smelters_uflpa_flagged Smelters flagged for UFLPA forced-labor risk',
    '# TYPE conflictforge_smelters_uflpa_flagged gauge',
    `conflictforge_smelters_uflpa_flagged ${sm.filter((s) => s.rmapStatus === 'UFLPA_ENTITY_LIST' || s.uflpaPresumption).length}`,
    '# HELP conflictforge_declarations_certified Certified supplier CMRT/EMRT declarations',
    '# TYPE conflictforge_declarations_certified gauge',
    `conflictforge_declarations_certified ${decls.filter((d) => d.status === 'CERTIFIED').length}`,
    '# HELP conflictforge_open_caps Active 90-day smelter transition CAPs',
    '# TYPE conflictforge_open_caps gauge',
    `conflictforge_open_caps ${caps.filter((c) => c.status !== 'VERIFIED_CLOSED').length}`,
    '# HELP conflictforge_oecd_readiness_pct OECD 5-Step readiness percentage',
    '# TYPE conflictforge_oecd_readiness_pct gauge',
    `conflictforge_oecd_readiness_pct ${scorecard.scorePct}`,
    '',
  ];
  return lines.join('\n');
}

module.exports = {
  csvCell,
  exportSmeltersCsv,
  exportDeclarationsCsv,
  exportBomRollupCsv,
  exportJournalEntriesCsv,
  exportFormSdDossierText,
  exportAuditPackHtml,
  exportPrometheusMetrics,
};
