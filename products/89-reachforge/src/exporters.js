'use strict';

const { sha256Hex, canAccessRegion } = require('./security');
const { evaluateExemptionStatus } = require('./substance-engine');
const { evaluateProductCompliance, computeComplianceReadiness } = require('./scip-engine');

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

function exportSubstancesCsv(state) {
  const headers = [
    'CAS_Number',
    'EC_Number',
    'Substance_Name',
    'RoHS3_Restricted',
    'RoHS3_Limit_PPM',
    'REACH_SVHC',
    'REACH_Annex_XVII',
    'TSCA_6h_PBT',
    'PFAS_Family',
    'PFAS_POP_Banned',
    'Status',
    'Cert_Prefix',
  ];
  const rows = (state.substances || []).map((s) => [
    s.casNumber,
    s.ecNumber || '',
    s.name,
    s.rohsRestricted ? 'YES' : 'NO',
    s.rohsLimitPpm ?? '',
    s.reachSvhc ? 'YES' : 'NO',
    s.reachAnnexXVII ? 'YES' : 'NO',
    s.tscaPbt ? 'YES' : 'NO',
    s.pfasFamily ? 'YES' : 'NO',
    s.pfasPopBanned ? 'YES' : 'NO',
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
    'Part_Number',
    'Reporting_Year',
    'IPC_Class',
    'Revision',
    'Part_Mass_ug',
    'Declared_Mass_ug',
    'Mass_Drift_Bps',
    'Status',
    'Signatory',
  ];
  const filtered = (state.declarations || []).filter((d) => canAccessRegion(actor, d.regionCode));
  const rows = filtered.map((d) => [
    d.id,
    d.supplierCode,
    d.supplierName,
    d.regionCode,
    d.partNumber,
    d.reportingYear,
    d.ipcClass,
    d.revision,
    d.partTotalMassUg,
    d.declaredMaterialsMassUg,
    d.massBalanceDriftBps,
    d.status,
    d.signatoryName,
  ]);
  return buildBomCsv(headers, rows);
}

function exportBomComplianceCsv(state, actor, reportingYear = 2026) {
  const headers = [
    'Product_SKU',
    'Product_Name',
    'Region',
    'RoHS_Category',
    'Target_Markets',
    'Reporting_Year',
    'Gate_Status',
    'RoHS3_Status',
    'REACH_SVHC_Status',
    'TSCA_PFAS_Status',
    'FMD_Coverage_Bps',
    'SVHC_Articles_Count',
    'Active_Exemptions',
    'Blocker_Codes',
  ];
  const filtered = (state.products || []).filter((p) => canAccessRegion(actor, p.regionCode));
  const rows = filtered.map((p) => {
    const ev = evaluateProductCompliance(state, p, reportingYear);
    return [
      p.sku,
      p.name,
      p.regionCode,
      p.rohsCategory,
      (p.targetMarkets || []).join('|'),
      reportingYear,
      ev.gateStatus,
      ev.rohsStatus,
      ev.reachSvhcStatus,
      ev.tscaPfasStatus,
      ev.fmdCoverageBps,
      ev.svhcArticles.length,
      ev.activeExemptions.map((e) => e.code).join('|'),
      ev.blockers.map((b) => b.code).join('|'),
    ];
  });
  return buildBomCsv(headers, rows);
}

function renderEuDocAndScipPackHtml(state, actor, { productSku = null, reportingYear = 2026 } = {}) {
  const products = (state.products || []).filter((p) => {
    if (!canAccessRegion(actor, p.regionCode)) return false;
    if (productSku) return p.sku.toUpperCase() === String(productSku).toUpperCase();
    return true;
  });
  const readiness = computeComplianceReadiness(state, reportingYear);
  const generatedAt = new Date().toISOString();
  const auditHead = (state.auditLog || []).length > 0 ? state.auditLog[state.auditLog.length - 1].hash : 'GENESIS';

  const productSections = products
    .map((p) => {
      const ev = evaluateProductCompliance(state, p, reportingYear);
      const svhcRows = ev.svhcArticles.length
        ? ev.svhcArticles
            .map(
              (a) =>
                `<tr><td>${escapeHtml(a.partNumber)}</td><td>${escapeHtml(a.casNumber)}</td><td>${escapeHtml(a.substanceName)}</td><td>${escapeHtml(a.articleO5aPpm)} ppm</td><td>${escapeHtml(a.concentrationBand)}</td><td>${escapeHtml(a.safeUseInstructions)}</td></tr>`
            )
            .join('')
        : '<tr><td colspan="6">No REACH SVHC substances > 0.1% w/w (O5A) detected.</td></tr>';

      const exRows = ev.activeExemptions.length
        ? ev.activeExemptions
            .map(
              (ex) =>
                `<li><strong>${escapeHtml(ex.code)}</strong> — Part ${escapeHtml(ex.partNumber)} (CAS ${escapeHtml(ex.casNumber)}, Status: ${escapeHtml(ex.status)}, Expires: ${escapeHtml(ex.expiresAt)})</li>`
            )
            .join('')
        : '<li>None required (100% RoHS 3 limit compliant without Annex III exemptions).</li>';

      const blockerHtml = ev.blockers.length
        ? `<div class="alert"><strong>Unresolved Blockers:</strong> ${ev.blockers.map((b) => escapeHtml(`${b.code}: ${b.message}`)).join(' | ')}</div>`
        : '<div class="ok">All EU RoHS 3 (2011/65/EU + 2015/863), REACH Annex XVII, and US TSCA/PFAS market-release checks PASSED.</div>';

      return `<section class="card">
        <h2>${escapeHtml(p.sku)} — ${escapeHtml(p.name)}</h2>
        <p class="meta">Region: ${escapeHtml(p.regionCode)} | RoHS Category: ${escapeHtml(p.rohsCategory)} | TARIC: ${escapeHtml(p.taricCode)} | Markets: ${escapeHtml((p.targetMarkets || []).join(', '))}</p>
        <p class="badges">Gate: <strong>${escapeHtml(ev.gateStatus)}</strong> | RoHS 3: <strong>${escapeHtml(ev.rohsStatus)}</strong> | REACH SVHC: <strong>${escapeHtml(ev.reachSvhcStatus)}</strong> | TSCA/PFAS: <strong>${escapeHtml(ev.tscaPfasStatus)}</strong> | FMD Coverage: <strong>${escapeHtml((ev.fmdCoverageBps / 100).toFixed(2))}%</strong></p>
        ${blockerHtml}
        <h3>REACH Art. 33 / ECHA SCIP Article-Level (O5A) Disclosures (&gt; 0.1% w/w)</h3>
        <table>
          <thead><tr><th>Part Number</th><th>CAS RN</th><th>SVHC Name</th><th>Article O5A PPM</th><th>SCIP Band</th><th>Safe Use Instructions</th></tr></thead>
          <tbody>${svhcRows}</tbody>
        </table>
        <h3>Applied RoHS Annex III Exemptions</h3>
        <ul>${exRows}</ul>
      </section>`;
    })
    .join('\n');

  const exemptionSummary = (state.exemptions || [])
    .map((ex) => {
      const st = evaluateExemptionStatus(ex);
      return `<tr><td>${escapeHtml(ex.code)}</td><td>${escapeHtml(ex.annex)}</td><td>${escapeHtml(ex.description)}</td><td>${escapeHtml(ex.expiresAt)}</td><td>${escapeHtml(st.status)}</td></tr>`;
    })
    .join('');

  const bodyDigest = sha256Hex(`${generatedAt}|${auditHead}|${products.map((p) => p.sku).join(',')}`);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ReachForge — EU RoHS 3 DoC &amp; REACH SVHC / SCIP Technical Compliance Pack</title>
  <style>
    body { font-family: Arial, Helvetica, sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }
    h1 { margin: 0 0 6px; font-size: 20px; border-bottom: 2px solid #0f172a; padding-bottom: 6px; }
    .meta { color: #475569; font-size: 12px; }
    .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 14px; margin: 14px 0; page-break-inside: avoid; }
    .ok { background: #ecfdf5; border: 1px solid #10b981; padding: 8px; border-radius: 4px; font-size: 13px; }
    .alert { background: #fef2f2; border: 1px solid #ef4444; padding: 8px; border-radius: 4px; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; }
    footer { margin-top: 20px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; }
  </style>
</head>
<body>
  <h1>EU RoHS 3 (2011/65/EU &amp; 2015/863) Declaration of Conformity &amp; REACH SVHC / ECHA SCIP Pack</h1>
  <p class="meta">Reporting Year: ${escapeHtml(reportingYear)} | Generated: ${escapeHtml(generatedAt)} | Org Readiness: ${escapeHtml(readiness.readinessPct)}% | Audit Chain Head: ${escapeHtml(auditHead.slice(0, 16))}...</p>
  ${productSections || '<p>No products in scope for this actor region.</p>'}
  <section class="card">
    <h2>Tracked RoHS Annex III Exemption Expiry Schedule</h2>
    <table>
      <thead><tr><th>Code</th><th>Annex</th><th>Description</th><th>Expiry Date</th><th>Status</th></tr></thead>
      <tbody>${exemptionSummary}</tbody>
    </table>
  </section>
  <footer>ReachForge Tamper-Evident Pack Digest (SHA-256): ${escapeHtml(bodyDigest)}</footer>
</body>
</html>`;
}

module.exports = {
  exportSubstancesCsv,
  exportDeclarationsCsv,
  exportBomComplianceCsv,
  renderEuDocAndScipPackHtml,
};
