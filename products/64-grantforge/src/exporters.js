'use strict';

const { nowIso, verifyAuditChain } = require('./security');
const { computeTaxYearCalculation } = require('./tax-engine');
const { evaluateFilingGate } = require('./governance-engine');

const UTF8_BOM = '\uFEFF';

function escapeCsvCell(val) {
  let str = val === null || val === undefined ? '' : String(val);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = "'" + str;
  }
  if (/[",\r\n]/.test(str)) {
    return '"' + str.replace(/"/g, '""') + '"';
  }
  return str;
}

function buildCsv(headers, rows) {
  const lines = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function escapeHtml(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtUsd(cents) {
  const n = Number(cents || 0) / 100;
  return '$' + n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function exportQreBreakdownCsv(state, taxYearId) {
  const calc = computeTaxYearCalculation(state, taxYearId);
  const headers = [
    'TaxYear',
    'EntryType',
    'RecordId',
    'ProjectId',
    'NameOrVendor',
    'CategoryOrRole',
    'GrossAmountUSD',
    'QualifiedRatePct',
    'QualifiedQRE_USD',
    'ExcludedUSD',
    'StatutoryRule'
  ];
  const rows = [];
  for (const w of calc.wageBreakdown) {
    rows.push([
      `FY${calc.fiscalYear}`,
      'W2_WAGE',
      w.id,
      w.projectId,
      w.employeeName,
      w.roleTitle,
      (w.w2WagesCents / 100).toFixed(2),
      (w.effectiveBps / 100).toFixed(2),
      (w.qreCents / 100).toFixed(2),
      (w.excludedCents / 100).toFixed(2),
      w.reason
    ]);
  }
  for (const e of calc.expenseBreakdown) {
    rows.push([
      `FY${calc.fiscalYear}`,
      e.category,
      e.id,
      e.projectId,
      e.vendorName,
      e.category,
      (e.amountCents / 100).toFixed(2),
      (e.capBps / 100).toFixed(2),
      (e.qreCents / 100).toFixed(2),
      (e.excludedCents / 100).toFixed(2),
      e.reason
    ]);
  }
  return buildCsv(headers, rows);
}

function exportSectionGProjectsCsv(state, taxYearId) {
  const calc = computeTaxYearCalculation(state, taxYearId);
  const headers = [
    'TaxYear',
    'ProjectCode',
    'ProjectName',
    'BusinessComponentType',
    'QualifiedStatus',
    'FourPartScore',
    'EvidenceItems',
    'WageQRE_USD',
    'ContractorQRE_USD',
    'SupplyQRE_USD',
    'CloudQRE_USD',
    'TotalQRE_USD',
    'ExcludedUSD'
  ];
  const rows = calc.projects.map((p) => [
    `FY${calc.fiscalYear}`,
    p.code,
    p.name,
    p.businessComponentType,
    p.qualifiedStatus,
    p.fourPartScore,
    p.evidenceCount,
    (p.wageQreCents / 100).toFixed(2),
    (p.contractorQreCents / 100).toFixed(2),
    (p.supplyQreCents / 100).toFixed(2),
    (p.cloudQreCents / 100).toFixed(2),
    (p.totalQreCents / 100).toFixed(2),
    (p.excludedCents / 100).toFixed(2)
  ]);
  return buildCsv(headers, rows);
}

function exportGrantsCsv(state) {
  const headers = [
    'GrantId',
    'GrantNumber',
    'Agency',
    'Phase',
    'TaxYearId',
    'AwardUSD',
    'DirectLaborUSD',
    'ContractorUSD',
    'IndirectUSD',
    'TotalExpendedUSD',
    'SubawardPct',
    'SubawardCapPct',
    'Status'
  ];
  const rows = [];
  for (const ty of state.taxYears || []) {
    const calc = computeTaxYearCalculation(state, ty.id);
    for (const g of calc.grants) {
      rows.push([
        g.grantId,
        g.grantNumber,
        g.agency,
        g.phase,
        ty.id,
        (g.awardAmountCents / 100).toFixed(2),
        (g.directLaborSpentCents / 100).toFixed(2),
        (g.contractorSpentCents / 100).toFixed(2),
        (g.indirectCostCents / 100).toFixed(2),
        (g.totalExpendedCents / 100).toFixed(2),
        (g.subawardActualBps / 100).toFixed(2),
        (g.subawardCapBps / 100).toFixed(2),
        g.status
      ]);
    }
  }
  return buildCsv(headers, rows);
}

function exportAuditLogCsv(state) {
  const headers = ['Seq', 'Id', 'Timestamp', 'Action', 'ActorEmail', 'ActorRole', 'ResourceType', 'ResourceId', 'EntryHash'];
  const rows = (state.auditLog || []).map((e) => [
    e.seq,
    e.id,
    e.timestamp,
    e.action,
    e.actorEmail,
    e.actorRole,
    e.resourceType,
    e.resourceId,
    e.entryHash
  ]);
  return buildCsv(headers, rows);
}

function exportForm6765Json(state, taxYearId) {
  const calc = computeTaxYearCalculation(state, taxYearId);
  const taxYear = state.taxYears.find((ty) => ty.id === taxYearId);
  const gate = evaluateFilingGate(state, taxYearId);
  return {
    form: 'IRS_FORM_6765_PREVIEW',
    generatedAt: nowIso(),
    taxpayer: {
      organizationName: state.workspace.organizationName,
      einMasked: state.workspace.einMasked,
      entityType: state.workspace.defaultEntityType
    },
    taxYear: {
      id: taxYear.id,
      fiscalYear: taxYear.fiscalYear,
      jurisdiction: taxYear.jurisdiction,
      status: taxYear.status,
      filingDeadline: taxYear.filingDeadline,
      studySha256: gate.studySha256
    },
    sectionA_regularCredit: calc.credit.regular || null,
    sectionB_alternativeSimplifiedCredit: calc.credit.asc || null,
    sectionC_currentYearCredit: {
      selectedMethod: calc.credit.selectedMethod,
      grossCreditCents: calc.credit.grossCreditCents,
      section280cReducedElection: Boolean(calc.credit.section280cElectionApplied),
      netCreditCents: calc.credit.netCreditCents
    },
    sectionD_qsbPayrollTaxOffset: calc.credit.qsbPayrollOffset || null,
    sectionF_qualifiedResearchExpenses: {
      line42_wagesCents: calc.qre.qualifiedWageCents,
      line43_suppliesCents: calc.qre.qualifiedSupplyCents,
      line44_computerRentalCloudCents: calc.qre.qualifiedCloudCents,
      line45_contractResearchCents: calc.qre.qualifiedContractorCents,
      line48_totalQreCents: calc.qre.totalQreCents
    },
    sectionG_businessComponentInformation: calc.sectionG,
    section174_capitalizationSummary: {
      domesticTotalCents: calc.section174.domesticTotalCents,
      foreignTotalCents: calc.section174.foreignTotalCents,
      year1DomesticDeductionCents: calc.section174.year1DomesticDeductionCents,
      year1ForeignDeductionCents: calc.section174.year1ForeignDeductionCents,
      year1TotalDeductionCents: calc.section174.year1TotalDeductionCents,
      year1DeferredAddBackCents: calc.section174.year1DeferredAddBackCents
    },
    filingGate: gate
  };
}

function exportAuditDossierHtml(state, taxYearId) {
  const calc = computeTaxYearCalculation(state, taxYearId);
  const taxYear = state.taxYears.find((ty) => ty.id === taxYearId);
  const gate = evaluateFilingGate(state, taxYearId);
  const chain = verifyAuditChain(state.auditLog);
  const certs = (state.certificates || []).filter((c) => c.payload && c.payload.taxYearId === taxYearId);
  const evidence = (state.evidenceItems || []).filter((e) => e.taxYearId === taxYearId);

  const projectRows = calc.projects
    .map(
      (p) => `<tr>
        <td>${escapeHtml(p.code)}</td>
        <td>${escapeHtml(p.name)}</td>
        <td>${escapeHtml(p.businessComponentType)}</td>
        <td>${escapeHtml(p.qualifiedStatus)} (${p.fourPartScore}/100)</td>
        <td>${p.evidenceCount}</td>
        <td>${escapeHtml(fmtUsd(p.totalQreCents))}</td>
        <td>${escapeHtml(fmtUsd(p.excludedCents))}</td>
      </tr>`
    )
    .join('');

  const evidenceRows = evidence
    .map(
      (ev) => `<tr>
        <td>${escapeHtml(ev.id)}</td>
        <td>${escapeHtml(ev.evidenceType)}</td>
        <td>${escapeHtml(ev.title)}</td>
        <td>${escapeHtml(ev.recordedAt)}</td>
        <td>${ev.contemporaneous ? 'YES' : 'POST-YEAR'}</td>
        <td><code>${escapeHtml(ev.contentSha256.slice(0, 16))}...</code></td>
      </tr>`
    )
    .join('');

  const certRows = certs
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.prefix)}</td>
        <td><code>${escapeHtml(c.certId)}</code></td>
        <td><code>${escapeHtml(c.kid)}</code></td>
        <td>${escapeHtml(c.issuedAt)}</td>
        <td><code>${escapeHtml(c.payloadSha256.slice(0, 20))}...</code></td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>GrantForge Audit Defense Dossier — ${escapeHtml(state.workspace.organizationName)} FY${escapeHtml(taxYear.fiscalYear)}</title>
  <style>
    @page { size: A4; margin: 18mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.45; font-size: 12px; }
    h1 { font-size: 20px; margin: 0 0 4px 0; color: #0b2545; }
    h2 { font-size: 14px; margin: 18px 0 8px 0; border-bottom: 1.5px solid #cbd5e1; padding-bottom: 4px; color: #1e3a5f; }
    .meta { color: #475569; margin-bottom: 14px; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 12px 0; }
    .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
    .card .label { font-size: 10px; text-transform: uppercase; color: #64748b; }
    .card .val { font-size: 16px; font-weight: 700; color: #0f172a; margin-top: 2px; }
    table { width: 100%; border-collapse: collapse; margin: 8px 0 14px 0; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; font-size: 11px; }
    th { background: #f1f5f9; font-weight: 600; }
    code { font-family: Consolas, monospace; font-size: 10px; }
    .footer { margin-top: 20px; border-top: 1px solid #cbd5e1; padding-top: 8px; font-size: 10px; color: #64748b; }
  </style>
</head>
<body>
  <h1>R&amp;D Tax Credit Audit Defense Dossier — FY${escapeHtml(taxYear.fiscalYear)}</h1>
  <div class="meta">
    Taxpayer: <strong>${escapeHtml(state.workspace.organizationName)}</strong> (EIN: ${escapeHtml(state.workspace.einMasked)}) |
    Jurisdiction: <strong>${escapeHtml(calc.jurisdictionName)}</strong> |
    Status: <strong>${escapeHtml(taxYear.status)}</strong> |
    Filing Gate: <strong>${escapeHtml(gate.decision)}</strong>
  </div>

  <div class="grid">
    <div class="card"><div class="label">Total Qualified QRE</div><div class="val">${escapeHtml(fmtUsd(calc.qre.totalQreCents))}</div></div>
    <div class="card"><div class="label">Net Tax Credit (${escapeHtml(calc.credit.selectedMethod)})</div><div class="val">${escapeHtml(fmtUsd(calc.credit.netCreditCents))}</div></div>
    <div class="card"><div class="label">§41(h) Payroll Offset</div><div class="val">${escapeHtml(fmtUsd(calc.credit.qsbPayrollOffset ? calc.credit.qsbPayrollOffset.totalPayrollOffsetCents : 0))}</div></div>
    <div class="card"><div class="label">§174 Yr-1 Deduction</div><div class="val">${escapeHtml(fmtUsd(calc.section174.year1TotalDeductionCents))}</div></div>
  </div>

  <h2>1. Qualified Research Expense (QRE) Summary — Form 6765 Section F</h2>
  <table>
    <thead><tr><th>QRE Bucket</th><th>Statutory Rule</th><th>Qualified Amount</th></tr></thead>
    <tbody>
      <tr><td>W-2 Wages (Incl. 80% Substantially-All Bonus: ${escapeHtml(fmtUsd(calc.qre.substantiallyAllBonusCents))})</td><td>IRC §41(b)(2)(A)(i) &amp; §41(b)(2)(B)</td><td>${escapeHtml(fmtUsd(calc.qre.qualifiedWageCents))}</td></tr>
      <tr><td>Contract Research (65% / 75% Consortium Cap)</td><td>IRC §41(b)(3)(A) &amp; (C)</td><td>${escapeHtml(fmtUsd(calc.qre.qualifiedContractorCents))}</td></tr>
      <tr><td>Supplies (Non-Depreciable Experimentation)</td><td>IRC §41(b)(2)(A)(ii)</td><td>${escapeHtml(fmtUsd(calc.qre.qualifiedSupplyCents))}</td></tr>
      <tr><td>Cloud / Computer Rental (Dev/Test Only)</td><td>IRC §41(b)(2)(A)(iii)</td><td>${escapeHtml(fmtUsd(calc.qre.qualifiedCloudCents))}</td></tr>
      <tr><td><strong>Total Qualified Research Expenses (QRE)</strong></td><td>Double-Dip Blocked: ${escapeHtml(fmtUsd(calc.qre.doubleDipBlockedCents))} | Foreign Blocked: ${escapeHtml(fmtUsd(calc.qre.foreignBlockedCents))}</td><td><strong>${escapeHtml(fmtUsd(calc.qre.totalQreCents))}</strong></td></tr>
    </tbody>
  </table>

  <h2>2. Business Components &amp; IRS Four-Part Test Matrix (Form 6765 Section G)</h2>
  <table>
    <thead><tr><th>Code</th><th>Business Component</th><th>Type</th><th>4-Part Status</th><th>Evidence</th><th>Qualified QRE</th><th>Excluded</th></tr></thead>
    <tbody>${projectRows || '<tr><td colspan="7">No projects recorded</td></tr>'}</tbody>
  </table>

  <h2>3. Contemporaneous Technical Evidence Ledger</h2>
  <table>
    <thead><tr><th>ID</th><th>Type</th><th>Title</th><th>Recorded At</th><th>Contemporaneous</th><th>SHA-256 Digest</th></tr></thead>
    <tbody>${evidenceRows || '<tr><td colspan="6">No contemporaneous evidence recorded</td></tr>'}</tbody>
  </table>

  <h2>4. Cryptographic Ed25519 Attestation Certificates</h2>
  <table>
    <thead><tr><th>Prefix</th><th>Cert ID</th><th>Key ID</th><th>Issued At</th><th>Payload SHA-256</th></tr></thead>
    <tbody>${certRows || '<tr><td colspan="5">Pending CPA Certification</td></tr>'}</tbody>
  </table>

  <div class="footer">
    Generated by GrantForge v1.0.0 at ${escapeHtml(nowIso())} |
    Study Digest: <code>${escapeHtml(gate.studySha256)}</code> |
    Audit Chain Valid: <strong>${chain.valid ? 'YES' : 'NO'}</strong> (${chain.totalEntries || 0} entries, head <code>${escapeHtml(String(chain.headHash || '').slice(0, 16))}</code>)
  </div>
</body>
</html>`;
}

function exportPrometheusMetrics(state) {
  const lines = [
    '# HELP grantforge_tax_years_total Total tax years configured',
    '# TYPE grantforge_tax_years_total gauge',
    `grantforge_tax_years_total ${(state.taxYears || []).length}`,
    '# HELP grantforge_projects_total Total R&D projects tracked',
    '# TYPE grantforge_projects_total gauge',
    `grantforge_projects_total ${(state.projects || []).length}`,
    '# HELP grantforge_evidence_items_total Total contemporaneous evidence items',
    '# TYPE grantforge_evidence_items_total gauge',
    `grantforge_evidence_items_total ${(state.evidenceItems || []).length}`,
    '# HELP grantforge_vault_documents_total Total encrypted vault documents',
    '# TYPE grantforge_vault_documents_total gauge',
    `grantforge_vault_documents_total ${(state.vaultDocuments || []).filter((d) => !d.shredded).length}`,
    '# HELP grantforge_certificates_total Total Ed25519 certificates issued',
    '# TYPE grantforge_certificates_total counter',
    `grantforge_certificates_total ${(state.certificates || []).length}`,
    '# HELP grantforge_audit_entries_total Total SHA-256 audit log entries',
    '# TYPE grantforge_audit_entries_total counter',
    `grantforge_audit_entries_total ${(state.auditLog || []).length}`
  ];

  for (const ty of state.taxYears || []) {
    const calc = computeTaxYearCalculation(state, ty.id);
    lines.push(`grantforge_tax_year_qre_cents{fiscal_year="${ty.fiscalYear}",jurisdiction="${ty.jurisdiction}"} ${calc.qre.totalQreCents}`);
    lines.push(`grantforge_tax_year_net_credit_cents{fiscal_year="${ty.fiscalYear}",jurisdiction="${ty.jurisdiction}"} ${calc.credit.netCreditCents}`);
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  UTF8_BOM,
  escapeCsvCell,
  escapeHtml,
  exportQreBreakdownCsv,
  exportSectionGProjectsCsv,
  exportGrantsCsv,
  exportAuditLogCsv,
  exportForm6765Json,
  exportAuditDossierHtml,
  exportPrometheusMetrics
};
