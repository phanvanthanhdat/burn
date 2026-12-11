'use strict';

const { canAccessMemberState } = require('./security');
const { formatMicroTonnes, formatEurCents } = require('./cbam-engine');
const { evaluateCustomsGate, computePortfolioOverview } = require('./declaration-engine');

const UTF8_BOM = '\uFEFF';

function neutralizeFormulaCell(val) {
  const s = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    return `'${s}`;
  }
  return s;
}

function csvCell(val) {
  const safe = neutralizeFormulaCell(val);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function toBomCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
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

function escapeXml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function exportImportsCsv(state, actor) {
  const visible = (state.imports || []).filter((imp) => canAccessMemberState(actor, imp.memberState));
  const headers = [
    'MRN',
    'EORI',
    'Member_State',
    'Reporting_Year',
    'Quarter',
    'CN_Code',
    'Sector',
    'Origin_Country',
    'Installation',
    'Methodology',
    'Net_Mass_kg',
    'Direct_tCO2e',
    'Indirect_tCO2e',
    'Free_Alloc_Deduction_tCO2e',
    'Origin_Carbon_Price_Deduction_tCO2e',
    'Net_Chargeable_tCO2e',
    'Certificates_Required',
    'Estimated_Liability_EUR',
  ];
  const rows = visible.map((imp) => [
    imp.mrn,
    imp.eori,
    imp.memberState,
    imp.reportingYear,
    imp.quarter,
    imp.cnCode,
    imp.sector,
    imp.originCountry,
    imp.installationName,
    imp.methodology,
    imp.netMassKg,
    formatMicroTonnes(imp.directEmissionsGco2e),
    formatMicroTonnes(imp.indirectEmissionsGco2e),
    formatMicroTonnes(imp.freeAllocationDeductionGco2e),
    formatMicroTonnes(imp.carbonPriceDeductionGco2e),
    imp.netChargeableTco2e,
    imp.certificatesRequired,
    imp.estimatedLiabilityEur,
  ]);
  return toBomCsv(headers, rows);
}

function exportCertificatesCsv(state, actor) {
  const visible = (state.certificateTransactions || []).filter((t) =>
    canAccessMemberState(actor, t.memberState)
  );
  const headers = [
    'Transaction_ID',
    'Type',
    'Status',
    'EORI',
    'Member_State',
    'Reporting_Year',
    'Quantity_Certificates',
    'Unit_Price_EUR',
    'Total_EUR',
    'Registry_Ref',
    'Created_By',
    'Certified_By',
    'Created_At',
  ];
  const rows = visible.map((t) => [
    t.id,
    t.type,
    t.status,
    t.eori,
    t.memberState,
    t.reportingYear,
    t.quantityCertificates,
    formatEurCents(t.unitPriceEurCents),
    formatEurCents(t.totalEurCents),
    t.registryRef,
    t.createdBy,
    t.certifiedBy || '',
    t.createdAt,
  ]);
  return toBomCsv(headers, rows);
}

function exportInstallationsCsv(state) {
  const headers = [
    'Installation_ID',
    'Name',
    'Operator',
    'Country',
    'UN_LOCODE',
    'Sector',
    'Production_Route',
    'Accredited_Verifier',
    'Accreditation_ID',
    'Origin_Carbon_Scheme',
  ];
  const rows = (state.installations || []).map((i) => [
    i.id,
    i.name,
    i.operatorName,
    i.countryCode,
    i.unLocode,
    i.sector,
    i.productionRoute,
    i.accreditedVerifierName,
    i.verifierAccreditationId,
    i.originCarbonScheme || 'NONE',
  ]);
  return toBomCsv(headers, rows);
}

function exportDeclarationXml(state, declarationId) {
  const decl = (state.declarations || []).find((d) => d.id === declarationId);
  if (!decl) {
    const err = new Error('CBAM declaration not found');
    err.status = 404;
    err.code = 'DECLARATION_NOT_FOUND';
    throw err;
  }
  const importSet = new Set(decl.importIds || []);
  const lines = (state.imports || []).filter((imp) => importSet.has(imp.id));

  const goodsXml = lines
    .map(
      (imp) => `    <ImportedGood>
      <MRN>${escapeXml(imp.mrn)}</MRN>
      <CNCode>${escapeXml(imp.cnCode)}</CNCode>
      <Sector>${escapeXml(imp.sector)}</Sector>
      <OriginCountry>${escapeXml(imp.originCountry)}</OriginCountry>
      <InstallationName>${escapeXml(imp.installationName)}</InstallationName>
      <Methodology>${escapeXml(imp.methodology)}</Methodology>
      <NetMassKg>${escapeXml(imp.netMassKg)}</NetMassKg>
      <EmbeddedEmissions>
        <DirectTCO2e>${escapeXml(formatMicroTonnes(imp.directEmissionsGco2e))}</DirectTCO2e>
        <IndirectTCO2e>${escapeXml(formatMicroTonnes(imp.indirectEmissionsGco2e))}</IndirectTCO2e>
        <FreeAllocationDeductionTCO2e>${escapeXml(formatMicroTonnes(imp.freeAllocationDeductionGco2e))}</FreeAllocationDeductionTCO2e>
        <CarbonPriceDeductionTCO2e>${escapeXml(formatMicroTonnes(imp.carbonPriceDeductionGco2e))}</CarbonPriceDeductionTCO2e>
        <NetChargeableTCO2e>${escapeXml(imp.netChargeableTco2e)}</NetChargeableTCO2e>
      </EmbeddedEmissions>
      <CertificatesRequired>${escapeXml(imp.certificatesRequired)}</CertificatesRequired>
      <EstimatedLiabilityEUR>${escapeXml(imp.estimatedLiabilityEur)}</EstimatedLiabilityEUR>
    </ImportedGood>`
    )
    .join('\n');

  const sealXml = decl.certificate
    ? `  <CryptographicSeal>
    <CertType>${escapeXml(decl.certificate.prefix)}</CertType>
    <KeyId>${escapeXml(decl.certificate.kid)}</KeyId>
    <IssuedAt>${escapeXml(decl.certificate.issuedAt)}</IssuedAt>
    <Token>${escapeXml(decl.certificate.token)}</Token>
  </CryptographicSeal>`
    : '  <CryptographicSeal status="UNSEALED_DRAFT"/>';

  return `<?xml version="1.0" encoding="UTF-8"?>
<CBAMDeclaration xmlns="urn:eu:cbam:definitive:v1" regulation="EU-2023-956" id="${escapeXml(decl.id)}">
  <Declarant>
    <EORI>${escapeXml(decl.eori)}</EORI>
    <LegalName>${escapeXml(decl.legalName)}</LegalName>
    <MemberState>${escapeXml(decl.memberState)}</MemberState>
    <CBAMAccountNumber>${escapeXml(decl.cbamAccountNumber)}</CBAMAccountNumber>
    <ReportingYear>${escapeXml(decl.reportingYear)}</ReportingYear>
    <PeriodType>${escapeXml(decl.periodType)}</PeriodType>
    <Quarter>${escapeXml(decl.quarter || 'FY')}</Quarter>
    <Status>${escapeXml(decl.status)}</Status>
  </Declarant>
  <Summary>
    <TotalMassKg>${escapeXml(decl.totalMassKg)}</TotalMassKg>
    <TotalDirectTCO2e>${escapeXml(formatMicroTonnes(decl.totalDirectEmissionsGco2e))}</TotalDirectTCO2e>
    <TotalIndirectTCO2e>${escapeXml(formatMicroTonnes(decl.totalIndirectEmissionsGco2e))}</TotalIndirectTCO2e>
    <TotalFreeAllocationDeductionTCO2e>${escapeXml(formatMicroTonnes(decl.totalFreeAllocationDeductionGco2e))}</TotalFreeAllocationDeductionTCO2e>
    <TotalCarbonPriceDeductionTCO2e>${escapeXml(formatMicroTonnes(decl.totalCarbonPriceDeductionGco2e))}</TotalCarbonPriceDeductionTCO2e>
    <TotalNetChargeableTCO2e>${escapeXml(formatMicroTonnes(decl.totalNetChargeableEmissionsGco2e))}</TotalNetChargeableTCO2e>
    <TotalCertificatesRequired>${escapeXml(decl.totalCertificatesRequired)}</TotalCertificatesRequired>
    <SurrenderedCertificates>${escapeXml(decl.surrenderedCertificatesAtCertification || decl.surrenderedCertificatesAtDraft || '0')}</SurrenderedCertificates>
    <TotalLiabilityEUR>${escapeXml(formatEurCents(decl.totalLiabilityEurCents))}</TotalLiabilityEUR>
  </Summary>
  <ImportedGoods>
${goodsXml}
  </ImportedGoods>
${sealXml}
</CBAMDeclaration>
`;
}

function exportDossierHtml(state, actor, reportingYear = 2026) {
  const overview = computePortfolioOverview(state, actor, reportingYear);
  const rowsHtml = overview.importerSummaries
    .map(
      (s) => `      <tr>
        <td>${escapeHtml(s.eori)}</td>
        <td>${escapeHtml(s.legalName)}</td>
        <td>${escapeHtml(s.memberState)}</td>
        <td>${escapeHtml(s.declarantStatus)}</td>
        <td>${escapeHtml(s.deMinimis.status)} (${escapeHtml(s.deMinimis.cumulativeMassKg)} kg)</td>
        <td>${escapeHtml(s.account.ytdCertificatesRequired)}</td>
        <td>${escapeHtml(s.account.heldBalanceCertificates)}</td>
        <td>${escapeHtml(s.account.surrenderedCertificates)}</td>
        <td>${escapeHtml(s.gateDecision)}</td>
      </tr>`
    )
    .join('\n');

  const visibleImports = (state.imports || [])
    .filter((imp) => canAccessMemberState(actor, imp.memberState) && Number(imp.reportingYear) === Number(reportingYear))
    .map(
      (imp) => `      <tr>
        <td>${escapeHtml(imp.mrn)}</td>
        <td>${escapeHtml(imp.eori)}</td>
        <td>${escapeHtml(imp.cnCode)} (${escapeHtml(imp.sector)})</td>
        <td>${escapeHtml(imp.installationName)}</td>
        <td>${escapeHtml(imp.methodology)}</td>
        <td>${escapeHtml(imp.netChargeableTco2e)} t</td>
        <td>${escapeHtml(imp.certificatesRequired)}</td>
        <td>EUR ${escapeHtml(imp.estimatedLiabilityEur)}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>CBAMForge EU 2023/956 Compliance &amp; Surrender Dossier — ${escapeHtml(reportingYear)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-dossier">
  <main class="dossier-sheet">
    <header class="dossier-header">
      <h1>CBAMForge — EU Regulation 2023/956 Definitive-Regime Dossier</h1>
      <p>Reporting Year: ${escapeHtml(reportingYear)} | Weekly EU ETS Clearing Price: EUR ${escapeHtml(formatEurCents(overview.weeklyEtsPriceEurCents))}/tCO2e | Generated: ${escapeHtml(new Date().toISOString())}</p>
    </header>
    <section class="dossier-kpis">
      <div class="kpi-card"><span class="kpi-label">Importers</span><strong class="kpi-val">${escapeHtml(overview.importerCount)}</strong></div>
      <div class="kpi-card"><span class="kpi-label">Net Chargeable tCO2e</span><strong class="kpi-val">${escapeHtml(formatMicroTonnes(overview.totalNetChargeableEmissionsGco2e))}</strong></div>
      <div class="kpi-card"><span class="kpi-label">Certificates Required</span><strong class="kpi-val">${escapeHtml(overview.totalCertificatesRequired)}</strong></div>
      <div class="kpi-card"><span class="kpi-label">Estimated Liability</span><strong class="kpi-val">EUR ${escapeHtml(formatEurCents(overview.totalEstimatedLiabilityEurCents))}</strong></div>
    </section>
    <section>
      <h2>Authorized Declarants &amp; Art. 22(2) Holding Posture</h2>
      <table class="data-table">
        <thead>
          <tr>
            <th>EORI</th><th>Legal Name</th><th>MS</th><th>Status</th><th>50t De Minimis</th><th>Req Certs</th><th>Held</th><th>Surrendered</th><th>Customs Gate</th>
          </tr>
        </thead>
        <tbody>
${rowsHtml}
        </tbody>
      </table>
    </section>
    <section>
      <h2>Embedded Emissions &amp; CBAM Ledger (${escapeHtml(reportingYear)})</h2>
      <table class="data-table">
        <thead>
          <tr>
            <th>MRN</th><th>EORI</th><th>CN / Sector</th><th>Installation</th><th>Methodology</th><th>Net tCO2e</th><th>Certs</th><th>Liability</th>
          </tr>
        </thead>
        <tbody>
${visibleImports}
        </tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

function exportPrometheusMetrics(state) {
  const overview = computePortfolioOverview(state, null, 2026);
  const blockedImporters = (state.importers || []).filter(
    (i) => evaluateCustomsGate(state, { importerId: i.id, reportingYear: 2026 }).decision === 'BLOCKED'
  ).length;
  const lines = [
    '# HELP cbamforge_importers_total Registered EU CBAM importers',
    '# TYPE cbamforge_importers_total gauge',
    `cbamforge_importers_total ${overview.importerCount}`,
    '# HELP cbamforge_installations_total Registered non-EU installations',
    '# TYPE cbamforge_installations_total gauge',
    `cbamforge_installations_total ${overview.installationCount}`,
    '# HELP cbamforge_imports_total Recorded Annex I CBAM import consignments',
    '# TYPE cbamforge_imports_total gauge',
    `cbamforge_imports_total ${overview.importCount}`,
    '# HELP cbamforge_certificates_required Total CBAM certificates required (2026)',
    '# TYPE cbamforge_certificates_required gauge',
    `cbamforge_certificates_required ${overview.totalCertificatesRequired}`,
    '# HELP cbamforge_certificates_held Total CBAM certificates held in registry accounts (2026)',
    '# TYPE cbamforge_certificates_held gauge',
    `cbamforge_certificates_held ${overview.totalCertificatesHeld}`,
    '# HELP cbamforge_certificates_surrendered Total CBAM certificates surrendered (2026)',
    '# TYPE cbamforge_certificates_surrendered gauge',
    `cbamforge_certificates_surrendered ${overview.totalCertificatesSurrendered}`,
    '# HELP cbamforge_blocked_importers Importers currently blocked at Customs Gate',
    '# TYPE cbamforge_blocked_importers gauge',
    `cbamforge_blocked_importers ${blockedImporters}`,
    '# HELP cbamforge_audit_events_total Tamper-evident SHA-256 audit log entries',
    '# TYPE cbamforge_audit_events_total counter',
    `cbamforge_audit_events_total ${(state.auditLog || []).length}`,
  ];
  return lines.join('\n') + '\n';
}

module.exports = {
  UTF8_BOM,
  neutralizeFormulaCell,
  escapeHtml,
  escapeXml,
  exportImportsCsv,
  exportCertificatesCsv,
  exportInstallationsCsv,
  exportDeclarationXml,
  exportDossierHtml,
  exportPrometheusMetrics,
};
