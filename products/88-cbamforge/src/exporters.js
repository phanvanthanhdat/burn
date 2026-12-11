'use strict';

const { sha256Hex, canAccessMemberState } = require('./security');
const { evaluateCustomsGate } = require('./governance-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function sanitizeCsvCell(val) {
  let str = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (str.includes('"') || str.includes(',') || str.includes('\n') || str.includes('\r')) {
    return `"${str.replace(/"/g, '""')}"`;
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

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeXml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function exportShipmentsCsv(state, actor) {
  const rows = state.shipments
    .filter((s) => canAccessMemberState(actor, s.memberState))
    .map((s) => [
      s.id,
      s.customsMrn,
      s.importerEori,
      s.memberState,
      s.regime,
      s.reportingYear,
      s.quarter,
      s.cnCode,
      s.sector,
      s.originCountry,
      s.installationName,
      s.reportingMethod,
      s.massKg,
      s.grossSeeGPerKg,
      s.freeAllocDeductionGPerKg,
      s.chargeableSeeGPerKg,
      s.chargeableEmissionsGrams,
      s.netCertificatesRequired,
      s.estimatedLiabilityEurCents,
    ]);
  return buildCsvBuffer(
    [
      'shipment_id',
      'customs_mrn',
      'importer_eori',
      'member_state',
      'regime',
      'year',
      'quarter',
      'cn_code',
      'sector',
      'origin_country',
      'installation_name',
      'reporting_method',
      'mass_kg',
      'gross_see_g_per_kg',
      'free_alloc_deduction_g_per_kg',
      'chargeable_see_g_per_kg',
      'chargeable_emissions_grams',
      'net_certificates_required',
      'estimated_liability_eur_cents',
    ],
    rows
  );
}

function exportJournalEntriesCsv(state, actor) {
  const rows = [];
  for (const je of state.journalEntries || []) {
    if (!canAccessMemberState(actor, je.memberState)) continue;
    for (const line of je.lines || []) {
      rows.push([
        je.id,
        je.postedAt,
        je.importerEori,
        je.memberState,
        je.standard,
        je.referenceType,
        je.referenceId,
        line.accountCode,
        line.accountName,
        line.debitEurCents,
        line.creditEurCents,
        je.description,
      ]);
    }
  }
  return buildCsvBuffer(
    [
      'je_id',
      'posted_at',
      'importer_eori',
      'member_state',
      'accounting_standard',
      'reference_type',
      'reference_id',
      'account_code',
      'account_name',
      'debit_eur_cents',
      'credit_eur_cents',
      'description',
    ],
    rows
  );
}

function exportInstallationsCsv(state, actor) {
  const rows = state.installations
    .filter((i) => canAccessMemberState(actor, i.memberStateScope))
    .map((i) => [
      i.id,
      i.operatorCode,
      i.name,
      i.country,
      i.memberStateScope,
      i.primaryCnCode,
      i.sector,
      i.directSeeGPerKg,
      i.indirectSeeGPerKg,
      i.verificationStatus,
      i.accreditedVerifierId,
      i.verificationCert ? i.verificationCert.token : '',
    ]);
  return buildCsvBuffer(
    [
      'installation_id',
      'operator_code',
      'name',
      'country',
      'member_state_scope',
      'primary_cn_code',
      'sector',
      'direct_see_g_per_kg',
      'indirect_see_g_per_kg',
      'verification_status',
      'accredited_verifier_id',
      'cbin1_certificate',
    ],
    rows
  );
}

function exportDeclarationRegistryXml(state, declaration) {
  const shipments = state.shipments.filter((s) => declaration.shipmentIds.includes(s.id));
  const goodsXml = shipments
    .map(
      (s) => `    <ImportedGood>
      <CustomsMRN>${escapeXml(s.customsMrn)}</CustomsMRN>
      <CNCode>${escapeXml(s.cnCode)}</CNCode>
      <Sector>${escapeXml(s.sector)}</Sector>
      <OriginCountry>${escapeXml(s.originCountry)}</OriginCountry>
      <InstallationName>${escapeXml(s.installationName)}</InstallationName>
      <ReportingMethod>${escapeXml(s.reportingMethod)}</ReportingMethod>
      <MassKg>${escapeXml(s.massKg)}</MassKg>
      <DirectSEEGPerKg>${escapeXml(s.directSeeGPerKg)}</DirectSEEGPerKg>
      <IndirectSEEGPerKg>${escapeXml(s.indirectSeeGPerKg)}</IndirectSEEGPerKg>
      <PrecursorSEEGPerKg>${escapeXml(s.precursorSeeGPerKg)}</PrecursorSEEGPerKg>
      <FreeAllocDeductionGPerKg>${escapeXml(s.freeAllocDeductionGPerKg)}</FreeAllocDeductionGPerKg>
      <ChargeableEmissionsGrams>${escapeXml(s.chargeableEmissionsGrams)}</ChargeableEmissionsGrams>
      <NetCertificatesRequired>${escapeXml(s.netCertificatesRequired)}</NetCertificatesRequired>
    </ImportedGood>`
    )
    .join('\n');

  const coreXml = `<?xml version="1.0" encoding="UTF-8"?>
<CBAMRegistryDossier xmlns="urn:eu:cbam:reg:2023:956" version="1.0">
  <DeclarationHeader>
    <DeclarationId>${escapeXml(declaration.id)}</DeclarationId>
    <Regime>${escapeXml(declaration.regime)}</Regime>
    <ImporterEORI>${escapeXml(declaration.importerEori)}</ImporterEORI>
    <ImporterLegalName>${escapeXml(declaration.importerLegalName)}</ImporterLegalName>
    <MemberState>${escapeXml(declaration.memberState)}</MemberState>
    <ReportingYear>${escapeXml(declaration.reportingYear)}</ReportingYear>
    <PeriodType>${escapeXml(declaration.periodType)}</PeriodType>
    <Quarter>${escapeXml(declaration.quarter)}</Quarter>
    <Status>${escapeXml(declaration.status)}</Status>
    <DeMinimisStatus>${escapeXml(declaration.deMinimis?.status || 'TAXABLE_FROM_KG_1')}</DeMinimisStatus>
    <TotalMassKg>${escapeXml(declaration.totalMassKg)}</TotalMassKg>
    <TotalChargeableEmissionsGrams>${escapeXml(declaration.totalChargeableEmissionsGrams)}</TotalChargeableEmissionsGrams>
    <YtdRequiredCertificates>${escapeXml(declaration.ytdRequiredCertificates)}</YtdRequiredCertificates>
    <Ed25519CertificateCBDC1>${escapeXml(declaration.declarationCert?.token || 'DRAFT_UNCERTIFIED')}</Ed25519CertificateCBDC1>
    <Ed25519HoldingCertCBCH1>${escapeXml(declaration.holdingCert?.token || 'DRAFT_UNCERTIFIED')}</Ed25519HoldingCertCBCH1>
  </DeclarationHeader>
  <ImportedGoods>
${goodsXml}
  </ImportedGoods>
</CBAMRegistryDossier>`;

  const digest = sha256Hex(coreXml);
  return `${coreXml}\n<!-- SHA-256-INTEGRITY-DIGEST: ${digest} -->\n`;
}

function exportAuditPackHtml(state, actor) {
  const scopedImporters = state.importers.filter((i) => canAccessMemberState(actor, i.memberState));
  const scopedIds = new Set(scopedImporters.map((i) => i.id));
  const scopedShipments = state.shipments.filter((s) => scopedIds.has(s.importerId));
  const gates = scopedImporters.map((i) => evaluateCustomsGate(state, { importerId: i.id }));

  const importerRows = gates
    .map(
      (g) => `<tr>
        <td>${escapeHtml(g.eori)}</td>
        <td>${escapeHtml(g.legalName)}</td>
        <td>${escapeHtml(g.memberState)}</td>
        <td>${escapeHtml(g.regime)}</td>
        <td>${escapeHtml(g.deMinimis.status)}</td>
        <td>${escapeHtml(g.holding.ytdRequiredCertificates)}</td>
        <td>${escapeHtml(g.holding.certificatesHeld)}</td>
        <td>${escapeHtml(g.decision)}</td>
      </tr>`
    )
    .join('');

  const shipmentRows = scopedShipments
    .map(
      (s) => `<tr>
        <td>${escapeHtml(s.customsMrn)}</td>
        <td>${escapeHtml(s.importerEori)}</td>
        <td>${escapeHtml(s.cnCode)}</td>
        <td>${escapeHtml(s.originCountry)}</td>
        <td>${escapeHtml(s.installationName)}</td>
        <td>${escapeHtml(s.massKg)}</td>
        <td>${escapeHtml(s.chargeableSeeGPerKg)}</td>
        <td>${escapeHtml(s.netCertificatesRequired)}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>CBAMForge A4 Statutory Audit Pack</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-pack">
  <header class="print-header">
    <h1>CBAMForge — EU Regulation (EU) 2023/956 &amp; UK CBAM Audit Pack</h1>
    <p>Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(actor.memberStates?.length ? actor.memberStates.join(', ') : 'ALL MEMBER STATES')}</p>
  </header>
  <section>
    <h2>Authorized CBAM Declarants &amp; Quarterly 80% Certificate Holding Posture</h2>
    <table>
      <thead>
        <tr><th>EORI</th><th>Legal Name</th><th>Member State</th><th>Regime</th><th>De Minimis</th><th>YTD Certs Req</th><th>Certs Held</th><th>Gate</th></tr>
      </thead>
      <tbody>${importerRows}</tbody>
    </table>
  </section>
  <section>
    <h2>Covered Annex I Shipments &amp; Embedded Emissions</h2>
    <table>
      <thead>
        <tr><th>Customs MRN</th><th>EORI</th><th>CN Code</th><th>Origin</th><th>Installation</th><th>Mass (kg)</th><th>Chargeable SEE (g/kg)</th><th>Net Certs</th></tr>
      </thead>
      <tbody>${shipmentRows}</tbody>
    </table>
  </section>
</body>
</html>`;
}

function buildPrometheusMetrics(state) {
  const gates = state.importers.map((i) => evaluateCustomsGate(state, { importerId: i.id }));
  const totalChargeableGrams = state.shipments.reduce((acc, s) => acc + (s.chargeableEmissionsGrams || 0), 0);
  const totalCertsHeld = state.importers.reduce((acc, i) => acc + (i.certificatesHeld || 0), 0);
  const totalShortfall = gates.reduce((acc, g) => acc + g.holding.quarterlyShortfallCertificates, 0);
  const totalJuly1Risk = gates.reduce((acc, g) => acc + g.holding.july1CancellationRiskEurCents, 0);
  const blockedCount = gates.filter((g) => g.decision === 'BLOCKED').length;

  return [
    '# HELP cbamforge_chargeable_emissions_grams_total Total chargeable CBAM embedded emissions in grams CO2e',
    '# TYPE cbamforge_chargeable_emissions_grams_total gauge',
    `cbamforge_chargeable_emissions_grams_total ${totalChargeableGrams}`,
    '# HELP cbamforge_certificates_held_total Total EU/UK CBAM certificates held across declarants',
    '# TYPE cbamforge_certificates_held_total gauge',
    `cbamforge_certificates_held_total ${totalCertsHeld}`,
    '# HELP cbamforge_quarterly_80pct_shortfall_certificates_total Total quarterly 80% holding shortfall certificates',
    '# TYPE cbamforge_quarterly_80pct_shortfall_certificates_total gauge',
    `cbamforge_quarterly_80pct_shortfall_certificates_total ${totalShortfall}`,
    '# HELP cbamforge_july1_cancellation_risk_eur_cents Total excess certificate July 1 cancellation exposure in EUR cents',
    '# TYPE cbamforge_july1_cancellation_risk_eur_cents gauge',
    `cbamforge_july1_cancellation_risk_eur_cents ${totalJuly1Risk}`,
    '# HELP cbamforge_importers_blocked_total Number of declarants currently blocked by CBAM Customs Gate',
    '# TYPE cbamforge_importers_blocked_total gauge',
    `cbamforge_importers_blocked_total ${blockedCount}`,
    '# HELP cbamforge_audit_freeze_active Whether Global Customs Audit Freeze is active (1=yes, 0=no)',
    '# TYPE cbamforge_audit_freeze_active gauge',
    `cbamforge_audit_freeze_active ${state.governance.auditFreezeActive ? 1 : 0}`,
    '',
  ].join('\n');
}

module.exports = {
  exportShipmentsCsv,
  exportJournalEntriesCsv,
  exportInstallationsCsv,
  exportDeclarationRegistryXml,
  exportAuditPackHtml,
  buildPrometheusMetrics,
};
