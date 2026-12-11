'use strict';

const { summarizeInventory } = require('./carbon-ledger-engine');
const { evaluateSbtiTrajectory, summarizeSuppliers } = require('./target-engine');
const { evaluateCsrdReadiness, hydrateRfpAnswers } = require('./assurance-engine');
const { verifyAuditChain, getJwks } = require('./security');
const { formatTonnes } = require('./factor-engine');

const UTF8_BOM = '\uFEFF';

function sanitizeCsvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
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
  return `${UTF8_BOM}${lines.join('\r\n')}\r\n`;
}

function exportActivitiesCsv(state, filter = {}) {
  const list = (state.activities || []).filter((a) => {
    if (filter.entityId && a.entityId !== filter.entityId) return false;
    if (filter.period && a.period !== filter.period) return false;
    if (filter.scope && a.scope !== String(filter.scope).toUpperCase()) return false;
    return true;
  });
  const headers = [
    'id',
    'entityId',
    'period',
    'activityDate',
    'scope',
    'category',
    'description',
    'facility',
    'quantity',
    'unit',
    'factorCode',
    'factorVersion',
    'factorSource',
    'equityShareBps',
    'locationGrams',
    'locationTonnes',
    'dqs',
    'evidenceArtifactId',
    'createdBy',
  ];
  const rows = list.map((a) => [
    a.id,
    a.entityId,
    a.period,
    a.activityDate,
    a.scope,
    a.category,
    a.description,
    a.facility,
    a.quantity,
    a.unit,
    a.factorSnapshot.code,
    a.factorSnapshot.version,
    a.factorSnapshot.source,
    a.equityShareBps,
    a.locationGrams,
    formatTonnes(a.locationGrams),
    a.dqs,
    a.evidenceArtifactId || '',
    a.createdBy,
  ]);
  return buildCsv(headers, rows);
}

function exportRecsCsv(state, filter = {}) {
  const list = (state.recs || []).filter((r) => {
    if (filter.entityId && r.entityId !== filter.entityId) return false;
    return true;
  });
  const headers = [
    'id',
    'entityId',
    'serialNumber',
    'instrumentType',
    'energySource',
    'registry',
    'marketBoundary',
    'vintageYear',
    'totalKwh',
    'retiredKwh',
    'remainingKwh',
    'registeredBy',
  ];
  const rows = list.map((r) => [
    r.id,
    r.entityId,
    r.serialNumber,
    r.instrumentType,
    r.energySource,
    r.registry,
    r.marketBoundary,
    r.vintageYear,
    r.totalKwh,
    r.retiredKwh,
    r.remainingKwh,
    r.registeredBy,
  ]);
  return buildCsv(headers, rows);
}

function exportSuppliersCsv(state, filter = {}) {
  const list = (state.suppliers || []).filter((s) => {
    if (filter.entityId && s.entityId !== filter.entityId) return false;
    return true;
  });
  const headers = [
    'id',
    'entityId',
    'name',
    'category',
    'annualSpendUsd',
    'dataStatus',
    'primaryIntensityGramsPerUsd',
    'sbtiCommitted',
    'cdpScore',
    'ecoVadisScore',
  ];
  const rows = list.map((s) => [
    s.id,
    s.entityId,
    s.name,
    s.category,
    s.annualSpendUsd,
    s.dataStatus,
    s.primaryIntensityGramsPerUsd ?? '',
    s.sbtiCommitted ? 'YES' : 'NO',
    s.cdpScore,
    s.ecoVadisScore ?? '',
  ]);
  return buildCsv(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['seq', 'ts', 'action', 'actor', 'entityId', 'targetId', 'prevHash', 'hash'];
  const rows = (state.auditLog || []).map((a) => [
    a.seq,
    a.ts,
    a.action,
    a.actor,
    a.entityId || '',
    a.targetId || '',
    a.prevHash,
    a.hash,
  ]);
  return buildCsv(headers, rows);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportAssuranceReportHtml(state, entityId, period = 'FY2026') {
  const readiness = evaluateCsrdReadiness(state, entityId, period);
  const inv = readiness.inventory;
  const traj = readiness.trajectory;
  const sup = summarizeSuppliers(state, entityId);
  const rfp = hydrateRfpAnswers(state, entityId, period);
  const auditCheck = verifyAuditChain(state.auditLog);
  const lock = (state.periodLocks || []).find((l) => l.entityId === entityId && l.period === period);
  const disc = (state.disclosures || [])
    .filter((d) => d.entityId === entityId && d.period === period && d.status === 'CERTIFIED')
    .slice(-1)[0];

  const checksRows = readiness.checks
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.code)}</td><td>${escapeHtml(c.framework)}</td><td>${escapeHtml(c.title)}</td><td>${c.passed ? 'PASS' : 'FAIL'}</td><td>${escapeHtml(c.detail)}</td></tr>`
    )
    .join('');

  const s3Rows = Object.entries(inv.scope3ByCategory)
    .map(
      ([cat, val]) =>
        `<tr><td>${escapeHtml(cat)}</td><td>${escapeHtml(val.grams)}</td><td>${escapeHtml(val.tonnes)} tCO2e</td></tr>`
    )
    .join('');

  const rfpRows = rfp
    .map(
      (q) =>
        `<tr><td>${escapeHtml(q.framework)}</td><td>${escapeHtml(q.question)}</td><td>${escapeHtml(q.answer)}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ESGForge GHG Protocol &amp; CSRD ESRS E1 / ISSB S2 Assurance Pack — ${escapeHtml(readiness.entityName)}</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body class="print-a4">
  <header class="report-header">
    <h1>GHG Protocol, CSRD (ESRS E1) &amp; ISSB IFRS S2 Assurance Report</h1>
    <p>Entity: <strong>${escapeHtml(readiness.entityName)}</strong> (${escapeHtml(entityId)}) | Period: <strong>${escapeHtml(period)}</strong> | Status: <strong>${escapeHtml(readiness.status)}</strong> (${(readiness.readinessScoreBps / 100).toFixed(1)}%)</p>
  </header>

  <section class="report-section">
    <h2>1. Dual-Reporting GHG Inventory Summary (Exact Integer-Gram Ledger)</h2>
    <table class="report-table">
      <thead><tr><th>Metric</th><th>Exact Grams (gCO2e)</th><th>Metric Tonnes (tCO2e)</th></tr></thead>
      <tbody>
        <tr><td>Scope 1 (Direct Combustion &amp; Fugitive)</td><td>${escapeHtml(inv.scope1Grams)}</td><td>${escapeHtml(inv.scope1Tonnes)}</td></tr>
        <tr><td>Scope 2 (Location-Based Grid)</td><td>${escapeHtml(inv.scope2LocationGrams)}</td><td>${escapeHtml(inv.scope2LocationTonnes)}</td></tr>
        <tr><td>Scope 2 (Market-Based — Net of RECs/GOs)</td><td>${escapeHtml(inv.scope2MarketGrams)}</td><td>${escapeHtml(inv.scope2MarketTonnes)}</td></tr>
        <tr><td>Scope 3 (Value Chain &amp; Cloud Infrastructure)</td><td>${escapeHtml(inv.scope3Grams)}</td><td>${escapeHtml(inv.scope3Tonnes)}</td></tr>
        <tr><td><strong>Total Location-Based Footprint</strong></td><td><strong>${escapeHtml(inv.totalLocationGrams)}</strong></td><td><strong>${escapeHtml(inv.totalLocationTonnes)}</strong></td></tr>
        <tr><td><strong>Total Market-Based Footprint</strong></td><td><strong>${escapeHtml(inv.totalMarketGrams)}</strong></td><td><strong>${escapeHtml(inv.totalMarketTonnes)}</strong></td></tr>
      </tbody>
    </table>
    <p>REC/GO Coverage: <strong>${(inv.recCoverageBps / 100).toFixed(1)}%</strong> (${escapeHtml(inv.scope2MatchedRecKwh)} / ${escapeHtml(inv.scope2KwhTotal)} kWh) | Weighted PCAF DQS: <strong>${escapeHtml(inv.weightedDqs)}</strong> | Intensity: <strong>${escapeHtml(inv.intensity.tonnesPerMillionUsdArr)} tCO2e/$1M ARR</strong>, <strong>${escapeHtml(inv.intensity.tonnesPerFte)} tCO2e/FTE</strong>.</p>
  </section>

  <section class="report-section">
    <h2>2. Scope 3 Category Breakdown</h2>
    <table class="report-table">
      <thead><tr><th>GHG Protocol Category</th><th>Grams (gCO2e)</th><th>Metric Tonnes</th></tr></thead>
      <tbody>${s3Rows || '<tr><td colspan="3">No Scope 3 activities recorded</td></tr>'}</tbody>
    </table>
  </section>

  <section class="report-section">
    <h2>3. SBTi 1.5C Trajectory &amp; Supplier Primary-Data Coverage</h2>
    <p>Pathway: <strong>${escapeHtml(traj.pathway)}</strong> | Base Year: <strong>${escapeHtml(traj.baseYear)}</strong> (${escapeHtml(traj.baseYearTonnes)} tCO2e) | Period Budget: <strong>${escapeHtml(traj.budgetTonnes)} tCO2e</strong> | Actual Market-Based: <strong>${escapeHtml(traj.actualMarketTonnes)} tCO2e</strong> | Status: <strong>${escapeHtml(traj.status)}</strong></p>
    <p>Internal Shadow Carbon Liability (@ $${(traj.internalCarbonPriceCentsPerTonne / 100).toFixed(2)}/tCO2e): <strong>$${(traj.shadowCarbonLiabilityCents / 100).toFixed(2)}</strong> | Supplier Primary Spend Coverage: <strong>${(sup.primarySpendCoverageBps / 100).toFixed(1)}%</strong> (${escapeHtml(sup.supplierCount)} suppliers)</p>
  </section>

  <section class="report-section">
    <h2>4. CSRD ESRS E1 &amp; ISSB IFRS S2 Readiness Checkpoints</h2>
    <table class="report-table">
      <thead><tr><th>Code</th><th>Framework</th><th>Control</th><th>Result</th><th>Evidence Detail</th></tr></thead>
      <tbody>${checksRows}</tbody>
    </table>
  </section>

  <section class="report-section">
    <h2>5. Enterprise RFP / EcoVadis Verified Disclosures</h2>
    <table class="report-table">
      <thead><tr><th>Framework</th><th>Question</th><th>Verified Disclosure</th></tr></thead>
      <tbody>${rfpRows}</tbody>
    </table>
  </section>

  <section class="report-section">
    <h2>6. Cryptographic Assurance &amp; Audit Chain Verification</h2>
    <p>SHA-256 Audit Chain: <strong>${auditCheck.valid ? 'VERIFIED INTACT' : 'BROKEN'}</strong> (${escapeHtml(auditCheck.count)} records, head <code>${escapeHtml((auditCheck.headHash || '').slice(0, 24))}...</code>)</p>
    <p>Period Assurance Lock (ESGG1): <code>${escapeHtml(lock && lock.certificate ? lock.certificate.payloadSha256 : 'PENDING')}</code></p>
    <p>CSRD/ISSB Disclosure Cert (ESGC1): <code>${escapeHtml(disc && disc.certificate ? disc.certificate.payloadSha256 : 'PENDING')}</code></p>
  </section>
</body>
</html>`;
}

function buildPrometheusMetrics(state) {
  const lines = [
    '# HELP esgforge_emissions_grams Total GHG emissions in exact integer grams CO2e',
    '# TYPE esgforge_emissions_grams gauge',
    '# HELP esgforge_rec_coverage_bps Scope 2 REC/GO coverage in basis points (0-10000)',
    '# TYPE esgforge_rec_coverage_bps gauge',
    '# HELP esgforge_weighted_dqs_x100 Weighted PCAF Data Quality Score scaled x100',
    '# TYPE esgforge_weighted_dqs_x100 gauge',
    '# HELP esgforge_csrd_readiness_bps CSRD/ISSB S2 readiness score in basis points',
    '# TYPE esgforge_csrd_readiness_bps gauge',
    '# HELP esgforge_audit_chain_records Total records in SHA-256 audit chain',
    '# TYPE esgforge_audit_chain_records counter',
  ];
  for (const ent of state.entities || []) {
    const inv = summarizeInventory(state, { entityId: ent.id, period: 'FY2026' });
    const rd = evaluateCsrdReadiness(state, ent.id, 'FY2026');
    const lbl = `entity="${ent.id}"`;
    lines.push(`esgforge_emissions_grams{${lbl},scope="scope1"} ${inv.scope1Grams}`);
    lines.push(`esgforge_emissions_grams{${lbl},scope="scope2_location"} ${inv.scope2LocationGrams}`);
    lines.push(`esgforge_emissions_grams{${lbl},scope="scope2_market"} ${inv.scope2MarketGrams}`);
    lines.push(`esgforge_emissions_grams{${lbl},scope="scope3"} ${inv.scope3Grams}`);
    lines.push(`esgforge_rec_coverage_bps{${lbl}} ${inv.recCoverageBps}`);
    lines.push(`esgforge_weighted_dqs_x100{${lbl}} ${inv.weightedDqsX100}`);
    lines.push(`esgforge_csrd_readiness_bps{${lbl}} ${rd.readinessScoreBps}`);
  }
  lines.push(`esgforge_audit_chain_records ${(state.auditLog || []).length}`);
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state, entityId = null, period = 'FY2026') {
  const targetEntities = entityId
    ? (state.entities || []).filter((e) => e.id === entityId)
    : state.entities || [];
  return {
    exportedAt: new Date().toISOString(),
    product: 'ESGForge',
    version: '1.0.0',
    period,
    jwks: getJwks(state),
    auditChainVerification: verifyAuditChain(state.auditLog),
    entities: targetEntities.map((e) => ({
      entity: e,
      readiness: evaluateCsrdReadiness(state, e.id, period),
      trajectory: evaluateSbtiTrajectory(state, e.id, period),
      suppliers: summarizeSuppliers(state, e.id),
    })),
    periodLocks: (state.periodLocks || []).filter((l) => !entityId || l.entityId === entityId),
    disclosures: (state.disclosures || []).filter((d) => !entityId || d.entityId === entityId),
    waivers: (state.waivers || []).filter((w) => !entityId || w.entityId === entityId),
    radarSweeps: (state.radarSweeps || []).filter((s) => !entityId || s.entityId === entityId),
    auditLogCount: (state.auditLog || []).length,
  };
}

module.exports = {
  sanitizeCsvCell,
  exportActivitiesCsv,
  exportRecsCsv,
  exportSuppliersCsv,
  exportAuditCsv,
  escapeHtml,
  exportAssuranceReportHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
};
