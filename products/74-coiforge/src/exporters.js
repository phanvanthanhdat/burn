'use strict';

const { getPortfolioSummary, getLatestCoiForVendor, daysBetweenUtc, todayUtcDateString } = require('./coi-engine');
const { formatUsdCents } = require('./requirement-engine');
const { verifyAuditChain } = require('./security');

const UTF8_BOM = '\uFEFF';

function neutralizeFormula(val) {
  const str = val === null || val === undefined ? '' : String(val);
  if (/^[=+\-@\t\r]/.test(str)) {
    return `'${str}`;
  }
  return str;
}

function csvCell(val) {
  const safe = neutralizeFormula(val);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function toCsvBuffer(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return Buffer.from(UTF8_BOM + lines.join('\r\n') + '\r\n', 'utf8');
}

function escapeHtml(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportComplianceCsv(state, filter = {}) {
  const summary = getPortfolioSummary(state, filter);
  const headers = [
    'vendor_id',
    'vendor_name',
    'entity_id',
    'template_name',
    'status',
    'compliance_score_bps',
    'verified_seal',
    'min_days_to_expiry',
    'blocking_findings',
    'waived_findings',
    'uninsured_exposure_usd',
    'top_deficiency',
  ];
  const rows = summary.vendors.map((v) => [
    v.vendorId,
    v.vendorName,
    v.entityId,
    v.templateName,
    v.status,
    v.complianceScoreBps,
    v.verifiedSeal ? 'YES' : 'NO',
    v.minDaysToExpiry === null || v.minDaysToExpiry === undefined ? 'N/A' : v.minDaysToExpiry,
    v.blockingFindingsCount,
    v.waivedFindingsCount,
    v.uninsuredExposureFormatted,
    v.cureInstructions[0] || 'NONE',
  ]);
  return toCsvBuffer(headers, rows);
}

function exportExpiryRadarCsv(state, filter = {}) {
  const asOf = filter.asOfDate || todayUtcDateString();
  const vendors = (state.vendors || []).filter((v) => {
    if (filter.entityId && v.entityId !== filter.entityId) return false;
    if (Array.isArray(filter.entityIds) && filter.entityIds.length > 0 && !filter.entityIds.includes(v.entityId)) return false;
    return true;
  });
  const headers = [
    'vendor_id',
    'vendor_name',
    'entity_id',
    'coi_id',
    'line',
    'policy_number',
    'carrier_naic',
    'effective_date',
    'expiration_date',
    'days_remaining',
    'per_occurrence_usd',
    'aggregate_usd',
    'deductible_usd',
  ];
  const rows = [];
  for (const v of vendors) {
    const coi = getLatestCoiForVendor(state, v.id);
    if (!coi) continue;
    for (const p of coi.policies) {
      rows.push([
        v.id,
        v.name,
        v.entityId,
        coi.id,
        p.line,
        p.policyNumber,
        p.carrierNaic,
        p.effectiveDate,
        p.expirationDate,
        daysBetweenUtc(asOf, p.expirationDate),
        formatUsdCents(p.perOccurrenceCents),
        formatUsdCents(p.aggregateCents),
        formatUsdCents(p.deductibleCents),
      ]);
    }
  }
  return toCsvBuffer(headers, rows);
}

function exportAuditCsv(state, filter = {}) {
  const logs = (state.auditLog || []).filter((r) => {
    if (filter.entityId && r.entityId && r.entityId !== filter.entityId) return false;
    if (Array.isArray(filter.entityIds) && filter.entityIds.length > 0 && r.entityId && !filter.entityIds.includes(r.entityId)) {
      return false;
    }
    return true;
  });
  const headers = ['seq', 'ts', 'action', 'actor', 'entity_id', 'target_id', 'hash', 'prev_hash'];
  const rows = logs.map((r) => [r.seq, r.ts, r.action, r.actor, r.entityId || '', r.targetId || '', r.hash, r.prevHash]);
  return toCsvBuffer(headers, rows);
}

function renderA4CompliancePackHtml(state, filter = {}) {
  const summary = getPortfolioSummary(state, filter);
  const chain = verifyAuditChain(state.auditLog || []);
  const latestRadar = (state.radarHistory || [])[0] || null;

  const vendorRowsHtml = summary.vendors
    .map((v) => {
      const gaps = v.cureInstructions.length > 0 ? v.cureInstructions.join(' | ') : 'All policy limits & endorsements compliant';
      return [
        '<tr>',
        `<td>${escapeHtml(v.vendorName)}</td>`,
        `<td>${escapeHtml(v.templateName)}</td>`,
        `<td>${escapeHtml(v.status)}</td>`,
        `<td>${escapeHtml((v.complianceScoreBps / 100).toFixed(1))}%</td>`,
        `<td>${escapeHtml(v.uninsuredExposureFormatted)}</td>`,
        `<td>${escapeHtml(v.verifiedSeal ? 'SEALED (CIVR1)' : 'UNSEALED')}</td>`,
        `<td>${escapeHtml(gaps)}</td>`,
        '</tr>',
      ].join('');
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>COIForge Executive Vendor Insurance Compliance Pack</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-a4">
  <div class="report-header">
    <h1>COIForge — Executive ACORD 25 Vendor Compliance &amp; Exposure Dossier</h1>
    <p>As-Of Date: ${escapeHtml(summary.asOfDate)} | Entity Scope: ${escapeHtml(summary.entityId)} | Audit Chain: ${escapeHtml(chain.valid ? `VERIFIED (${chain.count} entries)` : 'INVALID')}</p>
  </div>
  <div class="report-section">
    <h2>Portfolio Risk Summary</h2>
    <table class="report-table">
      <thead>
        <tr>
          <th>Vendors Tracked</th>
          <th>Compliant</th>
          <th>Expiring &lt;=30d</th>
          <th>Non-Compliant / Lapsed</th>
          <th>Compliance Rate</th>
          <th>Uninsured Exposure</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td>${escapeHtml(summary.vendorCount)}</td>
          <td>${escapeHtml(summary.compliantCount)}</td>
          <td>${escapeHtml(summary.expiringSoonCount)}</td>
          <td>${escapeHtml(summary.nonCompliantCount + summary.expiredLapsedCount)}</td>
          <td>${escapeHtml((summary.complianceRateBps / 100).toFixed(1))}%</td>
          <td>${escapeHtml(summary.totalUninsuredExposureFormatted)}</td>
        </tr>
      </tbody>
    </table>
  </div>
  <div class="report-section">
    <h2>Vendor Coverage Matrix &amp; Deficiency Action Plan</h2>
    <table class="report-table">
      <thead>
        <tr>
          <th>Vendor</th>
          <th>Risk Tier</th>
          <th>Status</th>
          <th>Score</th>
          <th>Uninsured Gap</th>
          <th>Ed25519 Seal</th>
          <th>Required Cure Actions</th>
        </tr>
      </thead>
      <tbody>
        ${vendorRowsHtml}
      </tbody>
    </table>
  </div>
  <div class="report-section">
    <h2>Cryptographic Verification Anchor</h2>
    <p>Audit Chain Head SHA-256: <span class="mono">${escapeHtml(chain.headHash || 'N/A')}</span></p>
    <p>Latest Portfolio Posture Certificate (CIPS1): <span class="mono">${escapeHtml(latestRadar && latestRadar.cips1Cert ? latestRadar.cips1Cert.token : 'Run Radar Sweep to seal CIPS1')}</span></p>
  </div>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const summary = getPortfolioSummary(state, {});
  const chain = verifyAuditChain(state.auditLog || []);
  const activeWaivers = (state.waivers || []).filter((w) => w.status === 'APPROVED').length;
  const lines = [
    '# HELP coiforge_vendors_total Total tracked vendors',
    '# TYPE coiforge_vendors_total gauge',
    `coiforge_vendors_total ${summary.vendorCount}`,
    '# HELP coiforge_vendors_compliant Total compliant vendors',
    '# TYPE coiforge_vendors_compliant gauge',
    `coiforge_vendors_compliant ${summary.compliantCount}`,
    '# HELP coiforge_vendors_expiring_soon Vendors with policies expiring within 30 days',
    '# TYPE coiforge_vendors_expiring_soon gauge',
    `coiforge_vendors_expiring_soon ${summary.expiringSoonCount}`,
    '# HELP coiforge_vendors_non_compliant Vendors with unwaived critical COI gaps',
    '# TYPE coiforge_vendors_non_compliant gauge',
    `coiforge_vendors_non_compliant ${summary.nonCompliantCount}`,
    '# HELP coiforge_vendors_expired_lapsed Vendors with expired insurance policies',
    '# TYPE coiforge_vendors_expired_lapsed gauge',
    `coiforge_vendors_expired_lapsed ${summary.expiredLapsedCount}`,
    '# HELP coiforge_uninsured_exposure_cents Aggregate uninsured coverage shortfall in USD cents',
    '# TYPE coiforge_uninsured_exposure_cents gauge',
    `coiforge_uninsured_exposure_cents ${summary.totalUninsuredExposureCents}`,
    '# HELP coiforge_compliance_rate_bps Portfolio compliance rate in basis points (0-10000)',
    '# TYPE coiforge_compliance_rate_bps gauge',
    `coiforge_compliance_rate_bps ${summary.complianceRateBps}`,
    '# HELP coiforge_active_waivers Active approved Dual-Control SoD waivers',
    '# TYPE coiforge_active_waivers gauge',
    `coiforge_active_waivers ${activeWaivers}`,
    '# HELP coiforge_audit_chain_valid Whether SHA-256 audit chain is intact (1=valid, 0=tampered)',
    '# TYPE coiforge_audit_chain_valid gauge',
    `coiforge_audit_chain_valid ${chain.valid ? 1 : 0}`,
  ];
  return lines.join('\n') + '\n';
}

module.exports = {
  exportComplianceCsv,
  exportExpiryRadarCsv,
  exportAuditCsv,
  renderA4CompliancePackHtml,
  renderPrometheusMetrics,
};
