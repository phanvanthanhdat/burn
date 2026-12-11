'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { computePortfolioRiskPosture } = require('./risk-engine');
const { computeSpendAndOverlapAnalytics } = require('./contract-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map((h) => csvSafeCell(h)).join(',')];
  for (const row of rows) {
    lines.push(row.map((cell) => csvSafeCell(cell)).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function formatUsd(cents) {
  const val = (Number(cents) || 0) / 100;
  return `$${val.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function exportVendorsCsv(state) {
  const headers = [
    'Vendor ID',
    'Vendor Name',
    'Domain',
    'Category',
    'Department',
    'Status',
    'Inherent Score',
    'Inherent Tier',
    'Residual Score',
    'Residual Tier',
    'Subprocessor',
    'AI Training Exposure',
    'Hosting Region',
    'Verified Evidence',
    'Open Findings',
    'Last Reviewed At',
    'Next Review Due'
  ];
  const rows = (state.vendors || []).map((v) => [
    v.id,
    v.name,
    v.domain,
    v.category,
    v.department,
    v.status,
    v.inherentScore,
    v.inherentTier,
    v.residualScore,
    v.residualTier,
    v.isSubprocessor ? 'YES' : 'NO',
    v.aiTrainingExposure ? 'YES' : 'NO',
    v.hostingRegion || '',
    (v.riskSummary && v.riskSummary.verifiedEvidenceTypes ? v.riskSummary.verifiedEvidenceTypes.join('; ') : ''),
    (v.riskSummary && v.riskSummary.openFindingsCount) || 0,
    v.lastReviewedAt || '',
    v.nextReviewAt || ''
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportRenewalRadarCsv(state, nowMs = Date.now()) {
  const analytics = computeSpendAndOverlapAnalytics(state, nowMs);
  const headers = [
    'Contract ID',
    'Vendor Name',
    'Category',
    'Department',
    'Status',
    'Annual Spend (USD)',
    'Currency',
    'Seats',
    'Auto Renew',
    'Notice Window (Days)',
    'Cancel-By Deadline',
    'Days Until Cancel Deadline',
    'Renewal Date',
    'Urgency',
    'Owner Email'
  ];
  const rows = analytics.radar.map((c) => [
    c.id,
    c.vendorName,
    c.vendorCategory,
    c.department,
    c.status,
    (c.annualSpendCents / 100).toFixed(2),
    c.currency,
    c.seatCount,
    c.autoRenew ? 'YES' : 'NO',
    c.noticeWindowDays,
    c.cancelByDate || '',
    c.daysUntilCancelDeadline ?? '',
    c.renewalDate,
    c.urgency,
    c.ownerEmail
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportFindingsCsv(state) {
  const vendorById = new Map((state.vendors || []).map((v) => [v.id, v]));
  const headers = [
    'Finding ID',
    'Vendor Name',
    'Severity',
    'Status',
    'Title',
    'Due Date',
    'Owner Email',
    'Created At'
  ];
  const rows = (state.findings || []).map((f) => [
    f.id,
    vendorById.get(f.vendorId)?.name || f.vendorId,
    f.severity,
    f.status,
    f.title,
    f.dueDate || '',
    f.ownerEmail || '',
    f.createdAt || ''
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'Target Type', 'Target ID', 'Hash', 'Prev Hash'];
  const rows = (state.auditLog || []).map((e) => [
    e.seq,
    e.ts,
    e.action,
    e.actor,
    e.targetType,
    e.targetId,
    e.hash,
    e.prevHash
  ]);
  return toBomCsvBuffer(headers, rows);
}

function getPublicSubprocessors(state) {
  const approvedStatuses = new Set(['approved', 'conditionally_approved']);
  const evidenceByVendor = new Map();
  const nowMs = Date.now();
  for (const ev of state.evidence || []) {
    if (ev.archived || !ev.verified) continue;
    if (ev.expiresAt && Date.parse(ev.expiresAt) < nowMs) continue;
    if (!evidenceByVendor.has(ev.vendorId)) evidenceByVendor.set(ev.vendorId, new Set());
    evidenceByVendor.get(ev.vendorId).add(ev.evidenceType);
  }

  return (state.vendors || [])
    .filter((v) => v.isSubprocessor && approvedStatuses.has(v.status))
    .map((v) => ({
      id: v.id,
      name: v.name,
      domain: v.domain,
      category: v.category,
      purpose: v.subprocessorPurpose || `${v.category} services`,
      hostingRegion: v.hostingRegion || 'Global',
      certifications: Array.from(evidenceByVendor.get(v.id) || []),
      lastReviewedAt: v.lastReviewedAt || null
    }));
}

function renderEvidencePackHtml(state, mode = 'executive', nowMs = Date.now()) {
  const isPublic = mode === 'public_subprocessor';
  const posture = computePortfolioRiskPosture(state, nowMs);
  const spend = computeSpendAndOverlapAnalytics(state, nowMs);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const subprocessors = getPublicSubprocessors(state);

  const title = isPublic
    ? `${escapeHtml(state.workspace.name)} — Official Subprocessor Directory (GDPR Art. 28)`
    : `${escapeHtml(state.workspace.name)} — SOC 2 CC9.2 / ISO 27001 A.15 TPRM Evidence Pack`;

  let bodySections = '';

  if (isPublic) {
    const rowsHtml = subprocessors
      .map(
        (sp) => `
      <tr>
        <td><strong>${escapeHtml(sp.name)}</strong><br><small>${escapeHtml(sp.domain)}</small></td>
        <td>${escapeHtml(sp.category)}</td>
        <td>${escapeHtml(sp.purpose)}</td>
        <td>${escapeHtml(sp.hostingRegion)}</td>
        <td>${escapeHtml(sp.certifications.join(', ') || 'Verified')}</td>
        <td>${escapeHtml(sp.lastReviewedAt ? sp.lastReviewedAt.slice(0, 10) : 'Active')}</td>
      </tr>`
      )
      .join('');

    bodySections = `
      <div class="summary-grid">
        <div class="card"><div class="label">Approved Subprocessors</div><div class="val">${subprocessors.length}</div></div>
        <div class="card"><div class="label">Compliance Standards</div><div class="val">SOC 2 / GDPR Art. 28</div></div>
        <div class="card"><div class="label">Generated At</div><div class="val">${escapeHtml(new Date(nowMs).toISOString().slice(0, 10))}</div></div>
      </div>
      <h2>Authorized Subprocessors</h2>
      <table>
        <thead>
          <tr><th>Subprocessor</th><th>Category</th><th>Processing Purpose</th><th>Hosting Region</th><th>Assurances</th><th>Last Reviewed</th></tr>
        </thead>
        <tbody>${rowsHtml || '<tr><td colspan="6">No active subprocessors listed.</td></tr>'}</tbody>
      </table>
    `;
  } else {
    const vendorRows = (state.vendors || [])
      .map(
        (v) => `
      <tr>
        <td><strong>${escapeHtml(v.name)}</strong><br><small>${escapeHtml(v.domain)}</small></td>
        <td>${escapeHtml(v.category)}</td>
        <td>${escapeHtml(v.status)}</td>
        <td>${v.inherentScore} (${escapeHtml(v.inherentTier)})</td>
        <td>${v.residualScore} (${escapeHtml(v.residualTier)})</td>
        <td>${v.isSubprocessor ? 'Yes' : 'No'}</td>
        <td>${escapeHtml((v.riskSummary?.verifiedEvidenceTypes || []).join(', ') || 'None')}</td>
        <td>${escapeHtml(v.nextReviewAt || '—')}</td>
      </tr>`
      )
      .join('');

    const radarRows = spend.radar
      .map(
        (c) => `
      <tr>
        <td>${escapeHtml(c.vendorName)}</td>
        <td>${escapeHtml(c.contractTitle)}</td>
        <td>${escapeHtml(formatUsd(c.annualSpendCents))}</td>
        <td>${escapeHtml(c.cancelByDate || '—')} (${c.daysUntilCancelDeadline ?? '—'}d)</td>
        <td>${escapeHtml(c.renewalDate)}</td>
        <td>${escapeHtml(c.urgency)}</td>
        <td>${escapeHtml(c.status)}</td>
      </tr>`
      )
      .join('');

    const findingRows = (state.findings || [])
      .map(
        (f) => `
      <tr>
        <td>${escapeHtml(f.severity.toUpperCase())}</td>
        <td>${escapeHtml(f.title)}</td>
        <td>${escapeHtml(f.status)}</td>
        <td>${escapeHtml(f.dueDate || '—')}</td>
        <td>${escapeHtml(f.ownerEmail || '—')}</td>
      </tr>`
      )
      .join('');

    bodySections = `
      <div class="summary-grid">
        <div class="card"><div class="label">TPRM Posture Score</div><div class="val">${posture.postureScore}/100</div></div>
        <div class="card"><div class="label">Active Vendors / Subprocessors</div><div class="val">${posture.activeVendorCount} / ${posture.subprocessorCount}</div></div>
        <div class="card"><div class="label">Annual SaaS Spend</div><div class="val">${escapeHtml(formatUsd(spend.totalAnnualSpendCents))}</div></div>
        <div class="card"><div class="label">Open Risk Findings</div><div class="val">${posture.openFindingsCount} (${posture.criticalFindingsCount} Crit)</div></div>
        <div class="card"><div class="label">Audit Chain Integrity</div><div class="val">${auditCheck.valid ? 'VERIFIED' : 'TAMPERED'} (${auditCheck.checked})</div></div>
      </div>

      <h2>1. Third-Party Vendor Risk Register (SOC 2 CC9.2 / ISO 27001 A.15)</h2>
      <table>
        <thead>
          <tr><th>Vendor</th><th>Category</th><th>Status</th><th>Inherent</th><th>Residual</th><th>Subproc</th><th>Verified Assurances</th><th>Next Review</th></tr>
        </thead>
        <tbody>${vendorRows}</tbody>
      </table>

      <h2>2. SaaS Contract Auto-Renewal Kill-Switch Radar</h2>
      <table>
        <thead>
          <tr><th>Vendor</th><th>Contract</th><th>Annual Spend</th><th>Cancel-By Deadline</th><th>Renewal Date</th><th>Urgency</th><th>Status</th></tr>
        </thead>
        <tbody>${radarRows || '<tr><td colspan="7">No active contracts.</td></tr>'}</tbody>
      </table>

      <h2>3. Active & Historical Security Risk Findings</h2>
      <table>
        <thead>
          <tr><th>Severity</th><th>Finding</th><th>Status</th><th>Remediation SLA</th><th>Owner</th></tr>
        </thead>
        <tbody>${findingRows || '<tr><td colspan="5">No findings recorded.</td></tr>'}</tbody>
      </table>

      <div class="footer">
        Cryptographic Audit Head SHA-256: <code>${escapeHtml(auditCheck.headHash || 'GENESIS')}</code> |
        Ed25519 Signing KID: <code>${escapeHtml(state.keys.activeSigningKey?.kid || '')}</code>
      </div>
    `;
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${title}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; font-size: 12px; line-height: 1.45; }
  h1 { font-size: 20px; margin: 0 0 6px; color: #0f172a; }
  h2 { font-size: 14px; margin: 20px 0 8px; padding-bottom: 4px; border-bottom: 2px solid #e2e8f0; color: #1e293b; }
  .meta { color: #475569; margin-bottom: 16px; font-size: 11px; }
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin-bottom: 18px; }
  .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .card .label { font-size: 10px; text-transform: uppercase; color: #64748b; letter-spacing: 0.04em; }
  .card .val { font-size: 16px; font-weight: 700; margin-top: 4px; color: #0f172a; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 16px; font-size: 11px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; color: #334155; }
  .footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 10px; color: #475569; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10px; background: #f1f5f9; padding: 2px 4px; border-radius: 3px; }
</style>
</head>
<body>
  <h1>${title}</h1>
  <div class="meta">Generated by VendorForge TPRM Studio &bull; Workspace: ${escapeHtml(state.workspace.name)} (${escapeHtml(state.workspace.slug)}) &bull; Date: ${escapeHtml(new Date(nowMs).toISOString())}</div>
  ${bodySections}
</body>
</html>`;
}

function renderPrometheusMetrics(state, nowMs = Date.now()) {
  const posture = computePortfolioRiskPosture(state, nowMs);
  const spend = computeSpendAndOverlapAnalytics(state, nowMs);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const lines = [
    '# HELP vendorforge_posture_score Overall TPRM security posture score (0-100)',
    '# TYPE vendorforge_posture_score gauge',
    `vendorforge_posture_score ${posture.postureScore}`,
    '# HELP vendorforge_vendors_active Number of active monitored vendors',
    '# TYPE vendorforge_vendors_active gauge',
    `vendorforge_vendors_active ${posture.activeVendorCount}`,
    '# HELP vendorforge_subprocessors_active Number of active subprocessors',
    '# TYPE vendorforge_subprocessors_active gauge',
    `vendorforge_subprocessors_active ${posture.subprocessorCount}`,
    '# HELP vendorforge_findings_open Number of open third-party risk findings',
    '# TYPE vendorforge_findings_open gauge',
    `vendorforge_findings_open ${posture.openFindingsCount}`,
    '# HELP vendorforge_findings_critical Number of open critical risk findings',
    '# TYPE vendorforge_findings_critical gauge',
    `vendorforge_findings_critical ${posture.criticalFindingsCount}`,
    '# HELP vendorforge_annual_spend_cents Total annualized SaaS contract spend in cents',
    '# TYPE vendorforge_annual_spend_cents gauge',
    `vendorforge_annual_spend_cents ${spend.totalAnnualSpendCents}`,
    '# HELP vendorforge_autorenew_at_risk_cents Auto-renewal spend within 60-day cancel notice window in cents',
    '# TYPE vendorforge_autorenew_at_risk_cents gauge',
    `vendorforge_autorenew_at_risk_cents ${spend.autoRenewAtRiskCents}`,
    '# HELP vendorforge_overlap_savings_cents Estimated duplicate SaaS category consolidation savings in cents',
    '# TYPE vendorforge_overlap_savings_cents gauge',
    `vendorforge_overlap_savings_cents ${spend.potentialConsolidationSavingsCents}`,
    '# HELP vendorforge_audit_chain_valid Whether the SHA-256 audit ledger is cryptographically intact (1=valid, 0=tampered)',
    '# TYPE vendorforge_audit_chain_valid gauge',
    `vendorforge_audit_chain_valid ${auditCheck.valid ? 1 : 0}`
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state, nowMs = Date.now()) {
  const posture = computePortfolioRiskPosture(state, nowMs);
  const spend = computeSpendAndOverlapAnalytics(state, nowMs);
  const auditVerification = verifyAuditChain(state.auditLog || []);
  const publicKeys = [state.keys.activeSigningKey, ...(state.keys.previousSigningKeys || [])]
    .filter(Boolean)
    .map((k) => ({ kid: k.kid, alg: k.alg, kty: k.kty, crv: k.crv, x: k.x, use: 'sig', createdAt: k.createdAt }));

  return {
    product: 'VendorForge',
    version: '1.0.0',
    exportedAt: new Date(nowMs).toISOString(),
    workspace: {
      name: state.workspace.name,
      slug: state.workspace.slug,
      complianceFrameworks: state.workspace.complianceFrameworks
    },
    posture,
    spendSummary: {
      totalAnnualSpendCents: spend.totalAnnualSpendCents,
      upcoming90dExposureCents: spend.upcoming90dExposureCents,
      autoRenewAtRiskCents: spend.autoRenewAtRiskCents,
      potentialConsolidationSavingsCents: spend.potentialConsolidationSavingsCents,
      overlaps: spend.overlaps
    },
    vendors: state.vendors,
    contracts: spend.radar,
    findings: state.findings,
    certificates: state.certificates,
    jwks: { keys: publicKeys },
    auditVerification,
    auditLog: state.auditLog
  };
}

module.exports = {
  exportVendorsCsv,
  exportRenewalRadarCsv,
  exportFindingsCsv,
  exportAuditCsv,
  getPublicSubprocessors,
  renderEvidencePackHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
