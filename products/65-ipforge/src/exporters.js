'use strict';

const { nowIso, verifyAuditChain } = require('./security');
const { computeCoverageSummary } = require('./assignment-engine');
const { listConflictFindings } = require('./conflict-engine');
const { listEvaluatedAssets } = require('./asset-engine');
const { evaluateDiligenceGate } = require('./governance-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function csvSafeCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildBomCsv(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(lines.join('\r\n') + '\r\n', 'utf8')]);
}

function exportContributorsCsv(state) {
  const coverage = computeCoverageSummary(state);
  const headers = [
    'Contributor ID',
    'Full Name',
    'Type',
    'State',
    'Commits',
    'Touches Core',
    'Active Assignments',
    'Status',
    'Chain of Title Clear',
    'Gap Codes'
  ];
  const rows = coverage.evaluations.map((e) => [
    e.contributorId,
    e.fullName,
    e.contributorType,
    e.jurisdictionState,
    e.commitCount,
    e.touchesCore ? 'YES' : 'NO',
    e.assignmentCount,
    e.status,
    e.chainOfTitleClear ? 'YES' : 'NO',
    e.gaps.map((g) => g.code).join(' | ')
  ]);
  return buildBomCsv(headers, rows);
}

function exportPriorInventionsCsv(state) {
  const headers = [
    'Disclosure ID',
    'Contributor',
    'Title',
    'Year',
    'Tech Domains',
    'Overlap Score',
    'Risk Level',
    'Status',
    'Reviewed By'
  ];
  const rows = (state.priorInventions || []).map((p) => [
    p.id,
    p.contributorName,
    p.title,
    p.creationYear,
    (p.techDomains || []).join('; '),
    p.overlapScore,
    p.riskLevel,
    p.status,
    p.reviewedBy || ''
  ]);
  return buildBomCsv(headers, rows);
}

function exportAssetsCsv(state) {
  const assets = listEvaluatedAssets(state);
  const headers = [
    'Asset ID',
    'Type',
    'Title',
    'Jurisdiction',
    'Registration #',
    'Registered Owner',
    'Entity Match',
    'Renewal/Conversion Date',
    'Deadline Status',
    'Criticality'
  ];
  const rows = assets.map((a) => [
    a.id,
    a.assetType,
    a.title,
    a.jurisdiction,
    a.registrationNumber,
    a.registeredOwner,
    a.titleMatchesEntity ? 'YES' : 'MISMATCH',
    a.renewalOrConversionDate || '',
    a.deadlineStatus,
    a.criticality
  ]);
  return buildBomCsv(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'Role', 'Resource Type', 'Resource ID', 'Entry Hash'];
  const rows = (state.auditLog || []).map((e) => [
    e.seq,
    e.timestamp,
    e.action,
    e.actorEmail,
    e.actorRole,
    e.resourceType,
    e.resourceId,
    e.entryHash
  ]);
  return buildBomCsv(headers, rows);
}

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportDiligenceDossierHtml(state, packId) {
  const pack = packId
    ? (state.diligencePacks || []).find((p) => p.id === packId)
    : (state.diligencePacks || [])[0];
  const coverage = computeCoverageSummary(state);
  const gate = evaluateDiligenceGate(state, pack ? { packId: pack.id } : {});
  const assets = listEvaluatedAssets(state);
  const conflicts = listConflictFindings(state);
  const auditCheck = verifyAuditChain(state.auditLog);

  const repoRows = coverage.byRepo
    .map(
      (r) =>
        `<tr><td>${escapeHtml(r.name)}</td><td>${escapeHtml(r.tier)}</td><td>${r.coveredContributorCount}/${r.contributorCount}</td><td>${(r.commitCoverageBps / 100).toFixed(2)}%</td><td>${r.criticalCount}</td></tr>`
    )
    .join('');

  const contributorRows = coverage.evaluations
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.fullName)}</td><td>${escapeHtml(c.contributorType)}</td><td>${escapeHtml(c.jurisdictionState)}</td><td>${c.commitCount}</td><td>${escapeHtml(c.status)}</td><td>${escapeHtml(c.gaps.map((g) => g.code).join(', ') || 'None')}</td></tr>`
    )
    .join('');

  const assetRows = assets
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.assetType)}</td><td>${escapeHtml(a.title)}</td><td>${escapeHtml(a.registeredOwner)}</td><td>${a.titleMatchesEntity ? 'ALIGNED' : 'MISMATCH'}</td><td>${escapeHtml(a.renewalOrConversionDate || 'N/A')}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>IPForge M&amp;A Chain-of-Title Due Diligence Dossier — ${escapeHtml(state.workspace.legalEntityName)}</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.45; font-size: 12px; }
  h1 { font-size: 20px; border-bottom: 2px solid #0f172a; padding-bottom: 6px; margin-bottom: 12px; }
  h2 { font-size: 14px; margin-top: 18px; color: #1e293b; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  .grid { display: flex; gap: 12px; flex-wrap: wrap; margin: 12px 0; }
  .card { flex: 1 1 160px; border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .label { font-size: 10px; text-transform: uppercase; color: #475569; }
  .val { font-size: 16px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; font-size: 11px; }
  th { background: #f1f5f9; }
  .meta { font-size: 11px; color: #475569; }
</style>
</head>
<body>
  <h1>Software IP Chain-of-Title &amp; M&amp;A Legal Diligence Dossier</h1>
  <div class="meta">
    Legal Entity: <strong>${escapeHtml(state.workspace.legalEntityName)}</strong> (${escapeHtml(state.workspace.corporateForm)}) |
    Incorporated: <strong>${escapeHtml(state.workspace.incorporationDate)}</strong> |
    Pack: <strong>${escapeHtml(pack ? pack.name : 'Workspace Snapshot')}</strong> |
    Generated: ${escapeHtml(nowIso())}
  </div>
  <div class="grid">
    <div class="card"><div class="label">Diligence Gate</div><div class="val">${escapeHtml(gate.decision)}</div></div>
    <div class="card"><div class="label">Commit Chain-of-Title</div><div class="val">${(coverage.commitCoverageBps / 100).toFixed(2)}%</div></div>
    <div class="card"><div class="label">Contributors Covered</div><div class="val">${coverage.coveredContributors}/${coverage.totalContributors}</div></div>
    <div class="card"><div class="label">Unresolved Conflicts</div><div class="val">${conflicts.length}</div></div>
    <div class="card"><div class="label">Audit Chain Integrity</div><div class="val">${auditCheck.valid ? 'VERIFIED' : 'BROKEN'}</div></div>
  </div>
  <h2>1. Repository Chain-of-Title Matrix</h2>
  <table><thead><tr><th>Repository</th><th>Tier</th><th>Covered</th><th>Commit Coverage</th><th>Critical Gaps</th></tr></thead><tbody>${repoRows}</tbody></table>
  <h2>2. Contributor PIIA &amp; Invention Assignment Ledger</h2>
  <table><thead><tr><th>Contributor</th><th>Role</th><th>State</th><th>Commits</th><th>Status</th><th>Gaps</th></tr></thead><tbody>${contributorRows}</tbody></table>
  <h2>3. Registered IP Asset Title &amp; Renewal Schedule</h2>
  <table><thead><tr><th>Type</th><th>Title</th><th>Registered Owner</th><th>Entity Match</th><th>Deadline</th></tr></thead><tbody>${assetRows}</tbody></table>
  <h2>4. Cryptographic Certification Proof</h2>
  <p class="meta">Pack Status: <strong>${escapeHtml(pack ? pack.status : 'draft')}</strong> | Certificate ID: <code>${escapeHtml(pack && pack.certificateId ? pack.certificateId : 'PENDING_CERTIFICATION')}</code> | Coverage SHA-256: <code>${escapeHtml(coverage.coverageSha256)}</code></p>
</body>
</html>`;
}

function buildPrometheusMetrics(state) {
  const coverage = computeCoverageSummary(state);
  const gate = evaluateDiligenceGate(state);
  const assets = listEvaluatedAssets(state);
  const lines = [
    '# HELP ipforge_commit_coverage_bps Basis points of commits with verified IP chain-of-title (10000 = 100%)',
    '# TYPE ipforge_commit_coverage_bps gauge',
    `ipforge_commit_coverage_bps ${coverage.commitCoverageBps}`,
    '# HELP ipforge_contributor_coverage_bps Basis points of contributors with clear PIIA/assignment coverage',
    '# TYPE ipforge_contributor_coverage_bps gauge',
    `ipforge_contributor_coverage_bps ${coverage.contributorCoverageBps}`,
    '# HELP ipforge_diligence_gate_allowed 1 if M&A diligence gate passes, 0 if blocked',
    '# TYPE ipforge_diligence_gate_allowed gauge',
    `ipforge_diligence_gate_allowed ${gate.allowed ? 1 : 0}`,
    '# HELP ipforge_diligence_blockers_total Active blocking IP findings',
    '# TYPE ipforge_diligence_blockers_total gauge',
    `ipforge_diligence_blockers_total ${gate.blockerCount}`,
    '# HELP ipforge_ip_assets_mismatched_total IP assets whose registered owner differs from legal entity',
    '# TYPE ipforge_ip_assets_mismatched_total gauge',
    `ipforge_ip_assets_mismatched_total ${assets.filter((a) => !a.titleMatchesEntity).length}`,
    '# HELP ipforge_vault_documents_total Total encrypted vault documents',
    '# TYPE ipforge_vault_documents_total gauge',
    `ipforge_vault_documents_total ${(state.vaultDocuments || []).filter((d) => !d.shredded).length}`,
    '# HELP ipforge_audit_entries_total Total tamper-evident SHA-256 audit log entries',
    '# TYPE ipforge_audit_entries_total counter',
    `ipforge_audit_entries_total ${(state.auditLog || []).length}`
  ];
  return lines.join('\n') + '\n';
}

module.exports = {
  csvSafeCell,
  exportContributorsCsv,
  exportPriorInventionsCsv,
  exportAssetsCsv,
  exportAuditCsv,
  exportDiligenceDossierHtml,
  buildPrometheusMetrics
};
