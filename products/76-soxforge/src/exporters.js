'use strict';

const { computePortfolioSummary, evaluateFilingGate } = require('./governance-engine');
const { computeDeficiencyAggregation } = require('./deficiency-engine');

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

function exportRcmCsv(state, period = null, entityScope = null) {
  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));
  const accountMap = new Map((state.accounts || []).map((a) => [a.id, a]));
  const controls = (state.controls || []).filter((c) => {
    if (period && c.period !== period) return false;
    if (entityScope && !entityScope.includes(c.entityId)) return false;
    return true;
  });

  const headers = [
    'ControlId',
    'Code',
    'Title',
    'Entity',
    'Account',
    'ProcessArea',
    'CosoComponent',
    'ControlType',
    'Frequency',
    'RiskRating',
    'Nature',
    'IsKey',
    'PrecisionUsdCents',
    'Assertions',
    'IpeSourceReport',
    'ItgcDependencies',
    'OwnerEmail',
    'ReviewerEmail',
    'Status',
  ];

  const rows = controls.map((c) => [
    c.id,
    c.code,
    c.title,
    entityMap.get(c.entityId)?.name || c.entityId,
    c.accountId ? accountMap.get(c.accountId)?.name || c.accountId : 'ITGC/ELC',
    c.processArea,
    c.cosoComponent,
    c.controlType,
    c.frequency,
    c.riskRating,
    c.nature,
    c.isKey ? 'TRUE' : 'FALSE',
    c.precisionCents || 0,
    (c.assertions || []).join(' | '),
    c.ipeSourceReport || '',
    (c.itgcDependencyIds || []).join(' | '),
    c.ownerEmail,
    c.reviewerEmail,
    c.status,
  ]);

  return buildCsvBuffer(headers, rows);
}

function exportTestingCsv(state, period = null, entityScope = null) {
  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));
  const runs = (state.testRuns || []).filter((t) => {
    if (period && t.period !== period) return false;
    if (entityScope && !entityScope.includes(t.entityId)) return false;
    return true;
  });

  const headers = [
    'TestRunId',
    'ControlId',
    'Entity',
    'Period',
    'Phase',
    'RequiredSampleSize',
    'TestedSampleCount',
    'ExceptionsCount',
    'ItgcEscalated',
    'IpeCompletenessChecked',
    'IpeAccuracyChecked',
    'Conclusion',
    'Status',
    'TestedBy',
    'ReviewedBy',
    'CertKid',
    'Notes',
  ];

  const rows = runs.map((t) => [
    t.id,
    t.controlId,
    entityMap.get(t.entityId)?.name || t.entityId,
    t.period,
    t.phase,
    t.sampling?.totalRequiredSampleSize || 0,
    t.testedSampleCount,
    t.exceptionsCount,
    t.sampling?.itgcEscalated ? 'TRUE' : 'FALSE',
    t.ipeCompletenessChecked ? 'TRUE' : 'FALSE',
    t.ipeAccuracyChecked ? 'TRUE' : 'FALSE',
    t.conclusion,
    t.status,
    t.testedBy,
    t.reviewedBy || '',
    t.certificate?.kid || '',
    t.notes || '',
  ]);

  return buildCsvBuffer(headers, rows);
}

function exportDeficienciesCsv(state, period = null, entityScope = null) {
  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));
  const defs = (state.deficiencies || []).filter((d) => {
    if (period && d.period !== period) return false;
    if (entityScope && !entityScope.includes(d.entityId)) return false;
    return true;
  });

  const headers = [
    'DeficiencyId',
    'ControlId',
    'Entity',
    'AccountId',
    'Period',
    'Type',
    'Title',
    'InitialSeverity',
    'FinalSeverity',
    'GrossExposureUsdCents',
    'ResidualExposureUsdCents',
    'Likelihood',
    'CompensatingControlId',
    'Status',
    'RemediationOwner',
    'TargetRemediationDate',
    'RetestRunId',
    'VerifiedBy',
  ];

  const rows = defs.map((d) => [
    d.id,
    d.controlId,
    entityMap.get(d.entityId)?.name || d.entityId,
    d.accountId || 'ITGC/ELC',
    d.period,
    d.deficiencyType,
    d.title,
    d.classification?.initialSeverity || d.severity,
    d.severity,
    d.classification?.grossExposureCents || 0,
    d.classification?.residualExposureCents || 0,
    d.classification?.likelihood || '',
    d.compensatingControlId || '',
    d.status,
    d.remediationOwner,
    d.targetRemediationDate,
    d.retestTestRunId || '',
    d.verifiedBy || '',
  ]);

  return buildCsvBuffer(headers, rows);
}

function exportSox404HtmlPack(state, period = '2026-FY', entityScope = null) {
  const summary = computePortfolioSummary(state, period, entityScope);
  const aggregation = computeDeficiencyAggregation(state, period, entityScope);
  const gate = evaluateFilingGate(state, period);
  const controls = (state.controls || []).filter((c) => !entityScope || entityScope.includes(c.entityId));
  const defs = (state.deficiencies || []).filter(
    (d) => d.period === period && (!entityScope || entityScope.includes(d.entityId))
  );
  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));

  const controlRows = controls
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.code)}</td><td>${escapeHtml(c.title)}</td><td>${escapeHtml(entityMap.get(c.entityId)?.name || c.entityId)}</td><td>${escapeHtml(c.controlType)}</td><td>${escapeHtml(c.frequency)}</td><td>${escapeHtml(c.riskRating)}</td><td>${c.isKey ? 'KEY' : 'NON-KEY'}</td></tr>`
    )
    .join('\n');

  const bucketRows = aggregation.buckets
    .map(
      (b) =>
        `<tr><td>${escapeHtml(b.accountName)}</td><td>${b.deficiencyIds.length}</td><td>${escapeHtml(fmtUsd(b.combinedResidualExposureCents))}</td><td>${escapeHtml(b.aggregatedSeverity)}</td><td>${escapeHtml(b.escalationReason || 'Direct classification')}</td></tr>`
    )
    .join('\n');

  const defRows = defs
    .map(
      (d) =>
        `<tr><td>${escapeHtml(d.id)}</td><td>${escapeHtml(d.controlId)}</td><td>${escapeHtml(d.title)}</td><td>${escapeHtml(d.severity)}</td><td>${escapeHtml(fmtUsd(d.classification?.residualExposureCents || 0))}</td><td>${escapeHtml(d.status)}</td></tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SOXForge — SOX 404 ICFR Management Assertion Pack (${escapeHtml(period)})</title>
  <style>
    body { font-family: Arial, sans-serif; color: #111827; margin: 28px; font-size: 12px; }
    h1 { font-size: 20px; border-bottom: 2px solid #0f172a; padding-bottom: 8px; }
    h2 { font-size: 14px; margin-top: 22px; color: #0f172a; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 14px 0; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
    .kpi strong { display: block; font-size: 16px; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #e2e8f0; }
    .footer { margin-top: 24px; font-size: 10px; color: #64748b; border-top: 1px solid #cbd5e1; padding-top: 8px; }
  </style>
</head>
<body>
  <h1>SOX 404 / PCAOB AS 2201 — ICFR Management Assertion Pack (${escapeHtml(period)})</h1>
  <p><strong>Organization:</strong> ${escapeHtml(state.organization?.name || 'SOXForge Enterprise')} | <strong>ICFR Opinion:</strong> ${escapeHtml(aggregation.icfrOpinion)} | <strong>Filing Gate:</strong> ${escapeHtml(gate.decision)}</p>
  <div class="kpi-grid">
    <div class="kpi"><span>ICFR Readiness Score</span><strong>${summary.icfrReadinessScore} / 100</strong></div>
    <div class="kpi"><span>Overall Materiality (OM)</span><strong>${escapeHtml(fmtUsd(summary.materiality.overallMaterialityCents))}</strong></div>
    <div class="kpi"><span>Performance Materiality (PM)</span><strong>${escapeHtml(fmtUsd(summary.materiality.performanceMaterialityCents))}</strong></div>
    <div class="kpi"><span>Open/Aggregated MWs</span><strong>${aggregation.totalEffectiveMaterialWeaknesses}</strong></div>
  </div>
  <h2>1. Risk &amp; Control Matrix (RCM)</h2>
  <table>
    <thead><tr><th>Code</th><th>Title</th><th>Entity</th><th>Type</th><th>Frequency</th><th>Risk</th><th>Scope</th></tr></thead>
    <tbody>${controlRows || '<tr><td colspan="7">No controls in scope</td></tr>'}</tbody>
  </table>
  <h2>2. PCAOB AS 2201 Deficiency Materiality Aggregation</h2>
  <table>
    <thead><tr><th>FSLA Account / ITGC Bucket</th><th>Open Count</th><th>Combined Residual Exposure</th><th>Aggregated Severity</th><th>Rationale</th></tr></thead>
    <tbody>${bucketRows || '<tr><td colspan="5">No open deficiencies</td></tr>'}</tbody>
  </table>
  <h2>3. Deficiency Ledger &amp; Remediation Status</h2>
  <table>
    <thead><tr><th>ID</th><th>Control</th><th>Title</th><th>Severity</th><th>Residual Exposure</th><th>Status</th></tr></thead>
    <tbody>${defRows || '<tr><td colspan="6">Zero deficiencies logged for period</td></tr>'}</tbody>
  </table>
  <div class="footer">Generated by SOXForge v1.0.0 — Zero-Dependency PCAOB AS 2201 / COSO 2013 ICFR Studio. Generated at ${escapeHtml(new Date().toISOString())}.</div>
</body>
</html>`;
}

function renderPrometheusMetrics(state, period = '2026-FY') {
  const summary = computePortfolioSummary(state, period);
  const vaultCount = (state.vault && Array.isArray(state.vault.artifacts) ? state.vault.artifacts : []).filter((a) => !a.shredded).length;
  const auditCount = Array.isArray(state.auditLog) ? state.auditLog.length : 0;
  const lines = [
    '# HELP soxforge_controls_total Total internal controls registered in RCM',
    '# TYPE soxforge_controls_total gauge',
    `soxforge_controls_total ${summary.totalControlsCount}`,
    '# HELP soxforge_key_controls_effective Certified effective key controls in active period',
    '# TYPE soxforge_key_controls_effective gauge',
    `soxforge_key_controls_effective ${summary.toeCertifiedEffectiveCount}`,
    '# HELP soxforge_open_material_weaknesses Open direct and aggregated Material Weaknesses',
    '# TYPE soxforge_open_material_weaknesses gauge',
    `soxforge_open_material_weaknesses ${summary.deficiencies.totalEffectiveMaterialWeaknesses}`,
    '# HELP soxforge_open_significant_deficiencies Open Significant Deficiencies',
    '# TYPE soxforge_open_significant_deficiencies gauge',
    `soxforge_open_significant_deficiencies ${summary.deficiencies.openSignificantDeficiencies}`,
    '# HELP soxforge_icfr_readiness_score Weighted SOX 404 ICFR readiness score (0-100)',
    '# TYPE soxforge_icfr_readiness_score gauge',
    `soxforge_icfr_readiness_score ${summary.icfrReadinessScore}`,
    '# HELP soxforge_vault_artifacts_total Active encrypted workpapers in 7-year AES-256-GCM vault',
    '# TYPE soxforge_vault_artifacts_total gauge',
    `soxforge_vault_artifacts_total ${vaultCount}`,
    '# HELP soxforge_audit_log_entries Total hash-chained tamper-evident audit log entries',
    '# TYPE soxforge_audit_log_entries counter',
    `soxforge_audit_log_entries ${auditCount}`,
    '',
  ];
  return lines.join('\n');
}

module.exports = {
  sanitizeCsvCell,
  escapeHtml,
  exportRcmCsv,
  exportTestingCsv,
  exportDeficienciesCsv,
  exportSox404HtmlPack,
  renderPrometheusMetrics,
};
