'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { computeDoraMetrics } = require('./dora-engine');
const { evaluateFreezeStatus } = require('./freeze-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(lines.join('\r\n') + '\r\n', 'utf8')]);
}

function exportReleasesCsv(state) {
  const svcMap = new Map((state.services || []).map((s) => [s.id, s.name]));
  const headers = [
    'Release ID',
    'Service',
    'Version',
    'Environment',
    'Change Type',
    'Status',
    'Risk Score',
    'Risk Tier',
    'Author',
    'CAB Approvals',
    'Certificate Fingerprint',
    'Commit SHA',
    'Created At',
    'Deployed At',
    'Rollback Verified At'
  ];
  const rows = (state.releases || []).map((r) => [
    r.id,
    svcMap.get(r.serviceId) || r.serviceId,
    r.version,
    r.environment,
    r.changeType,
    r.status,
    r.risk ? r.risk.score : '',
    r.risk ? r.risk.tier : '',
    r.authorEmail || r.createdBy || '',
    (r.cabApprovals || []).filter((v) => v.revision === r.revision && v.decision === 'approved').map((v) => v.approverEmail).join('; '),
    r.certificate ? r.certificate.fingerprint : '',
    r.commitSha || '',
    r.createdAt || '',
    r.deployedAt || '',
    r.rollbackVerifiedAt || ''
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportDoraCsv(state, days = 30) {
  const dora = computeDoraMetrics(state, { days, environment: 'production' });
  const headers = [
    'Service ID',
    'Service Name',
    'Tier',
    'Production Deployments',
    'Failures / Rollbacks',
    'Change Failure Rate (%)',
    'SOC2 CC8.1 Certified (%)'
  ];
  const rows = dora.byService.map((s) => [
    s.serviceId,
    s.serviceName,
    s.tier,
    s.deployments,
    s.failures,
    s.changeFailureRatePct,
    s.soc2CertifiedPct
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'ID', 'Timestamp', 'Action', 'Actor', 'Target Type', 'Target ID', 'Hash', 'Prev Hash'];
  const rows = (state.auditLog || []).map((a) => [
    a.seq,
    a.id,
    a.ts,
    a.action,
    a.actor,
    a.targetType,
    a.targetId,
    a.hash,
    a.prevHash
  ]);
  return toBomCsvBuffer(headers, rows);
}

function renderSoc2EvidenceHtml(state, options = {}) {
  const mode = options.mode === 'public' ? 'public' : 'executive';
  const dora = computeDoraMetrics(state, { days: Number(options.days) || 30, environment: 'production' });
  const chain = verifyAuditChain(state.auditLog || []);
  const freezeNow = evaluateFreezeStatus(state, { environment: 'production' });
  const svcMap = new Map((state.services || []).map((s) => [s.id, s.name]));

  const releases = mode === 'public'
    ? (state.releases || []).filter((r) => r.publicReleaseNotes && r.customerNotesPublished && r.status === 'deployed')
    : (state.releases || []);

  const title = mode === 'public'
    ? `${state.workspace?.name || 'ReleaseForge'} — Public Customer Release Notes`
    : `${state.workspace?.name || 'ReleaseForge'} — SOC2 CC8.1 Change Management Evidence Pack`;

  const rowsHtml = releases
    .map((r) => {
      if (mode === 'public') {
        return `<tr>
          <td><strong>${escapeHtml(svcMap.get(r.serviceId) || r.serviceId)}</strong></td>
          <td><code>${escapeHtml(r.version)}</code></td>
          <td>${escapeHtml(r.title)}</td>
          <td>${escapeHtml(r.publicReleaseNotes || '')}</td>
          <td>${escapeHtml(r.deployedAt || r.createdAt)}</td>
        </tr>`;
      }
      const approvers = (r.cabApprovals || [])
        .filter((v) => v.revision === r.revision && v.decision === 'approved')
        .map((v) => `${v.approverEmail} (${v.approverRole})`)
        .join(', ');
      return `<tr>
        <td><code>${escapeHtml(r.id)}</code></td>
        <td>${escapeHtml(svcMap.get(r.serviceId) || r.serviceId)}</td>
        <td><strong>${escapeHtml(r.version)}</strong><br/><small>${escapeHtml(r.title)}</small></td>
        <td>${escapeHtml(r.environment)}</td>
        <td>${escapeHtml(r.status)}</td>
        <td>${escapeHtml(r.risk ? `${r.risk.score} (${r.risk.tier})` : '-')}</td>
        <td>${escapeHtml(approvers || 'Pending')}</td>
        <td><code>${escapeHtml(r.certificate ? r.certificate.fingerprint : 'UNSIGNED')}</code></td>
      </tr>`;
    })
    .join('\n');

  const kpiSection = mode === 'public'
    ? `<p class="meta">Published customer-safe changelog. Internal deployment telemetry, private emails, and internal CAB notes are strictly excluded.</p>`
    : `<div class="kpi-grid">
        <div class="kpi"><span class="label">Overall DORA Tier</span><strong>${escapeHtml(dora.overallTier.toUpperCase())}</strong></div>
        <div class="kpi"><span class="label">Deploy Freq / Week</span><strong>${escapeHtml(dora.metrics.deploymentFrequency.perWeek)}</strong></div>
        <div class="kpi"><span class="label">Median Lead Time</span><strong>${escapeHtml(dora.metrics.leadTimeForChanges.medianHours ?? 'N/A')}h</strong></div>
        <div class="kpi"><span class="label">Change Failure Rate</span><strong>${escapeHtml(dora.metrics.changeFailureRate.percentage)}%</strong></div>
        <div class="kpi"><span class="label">SOC2 CC8.1 Certified</span><strong>${escapeHtml(dora.soc2Cc81.compliancePct)}%</strong></div>
        <div class="kpi"><span class="label">Audit Chain Integrity</span><strong>${chain.valid ? 'VERIFIED' : 'TAMPERED'} (${escapeHtml(chain.checked)})</strong></div>
      </div>
      <p class="meta">Active Prod Freeze: <strong>${freezeNow.frozen ? 'FROZEN' : 'CLEAR'}</strong> | Break-Glass Overrides Recorded: <strong>${escapeHtml((state.breakGlassOverrides || []).length)}</strong> | Ed25519 Active Key: <code>${escapeHtml((state.signingKeys && state.signingKeys[0] && state.signingKeys[0].kid) || 'N/A')}</code></p>`;

  const tableHead = mode === 'public'
    ? `<tr><th>Service</th><th>Version</th><th>Title</th><th>Customer Release Notes</th><th>Deployed At</th></tr>`
    : `<tr><th>ID</th><th>Service</th><th>Version</th><th>Env</th><th>Status</th><th>Risk</th><th>Dual-Control CAB Approvers</th><th>Ed25519 RFGR1</th></tr>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(title)}</title>
<style>
  @page { size: A4 landscape; margin: 14mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }
  h1 { margin: 0 0 6px; font-size: 20px; }
  .meta { color: #475569; font-size: 12px; margin-bottom: 16px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-bottom: 16px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .kpi .label { display: block; font-size: 11px; color: #64748b; text-transform: uppercase; }
  .kpi strong { font-size: 15px; color: #0f172a; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; vertical-align: top; }
  th { background: #e2e8f0; font-weight: 600; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
  footer { margin-top: 18px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; }
</style>
</head>
<body>
  <h1>${escapeHtml(title)}</h1>
  <div class="meta">Generated: ${escapeHtml(new Date().toISOString())} | Workspace: ${escapeHtml(state.workspace?.slug || 'releaseforge')}</div>
  ${kpiSection}
  <table>
    <thead>${tableHead}</thead>
    <tbody>${rowsHtml || '<tr><td colspan="8">No matching releases.</td></tr>'}</tbody>
  </table>
  <footer>ReleaseForge SOC2 CC8.1 Change Evidence Studio &mdash; Cryptographically signed with Ed25519 (RFGR1) &amp; SHA-256 Hash-Chained Audit Ledger.</footer>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const dora = computeDoraMetrics(state, { days: 30, environment: 'production' });
  const freezeNow = evaluateFreezeStatus(state, { environment: 'production' });
  const gateEvals = state.gateEvaluations || [];
  const allowedCount = gateEvals.filter((g) => g.decision === 'ALLOW').length;
  const blockedCount = gateEvals.filter((g) => g.decision === 'BLOCK').length;

  const statusCounts = {};
  for (const r of state.releases || []) {
    statusCounts[r.status] = (statusCounts[r.status] || 0) + 1;
  }

  const lines = [
    '# HELP releaseforge_releases_total Total releases tracked by status',
    '# TYPE releaseforge_releases_total gauge'
  ];
  for (const [status, count] of Object.entries(statusCounts)) {
    lines.push(`releaseforge_releases_total{status="${status}"} ${count}`);
  }
  lines.push(
    '# HELP releaseforge_gate_evaluations_total CI/CD gate evaluations by decision',
    '# TYPE releaseforge_gate_evaluations_total counter',
    `releaseforge_gate_evaluations_total{decision="ALLOW"} ${allowedCount}`,
    `releaseforge_gate_evaluations_total{decision="BLOCK"} ${blockedCount}`,
    '# HELP releaseforge_prod_freeze_active Whether production deployment freeze is currently active (1=frozen, 0=clear)',
    '# TYPE releaseforge_prod_freeze_active gauge',
    `releaseforge_prod_freeze_active ${freezeNow.frozen ? 1 : 0}`,
    '# HELP releaseforge_dora_deploys_per_week Production deployments per week (30d)',
    '# TYPE releaseforge_dora_deploys_per_week gauge',
    `releaseforge_dora_deploys_per_week ${dora.metrics.deploymentFrequency.perWeek}`,
    '# HELP releaseforge_dora_change_failure_rate_pct Production change failure rate percentage (30d)',
    '# TYPE releaseforge_dora_change_failure_rate_pct gauge',
    `releaseforge_dora_change_failure_rate_pct ${dora.metrics.changeFailureRate.percentage}`,
    '# HELP releaseforge_soc2_cc81_compliance_pct Percentage of production deploys with Ed25519 CAB certificates',
    '# TYPE releaseforge_soc2_cc81_compliance_pct gauge',
    `releaseforge_soc2_cc81_compliance_pct ${dora.soc2Cc81.compliancePct}`,
    '# HELP releaseforge_audit_chain_length Length of tamper-evident SHA-256 audit ledger',
    '# TYPE releaseforge_audit_chain_length counter',
    `releaseforge_audit_chain_length ${(state.auditLog || []).length}`
  );
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state) {
  const auditVerification = verifyAuditChain(state.auditLog || []);
  const dora30d = computeDoraMetrics(state, { days: 30, environment: 'production' });
  const jwks = {
    keys: (state.signingKeys || []).map((k) => ({
      kid: k.kid,
      kty: k.kty,
      crv: k.crv,
      alg: k.alg,
      use: k.use,
      x: k.x,
      createdAt: k.createdAt
    }))
  };
  return {
    bundleFormat: 'releaseforge-soc2-cc81-forensic-v1',
    exportedAt: new Date().toISOString(),
    workspace: {
      name: state.workspace?.name,
      slug: state.workspace?.slug
    },
    auditVerification,
    jwks,
    dora30d,
    services: state.services || [],
    freezeWindows: state.freezeWindows || [],
    breakGlassOverrides: state.breakGlassOverrides || [],
    releases: (state.releases || []).map((r) => ({
      ...r,
      evidenceItems: (r.evidenceItems || []).map((e) => ({
        id: e.id,
        label: e.label,
        kind: e.kind,
        sha256: e.sha256,
        kid: e.envelope?.kid,
        uploadedBy: e.uploadedBy,
        uploadedAt: e.uploadedAt
      }))
    })),
    gateEvaluations: state.gateEvaluations || [],
    auditLog: state.auditLog || []
  };
}

module.exports = {
  exportReleasesCsv,
  exportDoraCsv,
  exportAuditCsv,
  renderSoc2EvidenceHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
