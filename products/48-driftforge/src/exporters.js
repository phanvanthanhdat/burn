'use strict';

const { csvSafeCell, escapeHtml, buildJwks } = require('./security');
const { computeWorkspacePosture } = require('./radar-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function buildCsvBuffer(headers, rows) {
  const lines = [
    headers.map(csvSafeCell).join(','),
    ...rows.map((row) => row.map(csvSafeCell).join(','))
  ];
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportPlansCsv(store) {
  const headers = [
    'Plan ID',
    'Environment',
    'Tier',
    'Branch',
    'Git Commit',
    'Status',
    'Risk Score',
    'Grade',
    'Compliance Score',
    'Critical Violations',
    'High Violations',
    'Destructive Stateful',
    'Plan SHA256',
    'Submitted By',
    'Created At',
    'Approved By',
    'Approval Cert ID'
  ];
  const rows = store.state.plans.map((p) => [
    p.id,
    p.envSlug,
    p.envTier,
    p.branch || '',
    p.gitCommit || '',
    p.status,
    p.analysis.riskScore,
    p.analysis.grade,
    p.analysis.complianceScore,
    p.analysis.severityCounts.critical,
    p.analysis.severityCounts.high,
    p.analysis.destructiveStatefulCount,
    p.analysis.planSha256,
    p.submittedBy,
    p.createdAt,
    p.approvedBy || '',
    p.approvalCertificateId || ''
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportDriftsCsv(store) {
  const headers = [
    'Drift ID',
    'Environment',
    'Tier',
    'Status',
    'Drift Score',
    'Modified Out-of-Band',
    'Unmanaged Shadow',
    'Missing In Live',
    'Critical Count',
    'High Count',
    'Detected At',
    'Reconciled At',
    'Reconciled By',
    'Remediation Action',
    'Certificate ID'
  ];
  const rows = store.state.drifts.map((d) => [
    d.id,
    d.envSlug,
    d.envTier,
    d.status,
    d.driftScore,
    d.counts.modifiedOutOfBand,
    d.counts.unmanagedShadow,
    d.counts.missingInLive,
    d.severityCounts.critical,
    d.severityCounts.high,
    d.detectedAt,
    d.reconciledAt || '',
    d.reconciledBy || '',
    d.remediationAction || '',
    d.certificateId || ''
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportWaiversCsv(store) {
  const headers = [
    'Waiver ID',
    'Plan ID',
    'Environment',
    'Status',
    'Risk Score',
    'Requested By',
    'Reviewed By',
    'Justification',
    'Rollback Plan',
    'Expires At',
    'Certificate ID'
  ];
  const rows = store.state.waivers.map((w) => [
    w.id,
    w.planId,
    w.envSlug,
    w.status,
    w.riskScore,
    w.requestedBy,
    w.reviewedBy || '',
    w.justification,
    w.rollbackPlan,
    w.expiresAt,
    w.certificateId || ''
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportAuditCsv(store) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'Resource Type', 'Resource ID', 'Hash', 'Prev Hash'];
  const rows = store.state.auditLog.map((a) => [
    a.seq,
    a.timestamp,
    a.action,
    a.actor,
    a.resourceType,
    a.resourceId || '',
    a.hash,
    a.prevHash
  ]);
  return buildCsvBuffer(headers, rows);
}

function generateOpaRegoStarter(store) {
  const rules = [
    '# DriftForge Generated Policy-as-Code Bundle (OPA Rego Compatible)',
    `# Workspace: ${store.state.workspace.name}`,
    `# Generated At: ${new Date().toISOString()}`,
    'package driftforge.iac.guardrails',
    '',
    'deny[msg] {',
    '  rc := input.resource_changes[_]',
    '  rc.type == "aws_db_instance"',
    '  rc.change.after.storage_encrypted != true',
    '  msg := sprintf("CIS-AWS-2.3.1: RDS %s must enable storage_encrypted=true", [rc.address])',
    '}',
    '',
    'deny[msg] {',
    '  rc := input.resource_changes[_]',
    '  rc.type == "aws_security_group"',
    '  ingress := rc.change.after.ingress[_]',
    '  ingress.cidr_blocks[_] == "0.0.0.0/0"',
    '  ingress.from_port <= 22',
    '  ingress.to_port >= 22',
    '  msg := sprintf("CIS-AWS-4.1: Security group %s exposes SSH to 0.0.0.0/0", [rc.address])',
    '}'
  ];

  for (const cp of store.state.customPolicies.filter((p) => p.enabled !== false)) {
    rules.push('');
    rules.push(`# Custom Rule: ${cp.ruleId} (${cp.framework})`);
    rules.push('deny[msg] {');
    rules.push('  rc := input.resource_changes[_]');
    if (cp.resourceType && cp.resourceType !== '*') {
      rules.push(`  rc.type == ${JSON.stringify(cp.resourceType)}`);
    }
    rules.push(`  # ${cp.mode.toUpperCase()} ${cp.attributePath} ${cp.operator} ${JSON.stringify(cp.expected)}`);
    rules.push(`  msg := ${JSON.stringify(`${cp.ruleId}: ${cp.message}`)}`);
    rules.push('}');
  }

  return `${rules.join('\n')}\n`;
}

function generateA4ComplianceReportHtml(store) {
  const posture = computeWorkspacePosture(store);
  const auditVerify = store.verifyAuditChain();
  const wsName = escapeHtml(store.state.workspace.name);

  const envRows = store.state.environments
    .map(
      (e) => `<tr>
        <td><strong>${escapeHtml(e.slug)}</strong><br><small>${escapeHtml(e.name)}</small></td>
        <td>${escapeHtml(e.cloudProvider.toUpperCase())} / ${escapeHtml(e.region)}</td>
        <td>${escapeHtml(e.tier)}</td>
        <td>${e.changeFreezeActive ? 'FROZEN' : 'OPEN'}</td>
        <td>${escapeHtml(e.lastDriftStatus || 'unknown')}</td>
        <td>${escapeHtml((e.complianceFrameworks || []).join(', '))}</td>
      </tr>`
    )
    .join('\n');

  const planRows = store.state.plans
    .slice(-15)
    .reverse()
    .map(
      (p) => `<tr>
        <td>${escapeHtml(p.id)}</td>
        <td>${escapeHtml(p.envSlug)}</td>
        <td>${escapeHtml(p.status)}</td>
        <td>${escapeHtml(String(p.analysis.riskScore))} (${escapeHtml(p.analysis.grade)})</td>
        <td>${escapeHtml(String(p.analysis.severityCounts.critical))} crit / ${escapeHtml(String(p.analysis.severityCounts.high))} high</td>
        <td>${escapeHtml(p.approvalCertificateId || '—')}</td>
      </tr>`
    )
    .join('\n');

  const driftRows = store.state.drifts
    .slice(-15)
    .reverse()
    .map(
      (d) => `<tr>
        <td>${escapeHtml(d.id)}</td>
        <td>${escapeHtml(d.envSlug)}</td>
        <td>${escapeHtml(d.status)}</td>
        <td>${escapeHtml(String(d.driftScore))}</td>
        <td>${escapeHtml(String(d.counts.modifiedOutOfBand))} mod / ${escapeHtml(String(d.counts.unmanagedShadow))} shadow / ${escapeHtml(String(d.counts.missingInLive))} missing</td>
        <td>${escapeHtml(d.certificateId || '—')}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>DriftForge SOC2 CC8.1 &amp; CIS Infrastructure Change Evidence Pack — ${wsName}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="report-body">
  <main class="report-sheet">
    <header class="report-header">
      <div>
        <h1>Infrastructure Change &amp; Drift Compliance Pack</h1>
        <p class="muted">${wsName} — SOC2 CC6.6 / CC8.1 &amp; CIS Benchmarks</p>
      </div>
      <div class="report-meta">
        <div><strong>Posture Score:</strong> ${escapeHtml(String(posture.postureScore))}/100 (Grade ${escapeHtml(posture.grade)})</div>
        <div><strong>Audit Chain:</strong> ${auditVerify.valid ? 'VERIFIED' : 'TAMPERED'} (${escapeHtml(String(auditVerify.total))} entries)</div>
        <div><strong>Generated:</strong> ${escapeHtml(new Date().toISOString())}</div>
      </div>
    </header>

    <section class="report-section">
      <h2>1. Managed Cloud Environments</h2>
      <table>
        <thead><tr><th>Environment</th><th>Cloud / Region</th><th>Tier</th><th>Change Freeze</th><th>Drift Status</th><th>Frameworks</th></tr></thead>
        <tbody>${envRows || '<tr><td colspan="6">No environments registered</td></tr>'}</tbody>
      </table>
    </section>

    <section class="report-section">
      <h2>2. IaC Plan Pre-Apply Gate Decisions &amp; Ed25519 Attestations</h2>
      <table>
        <thead><tr><th>Plan ID</th><th>Environment</th><th>Status</th><th>Risk</th><th>Policy Findings</th><th>DFPA1 Cert</th></tr></thead>
        <tbody>${planRows || '<tr><td colspan="6">No IaC plans analyzed</td></tr>'}</tbody>
      </table>
    </section>

    <section class="report-section">
      <h2>3. Cloud Configuration Drift Radar &amp; Reconciliation Ledger</h2>
      <table>
        <thead><tr><th>Drift ID</th><th>Environment</th><th>Status</th><th>Drift Score</th><th>Discrepancy Breakdown</th><th>DFDR1 Cert</th></tr></thead>
        <tbody>${driftRows || '<tr><td colspan="6">No drift scans recorded</td></tr>'}</tbody>
      </table>
    </section>

    <footer class="report-footer">
      <div>SHA-256 Audit Chain Head: <code>${escapeHtml(auditVerify.headHash)}</code></div>
      <div>Active Ed25519 Key ID: <code>${escapeHtml(store.state.signingKeys.activeKid)}</code> — Offline JWKS at <code>/.well-known/driftforge-keys.json</code></div>
    </footer>
  </main>
</body>
</html>`;
}

function generatePrometheusMetrics(store) {
  const posture = computeWorkspacePosture(store);
  const audit = store.verifyAuditChain();
  const lines = [
    '# HELP driftforge_posture_score Workspace infrastructure governance posture score (0-100)',
    '# TYPE driftforge_posture_score gauge',
    `driftforge_posture_score ${posture.postureScore}`,
    '# HELP driftforge_environments_total Total registered cloud environments',
    '# TYPE driftforge_environments_total gauge',
    `driftforge_environments_total ${posture.environmentsTotal}`,
    '# HELP driftforge_environments_frozen Total environments currently under change freeze',
    '# TYPE driftforge_environments_frozen gauge',
    `driftforge_environments_frozen ${posture.frozenEnvironmentsCount}`,
    '# HELP driftforge_plans_total Total IaC plans analyzed',
    '# TYPE driftforge_plans_total counter',
    `driftforge_plans_total ${posture.plansTotal}`,
    '# HELP driftforge_plans_blocked Total IaC plans currently blocked by pre-apply gate',
    '# TYPE driftforge_plans_blocked gauge',
    `driftforge_plans_blocked ${posture.blockedPlansCount}`,
    '# HELP driftforge_drifts_open Total unresolved cloud config drift events',
    '# TYPE driftforge_drifts_open gauge',
    `driftforge_drifts_open ${posture.openDriftsCount}`,
    '# HELP driftforge_drifts_critical_open Total unresolved critical cloud config drift events',
    '# TYPE driftforge_drifts_critical_open gauge',
    `driftforge_drifts_critical_open ${posture.criticalOpenDriftsCount}`,
    '# HELP driftforge_waivers_pending Total dual-control plan waivers pending approval',
    '# TYPE driftforge_waivers_pending gauge',
    `driftforge_waivers_pending ${posture.pendingWaiversCount}`,
    '# HELP driftforge_certificates_issued_total Total Ed25519 certificates issued',
    '# TYPE driftforge_certificates_issued_total counter',
    `driftforge_certificates_issued_total ${posture.certificatesIssued}`,
    '# HELP driftforge_audit_chain_valid Whether SHA-256 hash-chained audit ledger is intact (1=valid, 0=tampered)',
    '# TYPE driftforge_audit_chain_valid gauge',
    `driftforge_audit_chain_valid ${audit.valid ? 1 : 0}`
  ];
  return `${lines.join('\n')}\n`;
}

function generateForensicBundle(store) {
  const posture = computeWorkspacePosture(store);
  const auditVerification = store.verifyAuditChain();
  return {
    bundleType: 'driftforge_forensic_compliance_bundle',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    workspace: {
      id: store.state.workspace.id,
      name: store.state.workspace.name,
      createdAt: store.state.workspace.createdAt
    },
    posture,
    jwks: buildJwks(store.state.signingKeys.keys),
    environments: store.state.environments,
    customPolicies: store.state.customPolicies,
    plans: store.state.plans,
    waivers: store.state.waivers,
    drifts: store.state.drifts,
    certificates: store.state.certificates,
    auditVerification,
    auditLog: store.state.auditLog
  };
}

module.exports = {
  exportPlansCsv,
  exportDriftsCsv,
  exportWaiversCsv,
  exportAuditCsv,
  generateOpaRegoStarter,
  generateA4ComplianceReportHtml,
  generatePrometheusMetrics,
  generateForensicBundle
};
