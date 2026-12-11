'use strict';

const { csvSafeCell, escapeHtml } = require('./security');
const { enrichIdentity } = require('./nhi-engine');
const { computeWorkspacePosture } = require('./gate-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function buildBomCsvBuffer(headers, rows) {
  const lines = [headers.map((h) => csvSafeCell(h)).join(',')];
  for (const row of rows) {
    lines.push(row.map((cell) => csvSafeCell(cell)).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportIdentitiesCsvBuffer(store, opts = {}) {
  const maskInternal = Boolean(opts.maskInternal);
  const list = store.state.identities.map((i) => enrichIdentity(store, i, { maskInternal }));
  const headers = [
    'ID',
    'Name',
    'Type',
    'Provider',
    'Environment',
    'Team',
    'Owner',
    'OwnerStatus',
    'Status',
    'PrefixHint',
    'EntropyBits',
    'RotationSLADays',
    'DaysUntilDue',
    'RiskScore',
    'RiskTier',
    'BlastRadiusScore',
    'Orphaned',
    'Overdue',
    'Dormant',
    'ActiveWaiver',
    'DependentServices',
    'LastRotatedAt',
  ];
  const rows = list.map((nhi) => [
    nhi.id,
    nhi.name,
    nhi.type,
    nhi.provider,
    nhi.environment,
    nhi.team,
    nhi.ownerName,
    nhi.ownerStatus,
    nhi.status,
    nhi.prefixHint,
    nhi.entropyBits,
    nhi.rotationSlaDays,
    nhi.daysUntilRotationDue ?? '',
    nhi.riskScore,
    nhi.riskTier,
    nhi.blastRadiusScore,
    nhi.isOrphaned ? 'YES' : 'NO',
    nhi.isOverdue ? 'YES' : 'NO',
    nhi.isDormant ? 'YES' : 'NO',
    nhi.hasActiveWaiver ? 'YES' : 'NO',
    (nhi.dependentServices || []).join('; '),
    nhi.lastRotatedAt,
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportAuditCsvBuffer(store) {
  const headers = ['Seq', 'ID', 'Timestamp', 'Action', 'Actor', 'Details', 'PrevHash', 'Hash'];
  const rows = store.state.auditLog.map((e) => [
    e.seq,
    e.id,
    e.timestamp,
    e.action,
    e.actor,
    JSON.stringify(e.details || {}),
    e.prevHash,
    e.hash,
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportGovernanceHtmlReport(store, { mode = 'executive', partnerOrg = null } = {}) {
  const isPartnerMode = mode === 'partner';
  const posture = computeWorkspacePosture(store);
  const auditCheck = store.verifyAuditChain();
  const identities = store.state.identities
    .filter((i) => (!partnerOrg ? true : i.partnerOrg === partnerOrg))
    .map((i) => enrichIdentity(store, i, { maskInternal: isPartnerMode }));

  const identityRows = identities
    .map(
      (i) => `
      <tr>
        <td><strong>${escapeHtml(i.name)}</strong><br><small>${escapeHtml(i.provider)} / ${escapeHtml(i.type)}</small></td>
        <td>${escapeHtml(i.environment)}</td>
        <td>${escapeHtml(i.status)}</td>
        <td>${escapeHtml(i.prefixHint)}</td>
        <td>${escapeHtml(String(i.entropyBits))} bits</td>
        <td>${escapeHtml(i.ownerName)} (${escapeHtml(i.ownerStatus)})</td>
        <td>${escapeHtml(String(i.riskScore))} (${escapeHtml(i.riskTier)})</td>
        <td>${escapeHtml(i.lastRotatedAt ? i.lastRotatedAt.slice(0, 10) : '-')}</td>
      </tr>`
    )
    .join('');

  const frameworkRows = posture.frameworks
    .map(
      (fw) => `
      <tr>
        <td><strong>${escapeHtml(fw.code)}</strong></td>
        <td>${escapeHtml(fw.name)}</td>
        <td>${escapeHtml(fw.status)}</td>
        <td>${escapeHtml(fw.detail)}</td>
      </tr>`
    )
    .join('');

  const certRows = store.state.certificates
    .slice(0, 20)
    .map(
      (c) => `
      <tr>
        <td>${escapeHtml(c.certId)}</td>
        <td>${escapeHtml(c.type)}</td>
        <td>${escapeHtml(c.kid)}</td>
        <td>${escapeHtml(c.issuedAt)}</td>
        <td><code>${escapeHtml(String(c.payloadSha256 || '').slice(0, 20))}...</code></td>
      </tr>`
    )
    .join('');

  const title = isPartnerMode
    ? `KeyForge Partner Credential Rotation & Hygiene Statement — ${partnerOrg || 'External Partner'}`
    : `KeyForge Enterprise NHI & Secret Lifecycle Governance Pack — ${store.state.workspace.organizationName}`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${escapeHtml(title)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-report">
  <main class="report-sheet">
    <header class="report-header">
      <h1>${escapeHtml(title)}</h1>
      <p>Generated: ${escapeHtml(posture.evaluatedAt)} | Workspace: ${escapeHtml(store.state.workspace.name)} | Mode: ${escapeHtml(mode.toUpperCase())}</p>
    </header>
    <section class="report-kpis">
      <div class="kpi-box"><span>Posture Score</span><strong>${escapeHtml(String(posture.postureScore))}/100 (${escapeHtml(posture.grade)})</strong></div>
      <div class="kpi-box"><span>Active NHIs</span><strong>${escapeHtml(String(posture.totals.activeIdentities))}</strong></div>
      <div class="kpi-box"><span>Orphaned NHIs</span><strong>${escapeHtml(String(posture.totals.orphanedCount))}</strong></div>
      <div class="kpi-box"><span>Unwaived Overdue</span><strong>${escapeHtml(String(posture.totals.overdueUnwaivedCount))}</strong></div>
      <div class="kpi-box"><span>Audit Chain</span><strong>${auditCheck.valid ? 'VERIFIED' : 'TAMPERED'} (${escapeHtml(String(auditCheck.total))})</strong></div>
    </section>
    <section>
      <h2>Compliance Framework Readiness (SOC2 CC6.1 / PCI-DSS 4.0 / ISO 27001 A.8.5)</h2>
      <table>
        <thead><tr><th>Code</th><th>Control</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody>${frameworkRows}</tbody>
      </table>
    </section>
    <section>
      <h2>Non-Human Identity (NHI) Inventory (${escapeHtml(String(identities.length))})</h2>
      <table>
        <thead><tr><th>Identity</th><th>Env</th><th>Status</th><th>Hint</th><th>Entropy</th><th>Owner</th><th>Risk</th><th>Last Rotated</th></tr></thead>
        <tbody>${identityRows}</tbody>
      </table>
    </section>
    ${
      isPartnerMode
        ? ''
        : `<section>
      <h2>Signed Ed25519 Attestation Certificates (Recent 20)</h2>
      <table>
        <thead><tr><th>Cert ID</th><th>Type</th><th>Key ID</th><th>Issued At</th><th>Payload SHA-256</th></tr></thead>
        <tbody>${certRows}</tbody>
      </table>
    </section>`
    }
  </main>
</body>
</html>`;
}

function buildPrometheusMetrics(store) {
  const posture = computeWorkspacePosture(store);
  const lines = [
    '# HELP keyforge_posture_score Workspace NHI governance posture score (0-100)',
    '# TYPE keyforge_posture_score gauge',
    `keyforge_posture_score ${posture.postureScore}`,
    '# HELP keyforge_identities_total Total non-human identities by state',
    '# TYPE keyforge_identities_total gauge',
    `keyforge_identities_total{state="active"} ${posture.totals.activeIdentities}`,
    `keyforge_identities_total{state="revoked"} ${posture.totals.revokedIdentities}`,
    `keyforge_identities_total{state="rotating"} ${posture.totals.rotatingIdentities}`,
    '# HELP keyforge_risk_identities_total Active NHIs by risk tier',
    '# TYPE keyforge_risk_identities_total gauge',
    `keyforge_risk_identities_total{tier="critical"} ${posture.riskDistribution.critical}`,
    `keyforge_risk_identities_total{tier="high"} ${posture.riskDistribution.high}`,
    `keyforge_risk_identities_total{tier="medium"} ${posture.riskDistribution.medium}`,
    `keyforge_risk_identities_total{tier="low"} ${posture.riskDistribution.low}`,
    '# HELP keyforge_orphaned_identities Active NHIs with offboarded/missing owners',
    '# TYPE keyforge_orphaned_identities gauge',
    `keyforge_orphaned_identities ${posture.totals.orphanedCount}`,
    '# HELP keyforge_overdue_unwaived_identities Active NHIs overdue for rotation without waiver',
    '# TYPE keyforge_overdue_unwaived_identities gauge',
    `keyforge_overdue_unwaived_identities ${posture.totals.overdueUnwaivedCount}`,
    '# HELP keyforge_open_findings Total open security findings',
    '# TYPE keyforge_open_findings gauge',
    `keyforge_open_findings ${posture.totals.openFindings}`,
    '# HELP keyforge_certificates_issued_total Total signed Ed25519 certificates issued',
    '# TYPE keyforge_certificates_issued_total counter',
    `keyforge_certificates_issued_total ${posture.totals.totalCertificates}`,
    '# HELP keyforge_audit_entries_total Total SHA-256 hash-chained audit entries',
    '# TYPE keyforge_audit_entries_total counter',
    `keyforge_audit_entries_total ${store.state.auditLog.length}`,
    '# HELP keyforge_global_kill_switch_active Whether global panic kill-switch is engaged (1/0)',
    '# TYPE keyforge_global_kill_switch_active gauge',
    `keyforge_global_kill_switch_active ${posture.globalKillSwitchActive ? 1 : 0}`,
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(store) {
  return {
    exportedAt: new Date().toISOString(),
    product: 'KeyForge',
    version: '1.0.0',
    workspace: {
      id: store.state.workspace.id,
      slug: store.state.workspace.slug,
      name: store.state.workspace.name,
      organizationName: store.state.workspace.organizationName,
      complianceFrameworks: store.state.workspace.complianceFrameworks,
      globalKillSwitchActive: store.state.workspace.globalKillSwitchActive,
    },
    jwks: store.getJwks(),
    posture: computeWorkspacePosture(store),
    auditChainVerification: store.verifyAuditChain(),
    owners: store.state.owners,
    identities: store.state.identities.map((i) => enrichIdentity(store, i)),
    rotations: store.state.rotations,
    waivers: store.state.waivers,
    findings: store.state.findings,
    certificates: store.state.certificates,
    gateEvaluations: store.state.gateEvaluations.slice(0, 50),
    auditLog: store.state.auditLog,
  };
}

module.exports = {
  exportIdentitiesCsvBuffer,
  exportAuditCsvBuffer,
  exportGovernanceHtmlReport,
  buildPrometheusMetrics,
  buildForensicBundle,
};
