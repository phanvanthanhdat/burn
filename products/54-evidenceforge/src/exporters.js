'use strict';

const { escapeHtml, csvSafeCell } = require('./security');
const { buildComplianceRadar, analyzeAuditWindowCoverage } = require('./radar-engine');

const UTF8_BOM = '\uFEFF';

function exportControlsCsv(store) {
  const radar = buildComplianceRadar(store);
  const headers = [
    'ControlCode',
    'Title',
    'Domain',
    'Severity',
    'EvidenceType',
    'Frameworks',
    'EffectiveStatus',
    'Freshness',
    'FrequencyDays',
    'OwnerEmail',
    'LastTestedAt',
    'NextDueAt',
    'RuleVersionSha256',
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const ctrl of store.state.controls) {
    const fwMatch = radar.frameworks
      .flatMap((f) => f.controls)
      .find((c) => c.controlId === ctrl.id);
    const frameworks = (ctrl.frameworkMappings || []).map((m) => `${m.framework}:${m.criterion}`).join(' | ');
    rows.push(
      [
        ctrl.controlCode,
        ctrl.title,
        ctrl.domain,
        ctrl.severity,
        ctrl.evidenceType,
        frameworks,
        fwMatch ? fwMatch.effectiveStatus : ctrl.status,
        fwMatch ? fwMatch.freshness : 'unknown',
        ctrl.frequencyDays,
        ctrl.ownerEmail,
        ctrl.lastTestedAt || '',
        ctrl.nextDueAt || '',
        ctrl.ruleVersionSha256,
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

function exportTestRunsCsv(store) {
  const headers = [
    'RunId',
    'ControlCode',
    'Status',
    'PassedAssertions',
    'TotalAssertions',
    'FailingEntities',
    'CollectorSource',
    'SnapshotSha256',
    'CertificateId',
    'ExecutedBy',
    'EvaluatedAt',
    'ValidUntil',
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const r of store.state.testRuns) {
    rows.push(
      [
        r.id,
        r.controlCode,
        r.status,
        r.passedAssertions,
        r.totalAssertions,
        (r.failingEntities || []).join('; '),
        r.collectorSource,
        r.snapshotSha256,
        r.certificateId || '',
        r.executedBy,
        r.evaluatedAt,
        r.validUntil || '',
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

function exportPbcCsv(store) {
  const headers = [
    'PbcCode',
    'Title',
    'Framework',
    'ControlCode',
    'Priority',
    'Status',
    'AssigneeEmail',
    'RequestedBy',
    'DueAt',
    'EvidenceBundleSha256',
    'ReviewedBy',
    'CertificateId',
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const p of store.state.pbcRequests) {
    rows.push(
      [
        p.pbcCode,
        p.title,
        p.framework,
        p.controlCode || '',
        p.priority,
        p.status,
        p.assigneeEmail,
        p.requestedBy,
        p.dueAt,
        p.evidenceBundleSha256 || '',
        p.reviewedBy || '',
        p.certificateId || '',
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

function exportAuditLogCsv(store) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'Details', 'PrevHash', 'Hash'];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const entry of store.state.auditLog) {
    rows.push(
      [
        entry.seq,
        entry.timestamp,
        entry.action,
        entry.actor,
        JSON.stringify(entry.details || {}),
        entry.prevHash,
        entry.hash,
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

function exportAuditPackHtml(store, { framework = 'SOC2', windowId = null } = {}) {
  const fw = String(framework || 'SOC2').toUpperCase();
  const radar = buildComplianceRadar(store);
  const fwScore = radar.frameworks.find((f) => f.framework === fw) || radar.frameworks[0];
  const chain = store.verifyAuditChain();
  const win = windowId
    ? store.state.auditWindows.find((w) => w.id === windowId)
    : store.state.auditWindows.find((w) => w.framework === fw) || store.state.auditWindows[0];
  const winAnalysis = win ? analyzeAuditWindowCoverage(store, win.id) : null;
  const pbcs = store.state.pbcRequests.filter((p) => p.framework === fw);

  const controlRows = (fwScore ? fwScore.controls : [])
    .map(
      (c) => `
      <tr>
        <td><strong>${escapeHtml(c.controlCode)}</strong></td>
        <td>${escapeHtml(c.title)}</td>
        <td>${escapeHtml(c.severity.toUpperCase())}</td>
        <td>${escapeHtml(c.effectiveStatus.toUpperCase())}</td>
        <td>${escapeHtml(c.freshness)}</td>
        <td>${escapeHtml(c.ownerEmail)}</td>
        <td>${escapeHtml(c.lastTestedAt || 'Never')}</td>
      </tr>`
    )
    .join('');

  const pbcRows = pbcs
    .map(
      (p) => `
      <tr>
        <td><strong>${escapeHtml(p.pbcCode)}</strong></td>
        <td>${escapeHtml(p.title)}</td>
        <td>${escapeHtml(p.controlCode || '-')}</td>
        <td>${escapeHtml(p.status.toUpperCase())}</td>
        <td>${escapeHtml(p.reviewedBy || '-')}</td>
        <td><code>${escapeHtml((p.evidenceBundleSha256 || '-').slice(0, 16))}</code></td>
        <td><code>${escapeHtml(p.certificateId || '-')}</code></td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>EvidenceForge Compliance Audit Evidence Pack — ${escapeHtml(fw)}</title>
  <style>
    @page { size: A4; margin: 16mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.5; margin: 0; padding: 24px; background: #fff; }
    h1, h2, h3 { margin: 0 0 8px; color: #0f172a; }
    .header { border-bottom: 3px solid #1d4ed8; padding-bottom: 14px; margin-bottom: 20px; }
    .meta { color: #475569; font-size: 13px; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0 24px; }
    .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
    .card .label { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 600; }
    .card .val { font-size: 22px; font-weight: 700; color: #0f172a; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 12px; }
    th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; }
    th { background: #e2e8f0; font-weight: 600; }
    code { font-family: Consolas, monospace; font-size: 11px; background: #f1f5f9; padding: 2px 4px; border-radius: 3px; }
    .footer { border-top: 1px solid #cbd5e1; padding-top: 10px; font-size: 11px; color: #64748b; }
  </style>
</head>
<body>
  <div class="header">
    <h1>${escapeHtml(store.state.workspace.organizationName)} — ${escapeHtml(fw)} Compliance Evidence Pack</h1>
    <div class="meta">
      Workspace: <strong>${escapeHtml(store.state.workspace.name)}</strong> ·
      Generated: ${escapeHtml(new Date().toISOString())} ·
      Audit Chain Integrity: <strong>${chain.valid ? 'VERIFIED' : 'BROKEN'}</strong> (${chain.total} entries) ·
      Active Ed25519 Key: <code>${escapeHtml(store.state.signingKeys.activeKid)}</code>
    </div>
  </div>

  <div class="grid">
    <div class="card"><div class="label">${escapeHtml(fw)} Readiness</div><div class="val">${escapeHtml(fwScore ? fwScore.readinessScore : 0)}%</div></div>
    <div class="card"><div class="label">Passing / Total</div><div class="val">${escapeHtml(fwScore ? fwScore.counts.passing : 0)} / ${escapeHtml(fwScore ? fwScore.counts.total : 0)}</div></div>
    <div class="card"><div class="label">Window Coverage</div><div class="val">${escapeHtml(winAnalysis ? winAnalysis.avgSamplingCoveragePct : 100)}%</div></div>
    <div class="card"><div class="label">PBC Accepted</div><div class="val">${escapeHtml(fwScore ? fwScore.pbcSummary.accepted : 0)} / ${escapeHtml(fwScore ? fwScore.pbcSummary.total : 0)}</div></div>
  </div>

  ${
    win
      ? `<h2>Observation Window: ${escapeHtml(win.name)}</h2>
         <p class="meta">Auditor Firm: ${escapeHtml(win.auditorFirm)} (${escapeHtml(win.leadAuditorEmail)}) · Period: ${escapeHtml(win.periodStart)} to ${escapeHtml(win.periodEnd)} · Type: ${escapeHtml(win.windowType)}</p>`
      : ''
  }

  <h2>Control Testing &amp; Freshness Matrix (${escapeHtml(fw)})</h2>
  <table>
    <thead>
      <tr><th>Code</th><th>Control</th><th>Severity</th><th>Status</th><th>Freshness</th><th>Owner</th><th>Last Tested</th></tr>
    </thead>
    <tbody>${controlRows || '<tr><td colspan="7">No controls mapped</td></tr>'}</tbody>
  </table>

  <h2>Auditor PBC Request Ledger (${escapeHtml(fw)})</h2>
  <table>
    <thead>
      <tr><th>PBC</th><th>Request</th><th>Control</th><th>Status</th><th>Reviewer</th><th>Bundle SHA-256</th><th>Ed25519 Cert</th></tr>
    </thead>
    <tbody>${pbcRows || '<tr><td colspan="7">No PBC requests</td></tr>'}</tbody>
  </table>

  <div class="footer">
    Cryptographic Verification: All <code>EFCT1</code>, <code>EFPB1</code>, <code>EFAR1</code>, <code>EFEX1</code>, and <code>EFPS1</code> certificates are signed with Ed25519 and verifiable offline via <code>/.well-known/jwks.json</code>. Audit chain head hash: <code>${escapeHtml(chain.headHash)}</code>.
  </div>
</body>
</html>`;
}

function exportPrometheusMetrics(store) {
  const radar = buildComplianceRadar(store);
  const lines = [
    '# HELP evidenceforge_overall_readiness_score Overall workspace continuous compliance readiness percentage (0-100)',
    '# TYPE evidenceforge_overall_readiness_score gauge',
    `evidenceforge_overall_readiness_score ${radar.overallReadinessScore}`,
    '# HELP evidenceforge_controls_total Total active compliance controls by effective status',
    '# TYPE evidenceforge_controls_total gauge',
    `evidenceforge_controls_total{status="passing"} ${radar.passingControls}`,
    `evidenceforge_controls_total{status="waived"} ${radar.waivedControls}`,
    `evidenceforge_controls_total{status="failing"} ${radar.failingControlsCount}`,
    `evidenceforge_controls_total{status="stale"} ${radar.staleControlsCount}`,
    `evidenceforge_controls_total{status="untested"} ${radar.untestedControlsCount}`,
    '# HELP evidenceforge_framework_readiness_score Readiness percentage per compliance framework',
    '# TYPE evidenceforge_framework_readiness_score gauge',
  ];
  for (const fw of radar.frameworks) {
    lines.push(`evidenceforge_framework_readiness_score{framework="${fw.framework}"} ${fw.readinessScore}`);
  }
  lines.push(
    '# HELP evidenceforge_pbc_overdue_total Open overdue auditor PBC requests',
    '# TYPE evidenceforge_pbc_overdue_total gauge',
    `evidenceforge_pbc_overdue_total ${radar.overduePbcCount}`,
    '# HELP evidenceforge_certificates_issued_total Total Ed25519 compliance certificates issued',
    '# TYPE evidenceforge_certificates_issued_total counter',
    `evidenceforge_certificates_issued_total ${store.state.certificates.length}`,
    '# HELP evidenceforge_audit_log_entries_total Total hash-chained audit ledger entries',
    '# TYPE evidenceforge_audit_log_entries_total counter',
    `evidenceforge_audit_log_entries_total ${store.state.auditLog.length}`
  );
  return `${lines.join('\n')}\n`;
}

module.exports = {
  exportControlsCsv,
  exportTestRunsCsv,
  exportPbcCsv,
  exportAuditLogCsv,
  exportAuditPackHtml,
  exportPrometheusMetrics,
};
