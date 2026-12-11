'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { evaluateOrganizationReadiness } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function buildCsv(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return `${UTF8_BOM}${lines.join('\r\n')}\r\n`;
}

function exportServicesCsv(state) {
  const readiness = evaluateOrganizationReadiness(state);
  const byId = new Map(readiness.services.map((s) => [s.serviceId, s]));
  const headers = [
    'Service ID',
    'Code',
    'Name',
    'Tier',
    'Owner Email',
    'Primary Region',
    'Failover Region',
    'Target RTO (min)',
    'Target RPO (min)',
    'Drill Cadence (days)',
    'Restore Cadence (days)',
    'Downtime Cost ($/hr)',
    'Readiness Score',
    'Compliance Status',
    'Blockers'
  ];
  const rows = (state.services || []).map((svc) => {
    const ev = byId.get(svc.id);
    return [
      svc.id,
      svc.code,
      svc.name,
      svc.tier,
      svc.ownerEmail,
      svc.primaryRegion,
      svc.failoverRegion,
      svc.targetRtoMinutes,
      svc.targetRpoMinutes,
      svc.drillCadenceDays,
      svc.restoreCadenceDays,
      (Number(svc.downtimeCostPerHourCents || 0) / 100).toFixed(2),
      ev ? ev.score : 0,
      ev ? ev.status : 'UNKNOWN',
      ev ? ev.blockers.join('; ') : ''
    ];
  });
  return buildCsv(headers, rows);
}

function exportDrillsCsv(state) {
  const headers = [
    'Drill ID',
    'Title',
    'Service Name',
    'Tier',
    'Scenario',
    'Mode',
    'Status',
    'Target RTO (min)',
    'Actual RTO (min)',
    'Target RPO (min)',
    'Actual RPO (min)',
    'SLA Passed',
    'Projected Downtime Loss ($)',
    'Facilitator',
    'Independent Approver',
    'Certificate ID',
    'Completed At'
  ];
  const rows = (state.drills || []).map((d) => [
    d.id,
    d.title,
    d.serviceName,
    d.serviceTier,
    d.scenario,
    d.mode,
    d.status,
    d.targetRtoMinutes,
    d.slaMetrics ? d.slaMetrics.actualRtoMinutes : '',
    d.targetRpoMinutes,
    d.slaMetrics ? d.slaMetrics.actualRpoMinutes : '',
    d.slaMetrics ? (d.slaMetrics.slaPassed ? 'PASS' : 'BREACH') : 'PENDING',
    d.slaMetrics ? (Number(d.slaMetrics.projectedDowntimeLossCents || 0) / 100).toFixed(2) : '0.00',
    d.facilitatorEmail,
    d.approverEmail || '',
    d.certificateId || '',
    d.completedAt || ''
  ]);
  return buildCsv(headers, rows);
}

function exportRestoresCsv(state) {
  const headers = [
    'Restore ID',
    'Service Name',
    'Restore Type',
    'Environment',
    'Snapshot ID',
    'Restore Duration (sec)',
    'Actual RTO (min)',
    'Target RTO (min)',
    'Actual RPO (min)',
    'Target RPO (min)',
    'Checksum Matched',
    'Integrity Passed',
    'Status',
    'Operator',
    'Verifier',
    'Vault Item ID',
    'Certificate ID',
    'Tested At'
  ];
  const rows = (state.restores || []).map((r) => [
    r.id,
    r.serviceName,
    r.restoreType,
    r.targetEnvironment,
    r.backupSnapshotId,
    r.restoreDurationSeconds,
    r.actualRtoMinutes,
    r.targetRtoMinutes,
    r.actualRpoMinutes,
    r.targetRpoMinutes,
    r.checksumMatched ? 'YES' : 'NO',
    r.integrityPassed ? 'YES' : 'NO',
    r.status,
    r.operatorEmail,
    r.verifierEmail || '',
    r.vaultItemId || '',
    r.certificateId || '',
    r.testedAt
  ]);
  return buildCsv(headers, rows);
}

function exportActionsCsv(state) {
  const headers = [
    'Action ID',
    'Drill ID',
    'Service ID',
    'Title',
    'Severity',
    'Status',
    'Owner Email',
    'Due At',
    'Resolved By',
    'Verified By',
    'Resolution Notes'
  ];
  const rows = (state.actionItems || []).map((a) => [
    a.id,
    a.drillId || '',
    a.serviceId || '',
    a.title,
    a.severity,
    a.status,
    a.ownerEmail,
    a.dueAt,
    a.resolvedBy || '',
    a.verifiedBy || '',
    a.resolutionNotes || ''
  ]);
  return buildCsv(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'ID', 'Timestamp', 'Action', 'Actor', 'Target Type', 'Target ID', 'Hash', 'Prev Hash'];
  const rows = (state.auditLog || []).map((e) => [
    e.seq,
    e.id,
    e.ts,
    e.action,
    e.actor,
    e.targetType,
    e.targetId,
    e.hash,
    e.prevHash
  ]);
  return buildCsv(headers, rows);
}

function exportEvidencePackHtml(state) {
  const readiness = evaluateOrganizationReadiness(state);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const serviceRows = readiness.services.map((s) => `
    <tr>
      <td><strong>${escapeHtml(s.serviceName)}</strong><br><small>${escapeHtml(s.code)}</small></td>
      <td>${escapeHtml(s.tier)}</td>
      <td>${escapeHtml(s.targetRtoMinutes)}m / ${escapeHtml(s.targetRpoMinutes)}m</td>
      <td>${escapeHtml(s.latestDrillStatus)}${s.drillAgeDays !== null ? ` (${escapeHtml(s.drillAgeDays)}d ago)` : ''}</td>
      <td>${escapeHtml(s.latestRestoreStatus)}${s.restoreAgeDays !== null ? ` (${escapeHtml(s.restoreAgeDays)}d ago)` : ''}</td>
      <td><strong>${escapeHtml(s.score)}/100</strong></td>
      <td>${escapeHtml(s.status)}</td>
    </tr>
  `).join('');

  const drillRows = (state.drills || []).slice(0, 20).map((d) => `
    <tr>
      <td>${escapeHtml(d.id)}</td>
      <td>${escapeHtml(d.title)}</td>
      <td>${escapeHtml(d.serviceName)}</td>
      <td>${escapeHtml(d.scenario)}</td>
      <td>${escapeHtml(d.status)}</td>
      <td>${d.slaMetrics ? `${escapeHtml(d.slaMetrics.actualRtoMinutes)}m / ${escapeHtml(d.targetRtoMinutes)}m` : 'N/A'}</td>
      <td>${d.slaMetrics ? `${escapeHtml(d.slaMetrics.actualRpoMinutes)}m / ${escapeHtml(d.targetRpoMinutes)}m` : 'N/A'}</td>
      <td>${escapeHtml(d.facilitatorEmail)} / ${escapeHtml(d.approverEmail || 'Pending')}</td>
      <td><code>${escapeHtml(d.certificateId || 'Unsigned')}</code></td>
    </tr>
  `).join('');

  const restoreRows = (state.restores || []).slice(0, 20).map((r) => `
    <tr>
      <td>${escapeHtml(r.id)}</td>
      <td>${escapeHtml(r.serviceName)}</td>
      <td>${escapeHtml(r.restoreType)}</td>
      <td><code>${escapeHtml(r.backupSnapshotId)}</code></td>
      <td>${escapeHtml(r.actualRtoMinutes)}m / ${escapeHtml(r.targetRtoMinutes)}m</td>
      <td>${r.checksumMatched ? 'MATCH' : 'MISMATCH'}</td>
      <td>${escapeHtml(r.status)}</td>
      <td><code>${escapeHtml(r.certificateId || 'Unsigned')}</code></td>
    </tr>
  `).join('');

  const frameworkRows = readiness.frameworks.map((f) => `
    <tr>
      <td><strong>${escapeHtml(f.code)}</strong></td>
      <td>${escapeHtml(f.name)}</td>
      <td>${escapeHtml(f.coveragePct)}%</td>
      <td>${f.passing ? 'PASS' : 'GAPS IDENTIFIED'}</td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>BCDR Audit Evidence Pack — ${escapeHtml(state.workspace.name)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.45; margin: 0; padding: 24px; background: #fff; }
  h1, h2 { margin: 0 0 10px; color: #0f172a; }
  h1 { font-size: 22px; border-bottom: 2px solid #0284c7; padding-bottom: 8px; }
  h2 { font-size: 15px; margin-top: 22px; color: #0369a1; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  .meta { display: flex; flex-wrap: wrap; gap: 16px; margin: 12px 0 18px; padding: 12px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; font-size: 13px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .kpi .label { font-size: 11px; text-transform: uppercase; color: #64748b; }
  .kpi .val { font-size: 20px; font-weight: 700; color: #0f172a; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
  .footer { margin-top: 28px; font-size: 11px; color: #64748b; border-top: 1px solid #cbd5e1; padding-top: 10px; }
</style>
</head>
<body>
  <h1>Business Continuity &amp; Disaster Recovery (BCDR) Audit Evidence Pack</h1>
  <div class="meta">
    <div><strong>Organization:</strong> ${escapeHtml(state.workspace.name)}</div>
    <div><strong>Frameworks:</strong> SOC 2 A1.2 / A1.3 &bull; ISO/IEC 27001:2022 A.5.30 &bull; EU DORA Art. 11 &amp; 24 &bull; HIPAA §164.308(a)(7)</div>
    <div><strong>Generated:</strong> ${escapeHtml(readiness.evaluatedAt)}</div>
    <div><strong>SHA-256 Audit Chain:</strong> ${auditCheck.valid ? 'VERIFIED INTACT' : 'TAMPER DETECTED'} (${escapeHtml(auditCheck.checked)} entries, Head <code>${escapeHtml(String(auditCheck.headHash || '').slice(0, 16))}</code>)</div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="label">BCDR Readiness Score</div><div class="val">${escapeHtml(readiness.readinessScore)}/100 (${escapeHtml(readiness.grade)})</div></div>
    <div class="kpi"><div class="label">Audit-Ready Services</div><div class="val">${escapeHtml(readiness.auditReadyServices)} / ${escapeHtml(readiness.totalServices)}</div></div>
    <div class="kpi"><div class="label">Certified Drill SLA Pass</div><div class="val">${escapeHtml(readiness.drillPassRate)}% (${escapeHtml(readiness.certifiedDrills)})</div></div>
    <div class="kpi"><div class="label">Verified Restore Pass</div><div class="val">${escapeHtml(readiness.restorePassRate)}% (${escapeHtml(readiness.verifiedRestores)})</div></div>
  </div>

  <h2>1. Regulatory Framework Alignment Matrix</h2>
  <table>
    <thead><tr><th>Control</th><th>Description</th><th>Coverage</th><th>Status</th></tr></thead>
    <tbody>${frameworkRows}</tbody>
  </table>

  <h2>2. Critical Services, Tiered RTO/RPO Targets &amp; Readiness</h2>
  <table>
    <thead><tr><th>Service</th><th>Tier</th><th>Target RTO / RPO</th><th>Latest Certified Drill</th><th>Latest Verified Restore</th><th>Score</th><th>Status</th></tr></thead>
    <tbody>${serviceRows}</tbody>
  </table>

  <h2>3. Tabletop &amp; Failover Drill Ledger (Ed25519 BCFD1 Certified)</h2>
  <table>
    <thead><tr><th>ID</th><th>Title</th><th>Service</th><th>Scenario</th><th>Status</th><th>RTO (Act/Tgt)</th><th>RPO (Act/Tgt)</th><th>Facilitator / Approver</th><th>Cert ID</th></tr></thead>
    <tbody>${drillRows}</tbody>
  </table>

  <h2>4. Backup Restore Verification Ledger (Ed25519 BCFR1 Certified)</h2>
  <table>
    <thead><tr><th>ID</th><th>Service</th><th>Type</th><th>Snapshot</th><th>RTO (Act/Tgt)</th><th>Checksum</th><th>Status</th><th>Cert ID</th></tr></thead>
    <tbody>${restoreRows}</tbody>
  </table>

  <div class="footer">
    Generated by BCPForge Self-Hosted BCDR Studio &bull; Verify all Ed25519 BCFD1 / BCFR1 / BCFS1 certificates offline via <code>/.well-known/jwks.json</code>.
  </div>
</body>
</html>`;
}

function exportCertificateHtml(state, cert) {
  const payload = cert.payload || {};
  const entries = Object.entries(payload).map(([k, v]) => `
    <tr>
      <th>${escapeHtml(k)}</th>
      <td><code>${escapeHtml(typeof v === 'object' ? JSON.stringify(v) : String(v))}</code></td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>BCPForge Cryptographic Certificate — ${escapeHtml(cert.id)}</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; padding: 28px; background: #fff; }
  .seal { border: 2px solid #0284c7; border-radius: 10px; padding: 24px; max-width: 780px; margin: 0 auto; }
  h1 { font-size: 20px; margin: 0 0 6px; color: #0369a1; }
  .sub { font-size: 13px; color: #475569; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin: 14px 0; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 10px; text-align: left; }
  th { width: 220px; background: #f8fafc; }
  .token { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; word-break: break-all; background: #f1f5f9; padding: 10px; border-radius: 6px; border: 1px solid #cbd5e1; }
</style>
</head>
<body>
  <div class="seal">
    <h1>BCPForge Ed25519 Cryptographic Attestation (${escapeHtml(cert.typ)})</h1>
    <div class="sub">Organization: <strong>${escapeHtml(state.workspace.name)}</strong> &bull; Certificate ID: <code>${escapeHtml(cert.id)}</code> &bull; Key ID: <code>${escapeHtml(cert.kid)}</code> &bull; Fingerprint: <code>${escapeHtml(cert.fingerprint)}</code></div>
    <table><tbody>${entries}</tbody></table>
    <h3>Signed Ed25519 Compact JWS Token</h3>
    <div class="token">${escapeHtml(cert.certificate)}</div>
  </div>
</body>
</html>`;
}

function exportForensicBundle(state) {
  const readiness = evaluateOrganizationReadiness(state);
  const auditVerification = verifyAuditChain(state.auditLog || []);
  return {
    bundleVersion: '1.0.0',
    product: 'BCPForge',
    exportedAt: new Date().toISOString(),
    workspace: state.workspace,
    jwks: {
      keys: (state.signingKeys || []).map((k) => ({
        kid: k.kid,
        alg: k.alg,
        kty: k.kty,
        crv: k.crv,
        x: k.x,
        use: k.use,
        createdAt: k.createdAt
      }))
    },
    readinessSummary: readiness,
    auditVerification,
    certificates: state.certificates || [],
    drillsCount: (state.drills || []).length,
    restoresCount: (state.restores || []).length,
    actionItemsCount: (state.actionItems || []).length,
    auditLog: state.auditLog || []
  };
}

function exportPrometheusMetrics(state) {
  const readiness = evaluateOrganizationReadiness(state);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const rtoBreaches = (state.drills || []).filter((d) => d.slaMetrics && d.slaMetrics.rtoBreached).length;
  const rpoBreaches = (state.drills || []).filter((d) => d.slaMetrics && d.slaMetrics.rpoBreached).length;
  const lines = [
    '# HELP bcpforge_readiness_score Organization weighted BCDR readiness score (0-100)',
    '# TYPE bcpforge_readiness_score gauge',
    `bcpforge_readiness_score ${readiness.readinessScore}`,
    '# HELP bcpforge_services_total Active critical services registered',
    '# TYPE bcpforge_services_total gauge',
    `bcpforge_services_total ${readiness.totalServices}`,
    '# HELP bcpforge_services_audit_ready Services currently meeting all BCDR controls',
    '# TYPE bcpforge_services_audit_ready gauge',
    `bcpforge_services_audit_ready ${readiness.auditReadyServices}`,
    '# HELP bcpforge_drills_total Total DR drills logged',
    '# TYPE bcpforge_drills_total counter',
    `bcpforge_drills_total ${readiness.totalDrills}`,
    '# HELP bcpforge_drills_certified_total Total Ed25519 certified DR drills',
    '# TYPE bcpforge_drills_certified_total counter',
    `bcpforge_drills_certified_total ${readiness.certifiedDrills}`,
    '# HELP bcpforge_rto_breaches_total Total drills that breached target RTO',
    '# TYPE bcpforge_rto_breaches_total counter',
    `bcpforge_rto_breaches_total ${rtoBreaches}`,
    '# HELP bcpforge_rpo_breaches_total Total drills that breached target RPO',
    '# TYPE bcpforge_rpo_breaches_total counter',
    `bcpforge_rpo_breaches_total ${rpoBreaches}`,
    '# HELP bcpforge_restores_total Total backup restore tests logged',
    '# TYPE bcpforge_restores_total counter',
    `bcpforge_restores_total ${readiness.totalRestores}`,
    '# HELP bcpforge_restores_verified_total Total Ed25519 verified backup restores',
    '# TYPE bcpforge_restores_verified_total counter',
    `bcpforge_restores_verified_total ${readiness.verifiedRestores}`,
    '# HELP bcpforge_overdue_actions Overdue BCDR remediation action items',
    '# TYPE bcpforge_overdue_actions gauge',
    `bcpforge_overdue_actions ${readiness.overdueActions}`,
    '# HELP bcpforge_audit_entries_total Total tamper-evident SHA-256 audit log entries',
    '# TYPE bcpforge_audit_entries_total counter',
    `bcpforge_audit_entries_total ${(state.auditLog || []).length}`,
    '# HELP bcpforge_audit_chain_valid Whether SHA-256 audit hash chain is intact (1=valid, 0=tampered)',
    '# TYPE bcpforge_audit_chain_valid gauge',
    `bcpforge_audit_chain_valid ${auditCheck.valid ? 1 : 0}`
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  exportServicesCsv,
  exportDrillsCsv,
  exportRestoresCsv,
  exportActionsCsv,
  exportAuditCsv,
  exportEvidencePackHtml,
  exportCertificateHtml,
  exportForensicBundle,
  exportPrometheusMetrics
};
