'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { computeSlaStatus } = require('./risk-engine');
const { evaluateOrgPosture } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function buildCsv(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return `${UTF8_BOM}${lines.join('\r\n')}\r\n`;
}

function exportCsv(state, kind = 'findings', nowIso = new Date().toISOString()) {
  const k = String(kind || 'findings').toLowerCase();
  if (k === 'findings') {
    const assetNameMap = new Map((state.assets || []).map((a) => [a.id, a.name]));
    const headers = [
      'RefCode', 'Asset', 'Title', 'Status', 'EffectiveSeverity', 'CVSS', 'EPSS', 'CISA_KEV',
      'CompositeRisk', 'Priority', 'CVE', 'CWE', 'SLA_State', 'SLA_DueAt', 'MTTR_Hours',
      'OwnerTeam', 'Assignee', 'FixedBy', 'VerifiedBy', 'VFRR1_Fingerprint', 'DiscoveredAt'
    ];
    const rows = (state.findings || []).map((f) => {
      const sla = computeSlaStatus(f, state.slaPolicy, nowIso);
      return [
        f.refCode,
        assetNameMap.get(f.assetId) || f.assetId,
        f.title,
        f.status,
        f.effectiveSeverity || f.severity,
        f.cvssScore,
        f.epssScore,
        f.isKev ? 'YES' : 'NO',
        f.compositeRiskScore,
        f.priorityBucket,
        f.cveId || '',
        f.cweId || '',
        sla.slaState,
        sla.dueAt,
        sla.mttrHours ?? '',
        f.ownerTeam || '',
        f.assigneeEmail || '',
        f.fixedBy || '',
        f.verifiedBy || '',
        f.retestCertificate ? f.retestCertificate.fingerprint : '',
        f.discoveredAt
      ];
    });
    return buildCsv(headers, rows);
  }

  if (k === 'assets') {
    const posture = evaluateOrgPosture(state, nowIso);
    const gateMap = new Map(posture.assetGates.map((g) => [g.assetId, g]));
    const headers = [
      'AssetID', 'Name', 'Type', 'Exposure', 'Tier', 'OwnerTeam', 'OwnerEmail',
      'GatePassed', 'GateScore', 'OpenTotal', 'Critical', 'High', 'KEV', 'SLA_Breached', 'Frameworks'
    ];
    const rows = (state.assets || []).map((a) => {
      const g = gateMap.get(a.id) || {};
      return [
        a.id, a.name, a.type, a.exposure, a.tier, a.ownerTeam, a.ownerEmail,
        g.passed ? 'PASS' : 'BLOCKED', g.score ?? '', g.openTotal ?? 0,
        g.criticalCount ?? 0, g.highCount ?? 0, g.kevCount ?? 0, g.slaBreachedCount ?? 0,
        (a.frameworks || []).join('; ')
      ];
    });
    return buildCsv(headers, rows);
  }

  if (k === 'waivers') {
    const headers = [
      'WaiverID', 'FindingRef', 'Severity', 'KEV', 'Status', 'Requester', 'Approver',
      'DurationDays', 'ApprovedAt', 'ExpiresAt', 'CompensatingControls', 'VFRA1_Fingerprint'
    ];
    const rows = (state.waivers || []).map((w) => [
      w.id, w.refCode, w.effectiveSeverity, w.isKev ? 'YES' : 'NO', w.status,
      w.requesterEmail, w.approverEmail || '', w.durationDays,
      w.approvedAt || '', w.expiresAt || '', w.compensatingControls,
      w.certificate ? w.certificate.fingerprint : ''
    ]);
    return buildCsv(headers, rows);
  }

  if (k === 'retests') {
    const headers = [
      'RetestID', 'FindingRef', 'AssetID', 'VerifierEmail', 'VerifierRole',
      'Outcome', 'FixCommitSha', 'VerifiedAt', 'VFRR1_Fingerprint', 'Notes'
    ];
    const rows = (state.retests || []).map((r) => [
      r.id, r.refCode, r.assetId, r.verifierEmail, r.verifierRole,
      r.outcome.toUpperCase(), r.fixCommitSha || '', r.verifiedAt,
      r.certificate ? r.certificate.fingerprint : '', r.notes || ''
    ]);
    return buildCsv(headers, rows);
  }

  if (k === 'audit') {
    const headers = ['Seq', 'ID', 'Timestamp', 'Action', 'Actor', 'TargetType', 'TargetID', 'PrevHash', 'Hash'];
    const rows = (state.auditLog || []).map((e) => [
      e.seq, e.id, e.ts, e.action, e.actor, e.targetType, e.targetId, e.prevHash, e.hash
    ]);
    return buildCsv(headers, rows);
  }

  return null;
}

function exportEvidencePackHtml(state, nowIso = new Date().toISOString()) {
  const posture = evaluateOrgPosture(state, nowIso);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const assetNameMap = new Map((state.assets || []).map((a) => [a.id, a.name]));

  const frameworkRows = posture.frameworkControls.map((c) => `
    <tr>
      <td><strong>${escapeHtml(c.framework)}</strong></td>
      <td>${escapeHtml(c.control)}</td>
      <td><span class="badge badge-${escapeHtml(c.status.toLowerCase())}">${escapeHtml(c.status)}</span></td>
      <td>${escapeHtml(c.detail)}</td>
    </tr>
  `).join('');

  const findingRows = (state.findings || []).map((f) => {
    const sla = computeSlaStatus(f, state.slaPolicy, nowIso);
    return `
      <tr>
        <td><code>${escapeHtml(f.refCode)}</code></td>
        <td>${escapeHtml(assetNameMap.get(f.assetId) || f.assetId)}</td>
        <td>${escapeHtml(f.title)}</td>
        <td><span class="sev sev-${escapeHtml(f.effectiveSeverity || f.severity)}">${escapeHtml((f.effectiveSeverity || f.severity).toUpperCase())}</span>${f.isKev ? ' <strong>[KEV]</strong>' : ''}</td>
        <td>${escapeHtml(String(f.cvssScore))} / ${escapeHtml(String(f.compositeRiskScore))}</td>
        <td>${escapeHtml(f.status)}</td>
        <td>${escapeHtml(sla.slaState)}</td>
        <td><code>${escapeHtml(f.retestCertificate ? f.retestCertificate.fingerprint : '—')}</code></td>
      </tr>
    `;
  }).join('');

  const waiverRows = (state.waivers || []).map((w) => `
    <tr>
      <td><code>${escapeHtml(w.id)}</code></td>
      <td><code>${escapeHtml(w.refCode)}</code></td>
      <td>${escapeHtml(w.status.toUpperCase())}</td>
      <td>${escapeHtml(w.requesterEmail)} &rarr; ${escapeHtml(w.approverEmail || 'Pending')}</td>
      <td>${escapeHtml(w.compensatingControls)}</td>
      <td>${escapeHtml(w.expiresAt ? w.expiresAt.slice(0, 10) : '—')}</td>
      <td><code>${escapeHtml(w.certificate ? w.certificate.fingerprint : '—')}</code></td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>${escapeHtml(state.org.name)} — VulnForge SOC2 CC7.1 / PCI-DSS 4.0 Evidence Pack</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #0f172a; background: #fff; margin: 0; padding: 24px; line-height: 1.45; }
  header { border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  h1 { margin: 0; font-size: 20px; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; color: #334155; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 22px; }
  .meta { font-size: 12px; color: #475569; text-align: right; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 14px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .kpi-label { font-size: 11px; color: #64748b; text-transform: uppercase; }
  .kpi-val { font-size: 22px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 11.5px; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 10.5px; }
  .badge { padding: 2px 6px; border-radius: 4px; font-weight: 700; font-size: 10px; }
  .badge-pass { background: #dcfce7; color: #166534; }
  .badge-warn { background: #fef9c3; color: #854d0e; }
  .badge-fail { background: #fee2e2; color: #991b1b; }
  .sev { font-weight: 700; font-size: 10.5px; }
  .sev-critical { color: #b91c1c; }
  .sev-high { color: #c2410c; }
  .sev-medium { color: #a16207; }
  .sev-low { color: #0369a1; }
  footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #64748b; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>${escapeHtml(state.org.name)} — Vulnerability Management Evidence Pack</h1>
      <div style="font-size:12px;color:#475569;">SOC2 CC7.1 &bull; ISO 27001 A.8.8 &bull; PCI-DSS 4.0 Req 6.3 / 11.3 &bull; FedRAMP RA-5</div>
    </div>
    <div class="meta">
      <div>Generated: ${escapeHtml(nowIso)}</div>
      <div>Audit Chain: <strong>${auditCheck.valid ? 'VERIFIED INTACT' : 'BROKEN'}</strong> (${auditCheck.checked} events)</div>
      <div>Head Hash: <code>${escapeHtml(String(auditCheck.headHash || '').slice(0, 20))}</code></div>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="kpi-label">Posture Score</div><div class="kpi-val">${posture.postureScore}/100</div></div>
    <div class="kpi"><div class="kpi-label">SLA Compliance</div><div class="kpi-val">${posture.slaCompliancePct}%</div></div>
    <div class="kpi"><div class="kpi-label">Open Findings / KEV</div><div class="kpi-val">${posture.openTotal} / ${posture.kevOpenCount}</div></div>
    <div class="kpi"><div class="kpi-label">Verified Retests (VFRR1)</div><div class="kpi-val">${posture.passedRetestsCount}</div></div>
  </section>

  <h2>1. Compliance Framework Control Readiness</h2>
  <table>
    <thead><tr><th>Framework</th><th>Control Objective</th><th>Status</th><th>Evidence Summary</th></tr></thead>
    <tbody>${frameworkRows}</tbody>
  </table>

  <h2>2. Vulnerability Remediation &amp; Dual-Control Retest Ledger</h2>
  <table>
    <thead><tr><th>Ref</th><th>Asset</th><th>Title</th><th>Severity</th><th>CVSS / Risk</th><th>Status</th><th>SLA</th><th>VFRR1 Cert</th></tr></thead>
    <tbody>${findingRows || '<tr><td colspan="8">No findings recorded.</td></tr>'}</tbody>
  </table>

  <h2>3. Time-Boxed Risk Acceptance &amp; Waiver Ledger (VFRA1)</h2>
  <table>
    <thead><tr><th>ID</th><th>Finding</th><th>Status</th><th>Dual-Control Sign-Off</th><th>Compensating Controls</th><th>Expires</th><th>VFRA1 Cert</th></tr></thead>
    <tbody>${waiverRows || '<tr><td colspan="7">No risk acceptances recorded.</td></tr>'}</tbody>
  </table>

  <footer>
    Signed by VulnForge Ed25519 JWKS (Active Key ID: <code>${escapeHtml(state.activeSigningKid || '')}</code>). Offline verification available via <code>/.well-known/jwks.json</code>.
  </footer>
</body>
</html>`;
}

function exportPrometheusMetrics(state, nowIso = new Date().toISOString()) {
  const posture = evaluateOrgPosture(state, nowIso);
  const lines = [
    '# HELP vulnforge_posture_score Overall organization vulnerability posture score (0-100)',
    '# TYPE vulnforge_posture_score gauge',
    `vulnforge_posture_score ${posture.postureScore}`,
    '# HELP vulnforge_sla_compliance_pct Percentage of findings within remediation SLA',
    '# TYPE vulnforge_sla_compliance_pct gauge',
    `vulnforge_sla_compliance_pct ${posture.slaCompliancePct}`,
    '# HELP vulnforge_open_findings Open vulnerability findings by effective severity',
    '# TYPE vulnforge_open_findings gauge',
    `vulnforge_open_findings{severity="critical"} ${posture.bySeverity.critical}`,
    `vulnforge_open_findings{severity="high"} ${posture.bySeverity.high}`,
    `vulnforge_open_findings{severity="medium"} ${posture.bySeverity.medium}`,
    `vulnforge_open_findings{severity="low"} ${posture.bySeverity.low}`,
    `vulnforge_open_findings{severity="info"} ${posture.bySeverity.info}`,
    '# HELP vulnforge_kev_open_total Active open CISA KEV vulnerabilities',
    '# TYPE vulnforge_kev_open_total gauge',
    `vulnforge_kev_open_total ${posture.kevOpenCount}`,
    '# HELP vulnforge_sla_breached_total Active open findings past remediation SLA',
    '# TYPE vulnforge_sla_breached_total gauge',
    `vulnforge_sla_breached_total ${posture.slaBreachedCount}`,
    '# HELP vulnforge_verified_retests_total Total dual-control passed retests with Ed25519 VFRR1 certs',
    '# TYPE vulnforge_verified_retests_total counter',
    `vulnforge_verified_retests_total ${posture.passedRetestsCount}`,
    '# HELP vulnforge_poc_vault_items_total AES-256-GCM encrypted PoC artifacts stored',
    '# TYPE vulnforge_poc_vault_items_total gauge',
    `vulnforge_poc_vault_items_total ${(state.pocVault || []).length}`,
    '# HELP vulnforge_audit_events_total Tamper-evident SHA-256 audit chain entries',
    '# TYPE vulnforge_audit_events_total counter',
    `vulnforge_audit_events_total ${(state.auditLog || []).length}`
  ];
  return `${lines.join('\n')}\n`;
}

function exportForensicBundle(state, nowIso = new Date().toISOString()) {
  const posture = evaluateOrgPosture(state, nowIso);
  const auditVerification = verifyAuditChain(state.auditLog || []);
  return {
    schema: 'vulnforge.forensic-bundle.v1',
    exportedAt: nowIso,
    org: state.org,
    slaPolicy: state.slaPolicy,
    jwks: {
      activeKid: state.activeSigningKid,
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
    posture,
    assets: state.assets || [],
    engagements: state.engagements || [],
    findings: state.findings || [],
    retests: state.retests || [],
    waivers: state.waivers || [],
    pocVaultMetadata: (state.pocVault || []).map((v) => ({
      id: v.id,
      findingId: v.findingId,
      title: v.title,
      contentType: v.contentType,
      byteLength: v.byteLength,
      kid: v.envelope ? v.envelope.kid : null,
      alg: v.envelope ? v.envelope.alg : null,
      createdBy: v.createdBy,
      createdAt: v.createdAt
    })),
    postureCertificates: state.postureCertificates || [],
    auditVerification,
    auditLog: state.auditLog || []
  };
}

module.exports = {
  exportCsv,
  exportEvidencePackHtml,
  exportPrometheusMetrics,
  exportForensicBundle
};
