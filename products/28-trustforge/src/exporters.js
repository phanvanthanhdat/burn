'use strict';

const { csvSafeCell, escapeHtml, formatCents, verifyAuditChain } = require('./security');
const { computeCompliancePosture, enrichControl } = require('./compliance-engine');
const { computeTrustAnalytics } = require('./analytics-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toCsvBuffer(headers, rows) {
  const lines = [headers.map((h) => csvSafeCell(h)).join(',')];
  for (const row of rows) {
    lines.push(row.map((cell) => csvSafeCell(cell)).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportControlsCsv(state, workspaceId) {
  const controls = (state.controls || [])
    .filter((c) => c.workspaceId === workspaceId)
    .map((c) => enrichControl(c));
  const headers = [
    'Code', 'Title', 'Category', 'Status', 'Freshness', 'Frameworks', 'Criteria', 'Owner', 'Last Tested', 'Next Review Due'
  ];
  const rows = controls.map((c) => [
    c.code,
    c.title,
    c.category,
    c.status,
    c.freshness,
    (c.frameworkCodes || []).join('; '),
    (c.criteriaRefs || []).join('; '),
    c.owner,
    c.lastTestedAt,
    c.nextReviewDueAt
  ]);
  return toCsvBuffer(headers, rows);
}

function exportAccessRequestsCsv(state, workspaceId) {
  const requests = (state.accessRequests || []).filter((r) => r.workspaceId === workspaceId);
  const headers = [
    'Request ID', 'Buyer Name', 'Buyer Email', 'Company', 'Status', 'Policy Decision', 'NDA Version', 'NDA Kid', 'Deal Value', 'Approved By', 'Created At', 'Expires At'
  ];
  const rows = requests.map((r) => [
    r.id,
    r.buyerName,
    r.buyerEmail,
    r.buyerCompany,
    r.status,
    r.policyDecision,
    r.ndaVersion,
    r.ndaReceipt?.kid || '',
    formatCents(r.dealValueCents || 0),
    r.approvedBy || '',
    r.createdAt,
    r.expiresAt || ''
  ]);
  return toCsvBuffer(headers, rows);
}

function exportSubprocessorsCsv(state, workspaceId) {
  const subs = (state.subprocessors || []).filter((s) => s.workspaceId === workspaceId);
  const headers = [
    'Name', 'Purpose', 'Status', 'Data Categories', 'Regions', 'Transfer Mechanism', 'Certifications', 'Effective Date', 'DPA URL'
  ];
  const rows = subs.map((s) => [
    s.name,
    s.purpose,
    s.status,
    (s.dataCategories || []).join('; '),
    (s.regions || []).join('; '),
    s.transferMechanism,
    (s.certifications || []).join('; '),
    s.effectiveDate,
    s.dpaUrl || ''
  ]);
  return toCsvBuffer(headers, rows);
}

function exportQuestionnaireCsv(project) {
  const headers = [
    'Ref Code', 'Section', 'Question', 'Short Answer', 'Answer', 'Linked Controls', 'Confidence', 'Review Status'
  ];
  const rows = (project.items || []).map((i) => [
    i.refCode,
    i.section,
    i.question,
    i.shortAnswer || '',
    i.answer || '',
    (i.linkedControlCodes || []).join('; '),
    i.confidence != null ? `${Math.round(i.confidence * 100)}%` : '0%',
    i.reviewStatus
  ]);
  return toCsvBuffer(headers, rows);
}

function exportAuditCsv(state, workspaceId) {
  const entries = (state.auditLog || []).filter((e) => !workspaceId || e.workspaceId === workspaceId);
  const headers = ['Seq', 'Timestamp', 'Actor', 'Action', 'Resource Type', 'Resource ID', 'Hash'];
  const rows = entries.map((e) => [
    e.seq,
    e.ts,
    e.actor,
    e.action,
    e.resourceType,
    e.resourceId || '',
    e.hash
  ]);
  return toCsvBuffer(headers, rows);
}

function renderSecurityPackHtml(state, workspace, mode = 'executive') {
  const isBuyer = mode === 'buyer';
  const nowIso = new Date().toISOString();
  const posture = computeCompliancePosture(state, workspace.id, nowIso);
  const analytics = computeTrustAnalytics(state, workspace.id, nowIso);
  const frameworks = (state.frameworks || []).filter((f) => f.workspaceId === workspace.id && (!isBuyer || f.publicVisible));
  const controls = (state.controls || [])
    .filter((c) => c.workspaceId === workspace.id && (!isBuyer || c.publicVisible))
    .map((c) => enrichControl(c, nowIso));
  const subprocessors = (state.subprocessors || []).filter(
    (s) => s.workspaceId === workspace.id && s.status !== 'removed'
  );
  const auditCheck = verifyAuditChain(state.auditLog || []);

  const fwRows = frameworks
    .map(
      (f) => `<tr>
        <td><strong>${escapeHtml(f.code)}</strong></td>
        <td>${escapeHtml(f.name)}</td>
        <td><span class="badge badge-${escapeHtml(f.status)}">${escapeHtml(f.status.toUpperCase())}</span></td>
        <td>${escapeHtml(f.auditor || 'Internal / Pending')}</td>
        <td>${escapeHtml(f.expiresAt ? String(f.expiresAt).slice(0, 10) : 'Continuous')}</td>
      </tr>`
    )
    .join('');

  const ctlRows = controls
    .map(
      (c) => `<tr>
        <td><code>${escapeHtml(c.code)}</code></td>
        <td><strong>${escapeHtml(c.title)}</strong><div class="sub">${escapeHtml(c.description)}</div></td>
        <td>${escapeHtml(c.category)}</td>
        <td>${escapeHtml((c.frameworkCodes || []).join(', '))}</td>
        <td><span class="badge badge-${escapeHtml(c.status)}">${escapeHtml(c.status.toUpperCase())}</span></td>
        <td>${escapeHtml(c.freshness.toUpperCase())}</td>
        ${!isBuyer ? `<td>${escapeHtml(c.internalRemediationNote || '—')}</td>` : ''}
      </tr>`
    )
    .join('');

  const subRows = subprocessors
    .map(
      (s) => `<tr>
        <td><strong>${escapeHtml(s.name)}</strong></td>
        <td>${escapeHtml(s.purpose)}</td>
        <td>${escapeHtml((s.regions || []).join(', '))}</td>
        <td>${escapeHtml(s.transferMechanism)}</td>
        <td>${escapeHtml(s.status.toUpperCase())}</td>
      </tr>`
    )
    .join('');

  const execBanner = !isBuyer
    ? `<div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">Posture Score</div><div class="kpi-val">${posture.postureScore}/100 (${escapeHtml(posture.grade)})</div></div>
        <div class="kpi"><div class="kpi-label">Influenced Enterprise ARR</div><div class="kpi-val">${escapeHtml(formatCents(analytics.revenueImpact.totalInfluencedArrCents))}</div></div>
        <div class="kpi"><div class="kpi-label">Active Buyer Grants</div><div class="kpi-val">${analytics.accessWorkflow.approvedRequests} (${analytics.accessWorkflow.pendingRequests} pending)</div></div>
        <div class="kpi"><div class="kpi-label">Audit Chain Integrity</div><div class="kpi-val">${auditCheck.valid ? 'VERIFIED' : 'TAMPERED'} (${auditCheck.checked})</div></div>
      </div>`
    : `<div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">Security Posture</div><div class="kpi-val">${posture.postureScore}/100 (${escapeHtml(posture.grade)})</div></div>
        <div class="kpi"><div class="kpi-label">Certified Frameworks</div><div class="kpi-val">${posture.certifiedFrameworks} / ${posture.totalFrameworks}</div></div>
        <div class="kpi"><div class="kpi-label">Controls Passing</div><div class="kpi-val">${posture.passRatePct}% (${posture.passingCount}/${posture.totalControls})</div></div>
        <div class="kpi"><div class="kpi-label">Active Subprocessors</div><div class="kpi-val">${subprocessors.length}</div></div>
      </div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(workspace.name)} — ${isBuyer ? 'Buyer Security Overview Pack' : 'Executive Trust & Compliance Report'}</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; line-height: 1.45; }
  header { border-bottom: 2px solid #0284c7; padding-bottom: 14px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; }
  h1 { margin: 0; font-size: 22px; color: #0f172a; }
  h2 { font-size: 15px; margin: 22px 0 8px; color: #0369a1; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
  .meta { font-size: 12px; color: #475569; text-align: right; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 14px 0 20px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 12px; background: #f8fafc; }
  .kpi-label { font-size: 11px; text-transform: uppercase; color: #64748b; letter-spacing: 0.04em; }
  .kpi-val { font-size: 17px; font-weight: 700; color: #0f172a; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 14px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; color: #1e293b; }
  .sub { font-size: 11px; color: #475569; margin-top: 2px; }
  .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; background: #e2e8f0; color: #334155; }
  .badge-certified, .badge-passing, .badge-audited { background: #dcfce7; color: #166534; }
  .badge-in_progress, .badge-monitoring { background: #dbeafe; color: #1e40af; }
  .badge-remediating, .badge-expired { background: #fee2e2; color: #991b1b; }
  footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>${escapeHtml(workspace.name)}</h1>
      <div class="sub">${escapeHtml(workspace.tagline || 'Enterprise Security & Compliance Trust Center')}</div>
    </div>
    <div class="meta">
      <div><strong>${isBuyer ? 'BUYER-SAFE SECURITY PACK' : 'INTERNAL EXECUTIVE REPORT'}</strong></div>
      <div>Security Contact: ${escapeHtml(workspace.securityEmail || 'security@example.com')}</div>
      <div>Generated: ${escapeHtml(nowIso)}</div>
    </div>
  </header>

  ${execBanner}

  <h2>1. Compliance Certifications &amp; Attestations</h2>
  <table>
    <thead><tr><th>Code</th><th>Framework</th><th>Status</th><th>Auditor</th><th>Valid Until</th></tr></thead>
    <tbody>${fwRows || '<tr><td colspan="5">No frameworks configured.</td></tr>'}</tbody>
  </table>

  <h2>2. Live Security Control Matrix</h2>
  <table>
    <thead><tr><th>Code</th><th>Control</th><th>Category</th><th>Frameworks</th><th>Status</th><th>Freshness</th>${!isBuyer ? '<th>Internal Remediation Note</th>' : ''}</tr></thead>
    <tbody>${ctlRows || `<tr><td colspan="${isBuyer ? 6 : 7}">No controls configured.</td></tr>`}</tbody>
  </table>

  <h2>3. Authorized Subprocessors</h2>
  <table>
    <thead><tr><th>Subprocessor</th><th>Purpose</th><th>Hosting Regions</th><th>Transfer Mechanism</th><th>Status</th></tr></thead>
    <tbody>${subRows || '<tr><td colspan="5">No subprocessors configured.</td></tr>'}</tbody>
  </table>

  <footer>
    <span>Generated by TrustForge Self-Hosted Security Trust Center</span>
    <span>Mode: ${escapeHtml(mode.toUpperCase())} | Workspace: ${escapeHtml(workspace.slug)}</span>
  </footer>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const lines = [
    '# HELP trustforge_workspaces_total Total Trust Center workspaces',
    '# TYPE trustforge_workspaces_total gauge',
    `trustforge_workspaces_total ${(state.workspaces || []).length}`,
    '# HELP trustforge_controls_total Total security controls by status',
    '# TYPE trustforge_controls_total gauge'
  ];
  const byStatus = { passing: 0, monitoring: 0, remediating: 0, exception: 0 };
  for (const c of state.controls || []) {
    byStatus[c.status] = (byStatus[c.status] || 0) + 1;
  }
  for (const [status, count] of Object.entries(byStatus)) {
    lines.push(`trustforge_controls_total{status="${status}"} ${count}`);
  }
  lines.push('# HELP trustforge_documents_total Total encrypted vault documents');
  lines.push('# TYPE trustforge_documents_total gauge');
  lines.push(`trustforge_documents_total ${(state.documents || []).length}`);
  lines.push('# HELP trustforge_access_requests_total Total buyer NDA access requests by status');
  lines.push('# TYPE trustforge_access_requests_total gauge');
  const reqByStatus = { pending: 0, approved: 0, denied: 0, revoked: 0 };
  for (const r of state.accessRequests || []) {
    reqByStatus[r.status] = (reqByStatus[r.status] || 0) + 1;
  }
  for (const [status, count] of Object.entries(reqByStatus)) {
    lines.push(`trustforge_access_requests_total{status="${status}"} ${count}`);
  }
  lines.push('# HELP trustforge_downloads_total Total document downloads');
  lines.push('# TYPE trustforge_downloads_total counter');
  lines.push(`trustforge_downloads_total ${(state.downloadLogs || []).length}`);
  lines.push('# HELP trustforge_questionnaires_total Total security questionnaire projects');
  lines.push('# TYPE trustforge_questionnaires_total gauge');
  lines.push(`trustforge_questionnaires_total ${(state.questionnaires || []).length}`);
  lines.push('# HELP trustforge_audit_entries_total Total tamper-evident SHA-256 audit entries');
  lines.push('# TYPE trustforge_audit_entries_total counter');
  lines.push(`trustforge_audit_entries_total ${(state.auditLog || []).length}`);
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state, workspace) {
  const nowIso = new Date().toISOString();
  const auditVerification = verifyAuditChain(state.auditLog || []);
  const analytics = computeTrustAnalytics(state, workspace.id, nowIso);
  return {
    bundleType: 'TRUSTFORGE_FORENSIC_COMPLIANCE_BUNDLE',
    version: '1.0',
    generatedAt: nowIso,
    workspace: {
      id: workspace.id,
      slug: workspace.slug,
      name: workspace.name,
      ndaVersion: workspace.nda?.version || '1.0'
    },
    auditChainVerification: auditVerification,
    jwks: {
      keys: (state.signingKeys || []).map((k) => k.publicJwk)
    },
    vaultKeysSummary: (state.vaultKeys || []).map((k) => ({
      kid: k.kid,
      alg: k.alg,
      status: k.status,
      fingerprint: k.fingerprint,
      createdAt: k.createdAt
    })),
    analytics,
    ndaReceipts: (state.accessRequests || [])
      .filter((r) => r.workspaceId === workspace.id && r.ndaReceipt)
      .map((r) => ({
        accessRequestId: r.id,
        buyerCompany: r.buyerCompany,
        buyerEmail: r.buyerEmail,
        status: r.status,
        ndaVersion: r.ndaVersion,
        kid: r.ndaReceipt.kid,
        contentHash: r.ndaReceipt.contentHash,
        receipt: r.ndaReceipt.receipt
      })),
    recentDownloads: (state.downloadLogs || []).filter((d) => d.workspaceId === workspace.id).slice(0, 100),
    auditLog: (state.auditLog || []).filter((e) => !e.workspaceId || e.workspaceId === workspace.id)
  };
}

module.exports = {
  exportControlsCsv,
  exportAccessRequestsCsv,
  exportSubprocessorsCsv,
  exportQuestionnaireCsv,
  exportAuditCsv,
  renderSecurityPackHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
