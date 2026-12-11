'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { computeCompliancePosture } = require('./attestation-engine');
const { getPolicyReviewRadar } = require('./policy-engine');

const UTF8_BOM = '\uFEFF';

function exportAcknowledgementsCsv(state) {
  const headers = [
    'Assignment ID',
    'Campaign ID',
    'Employee Name',
    'Employee Email',
    'Department',
    'Policy Slug',
    'Policy Title',
    'Policy Version',
    'Status',
    'Due At',
    'Acknowledged At',
    'Quiz Score %',
    'Read Seconds',
    'Rubber Stamp Flag',
    'Receipt ID',
    'Receipt Fingerprint'
  ];
  const receiptsById = new Map((state.receipts || []).map((r) => [r.id, r]));
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const a of state.assignments || []) {
    const r = a.receiptId ? receiptsById.get(a.receiptId) : null;
    rows.push([
      a.id,
      a.campaignId,
      a.employeeName,
      a.employeeEmail,
      a.department,
      a.policySlug,
      a.policyTitle,
      a.policyVersion,
      a.status,
      a.dueAt,
      a.acknowledgedAt || '',
      a.quizScorePct !== null && a.quizScorePct !== undefined ? a.quizScorePct : '',
      a.readSeconds || 0,
      a.rubberStampFlag ? 'YES' : 'NO',
      a.receiptId || '',
      r ? r.fingerprint : ''
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n');
}

function exportWaiversCsv(state) {
  const headers = [
    'Waiver ID',
    'Policy Slug',
    'Policy Title',
    'Requester Email',
    'Scope',
    'Risk Level',
    'Dual Control',
    'Status',
    'Approvers',
    'Compensating Controls',
    'Justification',
    'Approved At',
    'Expires At',
    'Certificate Fingerprint'
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const w of state.waivers || []) {
    rows.push([
      w.id,
      w.policySlug,
      w.policyTitle,
      w.requesterEmail,
      `${w.scope}:${w.scopeTarget}`,
      w.riskLevel,
      w.requiresDualControl ? 'YES' : 'NO',
      w.status,
      (w.approvals || []).map((x) => x.approverEmail).join(' | '),
      (w.compensatingControls || []).join(' ; '),
      w.justification,
      w.approvedAt || '',
      w.expiresAt || '',
      w.certificateFingerprint || ''
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n');
}

function exportAuditLogCsv(state) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'Target Type', 'Target ID', 'Hash', 'Prev Hash'];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const e of state.auditLog || []) {
    rows.push([
      e.seq,
      e.ts,
      e.action,
      e.actor,
      e.targetType,
      e.targetId,
      e.hash,
      e.prevHash
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n');
}

function renderEvidencePackHtml(state) {
  const posture = computeCompliancePosture(state);
  const radar = getPolicyReviewRadar(state);
  const chain = verifyAuditChain(state.auditLog || []);
  const wsName = escapeHtml(state.workspace?.name || 'PolicyForge Workspace');
  const nowIso = escapeHtml(new Date().toISOString());

  const policyRows = (state.policies || []).map((p) => {
    const rItem = radar.items.find((x) => x.policyId === p.id);
    return `<tr>
      <td><strong>${escapeHtml(p.title)}</strong><div class="sub">${escapeHtml(p.slug)}</div></td>
      <td>${escapeHtml(p.currentVersion || 'DRAFT')}</td>
      <td>${escapeHtml((p.frameworks || []).join(', '))}</td>
      <td>${escapeHtml(p.ownerEmail)}</td>
      <td>${escapeHtml(p.lastReviewedAt ? p.lastReviewedAt.slice(0, 10) : '—')}</td>
      <td>${escapeHtml(p.nextReviewDueAt ? p.nextReviewDueAt.slice(0, 10) : '—')}</td>
      <td><span class="pill">${escapeHtml(rItem ? rItem.reviewStatus : p.status)}</span></td>
    </tr>`;
  }).join('');

  const deptRows = posture.departmentPosture.map((d) => `<tr>
    <td><strong>${escapeHtml(d.department)}</strong></td>
    <td>${escapeHtml(d.employees)}</td>
    <td>${escapeHtml(d.acknowledged)} / ${escapeHtml(d.total)}</td>
    <td>${escapeHtml(d.overdue)}</td>
    <td><strong>${escapeHtml(d.completionPct)}%</strong></td>
  </tr>`).join('');

  const waiverRows = (state.waivers || []).map((w) => `<tr>
    <td>${escapeHtml(w.id)}</td>
    <td>${escapeHtml(w.policyTitle)}</td>
    <td>${escapeHtml(w.requesterEmail)}</td>
    <td>${escapeHtml(w.riskLevel)}</td>
    <td>${escapeHtml(w.status)}</td>
    <td>${escapeHtml((w.approvals || []).map((a) => a.approverEmail).join(', ') || '—')}</td>
    <td>${escapeHtml(w.expiresAt ? w.expiresAt.slice(0, 10) : '—')}</td>
    <td><code>${escapeHtml(w.certificateFingerprint || '—')}</code></td>
  </tr>`).join('');

  const keyRows = (state.signingKeys || []).map((k) => `<tr>
    <td><code>${escapeHtml(k.kid)}</code></td>
    <td>Ed25519 (EdDSA)</td>
    <td>${k.kid === state.activeSigningKid ? 'ACTIVE' : 'VERIFY_ONLY'}</td>
    <td>${escapeHtml(k.createdAt)}</td>
  </tr>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SOC2 CC1.4 &amp; ISO 27001 A.5.1 Policy Governance Evidence Pack — ${wsName}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; font-size: 12px; line-height: 1.5; }
  .header { border-bottom: 2px solid #059669; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  h1 { margin: 0; font-size: 20px; color: #064e3b; }
  h2 { font-size: 14px; color: #065f46; border-bottom: 1px solid #d1fae5; padding-bottom: 4px; margin-top: 20px; }
  .sub { color: #64748b; font-size: 11px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 16px; }
  .card { border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .card .lbl { font-size: 10px; text-transform: uppercase; color: #475569; letter-spacing: 0.04em; }
  .card .val { font-size: 18px; font-weight: 700; color: #0f172a; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; font-size: 11px; }
  .pill { display: inline-block; padding: 2px 6px; border-radius: 4px; background: #ecfdf5; color: #065f46; font-size: 10px; font-weight: 600; }
  .seal { margin-top: 20px; padding: 12px; border: 1px solid #10b981; background: #ecfdf5; border-radius: 6px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>PolicyForge — SOC2 CC1.4 / ISO 27001 A.5.1 Evidence Pack</h1>
      <div class="sub">Organization: ${wsName} · Generated: ${nowIso}</div>
    </div>
    <div class="sub">Tamper-Evident Audit Chain: <strong>${chain.valid ? 'VERIFIED' : 'FAILED'}</strong> (${chain.checked} entries)</div>
  </div>

  <div class="grid">
    <div class="card"><div class="lbl">Compliance Rate</div><div class="val">${escapeHtml(posture.acknowledgements.completionPct)}%</div></div>
    <div class="card"><div class="lbl">Published Policies</div><div class="val">${escapeHtml(posture.policies.published)}</div></div>
    <div class="card"><div class="lbl">Signed PFPA1 Receipts</div><div class="val">${escapeHtml(posture.acknowledgements.receiptsIssued)}</div></div>
    <div class="card"><div class="lbl">Active Exception Waivers</div><div class="val">${escapeHtml(posture.waivers.active)}</div></div>
  </div>

  <h2>1. Published Policy Catalog &amp; Annual Review Radar</h2>
  <table>
    <thead><tr><th>Policy</th><th>Version</th><th>Frameworks</th><th>Owner</th><th>Last Reviewed</th><th>Next Review</th><th>Status</th></tr></thead>
    <tbody>${policyRows || '<tr><td colspan="7">No policies configured</td></tr>'}</tbody>
  </table>

  <h2>2. Department Acknowledgement Matrix</h2>
  <table>
    <thead><tr><th>Department</th><th>Active Staff</th><th>Acknowledged / Assigned</th><th>Overdue</th><th>Completion</th></tr></thead>
    <tbody>${deptRows || '<tr><td colspan="5">No assignments</td></tr>'}</tbody>
  </table>

  <h2>3. Policy Exception &amp; Waiver Ledger</h2>
  <table>
    <thead><tr><th>ID</th><th>Policy</th><th>Requester</th><th>Risk</th><th>Status</th><th>Approvers</th><th>Expires</th><th>PFEX1 Fingerprint</th></tr></thead>
    <tbody>${waiverRows || '<tr><td colspan="8">No exception waivers recorded</td></tr>'}</tbody>
  </table>

  <h2>4. Cryptographic Verification Keys (Ed25519 JWKS)</h2>
  <table>
    <thead><tr><th>Key ID (kid)</th><th>Algorithm</th><th>State</th><th>Created At</th></tr></thead>
    <tbody>${keyRows}</tbody>
  </table>

  <div class="seal">
    <strong>Cryptographic Integrity Seal:</strong> Audit log chain verified across ${escapeHtml(chain.checked)} sequential records.
    Head SHA-256: <code>${escapeHtml(chain.headHash || 'GENESIS')}</code>.
    All employee acknowledgements (<code>PFPA1</code>) and exception waivers (<code>PFEX1</code>) are offline-verifiable against <code>/.well-known/jwks.json</code>.
  </div>
</body>
</html>`;
}

function renderReceiptHtml(receipt, workspaceName = 'PolicyForge') {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Policy Acknowledgement Receipt ${escapeHtml(receipt.id)}</title>
<style>
  @page { size: A4; margin: 20mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; padding: 32px; max-width: 760px; margin: 0 auto; }
  .box { border: 2px solid #059669; border-radius: 10px; padding: 24px; }
  h1 { margin: 0 0 6px; color: #064e3b; font-size: 22px; }
  .meta { color: #475569; margin-bottom: 18px; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; margin: 14px 0; }
  td { border-bottom: 1px solid #e2e8f0; padding: 8px 4px; font-size: 13px; }
  td.k { color: #475569; width: 34%; font-weight: 600; }
  .cert { background: #f8fafc; border: 1px solid #cbd5e1; padding: 10px; border-radius: 6px; font-family: monospace; font-size: 11px; word-break: break-all; }
</style>
</head>
<body>
  <div class="box">
    <h1>Cryptographic Policy Acknowledgement Receipt (PFPA1)</h1>
    <div class="meta">Issued by ${escapeHtml(workspaceName)} · Receipt ID: ${escapeHtml(receipt.id)}</div>
    <table>
      <tr><td class="k">Employee</td><td>${escapeHtml(receipt.signerName)} &lt;${escapeHtml(receipt.employeeEmail)}&gt; (${escapeHtml(receipt.department)})</td></tr>
      <tr><td class="k">Policy</td><td>${escapeHtml(receipt.policyTitle)} (<code>${escapeHtml(receipt.policySlug)}</code>)</td></tr>
      <tr><td class="k">Version &amp; Content SHA-256</td><td>v${escapeHtml(receipt.policyVersion)} · <code>${escapeHtml(receipt.contentSha256)}</code></td></tr>
      <tr><td class="k">Acknowledged At</td><td>${escapeHtml(receipt.acknowledgedAt)}</td></tr>
      <tr><td class="k">Comprehension Quiz</td><td>${receipt.quizRequired ? `PASSED (${escapeHtml(receipt.quizScorePct)}%)` : 'Not required'}</td></tr>
      <tr><td class="k">Signing Key &amp; Fingerprint</td><td><code>${escapeHtml(receipt.kid)}</code> · <code>${escapeHtml(receipt.fingerprint)}</code></td></tr>
    </table>
    <div style="font-weight:600;margin-bottom:6px;font-size:12px;">Signed Ed25519 Certificate Token (Offline Verifiable via JWKS):</div>
    <div class="cert">${escapeHtml(receipt.certificate)}</div>
  </div>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const posture = computeCompliancePosture(state);
  const chain = verifyAuditChain(state.auditLog || []);
  const lines = [
    '# HELP policyforge_policies_total Total policies by status',
    '# TYPE policyforge_policies_total gauge',
    `policyforge_policies_total{status="published"} ${posture.policies.published}`,
    `policyforge_policies_total{status="draft"} ${posture.policies.draft}`,
    `policyforge_policies_total{status="retired"} ${posture.policies.retired}`,
    '# HELP policyforge_policies_overdue_review Published policies past annual review date',
    '# TYPE policyforge_policies_overdue_review gauge',
    `policyforge_policies_overdue_review ${posture.policies.overdueReview}`,
    '# HELP policyforge_assignments_total Policy acknowledgement assignments by status',
    '# TYPE policyforge_assignments_total gauge',
    `policyforge_assignments_total{status="acknowledged"} ${posture.acknowledgements.acknowledged}`,
    `policyforge_assignments_total{status="pending"} ${posture.acknowledgements.pending}`,
    `policyforge_assignments_total{status="overdue"} ${posture.acknowledgements.overdue}`,
    '# HELP policyforge_compliance_rate_pct Overall policy acknowledgement completion percentage',
    '# TYPE policyforge_compliance_rate_pct gauge',
    `policyforge_compliance_rate_pct ${posture.acknowledgements.completionPct}`,
    '# HELP policyforge_waivers_active Currently active approved policy exception waivers',
    '# TYPE policyforge_waivers_active gauge',
    `policyforge_waivers_active ${posture.waivers.active}`,
    '# HELP policyforge_waivers_pending Pending policy exception waivers awaiting approval',
    '# TYPE policyforge_waivers_pending gauge',
    `policyforge_waivers_pending ${posture.waivers.pending}`,
    '# HELP policyforge_audit_entries_total Total sequential entries in SHA-256 audit chain',
    '# TYPE policyforge_audit_entries_total counter',
    `policyforge_audit_entries_total ${(state.auditLog || []).length}`,
    '# HELP policyforge_audit_chain_valid 1 if SHA-256 audit chain is intact, 0 otherwise',
    '# TYPE policyforge_audit_chain_valid gauge',
    `policyforge_audit_chain_valid ${chain.valid ? 1 : 0}`
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state) {
  const chain = verifyAuditChain(state.auditLog || []);
  const posture = computeCompliancePosture(state);
  return {
    schema: 'policyforge.forensic.v1',
    exportedAt: new Date().toISOString(),
    workspace: state.workspace,
    posture,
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
    auditChainVerification: chain,
    policies: (state.policies || []).map((p) => ({
      id: p.id,
      slug: p.slug,
      title: p.title,
      status: p.status,
      currentVersion: p.currentVersion,
      frameworks: p.frameworks,
      controlRefs: p.controlRefs,
      ownerEmail: p.ownerEmail,
      lastReviewedAt: p.lastReviewedAt,
      nextReviewDueAt: p.nextReviewDueAt,
      versionCount: (p.versions || []).length
    })),
    campaigns: state.campaigns || [],
    receipts: state.receipts || [],
    waivers: state.waivers || [],
    auditLog: state.auditLog || []
  };
}

module.exports = {
  exportAcknowledgementsCsv,
  exportWaiversCsv,
  exportAuditLogCsv,
  renderEvidencePackHtml,
  renderReceiptHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
