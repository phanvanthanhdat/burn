'use strict';

const { escapeHtml, csvSafeCell, verifyAuditChain } = require('./security');
const {
  findIdentity,
  findApplication,
  scoreEntitlement,
  scanAllSodViolations,
  detectOrphansAndDormant
} = require('./sod-engine');
const { summarizeCampaign } = require('./uar-engine');

function computeAccessPosture(state, nowIso = null) {
  const effectiveIso = nowIso || new Date().toISOString();
  const nowMs = Date.parse(effectiveIso);

  const activeEntitlements = (state.entitlements || []).filter((e) => e.status === 'active');
  const jitActiveEntitlements = activeEntitlements.filter((e) => e.isJit);
  const standingPrivileged = activeEntitlements.filter((e) => {
    const s = scoreEntitlement(e, state, effectiveIso);
    return s.isPrivileged && !e.isJit;
  });

  const { orphaned, dormant, mfaGaps, standingAdmins } = detectOrphansAndDormant(state, effectiveIso);
  const sodViolations = scanAllSodViolations(state);

  const campaigns = state.campaigns || [];
  const activeCampaigns = campaigns.filter((c) => c.status === 'active');
  const certifiedCampaigns = campaigns.filter((c) => c.status === 'certified');

  let totalPendingUarItems = 0;
  let totalDecidedUarItems = 0;
  let totalRubberStamped = 0;
  for (const c of campaigns) {
    const sum = summarizeCampaign(c, state);
    if (c.status === 'active') totalPendingUarItems += sum.pending;
    totalDecidedUarItems += sum.decided;
    totalRubberStamped += sum.rubberStamped;
  }

  const revocations = state.revocations || [];
  const openRevocations = revocations.filter((r) => r.status !== 'completed');
  const overdueRevocations = openRevocations.filter((r) => r.slaDueAt && Date.parse(r.slaDueAt) < nowMs);
  const completedRevocations = revocations.filter((r) => r.status === 'completed' && r.completedAt && r.requestedAt);

  let mttrHours = 0;
  if (completedRevocations.length > 0) {
    const totalHours = completedRevocations.reduce((acc, r) => {
      return acc + Math.max(0, (Date.parse(r.completedAt) - Date.parse(r.requestedAt)) / 3600000);
    }, 0);
    mttrHours = Number((totalHours / completedRevocations.length).toFixed(2));
  }

  const jitGrants = state.jitGrants || [];
  const activeJitGrants = jitGrants.filter((g) => g.status === 'active');
  const pendingJitGrants = jitGrants.filter((g) => g.status === 'pending_approval');
  const expiredJitGrants = jitGrants.filter((g) => g.status === 'expired');

  const totalPrivileged = standingPrivileged.length + jitActiveEntitlements.length;
  const zspRatioPct = totalPrivileged === 0 ? 100 : Math.round((jitActiveEntitlements.length / totalPrivileged) * 100);

  // SOC2 CC6.2 Compliance Score (0 - 100)
  let complianceScore = 100;
  complianceScore -= Math.min(35, orphaned.length * 18);
  complianceScore -= Math.min(25, sodViolations.length * 12);
  complianceScore -= Math.min(15, overdueRevocations.length * 8);
  complianceScore -= Math.min(10, mfaGaps.length * 5);
  complianceScore -= Math.min(10, dormant.length * 3);
  complianceScore -= Math.min(10, totalRubberStamped * 5);
  if (certifiedCampaigns.length === 0) complianceScore -= 5;
  complianceScore = Math.max(0, Math.min(100, Math.round(complianceScore)));

  let postureGrade = 'EXCELLENT';
  if (complianceScore < 55) postureGrade = 'AT_RISK';
  else if (complianceScore < 75) postureGrade = 'NEEDS_ATTENTION';
  else if (complianceScore < 90) postureGrade = 'STRONG';

  const lastCertified = certifiedCampaigns
    .slice()
    .sort((a, b) => Date.parse(b.completedAt || 0) - Date.parse(a.completedAt || 0))[0] || null;

  return {
    evaluatedAt: effectiveIso,
    complianceScore,
    postureGrade,
    identitiesTotal: (state.identities || []).length,
    activeIdentities: (state.identities || []).filter((u) => u.status === 'active').length,
    terminatedIdentities: (state.identities || []).filter((u) => u.status === 'terminated').length,
    applicationsTotal: (state.applications || []).length,
    activeEntitlementsTotal: activeEntitlements.length,
    standingPrivilegedCount: standingPrivileged.length,
    staleStandingAdminCount: standingAdmins.length,
    zspRatioPct,
    orphanedAccountsCount: orphaned.length,
    dormantPrivilegesCount: dormant.length,
    mfaGapsCount: mfaGaps.length,
    sodViolationsCount: sodViolations.length,
    activeCampaignsCount: activeCampaigns.length,
    certifiedCampaignsCount: certifiedCampaigns.length,
    pendingUarItemsCount: totalPendingUarItems,
    decidedUarItemsCount: totalDecidedUarItems,
    rubberStampedCount: totalRubberStamped,
    openRevocationsCount: openRevocations.length,
    overdueRevocationsCount: overdueRevocations.length,
    completedRevocationsCount: completedRevocations.length,
    meanTimeToRevokeHours: mttrHours,
    activeJitGrantsCount: activeJitGrants.length,
    pendingJitGrantsCount: pendingJitGrants.length,
    expiredJitGrantsCount: expiredJitGrants.length,
    lastCertifiedCampaign: lastCertified
      ? {
          id: lastCertified.id,
          name: lastCertified.name,
          quarter: lastCertified.quarter,
          completedAt: lastCertified.completedAt,
          fingerprint: lastCertified.certificate ? lastCertified.certificate.fingerprint : null
        }
      : null
  };
}

function exportEntitlementsCsv(state) {
  const header = [
    'Entitlement ID',
    'User Name',
    'User Email',
    'HR Status',
    'Application',
    'Criticality',
    'Role',
    'Privilege Level',
    'Status',
    'Is JIT',
    'MFA Enabled',
    'Risk Score',
    'Risk Tier',
    'Flags',
    'Granted At',
    'Last Used At'
  ];
  const rows = [header.map(csvSafeCell).join(',')];
  for (const ent of (state.entitlements || [])) {
    const user = findIdentity(state, ent.identityId);
    const app = findApplication(state, ent.appId);
    const analysis = scoreEntitlement(ent, state);
    rows.push(
      [
        ent.id,
        user ? user.name : 'Unknown',
        user ? user.email : ent.userEmail || '',
        analysis.identityStatus,
        app ? app.name : ent.appId,
        analysis.appCriticality,
        ent.role,
        ent.privilegeLevel,
        ent.status,
        ent.isJit ? 'YES' : 'NO',
        ent.mfaEnabled === false ? 'NO' : 'YES',
        analysis.score,
        analysis.riskTier,
        analysis.flags.join('; '),
        ent.grantedAt || '',
        ent.lastUsedAt || ''
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return `\uFEFF${rows.join('\r\n')}\r\n`;
}

function exportCampaignItemsCsv(campaign) {
  const header = [
    'Campaign ID',
    'Campaign Name',
    'Item ID',
    'User Name',
    'User Email',
    'HR Status',
    'Application',
    'Role',
    'Risk Tier',
    'Orphaned',
    'SoD Conflicts',
    'Assigned Reviewer',
    'Decision',
    'Decided By',
    'Decided At',
    'Rubber Stamp Flag',
    'Justification'
  ];
  const rows = [header.map(csvSafeCell).join(',')];
  for (const item of (campaign.items || [])) {
    rows.push(
      [
        campaign.id,
        campaign.name,
        item.id,
        item.userName,
        item.userEmail,
        item.identityStatus,
        item.appName,
        item.role,
        item.riskTier,
        item.orphaned ? 'YES' : 'NO',
        (item.sodConflicts || []).map((c) => c.code).join('; '),
        item.reviewerEmail,
        item.decision,
        item.decidedBy || '',
        item.decidedAt || '',
        item.rubberStampFlagged ? 'YES' : 'NO',
        item.justification || ''
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return `\uFEFF${rows.join('\r\n')}\r\n`;
}

function exportJitGrantsCsv(state) {
  const header = [
    'Grant ID',
    'Requester Name',
    'Requester Email',
    'Application',
    'Role',
    'TTL Minutes',
    'Status',
    'Approvers',
    'Ticket Ref',
    'Requested At',
    'Activated At',
    'Expires At',
    'Revoked At',
    'Cert Fingerprint',
    'Justification'
  ];
  const rows = [header.map(csvSafeCell).join(',')];
  for (const g of (state.jitGrants || [])) {
    rows.push(
      [
        g.id,
        g.requesterName,
        g.requesterEmail,
        g.appName,
        g.role,
        g.ttlMinutes,
        g.status,
        (g.approvals || []).map((a) => a.approverEmail).join('; '),
        g.ticketRef || '',
        g.requestedAt || '',
        g.activatedAt || '',
        g.expiresAt || '',
        g.revokedAt || '',
        g.certificate ? g.certificate.fingerprint : '',
        g.justification || ''
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return `\uFEFF${rows.join('\r\n')}\r\n`;
}

function exportRevocationsCsv(state) {
  const header = [
    'Ticket ID',
    'Campaign ID',
    'User Email',
    'Application',
    'Current Role',
    'Action',
    'Target Role',
    'Priority',
    'Reason Type',
    'Status',
    'SLA Due At',
    'Completed At',
    'Completed By',
    'Execution Proof'
  ];
  const rows = [header.map(csvSafeCell).join(',')];
  for (const r of (state.revocations || [])) {
    rows.push(
      [
        r.id,
        r.campaignId || '',
        r.userEmail,
        r.appName,
        r.currentRole,
        r.action,
        r.targetRole || '',
        r.priority,
        r.reasonType,
        r.status,
        r.slaDueAt || '',
        r.completedAt || '',
        r.completedBy || '',
        r.executionProof || ''
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  return `\uFEFF${rows.join('\r\n')}\r\n`;
}

function renderSoc2EvidencePackHtml(state) {
  const posture = computeAccessPosture(state);
  const sodViolations = scanAllSodViolations(state);
  const auditCheck = verifyAuditChain(state.auditLog);
  const wsName = escapeHtml(state.workspace?.name || 'AccessForge Enterprise');

  const campaignRows = (state.campaigns || [])
    .map((c) => {
      const s = summarizeCampaign(c, state);
      const fp = c.certificate ? escapeHtml(c.certificate.fingerprint) : 'Pending Seal';
      return `<tr>
        <td><strong>${escapeHtml(c.name)}</strong><br><small>${escapeHtml(c.quarter)} · ${escapeHtml(c.framework)}</small></td>
        <td><span class="pill ${c.status === 'certified' ? 'ok' : 'warn'}">${escapeHtml(c.status.toUpperCase())}</span></td>
        <td>${s.decided}/${s.total} (${s.completionPct}%)</td>
        <td>Keep: ${s.kept} · Revoke: ${s.revoked} · Downgrade: ${s.downgraded}</td>
        <td>${s.integrityScore}/100</td>
        <td><code>${fp}</code></td>
      </tr>`;
    })
    .join('');

  const jitRows = (state.jitGrants || [])
    .slice(-15)
    .map(
      (g) => `<tr>
        <td>${escapeHtml(g.requesterName)}<br><small>${escapeHtml(g.requesterEmail)}</small></td>
        <td>${escapeHtml(g.appName)}</td>
        <td><code>${escapeHtml(g.role)}</code></td>
        <td>${Number(g.ttlMinutes)}m</td>
        <td><span class="pill">${escapeHtml(g.status.toUpperCase())}</span></td>
        <td>${escapeHtml((g.approvals || []).map((a) => a.approverEmail).join(', ') || 'Pending')}</td>
        <td>${escapeHtml(g.justification)}</td>
      </tr>`
    )
    .join('');

  const sodRows =
    sodViolations.length === 0
      ? '<tr><td colspan="5">Zero active Separation-of-Duties (SoD) toxic combinations detected.</td></tr>'
      : sodViolations
          .map(
            (v) => `<tr>
            <td><code>${escapeHtml(v.code)}</code> ${escapeHtml(v.name)}</td>
            <td>${escapeHtml(v.userName)} (${escapeHtml(v.userEmail)})</td>
            <td>${escapeHtml(v.entitlementA.appId)}:${escapeHtml(v.entitlementA.role)}</td>
            <td>${escapeHtml(v.entitlementB.appId)}:${escapeHtml(v.entitlementB.role)}</td>
            <td><span class="pill danger">${escapeHtml(v.severity.toUpperCase())}</span></td>
          </tr>`
          )
          .join('');

  const revRows = (state.revocations || [])
    .slice(-15)
    .map(
      (r) => `<tr>
        <td><code>${escapeHtml(r.id)}</code></td>
        <td>${escapeHtml(r.userEmail)}</td>
        <td>${escapeHtml(r.appName)} (${escapeHtml(r.currentRole)})</td>
        <td>${escapeHtml(r.action.toUpperCase())} · ${escapeHtml(r.priority.toUpperCase())}</td>
        <td>${escapeHtml(r.status.toUpperCase())}</td>
        <td>${escapeHtml(r.executionProof || 'Awaiting IT execution')}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${wsName} — SOC2 CC6.2 &amp; ISO 27001 A.5.18 User Access Review Evidence Pack</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; line-height: 1.45; }
  .header { border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; }
  .header h1 { margin: 0 0 4px 0; font-size: 20px; }
  .header p { margin: 0; font-size: 12px; color: #475569; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 20px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
  .kpi .label { font-size: 11px; text-transform: uppercase; color: #64748b; letter-spacing: 0.04em; }
  .kpi .val { font-size: 20px; font-weight: 700; margin-top: 2px; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; color: #1e293b; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin: 22px 0 10px 0; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }
  .pill { display: inline-block; padding: 2px 6px; border-radius: 99px; font-size: 10px; font-weight: 700; background: #e2e8f0; color: #1e293b; }
  .pill.ok { background: #dcfce7; color: #166534; }
  .pill.warn { background: #fef3c7; color: #92400e; }
  .pill.danger { background: #fee2e2; color: #991b1b; }
  .footer { margin-top: 26px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #475569; display: flex; justify-content: space-between; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>${wsName} — Access Governance Audit Evidence Pack</h1>
      <p>Controls Covered: SOC 2 CC6.1, CC6.2, CC6.3 &middot; ISO/IEC 27001:2022 A.5.15, A.5.18 &middot; Zero Standing Privileges (JIT)</p>
    </div>
    <div style="text-align:right">
      <div><strong>Generated:</strong> ${escapeHtml(posture.evaluatedAt)}</div>
      <div><strong>Audit Chain:</strong> ${auditCheck.valid ? 'VERIFIED' : 'TAMPERED'} (${auditCheck.checked} entries)</div>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="label">Compliance Score</div><div class="val">${posture.complianceScore}/100 (${escapeHtml(posture.postureGrade)})</div></div>
    <div class="kpi"><div class="label">Orphaned Accounts</div><div class="val">${posture.orphanedAccountsCount}</div></div>
    <div class="kpi"><div class="label">Active SoD Conflicts</div><div class="val">${posture.sodViolationsCount}</div></div>
    <div class="kpi"><div class="label">Mean Time to Revoke</div><div class="val">${posture.meanTimeToRevokeHours}h</div></div>
  </div>

  <h2>1. User Access Review (UAR) Certification Ledger (Ed25519 AFUR1)</h2>
  <table>
    <thead><tr><th>Campaign</th><th>Status</th><th>Progress</th><th>Decisions</th><th>Integrity</th><th>Ed25519 Fingerprint</th></tr></thead>
    <tbody>${campaignRows || '<tr><td colspan="6">No UAR campaigns recorded.</td></tr>'}</tbody>
  </table>

  <h2>2. Separation of Duties (SoD) Toxic-Combination Findings</h2>
  <table>
    <thead><tr><th>SoD Rule</th><th>Identity</th><th>Entitlement A</th><th>Entitlement B</th><th>Severity</th></tr></thead>
    <tbody>${sodRows}</tbody>
  </table>

  <h2>3. Just-In-Time (JIT) Privileged Access Elevation Ledger (Ed25519 AFJG1)</h2>
  <table>
    <thead><tr><th>Requester</th><th>Application</th><th>Role</th><th>TTL</th><th>Status</th><th>Approvers</th><th>Justification</th></tr></thead>
    <tbody>${jitRows || '<tr><td colspan="7">No JIT elevations recorded.</td></tr>'}</tbody>
  </table>

  <h2>4. Access Revocation SLA &amp; Deprovisioning Evidence</h2>
  <table>
    <thead><tr><th>Ticket</th><th>Identity</th><th>Target Entitlement</th><th>Action / Priority</th><th>Status</th><th>Execution Proof</th></tr></thead>
    <tbody>${revRows || '<tr><td colspan="6">No revocation tickets recorded.</td></tr>'}</tbody>
  </table>

  <div class="footer">
    <div>Generated by AccessForge Self-Hosted IGA Studio · Active Signing Key: <code>${escapeHtml(state.activeSigningKid || '')}</code></div>
    <div>SHA-256 Audit Chain Head: <code>${escapeHtml(String(auditCheck.headHash || '').slice(0, 24))}</code></div>
  </div>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const posture = computeAccessPosture(state);
  const auditCheck = verifyAuditChain(state.auditLog);
  const lines = [
    '# HELP accessforge_compliance_score Overall SOC2 CC6.2 access governance score (0-100)',
    '# TYPE accessforge_compliance_score gauge',
    `accessforge_compliance_score ${posture.complianceScore}`,
    '# HELP accessforge_entitlements_active_total Active entitlements tracked across applications',
    '# TYPE accessforge_entitlements_active_total gauge',
    `accessforge_entitlements_active_total ${posture.activeEntitlementsTotal}`,
    '# HELP accessforge_orphaned_accounts_total Active entitlements belonging to terminated or unmatched HR identities',
    '# TYPE accessforge_orphaned_accounts_total gauge',
    `accessforge_orphaned_accounts_total ${posture.orphanedAccountsCount}`,
    '# HELP accessforge_dormant_privileges_total Entitlements unused past dormant threshold',
    '# TYPE accessforge_dormant_privileges_total gauge',
    `accessforge_dormant_privileges_total ${posture.dormantPrivilegesCount}`,
    '# HELP accessforge_sod_violations_total Active Separation-of-Duties toxic combinations',
    '# TYPE accessforge_sod_violations_total gauge',
    `accessforge_sod_violations_total ${posture.sodViolationsCount}`,
    '# HELP accessforge_uar_pending_items Pending UAR review items in active campaigns',
    '# TYPE accessforge_uar_pending_items gauge',
    `accessforge_uar_pending_items ${posture.pendingUarItemsCount}`,
    '# HELP accessforge_jit_active_grants Currently active time-boxed JIT privileged grants',
    '# TYPE accessforge_jit_active_grants gauge',
    `accessforge_jit_active_grants ${posture.activeJitGrantsCount}`,
    '# HELP accessforge_revocations_overdue Overdue access revocation tickets past SLA',
    '# TYPE accessforge_revocations_overdue gauge',
    `accessforge_revocations_overdue ${posture.overdueRevocationsCount}`,
    '# HELP accessforge_audit_chain_valid Whether the SHA-256 hash-chained audit ledger is intact (1=valid, 0=tampered)',
    '# TYPE accessforge_audit_chain_valid gauge',
    `accessforge_audit_chain_valid ${auditCheck.valid ? 1 : 0}`,
    '# HELP accessforge_audit_entries_total Total entries in tamper-evident audit ledger',
    '# TYPE accessforge_audit_entries_total counter',
    `accessforge_audit_entries_total ${auditCheck.checked}`
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state) {
  const posture = computeAccessPosture(state);
  const sodViolations = scanAllSodViolations(state);
  const auditCheck = verifyAuditChain(state.auditLog);
  const publicJwks = (state.signingKeys || []).map((k) => ({
    kid: k.kid,
    kty: k.kty,
    crv: k.crv,
    alg: k.alg,
    use: k.use,
    x: k.x,
    createdAt: k.createdAt
  }));

  return {
    schemaVersion: 'accessforge-forensic-v1',
    exportedAt: new Date().toISOString(),
    workspace: {
      id: state.workspace?.id,
      name: state.workspace?.name,
      domain: state.workspace?.domain
    },
    posture,
    auditVerification: auditCheck,
    jwks: { keys: publicJwks },
    sodViolations,
    campaigns: (state.campaigns || []).map((c) => ({
      id: c.id,
      name: c.name,
      quarter: c.quarter,
      framework: c.framework,
      status: c.status,
      completedAt: c.completedAt,
      summary: summarizeCampaign(c, state),
      certificate: c.certificate
    })),
    jitGrants: (state.jitGrants || []).map((g) => ({
      id: g.id,
      requesterEmail: g.requesterEmail,
      appName: g.appName,
      role: g.role,
      ttlMinutes: g.ttlMinutes,
      status: g.status,
      approvers: (g.approvals || []).map((a) => a.approverEmail),
      activatedAt: g.activatedAt,
      expiresAt: g.expiresAt,
      certificate: g.certificate
    })),
    revocations: state.revocations || [],
    evidenceArtifacts: (state.evidenceArtifacts || []).map((a) => ({
      id: a.id,
      title: a.title,
      category: a.category,
      campaignId: a.campaignId,
      sha256: a.sha256,
      vaultKid: a.envelope ? a.envelope.kid : null,
      uploadedAt: a.uploadedAt,
      uploadedBy: a.uploadedBy
    })),
    auditLog: state.auditLog || []
  };
}

module.exports = {
  computeAccessPosture,
  exportEntitlementsCsv,
  exportCampaignItemsCsv,
  exportJitGrantsCsv,
  exportRevocationsCsv,
  renderSoc2EvidencePackHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
