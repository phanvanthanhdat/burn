'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { evaluateTransferRisk, evaluateRetentionStatus } = require('./privacy-engine');
const { evaluateOrgPrivacyPosture } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function exportCsv(state, dataset = 'ropa') {
  const rows = [];
  const kind = String(dataset || 'ropa').toLowerCase();

  if (kind === 'ropa') {
    rows.push(['ID', 'Code', 'Name', 'Department', 'Owner', 'Role', 'Status', 'LawfulBasis', 'SpecialCategory', 'Art9Condition', 'Purposes', 'Subjects', 'DataCategories', 'RetentionDays', 'Jurisdictions', 'DpiaMandatory', 'ReviewDueAt']);
    for (const a of state.ropaActivities || []) {
      rows.push([
        a.id, a.code, a.name, a.department, a.ownerEmail, a.role, a.status,
        a.lawfulBasis, a.specialCategoryData ? 'YES' : 'NO', a.specialCategoryCondition || '',
        (a.purposes || []).join('; '), (a.dataSubjectCategories || []).join('; '),
        (a.personalDataCategories || []).join('; '), a.retentionDays,
        (a.jurisdictions || []).join('; '),
        a.dpiaEvaluation && a.dpiaEvaluation.dpiaMandatory ? 'YES' : 'NO',
        a.reviewDueAt || ''
      ]);
    }
  } else if (kind === 'dpias') {
    rows.push(['ID', 'ActivityCode', 'Department', 'Title', 'Status', 'InherentScore', 'InherentLevel', 'ResidualScore', 'ResidualLevel', 'PriorConsultationRequired', 'SubmittedBy', 'DpoReviewer', 'ApprovedAt', 'ValidUntil', 'CertificateFingerprint']);
    for (const d of state.dpias || []) {
      rows.push([
        d.id, d.activityCode, d.department, d.title, d.status,
        d.inherentScore, d.inherentLevel, d.residualScore, d.residualLevel,
        d.priorConsultationRequired ? 'YES' : 'NO',
        d.submittedBy || '', d.dpoReviewer || '', d.approvedAt || '', d.validUntil || '',
        d.certificateFingerprint || ''
      ]);
    }
  } else if (kind === 'transfers') {
    rows.push(['ID', 'ActivityCode', 'ImporterName', 'DestinationCountry', 'Mechanism', 'Status', 'Adequate', 'SafeguardScore', 'RiskScore', 'VnPdpdStatus', 'ExpiresAt', 'CertificateFingerprint']);
    for (const t of state.transfers || []) {
      const act = (state.ropaActivities || []).find((a) => a.id === t.activityId);
      const ev = evaluateTransferRisk(t, act);
      rows.push([
        t.id, t.activityCode, t.importerName, t.destinationCountry, t.transferMechanism,
        t.status, ev.isAdequate ? 'YES' : 'NO', ev.safeguardScore, ev.riskScore,
        ev.vnPdpdStatus, t.expiresAt || '', t.certificateFingerprint || ''
      ]);
    }
  } else if (kind === 'purges') {
    rows.push(['ID', 'ScheduleID', 'ActivityCode', 'TargetSystem', 'DeletionMethod', 'RecordsEvaluated', 'RecordsPurged', 'RecordsRetainedHold', 'Status', 'ExecutedBy', 'ExecutedAt', 'CertifiedBy', 'CertifiedAt', 'CertificateFingerprint']);
    for (const p of state.purgeLogs || []) {
      rows.push([
        p.id, p.scheduleId, p.activityCode, p.targetSystem, p.deletionMethod,
        p.recordsEvaluated, p.recordsPurged, p.recordsRetainedLegalHold,
        p.status, p.executedBy || '', p.executedAt || '', p.certifiedBy || '',
        p.certifiedAt || '', p.certificateFingerprint || ''
      ]);
    }
  } else if (kind === 'audit') {
    rows.push(['Seq', 'ID', 'Timestamp', 'Action', 'Actor', 'TargetType', 'TargetID', 'Hash', 'PrevHash']);
    for (const e of state.auditLog || []) {
      rows.push([e.seq, e.id, e.ts, e.action, e.actor, e.targetType, e.targetId, e.hash, e.prevHash]);
    }
  } else {
    throw new Error(`Unsupported CSV dataset: ${dataset}`);
  }

  const csvBody = rows.map((r) => r.map((cell) => csvSafeCell(cell)).join(',')).join('\r\n');
  return `${UTF8_BOM}${csvBody}\r\n`;
}

function exportRegulatorPackHtml(state) {
  const posture = evaluateOrgPrivacyPosture(state);
  const nowIso = new Date().toISOString();
  const auditCheck = verifyAuditChain(state.auditLog || []);

  const ropaRows = (state.ropaActivities || []).map((a) => `
    <tr>
      <td><strong>${escapeHtml(a.code)}</strong></td>
      <td>${escapeHtml(a.name)}</td>
      <td>${escapeHtml(a.department)}</td>
      <td>${escapeHtml(a.lawfulBasis)}</td>
      <td>${a.specialCategoryData ? `YES (${escapeHtml(a.specialCategoryCondition || 'missing')})` : 'No'}</td>
      <td>${escapeHtml((a.personalDataCategories || []).join(', '))}</td>
      <td>${escapeHtml(String(a.retentionDays))}d</td>
      <td>${escapeHtml((a.jurisdictions || []).join(', '))}</td>
    </tr>
  `).join('');

  const dpiaRows = (state.dpias || []).map((d) => `
    <tr>
      <td>${escapeHtml(d.activityCode)}</td>
      <td>${escapeHtml(d.title)}</td>
      <td>${escapeHtml(d.status)}</td>
      <td>${escapeHtml(String(d.inherentScore))} (${escapeHtml(d.inherentLevel)})</td>
      <td>${escapeHtml(String(d.residualScore))} (${escapeHtml(d.residualLevel)})</td>
      <td>${escapeHtml(d.dpoReviewer || 'Pending')}</td>
      <td><code>${escapeHtml(d.certificateFingerprint || '-')}</code></td>
    </tr>
  `).join('');

  const transferRows = (state.transfers || []).map((t) => {
    const act = (state.ropaActivities || []).find((a) => a.id === t.activityId);
    const ev = evaluateTransferRisk(t, act);
    return `
    <tr>
      <td>${escapeHtml(t.activityCode)}</td>
      <td>${escapeHtml(t.importerName)}</td>
      <td>${escapeHtml(t.destinationCountry)}</td>
      <td>${escapeHtml(t.transferMechanism)}</td>
      <td>${escapeHtml(t.status)}</td>
      <td>${escapeHtml(String(ev.riskScore))} (${escapeHtml(ev.riskLevel)})</td>
      <td><code>${escapeHtml(t.certificateFingerprint || '-')}</code></td>
    </tr>`;
  }).join('');

  const purgeRows = (state.purgeLogs || []).map((p) => `
    <tr>
      <td>${escapeHtml(p.activityCode)}</td>
      <td>${escapeHtml(p.targetSystem)}</td>
      <td>${escapeHtml(p.deletionMethod)}</td>
      <td>${escapeHtml(String(p.recordsPurged))} / ${escapeHtml(String(p.recordsEvaluated))}</td>
      <td>${escapeHtml(p.status)}</td>
      <td>${escapeHtml(p.certifiedBy || 'Pending')}</td>
      <td><code>${escapeHtml(p.certificateFingerprint || '-')}</code></td>
    </tr>
  `).join('');

  const keyList = (state.signingKeys || []).map((k) => `<li><code>${escapeHtml(k.kid)}</code> (${escapeHtml(k.alg)} / ${escapeHtml(k.crv)}, created ${escapeHtml(k.createdAt)})</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>GDPR Art. 30 Regulator Evidence Pack — ${escapeHtml(state.org.name)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.45; margin: 0; padding: 24px; background: #fff; }
  h1 { font-size: 22px; margin: 0 0 6px; color: #0f172a; }
  h2 { font-size: 15px; margin: 22px 0 8px; padding-bottom: 4px; border-bottom: 2px solid #0284c7; color: #0369a1; }
  .meta { font-size: 12px; color: #475569; margin-bottom: 16px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 14px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .kpi .lbl { font-size: 11px; color: #64748b; text-transform: uppercase; }
  .kpi .val { font-size: 20px; font-weight: 700; color: #0f172a; }
  table { width: 100%; border-collapse: collapse; font-size: 11px; margin-top: 6px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 7px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 10px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
  .stamp { margin-top: 18px; padding: 10px 12px; border: 1px solid #10b981; background: #ecfdf5; border-radius: 6px; font-size: 12px; }
</style>
</head>
<body>
  <h1>GDPR Article 30 &amp; Privacy Governance Regulator Pack</h1>
  <div class="meta">
    Organization: <strong>${escapeHtml(state.org.name)}</strong> (${escapeHtml(state.org.slug)}) |
    Data Protection Officer: <strong>${escapeHtml(state.org.dpoName)}</strong> (${escapeHtml(state.org.dpoEmail)}) |
    Generated: ${escapeHtml(nowIso)}
  </div>
  <div class="kpi-grid">
    <div class="kpi"><div class="lbl">Privacy Posture</div><div class="val">${escapeHtml(String(posture.privacyScore))}/100 (${escapeHtml(posture.grade)})</div></div>
    <div class="kpi"><div class="lbl">Art. 30 RoPA Activities</div><div class="val">${escapeHtml(String(posture.metrics.totalRopaActivities))} (${escapeHtml(String(posture.metrics.ropaCompletenessPct))}%)</div></div>
    <div class="kpi"><div class="lbl">Art. 35 DPIA Coverage</div><div class="val">${escapeHtml(String(posture.metrics.dpiaCoveragePct))}%</div></div>
    <div class="kpi"><div class="lbl">Retention Purge SLA</div><div class="val">${escapeHtml(String(posture.metrics.retentionSlaPct))}%</div></div>
  </div>

  <h2>1. Record of Processing Activities (GDPR Art. 30 Register)</h2>
  <table>
    <thead><tr><th>Code</th><th>Processing Activity</th><th>Dept</th><th>Art. 6 Basis</th><th>Art. 9 Special</th><th>Data Categories</th><th>Retention</th><th>Jurisdictions</th></tr></thead>
    <tbody>${ropaRows || '<tr><td colspan="8">No processing activities recorded</td></tr>'}</tbody>
  </table>

  <h2>2. Data Protection Impact Assessments (GDPR Art. 35)</h2>
  <table>
    <thead><tr><th>RoPA</th><th>Assessment Title</th><th>Status</th><th>Inherent Risk</th><th>Residual Risk</th><th>DPO Reviewer</th><th>PFDP1 Cert</th></tr></thead>
    <tbody>${dpiaRows || '<tr><td colspan="7">No DPIAs recorded</td></tr>'}</tbody>
  </table>

  <h2>3. Cross-Border Transfer Impact Assessments (GDPR Ch. V / Schrems II / VN PDPD)</h2>
  <table>
    <thead><tr><th>RoPA</th><th>Data Importer</th><th>Country</th><th>Mechanism</th><th>Status</th><th>Risk Score</th><th>PFTR1 Cert</th></tr></thead>
    <tbody>${transferRows || '<tr><td colspan="7">No cross-border transfers recorded</td></tr>'}</tbody>
  </table>

  <h2>4. Certified Data Retention &amp; Deletion Ledger (GDPR Art. 5(1)(e) &amp; Art. 17)</h2>
  <table>
    <thead><tr><th>RoPA</th><th>System</th><th>Method</th><th>Purged / Eval</th><th>Status</th><th>Certifier</th><th>PFRP1 Cert</th></tr></thead>
    <tbody>${purgeRows || '<tr><td colspan="7">No purge executions recorded</td></tr>'}</tbody>
  </table>

  <h2>5. Cryptographic Integrity &amp; Ed25519 Verification Keys</h2>
  <ul>${keyList}</ul>
  <div class="stamp">
    <strong>SHA-256 Tamper-Evident Audit Chain:</strong> ${auditCheck.valid ? 'VERIFIED VALID' : 'TAMPER DETECTED'}
    (${escapeHtml(String(auditCheck.checked))} entries | Head Hash: <code>${escapeHtml(auditCheck.headHash || 'N/A')}</code>)
  </div>
</body>
</html>`;
}

function exportPrometheusMetrics(state) {
  const posture = evaluateOrgPrivacyPosture(state);
  const m = posture.metrics;
  const lines = [
    '# HELP privacyforge_posture_score Overall organization privacy compliance score (0-100)',
    '# TYPE privacyforge_posture_score gauge',
    `privacyforge_posture_score ${posture.privacyScore}`,
    '# HELP privacyforge_ropa_activities_total Total active GDPR Art. 30 RoPA processing activities',
    '# TYPE privacyforge_ropa_activities_total gauge',
    `privacyforge_ropa_activities_total ${m.totalRopaActivities}`,
    '# HELP privacyforge_ropa_launch_blocked_total RoPA activities blocked by privacy launch gate',
    '# TYPE privacyforge_ropa_launch_blocked_total gauge',
    `privacyforge_ropa_launch_blocked_total ${m.launchGateBlocked}`,
    '# HELP privacyforge_dpia_coverage_percent Mandatory DPIA approval coverage percentage',
    '# TYPE privacyforge_dpia_coverage_percent gauge',
    `privacyforge_dpia_coverage_percent ${m.dpiaCoveragePct}`,
    '# HELP privacyforge_transfers_total Total active cross-border transfers',
    '# TYPE privacyforge_transfers_total gauge',
    `privacyforge_transfers_total ${m.totalTransfers}`,
    '# HELP privacyforge_retention_overdue_total Overdue data retention purge schedules',
    '# TYPE privacyforge_retention_overdue_total gauge',
    `privacyforge_retention_overdue_total ${m.retentionOverdueCount}`,
    '# HELP privacyforge_legal_holds_active Active legal holds pausing automated retention purges',
    '# TYPE privacyforge_legal_holds_active gauge',
    `privacyforge_legal_holds_active ${m.activeLegalHolds}`,
    '# HELP privacyforge_certified_purges_total Cryptographically certified retention purge executions',
    '# TYPE privacyforge_certified_purges_total counter',
    `privacyforge_certified_purges_total ${m.certifiedPurgeCount}`,
    '# HELP privacyforge_audit_chain_valid Whether the SHA-256 audit chain is intact (1=valid, 0=invalid)',
    '# TYPE privacyforge_audit_chain_valid gauge',
    `privacyforge_audit_chain_valid ${posture.auditChainValid ? 1 : 0}`
  ];
  return `${lines.join('\n')}\n`;
}

function exportForensicBundle(state) {
  const posture = evaluateOrgPrivacyPosture(state);
  const auditVerification = verifyAuditChain(state.auditLog || []);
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
    bundleVersion: '1.0',
    product: 'PrivacyForge',
    exportedAt: new Date().toISOString(),
    org: state.org,
    posture,
    jwks,
    ropaActivities: (state.ropaActivities || []).map((a) => ({ ...a, internalLegalNotes: undefined })),
    dpias: state.dpias || [],
    transfers: state.transfers || [],
    retentionSchedules: (state.retentionSchedules || []).map((s) => ({
      ...s,
      liveStatus: evaluateRetentionStatus(s, state.legalHolds || [])
    })),
    legalHolds: state.legalHolds || [],
    purgeLogs: state.purgeLogs || [],
    evidenceMetadata: (state.evidenceVault || []).map((e) => ({
      id: e.id,
      title: e.title,
      category: e.category,
      entityType: e.entityType,
      entityId: e.entityId,
      contentHash: e.contentHash,
      sizeBytes: e.sizeBytes,
      kid: e.envelope ? e.envelope.kid : null,
      createdAt: e.createdAt
    })),
    auditVerification,
    auditLog: state.auditLog || []
  };
}

module.exports = {
  exportCsv,
  exportRegulatorPackHtml,
  exportPrometheusMetrics,
  exportForensicBundle
};
