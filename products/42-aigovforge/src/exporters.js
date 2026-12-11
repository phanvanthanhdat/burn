'use strict';

const { escapeHtml, csvSafeCell, verifyAuditChain } = require('./security');
const { computeCompliancePosture } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function toCsv(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n');
}

function exportSystemsCsv(state) {
  const headers = [
    'System ID',
    'Name',
    'Risk Tier',
    'Risk Score',
    'Status',
    'Owner Team',
    'Owner Email',
    'Provider',
    'Base Model',
    'Model Version',
    'EU Database ID',
    'Conformity Fingerprint',
    'Conformity Expires At',
    'Last Red-Team Score',
    'Publish In Portal',
    'Updated At'
  ];
  const rows = (state.aiSystems || []).map((s) => [
    s.id,
    s.name,
    s.classification ? s.classification.riskTier : '',
    s.classification ? s.classification.riskScore : '',
    s.status,
    s.ownerTeam,
    s.ownerEmail,
    s.provider,
    s.baseModel,
    s.modelVersion,
    s.euDatabaseId || '',
    s.conformity ? s.conformity.fingerprint : '',
    s.conformity ? s.conformity.expiresAt : '',
    s.lastRedTeamScore ?? '',
    s.publishInPortal ? 'YES' : 'NO',
    s.updatedAt
  ]);
  return toCsv(headers, rows);
}

function exportFriasCsv(state) {
  const headers = [
    'FRIA ID',
    'System ID',
    'System Name',
    'Status',
    'Inherent Rights Score',
    'Residual Rights Score',
    'Prepared By',
    'Approved By',
    'Approved At',
    'AIFR1 Fingerprint'
  ];
  const rows = (state.frias || []).map((f) => [
    f.id,
    f.systemId,
    f.systemName,
    f.status,
    f.inherentRightsScore,
    f.residualRightsScore,
    f.preparedBy,
    f.approver || '',
    f.approvedAt || '',
    f.certificateFingerprint || ''
  ]);
  return toCsv(headers, rows);
}

function exportShadowAiCsv(state) {
  const headers = [
    'Tool ID',
    'Tool Name',
    'Vendor',
    'Department',
    'Status',
    'Risk Level',
    'Risk Score',
    'Trains On User Data',
    'ZDR Confirmed',
    'DPA Signed',
    'Handles Customer PII',
    'Decided By',
    'AISA1 Fingerprint'
  ];
  const rows = (state.shadowAiTools || []).map((t) => [
    t.id,
    t.toolName,
    t.vendor,
    t.department,
    t.status,
    t.riskLevel,
    t.riskScore,
    t.trainsOnUserData ? 'YES' : 'NO',
    t.zeroDataRetention ? 'YES' : 'NO',
    t.dpaSigned ? 'YES' : 'NO',
    t.handlesCustomerPii ? 'YES' : 'NO',
    t.decisionBy || '',
    t.certificateFingerprint || ''
  ]);
  return toCsv(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'Audit ID', 'Timestamp', 'Action', 'Actor', 'Target Type', 'Target ID', 'Hash', 'Prev Hash'];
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
  return toCsv(headers, rows);
}

function buildIso42001SoaJson(state) {
  const posture = computeCompliancePosture(state);
  const auditVerification = verifyAuditChain(state.auditLog || []);
  return {
    standard: 'ISO/IEC 42001:2023 & EU AI Act (Reg. 2024/1689)',
    organization: (state.workspace && state.workspace.name) || 'AIGovForge',
    generatedAt: posture.generatedAt,
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    auditChainIntegrity: auditVerification,
    controls: posture.controls,
    aiSystemsSummary: (state.aiSystems || []).map((s) => ({
      id: s.id,
      name: s.name,
      riskTier: s.classification.riskTier,
      riskScore: s.classification.riskScore,
      status: s.status,
      modelVersion: s.modelVersion,
      euDatabaseId: s.euDatabaseId,
      conformityFingerprint: s.conformity ? s.conformity.fingerprint : null,
      obligations: s.classification.obligations.map((o) => ({
        id: o.id,
        framework: o.framework,
        iso42001: o.iso42001
      }))
    }))
  };
}

function renderA4DossierHtml(state, systemId = null) {
  const posture = computeCompliancePosture(state);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const systems = systemId
    ? (state.aiSystems || []).filter((s) => s.id === systemId)
    : state.aiSystems || [];
  const frias = systemId
    ? (state.frias || []).filter((f) => f.systemId === systemId)
    : state.frias || [];
  const evals = systemId
    ? (state.evidenceVault || []).filter((e) => e.systemId === systemId)
    : state.evidenceVault || [];

  const title = systemId && systems[0]
    ? `EU AI Act Annex IV & ISO 42001 Dossier — ${systems[0].name}`
    : `EU AI Act & ISO/IEC 42001 AI Governance Dossier — ${(state.workspace && state.workspace.name) || 'AIGovForge'}`;

  const systemRows = systems
    .map((s) => {
      const conf = s.conformity ? `SIGNED (${s.conformity.fingerprint})` : 'NOT SIGNED';
      return `<tr>
        <td>${escapeHtml(s.name)}<br><small>${escapeHtml(s.id)} · v${escapeHtml(s.modelVersion)}</small></td>
        <td><strong>${escapeHtml(s.classification.riskTier)}</strong> (${escapeHtml(s.classification.riskScore)}/100)</td>
        <td>${escapeHtml(s.status)}</td>
        <td>${escapeHtml(s.provider)} / ${escapeHtml(s.baseModel)}</td>
        <td>${escapeHtml(s.annexIV.intendedPurpose || '—')}</td>
        <td>${escapeHtml(s.annexIV.humanOversight || '—')}</td>
        <td><code>${escapeHtml(conf)}</code></td>
      </tr>`;
    })
    .join('\n');

  const friaRows = frias
    .map(
      (f) => `<tr>
        <td>${escapeHtml(f.systemName)}</td>
        <td>${escapeHtml(f.status)}</td>
        <td>${escapeHtml(f.inherentRightsScore)} → <strong>${escapeHtml(f.residualRightsScore)}</strong></td>
        <td>${escapeHtml(f.preparedBy)}</td>
        <td>${escapeHtml(f.approver || 'Pending')}</td>
        <td><code>${escapeHtml(f.certificateFingerprint || '—')}</code></td>
      </tr>`
    )
    .join('\n');

  const evalRows = evals
    .map((e) => {
      const scoreText = e.evaluation
        ? `${e.evaluation.overallSafetyScore}/100 (${e.evaluation.passed ? 'PASS' : 'FAIL'})`
        : 'SEALED';
      return `<tr>
        <td>${escapeHtml(e.systemName)}</td>
        <td>${escapeHtml(e.title)}</td>
        <td>${escapeHtml(e.category)}</td>
        <td>${escapeHtml(scoreText)}</td>
        <td><code>${escapeHtml(e.contentSha256.slice(0, 16))}...</code></td>
        <td><code>${escapeHtml(e.certificateFingerprint || '—')}</code></td>
      </tr>`;
    })
    .join('\n');

  const controlRows = posture.controls
    .map(
      (c) => `<tr>
        <td><code>${escapeHtml(c.id)}</code></td>
        <td>${escapeHtml(c.framework)}</td>
        <td>${escapeHtml(c.iso42001)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td><strong>${escapeHtml(c.status)}</strong></td>
        <td>${escapeHtml(c.detail)}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${escapeHtml(title)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-dossier">
  <main class="dossier-sheet">
    <header class="dossier-header">
      <div>
        <p class="dossier-kicker">EU AI ACT (REG. 2024/1689) · ISO/IEC 42001:2023 · NIST AI RMF 1.0</p>
        <h1>${escapeHtml(title)}</h1>
        <p class="dossier-meta">Organization: <strong>${escapeHtml((state.workspace && state.workspace.name) || 'AIGovForge')}</strong> · Generated: ${escapeHtml(posture.generatedAt)}</p>
      </div>
      <div class="dossier-badge">
        <div class="dossier-grade">${escapeHtml(posture.grade)}</div>
        <div>Readiness ${escapeHtml(posture.readinessScore)}%</div>
      </div>
    </header>

    <section class="dossier-section">
      <h2>1. Cryptographic Integrity & Governance Summary</h2>
      <p>Audit Chain Status: <strong>${auditCheck.valid ? 'VERIFIED INTACT' : 'BROKEN'}</strong> (${escapeHtml(auditCheck.checked)} entries · Head SHA-256: <code>${escapeHtml(String(auditCheck.headHash || '').slice(0, 24))}</code>)</p>
      <p>Active AI Systems: <strong>${escapeHtml(posture.counts.totalSystems)}</strong> · High-Risk: <strong>${escapeHtml(posture.counts.highRisk)}</strong> · Approved Conformity (AIGF1): <strong>${escapeHtml(posture.counts.approvedConformity)}</strong> · Approved FRIAs (AIFR1): <strong>${escapeHtml(posture.counts.approvedFrias)}</strong> · Prohibited Blocked: <strong>${escapeHtml(posture.counts.prohibitedBlocked)}</strong></p>
    </section>

    <section class="dossier-section">
      <h2>2. AI System Registry & Annex IV Technical Documentation</h2>
      <table class="dossier-table">
        <thead>
          <tr><th>System</th><th>EU AI Act Tier</th><th>Status</th><th>Model / Provider</th><th>Intended Purpose</th><th>Art. 14 Human Oversight</th><th>Conformity (AIGF1)</th></tr>
        </thead>
        <tbody>${systemRows || '<tr><td colspan="7">No AI systems matched.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="dossier-section">
      <h2>3. Fundamental Rights Impact Assessments (Art. 27 FRIA)</h2>
      <table class="dossier-table">
        <thead>
          <tr><th>System</th><th>Status</th><th>Rights Risk (Inherent → Residual)</th><th>Prepared By</th><th>Dual-Control Approver</th><th>AIFR1 Cert</th></tr>
        </thead>
        <tbody>${friaRows || '<tr><td colspan="6">No FRIA records.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="dossier-section">
      <h2>4. Encrypted Red-Team & Safety Evaluation Vault (Art. 15)</h2>
      <table class="dossier-table">
        <thead>
          <tr><th>System</th><th>Evidence Title</th><th>Category</th><th>Evaluation</th><th>SHA-256 Digest</th><th>AIRT1 Cert</th></tr>
        </thead>
        <tbody>${evalRows || '<tr><td colspan="6">No vault records.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="dossier-section">
      <h2>5. EU AI Act & ISO/IEC 42001 Control Matrix</h2>
      <table class="dossier-table">
        <thead>
          <tr><th>Control ID</th><th>EU AI Act</th><th>ISO 42001</th><th>Control Objective</th><th>Status</th><th>Evidence</th></tr>
        </thead>
        <tbody>${controlRows}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  exportSystemsCsv,
  exportFriasCsv,
  exportShadowAiCsv,
  exportAuditCsv,
  buildIso42001SoaJson,
  renderA4DossierHtml
};
