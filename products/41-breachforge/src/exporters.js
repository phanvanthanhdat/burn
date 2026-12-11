'use strict';

const { escapeHtml, csvSafeCell, verifyAuditChain } = require('./security');
const { enrichIncident } = require('./breach-engine');
const { computeWorkspacePosture } = require('./compliance-engine');
const { sanitizeEvidenceSummary } = require('./forensics-vault');

const UTF8_BOM = '\uFEFF';

function exportIncidentsCsv(state) {
  const headers = [
    'ReferenceCode',
    'IncidentId',
    'Title',
    'Status',
    'DetectedAt',
    'AwareAt',
    'Jurisdictions',
    'AffectedSubjects',
    'ResidualRiskScore',
    'RiskTier',
    'EncryptionSafeHarbor',
    'ReportabilityRecommendation',
    'OverdueClocks',
    'FilingsCount',
    'EvidenceCount',
    'NonReportableCertFingerprint'
  ];
  const rows = (state.incidents || []).map((raw) => {
    const inc = enrichIncident(state, raw);
    return [
      inc.referenceCode,
      inc.id,
      inc.title,
      inc.status,
      inc.detectedAt,
      inc.awareAt,
      (inc.jurisdictions || []).join('; '),
      inc.riskProfile.affectedSubjects,
      inc.assessment.residualScore,
      inc.assessment.riskTier,
      inc.assessment.encryptionSafeHarborApplied ? 'YES' : 'NO',
      inc.assessment.reportabilityRecommendation,
      inc.overdueClocks,
      inc.filingsCount,
      inc.evidenceCount,
      inc.nonReportableFingerprint || ''
    ].map(csvSafeCell).join(',');
  });
  return `${UTF8_BOM}${headers.map(csvSafeCell).join(',')}\n${rows.join('\n')}\n`;
}

function exportDeadlinesCsv(state) {
  const headers = [
    'ReferenceCode',
    'IncidentTitle',
    'Jurisdiction',
    'Authority',
    'TriggerAt',
    'EarlyWarningDueAt',
    'PrimaryDueAt',
    'FinalReportDueAt',
    'Status',
    'RemainingHours',
    'PrimaryFiledAt'
  ];
  const rows = [];
  for (const raw of state.incidents || []) {
    const inc = enrichIncident(state, raw);
    for (const c of inc.liveClocks) {
      rows.push([
        inc.referenceCode,
        inc.title,
        c.jurisdiction,
        c.authority,
        c.triggerAt,
        c.earlyWarningDueAt || '',
        c.primaryDueAt,
        c.finalReportDueAt || '',
        c.status,
        c.remainingHours === null ? '' : c.remainingHours,
        c.primaryFiledAt || ''
      ].map(csvSafeCell).join(','));
    }
  }
  return `${UTF8_BOM}${headers.map(csvSafeCell).join(',')}\n${rows.join('\n')}\n`;
}

function exportCustodyCsv(state) {
  const headers = [
    'EvidenceId',
    'IncidentId',
    'Title',
    'Type',
    'Classification',
    'ContentSHA256',
    'ByteLength',
    'LegalHold',
    'CurrentCustodian',
    'CustodySteps',
    'SealFingerprint'
  ];
  const rows = (state.evidence || []).map((e) => {
    const s = sanitizeEvidenceSummary(e);
    return [
      s.id,
      s.incidentId,
      s.title,
      s.evidenceType,
      s.classification,
      s.contentSha256,
      s.byteLength,
      s.legalHold ? 'ACTIVE' : 'RELEASED',
      s.currentCustodian,
      s.custodyChainLength,
      s.sealFingerprint || ''
    ].map(csvSafeCell).join(',');
  });
  return `${UTF8_BOM}${headers.map(csvSafeCell).join(',')}\n${rows.join('\n')}\n`;
}

function exportIncidentFilingBundleJson(state, incident) {
  const inc = enrichIncident(state, incident);
  const filings = (state.filings || []).filter((f) => f.incidentId === inc.id);
  const subjectNotices = (state.subjectNotices || []).filter((n) => n.incidentId === inc.id);
  const evidenceManifest = (state.evidence || [])
    .filter((e) => e.incidentId === inc.id)
    .map(sanitizeEvidenceSummary);

  return {
    schema: 'breachforge.regulator-dossier.v1',
    generatedAt: new Date().toISOString(),
    controller: {
      organization: state.workspace.name,
      dpoEmail: state.workspace.dpoEmail,
      headquarters: state.workspace.headquarters || 'Global'
    },
    incident: {
      id: inc.id,
      referenceCode: inc.referenceCode,
      title: inc.title,
      summary: inc.summary,
      status: inc.status,
      detectedAt: inc.detectedAt,
      awareAt: inc.awareAt,
      materialityDeterminedAt: inc.materialityDeterminedAt,
      containedAt: inc.containedAt,
      affectedSystems: inc.affectedSystems,
      jurisdictions: inc.jurisdictions,
      affectedSubjects: inc.riskProfile.affectedSubjects,
      dataCategories: inc.riskProfile.dataCategories,
      assessment: inc.assessment,
      statutoryClocks: inc.liveClocks,
      nonReportableCertificate: inc.nonReportableCertificate,
      timeline: inc.timeline
    },
    regulatorFilings: filings,
    subjectNotificationBatches: subjectNotices,
    forensicsCustodyManifest: evidenceManifest,
    auditChainIntegrity: verifyAuditChain(state.auditLog || [])
  };
}

function renderIncidentDossierHtml(state, incident) {
  const bundle = exportIncidentFilingBundleJson(state, incident);
  const inc = bundle.incident;

  const clockRows = (inc.statutoryClocks || []).map((c) => `
    <tr>
      <td><strong>${escapeHtml(c.jurisdiction)}</strong><br><small>${escapeHtml(c.authority)}</small></td>
      <td>${escapeHtml(c.statutoryWindowLabel)}</td>
      <td>${escapeHtml(c.primaryDueAt)}</td>
      <td><span class="badge">${escapeHtml(c.status)}</span></td>
      <td>${escapeHtml(c.primaryFiledAt || 'Pending')}</td>
    </tr>
  `).join('');

  const filingRows = (bundle.regulatorFilings || []).map((f) => `
    <tr>
      <td>${escapeHtml(f.jurisdiction)} / ${escapeHtml(f.stage)}</td>
      <td>${escapeHtml(f.regulatorReferenceNo)}</td>
      <td>${escapeHtml(f.filedAt)}</td>
      <td>${f.onTime ? 'ON TIME' : 'LATE'}</td>
      <td><code>${escapeHtml(f.fingerprint)}</code></td>
    </tr>
  `).join('') || '<tr><td colspan="5">No regulator notifications filed yet.</td></tr>';

  const evidenceRows = (bundle.forensicsCustodyManifest || []).map((e) => `
    <tr>
      <td>${escapeHtml(e.title)}</td>
      <td>${escapeHtml(e.evidenceType)}</td>
      <td><code>${escapeHtml(e.contentSha256.slice(0, 16))}...</code></td>
      <td>${e.legalHold ? 'LOCKED' : 'RELEASED'}</td>
      <td>${escapeHtml(e.currentCustodian)} (${e.custodyChainLength} steps)</td>
    </tr>
  `).join('') || '<tr><td colspan="5">No forensic evidence items recorded.</td></tr>';

  const timelineRows = (inc.timeline || []).map((t) => `
    <tr>
      <td>${escapeHtml(t.ts)}</td>
      <td>${escapeHtml(t.category)}</td>
      <td>${escapeHtml(t.actor)}</td>
      <td>${escapeHtml(t.message)}</td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>BreachForge Regulator Dossier — ${escapeHtml(inc.referenceCode)}</title>
  <style>
    @page { size: A4; margin: 16mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; line-height: 1.45; margin: 0; padding: 24px; }
    h1, h2, h3 { margin: 0 0 8px 0; color: #0f172a; }
    .header { border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; }
    .meta-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
    .box { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
    .label { font-size: 11px; text-transform: uppercase; color: #475569; }
    .val { font-size: 15px; font-weight: 700; margin-top: 2px; }
    table { width: 100%; border-collapse: collapse; margin: 10px 0 18px 0; font-size: 12px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; }
    .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; background: #e2e8f0; font-weight: 600; font-size: 11px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
    .footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #475569; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>Statutory Security Breach Dossier</h1>
      <div>${escapeHtml(bundle.controller.organization)} — DPO: ${escapeHtml(bundle.controller.dpoEmail)}</div>
    </div>
    <div>
      <div><strong>Ref:</strong> ${escapeHtml(inc.referenceCode)}</div>
      <div><strong>Generated:</strong> ${escapeHtml(bundle.generatedAt)}</div>
    </div>
  </div>

  <h2>1. Executive Incident Summary</h2>
  <p><strong>${escapeHtml(inc.title)}</strong> — ${escapeHtml(inc.summary || 'No narrative summary recorded.')}</p>
  <div class="meta-grid">
    <div class="box"><div class="label">Status</div><div class="val">${escapeHtml(inc.status)}</div></div>
    <div class="box"><div class="label">Residual Risk</div><div class="val">${escapeHtml(inc.assessment.riskTier)} (${inc.assessment.residualScore}/100)</div></div>
    <div class="box"><div class="label">Affected Subjects</div><div class="val">${inc.affectedSubjects}</div></div>
    <div class="box"><div class="label">Encryption Safe Harbor</div><div class="val">${inc.assessment.encryptionSafeHarborApplied ? 'APPLIED' : 'NOT APPLICABLE'}</div></div>
  </div>

  <h2>2. Multi-Jurisdiction Statutory Clocks</h2>
  <table>
    <thead><tr><th>Jurisdiction / Authority</th><th>Statutory Window</th><th>Primary Deadline (UTC)</th><th>Status</th><th>Filed At</th></tr></thead>
    <tbody>${clockRows}</tbody>
  </table>

  <h2>3. Regulator Filings &amp; Ed25519 BFNR1 Receipts</h2>
  <table>
    <thead><tr><th>Regime / Stage</th><th>Regulator Ref</th><th>Filed At</th><th>SLA</th><th>BFNR1 Fingerprint</th></tr></thead>
    <tbody>${filingRows}</tbody>
  </table>

  <h2>4. Forensics Chain-of-Custody Manifest (BFFC1 Sealed)</h2>
  <table>
    <thead><tr><th>Artifact Title</th><th>Type</th><th>SHA-256 Digest</th><th>Legal Hold</th><th>Custodian</th></tr></thead>
    <tbody>${evidenceRows}</tbody>
  </table>

  <h2>5. Chronological Incident Timeline</h2>
  <table>
    <thead><tr><th>Timestamp (UTC)</th><th>Category</th><th>Actor</th><th>Event</th></tr></thead>
    <tbody>${timelineRows}</tbody>
  </table>

  <div class="footer">
    BreachForge v1.0.0 Cryptographic Audit Chain: ${bundle.auditChainIntegrity.valid ? 'VERIFIED' : 'FAILED'} (${bundle.auditChainIntegrity.checked} entries, head <code>${escapeHtml(bundle.auditChainIntegrity.headHash || '')}</code>)
  </div>
</body>
</html>`;
}

function renderWorkspaceRegisterHtml(state) {
  const posture = computeWorkspacePosture(state);
  const rows = (state.incidents || []).map((raw) => {
    const inc = enrichIncident(state, raw);
    return `
      <tr>
        <td><strong>${escapeHtml(inc.referenceCode)}</strong></td>
        <td>${escapeHtml(inc.title)}</td>
        <td>${escapeHtml((inc.jurisdictions || []).join(', '))}</td>
        <td>${inc.riskProfile.affectedSubjects}</td>
        <td>${escapeHtml(inc.assessment.riskTier)} (${inc.assessment.residualScore})</td>
        <td>${escapeHtml(inc.status)}</td>
        <td>${inc.filingsCount} filings / ${inc.nonReportableFingerprint ? `BFAC1 ${escapeHtml(inc.nonReportableFingerprint)}` : 'N/A'}</td>
      </tr>
    `;
  }).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>BreachForge — GDPR Art. 33(5) &amp; Multi-Regime Breach Register</title>
  <style>
    @page { size: A4 landscape; margin: 14mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; margin: 0; padding: 24px; }
    .head { display: flex; justify-content: space-between; border-bottom: 2px solid #0f172a; padding-bottom: 10px; margin-bottom: 16px; }
    .kpis { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 16px; }
    .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
    .lbl { font-size: 11px; color: #475569; text-transform: uppercase; }
    .num { font-size: 18px; font-weight: 700; margin-top: 2px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; }
  </style>
</head>
<body>
  <div class="head">
    <div>
      <h1>GDPR Art. 33(5) / VN PDPD / SEC 8-K Security Breach Register</h1>
      <div>${escapeHtml(state.workspace.name)} — DPO: ${escapeHtml(state.workspace.dpoEmail)}</div>
    </div>
    <div>
      <div><strong>Readiness Score:</strong> ${posture.readinessScore}/100 (Grade ${escapeHtml(posture.grade)})</div>
      <div><strong>Evaluated:</strong> ${escapeHtml(posture.evaluatedAt)}</div>
    </div>
  </div>
  <div class="kpis">
    <div class="card"><div class="lbl">Total Incidents</div><div class="num">${posture.counts.totalIncidents}</div></div>
    <div class="card"><div class="lbl">Active</div><div class="num">${posture.counts.activeIncidents}</div></div>
    <div class="card"><div class="lbl">Overdue Clocks</div><div class="num">${posture.counts.overdueClocks}</div></div>
    <div class="card"><div class="lbl">Regulator Filings</div><div class="num">${posture.counts.totalFilings}</div></div>
    <div class="card"><div class="lbl">Audit Chain</div><div class="num">${posture.auditChainValid ? 'VERIFIED' : 'INVALID'}</div></div>
  </div>
  <table>
    <thead><tr><th>Ref</th><th>Incident</th><th>Jurisdictions</th><th>Subjects</th><th>Risk</th><th>Status</th><th>Proof</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const posture = computeWorkspacePosture(state);
  return [
    '# HELP breachforge_readiness_score Statutory breach readiness score (0-100)',
    '# TYPE breachforge_readiness_score gauge',
    `breachforge_readiness_score ${posture.readinessScore}`,
    '# HELP breachforge_incidents_total Total recorded security incidents',
    '# TYPE breachforge_incidents_total gauge',
    `breachforge_incidents_total ${posture.counts.totalIncidents}`,
    '# HELP breachforge_incidents_active Active unclosed incidents',
    '# TYPE breachforge_incidents_active gauge',
    `breachforge_incidents_active ${posture.counts.activeIncidents}`,
    '# HELP breachforge_clocks_overdue Overdue statutory regulator notification clocks',
    '# TYPE breachforge_clocks_overdue gauge',
    `breachforge_clocks_overdue ${posture.counts.overdueClocks}`,
    '# HELP breachforge_clocks_urgent Statutory clocks due within 12 hours',
    '# TYPE breachforge_clocks_urgent gauge',
    `breachforge_clocks_urgent ${posture.counts.urgentClocks}`,
    '# HELP breachforge_filings_total Sealed Ed25519 BFNR1 regulator filings',
    '# TYPE breachforge_filings_total counter',
    `breachforge_filings_total ${posture.counts.totalFilings}`,
    '# HELP breachforge_custody_artifacts_total Forensics artifacts in encrypted vault',
    '# TYPE breachforge_custody_artifacts_total gauge',
    `breachforge_custody_artifacts_total ${posture.counts.totalEvidence}`,
    '# HELP breachforge_audit_chain_valid SHA-256 audit hash chain integrity (1=valid, 0=invalid)',
    '# TYPE breachforge_audit_chain_valid gauge',
    `breachforge_audit_chain_valid ${posture.auditChainValid ? 1 : 0}`,
    '# HELP breachforge_audit_chain_length Total entries in tamper-evident audit chain',
    '# TYPE breachforge_audit_chain_length counter',
    `breachforge_audit_chain_length ${posture.auditEntries}`,
    ''
  ].join('\n');
}

module.exports = {
  exportIncidentsCsv,
  exportDeadlinesCsv,
  exportCustodyCsv,
  exportIncidentFilingBundleJson,
  renderIncidentDossierHtml,
  renderWorkspaceRegisterHtml,
  renderPrometheusMetrics
};
