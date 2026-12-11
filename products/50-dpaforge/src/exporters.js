'use strict';

const { escapeHtml, csvSafeCell } = require('./security');
const { computeWorkspaceReadiness } = require('./radar-engine');

const UTF8_BOM = '\uFEFF';

function exportAgreementsCsv(store) {
  const headers = [
    'ReferenceCode',
    'AgreementId',
    'CustomerSlug',
    'CustomerLegalName',
    'CustomerRole',
    'Status',
    'Jurisdictions',
    'TransferMechanisms',
    'AnnualArrUsd',
    'RedlineRiskTier',
    'RedlineRiskScore',
    'BreachNoticeHours',
    'DeletionSlaDays',
    'ExecutedAt',
    'ExpiresAt',
    'ExecutionCertId'
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const a of store.state.agreements || []) {
    rows.push([
      a.referenceCode,
      a.id,
      a.customerSlug,
      a.customerLegalName,
      a.customerRole,
      a.status,
      (a.jurisdictions || []).join('; '),
      (a.transferProfile && a.transferProfile.mechanisms ? a.transferProfile.mechanisms : []).join('; '),
      ((Number(a.annualArrCents) || 0) / 100).toFixed(2),
      a.redlineEvaluation ? a.redlineEvaluation.riskTier : 'LOW',
      a.redlineEvaluation ? a.redlineEvaluation.riskScore : 0,
      a.redlineEvaluation ? a.redlineEvaluation.normalizedDeviations.breachNoticeHours : 48,
      a.redlineEvaluation ? a.redlineEvaluation.normalizedDeviations.deletionSlaDays : 30,
      a.executedAt || '',
      a.expiresAt || '',
      a.executionCertId || ''
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportSubprocessorsCsv(store) {
  const headers = [
    'SubprocessorId',
    'Slug',
    'Name',
    'LegalEntity',
    'Country',
    'AdequacyStatus',
    'Status',
    'Purpose',
    'TransferMechanism',
    'DpaOnFile',
    'TiaCompleted',
    'ActivatedAt',
    'ActivationCertId'
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const s of store.state.subprocessors || []) {
    rows.push([
      s.id,
      s.slug,
      s.name,
      s.legalEntity,
      s.country,
      s.adequacyStatus,
      s.status,
      s.purpose,
      s.transferMechanism,
      s.dpaOnFile ? 'YES' : 'NO',
      s.tiaCompleted ? 'YES' : 'NO',
      s.activatedAt || '',
      s.activationCertId || ''
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportObjectionsAndWaiversCsv(store) {
  const headers = [
    'RecordType',
    'Id',
    'CustomerSlug',
    'TargetRef',
    'Status',
    'RiskOrOutcome',
    'Actor',
    'ApproverOrResolver',
    'CertId',
    'Timestamp',
    'Summary'
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const o of store.state.objections || []) {
    rows.push([
      'SUBPROCESSOR_OBJECTION',
      o.id,
      o.customerSlug,
      o.subprocessorName,
      o.status,
      o.resolutionOutcome || 'OPEN',
      o.filedByEmail,
      o.resolvedBy || '',
      o.resolutionCertId || '',
      o.resolvedAt || o.createdAt,
      o.reason
    ].map(csvSafeCell).join(','));
  }
  for (const w of store.state.waivers || []) {
    rows.push([
      'REDLINE_SOD_WAIVER',
      w.id,
      w.customerSlug,
      w.referenceCode,
      w.status,
      `${w.riskTier} (${w.riskScore})`,
      w.requestedBy,
      w.approvedBy || '',
      w.certId || '',
      w.approvedAt || w.requestedAt,
      w.justification
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportAuditCsv(store) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'ResourceType', 'ResourceId', 'Hash', 'PrevHash'];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const item of store.state.auditLog || []) {
    rows.push([
      item.seq,
      item.timestamp,
      item.action,
      item.actor,
      item.resourceType,
      item.resourceId || '',
      item.hash,
      item.prevHash
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function renderSubprocessorNoticeMarkdown(store, noticeId) {
  const notice = (store.state.subprocessorNotices || []).find((n) => n.id === noticeId);
  if (!notice) return null;
  const sub = (store.state.subprocessors || []).find((s) => s.id === notice.subprocessorId);
  const ws = store.state.workspace;
  return [
    `# GDPR Art. 28(2) Subprocessor Change Notice — ${notice.subprocessorName}`,
    '',
    `- **Data Processor:** ${ws.processorLegalName}`,
    `- **Notice ID:** \`${notice.id}\``,
    `- **Published Date:** ${notice.publishedAt}`,
    `- **Statutory Notice Window:** ${notice.noticeWindowDays} calendar days`,
    `- **Scheduled Effective Date:** ${notice.effectiveAt}`,
    `- **Notified Subscribers:** ${notice.subscriberCount} (Ledger SHA-256: \`${notice.subscriberLedgerSha256}\`)`,
    '',
    '## Proposed Subprocessor Details',
    `- **Legal Entity:** ${sub ? sub.legalEntity : notice.subprocessorName}`,
    `- **Country / Adequacy:** ${sub ? `${sub.country} (${sub.adequacyStatus})` : 'N/A'}`,
    `- **Processing Purpose:** ${sub ? sub.purpose : notice.summary}`,
    `- **Transfer Mechanism:** ${sub ? sub.transferMechanism : 'EU 2021 SCC Module 3 + UK IDTA'}`,
    `- **Security Certifications:** ${sub ? (sub.securityCertifications || []).join(', ') : 'SOC2 Type II'}`,
    '',
    '## Right to Object (GDPR Art. 28(2))',
    `Customers with an active Data Processing Agreement may raise reasonable data-protection objections prior to **${notice.effectiveAt}** via their Customer Privacy Portal or by contacting **${ws.dpoEmail}**.`,
    ''
  ].join('\n');
}

function renderLegalDpaA4Html(store, agreement) {
  const ws = store.state.workspace;
  const annexI = agreement.annexes.annexI;
  const annexII = agreement.annexes.annexII;
  const annexIII = agreement.annexes.annexIII;
  const annexIV = agreement.annexes.annexIV;

  const tomsRows = (annexII.controls || [])
    .map(
      (t) =>
        `<tr><td><code>${escapeHtml(t.code)}</code></td><td>${escapeHtml(t.category)}</td><td>${escapeHtml(t.control)}</td><td>${escapeHtml(t.standardRef)}</td></tr>`
    )
    .join('');

  const subRows = (annexIII.subprocessors || [])
    .map(
      (s) =>
        `<tr><td><strong>${escapeHtml(s.name)}</strong><br><small>${escapeHtml(s.legalEntity)}</small></td><td>${escapeHtml(s.country)}</td><td>${escapeHtml(s.purpose)}</td><td>${escapeHtml(s.transferMechanism)}</td></tr>`
    )
    .join('');

  const findingRows =
    agreement.redlineEvaluation.findings.length > 0
      ? agreement.redlineEvaluation.findings
          .map(
            (f) =>
              `<tr><td><strong>${escapeHtml(f.severity)}</strong></td><td>${escapeHtml(f.clause)}</td><td>${escapeHtml(f.standard)}</td><td>${escapeHtml(f.requested)}</td></tr>`
          )
          .join('')
      : '<tr><td colspan="4">Standard DPA Terms — Zero Playbook Redline Deviations</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(agreement.referenceCode)} — Data Processing Agreement (${escapeHtml(agreement.customerLegalName)})</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: Georgia, "Times New Roman", serif; color: #0f172a; line-height: 1.5; max-width: 820px; margin: 0 auto; padding: 24px; }
  h1, h2, h3 { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; }
  h1 { font-size: 22px; border-bottom: 2px solid #1e293b; padding-bottom: 8px; }
  h2 { font-size: 16px; margin-top: 24px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  .meta-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; background: #f8fafc; border: 1px solid #cbd5e1; padding: 14px; font-size: 13px; font-family: sans-serif; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 12px; font-family: sans-serif; }
  th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; }
  pre.legal { white-space: pre-wrap; font-family: Georgia, serif; background: #ffffff; border-left: 3px solid #334155; padding: 12px 16px; font-size: 13px; }
  .seal-box { margin-top: 24px; border: 2px solid #047857; background: #ecfdf5; padding: 14px; font-family: monospace; font-size: 11px; word-break: break-all; }
  .sig-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-top: 20px; }
  .sig-card { border: 1px solid #94a3b8; padding: 12px; font-family: sans-serif; font-size: 12px; }
</style>
</head>
<body>
  <h1>DATA PROCESSING AGREEMENT (GDPR ART. 28 / CROSS-BORDER ADDENDUM)</h1>
  <div class="meta-grid">
    <div><strong>Reference:</strong> ${escapeHtml(agreement.referenceCode)}<br><strong>Status:</strong> ${escapeHtml(agreement.status.toUpperCase())}<br><strong>Customer (Exporter):</strong> ${escapeHtml(agreement.customerLegalName)} (${escapeHtml(agreement.customerRole.toUpperCase())})<br><strong>Jurisdictions:</strong> ${escapeHtml(agreement.jurisdictions.join(', '))}</div>
    <div><strong>Processor (Importer):</strong> ${escapeHtml(ws.processorLegalName)}<br><strong>DPO Contact:</strong> ${escapeHtml(ws.dpoName)} &lt;${escapeHtml(ws.dpoEmail)}&gt;<br><strong>Template Version:</strong> ${escapeHtml(agreement.templateName)} (${escapeHtml(agreement.templateVersion)})<br><strong>Document SHA-256:</strong> <code>${escapeHtml(agreement.documentSha256.slice(0, 24))}...</code></div>
  </div>

  <h2>1. Operative Data Processing Clauses</h2>
  <pre class="legal">${escapeHtml(agreement.renderedLegalText)}</pre>

  <h2>2. Clause Playbook & Redline Deviation Schedule (Risk: ${escapeHtml(agreement.redlineEvaluation.riskTier)} / ${escapeHtml(agreement.redlineEvaluation.riskScore)})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Clause</th><th>Standard Policy</th><th>Contracted Term</th></tr></thead>
    <tbody>${findingRows}</tbody>
  </table>

  <h2>3. ${escapeHtml(annexI.title)}</h2>
  <table>
    <tbody>
      <tr><th style="width:28%">Subject Matter</th><td>${escapeHtml(annexI.processingDetails.subjectMatter)}</td></tr>
      <tr><th>Duration</th><td>${escapeHtml(annexI.processingDetails.duration)}</td></tr>
      <tr><th>Nature & Purpose</th><td>${escapeHtml(annexI.processingDetails.natureAndPurpose)}</td></tr>
      <tr><th>Categories of Data Subjects</th><td>${escapeHtml(annexI.processingDetails.dataSubjectCategories.join('; '))}</td></tr>
      <tr><th>Categories of Personal Data</th><td>${escapeHtml(annexI.processingDetails.personalDataCategories.join('; '))}</td></tr>
      <tr><th>Special Category (Art. 9)</th><td>${annexI.processingDetails.specialCategoryData ? 'YES — Enhanced TOMs & DPIA Applied' : 'No'}</td></tr>
      <tr><th>Breach Notice / Deletion SLA</th><td>${escapeHtml(annexI.processingDetails.breachNotificationSlaHours)} hours / ${escapeHtml(annexI.processingDetails.retentionAndDeletionSlaDays)} days</td></tr>
    </tbody>
  </table>

  <h2>4. ${escapeHtml(annexII.title)}</h2>
  <table>
    <thead><tr><th>Code</th><th>Category</th><th>Security Control</th><th>Framework Ref</th></tr></thead>
    <tbody>${tomsRows}</tbody>
  </table>

  <h2>5. ${escapeHtml(annexIII.title)} (Prior Notice: ${escapeHtml(annexIII.noticeWindowDays)} Days)</h2>
  <table>
    <thead><tr><th>Subprocessor</th><th>Country</th><th>Purpose</th><th>Transfer Mechanism</th></tr></thead>
    <tbody>${subRows}</tbody>
  </table>

  <h2>6. ${escapeHtml(annexIV.title)}</h2>
  <p><strong>Applicable Transfer Frameworks:</strong> ${escapeHtml(annexIV.mechanisms.join(', '))}<br>
  <strong>EU SCC Module:</strong> ${escapeHtml(annexIV.sccModule || 'Not Applicable')}<br>
  <strong>Schrems II TIA Required:</strong> ${annexIV.tiaRequired ? 'YES (Supplementary Measures Active)' : 'No'}</p>
  <ul>${(annexIV.supplementaryMeasures || []).map((m) => `<li>${escapeHtml(m)}</li>`).join('')}</ul>

  <h2>7. Cryptographic Execution Block</h2>
  <div class="sig-grid">
    <div class="sig-card">
      <strong>CUSTOMER (DATA EXPORTER)</strong><br>
      ${agreement.customerSignature
        ? `Signed By: ${escapeHtml(agreement.customerSignature.signerName)} (${escapeHtml(agreement.customerSignature.signerTitle)})<br>Email: ${escapeHtml(agreement.customerSignature.signerEmail)}<br>Signed At: ${escapeHtml(agreement.customerSignature.signedAt)}<br>Digest: <code>${escapeHtml(agreement.customerSignature.signatureDigest.slice(0, 24))}...</code>`
        : '<em>Pending Customer Counter-Signature</em>'}
    </div>
    <div class="sig-card">
      <strong>PROCESSOR (DATA IMPORTER)</strong><br>
      ${agreement.processorSignature
        ? `Counter-Signed By: ${escapeHtml(agreement.processorSignature.signerName)} (${escapeHtml(agreement.processorSignature.signerTitle)})<br>Email: ${escapeHtml(agreement.processorSignature.signerEmail)}<br>Executed At: ${escapeHtml(agreement.processorSignature.signedAt)}<br>Digest: <code>${escapeHtml(agreement.processorSignature.signatureDigest.slice(0, 24))}...</code>`
        : '<em>Pending Processor Counter-Signature</em>'}
    </div>
  </div>

  ${agreement.executionCertId
    ? `<div class="seal-box"><strong>ED25519 CRYPTOGRAPHIC EXECUTION SEAL (DPAC1)</strong><br>Certificate ID: ${escapeHtml(agreement.executionCertId)}<br>Annex Snapshot SHA-256: ${escapeHtml(agreement.annexes.annexSnapshotSha256)}<br>Full Document SHA-256: ${escapeHtml(agreement.documentSha256)}<br>Verify offline via JWKS at <code>/.well-known/jwks.json</code></div>`
    : ''}
</body>
</html>`;
}

function renderExecutiveCompliancePackA4Html(store) {
  const ws = store.state.workspace;
  const readiness = computeWorkspaceReadiness(store);
  const auditCheck = store.verifyAuditChain();

  const dpaRows = (store.state.agreements || [])
    .map(
      (a) =>
        `<tr><td><code>${escapeHtml(a.referenceCode)}</code></td><td>${escapeHtml(a.customerLegalName)}</td><td>${escapeHtml(a.jurisdictions.join(', '))}</td><td>${escapeHtml(a.status.toUpperCase())}</td><td>${escapeHtml(a.redlineEvaluation.riskTier)}</td><td>${escapeHtml(a.executionCertId || '—')}</td></tr>`
    )
    .join('');

  const subRows = (store.state.subprocessors || [])
    .map(
      (s) =>
        `<tr><td>${escapeHtml(s.name)}</td><td>${escapeHtml(s.country)}</td><td>${escapeHtml(s.adequacyStatus)}</td><td>${escapeHtml(s.status.toUpperCase())}</td><td>${escapeHtml(s.transferMechanism)}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(ws.name)} — Executive DPA & Subprocessor Compliance Pack</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; max-width: 860px; margin: 0 auto; padding: 24px; line-height: 1.45; }
  h1 { font-size: 22px; border-bottom: 2px solid #0f172a; padding-bottom: 8px; }
  h2 { font-size: 16px; margin-top: 22px; color: #1e293b; }
  .kpi-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 16px 0; }
  .kpi { border: 1px solid #cbd5e1; background: #f8fafc; padding: 12px; border-radius: 6px; }
  .kpi .val { font-size: 22px; font-weight: 700; }
  .kpi .lbl { font-size: 11px; color: #475569; text-transform: uppercase; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; }
  th { background: #f1f5f9; }
</style>
</head>
<body>
  <h1>EXECUTIVE DPA, SUBPROCESSOR & CROSS-BORDER COMPLIANCE PACK</h1>
  <p><strong>Organization:</strong> ${escapeHtml(ws.processorLegalName)} | <strong>DPO:</strong> ${escapeHtml(ws.dpoName)} (${escapeHtml(ws.dpoEmail)}) | <strong>Generated:</strong> ${escapeHtml(readiness.evaluatedAt)}</p>
  <div class="kpi-row">
    <div class="kpi"><div class="val">${escapeHtml(readiness.score)}/100 (${escapeHtml(readiness.grade)})</div><div class="lbl">Privacy Readiness Score</div></div>
    <div class="kpi"><div class="val">${escapeHtml(readiness.metrics.executedAgreements)} / ${escapeHtml(readiness.metrics.totalAgreements)}</div><div class="lbl">Executed DPAs (DPAC1)</div></div>
    <div class="kpi"><div class="val">${escapeHtml(readiness.metrics.activeSubprocessorCount)}</div><div class="lbl">Active Subprocessors</div></div>
    <div class="kpi"><div class="val">${auditCheck.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(auditCheck.total)})</div><div class="lbl">SHA-256 Audit Chain</div></div>
  </div>
  <h2>1. Enterprise Customer DPA Portfolio</h2>
  <table>
    <thead><tr><th>Ref</th><th>Customer</th><th>Jurisdictions</th><th>Status</th><th>Redline Risk</th><th>DPAC1 Seal</th></tr></thead>
    <tbody>${dpaRows}</tbody>
  </table>
  <h2>2. Authorized & Proposed Subprocessor Registry</h2>
  <table>
    <thead><tr><th>Subprocessor</th><th>Country</th><th>Adequacy</th><th>Status</th><th>Transfer Mechanism</th></tr></thead>
    <tbody>${subRows}</tbody>
  </table>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  exportAgreementsCsv,
  exportSubprocessorsCsv,
  exportObjectionsAndWaiversCsv,
  exportAuditCsv,
  renderSubprocessorNoticeMarkdown,
  renderLegalDpaA4Html,
  renderExecutiveCompliancePackA4Html
};
