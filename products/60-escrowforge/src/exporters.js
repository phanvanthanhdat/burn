'use strict';

const { buildBomCsv, escapeHtml } = require('./security');
const { evaluateContinuityGate } = require('./waiver-engine');

function exportDepositsCsv(store) {
  const headers = [
    'Deposit Number',
    'Agreement ID',
    'Release Tag',
    'Git Commit SHA',
    'Verification Status',
    'Verified Level',
    'File Count',
    'Size Bytes',
    'Split Custody',
    'Manifest SHA-256',
    'Deposited By',
    'Deposited At',
    'Certificate ID',
  ];
  const rows = store.state.deposits.map((d) => [
    d.depositNumber,
    d.agreementId,
    d.releaseTag,
    d.gitCommitSha,
    d.verificationStatus,
    d.verifiedLevel || 'none',
    d.fileCount,
    d.totalSizeBytes,
    d.splitCustody && d.splitCustody.enabled ? `${d.splitCustody.threshold}-of-${d.splitCustody.totalShares}` : 'standard',
    d.manifestSha256,
    d.depositedBy,
    d.depositedAt,
    d.certificate ? d.certificate.certId : '',
  ]);
  return buildBomCsv(headers, rows);
}

function exportAgreementsCsv(store) {
  const headers = [
    'Agreement ID',
    'Name',
    'Depositor',
    'Application',
    'Type',
    'Cadence Days',
    'Required Verification',
    'Dispute Window Days',
    'Split Custody',
    'Legal Hold',
    'ACV USD',
    'Status',
  ];
  const rows = store.state.agreements.map((a) => [
    a.id,
    a.name,
    a.depositorName,
    a.applicationName,
    a.agreementType,
    a.depositCadenceDays,
    a.requiredVerificationLevel,
    a.disputeWindowDays,
    a.splitCustody ? `${a.splitThreshold}-of-${a.splitTotalShares}` : 'none',
    a.legalHold ? 'YES' : 'NO',
    ((Number(a.annualContractValueCents) || 0) / 100).toFixed(2),
    a.status,
  ]);
  return buildBomCsv(headers, rows);
}

function exportReleasesCsv(store) {
  const headers = [
    'Release Number',
    'Agreement ID',
    'Beneficiary',
    'Deposit Number',
    'Trigger Type',
    'Status',
    'Requested At',
    'Notice Deadline At',
    'Executed At',
    'Cert ID',
  ];
  const rows = store.state.releaseRequests.map((r) => [
    r.releaseNumber,
    r.agreementId,
    r.beneficiaryName,
    r.depositNumber,
    r.triggerType,
    r.status,
    r.requestedAt,
    r.noticeDeadlineAt,
    r.executedAt || '',
    r.certificate ? r.certificate.certId : '',
  ]);
  return buildBomCsv(headers, rows);
}

function renderContinuityPackHtml(store) {
  const gate = evaluateContinuityGate(store);
  const auditCheck = store.verifyAuditChain();
  const latestPosture = store.state.postureCerts[store.state.postureCerts.length - 1] || null;
  const totalArrUsd = (
    store.state.beneficiaries
      .filter((b) => b.status === 'active')
      .reduce((s, b) => s + (Number(b.arrCoveredCents) || 0), 0) / 100
  ).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });

  const agrRows = store.state.agreements.map((a) => `
    <tr>
      <td>${escapeHtml(a.id)}</td>
      <td>${escapeHtml(a.name)}</td>
      <td>${escapeHtml(a.depositorName)}</td>
      <td>${escapeHtml(a.requiredVerificationLevel)}</td>
      <td>${escapeHtml(String(a.depositCadenceDays))}d</td>
      <td>${escapeHtml(a.splitCustody ? `${a.splitThreshold}-of-${a.splitTotalShares} Shamir` : 'Vault KEK')}</td>
      <td>${escapeHtml(a.legalHold ? 'LEGAL HOLD' : a.status.toUpperCase())}</td>
    </tr>`).join('');

  const depRows = store.state.deposits.map((d) => `
    <tr>
      <td>${escapeHtml(d.depositNumber)}</td>
      <td>${escapeHtml(d.agreementId)}</td>
      <td>${escapeHtml(d.releaseTag)}</td>
      <td>${escapeHtml(d.verificationStatus)} (${escapeHtml(d.verifiedLevel || 'pending')})</td>
      <td>${escapeHtml(String(d.fileCount))}</td>
      <td><code>${escapeHtml(d.manifestSha256.slice(0, 16))}…</code></td>
      <td><code>${escapeHtml(d.certificate ? d.certificate.certId : '-')}</code></td>
    </tr>`).join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>EscrowForge — Enterprise Tech Escrow Continuity Compliance Pack</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-body">
  <main class="print-sheet">
    <h1>${escapeHtml(store.state.workspaceName)} — Enterprise Continuity Pack</h1>
    <p class="muted">Generated ${escapeHtml(new Date().toISOString())} · SOC2 A1.2 / EU DORA ICT Exit Strategy / Banking Vendor Continuity</p>
    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Readiness Score</div><div class="kpi-val">${escapeHtml(String(gate.score))}/100 (${escapeHtml(gate.verdict)})</div></div>
      <div class="kpi"><div class="kpi-label">Active Agreements</div><div class="kpi-val">${escapeHtml(String(store.state.agreements.length))}</div></div>
      <div class="kpi"><div class="kpi-label">Enterprise ARR Protected</div><div class="kpi-val">$${escapeHtml(totalArrUsd)}</div></div>
      <div class="kpi"><div class="kpi-label">Audit Chain Integrity</div><div class="kpi-val">${escapeHtml(auditCheck.valid ? `VERIFIED (${auditCheck.totalEntries})` : 'BROKEN')}</div></div>
    </div>
    <h2>Escrow Agreements &amp; Custody Policies</h2>
    <table>
      <thead><tr><th>ID</th><th>Agreement</th><th>Depositor</th><th>Tier</th><th>Cadence</th><th>Custody</th><th>Status</th></tr></thead>
      <tbody>${agrRows}</tbody>
    </table>
    <h2>Verified Release Deposits (Ed25519 ESDP1 / ESVR1 Sealed)</h2>
    <table>
      <thead><tr><th>Deposit #</th><th>Agreement</th><th>Tag</th><th>Verification</th><th>Files</th><th>Manifest SHA</th><th>Cert</th></tr></thead>
      <tbody>${depRows}</tbody>
    </table>
    <h2>Cryptographic Posture Attestation</h2>
    <p>Active JWKS Key ID: <code>${escapeHtml(store.state.signingKeys.active.kid)}</code> · Latest ESPS1 Cert: <code>${escapeHtml(latestPosture ? latestPosture.certId : 'Pending Sweep')}</code></p>
  </main>
</body>
</html>`;
}

function buildForensicBundleJson(store) {
  const audit = store.verifyAuditChain();
  const gate = evaluateContinuityGate(store);
  return {
    exportedAt: new Date().toISOString(),
    workspaceName: store.state.workspaceName,
    jwks: store.getJwks(),
    continuityGate: gate,
    auditVerification: audit,
    agreements: store.state.agreements.map((a) => ({
      id: a.id,
      name: a.name,
      depositorName: a.depositorName,
      applicationName: a.applicationName,
      agreementType: a.agreementType,
      depositCadenceDays: a.depositCadenceDays,
      requiredVerificationLevel: a.requiredVerificationLevel,
      disputeWindowDays: a.disputeWindowDays,
      splitCustody: a.splitCustody,
      legalHold: a.legalHold,
      policySha256: a.policySha256,
      status: a.status,
    })),
    deposits: store.state.deposits.map((d) => ({
      id: d.id,
      depositNumber: d.depositNumber,
      agreementId: d.agreementId,
      releaseTag: d.releaseTag,
      gitCommitSha: d.gitCommitSha,
      manifestSha256: d.manifestSha256,
      verificationStatus: d.verificationStatus,
      verifiedLevel: d.verifiedLevel,
      certificate: d.certificate,
    })),
    verifications: store.state.verifications,
    releaseRequests: store.state.releaseRequests.map((r) => ({
      id: r.id,
      releaseNumber: r.releaseNumber,
      agreementId: r.agreementId,
      beneficiaryName: r.beneficiaryName,
      triggerType: r.triggerType,
      status: r.status,
      requestedAt: r.requestedAt,
      noticeDeadlineAt: r.noticeDeadlineAt,
      executedAt: r.executedAt,
      certificate: r.certificate,
    })),
    waivers: store.state.waivers,
    postureCertificates: store.state.postureCerts.slice(-5),
    auditLog: store.state.auditLog,
  };
}

function renderPrometheusMetrics(store) {
  const gate = evaluateContinuityGate(store);
  const verified = store.state.deposits.filter((d) => d.verificationStatus === 'VERIFIED').length;
  const openReleases = store.state.releaseRequests.filter((r) => ['PENDING_NOTICE', 'DISPUTED', 'ARBITRATION_GRANTED'].includes(r.status)).length;
  const legalHolds = store.state.agreements.filter((a) => a.legalHold).length;
  return [
    '# HELP escrowforge_readiness_score Overall escrow continuity readiness score (0-100)',
    '# TYPE escrowforge_readiness_score gauge',
    `escrowforge_readiness_score ${gate.score}`,
    '# HELP escrowforge_agreements_total Total configured escrow agreements',
    '# TYPE escrowforge_agreements_total gauge',
    `escrowforge_agreements_total ${store.state.agreements.length}`,
    '# HELP escrowforge_beneficiaries_total Total enrolled enterprise beneficiaries',
    '# TYPE escrowforge_beneficiaries_total gauge',
    `escrowforge_beneficiaries_total ${store.state.beneficiaries.length}`,
    '# HELP escrowforge_deposits_total Total release deposits sealed in vault',
    '# TYPE escrowforge_deposits_total counter',
    `escrowforge_deposits_total ${store.state.deposits.length}`,
    '# HELP escrowforge_deposits_verified_total Total independently verified escrow deposits',
    '# TYPE escrowforge_deposits_verified_total gauge',
    `escrowforge_deposits_verified_total ${verified}`,
    '# HELP escrowforge_release_requests_open Open beneficiary release trigger requests',
    '# TYPE escrowforge_release_requests_open gauge',
    `escrowforge_release_requests_open ${openReleases}`,
    '# HELP escrowforge_legal_holds_active Agreements currently under legal hold',
    '# TYPE escrowforge_legal_holds_active gauge',
    `escrowforge_legal_holds_active ${legalHolds}`,
    '# HELP escrowforge_audit_entries_total Immutable hash-chained audit entries',
    '# TYPE escrowforge_audit_entries_total counter',
    `escrowforge_audit_entries_total ${store.state.auditLog.length}`,
    '',
  ].join('\n');
}

module.exports = {
  exportDepositsCsv,
  exportAgreementsCsv,
  exportReleasesCsv,
  renderContinuityPackHtml,
  buildForensicBundleJson,
  renderPrometheusMetrics,
};
