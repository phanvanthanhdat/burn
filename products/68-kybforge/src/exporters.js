'use strict';

const { toUtf8BomCsv, escapeHtml, verifyAuditChain, getJwks } = require('./security');
const { scanPeriodicRadar } = require('./radar-engine');

function exportApplicationsCsv(state) {
  const headers = [
    'Application ID',
    'Legal Name',
    'Incorporation Country',
    'Operating Country',
    'Tax ID Type',
    'Tax ID',
    'LEI',
    'MCC',
    'Status',
    'Risk Score',
    'Risk Tier',
    'Diligence Level',
    'Periodic Review Due',
    'Approval Cert ID',
  ];
  const rows = state.applications.map((a) => {
    const risk = a.lastAssessment && a.lastAssessment.risk ? a.lastAssessment.risk : {};
    return [
      a.id,
      a.legalName,
      a.incorporationCountry,
      a.operatingCountry,
      a.taxIdType,
      a.taxId,
      a.lei || '',
      a.mcc,
      a.status,
      risk.score ?? '',
      risk.riskTier || '',
      risk.diligenceLevel || '',
      a.periodicReviewDueAt || '',
      a.approvalCertificateId || '',
    ];
  });
  return toUtf8BomCsv(headers, rows);
}

function exportUboRegistryCsv(state) {
  const headers = [
    'Node ID',
    'Name',
    'Node Type',
    'Country',
    'Role',
    'Control Person',
    'PEP',
    'Sanctioned',
    'ID Verified',
    'Application ID',
  ];
  const rows = state.uboNodes.map((n) => [
    n.id,
    n.name,
    n.nodeType,
    n.country,
    n.role,
    n.isControlPerson ? 'YES' : 'NO',
    n.pep ? 'YES' : 'NO',
    n.sanctioned ? 'YES' : 'NO',
    n.idVerified ? 'YES' : 'NO',
    n.applicationId || '',
  ]);
  return toUtf8BomCsv(headers, rows);
}

function exportRadarCsv(state) {
  const radar = scanPeriodicRadar(state);
  const headers = ['Category', 'Application ID', 'Legal Name', 'Risk Tier / Detail', 'Due / Triggered At', 'Days Overdue'];
  const rows = [];
  for (const r of radar.overdueReviews) {
    rows.push(['OVERDUE_REVIEW', r.applicationId, r.legalName, r.riskTier, r.periodicReviewDueAt, r.daysOverdue]);
  }
  for (const r of radar.dueSoonReviews) {
    rows.push(['DUE_SOON', r.applicationId, r.legalName, r.riskTier, r.periodicReviewDueAt, -r.daysRemaining]);
  }
  for (const p of radar.openPkycAlerts) {
    rows.push(['PKYC_ALERT', p.applicationId, p.legalName, `${p.triggerType}: ${p.summary}`, p.triggeredAt, '']);
  }
  return toUtf8BomCsv(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'Timestamp', 'Actor', 'Action', 'Resource Type', 'Resource ID', 'Entry Hash'];
  const rows = state.auditLog.map((e) => [
    e.seq,
    e.timestamp,
    e.actor,
    e.action,
    e.resourceType,
    e.resourceId,
    e.entryHash,
  ]);
  return toUtf8BomCsv(headers, rows);
}

function renderRegulatoryExaminationPackHtml(state) {
  const audit = verifyAuditChain(state);
  const radar = scanPeriodicRadar(state);
  const jwks = getJwks(state);
  const generatedAt = new Date().toISOString();

  const appRows = state.applications
    .map((a) => {
      const risk = a.lastAssessment ? a.lastAssessment.risk : { score: 0, riskTier: 'UNKNOWN', diligenceLevel: 'N/A' };
      return `<tr>
        <td>${escapeHtml(a.id)}</td>
        <td>${escapeHtml(a.legalName)}</td>
        <td>${escapeHtml(a.incorporationCountry)} / ${escapeHtml(a.operatingCountry)}</td>
        <td>${escapeHtml(a.taxIdType)}: ${escapeHtml(a.taxId)}</td>
        <td>${escapeHtml(a.status)}</td>
        <td>${escapeHtml(risk.riskTier)} (${escapeHtml(risk.score)})</td>
        <td>${escapeHtml(a.periodicReviewDueAt || 'N/A')}</td>
        <td>${escapeHtml(a.approvalCertificateId || a.decisionCertificateId || 'Pending')}</td>
      </tr>`;
    })
    .join('\n');

  const waiverRows = state.waivers
    .map(
      (w) => `<tr>
        <td>${escapeHtml(w.id)}</td>
        <td>${escapeHtml(w.legalName)}</td>
        <td>${escapeHtml(w.status)}</td>
        <td>$${escapeHtml((w.monthlyVolumeCapCents / 100).toLocaleString('en-US'))}</td>
        <td>${escapeHtml(w.requestedBy)} / ${escapeHtml(w.approvedBy || 'Pending')}</td>
        <td>${escapeHtml(w.expiresAt)}</td>
      </tr>`
    )
    .join('\n');

  const keyRows = jwks.keys
    .map(
      (k) => `<tr>
        <td>${escapeHtml(k.kid)}</td>
        <td>${escapeHtml(k.alg)}</td>
        <td>${escapeHtml(k.status)}</td>
        <td>${escapeHtml(k.createdAt)}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>KYBForge BSA/AML Regulatory Examination Pack</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body class="print-pack">
<main class="container-narrow">
  <header class="card">
    <h1>KYBForge BSA/AML &amp; FinCEN CDD Regulatory Examination Pack</h1>
    <p>Generated: ${escapeHtml(generatedAt)} | Audit Chain Integrity: ${escapeHtml(audit.valid ? 'VERIFIED' : 'BROKEN')} (${escapeHtml(audit.total)} entries)</p>
    <p class="mono">Audit Head SHA-256: ${escapeHtml(audit.headHash)}</p>
  </header>

  <section class="card">
    <h2>1. Executive KYB Program Summary</h2>
    <p>Total Applications: ${escapeHtml(state.applications.length)} | Approved: ${escapeHtml(state.applications.filter((a) => a.status === 'APPROVED').length)} | Overdue Reviews: ${escapeHtml(radar.summary.overdueCount)} | Open pKYC Alerts: ${escapeHtml(radar.summary.openPkycAlertsCount)}</p>
  </section>

  <section class="card">
    <h2>2. Business Onboarding &amp; Risk Register</h2>
    <table>
      <thead>
        <tr><th>ID</th><th>Legal Name</th><th>Jurisdiction</th><th>Tax ID</th><th>Status</th><th>AML Risk</th><th>Next Review</th><th>Ed25519 Cert</th></tr>
      </thead>
      <tbody>${appRows}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>3. Dual-Control Risk Waivers</h2>
    <table>
      <thead>
        <tr><th>Waiver ID</th><th>Business</th><th>Status</th><th>Monthly Cap</th><th>Requester / Approver</th><th>Expires</th></tr>
      </thead>
      <tbody>${waiverRows || '<tr><td colspan="6">No active risk waivers.</td></tr>'}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>4. Ed25519 JWKS Cryptographic Trust Anchors</h2>
    <table>
      <thead>
        <tr><th>Key ID</th><th>Algorithm</th><th>Status</th><th>Created At</th></tr>
      </thead>
      <tbody>${keyRows}</tbody>
    </table>
  </section>
</main>
</body>
</html>`;
}

module.exports = {
  exportApplicationsCsv,
  exportUboRegistryCsv,
  exportRadarCsv,
  exportAuditCsv,
  renderRegulatoryExaminationPackHtml,
};
