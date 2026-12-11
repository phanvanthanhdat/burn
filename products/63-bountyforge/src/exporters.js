'use strict';

const { evaluateVdpGate } = require('./governance-engine');
const { getHallOfFame } = require('./bounty-engine');

const UTF8_BOM = '\uFEFF';

function neutralizeCsvFormula(val) {
  const str = String(val === null || val === undefined ? '' : val);
  if (/^[=+\-@\t\r]/.test(str)) {
    return `'${str}`;
  }
  return str;
}

function csvCell(val) {
  const safe = neutralizeCsvFormula(val);
  if (safe.includes(',') || safe.includes('"') || safe.includes('\n') || safe.includes('\r')) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function toBomCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportReportsCsv(state) {
  const headers = [
    'Report ID',
    'Program ID',
    'Researcher',
    'Title',
    'Target Asset',
    'In Scope',
    'Status',
    'Severity',
    'CVSS Score',
    'CVSS Vector',
    'CWE',
    'CVE',
    'Submitted At',
    'Disclosure Due At',
    'Resolved At'
  ];
  const rows = state.reports.map((r) => [
    r.id,
    r.programId,
    r.researcherHandle,
    r.title,
    r.targetAsset,
    r.scopeEvaluation && r.scopeEvaluation.inScope ? 'YES' : 'NO',
    r.status,
    r.severity || '',
    r.cvss ? r.cvss.baseScore : '',
    r.cvss ? r.cvss.vector : '',
    r.cweId || '',
    r.cveId || '',
    r.submittedAt || '',
    r.disclosureDueAt || '',
    r.resolvedAt || ''
  ]);
  return toBomCsv(headers, rows);
}

function exportPayoutsCsv(state) {
  const headers = [
    'Payout ID',
    'Report ID',
    'Researcher Handle',
    'Tax Form',
    'Tax Verified',
    'Severity',
    'Amount Cents',
    'Amount Display',
    'Currency',
    'Status',
    'Proposed By',
    'Approved By',
    'Settled At',
    'Cert ID'
  ];
  const rows = state.bountyPayouts.map((p) => {
    const res = state.researchers.find((r) => r.id === p.researcherId);
    return [
      p.id,
      p.reportId,
      p.researcherHandle,
      res ? res.taxFormType : '',
      res && res.taxFormVerified ? 'YES' : 'NO',
      p.severity || '',
      p.amountCents,
      (p.amountCents / 100).toFixed(2),
      p.currency,
      p.status,
      p.proposedBy || '',
      p.approvedBy || '',
      p.settledAt || '',
      p.certId || ''
    ];
  });
  return toBomCsv(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor Email', 'Actor Role', 'Resource Type', 'Resource ID', 'Entry Hash'];
  const rows = state.auditLog.map((e) => [
    e.seq,
    e.timestamp,
    e.action,
    e.actorEmail,
    e.actorRole,
    e.resourceType,
    e.resourceId,
    e.entryHash
  ]);
  return toBomCsv(headers, rows);
}

function escapeHtml(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderExecutiveA4PackHtml(state) {
  const gate = evaluateVdpGate(state, {});
  const hof = getHallOfFame(state);
  const totalSettledCents = state.bountyPayouts
    .filter((p) => p.status === 'settled')
    .reduce((acc, p) => acc + p.amountCents, 0);

  const reportRows = state.reports
    .map((r) => `<tr>
      <td>${escapeHtml(r.id)}</td>
      <td>${escapeHtml(r.title)}</td>
      <td>${escapeHtml(r.researcherHandle)}</td>
      <td>${escapeHtml(r.severity || 'pending')}</td>
      <td>${escapeHtml(r.cvss ? r.cvss.baseScore : '-')}</td>
      <td>${escapeHtml(r.status)}</td>
      <td>${escapeHtml(r.cveId || '-')}</td>
    </tr>`)
    .join('');

  const hofRows = hof
    .map((h, idx) => `<tr>
      <td>#${idx + 1}</td>
      <td>${escapeHtml(h.handle)}</td>
      <td>${escapeHtml(h.displayName)}</td>
      <td>${escapeHtml(h.validReportsCount)}</td>
      <td>${escapeHtml(h.reputationPoints)} pts</td>
    </tr>`)
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>BountyForge — Executive ISO 29147 / SOC2 CC7.1 VDP Compliance Pack</title>
  <style>
    @page { size: A4; margin: 18mm; }
    body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; line-height: 1.5; max-width: 900px; margin: 0 auto; padding: 24px; }
    h1 { font-size: 22px; margin-bottom: 4px; color: #0f172a; }
    h2 { font-size: 15px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 22px; }
    .meta { color: #475569; font-size: 13px; margin-bottom: 18px; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 12px; background: #f8fafc; }
    .kpi-label { font-size: 11px; text-transform: uppercase; color: #64748b; }
    .kpi-val { font-size: 18px; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; }
    .badge-pass { color: #166534; font-weight: 700; }
    .badge-fail { color: #991b1b; font-weight: 700; }
  </style>
</head>
<body>
  <h1>${escapeHtml(state.workspace.organizationName)} — VDP &amp; Bug Bounty Audit Pack</h1>
  <div class="meta">Generated by BountyForge | ISO/IEC 29147 &middot; ISO/IEC 30111 &middot; RFC 9116 &middot; SOC2 CC7.1 | Active Ed25519 Kid: ${escapeHtml(state.crypto.activeSigningKid)}</div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-label">VDP Gate Status</div><div class="kpi-val ${gate.passed ? 'badge-pass' : 'badge-fail'}">${escapeHtml(gate.status)} (${escapeHtml(gate.complianceScore)}/100)</div></div>
    <div class="kpi"><div class="kpi-label">Total Reports</div><div class="kpi-val">${escapeHtml(state.reports.length)}</div></div>
    <div class="kpi"><div class="kpi-label">Settled Bounties</div><div class="kpi-val">$${escapeHtml((totalSettledCents / 100).toFixed(2))}</div></div>
    <div class="kpi"><div class="kpi-label">Signed Certificates</div><div class="kpi-val">${escapeHtml(state.certificates.length)}</div></div>
  </div>
  <h2>Vulnerability Reports Ledger</h2>
  <table>
    <thead><tr><th>ID</th><th>Title</th><th>Researcher</th><th>Severity</th><th>CVSS</th><th>Status</th><th>CVE</th></tr></thead>
    <tbody>${reportRows || '<tr><td colspan="7">No reports recorded</td></tr>'}</tbody>
  </table>
  <h2>Security Researcher Hall of Fame</h2>
  <table>
    <thead><tr><th>Rank</th><th>Handle</th><th>Name</th><th>Valid Findings</th><th>Reputation</th></tr></thead>
    <tbody>${hofRows || '<tr><td colspan="5">No credited researchers yet</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  neutralizeCsvFormula,
  exportReportsCsv,
  exportPayoutsCsv,
  exportAuditCsv,
  escapeHtml,
  renderExecutiveA4PackHtml
};
