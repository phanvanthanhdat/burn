'use strict';

const { toUtf8BomCsv, escapeHtml, verifyAuditChain } = require('./security');
const { evaluateCaseSla } = require('./jurisdiction-engine');
const { evaluateComplianceGate } = require('./governance-engine');

function exportCasesCsv(state) {
  const headers = [
    'CaseCode',
    'Jurisdiction',
    'Category',
    'Severity',
    'Status',
    'BoardAuditEscalated',
    'RecusalCount',
    'SubmittedAt',
    'AckDueAt',
    'AcknowledgedAt',
    'AckSlaStatus',
    'FeedbackDueAt',
    'ClosedAt',
    'FeedbackSlaStatus',
    'Outcome',
    'ZeroIpLogged',
  ];
  const rows = (state.cases || []).map((c) => {
    const sla = evaluateCaseSla(c);
    return [
      c.caseCode,
      c.jurisdiction,
      c.category,
      c.severity,
      c.status,
      c.boardAuditEscalated ? 'YES' : 'NO',
      c.recusals.length,
      c.submittedAt,
      c.ackDueAt,
      c.acknowledgedAt || '',
      sla.ackStatus,
      c.feedbackDueAt,
      c.closedAt || '',
      sla.feedbackStatus,
      c.outcome || '',
      c.zeroIpLogged ? 'TRUE' : 'FALSE',
    ];
  });
  return toUtf8BomCsv(headers, rows);
}

function exportRecusalsCsv(state) {
  const headers = ['CaseCode', 'InvestigatorId', 'Name', 'Title', 'Mode', 'Reason', 'RecusedAt'];
  const rows = [];
  for (const c of state.cases || []) {
    for (const r of c.recusals || []) {
      rows.push([c.caseCode, r.investigatorId, r.name, r.title, r.mode, r.reason, r.recusedAt]);
    }
  }
  return toUtf8BomCsv(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'Timestamp', 'Actor', 'Action', 'ResourceType', 'ResourceId', 'PrevHash', 'EntryHash'];
  const rows = (state.auditLog || []).map((e) => [
    e.seq,
    e.timestamp,
    e.actor,
    e.action,
    e.resourceType,
    e.resourceId,
    e.prevHash,
    e.entryHash,
  ]);
  return toUtf8BomCsv(headers, rows);
}

function renderBoardAuditHtmlPack(state) {
  const gate = evaluateComplianceGate(state);
  const audit = verifyAuditChain(state);
  const nowIso = new Date().toISOString();
  const totalRecusals = (state.cases || []).reduce((acc, c) => acc + (c.recusals ? c.recusals.length : 0), 0);
  const openRetaliation = (state.retaliationIncidents || []).filter((r) => r.status === 'open_escalated').length;

  const caseRows = (state.cases || [])
    .map((c) => {
      const sla = evaluateCaseSla(c);
      return `<tr>
        <td>${escapeHtml(c.caseCode)}</td>
        <td>${escapeHtml(c.jurisdiction)}</td>
        <td>${escapeHtml(c.category)}</td>
        <td>${escapeHtml(c.severity.toUpperCase())}</td>
        <td>${escapeHtml(c.status)}</td>
        <td>${c.boardAuditEscalated ? 'YES' : 'NO'}</td>
        <td>${escapeHtml(sla.ackStatus)}</td>
        <td>${escapeHtml(sla.feedbackStatus)}</td>
        <td>${escapeHtml(String(c.recusals.length))}</td>
        <td>${escapeHtml(c.outcome || 'Pending')}</td>
      </tr>`;
    })
    .join('\n');

  const certRows = (state.certificates || [])
    .slice(-15)
    .map(
      (cert) => `<tr>
        <td><code>${escapeHtml(cert.certId)}</code></td>
        <td>${escapeHtml(cert.version)}</td>
        <td><code>${escapeHtml(cert.kid)}</code></td>
        <td>${escapeHtml(cert.issuedAt)}</td>
        <td><code>${escapeHtml(cert.payloadSha256.slice(0, 20))}...</code></td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WhistleForge Board Audit Committee Compliance Pack — ${escapeHtml(state.workspace.name)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: "Segoe UI", Arial, sans-serif; color: #0f172a; line-height: 1.45; margin: 0; padding: 24px; background: #fff; }
  h1 { margin: 0 0 4px 0; font-size: 22px; color: #0f172a; }
  h2 { margin: 22px 0 8px 0; font-size: 15px; border-bottom: 2px solid #0f766e; padding-bottom: 4px; color: #0f766e; }
  .meta { color: #475569; font-size: 12px; margin-bottom: 16px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 16px; }
  .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .card .lbl { font-size: 11px; color: #475569; text-transform: uppercase; }
  .card .val { font-size: 18px; font-weight: 700; margin-top: 4px; }
  .allow { color: #0f766e; }
  .block { color: #b91c1c; }
  table { width: 100%; border-collapse: collapse; font-size: 11px; margin-top: 6px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; font-weight: 600; }
  .notice { border-left: 4px solid #0f766e; background: #f0fdfa; padding: 10px 12px; font-size: 12px; margin: 12px 0; }
  code { font-family: Consolas, monospace; font-size: 10px; }
</style>
</head>
<body>
  <h1>WhistleForge — Board Audit Committee &amp; Statutory Compliance Pack</h1>
  <div class="meta">
    Workspace: <strong>${escapeHtml(state.workspace.name)}</strong> |
    Frameworks: EU Directive (EU) 2019/1937, HinSchG, Loi Sapin II, US SOX &sect;301 &amp; &sect;806 |
    Generated: ${escapeHtml(nowIso)}
  </div>
  <div class="notice">
    <strong>Zero-Knowledge Anonymity Guarantee:</strong> This report contains zero whistleblower IP addresses, User-Agent strings, reporter identities, or unredacted narratives. All narratives are encrypted at rest under AES-256-GCM AAD envelope keys.
  </div>
  <div class="grid">
    <div class="card"><div class="lbl">Compliance Gate</div><div class="val ${gate.decision === 'ALLOW' ? 'allow' : 'block'}">${escapeHtml(gate.decision)}</div></div>
    <div class="card"><div class="lbl">Total Cases</div><div class="val">${escapeHtml(String(state.cases.length))}</div></div>
    <div class="card"><div class="lbl">Ethical Wall Recusals</div><div class="val">${escapeHtml(String(totalRecusals))}</div></div>
    <div class="card"><div class="lbl">Open Retaliation Alerts</div><div class="val">${escapeHtml(String(openRetaliation))}</div></div>
  </div>
  <h2>1. Anonymized Case Register &amp; Statutory SLA Scorecard (7d Ack / 90d Feedback)</h2>
  <table>
    <thead>
      <tr>
        <th>Case Code</th><th>Jurisdiction</th><th>Category</th><th>Severity</th><th>Status</th><th>Board/SOX</th><th>7d Ack SLA</th><th>Feedback SLA</th><th>COI Recusals</th><th>Outcome</th>
      </tr>
    </thead>
    <tbody>
      ${caseRows || '<tr><td colspan="10">No cases logged.</td></tr>'}
    </tbody>
  </table>
  <h2>2. Cryptographic Attestation Certificates (Ed25519 JWKS)</h2>
  <table>
    <thead>
      <tr><th>Certificate ID</th><th>Type</th><th>Key ID (kid)</th><th>Issued At</th><th>Payload SHA-256</th></tr>
    </thead>
    <tbody>
      ${certRows || '<tr><td colspan="5">No certificates issued.</td></tr>'}
    </tbody>
  </table>
  <h2>3. Tamper-Evident Audit Chain Proof</h2>
  <p style="font-size:12px;">
    Chain Status: <strong>${audit.valid ? 'VALID' : 'BROKEN'}</strong> |
    Total Entries: <strong>${escapeHtml(String(audit.total))}</strong> |
    Head SHA-256: <code>${escapeHtml(audit.headHash || '')}</code>
  </p>
</body>
</html>`;
}

module.exports = {
  exportCasesCsv,
  exportRecusalsCsv,
  exportAuditCsv,
  renderBoardAuditHtmlPack,
};
