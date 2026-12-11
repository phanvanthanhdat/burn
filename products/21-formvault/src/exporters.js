import { verifyAuditChain, sanitizeVaultKeyRecord } from './security.js';
import { hydrateSubmission, computeAnalyticsOverview } from './form-engine.js';

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function neutralizeCsvCell(value) {
  let s = Array.isArray(value) ? value.join('; ') : String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  const needsQuote = s.includes(',') || s.includes('"') || s.includes('\n') || s.includes('\r') || s.startsWith("'");
  if (needsQuote) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildUtf8BomCsvBuffer(headers, rows) {
  const lines = [headers.map(neutralizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(neutralizeCsvCell).join(','));
  }
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  return Buffer.concat([bom, Buffer.from(lines.join('\r\n') + '\r\n', 'utf8')]);
}

export function exportSubmissionsCsvBuffer(state, submissions, { masterSecret, decryptPii = true, forClientPortal = false } = {}) {
  const hydrated = submissions.map((s) => hydrateSubmission(state, s, { masterSecret, decryptPii, forClientPortal }));
  const dynamicKeys = new Set();
  for (const h of hydrated) {
    for (const k of Object.keys(h.data || {})) {
      dynamicKeys.add(k);
    }
  }
  const fieldCols = [...dynamicKeys].sort();
  const baseHeaders = forClientPortal
    ? ['submission_id', 'form_name', 'status', 'tags', 'utm_source', 'utm_campaign', 'created_at']
    : ['submission_id', 'form_id', 'form_name', 'spam_verdict', 'spam_score', 'status', 'assignee', 'tags', 'utm_source', 'utm_campaign', 'pii_shredded', 'created_at'];

  const headers = [...baseHeaders, ...fieldCols];
  const rows = hydrated.map((h) => {
    const baseRow = forClientPortal
      ? [
          h.id,
          h.formName,
          h.status,
          (h.tags || []).join('; '),
          h.utm?.source || '',
          h.utm?.campaign || '',
          h.createdAt
        ]
      : [
          h.id,
          h.formId,
          h.formName,
          h.spamVerdict,
          h.spamScore,
          h.status,
          h.assignee || '',
          (h.tags || []).join('; '),
          h.utm?.source || '',
          h.utm?.campaign || '',
          h.piiShredded ? 'yes' : 'no',
          h.createdAt
        ];
    const dynRow = fieldCols.map((k) => (h.data && h.data[k] !== undefined ? h.data[k] : ''));
    return [...baseRow, ...dynRow];
  });

  return buildUtf8BomCsvBuffer(headers, rows);
}

export function exportAuditCsvBuffer(auditLog = []) {
  const headers = ['seq', 'id', 'timestamp', 'action', 'actor', 'form_id', 'target_id', 'ip_hash', 'details', 'prev_hash', 'hash'];
  const rows = auditLog.map((e) => [
    e.seq,
    e.id,
    e.timestamp,
    e.action,
    e.actor,
    e.formId || '',
    e.targetId || '',
    e.ipHash || '',
    JSON.stringify(e.details || {}),
    e.prevHash,
    e.hash
  ]);
  return buildUtf8BomCsvBuffer(headers, rows);
}

export function renderExecutiveReportHtml(state) {
  const overview = computeAnalyticsOverview(state);
  const auditVerify = verifyAuditChain(state.auditLog || []);
  const generatedAt = new Date().toISOString();

  const formRows = overview.perForm
    .map(
      (f) => `<tr>
        <td><strong>${escapeHtml(f.name)}</strong><br/><span class="muted">${escapeHtml(f.formId)}</span></td>
        <td>${escapeHtml(f.clientName)}</td>
        <td><span class="pill">${escapeHtml(f.status)}</span></td>
        <td>${f.total}</td>
        <td>${f.clean}</td>
        <td>${f.quarantined}</td>
        <td>${f.won}</td>
      </tr>`
    )
    .join('');

  const recentAudit = (state.auditLog || [])
    .slice(-15)
    .reverse()
    .map(
      (e) => `<tr>
        <td>#${e.seq}</td>
        <td>${escapeHtml(e.timestamp)}</td>
        <td><code>${escapeHtml(e.action)}</code></td>
        <td>${escapeHtml(e.actor)}</td>
        <td><code>${escapeHtml(String(e.hash).slice(0, 16))}…</code></td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>FormVault Executive Lead &amp; Privacy Compliance Report</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 28px; background: #fff; line-height: 1.45; }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 22px; }
  .muted { color: #64748b; font-size: 12px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 22px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi .label { font-size: 11px; text-transform: uppercase; color: #475569; letter-spacing: 0.04em; }
  .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; color: #0f172a; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 22px; font-size: 12.5px; }
  th, td { border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }
  th { background: #f1f5f9; font-weight: 600; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #e0f2fe; color: #0369a1; font-size: 11px; font-weight: 600; }
  .badge-ok { background: #dcfce7; color: #166534; padding: 4px 10px; border-radius: 6px; font-weight: 600; font-size: 12px; }
  .badge-err { background: #fee2e2; color: #991b1b; padding: 4px 10px; border-radius: 6px; font-weight: 600; font-size: 12px; }
  code { font-family: Consolas, monospace; font-size: 11.5px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }
  h2 { font-size: 15px; margin: 18px 0 8px; border-left: 3px solid #2563eb; padding-left: 8px; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>FormVault Executive Lead &amp; Privacy Compliance Report</h1>
      <div class="muted">AES-256-GCM Encrypted Lead Vault · Zero-CAPTCHA Anti-Spam Shield · SHA-256 Audit Ledger</div>
    </div>
    <div style="text-align:right">
      <div class="${auditVerify.valid ? 'badge-ok' : 'badge-err'}">${auditVerify.valid ? 'AUDIT CHAIN VERIFIED' : 'AUDIT CHAIN TAMPERED'}</div>
      <div class="muted" style="margin-top:6px">Generated: ${escapeHtml(generatedAt)}</div>
    </div>
  </div>

  <div class="grid">
    <div class="kpi"><div class="label">Active Forms</div><div class="val">${overview.totals.activeForms} / ${overview.totals.forms}</div></div>
    <div class="kpi"><div class="label">Clean Leads</div><div class="val">${overview.totals.cleanLeads}</div></div>
    <div class="kpi"><div class="label">Spam Quarantined</div><div class="val">${overview.totals.quarantinedSpam} (${overview.totals.spamBlockRatePct}%)</div></div>
    <div class="kpi"><div class="label">Vault Key Version</div><div class="val">v${overview.totals.activeVaultKeyVersion}</div></div>
  </div>

  <h2>Form Conversion &amp; Anti-Spam Performance</h2>
  <table>
    <thead><tr><th>Form</th><th>Client</th><th>Status</th><th>Total</th><th>Clean</th><th>Spam</th><th>Won</th></tr></thead>
    <tbody>${formRows || '<tr><td colspan="7">No forms configured.</td></tr>'}</tbody>
  </table>

  <h2>Tamper-Evident Audit Chain Summary</h2>
  <p class="muted">Entries verified: <strong>${auditVerify.checked}</strong> · Head SHA-256: <code>${escapeHtml(auditVerify.headHash || 'N/A')}</code> · PII Records Shredded (GDPR/PDPD): <strong>${overview.totals.piiShredded}</strong></p>
  <table>
    <thead><tr><th>Seq</th><th>Timestamp</th><th>Action</th><th>Actor</th><th>Entry Hash</th></tr></thead>
    <tbody>${recentAudit || '<tr><td colspan="5">No audit entries.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

export function buildForensicBundle(state) {
  const auditVerification = verifyAuditChain(state.auditLog || []);
  const overview = computeAnalyticsOverview(state);
  return {
    product: 'FormVault',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    auditVerification,
    overview,
    vaultKeys: (state.vaultKeys || []).map(sanitizeVaultKeyRecord),
    forms: (state.forms || []).map((f) => ({
      id: f.id,
      name: f.name,
      clientName: f.clientName,
      status: f.status,
      retentionDays: f.retentionDays,
      piiFields: (f.fields || []).filter((fld) => fld.pii).map((fld) => fld.name)
    })),
    submissionsSummary: (state.submissions || []).map((s) => ({
      id: s.id,
      formId: s.formId,
      status: s.status,
      spamVerdict: s.spamVerdict,
      spamScore: s.spamScore,
      piiShredded: Boolean(s.piiShredded),
      encryptedPiiKeys: Object.keys(s.encryptedPii || {}),
      createdAt: s.createdAt
    })),
    auditLog: state.auditLog || []
  };
}

export function renderPrometheusMetrics(state) {
  const overview = computeAnalyticsOverview(state);
  const deliveries = state.webhookDeliveries || [];
  const whOk = deliveries.filter((d) => d.ok).length;
  const whFail = deliveries.filter((d) => !d.ok).length;
  const lines = [
    '# HELP formvault_forms_total Total configured forms',
    '# TYPE formvault_forms_total gauge',
    `formvault_forms_total ${overview.totals.forms}`,
    '# HELP formvault_submissions_total Total stored submissions by verdict',
    '# TYPE formvault_submissions_total gauge',
    `formvault_submissions_total{verdict="clean"} ${overview.totals.cleanLeads}`,
    `formvault_submissions_total{verdict="quarantined"} ${overview.totals.quarantinedSpam}`,
    '# HELP formvault_pii_shredded_total Total submissions whose PII has been erased',
    '# TYPE formvault_pii_shredded_total counter',
    `formvault_pii_shredded_total ${overview.totals.piiShredded}`,
    '# HELP formvault_vault_key_version Active AES-256-GCM vault key version',
    '# TYPE formvault_vault_key_version gauge',
    `formvault_vault_key_version ${overview.totals.activeVaultKeyVersion}`,
    '# HELP formvault_webhook_deliveries_total Webhook delivery counts by status',
    '# TYPE formvault_webhook_deliveries_total counter',
    `formvault_webhook_deliveries_total{status="success"} ${whOk}`,
    `formvault_webhook_deliveries_total{status="failed"} ${whFail}`,
    '# HELP formvault_audit_entries_total Total tamper-evident SHA-256 audit log entries',
    '# TYPE formvault_audit_entries_total counter',
    `formvault_audit_entries_total ${(state.auditLog || []).length}`
  ];
  return lines.join('\n') + '\n';
}
