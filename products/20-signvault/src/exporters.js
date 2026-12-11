import { verifyAuditChain, buildJwks } from './security.js';
import { escapeHtml } from './template-engine.js';
import { sanitizeEnvelopeForAdmin } from './envelope-engine.js';

const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

function csvCell(val) {
  let str = val === null || val === undefined ? '' : String(val);
  if (FORMULA_PREFIX_RE.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

function buildUtf8BomCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  const bodyBuf = Buffer.from(lines.join('\r\n') + '\r\n', 'utf8');
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), bodyBuf]);
}

export function exportEnvelopesCsv(envelopes = []) {
  const headers = [
    'Envelope ID',
    'Title',
    'Status',
    'Routing Mode',
    'Template ID',
    'Template Version',
    'Signers Total',
    'Signers Completed',
    'Document SHA-256',
    'Executed SHA-256',
    'Certificate ID',
    'Created At',
    'Sent At',
    'Completed At',
    'Expires At'
  ];
  const rows = envelopes.map((e) => {
    const signers = (e.signers || []).filter((s) => s.recipientType !== 'cc');
    const signedCount = signers.filter((s) => s.status === 'signed').length;
    return [
      e.id,
      e.title,
      e.status,
      e.routingMode,
      e.templateId || '',
      e.templateVersion || '',
      signers.length,
      signedCount,
      e.documentSha256 || '',
      e.executedContentSha256 || '',
      e.certificate ? e.certificate.payload.certificateId : '',
      e.createdAt || '',
      e.sentAt || '',
      e.completedAt || '',
      e.expiresAt || ''
    ];
  });
  return buildUtf8BomCsv(headers, rows);
}

export function exportAuditCsv(auditLog = []) {
  const headers = [
    'Sequence',
    'Event ID',
    'Timestamp',
    'Action',
    'Actor',
    'Envelope ID',
    'Target ID',
    'IP',
    'Details',
    'Prev Hash',
    'Entry Hash'
  ];
  const rows = auditLog.map((a) => [
    a.sequence,
    a.id,
    a.timestamp,
    a.action,
    a.actor,
    a.envelopeId || '',
    a.targetId || '',
    a.ip || '',
    JSON.stringify(a.details || {}),
    a.prevHash,
    a.entryHash
  ]);
  return buildUtf8BomCsv(headers, rows);
}

export function renderExecutedContractHtml(envelope) {
  const signersHtml = (envelope.signers || [])
    .map((s) => {
      const fieldsRows = Object.entries(s.fieldValues || {})
        .filter(([k]) => k !== 'signature')
        .map(([k, v]) => `<tr><td class="muted">${escapeHtml(k)}</td><td>${escapeHtml(v)}</td></tr>`)
        .join('');
      const sigVisual = s.signature && s.signature.svgMarkup
        ? `<div class="sig-box">${s.signature.svgMarkup}</div>`
        : `<div class="sig-pending">Status: ${escapeHtml(s.status)}</div>`;
      return `
        <div class="signer-card">
          <div class="signer-head">
            <div>
              <strong>${escapeHtml(s.name)}</strong>
              <span class="badge">${escapeHtml(s.role)} · Order #${escapeHtml(s.routingOrder)}</span>
            </div>
            <span class="status status-${escapeHtml(s.status)}">${escapeHtml(s.status.toUpperCase())}</span>
          </div>
          <div class="signer-meta">
            <span>Email: ${escapeHtml(s.email)}</span>
            ${s.title ? `<span>Title: ${escapeHtml(s.title)}</span>` : ''}
            ${s.company ? `<span>Company: ${escapeHtml(s.company)}</span>` : ''}
          </div>
          ${sigVisual}
          ${fieldsRows ? `<table class="mini-table"><tbody>${fieldsRows}</tbody></table>` : ''}
          ${
            s.evidence
              ? `<div class="evidence">
                  <div><strong>Signed At:</strong> ${escapeHtml(s.evidence.signedAt)} · <strong>IP:</strong> ${escapeHtml(s.evidence.ip)}</div>
                  <div class="mono">Signature SHA-256: ${escapeHtml(s.evidence.signatureSha256)}</div>
                  <div class="mono">Consent Proof SHA-256: ${escapeHtml(s.evidence.consentSha256)}</div>
                </div>`
              : ''
          }
        </div>`;
    })
    .join('\n');

  const cert = envelope.certificate;
  const certSection = cert
    ? `
      <section class="certificate-box">
        <div class="cert-header">
          <div>
            <h2>Cryptographic Certificate of Completion (Ed25519 / SV1)</h2>
            <p class="muted">Offline-verifiable asymmetric seal via SignVault JWKS (/.well-known/signvault-keys.json)</p>
          </div>
          <span class="seal-badge">ED25519 SEALED</span>
        </div>
        <table class="cert-table">
          <tbody>
            <tr><th>Certificate ID</th><td class="mono">${escapeHtml(cert.payload.certificateId)}</td></tr>
            <tr><th>Envelope ID</th><td class="mono">${escapeHtml(cert.payload.envelopeId)}</td></tr>
            <tr><th>Completed At (UTC)</th><td>${escapeHtml(cert.payload.completedAt)}</td></tr>
            <tr><th>Document SHA-256</th><td class="mono">${escapeHtml(cert.payload.documentSha256)}</td></tr>
            <tr><th>Executed Content SHA-256</th><td class="mono">${escapeHtml(cert.payload.executedContentSha256)}</td></tr>
            <tr><th>Audit Chain Head Hash</th><td class="mono">${escapeHtml(cert.payload.auditHeadHash)} (${escapeHtml(cert.payload.auditEventCount)} events)</td></tr>
            <tr><th>Signing Key ID / Fingerprint</th><td class="mono">${escapeHtml(cert.seal.keyId)} · ${escapeHtml(cert.seal.fingerprint)}</td></tr>
            <tr><th>Ed25519 Signature (Base64URL)</th><td class="mono break-all">${escapeHtml(cert.seal.signature)}</td></tr>
          </tbody>
        </table>
      </section>`
    : `<section class="certificate-box draft-note"><strong>Not Yet Sealed:</strong> This document is currently in <code>${escapeHtml(envelope.status)}</code> status. An Ed25519 Certificate of Completion will be generated automatically once all required signers complete execution.</section>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>${escapeHtml(envelope.title)} — SignVault Executed Agreement</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: Georgia, "Times New Roman", serif; color: #0f172a; margin: 0; padding: 24px; background: #f8fafc; line-height: 1.55; }
  .sheet { max-width: 820px; margin: 0 auto; background: #fff; padding: 36px 42px; border: 1px solid #cbd5e1; box-shadow: 0 8px 30px rgba(15,23,42,0.08); }
  .doc-header { border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 22px; display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; }
  .doc-header h1 { margin: 0 0 6px; font-size: 22px; }
  .doc-meta { font-family: Inter, system-ui, sans-serif; font-size: 12px; color: #475569; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; }
  .break-all { word-break: break-all; }
  .contract-body { font-size: 14px; margin-bottom: 28px; }
  .contract-body h2 { font-size: 17px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin-top: 20px; }
  .contract-body h3 { font-size: 15px; margin-top: 16px; }
  .signers-grid { display: grid; grid-template-columns: 1fr; gap: 14px; margin-top: 18px; }
  .signer-card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; font-family: Inter, system-ui, sans-serif; break-inside: avoid; }
  .signer-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
  .signer-meta { display: flex; gap: 14px; flex-wrap: wrap; font-size: 12px; color: #475569; margin-bottom: 10px; }
  .badge { background: #e2e8f0; color: #1e293b; font-size: 11px; padding: 2px 7px; border-radius: 999px; margin-left: 6px; }
  .status { font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 999px; }
  .status-signed { background: #dcfce7; color: #166534; }
  .status-sent, .status-viewed, .status-pending { background: #fef3c7; color: #92400e; }
  .status-declined { background: #fee2e2; color: #991b1b; }
  .sig-box { border: 1px dashed #94a3b8; border-radius: 6px; padding: 8px; background: #f8fafc; margin: 8px 0; max-width: 440px; }
  .sig-box svg { max-width: 100%; height: auto; display: block; }
  .sig-pending { font-style: italic; color: #64748b; padding: 10px 0; }
  .mini-table, .cert-table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  .mini-table td, .cert-table td, .cert-table th { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; }
  .cert-table th { width: 220px; background: #f8fafc; color: #334155; }
  .evidence { margin-top: 8px; padding-top: 8px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #334155; }
  .certificate-box { margin-top: 28px; border: 2px solid #0f172a; border-radius: 8px; padding: 18px; font-family: Inter, system-ui, sans-serif; break-inside: avoid; }
  .cert-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
  .cert-header h2 { margin: 0; font-size: 16px; }
  .seal-badge { background: #0f172a; color: #34d399; font-weight: 700; font-size: 11px; padding: 5px 10px; border-radius: 6px; letter-spacing: 0.04em; }
  .muted { color: #64748b; font-size: 12px; margin: 4px 0 0; }
  .draft-note { border-style: dashed; border-color: #94a3b8; background: #f8fafc; }
  @media print { body { background: #fff; padding: 0; } .sheet { border: none; box-shadow: none; padding: 0; } }
</style>
</head>
<body>
  <div class="sheet">
    <div class="doc-header">
      <div>
        <h1>${escapeHtml(envelope.title)}</h1>
        <div class="doc-meta">
          Envelope ID: <span class="mono">${escapeHtml(envelope.id)}</span> · Status: <strong>${escapeHtml(envelope.status.toUpperCase())}</strong> · Routing: ${escapeHtml(envelope.routingMode)}
        </div>
        <div class="doc-meta">Document SHA-256: <span class="mono">${escapeHtml(envelope.documentSha256)}</span></div>
      </div>
      <div class="doc-meta" style="text-align:right;">
        <strong>SignVault Legal Execution</strong><br/>
        Generated ${escapeHtml(new Date().toISOString().slice(0, 19).replace('T', ' '))} UTC
      </div>
    </div>

    <div class="contract-body">
      ${envelope.renderedHtml}
    </div>

    <section>
      <h2 style="font-family: Inter, system-ui, sans-serif; font-size: 16px; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px;">Execution & Signature Blocks</h2>
      <div class="signers-grid">${signersHtml}</div>
    </section>

    ${certSection}
  </div>
</body>
</html>`;
}

export function renderComplianceReportHtml(state, analytics) {
  const auditVerify = verifyAuditChain(state.auditLog || []);
  const rows = (state.envelopes || [])
    .slice(0, 50)
    .map(
      (e) => `<tr>
        <td class="mono">${escapeHtml(e.id)}</td>
        <td>${escapeHtml(e.title)}</td>
        <td>${escapeHtml(e.status)}</td>
        <td>${escapeHtml(e.routingMode)}</td>
        <td class="mono">${escapeHtml((e.documentSha256 || '').slice(0, 16))}…</td>
        <td class="mono">${escapeHtml(e.certificate ? e.certificate.payload.certificateId : '—')}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>SignVault — E-Signature Legal Compliance & Audit Report</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: Inter, system-ui, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #f8fafc; }
  .sheet { max-width: 900px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; padding: 30px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  .sub { color: #475569; font-size: 13px; margin-bottom: 20px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; }
  .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 12px; }
  th, td { border: 1px solid #e2e8f0; padding: 7px 8px; text-align: left; }
  th { background: #f1f5f9; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; }
  .ok { color: #15803d; font-weight: 700; }
  .bad { color: #b91c1c; font-weight: 700; }
</style>
</head>
<body>
  <div class="sheet">
    <h1>SignVault — Legal E-Signature Compliance Report</h1>
    <div class="sub">Generated ${escapeHtml(new Date().toISOString())} · ESIGN / UETA / eIDAS Cryptographic Evidence Summary</div>
    <div class="kpis">
      <div class="kpi"><div class="lbl">Total Envelopes</div><div class="val">${escapeHtml(analytics.counts.total)}</div></div>
      <div class="kpi"><div class="lbl">Completed & Sealed</div><div class="val">${escapeHtml(analytics.counts.completed)}</div></div>
      <div class="kpi"><div class="lbl">Completion Rate</div><div class="val">${escapeHtml(analytics.completionRatePct)}%</div></div>
      <div class="kpi"><div class="lbl">Audit Chain Integrity</div><div class="val ${auditVerify.valid ? 'ok' : 'bad'}">${auditVerify.valid ? 'VERIFIED' : 'TAMPERED'}</div></div>
    </div>
    <p><strong>Audit Chain Head Hash:</strong> <span class="mono">${escapeHtml(auditVerify.headHash || 'none')}</span> (${escapeHtml(auditVerify.checked)} entries verified)</p>
    <h2>Envelope Ledger</h2>
    <table>
      <thead><tr><th>Envelope ID</th><th>Title</th><th>Status</th><th>Routing</th><th>Doc Hash</th><th>Certificate ID</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>
</body>
</html>`;
}

export function buildPrometheusMetrics(state, analytics) {
  const auditVerify = verifyAuditChain(state.auditLog || []);
  const lines = [
    '# HELP signvault_envelopes_total Total envelopes by status',
    '# TYPE signvault_envelopes_total gauge',
    `signvault_envelopes_total{status="draft"} ${analytics.counts.draft}`,
    `signvault_envelopes_total{status="sent"} ${analytics.counts.sent}`,
    `signvault_envelopes_total{status="in_progress"} ${analytics.counts.in_progress}`,
    `signvault_envelopes_total{status="completed"} ${analytics.counts.completed}`,
    `signvault_envelopes_total{status="declined"} ${analytics.counts.declined}`,
    `signvault_envelopes_total{status="voided"} ${analytics.counts.voided}`,
    `signvault_envelopes_total{status="expired"} ${analytics.counts.expired}`,
    '# HELP signvault_completion_rate_pct Percentage of actionable envelopes completed',
    '# TYPE signvault_completion_rate_pct gauge',
    `signvault_completion_rate_pct ${analytics.completionRatePct}`,
    '# HELP signvault_avg_time_to_sign_hours Average hours from send to completion',
    '# TYPE signvault_avg_time_to_sign_hours gauge',
    `signvault_avg_time_to_sign_hours ${analytics.avgTimeToSignHours}`,
    '# HELP signvault_templates_total Total contract templates',
    '# TYPE signvault_templates_total gauge',
    `signvault_templates_total ${analytics.templateCount}`,
    '# HELP signvault_signing_keys_total Total Ed25519 signing keys',
    '# TYPE signvault_signing_keys_total gauge',
    `signvault_signing_keys_total ${analytics.totalSigningKeys}`,
    '# HELP signvault_audit_events_total Total entries in tamper-evident audit chain',
    '# TYPE signvault_audit_events_total counter',
    `signvault_audit_events_total ${analytics.auditEvents}`,
    '# HELP signvault_audit_chain_valid 1 if SHA-256 audit chain passes verification, 0 otherwise',
    '# TYPE signvault_audit_chain_valid gauge',
    `signvault_audit_chain_valid ${auditVerify.valid ? 1 : 0}`
  ];
  return lines.join('\n') + '\n';
}

export function buildForensicBundle(state) {
  return {
    product: 'SignVault',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    jwks: buildJwks(state),
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    templateCount: (state.templates || []).length,
    envelopes: (state.envelopes || []).map(sanitizeEnvelopeForAdmin),
    auditLog: state.auditLog || [],
    webhookDeliveries: (state.webhookDeliveries || []).slice(0, 100)
  };
}
