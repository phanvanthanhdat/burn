import { verifyAuditChain } from './security.js';
import { computeConsentAnalytics, verifyReceiptChain } from './consent-engine.js';
import { evaluateDsarSlaStatus } from './dsar-engine.js';
import { getActivePolicy } from './policy-engine.js';

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeCsvCell(value) {
  let str = String(value ?? '');
  const trimmedStart = str.replace(/^[\s]+/, '');
  const formulaDangerous = /^[=+\-@\t\r]/.test(str) || /^[=+\-@]/.test(trimmedStart);
  if (formulaDangerous) {
    str = `'${str}`;
    return `"${str.replace(/"/g, '""')}"`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportReceiptsCsvBuffer(state, { siteId = null } = {}) {
  const receipts = (state.receipts || []).filter((r) => !siteId || r.siteId === siteId);
  const headers = [
    'ReceiptId',
    'Seq',
    'SiteId',
    'SubjectId',
    'Action',
    'Jurisdiction',
    'PolicyVersion',
    'GpcActive',
    'Necessary',
    'Functional',
    'Analytics',
    'Marketing',
    'AiTraining',
    'Source',
    'SigningKeyId',
    'ReceiptHash',
    'RecordedAt',
    'ExpiresAt'
  ];
  const lines = [headers.join(',')];
  for (const r of receipts) {
    const c = r.categories || {};
    const row = [
      r.receiptId,
      r.seq,
      r.siteId,
      r.subjectId,
      r.action,
      r.jurisdiction,
      r.policyVersion,
      r.gpcActive ? 'true' : 'false',
      c.necessary ? 'granted' : 'denied',
      c.functional ? 'granted' : 'denied',
      c.analytics ? 'granted' : 'denied',
      c.marketing ? 'granted' : 'denied',
      c.ai_training ? 'granted' : 'denied',
      r.source,
      r.signingKeyId,
      r.receiptHash,
      r.recordedAt,
      r.expiresAt
    ].map(sanitizeCsvCell);
    lines.push(row.join(','));
  }
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  return Buffer.concat([bom, Buffer.from(lines.join('\r\n'), 'utf8')]);
}

export function exportComplianceReportHtml(state) {
  const analytics = computeConsentAnalytics(state);
  const receiptCheck = verifyReceiptChain(state.receipts || [], state.signingKeys || []);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const activeKey = (state.signingKeys || []).find((k) => k.status === 'active');

  const siteRows = (state.sites || [])
    .map((s) => {
      const pol = getActivePolicy(s);
      const count = analytics.bySite[s.id] || 0;
      return `<tr>
        <td><strong>${escapeHtml(s.name)}</strong><br><small>${escapeHtml(s.domain)}</small></td>
        <td>${escapeHtml(s.defaultJurisdiction)}</td>
        <td>v${escapeHtml(pol?.version ?? 0)}</td>
        <td>${escapeHtml(count)}</td>
        <td><code>${escapeHtml((pol?.policyTextHash || '').slice(0, 14))}...</code></td>
      </tr>`;
    })
    .join('');

  const dsarRows = (state.dsars || [])
    .slice(-25)
    .reverse()
    .map((d) => {
      const sla = evaluateDsarSlaStatus(d);
      return `<tr>
        <td><code>${escapeHtml(d.id)}</code></td>
        <td>${escapeHtml(d.siteId)}</td>
        <td>${escapeHtml(d.type)}</td>
        <td>${escapeHtml(d.jurisdiction)}</td>
        <td>${escapeHtml(d.status)}</td>
        <td>${escapeHtml(d.slaHours)}h (${escapeHtml(sla.slaState)})</td>
        <td>${escapeHtml(d.dueAt)}</td>
      </tr>`;
    })
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ConsentVault Regulatory Compliance Evidence Report</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.45; margin: 0; padding: 24px; background: #fff; }
  .header { border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  .header h1 { margin: 0; font-size: 22px; }
  .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; }
  .ok { background: #dcfce7; color: #166534; }
  .bad { background: #fee2e2; color: #991b1b; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; }
  .kpi .label { font-size: 11px; text-transform: uppercase; color: #475569; }
  .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; }
  h2 { font-size: 15px; margin: 20px 0 8px; border-left: 4px solid #2563eb; padding-left: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 16px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; }
  th { background: #f1f5f9; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
  .footer { margin-top: 24px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 10px; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>ConsentVault — Regulatory Proof-of-Consent &amp; DSAR Evidence Report</h1>
      <div>Generated: ${escapeHtml(new Date().toISOString())} | Scope: GDPR / CCPA-CPRA / VN Decree 13 PDPD</div>
    </div>
    <div>
      <span class="badge ${receiptCheck.valid && auditCheck.valid ? 'ok' : 'bad'}">
        ${receiptCheck.valid && auditCheck.valid ? 'CRYPTOGRAPHICALLY VERIFIED' : 'INTEGRITY ALERT'}
      </span>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="label">Signed Receipts</div><div class="val">${escapeHtml(analytics.totalReceipts)}</div></div>
    <div class="kpi"><div class="label">Overall Opt-In Rate</div><div class="val">${escapeHtml(analytics.overallOptInRatePct)}%</div></div>
    <div class="kpi"><div class="label">GPC Signals Honored</div><div class="val">${escapeHtml(analytics.gpcHonoredCount)}</div></div>
    <div class="kpi"><div class="label">DSAR Fulfilled / Open</div><div class="val">${escapeHtml(analytics.dsarSummary.fulfilled)} / ${escapeHtml(analytics.dsarSummary.open)}</div></div>
  </div>

  <h2>1. Cryptographic Proof Integrity</h2>
  <table>
    <tr><th>Ledger</th><th>Status</th><th>Entries Verified</th><th>Head Hash / Key Fingerprint</th></tr>
    <tr>
      <td>Ed25519 Consent Receipt Chain</td>
      <td>${receiptCheck.valid ? 'VALID' : 'TAMPERED'}</td>
      <td>${escapeHtml(receiptCheck.checked)}</td>
      <td><code>${escapeHtml(receiptCheck.headHash || receiptCheck.reason || '')}</code></td>
    </tr>
    <tr>
      <td>SHA-256 Admin Audit Chain</td>
      <td>${auditCheck.valid ? 'VALID' : 'TAMPERED'}</td>
      <td>${escapeHtml(auditCheck.checked)}</td>
      <td><code>${escapeHtml(auditCheck.headHash || auditCheck.reason || '')}</code></td>
    </tr>
    <tr>
      <td>Active Ed25519 Signing Key</td>
      <td>${escapeHtml(activeKey?.status || 'none')}</td>
      <td>${escapeHtml((state.signingKeys || []).length)} total keys</td>
      <td><code>${escapeHtml(activeKey?.keyId || '')} (${escapeHtml(activeKey?.fingerprint || '')})</code></td>
    </tr>
  </table>

  <h2>2. Managed Domains &amp; Active Policy Versions</h2>
  <table>
    <tr><th>Property</th><th>Default Jurisdiction</th><th>Policy Version</th><th>Receipts</th><th>Policy Text SHA-256</th></tr>
    ${siteRows}
  </table>

  <h2>3. DSAR &amp; Statutory SLA Log (GDPR 30d / CCPA 45d / VN PDPD 72h)</h2>
  <table>
    <tr><th>DSAR ID</th><th>Site</th><th>Type</th><th>Jurisdiction</th><th>Status</th><th>SLA</th><th>Due At</th></tr>
    ${dsarRows || '<tr><td colspan="7">No DSAR requests recorded.</td></tr>'}
  </table>

  <div class="footer">
    Produced by ConsentVault Self-Hosted Privacy Registry. Ed25519 receipt signatures can be independently verified offline via <code>/.well-known/consentvault-keys.json</code>.
  </div>
</body>
</html>`;
}

export function exportPrometheusMetrics(state) {
  const analytics = computeConsentAnalytics(state);
  const receiptCheck = verifyReceiptChain(state.receipts || [], state.signingKeys || []);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const lines = [
    '# HELP consentvault_sites_total Total managed domains/properties',
    '# TYPE consentvault_sites_total gauge',
    `consentvault_sites_total ${analytics.totalSites}`,
    '# HELP consentvault_receipts_total Total Ed25519 signed proof-of-consent receipts',
    '# TYPE consentvault_receipts_total counter',
    `consentvault_receipts_total ${analytics.totalReceipts}`,
    '# HELP consentvault_unique_subjects Total unique data subjects with recorded consent',
    '# TYPE consentvault_unique_subjects gauge',
    `consentvault_unique_subjects ${analytics.uniqueSubjects}`,
    '# HELP consentvault_opt_in_rate_percent Overall opt-in percentage across active subjects',
    '# TYPE consentvault_opt_in_rate_percent gauge',
    `consentvault_opt_in_rate_percent ${analytics.overallOptInRatePct}`,
    '# HELP consentvault_gpc_honored_total Total Global Privacy Control (Sec-GPC: 1) signals automatically honored',
    '# TYPE consentvault_gpc_honored_total counter',
    `consentvault_gpc_honored_total ${analytics.gpcHonoredCount}`,
    '# HELP consentvault_dsar_open Total currently open DSAR requests',
    '# TYPE consentvault_dsar_open gauge',
    `consentvault_dsar_open ${analytics.dsarSummary.open}`,
    '# HELP consentvault_dsar_overdue Total overdue DSAR requests breaching statutory SLA',
    '# TYPE consentvault_dsar_overdue gauge',
    `consentvault_dsar_overdue ${analytics.dsarSummary.overdue}`,
    '# HELP consentvault_dsar_fulfilled_total Total fulfilled DSAR requests',
    '# TYPE consentvault_dsar_fulfilled_total counter',
    `consentvault_dsar_fulfilled_total ${analytics.dsarSummary.fulfilled}`,
    '# HELP consentvault_receipt_chain_valid Whether Ed25519 consent receipt chain verified cleanly (1=valid, 0=tampered)',
    '# TYPE consentvault_receipt_chain_valid gauge',
    `consentvault_receipt_chain_valid ${receiptCheck.valid ? 1 : 0}`,
    '# HELP consentvault_audit_chain_valid Whether SHA-256 admin audit chain verified cleanly (1=valid, 0=tampered)',
    '# TYPE consentvault_audit_chain_valid gauge',
    `consentvault_audit_chain_valid ${auditCheck.valid ? 1 : 0}`
  ];
  for (const [cat, stat] of Object.entries(analytics.categoryRates || {})) {
    lines.push(`consentvault_category_opt_in_percent{category="${cat}"} ${stat.ratePct}`);
  }
  return `${lines.join('\n')}\n`;
}

export function exportForensicBundle(state) {
  const receiptChainCheck = verifyReceiptChain(state.receipts || [], state.signingKeys || []);
  const auditChainCheck = verifyAuditChain(state.auditLog || []);
  return {
    bundleVersion: '1.0',
    product: 'ConsentVault',
    exportedAt: new Date().toISOString(),
    integrity: {
      receiptChain: receiptChainCheck,
      auditChain: auditChainCheck
    },
    publicSigningKeys: (state.signingKeys || []).map((k) => ({
      keyId: k.keyId,
      alg: k.alg,
      fingerprint: k.fingerprint,
      status: k.status,
      createdAt: k.createdAt,
      retiredAt: k.retiredAt,
      publicKeyPem: k.publicKeyPem,
      publicJwk: k.publicJwk
    })),
    analytics: computeConsentAnalytics(state),
    sites: (state.sites || []).map((s) => ({
      id: s.id,
      siteKey: s.siteKey,
      name: s.name,
      domain: s.domain,
      defaultJurisdiction: s.defaultJurisdiction,
      policies: s.policies
    })),
    receipts: state.receipts || [],
    dsars: (state.dsars || []).map((d) => ({
      id: d.id,
      siteId: d.siteId,
      type: d.type,
      jurisdiction: d.jurisdiction,
      status: d.status,
      slaHours: d.slaHours,
      dueAt: d.dueAt,
      fulfilledAt: d.fulfilledAt,
      autoWithdrawalReceiptId: d.autoWithdrawalReceiptId,
      fulfillmentCertificate: d.fulfillmentCertificate
    })),
    auditLog: state.auditLog || []
  };
}
