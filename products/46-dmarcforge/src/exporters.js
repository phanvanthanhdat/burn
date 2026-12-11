'use strict';

const { csvSafeCell, escapeHtml } = require('./security');
const { buildPortfolioSummary } = require('./radar-engine');
const { evaluateDomainPosture } = require('./policy-engine');

const UTF8_BOM = '\uFEFF';

async function exportDomainsCsv(store) {
  const summary = await buildPortfolioSummary(store);
  const headers = [
    'Domain',
    'Client',
    'Owner',
    'Score',
    'Grade',
    'GateDecision',
    'DMARC_Policy',
    'DMARC_Pct',
    'SPF_Lookups',
    'SPF_PermError',
    'DKIM_Active',
    'Aligned_Pass_Pct',
    'Total_Messages',
    'ShadowIT_Messages',
    'Spoofing_Messages',
    'BulkSender_Compliant',
    'MTA_STS_Mode',
    'BIMI_Ready'
  ];
  const rows = summary.domains.map((d) => [
    d.domain,
    d.clientName,
    d.ownerEmail,
    d.score,
    d.grade,
    d.gateDecision,
    d.dmarc.policy,
    d.dmarc.pct,
    d.spf.dnsLookups,
    d.spf.permError ? 'YES' : 'NO',
    d.dkim.activeCount,
    d.telemetry.alignedPassRatePct,
    d.telemetry.totalMessages,
    d.telemetry.shadowItMessages,
    d.telemetry.spoofingMessages,
    d.googleYahooBulkSender.compliant ? 'YES' : 'NO',
    d.mtaSts.mode,
    d.bimi.ready ? 'YES' : 'NO'
  ].map(csvSafeCell).join(','));
  return `${UTF8_BOM}${[headers.map(csvSafeCell).join(','), ...rows].join('\r\n')}\r\n`;
}

function exportRuaSendersCsv(store, domainFilter = null) {
  const headers = [
    'Domain',
    'ReporterOrg',
    'ReportId',
    'SourceIP',
    'ESP_Fingerprint',
    'Classification',
    'Count',
    'Disposition',
    'DKIM_Aligned',
    'SPF_Aligned',
    'DMARC_Pass',
    'SpoofRiskScore'
  ];
  const rows = [];
  for (const rep of store.state.ruaReports) {
    if (domainFilter && rep.domain !== domainFilter) continue;
    for (const rec of rep.records) {
      rows.push([
        rep.domain,
        rep.orgName,
        rep.reportId,
        rec.sourceIp,
        rec.espName,
        rec.classification,
        rec.count,
        rec.disposition,
        rec.dkimAlignedPass ? 'PASS' : 'FAIL',
        rec.spfAlignedPass ? 'PASS' : 'FAIL',
        rec.dmarcPass ? 'PASS' : 'FAIL',
        rec.spoofRiskScore
      ].map(csvSafeCell).join(','));
    }
  }
  return `${UTF8_BOM}${[headers.map(csvSafeCell).join(','), ...rows].join('\r\n')}\r\n`;
}

function exportDkimCsv(store) {
  const headers = ['ID', 'Domain', 'Selector', 'Provider', 'KeyType', 'KeyBits', 'Status', 'CreatedDate'];
  const rows = store.state.dkimKeys.map((k) => [
    k.id,
    k.domain,
    k.selector,
    k.provider,
    k.keyType,
    k.keyBits,
    k.status,
    k.createdDate
  ].map(csvSafeCell).join(','));
  return `${UTF8_BOM}${[headers.map(csvSafeCell).join(','), ...rows].join('\r\n')}\r\n`;
}

function exportAuditCsv(store) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'Role', 'ResourceType', 'ResourceId', 'Hash', 'PrevHash'];
  const rows = store.state.auditLog.map((a) => [
    a.seq,
    a.timestamp,
    a.action,
    a.actor,
    a.role,
    a.resourceType,
    a.resourceId || '',
    a.hash,
    a.prevHash
  ].map(csvSafeCell).join(','));
  return `${UTF8_BOM}${[headers.map(csvSafeCell).join(','), ...rows].join('\r\n')}\r\n`;
}

/**
 * Generates copy-ready BIND DNS Zone records for a managed domain (SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI).
 */
async function exportDomainBindZone(store, domainObj) {
  const posture = await evaluateDomainPosture(store, domainObj);
  const lines = [
    `; DMARCForge DNS Zone Blueprint for ${domainObj.domain}`,
    `; Generated: ${new Date().toISOString()}`,
    `; Deliverability Score: ${posture.score}/100 (Grade ${posture.grade})`,
    '',
    `; SPF (RFC 7208) - Current Lookups: ${posture.spf.dnsLookups}/10`,
    `${domainObj.domain}. 300 IN TXT "${domainObj.spfRecord || 'v=spf1 ~all'}"`,
    '',
    `; DMARC (RFC 7489)`,
    `_dmarc.${domainObj.domain}. 300 IN TXT "${domainObj.dmarcRecord || `v=DMARC1; p=none; rua=mailto:dmarc-rua@${domainObj.domain};`}"`
  ];

  const activeKeys = store.state.dkimKeys.filter((k) => k.domain === domainObj.domain && k.status === 'ACTIVE');
  if (activeKeys.length > 0) {
    lines.push('', '; Active DKIM Selectors (RFC 6376)');
    for (const k of activeKeys) {
      lines.push(`${k.selector}._domainkey.${domainObj.domain}. 300 IN TXT "${k.publicKeyRecord}"`);
    }
  }
  if (posture.mtaSts.configured) {
    lines.push('', '; MTA-STS & SMTP TLS-RPT (RFC 8461 / RFC 8460)');
    lines.push(`${posture.mtaSts.dnsHost}. 300 IN TXT "${posture.mtaSts.dnsValue}"`);
    if (posture.mtaSts.tlsRptRecord) {
      lines.push(`${posture.mtaSts.tlsRptHost}. 300 IN TXT "${posture.mtaSts.tlsRptRecord}"`);
    }
  }
  if (posture.bimi.configured) {
    lines.push('', '; BIMI Brand Indicator');
    lines.push(`${posture.bimi.dnsHost}. 300 IN TXT "${posture.bimi.dnsValue}"`);
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Generates printable Executive A4 Email Deliverability & Anti-Spoofing Evidence Pack HTML (XSS-safe).
 */
async function exportExecutivePackHtml(store) {
  const summary = await buildPortfolioSummary(store);
  const auditStatus = store.verifyAuditChain();
  const domainRows = summary.domains.map((d) => `
    <tr>
      <td><strong>${escapeHtml(d.domain)}</strong><div class="sub">${escapeHtml(d.clientName)}</div></td>
      <td>${escapeHtml(String(d.score))}/100 (${escapeHtml(d.grade)})</td>
      <td><code>p=${escapeHtml(d.dmarc.policy)}</code> (${escapeHtml(String(d.dmarc.pct))}%)</td>
      <td>${escapeHtml(String(d.spf.dnsLookups))}/10 ${d.spf.permError ? '<span class="bad">PERMERROR</span>' : '<span class="ok">OK</span>'}</td>
      <td>${escapeHtml(String(d.telemetry.alignedPassRatePct))}% (${escapeHtml(String(d.telemetry.totalMessages))} msgs)</td>
      <td>${escapeHtml(String(d.telemetry.spoofingMessages))}</td>
      <td>${d.googleYahooBulkSender.compliant ? '<span class="ok">COMPLIANT</span>' : '<span class="bad">ACTION REQ</span>'}</td>
    </tr>
  `).join('\n');

  const certRows = store.state.certificates.slice(-10).reverse().map((c) => `
    <tr>
      <td><code>${escapeHtml(c.id)}</code></td>
      <td>${escapeHtml(c.certType)}</td>
      <td>${escapeHtml(c.domain)}</td>
      <td><code>${escapeHtml(c.kid)}</code></td>
      <td>${escapeHtml(c.issuedAt)}</td>
    </tr>
  `).join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>DMARCForge Executive Email Deliverability &amp; Anti-Spoofing Pack</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; background: #ffffff; }
    .header { border-bottom: 2px solid #0ea5e9; padding-bottom: 12px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: baseline; }
    h1 { font-size: 20px; margin: 0; color: #0f172a; }
    .meta { font-size: 12px; color: #475569; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 22px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 12px; background: #f8fafc; }
    .kpi .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; }
    .kpi .val { font-size: 20px; font-weight: 700; margin-top: 4px; color: #0f172a; }
    h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.04em; color: #0369a1; margin-top: 22px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
    th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; }
    th { background: #f1f5f9; font-weight: 600; }
    .sub { font-size: 11px; color: #64748b; }
    .ok { color: #15803d; font-weight: 700; }
    .bad { color: #b91c1c; font-weight: 700; }
    code { font-family: Consolas, monospace; font-size: 11px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
    .footer { margin-top: 24px; border-top: 1px solid #e2e8f0; padding-top: 10px; font-size: 11px; color: #64748b; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>DMARCForge — Executive Email Security &amp; Deliverability Compliance Pack</h1>
      <div class="meta">Workspace: ${escapeHtml(summary.workspaceName)} | Date: ${escapeHtml(summary.asOfDate)}</div>
    </div>
    <div class="meta">Portfolio Grade: <strong>${escapeHtml(summary.portfolioGrade)} (${escapeHtml(String(summary.averageScore))}/100)</strong></div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Managed Domains</div><div class="val">${escapeHtml(String(summary.totalDomains))}</div></div>
    <div class="kpi"><div class="lbl">p=reject Enforced</div><div class="val">${escapeHtml(String(summary.enforcedRejectCount))} / ${escapeHtml(String(summary.totalDomains))}</div></div>
    <div class="kpi"><div class="lbl">RUA Aligned Pass</div><div class="val">${escapeHtml(String(summary.portfolioAlignedPct))}%</div></div>
    <div class="kpi"><div class="lbl">Spoofing Blocked / Seen</div><div class="val">${escapeHtml(String(summary.totalSpoofing))} msgs</div></div>
  </div>
  <h2>Domain Authentication &amp; Bulk-Sender Compliance Matrix</h2>
  <table>
    <thead>
      <tr>
        <th>Domain / Client</th>
        <th>Score</th>
        <th>DMARC</th>
        <th>SPF (RFC 7208)</th>
        <th>RUA Alignment</th>
        <th>Spoofed</th>
        <th>Google/Yahoo 2024+</th>
      </tr>
    </thead>
    <tbody>
      ${domainRows}
    </tbody>
  </table>
  <h2>Signed Ed25519 Attestation Certificates (Recent)</h2>
  <table>
    <thead>
      <tr><th>Certificate ID</th><th>Type</th><th>Domain</th><th>Signing Key (kid)</th><th>Issued At</th></tr>
    </thead>
    <tbody>
      ${certRows || '<tr><td colspan="5">No certificates issued yet.</td></tr>'}
    </tbody>
  </table>
  <div class="footer">
    SHA-256 Audit Ledger Integrity: <strong>${auditStatus.valid ? 'VERIFIED' : 'TAMPERED'}</strong> (${escapeHtml(String(auditStatus.length || 0))} events, head <code>${escapeHtml(String(auditStatus.headHash || '').slice(0, 16))}...</code>)
  </div>
</body>
</html>`;
}

async function exportPrometheusMetrics(store) {
  const summary = await buildPortfolioSummary(store);
  const lines = [
    '# HELP dmarcforge_domains_total Total managed email domains',
    '# TYPE dmarcforge_domains_total gauge',
    `dmarcforge_domains_total ${summary.totalDomains}`,
    '# HELP dmarcforge_portfolio_score_average Average deliverability score (0-100)',
    '# TYPE dmarcforge_portfolio_score_average gauge',
    `dmarcforge_portfolio_score_average ${summary.averageScore}`,
    '# HELP dmarcforge_spf_permerror_domains Domains violating RFC 7208 10-lookup SPF limit',
    '# TYPE dmarcforge_spf_permerror_domains gauge',
    `dmarcforge_spf_permerror_domains ${summary.spfPermErrorCount}`,
    '# HELP dmarcforge_rua_messages_total Total RUA messages analyzed across portfolio',
    '# TYPE dmarcforge_rua_messages_total counter',
    `dmarcforge_rua_messages_total ${summary.totalMessages}`,
    '# HELP dmarcforge_spoofing_messages_total Total spoofing messages detected in RUA telemetry',
    '# TYPE dmarcforge_spoofing_messages_total counter',
    `dmarcforge_spoofing_messages_total ${summary.totalSpoofing}`
  ];
  for (const d of summary.domains) {
    const safeDom = d.domain.replace(/"/g, '');
    lines.push(`dmarcforge_domain_score{domain="${safeDom}",policy="${d.dmarc.policy}"} ${d.score}`);
    lines.push(`dmarcforge_domain_spf_lookups{domain="${safeDom}"} ${d.spf.dnsLookups}`);
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  exportDomainsCsv,
  exportRuaSendersCsv,
  exportDkimCsv,
  exportAuditCsv,
  exportDomainBindZone,
  exportExecutivePackHtml,
  exportPrometheusMetrics
};
