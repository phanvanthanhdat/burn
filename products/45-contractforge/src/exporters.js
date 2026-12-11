'use strict';

const { csvSafeCell, escapeHtml, formatCentsUsd } = require('./security');
const { getRenewalRadar, getObligationRadar } = require('./radar-engine');
const { getPortfolioSummary } = require('./lifecycle-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function buildBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportContractsCsv(store, asOfDate = null) {
  const radar = getRenewalRadar(store, { asOfDate });
  const radarMap = new Map(radar.items.map((r) => [r.contractId, r]));
  const headers = [
    'Contract ID',
    'Title',
    'Counterparty',
    'Type',
    'Direction',
    'Status',
    'ACV (USD)',
    'TCV (USD)',
    'Risk Score',
    'Risk Band',
    'Auto-Renew',
    'Notice Days',
    'Opt-Out Deadline',
    'Renewal Urgency',
    'CPI Cap %',
    'Owner Email'
  ];
  const rows = store.state.contracts.map((c) => {
    const r = radarMap.get(c.id) || {};
    return [
      c.id,
      c.title,
      c.counterparty,
      c.contractType,
      c.direction,
      c.status,
      formatCentsUsd(c.financials?.acvCents || 0, c.financials?.currency),
      formatCentsUsd(c.financials?.tcvCents || 0, c.financials?.currency),
      c.riskAssessment?.riskScore ?? 0,
      c.riskAssessment?.riskBand || 'LOW',
      c.financials?.autoRenew ? 'YES' : 'NO',
      c.financials?.noticePeriodDays ?? 0,
      r.optOutDeadline || '',
      r.urgency || '',
      ((c.financials?.cpiCapBps || 0) / 100).toFixed(2),
      c.ownerEmail || ''
    ];
  });
  return buildBomCsvBuffer(headers, rows);
}

function exportObligationsCsv(store, asOfDate = null) {
  const obRadar = getObligationRadar(store, { asOfDate });
  const headers = [
    'Obligation ID',
    'Contract ID',
    'Contract Title',
    'Counterparty',
    'Category',
    'Title',
    'Owner',
    'Due Date',
    'Days Until Due',
    'Severity',
    'Status',
    'Radar State',
    'Penalty Exposure (USD)',
    'Certificate ID'
  ];
  const rows = obRadar.items.map((o) => [
    o.id,
    o.contractId,
    o.contractTitle,
    o.counterparty,
    o.category,
    o.title,
    o.ownerEmail,
    o.dueDate,
    o.daysUntilDue,
    o.severity,
    o.status,
    o.radarState,
    formatCentsUsd(o.financialPenaltyCents || 0),
    o.certId || ''
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportRenewalsCsv(store, asOfDate = null) {
  const radar = getRenewalRadar(store, { asOfDate });
  const headers = [
    'Contract ID',
    'Title',
    'Counterparty',
    'Direction',
    'Status',
    'End Date',
    'Opt-Out Deadline',
    'Days To Opt-Out',
    'Urgency',
    'Current ACV',
    'Projected Uplift',
    'Projected Renewal ACV',
    'Locked Auto-Renew Risk'
  ];
  const rows = radar.items.map((r) => [
    r.contractId,
    r.title,
    r.counterparty,
    r.direction,
    r.status,
    r.endDate || '',
    r.optOutDeadline || '',
    r.daysToOptOut ?? '',
    r.urgency,
    formatCentsUsd(r.acvCents),
    formatCentsUsd(r.projectedUpliftCents),
    formatCentsUsd(r.projectedRenewalAcvCents),
    formatCentsUsd(r.lockedAutoRenewRiskCents)
  ]);
  return buildBomCsvBuffer(headers, rows);
}

/**
 * Generates an XSS-safe printable A4 Executive Legal & Obligation Board Pack HTML.
 */
function exportBoardPackHtml(store, asOfDate = null) {
  const summary = getPortfolioSummary(store, { asOfDate });
  const renewalRadar = getRenewalRadar(store, { asOfDate });
  const obligationRadar = getObligationRadar(store, { asOfDate });
  const audit = store.verifyAuditChain();

  const contractRows = store.state.contracts
    .map((c) => {
      const r = renewalRadar.items.find((x) => x.contractId === c.id) || {};
      return `<tr>
        <td>${escapeHtml(c.title)}</td>
        <td>${escapeHtml(c.counterparty)}</td>
        <td>${escapeHtml(c.direction)}</td>
        <td>${escapeHtml(c.status)}</td>
        <td>${escapeHtml(formatCentsUsd(c.financials?.acvCents || 0, c.financials?.currency))}</td>
        <td>${escapeHtml(String(c.riskAssessment?.riskScore ?? 0))} (${escapeHtml(c.riskAssessment?.riskBand || 'LOW')})</td>
        <td>${escapeHtml(r.optOutDeadline || 'N/A')} (${escapeHtml(r.urgency || 'N/A')})</td>
      </tr>`;
    })
    .join('\n');

  const obligationRows = obligationRadar.items
    .map((o) => `<tr>
      <td>${escapeHtml(o.title)}</td>
      <td>${escapeHtml(o.counterparty)}</td>
      <td>${escapeHtml(o.category)}</td>
      <td>${escapeHtml(o.dueDate)}</td>
      <td>${escapeHtml(o.severity)}</td>
      <td>${escapeHtml(o.radarState)}</td>
      <td>${escapeHtml(o.certId || 'Pending')}</td>
    </tr>`)
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>ContractForge Executive Legal &amp; Obligation Board Pack — ${escapeHtml(summary.workspace.name)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
    h1 { font-size: 22px; margin: 0 0 6px; color: #1e293b; }
    h2 { font-size: 16px; margin: 22px 0 8px; border-bottom: 2px solid #e2e8f0; padding-bottom: 4px; color: #334155; }
    .meta { font-size: 12px; color: #475569; margin-bottom: 18px; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
    .kpi-label { font-size: 11px; text-transform: uppercase; color: #64748b; }
    .kpi-val { font-size: 18px; font-weight: 700; margin-top: 4px; color: #0f172a; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 6px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; font-weight: 600; }
    .footer { margin-top: 24px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; }
    @media print { body { margin: 10mm; } }
  </style>
</head>
<body>
  <h1>ContractForge — Executive Legal, Renewal &amp; Obligation Board Pack</h1>
  <div class="meta">
    Workspace: <strong>${escapeHtml(summary.workspace.name)}</strong> |
    As-Of Date (UTC): <strong>${escapeHtml(summary.asOfDate)}</strong> |
    Audit Chain: <strong>${audit.valid ? 'VERIFIED' : 'TAMPERED'} (${escapeHtml(String(audit.count))} entries)</strong>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Active Sell-Side ACV</div><div class="kpi-val">${escapeHtml(formatCentsUsd(summary.sellSideAcvCents))}</div></div>
    <div class="kpi"><div class="kpi-label">Active Buy-Side Spend</div><div class="kpi-val">${escapeHtml(formatCentsUsd(summary.buySideAcvCents))}</div></div>
    <div class="kpi"><div class="kpi-label">Locked Auto-Renew Risk</div><div class="kpi-val">${escapeHtml(formatCentsUsd(summary.buySideLockedExposureCents))}</div></div>
    <div class="kpi"><div class="kpi-label">Avoided Spend (Kill-Switch)</div><div class="kpi-val">${escapeHtml(formatCentsUsd(summary.totalAvoidedExposureCents))}</div></div>
  </div>

  <h2>1. Contract Portfolio &amp; Playbook Risk Matrix</h2>
  <table>
    <thead>
      <tr><th>Title</th><th>Counterparty</th><th>Side</th><th>Status</th><th>ACV</th><th>Risk</th><th>Opt-Out Radar</th></tr>
    </thead>
    <tbody>${contractRows}</tbody>
  </table>

  <h2>2. Contractual Obligations &amp; Compliance SLA Tracker</h2>
  <table>
    <thead>
      <tr><th>Obligation</th><th>Counterparty</th><th>Category</th><th>Due Date</th><th>Severity</th><th>State</th><th>Ed25519 Cert</th></tr>
    </thead>
    <tbody>${obligationRows}</tbody>
  </table>

  <div class="footer">
    Generated by ContractForge Self-Hosted CLM | Audit Head SHA-256: ${escapeHtml(audit.headHash)}
  </div>
</body>
</html>`;
}

function exportForensicBundle(store, asOfDate = null) {
  return {
    exportedAt: new Date().toISOString(),
    product: 'ContractForge',
    version: '1.0.0',
    summary: getPortfolioSummary(store, { asOfDate }),
    auditVerification: store.verifyAuditChain(),
    jwksKids: store.state.signingKeys.keys.map((k) => k.kid),
    activeVaultKeyId: store.state.vaultKeys.activeKeyId,
    contracts: store.state.contracts.map((c) => ({
      id: c.id,
      title: c.title,
      counterparty: c.counterparty,
      direction: c.direction,
      status: c.status,
      currentVersion: c.currentVersion,
      contentSha256: c.contentSha256,
      financials: c.financials,
      riskScore: c.riskAssessment?.riskScore ?? 0,
      riskBand: c.riskAssessment?.riskBand || 'LOW',
      approvals: c.approvals,
      executionRecord: c.executionRecord,
      killSwitchRecord: c.killSwitchRecord
    })),
    obligations: store.state.obligations,
    certificatesCount: store.state.certificates.length,
    auditLog: store.state.auditLog
  };
}

function exportPrometheusMetrics(store, asOfDate = null) {
  const s = getPortfolioSummary(store, { asOfDate });
  const audit = store.verifyAuditChain();
  const lines = [
    '# HELP contractforge_contracts_total Total contracts tracked',
    '# TYPE contractforge_contracts_total gauge',
    `contractforge_contracts_total ${s.contractsTotal}`,
    '# HELP contractforge_contracts_executed Executed contracts count',
    '# TYPE contractforge_contracts_executed gauge',
    `contractforge_contracts_executed ${s.executedCount}`,
    '# HELP contractforge_contracts_high_risk High or critical risk contracts count',
    '# TYPE contractforge_contracts_high_risk gauge',
    `contractforge_contracts_high_risk ${s.highRiskCount}`,
    '# HELP contractforge_sell_side_acv_cents Total active sell-side ACV in cents',
    '# TYPE contractforge_sell_side_acv_cents gauge',
    `contractforge_sell_side_acv_cents ${s.sellSideAcvCents}`,
    '# HELP contractforge_buy_side_locked_exposure_cents Urgent auto-renew buy-side exposure in cents',
    '# TYPE contractforge_buy_side_locked_exposure_cents gauge',
    `contractforge_buy_side_locked_exposure_cents ${s.buySideLockedExposureCents}`,
    '# HELP contractforge_avoided_exposure_cents Total spend avoided via auto-renewal kill-switch in cents',
    '# TYPE contractforge_avoided_exposure_cents gauge',
    `contractforge_avoided_exposure_cents ${s.totalAvoidedExposureCents}`,
    '# HELP contractforge_obligations_overdue Overdue contractual obligations count',
    '# TYPE contractforge_obligations_overdue gauge',
    `contractforge_obligations_overdue ${s.overdueObligationsCount}`,
    '# HELP contractforge_open_redlines Open counterparty redline proposals count',
    '# TYPE contractforge_open_redlines gauge',
    `contractforge_open_redlines ${s.openRedlinesCount}`,
    '# HELP contractforge_audit_chain_valid SHA-256 audit chain integrity (1=valid, 0=invalid)',
    '# TYPE contractforge_audit_chain_valid gauge',
    `contractforge_audit_chain_valid ${audit.valid ? 1 : 0}`
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  UTF8_BOM,
  exportContractsCsv,
  exportObligationsCsv,
  exportRenewalsCsv,
  exportBoardPackHtml,
  exportForensicBundle,
  exportPrometheusMetrics
};
