'use strict';

const { csvSafeCell, escapeHtml, formatCents, verifyAuditChain } = require('./security');
const { verifyLedgerChain, getPartnerBalance } = require('./ledger-engine');
const { computeAnalytics } = require('./analytics-engine');
const { resolvePartnerTier } = require('./commission-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsv(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(lines.join('\r\n') + '\r\n', 'utf8')]);
}

function exportCommissionsCsv(state, { programId = null, partnerId = null } = {}) {
  const headers = [
    'Commission ID',
    'Created At',
    'Program',
    'Partner Name',
    'Partner Code',
    'Kind',
    'Tier',
    'External Order ID',
    'Gross Revenue',
    'Commission Amount',
    'Clawed Back',
    'Currency',
    'Status',
    'Available At',
    'Paid At',
    'Fraud Score'
  ];
  const rows = (state.commissions || [])
    .filter((c) => (!programId || c.programId === programId) && (!partnerId || c.partnerId === partnerId))
    .map((c) => {
      const prog = state.programs.find((p) => p.id === c.programId);
      const partner = state.partners.find((p) => p.id === c.partnerId);
      return [
        c.id,
        c.createdAt,
        prog ? prog.name : c.programId,
        partner ? partner.name : c.partnerId,
        partner ? partner.code : '',
        c.kind,
        c.tierName,
        c.externalOrderId,
        (Number(c.grossRevenueCents || 0) / 100).toFixed(2),
        (Number(c.amountCents || 0) / 100).toFixed(2),
        (Number(c.clawedBackCents || 0) / 100).toFixed(2),
        c.currency,
        c.status,
        c.availableAt || '',
        c.paidAt || '',
        c.fraudScore || 0
      ];
    });
  return toBomCsv(headers, rows);
}

function exportPayoutBatchCsv(batch) {
  const headers = [
    'Batch ID',
    'Item ID',
    'Partner Name',
    'Partner Email',
    'Partner Code',
    'Payout Method',
    'Recipient Destination',
    'Amount',
    'Currency',
    'Status',
    'External Transfer Ref',
    'Commission Count'
  ];
  const rows = (batch.items || []).map((it) => [
    batch.id,
    it.id,
    it.partnerName,
    it.partnerEmail,
    it.partnerCode,
    it.payoutMethod,
    it.payoutDestination,
    (Number(it.amountCents || 0) / 100).toFixed(2),
    it.currency,
    it.status,
    it.externalTransferId || '',
    Array.isArray(it.commissionIds) ? it.commissionIds.length : 0
  ]);
  return toBomCsv(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'Timestamp', 'Program ID', 'Actor', 'Action', 'Resource Type', 'Resource ID', 'SHA-256 Hash'];
  const rows = (state.auditLog || []).map((e) => [
    e.seq,
    e.ts,
    e.programId || '',
    e.actor,
    e.action,
    e.resourceType,
    e.resourceId || '',
    e.hash
  ]);
  return toBomCsv(headers, rows);
}

function renderExecutiveReportHtml(state, { programId = null } = {}) {
  const analytics = computeAnalytics(state, { programId });
  const s = analytics.summary;
  const auditVerify = verifyAuditChain(state.auditLog || []);
  const ledgerVerify = verifyLedgerChain(state.ledgerEntries || []);

  const leaderRows = analytics.leaderboard
    .slice(0, 20)
    .map(
      (p) => `<tr>
        <td><strong>${escapeHtml(p.name)}</strong><br><span class="muted">${escapeHtml(p.code)}</span></td>
        <td>${escapeHtml(p.tierName)}</td>
        <td class="num">${p.humanClicks}</td>
        <td class="num">${p.conversions}</td>
        <td class="num">${escapeHtml(formatCents(p.netRevenueCents))}</td>
        <td class="num">${escapeHtml(formatCents(p.availableForPayoutCents))}</td>
        <td class="num">${escapeHtml(formatCents(p.paidCents))}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AffiliateForge Executive Partner P&amp;L Report</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; line-height: 1.45; }
  .header { display: flex; justify-content: space-between; border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; }
  h1 { margin: 0; font-size: 22px; }
  .muted { color: #64748b; font-size: 12px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 20px; }
  .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px; background: #f8fafc; }
  .card .label { font-size: 11px; text-transform: uppercase; color: #475569; }
  .card .val { font-size: 18px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 8px 6px; text-align: left; }
  th { background: #f1f5f9; font-weight: 600; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .seal { margin-top: 22px; padding: 12px; border: 1px solid #10b981; background: #ecfdf5; border-radius: 8px; font-size: 11px; font-family: monospace; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>AffiliateForge — Executive Partner P&amp;L &amp; Integrity Report</h1>
      <div class="muted">Scope: ${escapeHtml(analytics.scope)} | Generated: ${escapeHtml(new Date().toISOString())}</div>
    </div>
    <div style="text-align:right">
      <strong>Self-Hosted Partner Ledger</strong><br>
      <span class="muted">Zero-Drift Double-Entry Verified</span>
    </div>
  </div>
  <div class="grid">
    <div class="card"><div class="label">Net Referred Revenue</div><div class="val">${escapeHtml(formatCents(s.netRevenueCents))}</div></div>
    <div class="card"><div class="label">Paid Out Commissions</div><div class="val">${escapeHtml(formatCents(s.paidOutCents))}</div></div>
    <div class="card"><div class="label">Approved Payable</div><div class="val">${escapeHtml(formatCents(s.approvedPayableCents))}</div></div>
    <div class="card"><div class="label">Fraud Savings Protected</div><div class="val">${escapeHtml(formatCents(s.fraudSavingsCents))}</div></div>
    <div class="card"><div class="label">Human Clicks (Bots Filtered)</div><div class="val">${s.humanClicks} (${s.botClicksFiltered})</div></div>
    <div class="card"><div class="label">Click-to-Lead / Lead-to-Paid</div><div class="val">${s.clickToLeadRatePct}% / ${s.leadToPaidRatePct}%</div></div>
    <div class="card"><div class="label">Pending Holdback</div><div class="val">${escapeHtml(formatCents(s.pendingLiabilityCents))}</div></div>
    <div class="card"><div class="label">Effective Commission Ratio</div><div class="val">${s.effectiveCommissionRatePct}%</div></div>
  </div>
  <h3>Partner Performance Leaderboard</h3>
  <table>
    <thead><tr><th>Partner</th><th>Tier</th><th class="num">Clicks</th><th class="num">Conv.</th><th class="num">Net Rev</th><th class="num">Payable</th><th class="num">Paid</th></tr></thead>
    <tbody>${leaderRows || '<tr><td colspan="7">No partners yet</td></tr>'}</tbody>
  </table>
  <div class="seal">
    <strong>CRYPTOGRAPHIC INTEGRITY SEAL</strong><br>
    Double-Entry Ledger: ${ledgerVerify.valid ? 'VALID' : 'BROKEN'} (${ledgerVerify.checked} entries | Drift: ${ledgerVerify.valid ? ledgerVerify.trialBalance.driftCents : 'N/A'}c | Head: ${escapeHtml(ledgerVerify.headHash || 'GENESIS')})<br>
    Tamper-Evident Audit Chain: ${auditVerify.valid ? 'VALID' : 'BROKEN'} (${auditVerify.checked} entries | Head: ${escapeHtml(auditVerify.headHash || 'GENESIS')})
  </div>
</body>
</html>`;
}

function renderPartnerStatementHtml(state, partnerId) {
  const partner = state.partners.find((p) => p.id === partnerId);
  if (!partner) {
    throw Object.assign(new Error('Partner not found'), { statusCode: 404, code: 'PARTNER_NOT_FOUND' });
  }
  const program = state.programs.find((p) => p.id === partner.programId);
  const currency = (program && program.currency) || 'USD';
  const bal = getPartnerBalance(state, partner.id, currency);
  const tier = program ? resolvePartnerTier(program, partner, state) : { tierName: partner.tierName || 'Standard', commissionBps: 0 };
  const entries = (state.ledgerEntries || []).filter((e) => e.partnerId === partner.id);

  const ledgerRows = entries
    .map((e) => {
      const pLine = e.lines.find((l) => l.account === `partner_payable:${partner.id}`) || { debitCents: 0, creditCents: 0 };
      const signed = pLine.creditCents - pLine.debitCents;
      return `<tr>
        <td>${escapeHtml(e.ts.slice(0, 10))}</td>
        <td>${escapeHtml(e.type)}</td>
        <td>${escapeHtml(e.memo)}</td>
        <td class="num">${escapeHtml(formatCents(signed, e.currency))}</td>
        <td class="mono">${escapeHtml(e.hash.slice(0, 14))}</td>
      </tr>`;
    })
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Partner Commission Statement — ${escapeHtml(partner.name)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; }
  .top { display: flex; justify-content: space-between; border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; }
  .muted { color: #64748b; font-size: 12px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
  .box { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px; background: #f8fafc; }
  .box .k { font-size: 11px; color: #475569; text-transform: uppercase; }
  .box .v { font-size: 18px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 8px 6px; text-align: left; }
  th { background: #f1f5f9; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .mono { font-family: monospace; font-size: 11px; color: #475569; }
</style>
</head>
<body>
  <div class="top">
    <div>
      <h1 style="margin:0;font-size:20px;">Partner Commission &amp; Tax Statement</h1>
      <div class="muted">${escapeHtml(program ? program.name : '')} | Generated ${escapeHtml(new Date().toISOString())}</div>
    </div>
    <div style="text-align:right">
      <strong>${escapeHtml(partner.name)}</strong> (${escapeHtml(partner.code)})<br>
      <span class="muted">${escapeHtml(partner.email)} | Tier: ${escapeHtml(tier.tierName)}</span>
    </div>
  </div>
  <div class="grid">
    <div class="box"><div class="k">Pending Holdback</div><div class="v">${escapeHtml(formatCents(bal.pendingCents, currency))}</div></div>
    <div class="box"><div class="k">Available Payable</div><div class="v">${escapeHtml(formatCents(bal.availableForPayoutCents, currency))}</div></div>
    <div class="box"><div class="k">Total Paid Out</div><div class="v">${escapeHtml(formatCents(bal.paidCents, currency))}</div></div>
    <div class="box"><div class="k">Clawbacks / Deficit</div><div class="v">${escapeHtml(formatCents(bal.clawedBackCents, currency))}</div></div>
  </div>
  <h3>Double-Entry Partner Ledger History</h3>
  <table>
    <thead><tr><th>Date</th><th>Entry Type</th><th>Description</th><th class="num">Amount</th><th>Entry Hash</th></tr></thead>
    <tbody>${ledgerRows || '<tr><td colspan="5">No settled ledger entries yet.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const analytics = computeAnalytics(state);
  const s = analytics.summary;
  const lines = [
    '# HELP affiliateforge_partners_active Number of active affiliate partners',
    '# TYPE affiliateforge_partners_active gauge',
    `affiliateforge_partners_active ${s.activePartners}`,
    '# HELP affiliateforge_clicks_human_total Total human referral clicks recorded',
    '# TYPE affiliateforge_clicks_human_total counter',
    `affiliateforge_clicks_human_total ${s.humanClicks}`,
    '# HELP affiliateforge_clicks_bot_filtered_total Total bot clicks filtered from attribution',
    '# TYPE affiliateforge_clicks_bot_filtered_total counter',
    `affiliateforge_clicks_bot_filtered_total ${s.botClicksFiltered}`,
    '# HELP affiliateforge_conversions_total Total referred conversions recorded',
    '# TYPE affiliateforge_conversions_total counter',
    `affiliateforge_conversions_total ${s.conversionsCount}`,
    '# HELP affiliateforge_net_revenue_cents Net referred revenue in integer cents',
    '# TYPE affiliateforge_net_revenue_cents gauge',
    `affiliateforge_net_revenue_cents ${s.netRevenueCents}`,
    '# HELP affiliateforge_payable_liability_cents Approved partner payable liability in integer cents',
    '# TYPE affiliateforge_payable_liability_cents gauge',
    `affiliateforge_payable_liability_cents ${s.approvedPayableCents}`,
    '# HELP affiliateforge_paid_out_cents Total commissions paid out in integer cents',
    '# TYPE affiliateforge_paid_out_cents counter',
    `affiliateforge_paid_out_cents ${s.paidOutCents}`,
    '# HELP affiliateforge_fraud_savings_cents Commission cents protected by Anti-Self-Referral Fraud Guard',
    '# TYPE affiliateforge_fraud_savings_cents gauge',
    `affiliateforge_fraud_savings_cents ${s.fraudSavingsCents}`,
    '# HELP affiliateforge_ledger_balanced Whether double-entry trial balance drift is zero (1=yes, 0=no)',
    '# TYPE affiliateforge_ledger_balanced gauge',
    `affiliateforge_ledger_balanced ${s.ledgerBalanced ? 1 : 0}`
  ];
  return lines.join('\n') + '\n';
}

function buildForensicBundle(state) {
  return {
    product: 'AffiliateForge',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    auditVerification: verifyAuditChain(state.auditLog || []),
    ledgerVerification: verifyLedgerChain(state.ledgerEntries || []),
    analytics: computeAnalytics(state),
    counts: {
      programs: (state.programs || []).length,
      partners: (state.partners || []).length,
      clicks: (state.clicks || []).length,
      referrals: (state.referrals || []).length,
      conversions: (state.conversions || []).length,
      commissions: (state.commissions || []).length,
      fraudAlerts: (state.fraudAlerts || []).length,
      ledgerEntries: (state.ledgerEntries || []).length,
      payoutBatches: (state.payoutBatches || []).length,
      auditLog: (state.auditLog || []).length
    },
    ledgerHead: (state.ledgerEntries || []).slice(-10),
    auditHead: (state.auditLog || []).slice(-10)
  };
}

module.exports = {
  exportCommissionsCsv,
  exportPayoutBatchCsv,
  exportAuditCsv,
  renderExecutiveReportHtml,
  renderPartnerStatementHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
