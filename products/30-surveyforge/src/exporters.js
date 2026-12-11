'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { computeVocAnalytics, toPortalSafeAnalytics } = require('./analytics-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportResponsesCsv(state, options = {}) {
  const maskPii = Boolean(options.maskPii);
  const headers = [
    'Response ID', 'Survey Slug', 'Type', 'Submitted At', 'Channel',
    'Respondent', 'Role', 'Country', 'Account', 'Plan', 'ARR (USD)',
    'Primary Score', 'Bucket', 'Sentiment', 'Sentiment Score', 'Churn Risk',
    'Themes', 'Save Offer Accepted', 'Comment'
  ];
  const rows = (state.responses || []).map((r) => [
    r.id,
    r.surveySlug,
    r.surveyType,
    r.submittedAt,
    r.channel,
    maskPii ? r.respondent.hashedId : (r.respondent.email || r.respondent.name || r.respondent.hashedId),
    r.respondent.role,
    r.respondent.country,
    r.account.name || r.account.id || '',
    r.account.plan || '',
    ((r.account.arrCents || 0) / 100).toFixed(2),
    r.primaryScore === null || r.primaryScore === undefined ? '' : r.primaryScore,
    r.scoreBucket,
    r.sentiment?.label || 'neutral',
    r.sentiment?.score ?? 0,
    r.churnRisk?.score ?? 0,
    (r.sentiment?.themes || []).join(' | '),
    r.saveOffer ? (r.saveOffer.accepted ? 'YES' : 'NO') : '',
    r.comment || ''
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportFollowUpsCsv(state) {
  const headers = [
    'Case ID', 'Status', 'Priority', 'Account', 'ARR (USD)', 'Saved ARR (USD)',
    'Score Bucket', 'Owner', 'SLA Due At', 'SLA Breached', 'Trigger Reason', 'Resolution Summary', 'Created At'
  ];
  const rows = (state.followUps || []).map((f) => [
    f.id,
    f.status,
    f.priority,
    f.accountName,
    ((f.arrCents || 0) / 100).toFixed(2),
    ((f.savedArrCents || 0) / 100).toFixed(2),
    f.scoreBucket,
    f.owner,
    f.slaDueAt,
    f.slaBreached ? 'YES' : 'NO',
    f.triggerReason,
    f.resolutionSummary || '',
    f.createdAt
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportThemesCsv(state) {
  const analytics = computeVocAnalytics(state);
  const headers = ['Theme ID', 'Theme Label', 'Mentions', 'Positive Mentions', 'Negative Mentions', 'Avg Sentiment', 'At-Risk ARR (USD)'];
  const rows = analytics.themeDrivers.map((t) => [
    t.themeId,
    t.label,
    t.mentions,
    t.positiveMentions,
    t.negativeMentions,
    t.avgSentiment,
    ((t.atRiskArrCents || 0) / 100).toFixed(2)
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'ID', 'Timestamp', 'Action', 'Actor', 'Details', 'Hash'];
  const rows = (state.auditLog || []).map((e) => [
    e.seq,
    e.id,
    e.ts,
    e.action,
    e.actor,
    JSON.stringify(e.details || {}),
    e.hash
  ]);
  return toBomCsvBuffer(headers, rows);
}

function formatUsd(cents) {
  return `$${((Number(cents) || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 0 })}`;
}

function renderVocReportHtml(state, mode = 'executive') {
  const isPortal = mode === 'portal';
  const rawAnalytics = computeVocAnalytics(state);
  const analytics = isPortal ? toPortalSafeAnalytics(rawAnalytics) : rawAnalytics;
  const wsName = escapeHtml(state.workspace?.name || 'SurveyForge');
  const title = isPortal ? `${wsName} — Customer Voice & Quality Summary` : `${wsName} — Executive VoC & ARR Sentiment QBR Pack`;

  const themeRows = analytics.themeDrivers.map((t) => `
    <tr>
      <td><strong>${escapeHtml(t.label)}</strong></td>
      <td>${t.mentions}</td>
      <td>${t.positiveMentions}</td>
      <td>${t.negativeMentions}</td>
      <td>${t.avgSentiment}</td>
      ${isPortal ? '' : `<td>${escapeHtml(formatUsd(t.atRiskArrCents))}</td>`}
    </tr>`).join('') || '<tr><td colspan="6">No theme signals yet.</td></tr>';

  const riskRows = isPortal ? '' : rawAnalytics.atRiskAccounts.map((a) => `
    <tr>
      <td><strong>${escapeHtml(a.accountName)}</strong></td>
      <td>${escapeHtml(a.plan)}</td>
      <td>${escapeHtml(formatUsd(a.arrCents))}</td>
      <td>${a.churnRiskScore}/100 (${escapeHtml(a.churnRiskBand)})</td>
      <td>${escapeHtml((a.themes || []).join(', '))}</td>
    </tr>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${title}</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.5; margin: 0; padding: 24px; background: #fff; }
  h1 { font-size: 22px; margin: 0 0 6px; color: #1e1b4b; }
  h2 { font-size: 15px; margin: 22px 0 10px; border-bottom: 2px solid #e2e8f0; padding-bottom: 4px; color: #312e81; }
  .meta { font-size: 12px; color: #64748b; margin-bottom: 18px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }
  .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .label { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #475569; }
  .val { font-size: 22px; font-weight: 700; margin-top: 4px; color: #0f172a; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { border: 1px solid #e2e8f0; padding: 7px 9px; text-align: left; }
  th { background: #f1f5f9; font-weight: 600; }
  .footer { margin-top: 28px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 10px; }
</style>
</head>
<body>
  <h1>${title}</h1>
  <div class="meta">Generated: ${escapeHtml(analytics.generatedAt)} · Mode: ${escapeHtml(isPortal ? 'Zero-Leakage Public Summary' : 'Internal Executive QBR')} · Responses Analyzed: ${analytics.totalResponses}</div>
  <div class="grid">
    <div class="card"><div class="label">NPS Score</div><div class="val">${analytics.nps.npsScore ?? 'N/A'}</div></div>
    <div class="card"><div class="label">${isPortal ? 'CSAT %' : 'ARR-Weighted NPS'}</div><div class="val">${isPortal ? (analytics.csat.csatPct !== null ? `${analytics.csat.csatPct}%` : 'N/A') : (rawAnalytics.nps.arrWeightedNps ?? 'N/A')}</div></div>
    <div class="card"><div class="label">CES Avg (1–7)</div><div class="val">${analytics.ces.avgScore ?? 'N/A'}</div></div>
    <div class="card"><div class="label">${isPortal ? 'Avg Sentiment' : 'Saved ARR'}</div><div class="val">${isPortal ? analytics.sentiment.avgScore : escapeHtml(formatUsd(rawAnalytics.closeTheLoop.savedArrCents))}</div></div>
  </div>
  <h2>Theme Driver Impact Matrix</h2>
  <table>
    <thead><tr><th>Theme</th><th>Mentions</th><th>Positive</th><th>Negative</th><th>Avg Sentiment</th>${isPortal ? '' : '<th>At-Risk ARR</th>'}</tr></thead>
    <tbody>${themeRows}</tbody>
  </table>
  ${isPortal ? '' : `
  <h2>At-Risk Accounts (Churn Risk &ge; 55)</h2>
  <table>
    <thead><tr><th>Account</th><th>Plan</th><th>ARR</th><th>Churn Risk</th><th>Themes</th></tr></thead>
    <tbody>${riskRows || '<tr><td colspan="5">No high-risk accounts detected.</td></tr>'}</tbody>
  </table>`}
  <div class="footer">SurveyForge Self-Hosted VoC Platform · Cryptographically Auditable Report</div>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const a = computeVocAnalytics(state);
  const lines = [
    '# HELP surveyforge_surveys_total Total surveys configured',
    '# TYPE surveyforge_surveys_total gauge',
    `surveyforge_surveys_total ${a.totalSurveys}`,
    '# HELP surveyforge_surveys_active Active surveys',
    '# TYPE surveyforge_surveys_active gauge',
    `surveyforge_surveys_active ${a.activeSurveys}`,
    '# HELP surveyforge_responses_total Total survey responses submitted',
    '# TYPE surveyforge_responses_total counter',
    `surveyforge_responses_total ${a.totalResponses}`,
    '# HELP surveyforge_nps_score Current standard NPS score (-100 to 100)',
    '# TYPE surveyforge_nps_score gauge',
    `surveyforge_nps_score ${a.nps.npsScore ?? 0}`,
    '# HELP surveyforge_nps_arr_weighted Current ARR-weighted NPS score (-100 to 100)',
    '# TYPE surveyforge_nps_arr_weighted gauge',
    `surveyforge_nps_arr_weighted ${a.nps.arrWeightedNps ?? 0}`,
    '# HELP surveyforge_csat_percent Current CSAT satisfaction percentage',
    '# TYPE surveyforge_csat_percent gauge',
    `surveyforge_csat_percent ${a.csat.csatPct ?? 0}`,
    '# HELP surveyforge_ces_avg Current CES average score (1-7)',
    '# TYPE surveyforge_ces_avg gauge',
    `surveyforge_ces_avg ${a.ces.avgScore ?? 0}`,
    '# HELP surveyforge_followups_open Open close-the-loop detractor cases',
    '# TYPE surveyforge_followups_open gauge',
    `surveyforge_followups_open ${a.closeTheLoop.openCases}`,
    '# HELP surveyforge_followups_sla_breached SLA-breached open cases',
    '# TYPE surveyforge_followups_sla_breached gauge',
    `surveyforge_followups_sla_breached ${a.closeTheLoop.slaBreachedCases}`,
    '# HELP surveyforge_saved_arr_cents Total saved ARR in cents',
    '# TYPE surveyforge_saved_arr_cents gauge',
    `surveyforge_saved_arr_cents ${a.closeTheLoop.savedArrCents}`,
    '# HELP surveyforge_fatigue_blocked_total Total impressions suppressed by fatigue guard',
    '# TYPE surveyforge_fatigue_blocked_total counter',
    `surveyforge_fatigue_blocked_total ${a.funnel.fatigueBlocked}`,
    '# HELP surveyforge_audit_entries_total Total tamper-evident audit entries',
    '# TYPE surveyforge_audit_entries_total counter',
    `surveyforge_audit_entries_total ${(state.auditLog || []).length}`
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state) {
  const auditVerification = verifyAuditChain(state.auditLog || []);
  const analytics = computeVocAnalytics(state);
  return {
    product: 'SurveyForge',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    workspace: {
      id: state.workspace?.id,
      name: state.workspace?.name,
      globalCooldownDays: state.workspace?.globalCooldownDays,
      dismissCooldownDays: state.workspace?.dismissCooldownDays
    },
    auditVerification,
    jwks: {
      keys: (state.signingKeys || []).map((k) => ({ ...k.jwk, status: k.status, createdAt: k.createdAt }))
    },
    attestationsCount: (state.attestations || []).length,
    attestations: (state.attestations || []).map((a) => ({
      certId: a.certId,
      periodLabel: a.periodLabel,
      kid: a.kid,
      issuedAt: a.issuedAt,
      claims: a.claims
    })),
    analyticsSummary: analytics,
    counts: {
      surveys: (state.surveys || []).length,
      responses: (state.responses || []).length,
      followUps: (state.followUps || []).length,
      optOuts: (state.optOuts || []).length,
      webhooks: (state.webhooks || []).length,
      apiKeys: (state.apiKeys || []).length,
      auditEntries: (state.auditLog || []).length
    },
    auditTail: (state.auditLog || []).slice(-25)
  };
}

module.exports = {
  exportResponsesCsv,
  exportFollowUpsCsv,
  exportThemesCsv,
  exportAuditCsv,
  renderVocReportHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
