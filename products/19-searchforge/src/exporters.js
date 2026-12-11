import { escapeHtml } from './search-engine.js';
import { verifyAuditChain } from './security.js';

/**
 * Neutralize Excel/Sheets CSV Formula Injection (=, +, -, @, \t, \r) and RFC 4180 quote.
 */
function csvCell(val) {
  let str = val == null ? '' : String(val);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

export function exportAnalyticsCsv(queries = []) {
  const BOM = Buffer.from([0xef, 0xbb, 0xbf]);
  const header = ['queryId', 'timestamp', 'index', 'query', 'nbHits', 'processingTimeMs', 'appliedRules', 'source'].map(csvCell).join(',');
  const rows = queries.map((q) => [
    q.queryId,
    q.ts,
    q.index,
    q.query,
    q.nbHits,
    q.processingTimeMs,
    (q.appliedRules || []).join('|'),
    q.source || 'api'
  ].map(csvCell).join(','));
  return Buffer.concat([BOM, Buffer.from([header, ...rows].join('\r\n') + '\r\n', 'utf8')]);
}

export function exportIndexDocumentsCsv(indexRecord) {
  const BOM = Buffer.from([0xef, 0xbb, 0xbf]);
  const docs = Object.values(indexRecord.documents || {});
  const blocked = new Set(indexRecord.settings?.unretrievableAttributes || []);
  const colSet = new Set(['objectID']);
  for (const d of docs) {
    for (const k of Object.keys(d)) {
      if (!blocked.has(k)) colSet.add(k);
    }
  }
  const cols = Array.from(colSet);
  const header = cols.map(csvCell).join(',');
  const rows = docs.map((d) =>
    cols.map((c) => {
      const v = d[c];
      return csvCell(Array.isArray(v) ? v.join('; ') : (typeof v === 'object' && v !== null ? JSON.stringify(v) : v));
    }).join(',')
  );
  return Buffer.concat([BOM, Buffer.from([header, ...rows].join('\r\n') + '\r\n', 'utf8')]);
}

export function exportExecutiveReportHtml({ indices, analytics, auditCheck }) {
  const generatedAt = new Date().toISOString();
  const totalDocs = indices.reduce((s, i) => s + i.documentCount, 0);
  const totalRules = indices.reduce((s, i) => s + i.ruleCount, 0);
  const totalSyns = indices.reduce((s, i) => s + i.synonymCount, 0);

  const indexRows = indices.map((i) => `
    <tr>
      <td><strong>${escapeHtml(i.name)}</strong></td>
      <td>${escapeHtml(i.description)}</td>
      <td>${i.documentCount}</td>
      <td>${i.vocabularySize}</td>
      <td>${i.synonymCount}</td>
      <td>${i.ruleCount}</td>
    </tr>
  `).join('');

  const topQueryRows = (analytics.topQueries || []).map((q) => `
    <tr>
      <td>${escapeHtml(q.query)}</td>
      <td>${q.count}</td>
      <td>${q.avgHits}</td>
      <td>${q.avgLatencyMs} ms</td>
    </tr>
  `).join('') || '<tr><td colspan="4">No queries recorded yet.</td></tr>';

  const zeroRows = (analytics.zeroResultQueries || []).map((q) => `
    <tr>
      <td><strong>${escapeHtml(q.query)}</strong></td>
      <td>${escapeHtml(q.index)}</td>
      <td>${q.count}</td>
      <td>${escapeHtml(q.recommendation)}</td>
    </tr>
  `).join('') || '<tr><td colspan="4">Zero-result gap queue is clean.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SearchForge Executive Relevance &amp; Merchandising Report</title>
  <style>
    @page { size: A4; margin: 16mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; line-height: 1.5; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #2563eb; padding-bottom: 12px; margin-bottom: 20px; }
    .brand { font-size: 22px; font-weight: 800; color: #1e3a8a; }
    .meta { text-align: right; font-size: 12px; color: #475569; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
    .kpi { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; }
    .kpi-label { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 600; }
    .kpi-val { font-size: 20px; font-weight: 700; color: #0f172a; margin-top: 4px; }
    h2 { font-size: 15px; color: #1e293b; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin-top: 22px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; font-weight: 600; }
    .badge-ok { display: inline-block; background: #dcfce7; color: #166534; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 700; }
    .badge-err { display: inline-block; background: #fee2e2; color: #991b1b; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 700; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <div class="brand">SearchForge — Executive Relevance &amp; Merchandising Report</div>
      <div style="font-size:12px;color:#475569;">BM25F Full-Text Search, Typo-Tolerant Autocomplete &amp; Merchandising Intelligence</div>
    </div>
    <div class="meta">
      <div>Generated: ${escapeHtml(generatedAt)}</div>
      <div>Audit Chain: <span class="${auditCheck.valid ? 'badge-ok' : 'badge-err'}">${auditCheck.valid ? 'VERIFIED SHA-256' : 'TAMPER DETECTED'}</span></div>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Indexed Documents</div><div class="kpi-val">${totalDocs}</div></div>
    <div class="kpi"><div class="kpi-label">Total Queries</div><div class="kpi-val">${analytics.totalQueries}</div></div>
    <div class="kpi"><div class="kpi-label">Search CTR / Zero-Result</div><div class="kpi-val">${analytics.ctrPct}% / ${analytics.zeroResultRatePct}%</div></div>
    <div class="kpi"><div class="kpi-label">p95 Latency / Rules</div><div class="kpi-val">${analytics.latencyMs.p95} ms / ${totalRules} (${totalSyns} syn)</div></div>
  </div>

  <h2>1. Active Search Indices</h2>
  <table>
    <thead><tr><th>Index</th><th>Description</th><th>Documents</th><th>Vocabulary</th><th>Synonyms</th><th>Rules</th></tr></thead>
    <tbody>${indexRows}</tbody>
  </table>

  <h2>2. Top Performing Search Queries</h2>
  <table>
    <thead><tr><th>Query</th><th>Volume</th><th>Avg Hits</th><th>Avg Latency</th></tr></thead>
    <tbody>${topQueryRows}</tbody>
  </table>

  <h2>3. Actionable Zero-Result Gaps</h2>
  <table>
    <thead><tr><th>Zero-Result Query</th><th>Index</th><th>Missed Searches</th><th>Merchandising Action</th></tr></thead>
    <tbody>${zeroRows}</tbody>
  </table>
</body>
</html>`;
}

export function exportPrometheusMetrics({ indices, analytics, state }) {
  const totalDocs = indices.reduce((s, i) => s + i.documentCount, 0);
  const totalVocab = indices.reduce((s, i) => s + i.vocabularySize, 0);
  const totalRules = indices.reduce((s, i) => s + i.ruleCount, 0);
  const auditCheck = verifyAuditChain(state.auditLog || []);

  const lines = [
    '# HELP searchforge_indices_total Total configured search indices',
    '# TYPE searchforge_indices_total gauge',
    `searchforge_indices_total ${indices.length}`,
    '# HELP searchforge_documents_total Total indexed documents across all indices',
    '# TYPE searchforge_documents_total gauge',
    `searchforge_documents_total ${totalDocs}`,
    '# HELP searchforge_vocabulary_terms_total Total unique indexed terms',
    '# TYPE searchforge_vocabulary_terms_total gauge',
    `searchforge_vocabulary_terms_total ${totalVocab}`,
    '# HELP searchforge_merchandising_rules_total Total merchandising query rules',
    '# TYPE searchforge_merchandising_rules_total gauge',
    `searchforge_merchandising_rules_total ${totalRules}`,
    '# HELP searchforge_queries_total Total recorded search queries',
    '# TYPE searchforge_queries_total counter',
    `searchforge_queries_total ${analytics.totalQueries}`,
    '# HELP searchforge_zero_result_queries_total Total zero-result search queries',
    '# TYPE searchforge_zero_result_queries_total counter',
    `searchforge_zero_result_queries_total ${analytics.zeroResultQueriesCount}`,
    '# HELP searchforge_clicks_total Total recorded search result clicks',
    '# TYPE searchforge_clicks_total counter',
    `searchforge_clicks_total ${analytics.clickCount}`,
    '# HELP searchforge_conversions_total Total recorded search-attributed conversions',
    '# TYPE searchforge_conversions_total counter',
    `searchforge_conversions_total ${analytics.conversionCount}`,
    '# HELP searchforge_ctr_ratio Search click-through rate percentage',
    '# TYPE searchforge_ctr_ratio gauge',
    `searchforge_ctr_ratio ${analytics.ctrPct}`,
    '# HELP searchforge_latency_p95_ms 95th percentile search query latency in ms',
    '# TYPE searchforge_latency_p95_ms gauge',
    `searchforge_latency_p95_ms ${analytics.latencyMs.p95}`,
    '# HELP searchforge_audit_chain_valid Whether the SHA-256 audit chain is intact (1=valid, 0=tampered)',
    '# TYPE searchforge_audit_chain_valid gauge',
    `searchforge_audit_chain_valid ${auditCheck.valid ? 1 : 0}`
  ];
  return lines.join('\n') + '\n';
}

export function exportForensicBundle({ indices, analytics, state }) {
  const auditVerification = verifyAuditChain(state.auditLog || []);
  return {
    bundleVersion: '1.0',
    service: 'SearchForge',
    exportedAt: new Date().toISOString(),
    auditVerification,
    indices,
    analytics,
    apiKeyCount: (state.apiKeys || []).length,
    revokedPortalTokensCount: (state.revokedJtis || []).length,
    webhookCount: (state.webhooks || []).length,
    recentAuditEntries: (state.auditLog || []).slice(-50)
  };
}
