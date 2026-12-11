import { escapeHtml, verifyAuditChain } from './security.js';
import {
  computePostMetrics,
  buildWorkspaceAnalytics,
  rankPosts
} from './prioritization-engine.js';
import { buildCustomerMap, enrichPostAdmin } from './board-engine.js';

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

export function csvCell(value) {
  let str = String(value ?? '');
  if (FORMULA_PREFIX_RE.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

export function buildCsvBuffer(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(lines.join('\r\n') + '\r\n', 'utf8')]);
}

function formatUsd(cents) {
  const val = (Number(cents || 0) / 100).toLocaleString('en-US', {
    minimumFractionDigits: 0,
    maximumFractionDigits: 0
  });
  return `$${val}`;
}

export function exportPostsCsvBuffer(state, workspaceId = null, allowedWorkspaceIds = null) {
  const customersById = buildCustomerMap(state, workspaceId);
  const posts = state.posts
    .filter((p) => (!workspaceId || p.workspaceId === workspaceId) && (!allowedWorkspaceIds?.length || allowedWorkspaceIds.includes(p.workspaceId)))
    .map((p) => enrichPostAdmin(state, p, customersById));
  const ranked = rankPosts(posts, 'arr');

  const headers = [
    'post_id',
    'workspace_id',
    'board',
    'title',
    'status',
    'category',
    'eta',
    'votes',
    'unique_accounts',
    'total_arr_usd',
    'opportunity_arr_usd',
    'combined_arr_usd',
    'enterprise_votes',
    'blockers',
    'rice_score',
    'composite_score',
    'created_at'
  ];

  const rows = ranked.map((p) => [
    p.id,
    p.workspaceId,
    p.boardName || p.boardId,
    p.title,
    p.status,
    p.category,
    p.eta || '',
    p.metrics.voteCount,
    p.metrics.uniqueAccountsCount,
    (p.metrics.totalArrCents / 100).toFixed(2),
    (p.metrics.opportunityArrCents / 100).toFixed(2),
    (p.metrics.combinedRevenueArrCents / 100).toFixed(2),
    p.metrics.enterpriseVotes,
    p.metrics.blockerCount,
    p.metrics.riceScore ?? '',
    p.metrics.compositeScore,
    p.createdAt
  ]);

  return buildCsvBuffer(headers, rows);
}

export function exportCustomersCsvBuffer(state, workspaceId = null, allowedWorkspaceIds = null) {
  const customers = state.customers.filter(
    (c) => (!workspaceId || c.workspaceId === workspaceId) && (!allowedWorkspaceIds?.length || allowedWorkspaceIds.includes(c.workspaceId))
  );
  const headers = [
    'customer_id',
    'workspace_id',
    'account_id',
    'company',
    'name',
    'email',
    'plan',
    'mrr_usd',
    'arr_usd',
    'seats',
    'votes_cast',
    'created_at'
  ];

  const rows = customers.map((c) => {
    const votesCast = state.votes.filter((v) => v.customerId === c.id).length;
    return [
      c.id,
      c.workspaceId,
      c.accountId || '',
      c.company || '',
      c.name,
      c.email || '',
      c.plan,
      (c.mrrCents / 100).toFixed(2),
      (c.arrCents / 100).toFixed(2),
      c.seats,
      votesCast,
      c.createdAt
    ];
  });

  return buildCsvBuffer(headers, rows);
}

export function exportChangelogCsvBuffer(state, workspaceId = null, allowedWorkspaceIds = null) {
  const entries = state.changelogs.filter(
    (c) => (!workspaceId || c.workspaceId === workspaceId) && (!allowedWorkspaceIds?.length || allowedWorkspaceIds.includes(c.workspaceId))
  );
  const headers = [
    'changelog_id',
    'workspace_id',
    'version',
    'title',
    'status',
    'labels',
    'linked_posts',
    'reactions_total',
    'feedback_count',
    'published_at'
  ];

  const rows = entries.map((c) => {
    const totalReactions = Object.values(c.reactions || {}).reduce((acc, n) => acc + (Number(n) || 0), 0);
    return [
      c.id,
      c.workspaceId,
      c.version || '',
      c.title,
      c.status,
      (c.labels || []).join('|'),
      (c.linkedPostIds || []).length,
      totalReactions,
      (c.feedback || []).length,
      c.publishedAt || ''
    ];
  });

  return buildCsvBuffer(headers, rows);
}

/**
 * Generates an XSS-safe Printable A4 Executive Roadmap & ARR Impact Report HTML.
 */
export function buildExecutiveRoadmapHtml(state, workspaceId = null) {
  const ws = workspaceId
    ? state.workspaces.find((w) => w.id === workspaceId)
    : state.workspaces[0];

  const wsName = ws ? ws.brandName : 'PulseBoard Portfolio';
  const primaryColor = ws?.primaryColor || '#6366f1';
  const targetWsId = ws?.id || null;

  const customersById = buildCustomerMap(state, targetWsId);
  const posts = state.posts
    .filter((p) => (!targetWsId || p.workspaceId === targetWsId) && p.status !== 'merged')
    .map((p) => enrichPostAdmin(state, p, customersById));
  const ranked = rankPosts(posts, 'arr');
  const changelogs = state.changelogs.filter((c) => (!targetWsId || c.workspaceId === targetWsId) && c.status === 'published');
  const analytics = buildWorkspaceAnalytics(ranked, state.votes, customersById, changelogs);
  const auditCheck = verifyAuditChain(state.auditLog);

  const tableRows = ranked
    .slice(0, 30)
    .map(
      (p) => `
      <tr>
        <td><strong>${escapeHtml(p.title)}</strong><br><small style="color:#64748b">${escapeHtml(p.boardName || '')} • ${escapeHtml(p.category)}</small></td>
        <td><span class="badge badge-${escapeHtml(p.status)}">${escapeHtml(p.status.replace(/_/g, ' '))}</span></td>
        <td>${escapeHtml(p.eta || 'TBD')}</td>
        <td class="num">${p.metrics.voteCount} (${p.metrics.uniqueAccountsCount} accts)</td>
        <td class="num"><strong>${escapeHtml(formatUsd(p.metrics.combinedRevenueArrCents))}</strong></td>
        <td class="num">${p.metrics.riceScore !== null ? escapeHtml(String(p.metrics.riceScore)) : '—'}</td>
      </tr>`
    )
    .join('\n');

  const releaseRows = changelogs
    .slice(0, 10)
    .map((c) => {
      const rx = Object.values(c.reactions || {}).reduce((a, b) => a + Number(b || 0), 0);
      return `
      <tr>
        <td><strong>${escapeHtml(c.version || 'Release')}</strong></td>
        <td>${escapeHtml(c.title)}</td>
        <td>${escapeHtml((c.labels || []).join(', '))}</td>
        <td class="num">${(c.linkedPostIds || []).length}</td>
        <td class="num">${rx}</td>
        <td>${escapeHtml((c.publishedAt || '').slice(0, 10))}</td>
      </tr>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>${escapeHtml(wsName)} — Executive Product Roadmap & ARR Impact Report</title>
  <style>
    @page { size: A4; margin: 16mm; }
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 3px solid ${escapeHtml(primaryColor)}; padding-bottom: 14px; margin-bottom: 20px; }
    .header h1 { margin: 0 0 4px; font-size: 22px; }
    .meta { font-size: 12px; color: #475569; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 22px; }
    .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }
    .kpi .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; }
    .kpi .val { font-size: 20px; font-weight: 700; margin-top: 4px; color: #0f172a; }
    h2 { font-size: 15px; margin: 22px 0 10px; color: #1e293b; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { border-bottom: 1px solid #e2e8f0; padding: 8px 6px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 600; color: #334155; }
    .num { text-align: right; white-space: nowrap; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 600; text-transform: uppercase; background: #e2e8f0; color: #334155; }
    .badge-planned { background: #dbeafe; color: #1d4ed8; }
    .badge-in_progress { background: #fef3c7; color: #b45309; }
    .badge-shipped { background: #dcfce7; color: #15803d; }
    .footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>${escapeHtml(wsName)} — Executive Product Roadmap &amp; ARR Impact</h1>
      <div class="meta">Generated by PulseBoard Studio • ${escapeHtml(new Date().toISOString())}</div>
    </div>
    <div class="meta" style="text-align:right">
      Audit Chain: <strong>${auditCheck.valid ? 'VERIFIED' : 'INVALID'}</strong> (${auditCheck.checked} events)<br/>
      Head: <code>${escapeHtml(String(auditCheck.headHash || '').slice(0, 14))}</code>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="label">Pipeline Influenced ARR</div><div class="val">${escapeHtml(formatUsd(analytics.totalPipelineArrCents))}</div></div>
    <div class="kpi"><div class="label">Shipped ARR Impact</div><div class="val">${escapeHtml(formatUsd(analytics.shippedArrCents))}</div></div>
    <div class="kpi"><div class="label">Total Votes / Accounts</div><div class="val">${analytics.totalVotes} / ${analytics.uniqueVotingAccounts}</div></div>
    <div class="kpi"><div class="label">Published Releases</div><div class="val">${analytics.publishedChangelogs} (${analytics.totalReactions} rx)</div></div>
  </div>

  <h2>ARR-Weighted Feature Priority Matrix</h2>
  <table>
    <thead>
      <tr>
        <th>Feature Request</th>
        <th>Status</th>
        <th>ETA</th>
        <th class="num">Demand</th>
        <th class="num">Combined ARR</th>
        <th class="num">RICE</th>
      </tr>
    </thead>
    <tbody>
      ${tableRows || '<tr><td colspan="6">No active feature posts yet.</td></tr>'}
    </tbody>
  </table>

  <h2>Recent Shipped Releases</h2>
  <table>
    <thead>
      <tr>
        <th>Version</th>
        <th>Release Title</th>
        <th>Labels</th>
        <th class="num">Linked Posts</th>
        <th class="num">Reactions</th>
        <th>Published</th>
      </tr>
    </thead>
    <tbody>
      ${releaseRows || '<tr><td colspan="6">No published releases yet.</td></tr>'}
    </tbody>
  </table>

  <div class="footer">
    <span>PulseBoard Self-Hosted Product Intelligence</span>
    <span>Confidential — Executive Stakeholder Copy</span>
  </div>
</body>
</html>`;
}

/**
 * Prometheus text exposition format metrics.
 */
export function buildPrometheusMetrics(state) {
  const customersById = buildCustomerMap(state);
  let totalPipelineArr = 0;
  let shippedArr = 0;
  const byStatus = {};

  for (const post of state.posts) {
    byStatus[post.status] = (byStatus[post.status] || 0) + 1;
    if (post.status === 'merged') continue;
    const m = computePostMetrics(post, state.votes, customersById);
    if (post.status === 'shipped') shippedArr += m.combinedRevenueArrCents;
    else if (post.status !== 'declined') totalPipelineArr += m.combinedRevenueArrCents;
  }

  const lines = [
    '# HELP pulseboard_workspaces_total Total workspaces',
    '# TYPE pulseboard_workspaces_total gauge',
    `pulseboard_workspaces_total ${state.workspaces.length}`,
    '# HELP pulseboard_boards_total Total feedback boards',
    '# TYPE pulseboard_boards_total gauge',
    `pulseboard_boards_total ${state.boards.length}`,
    '# HELP pulseboard_posts_total Total feature posts by status',
    '# TYPE pulseboard_posts_total gauge',
    ...Object.entries(byStatus).map(([status, count]) => `pulseboard_posts_total{status="${status}"} ${count}`),
    '# HELP pulseboard_votes_total Total customer votes recorded',
    '# TYPE pulseboard_votes_total counter',
    `pulseboard_votes_total ${state.votes.length}`,
    '# HELP pulseboard_customers_total Total customer accounts tracked',
    '# TYPE pulseboard_customers_total gauge',
    `pulseboard_customers_total ${state.customers.length}`,
    '# HELP pulseboard_pipeline_arr_cents Influenced pipeline ARR in integer cents',
    '# TYPE pulseboard_pipeline_arr_cents gauge',
    `pulseboard_pipeline_arr_cents ${totalPipelineArr}`,
    '# HELP pulseboard_shipped_arr_cents Shipped feature ARR impact in integer cents',
    '# TYPE pulseboard_shipped_arr_cents gauge',
    `pulseboard_shipped_arr_cents ${shippedArr}`,
    '# HELP pulseboard_changelogs_published_total Total published changelog entries',
    '# TYPE pulseboard_changelogs_published_total gauge',
    `pulseboard_changelogs_published_total ${state.changelogs.filter((c) => c.status === 'published').length}`,
    '# HELP pulseboard_webhook_deliveries_total Total webhook deliveries by status',
    '# TYPE pulseboard_webhook_deliveries_total counter',
    `pulseboard_webhook_deliveries_total{status="delivered"} ${state.webhookDeliveries.filter((d) => d.status === 'delivered').length}`,
    `pulseboard_webhook_deliveries_total{status="failed"} ${state.webhookDeliveries.filter((d) => d.status === 'failed').length}`,
    '# HELP pulseboard_audit_events_total Total tamper-evident audit chain entries',
    '# TYPE pulseboard_audit_events_total counter',
    `pulseboard_audit_events_total ${state.auditLog.length}`
  ];

  return lines.join('\n') + '\n';
}

/**
 * Forensic JSON Export Bundle (zero secret leakage).
 */
export function buildForensicBundle(state) {
  const auditVerification = verifyAuditChain(state.auditLog);
  return {
    product: 'PulseBoard',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    auditVerification,
    counts: {
      workspaces: state.workspaces.length,
      boards: state.boards.length,
      customers: state.customers.length,
      posts: state.posts.length,
      votes: state.votes.length,
      comments: state.comments.length,
      changelogs: state.changelogs.length,
      webhooks: state.webhooks.length,
      webhookDeliveries: state.webhookDeliveries.length,
      auditLog: state.auditLog.length
    },
    workspaces: state.workspaces.map((w) => ({
      id: w.id,
      name: w.name,
      slug: w.slug,
      brandName: w.brandName,
      moderationMode: w.moderationMode,
      publicAccess: w.publicAccess,
      pinProtected: Boolean(w.portalPinHash),
      createdAt: w.createdAt
    })),
    boards: state.boards,
    posts: state.posts,
    changelogs: state.changelogs.map((c) => ({
      id: c.id,
      workspaceId: c.workspaceId,
      version: c.version,
      title: c.title,
      status: c.status,
      labels: c.labels,
      linkedPostIds: c.linkedPostIds,
      reactions: c.reactions,
      feedbackCount: (c.feedback || []).length,
      publishedAt: c.publishedAt
    })),
    statusNotifications: state.statusNotifications,
    auditLog: state.auditLog
  };
}
