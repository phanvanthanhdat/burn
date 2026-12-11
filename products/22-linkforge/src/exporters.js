import { escapeHtml, verifyAuditChain } from './security.js';
import { renderBrandedQrSvg } from './qr-engine.js';

const FORMULA_TRIGGERS = /^[=+\-@\t\r]/;

export function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (FORMULA_TRIGGERS.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

/**
 * Returns raw UTF-8 Buffer prefixed with explicit UTF-8 BOM (0xEF 0xBB 0xBF)
 * for seamless Excel compatibility and OWASP CSV formula neutralization.
 */
export function buildBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  return Buffer.concat([bom, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

export function exportLinksCsv(links, { forPortal = false } = {}) {
  const headers = forPortal
    ? ['ID', 'Domain', 'Slug', 'Title', 'Campaign', 'Destination URL', 'Status', 'Human Clicks', 'Unique Visitors', 'QR Scans', 'Conversions', 'Revenue (Cents)', 'Created At']
    : ['ID', 'Workspace ID', 'Domain', 'Slug', 'Title', 'Campaign', 'Destination URL', 'Status', 'Human Clicks', 'Unique Visitors', 'Bot Clicks Filtered', 'QR Scans', 'Conversions', 'Revenue (Cents)', 'Ad Spend (Cents)', 'Created At'];

  const rows = links.map((l) =>
    forPortal
      ? [
          l.id, l.domain, l.slug, l.title, l.campaign, l.destinationUrl, l.status,
          l.stats?.humanClicks || 0, l.stats?.uniqueVisitors || 0, l.stats?.qrScans || 0,
          l.stats?.conversions || 0, l.stats?.revenueCents || 0, l.createdAt
        ]
      : [
          l.id, l.workspaceId, l.domain, l.slug, l.title, l.campaign, l.destinationUrl, l.status,
          l.stats?.humanClicks || 0, l.stats?.uniqueVisitors || 0, l.stats?.botClicks || 0,
          l.stats?.qrScans || 0, l.stats?.conversions || 0, l.stats?.revenueCents || 0,
          l.adSpendCents || 0, l.createdAt
        ]
  );
  return buildBomCsvBuffer(headers, rows);
}

export function exportClicksCsv(clicks) {
  const headers = ['Click ID', 'Timestamp', 'Link ID', 'Slug', 'Bot', 'QR Scan', 'Country', 'Device', 'OS', 'Browser', 'Referrer', 'Variant', 'Match Reason', 'UTM Campaign'];
  const rows = clicks.map((c) => [
    c.id, c.ts, c.linkId, c.slug, c.isBot ? 'true' : 'false', c.isQrScan ? 'true' : 'false',
    c.country, c.device, c.os, c.browser, c.referrerDomain, c.variantId || '', c.matchReason, c.utmCampaign || ''
  ]);
  return buildBomCsvBuffer(headers, rows);
}

export function exportConversionsCsv(conversions) {
  const headers = ['Conversion ID', 'Timestamp', 'Link ID', 'Slug', 'Click ID', 'Variant', 'Event', 'Value (Cents)', 'Currency', 'Order ID'];
  const rows = conversions.map((c) => [
    c.id, c.ts, c.linkId, c.slug, c.clickId || '', c.variantId || '', c.eventName, c.valueCents, c.currency, c.orderId || ''
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function formatMoney(cents, currency = 'USD') {
  const amount = (Number(cents || 0) / 100).toFixed(2);
  return `${currency} ${amount}`;
}

/**
 * Generates an XSS-safe printable A4 Campaign Attribution Report HTML with inline SVG bar chart & QR preview.
 */
export function renderAttributionReportHtml({ workspace, analytics, links, baseUrl = 'https://go.linkforge.app', generatedAt = new Date().toISOString() }) {
  const wsName = escapeHtml(workspace?.name || 'All Workspaces');
  const clientName = escapeHtml(workspace?.clientName || wsName);
  const currency = escapeHtml(workspace?.currency || 'USD');
  const accent = /^#[0-9a-fA-F]{6}$/.test(workspace?.brandColor || '') ? workspace.brandColor : '#4f46e5';

  const series = (analytics.timeSeries || []).slice(-14);
  const maxVal = Math.max(1, ...series.map((d) => d.clicks));
  const barW = 28;
  const chartW = Math.max(360, series.length * (barW + 8) + 20);
  const barsSvg = series
    .map((pt, idx) => {
      const h = Math.max(4, Math.round((pt.clicks / maxVal) * 86));
      const x = 12 + idx * (barW + 8);
      const y = 100 - h;
      return `<rect x="${x}" y="${y}" width="${barW}" height="${h}" rx="4" fill="${accent}"/><text x="${x + barW / 2}" y="114" text-anchor="middle" font-size="9" fill="#64748b">${escapeHtml(pt.day.slice(5))}</text>`;
    })
    .join('');

  const topLink = links[0] || null;
  const qrPreview = topLink
    ? renderBrandedQrSvg(`${baseUrl}/q/${topLink.slug}`, { ...topLink.qrConfig, sizePx: 112, title: `QR for ${topLink.slug}` }).svg
    : '';

  const linkRows = links
    .slice(0, 20)
    .map((l) => {
      const clicks = l.stats?.humanClicks || 0;
      const convs = l.stats?.conversions || 0;
      const cvr = clicks > 0 ? ((convs / clicks) * 100).toFixed(2) : '0.00';
      return `<tr>
        <td><strong>/${escapeHtml(l.slug)}</strong><br/><span class="muted">${escapeHtml(l.title)}</span></td>
        <td>${escapeHtml(l.campaign)}</td>
        <td>${clicks}</td>
        <td>${l.stats?.qrScans || 0}</td>
        <td>${convs} (${cvr}%)</td>
        <td>${escapeHtml(formatMoney(l.stats?.revenueCents || 0, currency))}</td>
      </tr>`;
    })
    .join('');

  const countryRows = (analytics.breakdowns?.countries || [])
    .slice(0, 6)
    .map((c) => `<li><span>${escapeHtml(c.key)}</span><strong>${c.count}</strong></li>`)
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>LinkForge Campaign Attribution Report — ${wsName}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; }
  .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 3px solid ${accent}; padding-bottom: 14px; margin-bottom: 20px; }
  .title { font-size: 22px; font-weight: 800; margin: 0; }
  .muted { color: #64748b; font-size: 12px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px; background: #f8fafc; }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: #64748b; }
  .kpi-val { font-size: 20px; font-weight: 800; margin-top: 4px; color: #0f172a; }
  .panel { border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; margin-bottom: 18px; }
  .panel h2 { font-size: 14px; margin: 0 0 10px; color: #1e293b; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f1f5f9; font-weight: 700; }
  ul.inline-list { list-style: none; padding: 0; margin: 0; display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; font-size: 12px; }
  ul.inline-list li { display: flex; justify-content: space-between; padding: 6px 10px; background: #f8fafc; border-radius: 6px; border: 1px solid #e2e8f0; }
  .footer { margin-top: 22px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 10px; display: flex; justify-content: space-between; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1 class="title">Campaign Attribution Report</h1>
      <div class="muted">Client: ${clientName} &bull; Workspace: ${wsName} &bull; Generated: ${escapeHtml(generatedAt)}</div>
    </div>
    <div>${qrPreview}</div>
  </div>
  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Human Clicks</div><div class="kpi-val">${analytics.totals.humanClicks}</div></div>
    <div class="kpi"><div class="kpi-label">QR Scans</div><div class="kpi-val">${analytics.totals.qrScans}</div></div>
    <div class="kpi"><div class="kpi-label">Conversions (CVR)</div><div class="kpi-val">${analytics.totals.conversions} (${analytics.totals.conversionRatePct}%)</div></div>
    <div class="kpi"><div class="kpi-label">Attributed Revenue</div><div class="kpi-val">${escapeHtml(formatMoney(analytics.totals.revenueCents, currency))}</div></div>
  </div>
  <div class="panel">
    <h2>Daily Click Velocity (Bots Filtered: ${analytics.totals.botClicksFiltered})</h2>
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${chartW} 124" width="100%" height="124">${barsSvg}</svg>
  </div>
  <div class="panel">
    <h2>Top Geographies</h2>
    <ul class="inline-list">${countryRows || '<li><span>No clicks yet</span><strong>0</strong></li>'}</ul>
  </div>
  <div class="panel">
    <h2>Campaign Link Performance</h2>
    <table>
      <thead><tr><th>Short Link</th><th>Campaign</th><th>Clicks</th><th>QR Scans</th><th>Conversions</th><th>Revenue</th></tr></thead>
      <tbody>${linkRows || '<tr><td colspan="6">No links available</td></tr>'}</tbody>
    </table>
  </div>
  <div class="footer">
    <span>Generated by LinkForge Attribution Studio</span>
    <span>Zero-Leakage Client Edition &bull; Privacy-Safe Salted Visitor Hashing</span>
  </div>
</body>
</html>`;
}

export function renderPrometheusMetrics(state) {
  const totalHuman = state.clicks.filter((c) => !c.isBot).length;
  const totalBots = state.clicks.filter((c) => c.isBot).length;
  const totalQr = state.clicks.filter((c) => !c.isBot && c.isQrScan).length;
  const totalRevenue = state.conversions.reduce((s, c) => s + (c.valueCents || 0), 0);
  const deliveredWh = state.webhookDeliveries.filter((d) => d.status === 'delivered').length;
  const failedWh = state.webhookDeliveries.filter((d) => d.status === 'failed').length;

  return [
    '# HELP linkforge_workspaces_total Total configured agency workspaces',
    '# TYPE linkforge_workspaces_total gauge',
    `linkforge_workspaces_total ${state.workspaces.length}`,
    '# HELP linkforge_links_total Total short links',
    '# TYPE linkforge_links_total gauge',
    `linkforge_links_total ${state.links.length}`,
    '# HELP linkforge_clicks_human_total Total verified human clicks',
    '# TYPE linkforge_clicks_human_total counter',
    `linkforge_clicks_human_total ${totalHuman}`,
    '# HELP linkforge_clicks_bot_filtered_total Total filtered bot/crawler clicks',
    '# TYPE linkforge_clicks_bot_filtered_total counter',
    `linkforge_clicks_bot_filtered_total ${totalBots}`,
    '# HELP linkforge_qr_scans_total Total dynamic QR code scans',
    '# TYPE linkforge_qr_scans_total counter',
    `linkforge_qr_scans_total ${totalQr}`,
    '# HELP linkforge_conversions_total Total attributed conversions',
    '# TYPE linkforge_conversions_total counter',
    `linkforge_conversions_total ${state.conversions.length}`,
    '# HELP linkforge_revenue_cents_total Total attributed revenue in cents',
    '# TYPE linkforge_revenue_cents_total counter',
    `linkforge_revenue_cents_total ${totalRevenue}`,
    '# HELP linkforge_webhook_deliveries_total Webhook deliveries by status',
    '# TYPE linkforge_webhook_deliveries_total counter',
    `linkforge_webhook_deliveries_total{status="delivered"} ${deliveredWh}`,
    `linkforge_webhook_deliveries_total{status="failed"} ${failedWh}`,
    '# HELP linkforge_audit_chain_entries Total tamper-evident audit log entries',
    '# TYPE linkforge_audit_chain_entries gauge',
    `linkforge_audit_chain_entries ${state.auditLog.length}`,
    ''
  ].join('\n');
}

export function buildForensicBundle(state, { workspaceId = null } = {}) {
  const auditVerification = verifyAuditChain(state.auditLog);
  const workspaces = workspaceId ? state.workspaces.filter((w) => w.id === workspaceId) : state.workspaces;
  const wsIds = new Set(workspaces.map((w) => w.id));
  return {
    bundleVersion: '1.0',
    product: 'LinkForge',
    exportedAt: new Date().toISOString(),
    auditIntegrity: auditVerification,
    workspaces: workspaces.map((w) => ({
      id: w.id,
      name: w.name,
      slug: w.slug,
      defaultDomain: w.defaultDomain,
      currency: w.currency
    })),
    domains: state.domains.filter((d) => wsIds.has(d.workspaceId)),
    links: state.links
      .filter((l) => wsIds.has(l.workspaceId))
      .map((l) => ({ ...l, passwordHash: undefined, passwordProtected: Boolean(l.passwordHash) })),
    conversions: state.conversions.filter((c) => wsIds.has(c.workspaceId)),
    auditTail: state.auditLog.slice(-100)
  };
}
