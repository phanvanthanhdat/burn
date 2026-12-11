(() => {
  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  const parts = window.location.pathname.split('/').filter(Boolean);
  const slug = decodeURIComponent(parts[1] || '');

  async function loadStatus() {
    if (!slug) {
      document.getElementById('brandName').textContent = 'Invalid Status Page URL';
      return;
    }
    try {
      const res = await fetch(`/api/public/status/${encodeURIComponent(slug)}`);
      if (!res.ok) {
        document.getElementById('brandName').textContent = 'Status Page Not Found';
        document.getElementById('overallBanner').className = 'status-banner OUTAGE';
        document.getElementById('overallTitle').textContent = `No public status page found for "${slug}"`;
        return;
      }
      const data = await res.json();
      render(data);
    } catch (err) {
      document.getElementById('overallTitle').textContent = `Unable to load status feed: ${err.message}`;
    }
  }

  function statusColor(s) {
    if (s === 'UP' || s === 'OPERATIONAL') return '#059669';
    if (s === 'DEGRADED') return '#d97706';
    return '#dc2626';
  }

  function render(data) {
    document.title = `${data.brand.logoText || data.brand.name} — System Status`;
    const brandEl = document.getElementById('brandName');
    brandEl.textContent = data.brand.logoText || data.brand.name;
    brandEl.style.color = data.brand.primaryColor || '#2563eb';

    document.getElementById('brandMeta').textContent = `SLA Target: ${data.slaTargetPct}% · P95 Latency: ${data.p95LatencyMs} ms`;
    document.getElementById('lastUpdated').textContent = `Updated ${new Date(data.generatedAt).toLocaleString()}`;

    const badgeUrl = `/api/public/badge/${encodeURIComponent(slug)}.svg`;
    document.getElementById('statusBadgeImg').src = badgeUrl;

    const banner = document.getElementById('overallBanner');
    banner.className = `status-banner ${data.overallStatus}`;
    document.getElementById('overallTitle').textContent = data.overallMessage;
    document.getElementById('overallSub').textContent = `${data.components.length} monitored service(s) · Real-time white-label telemetry`;
    document.getElementById('overallUptime').textContent = `${Number(data.uptime30dPct).toFixed(3)}%`;

    const maintEl = document.getElementById('maintenanceSection');
    if (data.maintenance && data.maintenance.length > 0) {
      maintEl.innerHTML = data.maintenance.map((m) => `
        <div class="status-card" style="border-left:4px solid #3b82f6;">
          <div style="font-weight:700;color:#1d4ed8;">${m.active ? 'Active' : 'Scheduled'} Maintenance: ${esc(m.title)}</div>
          <div style="font-size:13px;color:#475569;margin-top:4px;">${esc(m.description || 'Planned maintenance window.')}</div>
          <div style="font-size:11.5px;color:#64748b;margin-top:6px;">${esc(m.startsAt.slice(0, 16).replace('T', ' '))} UTC → ${esc(m.endsAt.slice(0, 16).replace('T', ' '))} UTC</div>
        </div>
      `).join('');
    } else {
      maintEl.innerHTML = '';
    }

    const compEl = document.getElementById('componentsList');
    compEl.innerHTML = data.components.map((c) => {
      const bars = (c.dailyBars || []).map((b) =>
        `<div class="bar-day ${esc(b.status)}" title="${esc(b.date)} · ${b.uptimePct}% uptime (${b.downtimeMinutes}m down)"></div>`
      ).join('');
      const sslText = c.sslDaysRemaining !== null && c.sslDaysRemaining !== undefined
        ? ` · SSL ${c.sslDaysRemaining}d`
        : '';
      return `
        <div class="status-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
            <div>
              <strong>${esc(c.name)}</strong>
              <span style="color:#64748b;font-size:12px;margin-left:8px;">${esc(c.group)} · ${esc(c.type)}${esc(sslText)}</span>
            </div>
            <div style="font-weight:700;font-size:13px;color:${statusColor(c.status)};">
              ${esc(c.status)} · ${Number(c.uptime30dPct).toFixed(2)}%
            </div>
          </div>
          <div class="bars-strip">${bars}</div>
          <div class="bars-meta">
            <span>30 days ago</span>
            <span>${c.lastLatencyMs != null ? `Last latency: ${c.lastLatencyMs} ms` : 'Heartbeat monitor'}</span>
            <span>Today</span>
          </div>
        </div>
      `;
    }).join('') || '<div class="status-card">No components published yet.</div>';

    const incEl = document.getElementById('incidentsList');
    incEl.innerHTML = (data.incidents || []).map((inc) => `
      <div class="status-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <strong>${esc(inc.title)}</strong>
          <span style="font-size:11.5px;font-weight:700;padding:3px 9px;border-radius:999px;background:${inc.status === 'RESOLVED' ? '#dcfce7;color:#15803d' : '#fee2e2;color:#b91c1c'};">
            ${esc(inc.status)} · ${esc(inc.impact)}
          </span>
        </div>
        <div style="font-size:12px;color:#64748b;margin-top:4px;">
          Started: ${esc(inc.startedAt.slice(0, 16).replace('T', ' '))} UTC
          ${inc.resolvedAt ? ` · Resolved: ${esc(inc.resolvedAt.slice(0, 16).replace('T', ' '))} UTC` : ' · Ongoing'}
        </div>
        <div style="margin-top:10px;border-left:2px solid #e2e8f0;padding-left:12px;display:flex;flex-direction:column;gap:8px;">
          ${(inc.updates || []).map((u) => `
            <div>
              <strong style="font-size:12px;color:#334155;">${esc(u.status)}</strong>
              <span style="font-size:11.5px;color:#64748b;margin-left:6px;">${esc(u.createdAt.slice(0, 16).replace('T', ' '))} UTC</span>
              <div style="font-size:13px;color:#1e293b;margin-top:2px;">${esc(u.message)}</div>
            </div>
          `).join('')}
        </div>
      </div>
    `).join('') || '<div class="status-card" style="color:#059669;font-weight:600;">No incidents reported in the past 30 days.</div>';

    document.getElementById('supportFooter').textContent = `Support: ${data.brand.supportEmail || 'N/A'}`;
    document.getElementById('embedHint').textContent = `Badge: ${window.location.origin}${badgeUrl}`;
  }

  loadStatus();
})();
