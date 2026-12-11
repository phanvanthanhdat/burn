(() => {
  const state = {
    apiKey: localStorage.getItem('slapulse_api_key') || 'slap_demo_admin_key_2026',
    overview: null,
    clients: [],
    monitors: [],
    incidents: [],
    maintenance: [],
    alerts: [],
    audit: null
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  async function apiFetch(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (path.startsWith('/api/') && path !== '/api/health') {
      headers['X-API-Key'] = state.apiKey;
    }
    if (opts.body && typeof opts.body === 'object') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, { ...opts, headers });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      throw new Error((data && data.message) || `HTTP ${res.status}`);
    }
    return data;
  }

  async function downloadWithAuth(path, filename) {
    const res = await fetch(path, { headers: { 'X-API-Key': state.apiKey } });
    if (!res.ok) throw new Error(`Export failed HTTP ${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function openHtmlReport(clientId) {
    try {
      const html = await apiFetch(`/api/clients/${encodeURIComponent(clientId)}/sla-report.html`);
      const win = window.open('', '_blank');
      if (win) {
        win.document.open();
        win.document.write(html);
        win.document.close();
      }
    } catch (err) {
      showToast(`Failed to open SLA report: ${err.message}`);
    }
  }

  function statusBadge(s) {
    const cls = s === 'UP' || s === 'RESOLVED' ? 'badge-up' : s === 'DEGRADED' ? 'badge-degraded' : 'badge-down';
    return `<span class="badge ${cls}">${esc(s)}</span>`;
  }

  function populateClientSelects() {
    const opts = state.clients.map((c) => `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.slug)})</option>`).join('');
    ['monitorClientSelect', 'incidentClientSelect', 'maintClientSelect'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = opts;
    });
    const alertSel = document.getElementById('alertClientSelect');
    if (alertSel) {
      alertSel.innerHTML = `<option value="">All Clients (Global)</option>${opts}`;
    }
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;
    document.getElementById('overviewKpis').innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">Managed Clients</div>
        <div class="kpi-val">${ov.totalClients}</div>
        <div class="kpi-sub">MRR Tracked: $${Number(ov.totalRetainerMonthlyUsd).toLocaleString()}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Monitors Fleet</div>
        <div class="kpi-val" style="color:${ov.monitorsDown > 0 ? '#fca5a5' : '#6ee7b7'};">${ov.monitorsUp}/${ov.totalMonitors} UP</div>
        <div class="kpi-sub">${ov.monitorsDegraded} degraded · ${ov.monitorsDown} down</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Open Incidents</div>
        <div class="kpi-val" style="color:${ov.openIncidents > 0 ? '#fca5a5' : '#6ee7b7'};">${ov.openIncidents}</div>
        <div class="kpi-sub">${ov.expiringSslCount} SSL cert(s) &le; 30d</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">SLA Credit Exposure</div>
        <div class="kpi-val" style="color:${ov.totalCreditExposureUsd > 0 ? '#fcd34d' : '#6ee7b7'};">$${Number(ov.totalCreditExposureUsd).toLocaleString()}</div>
        <div class="kpi-sub">Audit Chain: ${ov.auditIntegrity?.valid ? 'VERIFIED' : 'TAMPERED'}</div>
      </div>
    `;

    document.getElementById('overviewClientsBody').innerHTML = (ov.clients || []).map((c) => {
      const s = c.slaSummary || {};
      const budgetColor = s.errorBudgetRemainingPct <= 0 ? '#ef4444' : s.errorBudgetRemainingPct < 35 ? '#f59e0b' : '#10b981';
      return `
        <tr>
          <td>
            <strong style="color:${esc(c.primaryColor)};">${esc(c.name)}</strong>
            <div class="muted">${esc(c.customDomainHint)}</div>
          </td>
          <td>$${Number(c.retainerMonthlyUsd).toLocaleString()}/mo</td>
          <td>${c.slaTargetPct}%</td>
          <td><strong>${Number(s.achievedUptimePct).toFixed(3)}%</strong></td>
          <td style="min-width:130px;">
            <div class="muted">${s.errorBudgetRemainingPct}% left</div>
            <div class="progress-track"><div class="progress-fill" style="width:${s.errorBudgetRemainingPct}%;background:${budgetColor};"></div></div>
          </td>
          <td>${s.slaBreached ? `<span class="badge badge-down">$${Number(s.creditAmountUsd).toLocaleString()} DUE</span>` : `<span class="badge badge-up">$0.00 (Met)</span>`}</td>
          <td>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <a class="btn btn-ghost btn-sm" href="/status/${encodeURIComponent(c.slug)}" target="_blank">Status Page ↗</a>
              <button class="btn btn-sm" data-report-client="${esc(c.id)}">SLA PDF</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  function renderClients() {
    document.getElementById('clientsTableBody').innerHTML = state.clients.map((c) => `
      <tr>
        <td>
          <span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:${esc(c.primaryColor)};margin-right:6px;"></span>
          <strong>${esc(c.name)}</strong>
          <div class="muted mono">/status/${esc(c.slug)} · $${Number(c.retainerMonthlyUsd).toLocaleString()}/mo</div>
        </td>
        <td>${c.monitorsUp}/${c.monitorCount} UP</td>
        <td>${c.slaSummary?.slaBreached ? '<span class="badge badge-down">BREACHED</span>' : '<span class="badge badge-up">COMPLIANT</span>'}</td>
        <td><img src="/api/public/badge/${encodeURIComponent(c.slug)}.svg" alt="badge" style="height:20px;" /></td>
        <td>
          <a class="btn btn-ghost btn-sm" href="/status/${encodeURIComponent(c.slug)}" target="_blank">Open Portal</a>
          <button class="btn btn-sm" data-report-client="${esc(c.id)}">SLA Report</button>
        </td>
      </tr>
    `).join('');
  }

  function renderMonitors() {
    const clientMap = new Map(state.clients.map((c) => [c.id, c.name]));
    document.getElementById('monitorsTableBody').innerHTML = state.monitors.map((m) => `
      <tr>
        <td>
          <strong>${esc(m.name)}</strong>
          <div class="muted">${esc(clientMap.get(m.clientId) || m.clientId)} · ${esc(m.group)}</div>
        </td>
        <td><span class="badge badge-info">${esc(m.type)}</span></td>
        <td>${statusBadge(m.currentStatus)}</td>
        <td>
          ${m.lastLatencyMs != null ? `${m.lastLatencyMs} ms` : '—'}
          ${m.sslDaysRemaining != null ? `<div class="muted">SSL: ${m.sslDaysRemaining}d left</div>` : ''}
        </td>
        <td class="mono" style="max-width:250px;word-break:break-all;">
          ${m.type === 'HEARTBEAT' ? `/api/heartbeat/${esc(m.heartbeatToken)}` : esc(m.url)}
        </td>
        <td>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            ${m.type === 'HEARTBEAT'
              ? `<button class="btn btn-success btn-sm" data-ping-hb="${esc(m.heartbeatToken)}">Ping Heartbeat</button>`
              : `<button class="btn btn-sm" data-probe-mon="${esc(m.id)}">Probe Now</button>`}
            <button class="btn btn-danger btn-sm" data-del-mon="${esc(m.id)}">Delete</button>
          </div>
        </td>
      </tr>
    `).join('');
  }

  function renderIncidents() {
    const clientMap = new Map(state.clients.map((c) => [c.id, c.name]));
    document.getElementById('incidentsTableBody').innerHTML = state.incidents.map((inc) => `
      <tr>
        <td>
          <strong>${esc(inc.title)}</strong>
          <div class="muted">${esc(clientMap.get(inc.clientId) || inc.clientId)} · ${inc.updates?.length || 1} update(s)</div>
        </td>
        <td><span class="badge ${inc.impact === 'CRITICAL' ? 'badge-down' : 'badge-degraded'}">${esc(inc.impact)}</span></td>
        <td>${statusBadge(inc.status)}</td>
        <td class="muted">${esc((inc.startedAt || '').slice(0, 16).replace('T', ' '))} UTC</td>
        <td>
          ${inc.status !== 'RESOLVED'
            ? `<button class="btn btn-success btn-sm" data-resolve-inc="${esc(inc.id)}">Resolve</button>`
            : '<span class="muted">Closed</span>'}
        </td>
      </tr>
    `).join('');
  }

  function renderAlertsAndAudit() {
    document.getElementById('alertChannelsBody').innerHTML = state.alerts.map((ch) => `
      <tr>
        <td><strong>${esc(ch.name)}</strong></td>
        <td class="mono">${esc(ch.url)}</td>
        <td class="mono">${esc(ch.secret || '—')}</td>
      </tr>
    `).join('') || '<tr><td colspan="3" class="muted">No alert channels configured yet.</td></tr>';

    if (state.audit) {
      const badge = document.getElementById('auditBadge');
      badge.textContent = state.audit.integrity.valid ? `VERIFIED (${state.audit.integrity.count})` : 'BROKEN CHAIN';
      badge.className = `badge ${state.audit.integrity.valid ? 'badge-up' : 'badge-down'}`;
      document.getElementById('auditTableBody').innerHTML = (state.audit.entries || []).map((e) => `
        <tr>
          <td>${e.seq}</td>
          <td><strong>${esc(e.action)}</strong> <span class="muted">${esc(e.resourceId)}</span></td>
          <td class="muted">${esc(e.actor)}</td>
          <td class="mono">${esc((e.hash || '').slice(0, 14))}…</td>
        </tr>
      `).join('');
    }
  }

  async function refreshAll() {
    try {
      const [ov, monRes, incRes, alertRes, auditRes] = await Promise.all([
        apiFetch('/api/overview'),
        apiFetch('/api/monitors'),
        apiFetch('/api/incidents'),
        apiFetch('/api/alerts/channels'),
        apiFetch('/api/audit?limit=40')
      ]);
      state.overview = ov;
      state.clients = ov.clients || [];
      state.monitors = monRes.monitors || [];
      state.incidents = incRes.incidents || [];
      state.alerts = alertRes.channels || [];
      state.audit = auditRes;

      populateClientSelects();
      renderOverview();
      renderClients();
      renderMonitors();
      renderIncidents();
      renderAlertsAndAudit();
    } catch (err) {
      showToast(`Sync error: ${err.message}`);
    }
  }

  // Navigation switching
  const headings = {
    overview: ['Fleet Overview & SLA Health', 'Real-time multi-client uptime, SSL telemetry, error budgets, and retainer SLA credit exposure.'],
    clients: ['Clients & White-Label Status Pages', 'Manage client retainers, custom brand themes, embeddable SVG badges, and compliance reports.'],
    monitors: ['Monitors & Heartbeat Watchdogs', 'HTTP/API assertions, TLS certificate expiry checks, and dead-man-switch cron heartbeats.'],
    incidents: ['Incidents & Maintenance Windows', 'Publish client status updates and exclude scheduled maintenance from SLA calculations.'],
    simulator: ['SLA Credit & Error Budget Simulator', 'Model retainer SLA credit liability across downtime scenarios before signing contracts.'],
    alerts: ['Signed Alert Webhooks & Audit Chain', 'Configure HMAC-SHA256 alert webhooks and inspect the tamper-evident SHA-256 audit log.']
  };

  document.getElementById('navMenu').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-view]');
    if (!btn) return;
    const view = btn.dataset.view;
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.view-section').forEach((sec) => sec.classList.toggle('hidden', sec.id !== `view-${view}`));
    document.getElementById('viewHeading').textContent = headings[view][0];
    document.getElementById('viewSubheading').textContent = headings[view][1];
  });

  // Delegated click handlers
  document.addEventListener('click', async (e) => {
    const repBtn = e.target.closest('[data-report-client]');
    if (repBtn) return openHtmlReport(repBtn.dataset.reportClient);

    const probeBtn = e.target.closest('[data-probe-mon]');
    if (probeBtn) {
      try {
        const res = await apiFetch(`/api/monitors/${encodeURIComponent(probeBtn.dataset.probeMon)}/probe`, { method: 'POST', body: {} });
        showToast(`Probe finished: ${res.check?.status} (${res.check?.latencyMs}ms)`);
        await refreshAll();
      } catch (err) { showToast(err.message); }
      return;
    }

    const hbBtn = e.target.closest('[data-ping-hb]');
    if (hbBtn) {
      try {
        await apiFetch(`/api/heartbeat/${encodeURIComponent(hbBtn.dataset.pingHb)}`, { method: 'POST', body: { source: 'console' } });
        showToast('Heartbeat ping recorded');
        await refreshAll();
      } catch (err) { showToast(err.message); }
      return;
    }

    const delMon = e.target.closest('[data-del-mon]');
    if (delMon) {
      try {
        await apiFetch(`/api/monitors/${encodeURIComponent(delMon.dataset.delMon)}`, { method: 'DELETE' });
        showToast('Monitor deleted');
        await refreshAll();
      } catch (err) { showToast(err.message); }
      return;
    }

    const resInc = e.target.closest('[data-resolve-inc]');
    if (resInc) {
      try {
        await apiFetch(`/api/incidents/${encodeURIComponent(resInc.dataset.resolveInc)}/updates`, {
          method: 'POST',
          body: { status: 'RESOLVED', message: 'Issue resolved and verified via Agency Console.' }
        });
        showToast('Incident resolved');
        await refreshAll();
      } catch (err) { showToast(err.message); }
    }
  });

  // Form submissions
  document.getElementById('createClientForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/clients', {
        method: 'POST',
        body: {
          name: fd.get('name'),
          slug: fd.get('slug') || undefined,
          primaryColor: fd.get('primaryColor'),
          retainerMonthlyUsd: Number(fd.get('retainerMonthlyUsd')),
          slaTargetPct: Number(fd.get('slaTargetPct')),
          supportEmail: fd.get('supportEmail')
        }
      });
      e.target.reset();
      showToast('Client created with live white-label status page');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  document.getElementById('createMonitorForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/monitors', {
        method: 'POST',
        body: {
          clientId: fd.get('clientId'),
          name: fd.get('name'),
          type: fd.get('type'),
          url: fd.get('url') || undefined,
          expectedKeyword: fd.get('expectedKeyword') || undefined,
          expectedIntervalSec: Number(fd.get('expectedIntervalSec')) || 300
        }
      });
      e.target.reset();
      showToast('Monitor added');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  document.getElementById('createIncidentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/incidents', {
        method: 'POST',
        body: {
          clientId: fd.get('clientId'),
          impact: fd.get('impact'),
          title: fd.get('title'),
          message: fd.get('message')
        }
      });
      e.target.reset();
      showToast('Incident published to client status page');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  document.getElementById('createMaintenanceForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/maintenance', {
        method: 'POST',
        body: {
          clientId: fd.get('clientId'),
          title: fd.get('title'),
          startsAt: fd.get('startsAt'),
          endsAt: fd.get('endsAt')
        }
      });
      showToast('Maintenance window scheduled (excluded from SLA)');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  document.getElementById('slaSimForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const { simulation: s } = await apiFetch('/api/sla/simulate', {
        method: 'POST',
        body: {
          periodDays: Number(fd.get('periodDays')),
          slaTargetPct: Number(fd.get('slaTargetPct')),
          downtimeMinutes: Number(fd.get('downtimeMinutes')),
          retainerMonthlyUsd: Number(fd.get('retainerMonthlyUsd'))
        }
      });
      document.getElementById('slaSimOutput').innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-label">Allowed Downtime</div><div class="kpi-val">${s.allowedDowntimeMinutes}m</div></div>
          <div class="kpi-card"><div class="kpi-label">Simulated Uptime</div><div class="kpi-val">${s.achievedUptimePct}%</div></div>
          <div class="kpi-card"><div class="kpi-label">Credit Tier</div><div class="kpi-val">${s.creditPct}%</div><div class="kpi-sub">${esc(s.tierLabel)}</div></div>
          <div class="kpi-card"><div class="kpi-label">Credit Liability</div><div class="kpi-val" style="color:${s.breached ? '#fca5a5' : '#6ee7b7'};">$${Number(s.creditAmountUsd).toLocaleString()}</div></div>
        </div>
      `;
    } catch (err) { showToast(err.message); }
  });

  document.getElementById('createAlertForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/alerts/channels', {
        method: 'POST',
        body: {
          name: fd.get('name'),
          url: fd.get('url'),
          clientId: fd.get('clientId') || null
        }
      });
      e.target.reset();
      showToast('HMAC-SHA256 alert channel added');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  // Topbar & Sidebar controls
  document.getElementById('saveKeyBtn').addEventListener('click', () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    localStorage.setItem('slapulse_api_key', state.apiKey);
    showToast('API key saved');
    refreshAll();
  });
  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);
  document.getElementById('runTickBtn').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/worker/tick', { method: 'POST', body: { forceAll: false } });
      showToast(`Worker tick completed: ${r.processed || 0} monitor(s) checked`);
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });
  document.getElementById('exportChecksBtn').addEventListener('click', () =>
    downloadWithAuth('/api/exports/checks.csv', `slapulse-checks-${Date.now()}.csv`).catch((err) => showToast(err.message))
  );
  document.getElementById('exportIncidentsBtn').addEventListener('click', () =>
    downloadWithAuth('/api/exports/incidents.csv', `slapulse-incidents-${Date.now()}.csv`).catch((err) => showToast(err.message))
  );

  // Pre-fill sensible ISO timestamps for maintenance form
  const now = new Date();
  const in1h = new Date(now.getTime() + 60 * 60 * 1000);
  const in2h = new Date(now.getTime() + 2 * 60 * 60 * 1000);
  document.getElementById('maintStartsAt').value = in1h.toISOString().slice(0, 19) + 'Z';
  document.getElementById('maintEndsAt').value = in2h.toISOString().slice(0, 19) + 'Z';
  document.getElementById('apiKeyInput').value = state.apiKey;

  refreshAll();
})();
