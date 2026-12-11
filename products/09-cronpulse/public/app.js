(() => {
  'use strict';

  const DEFAULT_API_KEY = 'cp_admin_dev_key_2026';
  const STORAGE_KEY = 'cronpulse_api_key_v1';

  const VIEW_META = {
    overview: {
      title: 'Operations Overview',
      subtitle: "Real-time cron heartbeat telemetry & dead-man's-switch status"
    },
    monitors: {
      title: 'Monitors & Cron Tester',
      subtitle: 'Configure schedules, test 5-field cron expressions, and manage ping keys'
    },
    runs: {
      title: 'Run History & Anomalies',
      subtitle: 'Inspect execution durations vs. p95 baselines, anomalies, and stdout/stderr tails'
    },
    incidents: {
      title: 'Incidents',
      subtitle: 'Triage, acknowledge, and resolve missed runs, failures, and runtime anomalies'
    },
    maintenance: {
      title: 'Maintenance Windows',
      subtitle: 'Schedule planned downtime windows to suppress alerts cleanly'
    },
    webhooks: {
      title: 'Alert Webhooks & Scoped Tokens',
      subtitle: 'Manage HMAC-SHA256 signed alert channels, deliveries, and least-privilege API tokens'
    },
    audit: {
      title: 'Audit Chain & Exports',
      subtitle: 'Verify cryptographic SHA-256 tamper-evident ledger and download compliance reports'
    }
  };

  const state = {
    apiKey: DEFAULT_API_KEY,
    activeView: 'overview',
    monitors: [],
    monitorsById: new Map(),
    runs: [],
    expandedRunIds: new Set(),
    incidents: [],
    maintenanceWindows: [],
    webhooks: [],
    deliveries: [],
    tokens: [],
    sse: null,
    sseRefreshTimer: null,
    snippetMonitor: null,
    snippetTab: 'curl',
    cronPreviewTimer: null,
    modalCronTimer: null
  };

  // ---------- Utilities ----------
  function $(id) {
    return document.getElementById(id);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtDuration(ms) {
    if (ms === null || ms === undefined || !Number.isFinite(Number(ms))) return '—';
    const n = Number(ms);
    if (n < 1000) return `${Math.round(n)}ms`;
    if (n < 60_000) return `${(n / 1000).toFixed(2)}s`;
    const mins = Math.floor(n / 60_000);
    const secs = Math.round((n % 60_000) / 1000);
    return `${mins}m ${secs}s`;
  }

  function fmtSec(sec) {
    if (sec === null || sec === undefined || !Number.isFinite(Number(sec))) return '—';
    const s = Math.round(Number(sec));
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return `${h}h ${m}m`;
  }

  function fmtTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false
    });
  }

  function fmtRelative(iso) {
    if (!iso) return '—';
    const ts = new Date(iso).getTime();
    if (!Number.isFinite(ts)) return '—';
    const diffSec = Math.round((ts - Date.now()) / 1000);
    const abs = Math.abs(diffSec);
    let label;
    if (abs < 60) label = `${abs}s`;
    else if (abs < 3600) label = `${Math.floor(abs / 60)}m`;
    else if (abs < 86400) label = `${Math.floor(abs / 3600)}h ${Math.floor((abs % 3600) / 60)}m`;
    else label = `${Math.floor(abs / 86400)}d`;
    return diffSec >= 0 ? `in ${label}` : `${label} ago`;
  }

  function statusClass(status) {
    const s = String(status || 'pending').toLowerCase().replace(/[^a-z0-9_]/g, '');
    return `status-${s || 'pending'}`;
  }

  function statusPillHtml(status, labelOverride = null) {
    const text = labelOverride || String(status || 'pending').toUpperCase();
    return `<span class="status-pill ${statusClass(status)}">${esc(text)}</span>`;
  }

  function showToast(message, type = 'info') {
    const stack = $('toast-stack');
    if (!stack) return;
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = String(message || '');
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.25s ease';
      setTimeout(() => el.remove(), 260);
    }, 3800);
  }

  async function copyText(text, label = 'Copied to clipboard') {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      showToast(label, 'success');
    } catch {
      showToast('Clipboard copy failed — copy manually.', 'warn');
    }
  }

  async function apiFetch(url, options = {}) {
    const headers = {
      'x-api-key': state.apiKey,
      ...(options.headers || {})
    };
    if (options.body !== undefined && typeof options.body !== 'string') {
      headers['content-type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(url, { ...options, headers });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(data?.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function updateExportLinks() {
    const q = `?apiKey=${encodeURIComponent(state.apiKey)}`;
    const map = [
      ['link-export-runs-csv', `/api/export/runs.csv${q}`],
      ['link-export-incidents-csv', `/api/export/incidents.csv${q}`],
      ['link-export-report-html', `/api/export/report.html${q}`],
      ['link-export-forensic', `/api/export/forensic-bundle${q}`]
    ];
    for (const [id, href] of map) {
      const el = $(id);
      if (el) el.setAttribute('href', href);
    }
  }

  // ---------- Modals ----------
  function openModal(id) {
    const el = $(id);
    if (el) el.classList.add('open');
  }

  function closeModal(id) {
    const el = $(id);
    if (el) el.classList.remove('open');
  }

  function closeAllModals() {
    document.querySelectorAll('.modal-backdrop.open').forEach((m) => m.classList.remove('open'));
  }

  // ---------- Navigation ----------
  function switchView(viewName) {
    if (!VIEW_META[viewName]) return;
    state.activeView = viewName;

    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });

    $('topbar-title').textContent = VIEW_META[viewName].title;
    $('topbar-subtitle').textContent = VIEW_META[viewName].subtitle;

    const sidebar = $('sidebar');
    if (sidebar) sidebar.classList.remove('mobile-open');

    refreshActiveView();
  }

  async function refreshActiveView() {
    try {
      switch (state.activeView) {
        case 'overview':
          await loadOverview();
          break;
        case 'monitors':
          await loadMonitors();
          break;
        case 'runs':
          await loadRunsView();
          break;
        case 'incidents':
          await loadIncidents();
          break;
        case 'maintenance':
          await loadMaintenance();
          break;
        case 'webhooks':
          await loadWebhooksAndTokens();
          break;
        case 'audit':
          await loadAudit();
          break;
      }
    } catch (err) {
      showToast(`Failed to load ${state.activeView}: ${err.message}`, 'error');
    }
  }

  function scheduleSseRefresh() {
    if (state.sseRefreshTimer) clearTimeout(state.sseRefreshTimer);
    state.sseRefreshTimer = setTimeout(() => {
      state.sseRefreshTimer = null;
      refreshActiveView();
    }, 350);
  }

  // ---------- SSE Connection ----------
  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }

    const pill = $('sse-status-pill');
    const txt = $('sse-status-text');
    pill.className = 'sse-pill';
    txt.textContent = 'CONNECTING';

    const url = `/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`;
    const es = new EventSource(url);
    state.sse = es;

    const markConnected = () => {
      pill.className = 'sse-pill connected';
      txt.textContent = 'LIVE SSE';
    };

    es.onopen = markConnected;
    es.addEventListener('connected', markConnected);

    const liveEvents = [
      'ping.start',
      'ping.complete',
      'ping.fail',
      'ping.log',
      'incident.opened',
      'incident.resolved',
      'anomaly.detected',
      'monitor.created',
      'monitor.updated',
      'monitor.deleted'
    ];

    for (const evName of liveEvents) {
      es.addEventListener(evName, (evt) => {
        markConnected();
        let payload = null;
        try {
          payload = JSON.parse(evt.data);
        } catch {
          payload = null;
        }
        if (evName === 'incident.opened') {
          showToast(`Incident opened: ${payload?.monitorName || payload?.incident?.monitorName || 'Monitor'}`, 'error');
        } else if (evName === 'anomaly.detected') {
          showToast(`Anomaly detected on ${payload?.monitorName || 'Monitor'}`, 'warn');
        } else if (evName === 'incident.resolved') {
          showToast(`Incident resolved: ${payload?.monitorName || payload?.incident?.monitorName || 'Monitor'}`, 'success');
        }
        scheduleSseRefresh();
      });
    }

    es.onerror = () => {
      pill.className = 'sse-pill error';
      txt.textContent = 'RECONNECTING';
    };
  }

  // ---------- Badge Counter ----------
  function updateOpenIncidentBadge(count) {
    const badge = $('nav-open-incidents-badge');
    if (!badge) return;
    const n = Number(count || 0);
    badge.textContent = String(n);
    badge.classList.toggle('hidden', n <= 0);
  }

  // ---------- VIEW 1: OVERVIEW ----------
  async function loadOverview() {
    const [overview, monRes] = await Promise.all([
      apiFetch('/api/overview'),
      apiFetch('/api/monitors')
    ]);
    state.monitors = monRes.monitors || [];
    state.monitorsById = new Map(state.monitors.map((m) => [m.id, m]));

    const m = overview.metrics || {};
    const sc = m.statusCounts || {};
    const audit = overview.auditCheck || {};

    $('kpi-total-monitors').textContent = String(m.totalMonitors ?? 0);
    $('kpi-monitors-sub').textContent = `${sc.up || 0} up · ${(sc.anomaly || 0) + (sc.late || 0) + (sc.degraded || 0)} warning · ${sc.down || 0} down`;

    $('kpi-success-rate').textContent = `${m.successRatePct ?? 100}%`;
    $('kpi-runs-sub').textContent = `${m.successfulRuns ?? 0}/${m.totalRuns ?? 0} runs healthy (${m.anomalyRuns ?? 0} anomalies)`;

    $('kpi-open-incidents').textContent = String(m.openIncidents ?? 0);
    $('kpi-incidents-sub').textContent = `${m.totalIncidents ?? 0} total recorded`;
    updateOpenIncidentBadge(m.openIncidents ?? 0);

    $('kpi-avg-mttr').textContent = fmtSec(m.avgMttrSec ?? 0);
    $('kpi-audit-sub').textContent = audit.valid
      ? `Audit chain: VERIFIED (${audit.checked} entries)`
      : 'Audit chain: TAMPERED!';

    $('overview-sse-clients').textContent = `SSE Clients: ${overview.sseClients ?? 0}`;

    renderFleetHealthBar(m.totalMonitors || 0, sc);
    renderOverviewUpcoming(overview.upcoming || []);
    renderOverviewIncidents(overview.recentIncidents || []);
    renderOverviewRuns(overview.recentRuns || []);
  }

  function renderFleetHealthBar(total, sc) {
    const bar = $('fleet-health-bar');
    const legend = $('fleet-health-legend');
    const warnCount = (sc.late || 0) + (sc.anomaly || 0) + (sc.degraded || 0);
    const pausedCount = (sc.paused || 0) + (sc.pending || 0);
    const segments = [
      { label: 'Up', count: sc.up || 0, cls: 'seg-up', color: 'var(--emerald)' },
      { label: 'Running', count: sc.running || 0, cls: 'seg-running', color: 'var(--cyan)' },
      { label: 'Late / Anomaly', count: warnCount, cls: 'seg-warn', color: 'var(--amber)' },
      { label: 'Down', count: sc.down || 0, cls: 'seg-down', color: 'var(--crimson)' },
      { label: 'Maintenance', count: sc.maintenance || 0, cls: 'seg-maintenance', color: 'var(--violet)' },
      { label: 'Paused / Pending', count: pausedCount, cls: 'seg-paused', color: '#475569' }
    ];

    if (!total) {
      bar.innerHTML = '';
      legend.innerHTML = '<span class="field-hint">No monitors configured yet.</span>';
      return;
    }

    bar.innerHTML = segments
      .filter((s) => s.count > 0)
      .map((s) => `<div class="health-bar-seg ${s.cls}" style="width:${((s.count / total) * 100).toFixed(2)}%" title="${esc(s.label)}: ${s.count}"></div>`)
      .join('');

    legend.innerHTML = segments
      .map(
        (s) => `
        <span class="legend-item tabular">
          <span class="legend-dot" style="background:${s.color}"></span>
          <span>${esc(s.label)}: <strong>${s.count}</strong></span>
        </span>`
      )
      .join('');
  }

  function renderOverviewUpcoming(upcoming) {
    const list = $('overview-upcoming-list');
    if (!upcoming.length) {
      list.innerHTML = '<div class="empty-state">No active scheduled check-ins pending.</div>';
      return;
    }
    list.innerHTML = upcoming
      .map(
        (u) => `
        <div class="feed-item">
          <div class="feed-item-main">
            <div class="feed-item-title">${esc(u.name)}</div>
            <div class="feed-item-sub">
              <span class="env-chip">${esc(u.environment)}</span>
              <span class="mono" style="margin-left:6px;">${esc(u.slug)}</span>
            </div>
          </div>
          <div style="text-align:right;">
            ${statusPillHtml(u.status)}
            <div class="field-hint mono" style="margin-top:4px;">${esc(fmtRelative(u.nextExpectedAt))} · ${esc(fmtTime(u.nextExpectedAt))}</div>
          </div>
        </div>`
      )
      .join('');
  }

  function renderOverviewIncidents(incidents) {
    const list = $('overview-incidents-list');
    if (!incidents.length) {
      list.innerHTML = '<div class="empty-state">Zero incidents recorded — fleet is clean.</div>';
      return;
    }
    list.innerHTML = incidents
      .map(
        (inc) => `
        <div class="feed-item">
          <div class="feed-item-main">
            <div class="feed-item-title">
              ${statusPillHtml(inc.severity, inc.type)}
              <span style="margin-left:6px;">${esc(inc.monitorName)}</span>
            </div>
            <div class="feed-item-sub">${esc(inc.summary)}</div>
          </div>
          <div style="text-align:right;">
            ${statusPillHtml(inc.status)}
            <div class="field-hint mono" style="margin-top:4px;">${esc(fmtRelative(inc.openedAt))}</div>
          </div>
        </div>`
      )
      .join('');
  }

  function renderOverviewRuns(runs) {
    const tbody = $('overview-runs-tbody');
    if (!runs.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No executions recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = runs
      .map((r) => {
        const mon = state.monitorsById.get(r.monitorId);
        const monName = mon ? mon.name : r.monitorId;
        return `
          <tr>
            <td><strong>${esc(monName)}</strong></td>
            <td>${statusPillHtml(r.status)}</td>
            <td class="mono tabular">${esc(fmtDuration(r.durationMs))}</td>
            <td class="mono tabular">${r.exitCode === null || r.exitCode === undefined ? '—' : esc(String(r.exitCode))}</td>
            <td class="mono">${esc(r.host || '—')}</td>
            <td class="mono">${esc(fmtTime(r.finishedAt || r.startedAt))}</td>
          </tr>`;
      })
      .join('');
  }

  // ---------- VIEW 2: MONITORS & CRON TESTER ----------
  async function loadMonitors() {
    const params = new URLSearchParams();
    const q = $('mon-filter-q').value.trim();
    const env = $('mon-filter-env').value;
    const status = $('mon-filter-status').value;
    if (q) params.set('q', q);
    if (env) params.set('environment', env);
    if (status) params.set('status', status);

    const qs = params.toString() ? `?${params.toString()}` : '';
    const data = await apiFetch(`/api/monitors${qs}`);
    state.monitors = data.monitors || [];
    for (const mon of state.monitors) state.monitorsById.set(mon.id, mon);
    renderMonitorsGrid(state.monitors);
  }

  function renderMonitorsGrid(monitors) {
    const grid = $('monitors-grid');
    if (!monitors.length) {
      grid.innerHTML = '<div class="card empty-state" style="grid-column:1/-1;">No monitors match the current filter. Click "+ New Monitor" to add one.</div>';
      return;
    }

    grid.innerHTML = monitors
      .map((m) => {
        const effectiveStatus = m.paused ? 'paused' : m.status;
        const scheduleText = m.scheduleType === 'interval' ? `Every ${m.intervalSec}s` : m.cronExpression;
        const p95 = m.baselineStats?.p95Ms ? fmtDuration(m.baselineStats.p95Ms) : '—';
        const lastDur = m.lastDurationMs !== null && m.lastDurationMs !== undefined ? fmtDuration(m.lastDurationMs) : '—';
        const tagsHtml = (m.tags || []).map((t) => `<span class="tag-chip">#${esc(t)}</span>`).join('');

        return `
          <article class="card monitor-card" data-monitor-id="${esc(m.id)}">
            <div class="monitor-card-top">
              <div style="min-width:0;">
                <h3 class="monitor-name">${esc(m.name)}</h3>
                <div class="monitor-slug">${esc(m.slug)} · ${esc(m.timezone || 'UTC')}</div>
              </div>
              ${statusPillHtml(effectiveStatus)}
            </div>

            ${m.description ? `<p class="monitor-desc">${esc(m.description)}</p>` : ''}

            <div class="monitor-meta-grid">
              <div>
                <div class="meta-cell-label">Schedule</div>
                <div class="meta-cell-val mono">${esc(scheduleText)}</div>
              </div>
              <div>
                <div class="meta-cell-label">Last / p95 Runtime</div>
                <div class="meta-cell-val mono tabular">${esc(lastDur)} / ${esc(p95)}</div>
              </div>
              <div>
                <div class="meta-cell-label">Next Expected</div>
                <div class="meta-cell-val mono">${m.paused ? 'Paused' : esc(fmtRelative(m.nextExpectedAt))}</div>
              </div>
            </div>

            <div class="monitor-tags">
              <span class="env-chip">${esc(m.environment)}</span>
              <span class="tag-chip mono">grace ${esc(String(m.gracePeriodSec))}s</span>
              ${m.publicVisible ? '<span class="tag-chip" style="color:#67e8f9;">Public Status</span>' : ''}
              ${m.allowOverlap ? '<span class="tag-chip">Overlap OK</span>' : ''}
              ${tagsHtml}
            </div>

            <div class="monitor-actions">
              <button class="btn btn-emerald btn-xs" data-action="test-ping" data-id="${esc(m.id)}" type="button">▶ Test Ping</button>
              <button class="btn btn-xs" data-action="snippets" data-id="${esc(m.id)}" type="button">&lt;/&gt; Snippets</button>
              ${
                m.paused
                  ? `<button class="btn btn-amber btn-xs" data-action="resume" data-id="${esc(m.id)}" type="button">Resume</button>`
                  : `<button class="btn btn-ghost btn-xs" data-action="pause" data-id="${esc(m.id)}" type="button">Pause</button>`
              }
              <button class="btn btn-ghost btn-xs" data-action="rotate-key" data-id="${esc(m.id)}" type="button">↻ Rotate Key</button>
              <button class="btn btn-danger btn-xs" data-action="delete" data-id="${esc(m.id)}" type="button">Delete</button>
            </div>
          </article>`;
      })
      .join('');
  }

  async function runCronPreview(expr, tz, containerEl) {
    if (!expr || !expr.trim()) {
      containerEl.className = 'cron-preview-box invalid';
      containerEl.innerHTML = '<div class="cron-preview-desc">Enter a 5-field cron expression (e.g. */15 * * * *) or macro (@hourly, @daily).</div>';
      return;
    }
    try {
      const res = await apiFetch('/api/cron/preview', {
        method: 'POST',
        body: { expression: expr.trim(), timezone: (tz || 'UTC').trim(), count: 5 }
      });
      containerEl.className = 'cron-preview-box';
      const runsHtml = (res.nextRuns || [])
        .map((iso, i) => `<li>#${i + 1} · ${esc(fmtTime(iso))} <span style="color:var(--text-muted);">(${esc(fmtRelative(iso))})</span></li>`)
        .join('');
      containerEl.innerHTML = `
        <div class="cron-preview-desc">✓ ${esc(res.description)} <span class="mono" style="color:var(--text-muted); font-weight:400;">[${esc(res.expanded)} · ${esc(res.timezone)}]</span></div>
        <ul class="cron-next-list">${runsHtml}</ul>`;
    } catch (err) {
      containerEl.className = 'cron-preview-box invalid';
      containerEl.innerHTML = `<div class="cron-preview-desc">✕ ${esc(err.message)}</div>`;
    }
  }

  function openSnippetsModal(monitor) {
    state.snippetMonitor = monitor;
    state.snippetTab = 'curl';
    $('modal-snippets-title').textContent = `Integration Snippets — ${monitor.name}`;
    $('modal-snippets-subtitle').textContent = `Ping Key: ${monitor.pingKey} · Slug: ${monitor.slug}`;
    document.querySelectorAll('.snippet-tab').forEach((t) => {
      t.classList.toggle('active', t.dataset.snippetTab === 'curl');
    });
    renderSnippetContent();
    openModal('modal-snippets');
  }

  function buildSnippetText(mon, tab) {
    const origin = window.location.origin;
    const pingUrl = `${origin}/ping/${mon.pingKey}`;
    const badgeUrl = `${origin}/badge/${mon.slug}.svg`;

    if (tab === 'curl') {
      return `# Simple heartbeat ping on completion
curl -fsS -m 10 --retry 3 -X POST "${pingUrl}" \\
  -H "Content-Type: application/json" \\
  -d '{"durationMs": 1420, "output": "job completed ok"}'

# Full start + complete/fail wrapper in shell
curl -fsS "${pingUrl}/start" > /dev/null
if your_backup_command; then
  curl -fsS -X POST "${pingUrl}/complete" -d "exit=0 ok"
else
  curl -fsS -X POST "${pingUrl}/fail?exitCode=1" -d "command failed"
fi`;
    }

    if (tab === 'cli') {
      return `# Zero-dependency CLI wrapper (tracks start, duration, exit code & tail logs)
npx cronpulse exec \\
  --url "${origin}" \\
  --key "${mon.pingKey}" \\
  -- /usr/local/bin/run-${mon.slug}.sh`;
    }

    if (tab === 'sdk') {
      return `import { CronPulseClient } from 'cronpulse/sdk';

const pulse = new CronPulseClient({
  baseUrl: '${origin}'
});

await pulse.wrap('${mon.pingKey}', async ({ log }) => {
  await log('Starting ${mon.name}...');
  // Your scheduled job logic here
  return 'Job finished successfully';
}, { captureResult: true });`;
    }

    return `# Embeddable Live SVG Status Badge (requires Public Status enabled)
URL:
${badgeUrl}

Markdown:
[![${mon.name} Status](${badgeUrl})](${origin}/status)

HTML:
<a href="${origin}/status"><img src="${badgeUrl}" alt="${mon.name} status" /></a>`;
  }

  function renderSnippetContent() {
    const mon = state.snippetMonitor;
    if (!mon) return;
    const text = buildSnippetText(mon, state.snippetTab);
    $('snippet-code-content').textContent = text;

    const previewEl = $('snippet-badge-preview');
    if (state.snippetTab === 'badge') {
      previewEl.classList.remove('hidden');
      previewEl.innerHTML = mon.publicVisible
        ? `<div style="display:flex; align-items:center; gap:10px;"><span class="field-hint">Live Preview:</span><img src="/badge/${encodeURIComponent(mon.slug)}.svg?t=${Date.now()}" alt="Status badge" /></div>`
        : `<div class="field-hint" style="color:var(--amber);">Note: This monitor has Public Status disabled, so /badge/${esc(mon.slug)}.svg returns 404 until made public.</div>`;
    } else {
      previewEl.classList.add('hidden');
      previewEl.innerHTML = '';
    }
  }

  function openTestPingModal(monitor) {
    $('test-ping-subtitle').textContent = `${monitor.name} (${monitor.slug})`;
    $('tp-ping-key').value = monitor.pingKey;
    $('tp-action').value = 'complete';
    $('tp-duration').value = monitor.baselineStats?.medianMs ? Math.round(monitor.baselineStats.medianMs) : 2450;
    $('tp-output').value = monitor.expectedOutputKeyword
      ? `Simulated run completed [${monitor.expectedOutputKeyword}]`
      : 'Simulated run completed successfully';
    openModal('modal-test-ping');
  }

  // ---------- VIEW 3: RUN HISTORY & ANOMALIES ----------
  async function loadRunsView() {
    const [monRes, runsRes] = await Promise.all([
      apiFetch('/api/monitors'),
      apiFetch('/api/runs?limit=120')
    ]);
    state.monitors = monRes.monitors || [];
    state.monitorsById = new Map(state.monitors.map((m) => [m.id, m]));
    state.runs = runsRes.runs || [];

    const monSelect = $('runs-filter-monitor');
    const prevVal = monSelect.value;
    monSelect.innerHTML =
      '<option value="">All Monitors</option>' +
      state.monitors.map((m) => `<option value="${esc(m.id)}">${esc(m.name)} (${esc(m.environment)})</option>`).join('');
    if (prevVal && state.monitorsById.has(prevVal)) {
      monSelect.value = prevVal;
    }

    renderRunsFiltered();
  }

  function renderRunsFiltered() {
    const monId = $('runs-filter-monitor').value;
    const status = $('runs-filter-status').value;
    const anomaliesOnly = $('runs-filter-anomalies-only').checked;
    const q = $('runs-filter-q').value.trim().toLowerCase();

    const filtered = state.runs.filter((r) => {
      if (monId && r.monitorId !== monId) return false;
      if (status && r.status !== status) return false;
      if (anomaliesOnly && !(Array.isArray(r.anomalies) && r.anomalies.length > 0)) return false;
      if (q) {
        const hay = `${r.monitorName || ''} ${r.host || ''} ${r.output || ''} ${r.id || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    $('runs-count-pill').textContent = `${filtered.length} runs`;
    renderDurationChart(filtered, monId);
    renderRunsTable(filtered);
  }

  function renderDurationChart(runs, selectedMonId) {
    const container = $('runs-duration-chart');
    const p95Pill = $('runs-chart-p95-pill');
    const subtitle = $('runs-chart-subtitle');

    const chartRuns = runs
      .filter((r) => typeof r.durationMs === 'number' && r.durationMs >= 0)
      .slice(0, 30)
      .reverse();

    if (!chartRuns.length) {
      p95Pill.textContent = 'p95: —';
      container.innerHTML = '<div class="empty-state" style="width:100%;">No duration samples match the current filter.</div>';
      return;
    }

    let p95Ms = 0;
    if (selectedMonId && state.monitorsById.has(selectedMonId)) {
      const mon = state.monitorsById.get(selectedMonId);
      p95Ms = mon.baselineStats?.p95Ms || 0;
      subtitle.textContent = `Showing up to 30 recent runs for "${mon.name}" vs. p95 baseline`;
    } else {
      const sorted = chartRuns.map((r) => r.durationMs).sort((a, b) => a - b);
      p95Ms = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] || 0;
      subtitle.textContent = 'Showing up to 30 recent fleet runs (select a monitor for exact monitor p95 baseline)';
    }

    p95Pill.textContent = `p95: ${fmtDuration(p95Ms)}`;
    const maxVal = Math.max(p95Ms * 1.15, ...chartRuns.map((r) => r.durationMs), 10);
    const p95BottomPct = p95Ms > 0 ? Math.min(96, Math.max(4, (p95Ms / maxVal) * 100)) : 0;

    const baselineHtml = p95Ms > 0
      ? `<div class="chart-baseline-line" style="bottom: calc(26px + ${(p95BottomPct * 0.75).toFixed(1)}%);">
           <span class="chart-baseline-label">p95 ${esc(fmtDuration(p95Ms))}</span>
         </div>`
      : '';

    const barsHtml = chartRuns
      .map((r) => {
        const pct = Math.max(4, Math.min(100, (r.durationMs / maxVal) * 100));
        const cls = r.status === 'failed' ? 'failed' : (r.status === 'anomaly' ? 'anomaly' : (r.status === 'running' ? 'running' : ''));
        const title = `${r.monitorName || r.monitorId} · ${r.status.toUpperCase()} · ${fmtDuration(r.durationMs)} · ${fmtTime(r.finishedAt || r.startedAt)}`;
        return `
          <div class="chart-bar-col" title="${esc(title)}">
            <div class="chart-bar ${cls}" style="height:${pct.toFixed(1)}%"></div>
            <span class="chart-bar-label">${esc(fmtDuration(r.durationMs))}</span>
          </div>`;
      })
      .join('');

    container.innerHTML = baselineHtml + barsHtml;
  }

  function renderRunsTable(runs) {
    const tbody = $('runs-tbody');
    if (!runs.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No runs match the current filters.</td></tr>';
      return;
    }

    tbody.innerHTML = runs
      .map((r) => {
        const expanded = state.expandedRunIds.has(r.id);
        const anomaliesHtml = Array.isArray(r.anomalies) && r.anomalies.length
          ? r.anomalies.map((a) => `<span class="status-pill status-anomaly" title="${esc(a.message || '')}">${esc(a.type)}</span>`).join(' ')
          : '<span class="field-hint">—</span>';

        const mainRow = `
          <tr>
            <td>
              <strong>${esc(r.monitorName || r.monitorId)}</strong>
              <div class="field-hint mono">${esc(r.environment || '')} · ${esc(r.id)}</div>
            </td>
            <td>${statusPillHtml(r.status)}</td>
            <td class="mono tabular">${esc(fmtDuration(r.durationMs))}</td>
            <td class="mono tabular">${r.exitCode === null || r.exitCode === undefined ? '—' : esc(String(r.exitCode))}</td>
            <td class="mono">${esc(r.host || '—')}</td>
            <td>${anomaliesHtml}</td>
            <td class="mono">${esc(fmtTime(r.finishedAt || r.startedAt))}</td>
            <td>
              <button class="btn btn-xs btn-ghost" data-toggle-run-log="${esc(r.id)}" type="button">
                ${expanded ? 'Hide Log' : 'Output'}
              </button>
            </td>
          </tr>`;

        if (!expanded) return mainRow;

        const anomalyDetails = Array.isArray(r.anomalies) && r.anomalies.length
          ? r.anomalies.map((a) => `[${a.type}] (${a.severity || 'warn'}) ${a.message || ''}`).join('\n') + '\n---\n'
          : '';
        const logText = `${anomalyDetails}${r.output || '(no stdout/stderr captured for this run)'}`;

        return (
          mainRow +
          `<tr class="run-output-row">
            <td colspan="8">
              <pre class="run-output-pre">${esc(logText)}</pre>
            </td>
          </tr>`
        );
      })
      .join('');
  }

  // ---------- VIEW 4: INCIDENTS ----------
  async function loadIncidents() {
    const status = $('inc-filter-status').value;
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    const data = await apiFetch(`/api/incidents${qs}`);
    state.incidents = data.incidents || [];

    const openCount = state.incidents.filter((i) => i.status === 'open').length;
    if (!status) updateOpenIncidentBadge(openCount);
    $('inc-summary-pill').textContent = `${state.incidents.length} incidents (${openCount} open)`;

    const tbody = $('incidents-tbody');
    if (!state.incidents.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No incidents found for this filter.</td></tr>';
      return;
    }

    tbody.innerHTML = state.incidents
      .map((inc) => {
        const isOpen = inc.status === 'open';
        const ackNote = inc.acknowledged
          ? `<div class="field-hint" style="color:#67e8f9;">Acked by ${esc(inc.acknowledgedBy || 'admin')}</div>`
          : '';
        const resNote = inc.resolutionNote
          ? `<div class="field-hint">${esc(inc.resolutionNote)}</div>`
          : '';
        const mttrText = inc.mttrSec !== null && inc.mttrSec !== undefined
          ? `MTTR: ${fmtSec(inc.mttrSec)}`
          : `Open ${fmtRelative(inc.openedAt)}`;

        return `
          <tr>
            <td>
              ${statusPillHtml(inc.severity, inc.severity)}
              <div class="mono" style="font-size:11.5px; margin-top:4px; color:var(--text-primary);">${esc(inc.type)}</div>
            </td>
            <td>
              <strong>${esc(inc.monitorName)}</strong>
              <div style="margin-top:3px;"><span class="env-chip">${esc(inc.environment)}</span></div>
            </td>
            <td style="max-width:360px;">
              <div>${esc(inc.summary)}</div>
              ${ackNote}
              ${resNote}
            </td>
            <td>
              ${statusPillHtml(inc.status)}
              ${inc.occurrences > 1 ? `<div class="field-hint mono">×${esc(String(inc.occurrences))}</div>` : ''}
            </td>
            <td class="mono">
              <div>${esc(fmtTime(inc.openedAt))}</div>
              <div class="field-hint">${esc(mttrText)}</div>
            </td>
            <td>
              <div style="display:flex; gap:6px; flex-wrap:wrap;">
                ${
                  isOpen && !inc.acknowledged
                    ? `<button class="btn btn-amber btn-xs" data-inc-action="ack" data-id="${esc(inc.id)}" type="button">Ack</button>`
                    : ''
                }
                ${
                  isOpen
                    ? `<button class="btn btn-emerald btn-xs" data-inc-action="resolve" data-id="${esc(inc.id)}" type="button">Resolve</button>`
                    : '<span class="field-hint">Closed</span>'
                }
              </div>
            </td>
          </tr>`;
      })
      .join('');
  }

  // ---------- VIEW 5: MAINTENANCE WINDOWS ----------
  async function loadMaintenance() {
    const data = await apiFetch('/api/maintenance');
    state.maintenanceWindows = data.maintenanceWindows || [];
    const tbody = $('maintenance-tbody');
    if (!state.maintenanceWindows.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No maintenance windows scheduled.</td></tr>';
      return;
    }

    const nowMs = Date.now();
    tbody.innerHTML = state.maintenanceWindows
      .map((w) => {
        const sMs = new Date(w.startsAt).getTime();
        const eMs = new Date(w.endsAt).getTime();
        const isLive = w.enabled && nowMs >= sMs && nowMs <= eMs;
        const scopeDetail =
          w.scope === 'all'
            ? 'All Monitors'
            : w.scope === 'environment'
              ? `env: ${w.environment}`
              : w.scope === 'tag'
                ? `tags: ${(w.tags || []).join(', ') || '*'}`
                : w.scope;

        const statePill = !w.enabled
          ? statusPillHtml('disabled', 'DISABLED')
          : isLive
            ? statusPillHtml('maintenance', 'ACTIVE NOW')
            : nowMs < sMs
              ? statusPillHtml('info', 'SCHEDULED')
              : statusPillHtml('paused', 'EXPIRED');

        return `
          <tr>
            <td>
              <strong>${esc(w.name)}</strong>
              ${w.reason ? `<div class="field-hint">${esc(w.reason)}</div>` : ''}
            </td>
            <td><span class="tag-chip mono">${esc(scopeDetail)}</span></td>
            <td class="mono" style="font-size:12px;">
              <div>${esc(fmtTime(w.startsAt))}</div>
              <div class="field-hint">→ ${esc(fmtTime(w.endsAt))}</div>
            </td>
            <td>${statePill}</td>
            <td>
              <div style="display:flex; gap:6px;">
                <button class="btn btn-ghost btn-xs" data-mnt-action="toggle" data-id="${esc(w.id)}" data-enabled="${w.enabled ? '1' : '0'}" type="button">
                  ${w.enabled ? 'Disable' : 'Enable'}
                </button>
                <button class="btn btn-danger btn-xs" data-mnt-action="delete" data-id="${esc(w.id)}" type="button">Delete</button>
              </div>
            </td>
          </tr>`;
      })
      .join('');
  }

  function initMaintenanceDefaultDates() {
    const toLocalInput = (d) => {
      const pad = (n) => String(n).padStart(2, '0');
      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
    };
    const start = new Date(Date.now() + 30 * 60_000);
    const end = new Date(Date.now() + 90 * 60_000);
    if (!$('mnt-starts').value) $('mnt-starts').value = toLocalInput(start);
    if (!$('mnt-ends').value) $('mnt-ends').value = toLocalInput(end);
  }

  // ---------- VIEW 6: WEBHOOKS & SCOPED TOKENS ----------
  function showOneTimeSecret(title, desc, secretValue) {
    $('one-time-secret-title').textContent = title;
    $('one-time-secret-desc').textContent = desc;
    $('one-time-secret-value').textContent = secretValue;
    $('one-time-secret-banner').classList.remove('hidden');
  }

  async function loadWebhooksAndTokens() {
    const notice = $('admin-notice-webhooks');
    notice.classList.add('hidden');
    notice.textContent = '';

    const deliveriesPromise = apiFetch('/api/webhooks/deliveries').catch(() => ({ deliveries: [] }));
    const webhooksPromise = apiFetch('/api/webhooks').catch((err) => ({ _error: err.message }));
    const tokensPromise = apiFetch('/api/tokens').catch((err) => ({ _error: err.message }));

    const [delivRes, whRes, tokRes] = await Promise.all([deliveriesPromise, webhooksPromise, tokensPromise]);

    if (whRes._error || tokRes._error) {
      notice.textContent = `Admin API key required for webhook/token management (${whRes._error || tokRes._error}).`;
      notice.classList.remove('hidden');
    }

    state.webhooks = whRes.webhooks || [];
    state.deliveries = delivRes.deliveries || [];
    state.tokens = tokRes.tokens || [];

    renderWebhooksTable();
    renderDeliveriesTable();
    renderTokensTable();
  }

  function renderWebhooksTable() {
    const tbody = $('webhooks-tbody');
    if (!state.webhooks.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No alert webhooks configured (or Admin key required).</td></tr>';
      return;
    }
    tbody.innerHTML = state.webhooks
      .map(
        (w) => `
        <tr>
          <td>
            <strong>${esc(w.name)}</strong>
            <div class="field-hint mono" style="word-break:break-all;">${esc(w.url)}</div>
          </td>
          <td>
            <span class="env-chip">${esc(w.format)}</span>
            <span class="tag-chip mono">env:${esc(w.environment || '*')}</span>
            <div class="field-hint mono" style="margin-top:4px;">${esc((w.events || []).join(', '))}</div>
          </td>
          <td class="mono" style="font-size:11.5px;">
            <div>${esc(w.secret || '—')}</div>
            ${w.previousSecret ? `<div class="field-hint">prev: ${esc(w.previousSecret)}</div>` : ''}
          </td>
          <td>${statusPillHtml(w.enabled ? 'up' : 'disabled', w.enabled ? 'ENABLED' : 'DISABLED')}</td>
          <td>
            <div style="display:flex; gap:5px; flex-wrap:wrap;">
              <button class="btn btn-emerald btn-xs" data-wh-action="test" data-id="${esc(w.id)}" type="button">Test</button>
              <button class="btn btn-amber btn-xs" data-wh-action="rotate" data-id="${esc(w.id)}" type="button">Rotate Secret</button>
              <button class="btn btn-ghost btn-xs" data-wh-action="toggle" data-id="${esc(w.id)}" data-enabled="${w.enabled ? '1' : '0'}" type="button">${w.enabled ? 'Disable' : 'Enable'}</button>
              <button class="btn btn-danger btn-xs" data-wh-action="delete" data-id="${esc(w.id)}" type="button">Delete</button>
            </div>
          </td>
        </tr>`
      )
      .join('');
  }

  function renderDeliveriesTable() {
    const tbody = $('deliveries-tbody');
    $('deliveries-count-pill').textContent = `${state.deliveries.length} deliveries`;
    if (!state.deliveries.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No webhook deliveries recorded yet. Click "Test" on a channel to verify connectivity.</td></tr>';
      return;
    }
    tbody.innerHTML = state.deliveries
      .map(
        (d) => `
        <tr>
          <td class="mono">${esc(fmtTime(d.deliveredAt))}</td>
          <td><strong>${esc(d.webhookName || d.webhookId)}</strong></td>
          <td class="mono">${esc(d.event)}</td>
          <td>${statusPillHtml(d.status)}</td>
          <td class="mono tabular">HTTP ${esc(String(d.httpStatus ?? 0))} · ${esc(fmtDuration(d.durationMs))}</td>
          <td class="mono" style="font-size:11.5px; color:var(--text-secondary);">${esc(d.error || d.responsePreview || 'OK')}</td>
        </tr>`
      )
      .join('');
  }

  function renderTokensTable() {
    const tbody = $('tokens-tbody');
    if (!state.tokens.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No scoped API tokens issued yet.</td></tr>';
      return;
    }
    tbody.innerHTML = state.tokens
      .map((t) => {
        const revoked = Boolean(t.revokedAt);
        const expired = t.expiresAt && new Date(t.expiresAt).getTime() <= Date.now();
        const st = revoked ? 'revoked' : (expired ? 'failed' : 'up');
        const label = revoked ? 'REVOKED' : (expired ? 'EXPIRED' : 'ACTIVE');
        return `
          <tr>
            <td>
              <strong>${esc(t.name)}</strong>
              <div class="field-hint mono">${esc(t.prefix)}</div>
            </td>
            <td>
              <div style="display:flex; gap:4px; flex-wrap:wrap;">
                ${(t.scopes || []).map((s) => `<span class="tag-chip mono">${esc(s)}</span>`).join('')}
                <span class="env-chip">${esc(t.environment || '*')}</span>
              </div>
            </td>
            <td class="mono tabular">
              <div>${esc(String(t.usageCount || 0))} calls</div>
              <div class="field-hint">${t.lastUsedAt ? esc(fmtRelative(t.lastUsedAt)) : 'never used'}</div>
            </td>
            <td>${statusPillHtml(st, label)}</td>
            <td>
              ${
                revoked
                  ? '<span class="field-hint">Revoked</span>'
                  : `<button class="btn btn-danger btn-xs" data-tok-revoke="${esc(t.id)}" type="button">Revoke</button>`
              }
            </td>
          </tr>`;
      })
      .join('');
  }

  // ---------- VIEW 7: AUDIT CHAIN & EXPORTS ----------
  function renderAuditBanner(verification) {
    const banner = $('audit-chain-banner');
    const pill = $('audit-status-pill');
    const hashEl = $('audit-head-hash');
    const countEl = $('audit-checked-count');

    const valid = Boolean(verification?.valid);
    banner.classList.toggle('tampered', !valid);
    pill.className = `status-pill ${valid ? 'status-verified' : 'status-tampered'}`;
    pill.textContent = valid ? 'VERIFIED' : 'TAMPERED';
    hashEl.textContent = verification?.headHash || '—';
    countEl.textContent = valid
      ? `${verification?.checked ?? 0} entries verified`
      : `Broken at seq ${verification?.brokenAt?.seq ?? '?'}: ${verification?.brokenAt?.reason || 'hash mismatch'}`;
  }

  async function loadAudit() {
    updateExportLinks();
    const data = await apiFetch('/api/audit');
    renderAuditBanner(data.verification);

    const entries = data.entries || [];
    const tbody = $('audit-tbody');
    if (!entries.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">Audit ledger is empty.</td></tr>';
      return;
    }

    tbody.innerHTML = entries
      .map(
        (e) => `
        <tr>
          <td class="mono tabular">#${esc(String(e.seq))}</td>
          <td class="mono">${esc(fmtTime(e.timestamp))}</td>
          <td class="mono">${esc(e.actor)}</td>
          <td><span class="tag-chip mono">${esc(e.action)}</span></td>
          <td>${esc(e.summary)}</td>
          <td class="mono" style="font-size:11px; color:#93c5fd;" title="${esc(e.entryHash)}">${esc(String(e.entryHash || '').slice(0, 18))}…</td>
        </tr>`
      )
      .join('');
  }

  // ---------- Event Bindings ----------
  function bindEvents() {
    // Sidebar navigation
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });
    document.querySelectorAll('[data-jump-view]').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.jumpView));
    });

    $('btn-mobile-menu').addEventListener('click', () => {
      $('sidebar').classList.toggle('mobile-open');
    });

    // API Key connector
    $('btn-toggle-key').addEventListener('click', () => {
      const inp = $('api-key-input');
      inp.type = inp.type === 'password' ? 'text' : 'password';
    });

    const applyApiKey = () => {
      const val = $('api-key-input').value.trim();
      if (!val) {
        showToast('Please enter an API key or scoped token.', 'warn');
        return;
      }
      state.apiKey = val;
      try {
        localStorage.setItem(STORAGE_KEY, val);
      } catch {
        // ignore storage errors
      }
      updateExportLinks();
      connectSse();
      refreshActiveView();
      showToast('Connected with updated API key.', 'success');
    };

    $('btn-connect-key').addEventListener('click', applyApiKey);
    $('api-key-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') applyApiKey();
    });

    // Run Sweep Now
    $('btn-run-sweep').addEventListener('click', async () => {
      const btn = $('btn-run-sweep');
      btn.disabled = true;
      try {
        const res = await apiFetch('/api/evaluate', { method: 'POST', body: {} });
        const rep = res.report || {};
        showToast(
          `Sweep checked ${rep.checked ?? 0} monitors: ${rep.missed?.length || 0} missed, ${rep.runaway?.length || 0} runaway, ${rep.suppressedByMaintenance?.length || 0} suppressed.`,
          'info'
        );
        await refreshActiveView();
      } catch (err) {
        showToast(`Sweep failed: ${err.message}`, 'error');
      } finally {
        btn.disabled = false;
      }
    });

    // Modal closing
    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
      btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
    });
    document.querySelectorAll('.modal-backdrop').forEach((bd) => {
      bd.addEventListener('click', (e) => {
        if (e.target === bd) bd.classList.remove('open');
      });
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeAllModals();
    });

    // Monitors filter & refresh
    $('mon-filter-q').addEventListener('input', () => loadMonitors());
    $('mon-filter-env').addEventListener('change', () => loadMonitors());
    $('mon-filter-status').addEventListener('change', () => loadMonitors());
    $('btn-mon-refresh').addEventListener('click', () => loadMonitors());

    // Standalone Cron Tester
    const triggerStandaloneCron = () => {
      runCronPreview($('tester-cron-expr').value, $('tester-cron-tz').value, $('tester-cron-result'));
    };
    $('btn-run-cron-tester').addEventListener('click', triggerStandaloneCron);
    $('tester-cron-expr').addEventListener('input', () => {
      clearTimeout(state.cronPreviewTimer);
      state.cronPreviewTimer = setTimeout(triggerStandaloneCron, 260);
    });
    $('tester-cron-tz').addEventListener('change', triggerStandaloneCron);
    document.querySelectorAll('.cron-preset-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        $('tester-cron-expr').value = btn.dataset.cron;
        triggerStandaloneCron();
      });
    });

    // New Monitor modal
    $('btn-open-new-monitor').addEventListener('click', () => {
      openModal('modal-new-monitor');
      if ($('nm-schedule-type').value === 'cron') {
        runCronPreview($('nm-cron-expr').value, $('nm-timezone').value, $('nm-cron-preview-box'));
      }
    });

    const toggleScheduleFields = () => {
      const isCron = $('nm-schedule-type').value === 'cron';
      $('nm-cron-group').classList.toggle('hidden', !isCron);
      $('nm-cron-preview-wrap').classList.toggle('hidden', !isCron);
      $('nm-interval-group').classList.toggle('hidden', isCron);
      if (isCron) {
        runCronPreview($('nm-cron-expr').value, $('nm-timezone').value, $('nm-cron-preview-box'));
      }
    };
    $('nm-schedule-type').addEventListener('change', toggleScheduleFields);

    const triggerModalCron = () => {
      if ($('nm-schedule-type').value !== 'cron') return;
      clearTimeout(state.modalCronTimer);
      state.modalCronTimer = setTimeout(() => {
        runCronPreview($('nm-cron-expr').value, $('nm-timezone').value, $('nm-cron-preview-box'));
      }, 260);
    };
    $('nm-cron-expr').addEventListener('input', triggerModalCron);
    $('nm-timezone').addEventListener('input', triggerModalCron);

    $('form-new-monitor').addEventListener('submit', async (e) => {
      e.preventDefault();
      const scheduleType = $('nm-schedule-type').value;
      const tagsRaw = $('nm-tags').value.trim();
      const payload = {
        name: $('nm-name').value.trim(),
        description: $('nm-desc').value.trim(),
        environment: $('nm-env').value.trim() || 'production',
        tags: tagsRaw ? tagsRaw.split(',').map((t) => t.trim()).filter(Boolean) : [],
        scheduleType,
        cronExpression: scheduleType === 'cron' ? $('nm-cron-expr').value.trim() : null,
        intervalSec: scheduleType === 'interval' ? Number($('nm-interval-sec').value) : null,
        timezone: $('nm-timezone').value.trim() || 'UTC',
        gracePeriodSec: Number($('nm-grace').value || 120),
        maxRunDurationSec: Number($('nm-max-run').value || 1800),
        minDurationMs: $('nm-min-dur').value ? Number($('nm-min-dur').value) : null,
        maxDurationMs: $('nm-max-dur').value ? Number($('nm-max-dur').value) : null,
        expectedOutputKeyword: $('nm-expected-kw').value.trim(),
        forbiddenOutputKeyword: $('nm-forbidden-kw').value.trim(),
        allowOverlap: $('nm-allow-overlap').checked,
        publicVisible: $('nm-public-visible').checked
      };

      try {
        const res = await apiFetch('/api/monitors', { method: 'POST', body: payload });
        closeModal('modal-new-monitor');
        $('form-new-monitor').reset();
        $('nm-env').value = 'production';
        $('nm-cron-expr').value = '*/15 * * * *';
        $('nm-timezone').value = 'UTC';
        $('nm-grace').value = '120';
        $('nm-max-run').value = '1800';
        $('nm-public-visible').checked = true;
        toggleScheduleFields();
        showToast(`Created monitor "${res.monitor.name}"`, 'success');
        await loadMonitors();
      } catch (err) {
        showToast(`Create monitor failed: ${err.message}`, 'error');
      }
    });

    // Monitor card actions (delegated)
    $('monitors-grid').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;
      const id = btn.dataset.id;
      const mon = state.monitorsById.get(id);
      if (!mon) return;

      try {
        if (action === 'test-ping') {
          openTestPingModal(mon);
          return;
        }
        if (action === 'snippets') {
          openSnippetsModal(mon);
          return;
        }
        if (action === 'pause') {
          await apiFetch(`/api/monitors/${encodeURIComponent(id)}/pause`, { method: 'POST' });
          showToast(`Paused "${mon.name}"`, 'info');
          await loadMonitors();
          return;
        }
        if (action === 'resume') {
          await apiFetch(`/api/monitors/${encodeURIComponent(id)}/resume`, { method: 'POST' });
          showToast(`Resumed "${mon.name}"`, 'success');
          await loadMonitors();
          return;
        }
        if (action === 'rotate-key') {
          if (!confirm(`Rotate ping key for "${mon.name}"? Existing cron scripts using the old key will stop authenticating.`)) return;
          const res = await apiFetch(`/api/monitors/${encodeURIComponent(id)}/rotate-ping-key`, { method: 'POST' });
          showToast(`Rotated ping key for "${mon.name}"`, 'warn');
          await loadMonitors();
          openSnippetsModal(res.monitor);
          return;
        }
        if (action === 'delete') {
          if (!confirm(`Delete monitor "${mon.name}" and its execution history?`)) return;
          await apiFetch(`/api/monitors/${encodeURIComponent(id)}`, { method: 'DELETE' });
          showToast(`Deleted monitor "${mon.name}"`, 'info');
          await loadMonitors();
        }
      } catch (err) {
        showToast(`Action failed: ${err.message}`, 'error');
      }
    });

    // Snippets Modal tabs & copy
    $('snippet-tabs').addEventListener('click', (e) => {
      const tab = e.target.closest('.snippet-tab');
      if (!tab) return;
      state.snippetTab = tab.dataset.snippetTab;
      document.querySelectorAll('.snippet-tab').forEach((t) => {
        t.classList.toggle('active', t === tab);
      });
      renderSnippetContent();
    });
    $('btn-copy-snippet').addEventListener('click', () => {
      copyText($('snippet-code-content').textContent, 'Integration snippet copied!');
    });

    // Test Ping modal submit
    $('form-test-ping').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pingKey = $('tp-ping-key').value;
      const action = $('tp-action').value;
      const durationMs = Number($('tp-duration').value || 0);
      const host = $('tp-host').value.trim();
      const output = $('tp-output').value;

      const endpoint = action === 'complete'
        ? `/ping/${encodeURIComponent(pingKey)}`
        : `/ping/${encodeURIComponent(pingKey)}/${encodeURIComponent(action)}`;

      try {
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            durationMs: action === 'start' ? undefined : durationMs,
            exitCode: action === 'fail' ? 1 : 0,
            host,
            output
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        closeModal('modal-test-ping');
        const extra = data.anomalies?.length ? ` (${data.anomalies.map((a) => a.type).join(', ')})` : '';
        showToast(`Ping accepted: status=${data.status}${extra}`, data.anomalies?.length ? 'warn' : 'success');
        await refreshActiveView();
      } catch (err) {
        showToast(`Test ping failed: ${err.message}`, 'error');
      }
    });

    // Runs view filters & expandable logs
    $('runs-filter-monitor').addEventListener('change', renderRunsFiltered);
    $('runs-filter-status').addEventListener('change', renderRunsFiltered);
    $('runs-filter-anomalies-only').addEventListener('change', renderRunsFiltered);
    $('runs-filter-q').addEventListener('input', renderRunsFiltered);
    $('btn-runs-refresh').addEventListener('click', loadRunsView);

    $('runs-tbody').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-toggle-run-log]');
      if (!btn) return;
      const runId = btn.dataset.toggleRunLog;
      if (state.expandedRunIds.has(runId)) state.expandedRunIds.delete(runId);
      else state.expandedRunIds.add(runId);
      renderRunsFiltered();
    });

    // Incidents view
    $('inc-filter-status').addEventListener('change', loadIncidents);
    $('btn-inc-refresh').addEventListener('click', loadIncidents);
    $('incidents-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-inc-action]');
      if (!btn) return;
      const action = btn.dataset.incAction;
      const id = btn.dataset.id;
      try {
        if (action === 'ack') {
          await apiFetch(`/api/incidents/${encodeURIComponent(id)}/ack`, { method: 'POST' });
          showToast('Incident acknowledged.', 'info');
        } else if (action === 'resolve') {
          await apiFetch(`/api/incidents/${encodeURIComponent(id)}/resolve`, {
            method: 'POST',
            body: { note: 'Resolved manually from Operations Studio' }
          });
          showToast('Incident resolved.', 'success');
        }
        await loadIncidents();
      } catch (err) {
        showToast(`Incident update failed: ${err.message}`, 'error');
      }
    });

    // Maintenance view
    $('btn-maint-refresh').addEventListener('click', loadMaintenance);
    const updateMntScopeFields = () => {
      const scope = $('mnt-scope').value;
      $('mnt-env-field').classList.toggle('hidden', scope !== 'environment');
      $('mnt-tags-field').classList.toggle('hidden', scope !== 'tag');
    };
    $('mnt-scope').addEventListener('change', updateMntScopeFields);
    updateMntScopeFields();

    $('form-maintenance').addEventListener('submit', async (e) => {
      e.preventDefault();
      const scope = $('mnt-scope').value;
      const tagsRaw = $('mnt-tags').value.trim();
      const payload = {
        name: $('mnt-name').value.trim(),
        reason: $('mnt-reason').value.trim(),
        scope,
        environment: scope === 'environment' ? ($('mnt-env').value.trim() || 'production') : '*',
        tags: scope === 'tag' && tagsRaw ? tagsRaw.split(',').map((t) => t.trim()).filter(Boolean) : [],
        startsAt: new Date($('mnt-starts').value).toISOString(),
        endsAt: new Date($('mnt-ends').value).toISOString(),
        enabled: true
      };
      try {
        await apiFetch('/api/maintenance', { method: 'POST', body: payload });
        $('mnt-name').value = '';
        $('mnt-reason').value = '';
        showToast('Maintenance window scheduled.', 'success');
        await loadMaintenance();
      } catch (err) {
        showToast(`Maintenance creation failed: ${err.message}`, 'error');
      }
    });

    $('maintenance-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-mnt-action]');
      if (!btn) return;
      const action = btn.dataset.mntAction;
      const id = btn.dataset.id;
      try {
        if (action === 'toggle') {
          const currentlyEnabled = btn.dataset.enabled === '1';
          await apiFetch(`/api/maintenance/${encodeURIComponent(id)}`, {
            method: 'PATCH',
            body: { enabled: !currentlyEnabled }
          });
          showToast(currentlyEnabled ? 'Maintenance window disabled.' : 'Maintenance window enabled.', 'info');
        } else if (action === 'delete') {
          if (!confirm('Delete this maintenance window?')) return;
          await apiFetch(`/api/maintenance/${encodeURIComponent(id)}`, { method: 'DELETE' });
          showToast('Maintenance window deleted.', 'info');
        }
        await loadMaintenance();
      } catch (err) {
        showToast(`Maintenance update failed: ${err.message}`, 'error');
      }
    });

    // Webhooks & Tokens view
    $('btn-wh-refresh').addEventListener('click', loadWebhooksAndTokens);
    $('btn-dismiss-secret').addEventListener('click', () => {
      $('one-time-secret-banner').classList.add('hidden');
      $('one-time-secret-value').textContent = '';
    });
    $('btn-copy-secret').addEventListener('click', () => {
      copyText($('one-time-secret-value').textContent, 'Credential copied to clipboard!');
    });

    $('form-webhook').addEventListener('submit', async (e) => {
      e.preventDefault();
      const events = Array.from(document.querySelectorAll('.wh-event-cb:checked')).map((c) => c.value);
      const payload = {
        name: $('wh-name').value.trim(),
        url: $('wh-url').value.trim(),
        format: $('wh-format').value,
        environment: $('wh-env').value.trim() || '*',
        events: events.length ? events : ['incident.opened', 'incident.resolved', 'anomaly.detected'],
        enabled: true
      };
      try {
        const res = await apiFetch('/api/webhooks', { method: 'POST', body: payload });
        $('wh-name').value = '';
        $('wh-url').value = '';
        if (res.webhook?.secret) {
          showOneTimeSecret(
            `Webhook Signing Secret — ${res.webhook.name}`,
            'Use this HMAC-SHA256 secret to verify X-CronPulse-Signature headers.',
            res.webhook.secret
          );
        }
        showToast('Webhook channel created.', 'success');
        await loadWebhooksAndTokens();
      } catch (err) {
        showToast(`Create webhook failed: ${err.message}`, 'error');
      }
    });

    $('webhooks-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-wh-action]');
      if (!btn) return;
      const action = btn.dataset.whAction;
      const id = btn.dataset.id;
      try {
        if (action === 'test') {
          const res = await apiFetch(`/api/webhooks/${encodeURIComponent(id)}/test`, { method: 'POST' });
          const del = res.delivery;
          showToast(
            del ? `Test dispatch: ${del.status} (HTTP ${del.httpStatus || 0})` : 'Test dispatch executed.',
            del?.status === 'delivered' ? 'success' : 'warn'
          );
        } else if (action === 'rotate') {
          if (!confirm('Rotate signing secret? The previous secret stays valid for a 24h dual-secret grace period.')) return;
          const res = await apiFetch(`/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, {
            method: 'POST',
            body: { graceHours: 24 }
          });
          if (res.webhook?.secret) {
            showOneTimeSecret(
              `Rotated Webhook Secret — ${res.webhook.name}`,
              'New primary signing secret (previous secret remains active for 24 hours).',
              res.webhook.secret
            );
          }
          showToast('Webhook signing secret rotated.', 'success');
        } else if (action === 'toggle') {
          const enabled = btn.dataset.enabled === '1';
          await apiFetch(`/api/webhooks/${encodeURIComponent(id)}`, {
            method: 'PATCH',
            body: { enabled: !enabled }
          });
          showToast(enabled ? 'Webhook disabled.' : 'Webhook enabled.', 'info');
        } else if (action === 'delete') {
          if (!confirm('Delete this webhook channel?')) return;
          await apiFetch(`/api/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
          showToast('Webhook channel deleted.', 'info');
        }
        await loadWebhooksAndTokens();
      } catch (err) {
        showToast(`Webhook action failed: ${err.message}`, 'error');
      }
    });

    $('form-token').addEventListener('submit', async (e) => {
      e.preventDefault();
      const scopes = Array.from(document.querySelectorAll('.tok-scope-cb:checked')).map((c) => c.value);
      const expiresVal = $('tok-expires').value;
      const payload = {
        name: $('tok-name').value.trim(),
        scopes,
        environment: $('tok-env').value.trim() || '*',
        expiresAt: expiresVal ? new Date(expiresVal).toISOString() : null
      };
      try {
        const res = await apiFetch('/api/tokens', { method: 'POST', body: payload });
        $('tok-name').value = '';
        $('tok-expires').value = '';
        if (res.token) {
          showOneTimeSecret(
            `Scoped API Token Issued — ${res.record?.name || 'Token'}`,
            'Copy this token now. CronPulse stores only its SHA-256 hash.',
            res.token
          );
        }
        showToast('Scoped API token issued.', 'success');
        await loadWebhooksAndTokens();
      } catch (err) {
        showToast(`Issue token failed: ${err.message}`, 'error');
      }
    });

    $('tokens-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-tok-revoke]');
      if (!btn) return;
      const id = btn.dataset.tokRevoke;
      if (!confirm('Revoke this API token immediately?')) return;
      try {
        await apiFetch(`/api/tokens/${encodeURIComponent(id)}/revoke`, { method: 'POST' });
        showToast('API token revoked.', 'warn');
        await loadWebhooksAndTokens();
      } catch (err) {
        showToast(`Revoke failed: ${err.message}`, 'error');
      }
    });

    // Audit view
    $('btn-audit-refresh').addEventListener('click', loadAudit);
    $('btn-verify-audit').addEventListener('click', async () => {
      try {
        const verification = await apiFetch('/api/audit/verify');
        renderAuditBanner(verification);
        showToast(
          verification.valid
            ? `Audit chain verified (${verification.checked} entries intact).`
            : `Audit chain TAMPERED at seq ${verification.brokenAt?.seq ?? '?'}!`,
          verification.valid ? 'success' : 'error'
        );
      } catch (err) {
        showToast(`Verification failed: ${err.message}`, 'error');
      }
    });
  }

  // ---------- Bootstrap ----------
  function init() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved && saved.trim()) {
        state.apiKey = saved.trim();
        $('api-key-input').value = state.apiKey;
      }
    } catch {
      // ignore localStorage restrictions
    }

    initMaintenanceDefaultDates();
    updateExportLinks();
    bindEvents();
    connectSse();
    loadOverview();
    runCronPreview($('tester-cron-expr').value, $('tester-cron-tz').value, $('tester-cron-result'));
  }

  document.addEventListener('DOMContentLoaded', init);
})();
