(() => {
  'use strict';

  const REFRESH_INTERVAL_SEC = 30;
  let countdown = REFRESH_INTERVAL_SEC;
  let timerId = null;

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
    }, 3200);
  }

  async function copyText(text, label) {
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
      showToast('Copy failed — please copy manually.', 'warn');
    }
  }

  function renderHero(data) {
    const hero = $('status-hero');
    const overall = String(data.overallStatus || 'operational').toLowerCase();
    const monitors = Array.isArray(data.monitors) ? data.monitors : [];

    $('status-service-title').textContent = data.service || 'CronPulse Public Job Health';
    $('status-generated-at').textContent = fmtTime(data.generatedAt);

    hero.className = 'status-hero';
    if (overall === 'warning') hero.classList.add('warning');
    else if (overall === 'degraded') hero.classList.add('degraded');

    const pillLabel = overall === 'operational'
      ? 'ALL SYSTEMS OPERATIONAL'
      : overall === 'warning'
        ? 'PARTIAL ANOMALY / WARNING'
        : 'DEGRADED PERFORMANCE';

    const heroHeading = overall === 'operational'
      ? 'All public scheduled jobs are running smoothly'
      : overall === 'warning'
        ? 'One or more jobs reported a latency anomaly or late check-in'
        : 'One or more scheduled jobs are currently experiencing an outage';

    $('status-overall-pill').innerHTML = `<span class="status-pill ${statusClass(overall)}">${esc(pillLabel)}</span>`;
    $('status-hero-title').textContent = heroHeading;
    $('status-hero-sub').textContent = `Monitoring ${monitors.length} public scheduled job${monitors.length === 1 ? '' : 's'} with live dead-man's-switch verification.`;
  }

  function renderMiniBars(recentStatuses) {
    const items = Array.isArray(recentStatuses) ? [...recentStatuses].slice(0, 14).reverse() : [];
    const padCount = Math.max(0, 14 - items.length);
    const bars = [];

    for (let i = 0; i < padCount; i++) {
      bars.push('<div class="mini-bar empty" title="No recorded run"></div>');
    }
    for (const r of items) {
      const st = String(r.status || 'success').toLowerCase();
      const cls = st === 'failed' ? 'failed' : (st === 'anomaly' ? 'anomaly' : 'success');
      const title = `${st.toUpperCase()} · ${fmtDuration(r.durationMs)} · ${fmtTime(r.finishedAt)}`;
      bars.push(`<div class="mini-bar ${cls}" title="${esc(title)}"></div>`);
    }
    return bars.join('');
  }

  function renderMonitors(monitors) {
    const grid = $('public-jobs-grid');
    if (!monitors.length) {
      grid.innerHTML = '<div class="card empty-state" style="grid-column:1/-1;">No public scheduled jobs are published right now.</div>';
      return;
    }

    const cacheBust = Date.now();
    grid.innerHTML = monitors
      .map((m) => {
        const badgePath = `/badge/${encodeURIComponent(m.slug)}.svg`;
        const rateColor = m.successRatePct >= 99 ? '#34d399' : (m.successRatePct >= 95 ? '#fbbf24' : '#f87171');
        return `
          <article class="card monitor-card">
            <div class="monitor-card-top">
              <div style="min-width:0;">
                <h2 class="monitor-name">${esc(m.name)}</h2>
                <div class="monitor-slug">
                  <span class="env-chip">${esc(m.environment)}</span>
                  <span style="margin-left:6px;">${esc(m.schedule)} · ${esc(m.timezone || 'UTC')}</span>
                </div>
              </div>
              <span class="status-pill ${statusClass(m.status)}">${esc(String(m.status || 'pending').toUpperCase())}</span>
            </div>

            <div class="monitor-meta-grid">
              <div>
                <div class="meta-cell-label">30d Success Rate</div>
                <div class="meta-cell-val mono tabular" style="color:${rateColor};">${esc(String(m.successRatePct ?? 100))}%</div>
              </div>
              <div>
                <div class="meta-cell-label">p95 / Last Runtime</div>
                <div class="meta-cell-val mono tabular">${esc(fmtDuration(m.p95DurationMs))} / ${esc(fmtDuration(m.lastDurationMs))}</div>
              </div>
              <div>
                <div class="meta-cell-label">Next Expected</div>
                <div class="meta-cell-val mono">${m.status === 'paused' ? 'Paused' : esc(fmtRelative(m.nextExpectedAt))}</div>
              </div>
            </div>

            <div>
              <div style="display:flex; justify-content:space-between; align-items:center;">
                <span class="meta-cell-label">Recent 14 Executions</span>
                <span class="field-hint mono">Last ping: ${esc(fmtRelative(m.lastPingAt))}</span>
              </div>
              <div class="mini-bars">${renderMiniBars(m.recentStatuses)}</div>
            </div>

            <div class="badge-preview-row">
              <img src="${badgePath}?t=${cacheBust}" alt="${esc(m.name)} SVG status badge" />
              <div style="display:flex; gap:6px; align-items:center;">
                <a class="btn btn-xs btn-ghost" href="${badgePath}" target="_blank" rel="noopener noreferrer">Open SVG</a>
                <button class="btn btn-xs btn-ghost" data-copy-badge="${esc(m.slug)}" data-badge-name="${esc(m.name)}" type="button">Copy Badge MD</button>
              </div>
            </div>
          </article>`;
      })
      .join('');
  }

  async function loadPublicStatus() {
    try {
      const res = await fetch('/api/public/status', { cache: 'no-store' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      renderHero(data);
      renderMonitors(Array.isArray(data.monitors) ? data.monitors : []);
      countdown = REFRESH_INTERVAL_SEC;
      updateCountdownLabel();
    } catch (err) {
      $('status-hero').className = 'status-hero degraded';
      $('status-overall-pill').innerHTML = '<span class="status-pill status-down">UNAVAILABLE</span>';
      $('status-hero-title').textContent = 'Unable to load public job status';
      $('status-hero-sub').textContent = err.message;
    }
  }

  function updateCountdownLabel() {
    const pill = $('status-refresh-pill');
    if (pill) pill.textContent = `Auto-refresh: ${countdown}s`;
  }

  function startAutoRefresh() {
    if (timerId) clearInterval(timerId);
    timerId = setInterval(() => {
      countdown -= 1;
      if (countdown <= 0) {
        loadPublicStatus();
      } else {
        updateCountdownLabel();
      }
    }, 1000);
  }

  function init() {
    $('btn-status-refresh').addEventListener('click', () => {
      loadPublicStatus();
    });

    $('public-jobs-grid').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-copy-badge]');
      if (!btn) return;
      const slug = btn.dataset.copyBadge;
      const name = btn.dataset.badgeName || slug;
      const origin = window.location.origin;
      const md = `[![${name} Status](${origin}/badge/${encodeURIComponent(slug)}.svg)](${origin}/status)`;
      copyText(md, 'SVG Badge Markdown copied!');
    });

    loadPublicStatus();
    startAutoRefresh();
  }

  document.addEventListener('DOMContentLoaded', init);
})();
