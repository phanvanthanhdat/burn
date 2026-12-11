(() => {
  'use strict';

  const DEFAULT_API_KEY = 'wv_demo_admin_key_2026';
  const STORAGE_KEY_API = 'webhookvault_api_key_v1';

  const VIEW_META = {
    overview: {
      title: 'Overview & Telemetry',
      subtitle: 'Real-time webhook delivery health, circuit breakers, latency & forensic exports',
    },
    endpoints: {
      title: 'Endpoints & Circuits',
      subtitle: 'Manage webhook receivers, dual-secret rotation, payload transforms & circuit breakers',
    },
    publish: {
      title: 'Publish Event Studio',
      subtitle: 'Author signed webhook events, test idempotency keys & inspect live fan-out deliveries',
    },
    deliveries: {
      title: 'Delivery Logs & Trace Inspector',
      subtitle: 'Filter delivery streams and inspect per-attempt HTTP traces, HMAC headers & payloads',
    },
    dlq: {
      title: 'Dead-Letter Queue (DLQ)',
      subtitle: 'Preview blast radius with Dry-Run and execute safe bulk or single-row replay',
    },
    sandbox: {
      title: 'Sandbox, Debugger & Audit',
      subtitle: 'Control built-in sandbox sinks, verify HMAC-SHA256 signatures & audit tamper-evident logs',
    },
  };

  const EVENT_TEMPLATES = {
    'invoice.paid': () => ({
      invoiceId: `inv_${randomHex(6)}`,
      customerId: 'cus_enterprise_019',
      amountCents: 149000,
      currency: 'USD',
      paidAt: new Date().toISOString(),
      plan: 'enterprise-annual',
      metadata: { region: 'us-east-1', autoRenew: true },
    }),
    'payment.failed': () => ({
      paymentIntentId: `pi_${randomHex(6)}`,
      customerId: 'cus_growth_482',
      amountCents: 49900,
      currency: 'USD',
      declineCode: 'insufficient_funds',
      attempt: 2,
      failedAt: new Date().toISOString(),
    }),
    'order.shipped': () => ({
      orderId: `ord_${randomHex(6)}`,
      carrier: 'DHL_EXPRESS',
      trackingNumber: `DHL${Math.floor(100000000 + Math.random() * 899999999)}`,
      itemCount: 4,
      destinationCountry: 'US',
      shippedAt: new Date().toISOString(),
    }),
  };

  const state = {
    apiKey: loadStoredApiKey(),
    activeView: 'overview',
    activeSandboxTab: 'sinks',
    overview: null,
    applications: [],
    endpoints: [],
    deliveries: [],
    dlq: { count: 0, deliveries: [] },
    audit: { integrity: null, entries: [] },
    sandbox: { baseUrl: '', sinks: [] },
    deliveryFilters: {
      status: '',
      endpointId: '',
      eventType: '',
      limit: 100,
    },
    dlqFilters: {
      endpointId: '',
      eventType: '',
      limit: 50,
    },
    endpointAppFilter: '',
    endpointSearch: '',
    autoRefreshTimer: null,
    lastPublishResponse: null,
    lastMetricsText: '',
    drawerMode: null, // 'trace' | 'metrics' | null
    activeDeliveryId: null,
    deliveryIndex: new Map(), // id -> delivery object
  };

  // =========================================================================
  // Utilities & XSS-Safe Helpers
  // =========================================================================

  function loadStoredApiKey() {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY_API);
      return saved && saved.trim() ? saved.trim() : DEFAULT_API_KEY;
    } catch {
      return DEFAULT_API_KEY;
    }
  }

  function saveApiKey(key) {
    state.apiKey = key.trim();
    try {
      window.localStorage.setItem(STORAGE_KEY_API, state.apiKey);
    } catch {
      // Ignore storage quota / privacy mode errors
    }
  }

  function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function randomHex(bytes = 6) {
    const arr = new Uint8Array(bytes);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < bytes; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function formatNumber(n) {
    const num = Number(n);
    if (!Number.isFinite(num)) return '0';
    return num.toLocaleString();
  }

  function formatMs(ms) {
    if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return '—';
    const v = Number(ms);
    if (v >= 1000) return `${(v / 1000).toFixed(2)}s`;
    return `${Math.round(v)}ms`;
  }

  function formatPct(pct) {
    if (pct === null || pct === undefined || Number.isNaN(Number(pct))) return '—';
    return `${Number(pct).toFixed(1)}%`;
  }

  function formatTimestamp(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  }

  function formatTimeShort(date = new Date()) {
    return date.toLocaleTimeString(undefined, {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  }

  function shortHash(hash, len = 12) {
    if (!hash) return '—';
    const str = String(hash);
    return str.length <= len ? str : `${str.slice(0, len)}…`;
  }

  function prettyJson(val) {
    if (val === null || val === undefined) return '';
    if (typeof val === 'string') {
      try {
        return JSON.stringify(JSON.parse(val), null, 2);
      } catch {
        return val;
      }
    }
    try {
      return JSON.stringify(val, null, 2);
    } catch {
      return String(val);
    }
  }

  function getHeaderCaseInsensitive(headers, name) {
    if (!headers || typeof headers !== 'object') return '';
    const target = name.toLowerCase();
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === target) return v == null ? '' : String(v);
    }
    return '';
  }

  async function copyToClipboard(text, label = 'Copied to clipboard') {
    try {
      await navigator.clipboard.writeText(String(text));
      showToast(label, 'success');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = String(text);
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      showToast(label, 'success');
    }
  }

  function circuitBadgeHtml(circuitState) {
    const st = String(circuitState || 'CLOSED').toUpperCase();
    if (st === 'OPEN') return `<span class="badge badge-danger">OPEN</span>`;
    if (st === 'HALF_OPEN') return `<span class="badge badge-warning">HALF_OPEN</span>`;
    return `<span class="badge badge-success">CLOSED</span>`;
  }

  function endpointStatusBadgeHtml(status) {
    const st = String(status || 'ACTIVE').toUpperCase();
    if (st === 'ACTIVE') return `<span class="badge badge-success">ACTIVE</span>`;
    if (st === 'PAUSED') return `<span class="badge badge-warning">PAUSED</span>`;
    if (st === 'DISABLED') return `<span class="badge badge-danger">DISABLED</span>`;
    return `<span class="badge badge-neutral">${escapeHtml(st)}</span>`;
  }

  function deliveryStatusBadgeHtml(status) {
    const st = String(status || 'PENDING').toUpperCase();
    if (st === 'DELIVERED') return `<span class="badge badge-success">DELIVERED</span>`;
    if (st === 'RETRYING') return `<span class="badge badge-warning">RETRYING</span>`;
    if (st === 'DLQ') return `<span class="badge badge-danger">DLQ</span>`;
    if (st === 'FILTERED') return `<span class="badge badge-violet">FILTERED</span>`;
    if (st === 'PENDING') return `<span class="badge badge-info">PENDING</span>`;
    return `<span class="badge badge-neutral">${escapeHtml(st)}</span>`;
  }

  function httpStatusBadgeHtml(code) {
    if (code === null || code === undefined || code === '') {
      return `<span class="badge badge-neutral">—</span>`;
    }
    const n = Number(code);
    if (n >= 200 && n < 300) return `<span class="badge badge-success">${escapeHtml(n)}</span>`;
    if (n === 429 || (n >= 300 && n < 400)) return `<span class="badge badge-warning">${escapeHtml(n)}</span>`;
    if (n >= 400 || n === 0) return `<span class="badge badge-danger">${escapeHtml(n)}</span>`;
    return `<span class="badge badge-neutral">${escapeHtml(n)}</span>`;
  }

  function signatureCheckBadgeHtml(sigCheck) {
    if (sigCheck === null || sigCheck === undefined) {
      return `<span class="badge badge-neutral">UNCHECKED</span>`;
    }
    if (typeof sigCheck === 'boolean') {
      return sigCheck
        ? `<span class="badge badge-success">HMAC VALID</span>`
        : `<span class="badge badge-danger">HMAC INVALID</span>`;
    }
    if (typeof sigCheck === 'string') {
      const up = sigCheck.toUpperCase();
      if (up.includes('VALID') && !up.includes('INVALID')) {
        return `<span class="badge badge-success">${escapeHtml(sigCheck)}</span>`;
      }
      if (up.includes('INVALID') || up.includes('FAIL')) {
        return `<span class="badge badge-danger">${escapeHtml(sigCheck)}</span>`;
      }
      return `<span class="badge badge-neutral">${escapeHtml(sigCheck)}</span>`;
    }
    if (typeof sigCheck === 'object') {
      if (sigCheck.valid === true) {
        const ver = sigCheck.matchedVersion ? ` (${sigCheck.matchedVersion})` : '';
        return `<span class="badge badge-success">HMAC VALID${escapeHtml(ver)}</span>`;
      }
      if (sigCheck.valid === false) {
        const reason = sigCheck.reason ? `: ${sigCheck.reason}` : '';
        return `<span class="badge badge-danger">HMAC INVALID${escapeHtml(reason)}</span>`;
      }
      if (sigCheck.status) {
        return signatureCheckBadgeHtml(sigCheck.status);
      }
    }
    return `<span class="badge badge-neutral">HMAC N/A</span>`;
  }

  // =========================================================================
  // Toast Notifications
  // =========================================================================

  function showToast(message, type = 'info', durationMs = 3600) {
    const stack = document.getElementById('toast-stack');
    if (!stack) return;
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = String(message);
    stack.appendChild(el);
    window.setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(6px)';
      el.style.transition = 'opacity 160ms ease, transform 160ms ease';
      window.setTimeout(() => el.remove(), 170);
    }, durationMs);
  }

  // =========================================================================
  // API Client
  // =========================================================================

  function setApiStatus(online, text) {
    const dot = document.getElementById('api-status-dot');
    const label = document.getElementById('api-status-text');
    const synced = document.getElementById('last-synced-time');
    if (dot) {
      dot.classList.remove('online', 'error');
      dot.classList.add(online ? 'online' : 'error');
    }
    if (label) label.textContent = text;
    if (online && synced) synced.textContent = formatTimeShort();
  }

  async function apiFetch(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (path.startsWith('/api/') && path !== '/api/health') {
      headers.set('X-API-Key', state.apiKey);
    }
    let body = options.body;
    if (body !== undefined && body !== null && typeof body === 'object' && !(body instanceof FormData)) {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(body);
    }

    const res = await fetch(path, {
      ...options,
      headers,
      body,
    });

    const contentType = res.headers.get('content-type') || '';
    const isJson = contentType.includes('application/json');
    const data = isJson ? await res.json().catch(() => null) : await res.text();

    if (!res.ok) {
      const errMsg =
        (data && typeof data === 'object' && (data.error || data.message)) ||
        (typeof data === 'string' && data.trim()) ||
        `HTTP ${res.status} ${res.statusText}`;
      if (res.status === 401 || res.status === 403) {
        setApiStatus(false, 'Unauthorized API Key');
      } else {
        setApiStatus(false, `API Error (${res.status})`);
      }
      throw new Error(errMsg);
    }

    setApiStatus(true, 'API Connected');
    return data;
  }

  async function downloadExport(path, filename) {
    try {
      const res = await fetch(path, {
        headers: { 'X-API-Key': state.apiKey },
      });
      if (!res.ok) {
        const txt = await res.text().catch(() => '');
        throw new Error(txt || `Export failed (${res.status})`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`Downloaded ${filename}`, 'success');
    } catch (err) {
      showToast(`Export error: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // Data Loaders
  // =========================================================================

  function indexDeliveries(list) {
    if (!Array.isArray(list)) return;
    for (const d of list) {
      if (d && d.id) state.deliveryIndex.set(d.id, d);
    }
  }

  async function loadOverview() {
    const data = await apiFetch('/api/overview');
    state.overview = data;
    renderOverview();
    updateSidebarIndicators();
  }

  async function loadApps() {
    const data = await apiFetch('/api/apps');
    state.applications = Array.isArray(data?.applications) ? data.applications : [];
    populateAppSelects();
    renderAppsStrip();
  }

  async function loadEndpoints() {
    const data = await apiFetch('/api/endpoints');
    state.endpoints = Array.isArray(data?.endpoints) ? data.endpoints : [];
    populateEndpointSelects();
    renderEndpoints();
  }

  async function loadDeliveries() {
    const params = new URLSearchParams();
    if (state.deliveryFilters.status) params.set('status', state.deliveryFilters.status);
    if (state.deliveryFilters.endpointId) params.set('endpointId', state.deliveryFilters.endpointId);
    if (state.deliveryFilters.eventType) params.set('eventType', state.deliveryFilters.eventType);
    params.set('limit', String(state.deliveryFilters.limit || 100));

    const data = await apiFetch(`/api/deliveries?${params.toString()}`);
    state.deliveries = Array.isArray(data?.deliveries) ? data.deliveries : [];
    indexDeliveries(state.deliveries);
    renderDeliveries();
  }

  async function loadDlq() {
    const params = new URLSearchParams();
    if (state.dlqFilters.endpointId) params.set('endpointId', state.dlqFilters.endpointId);
    if (state.dlqFilters.eventType) params.set('eventType', state.dlqFilters.eventType);

    const data = await apiFetch(`/api/dlq?${params.toString()}`);
    state.dlq = {
      count: Number(data?.count ?? (Array.isArray(data?.deliveries) ? data.deliveries.length : 0)),
      deliveries: Array.isArray(data?.deliveries) ? data.deliveries : [],
    };
    indexDeliveries(state.dlq.deliveries);
    renderDlq();
  }

  async function loadSandboxSinks() {
    const data = await apiFetch('/api/sandbox/sinks');
    state.sandbox = {
      baseUrl: data?.baseUrl || '',
      sinks: Array.isArray(data?.sinks) ? data.sinks : [],
    };
    renderSandboxSinks();
    renderSandboxUrlQuickFills();
  }

  async function loadAudit() {
    const data = await apiFetch('/api/audit?limit=100');
    state.audit = {
      integrity: data?.integrity || null,
      entries: Array.isArray(data?.entries) ? data.entries : [],
    };
    renderAudit();
  }

  async function refreshActiveView() {
    try {
      const tasks = [loadOverview()];
      if (state.activeView === 'endpoints') {
        tasks.push(loadApps(), loadEndpoints(), loadSandboxSinks());
      } else if (state.activeView === 'publish') {
        tasks.push(loadApps(), loadEndpoints());
      } else if (state.activeView === 'deliveries') {
        tasks.push(loadEndpoints(), loadDeliveries());
      } else if (state.activeView === 'dlq') {
        tasks.push(loadEndpoints(), loadDlq());
      } else if (state.activeView === 'sandbox') {
        tasks.push(loadSandboxSinks(), loadAudit());
      }
      await Promise.all(tasks);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function bootstrap() {
    try {
      await Promise.all([
        loadOverview(),
        loadApps(),
        loadEndpoints(),
        loadSandboxSinks(),
      ]);
    } catch (err) {
      showToast(`Initial sync error: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // Navigation & Shared Selectors
  // =========================================================================

  function switchView(viewName) {
    if (!VIEW_META[viewName]) return;
    state.activeView = viewName;

    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });

    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });

    const titleEl = document.getElementById('page-title');
    const subEl = document.getElementById('page-subtitle');
    if (titleEl) titleEl.textContent = VIEW_META[viewName].title;
    if (subEl) subEl.textContent = VIEW_META[viewName].subtitle;

    refreshActiveView();
  }

  function switchSandboxTab(tabName) {
    state.activeSandboxTab = tabName;
    document.querySelectorAll('[data-sandbox-tab]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.sandboxTab === tabName);
    });
    document.querySelectorAll('.sandbox-subpanel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === `subpanel-${tabName}`);
    });
  }

  function updateSidebarIndicators() {
    const ov = state.overview;
    if (!ov) return;

    const dlqBadge = document.getElementById('nav-badge-dlq');
    const dlqCount = Number(ov.kpis?.dlqCount ?? 0);
    if (dlqBadge) {
      dlqBadge.textContent = String(dlqCount);
      dlqBadge.classList.toggle('hidden', dlqCount <= 0);
    }

    const circuitsBadge = document.getElementById('nav-badge-circuits');
    const openCircuits = Number(ov.kpis?.openCircuits ?? 0);
    if (circuitsBadge) {
      circuitsBadge.textContent = String(openCircuits);
      circuitsBadge.classList.toggle('hidden', openCircuits <= 0);
    }

    const auditBadge = document.getElementById('sidebar-audit-badge');
    const integrity = ov.auditIntegrity;
    if (auditBadge && integrity) {
      auditBadge.className = `badge ${integrity.valid ? 'badge-success' : 'badge-danger'}`;
      auditBadge.textContent = integrity.valid ? `VALID (${integrity.checked ?? 0})` : 'TAMPERED';
    }
  }

  function populateAppSelects() {
    const selects = [
      { id: 'endpoints-app-filter', includeAll: true, selected: state.endpointAppFilter },
      { id: 'ep-app-id', includeAll: false },
      { id: 'pub-app-id', includeAll: false },
    ];

    for (const cfg of selects) {
      const el = document.getElementById(cfg.id);
      if (!el) continue;
      const prevVal = cfg.selected !== undefined ? cfg.selected : el.value;
      const opts = [];
      if (cfg.includeAll) {
        opts.push(`<option value="">All Applications (${state.applications.length})</option>`);
      }
      for (const app of state.applications) {
        const label = `${app.name} (${app.environment || 'prod'})`;
        opts.push(`<option value="${escapeHtml(app.id)}">${escapeHtml(label)}</option>`);
      }
      if (!cfg.includeAll && state.applications.length === 0) {
        opts.push(`<option value="">No applications found</option>`);
      }
      el.innerHTML = opts.join('');
      if (prevVal && state.applications.some((a) => a.id === prevVal)) {
        el.value = prevVal;
      } else if (!cfg.includeAll && state.applications.length > 0) {
        el.value = state.applications[0].id;
      }
    }
  }

  function populateEndpointSelects() {
    const targets = [
      { id: 'deliveries-endpoint-filter', selected: state.deliveryFilters.endpointId },
      { id: 'dlq-endpoint-filter', selected: state.dlqFilters.endpointId },
    ];

    for (const cfg of targets) {
      const el = document.getElementById(cfg.id);
      if (!el) continue;
      const opts = [`<option value="">All Endpoints (${state.endpoints.length})</option>`];
      for (const ep of state.endpoints) {
        opts.push(`<option value="${escapeHtml(ep.id)}">${escapeHtml(ep.name)}</option>`);
      }
      el.innerHTML = opts.join('');
      if (cfg.selected && state.endpoints.some((e) => e.id === cfg.selected)) {
        el.value = cfg.selected;
      }
    }
  }

  function getAppName(appId) {
    const found = state.applications.find((a) => a.id === appId);
    return found ? found.name : appId || '—';
  }

  // =========================================================================
  // View 1: Overview & Telemetry
  // =========================================================================

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;

    const kpis = ov.kpis || {};
    const totals = ov.totals || {};
    const breakdown = ov.statusBreakdown || {};
    const audit = ov.auditIntegrity || {};

    // Audit Integrity Pill
    const auditPill = document.getElementById('overview-audit-pill');
    const auditStatus = document.getElementById('overview-audit-status');
    const auditMeta = document.getElementById('overview-audit-meta');
    if (auditPill && auditStatus && auditMeta) {
      auditPill.classList.remove('valid', 'invalid');
      auditPill.classList.add(audit.valid ? 'valid' : 'invalid');
      auditStatus.textContent = audit.valid ? 'SHA-256 Chain Verified' : 'Integrity Warning';
      auditMeta.textContent = `${audit.checked ?? 0} entries · head ${shortHash(audit.headHash, 10)}`;
    }

    // 5 KPI Cards
    const srEl = document.getElementById('kpi-success-rate');
    const srPct = Number(kpis.successRatePct ?? 0);
    if (srEl) {
      srEl.textContent = formatPct(srPct);
      srEl.className = `kpi-value mono ${srPct >= 95 ? 'accent-ok' : srPct >= 80 ? 'accent-warn' : 'accent-danger'}`;
    }
    const srSub = document.getElementById('kpi-success-sub');
    if (srSub) {
      srSub.textContent = `${formatNumber(breakdown.DELIVERED ?? 0)} delivered · ${formatNumber(kpis.inFlightCount ?? 0)} in-flight`;
    }

    const dlqEl = document.getElementById('kpi-dlq-count');
    const dlqCount = Number(kpis.dlqCount ?? 0);
    if (dlqEl) {
      dlqEl.textContent = formatNumber(dlqCount);
      dlqEl.className = `kpi-value mono ${dlqCount === 0 ? 'accent-ok' : 'accent-danger'}`;
    }

    const openEl = document.getElementById('kpi-open-circuits');
    const openCircuits = Number(kpis.openCircuits ?? 0);
    const halfOpen = Number(kpis.halfOpenCircuits ?? 0);
    if (openEl) {
      openEl.textContent = formatNumber(openCircuits);
      openEl.className = `kpi-value mono ${openCircuits > 0 ? 'accent-danger' : halfOpen > 0 ? 'accent-warn' : 'accent-ok'}`;
    }
    const circSub = document.getElementById('kpi-circuits-sub');
    if (circSub) {
      circSub.textContent = `Half-open probes: ${formatNumber(halfOpen)} · Active EPs: ${formatNumber(totals.activeEndpoints ?? 0)}/${formatNumber(totals.endpoints ?? 0)}`;
    }

    const latEl = document.getElementById('kpi-latency');
    if (latEl) {
      latEl.textContent = `${formatMs(kpis.avgLatencyMs)} / ${formatMs(kpis.p95LatencyMs)}`;
    }

    const totEl = document.getElementById('kpi-total-deliveries');
    if (totEl) totEl.textContent = formatNumber(totals.deliveries ?? 0);
    const totSub = document.getElementById('kpi-totals-sub');
    if (totSub) {
      totSub.textContent = `Apps: ${formatNumber(totals.applications ?? 0)} · Endpoints: ${formatNumber(totals.endpoints ?? 0)} · Events: ${formatNumber(totals.events ?? 0)}`;
    }

    // Status Breakdown Bars
    const statuses = ['DELIVERED', 'RETRYING', 'PENDING', 'DLQ', 'FILTERED'];
    const totalCount = statuses.reduce((acc, s) => acc + Number(breakdown[s] ?? 0), 0);
    const totalLabel = document.getElementById('breakdown-total-label');
    if (totalLabel) totalLabel.textContent = `${formatNumber(totalCount)} total deliveries`;

    const barEl = document.getElementById('status-breakdown-bar');
    if (barEl) {
      if (totalCount === 0) {
        barEl.innerHTML = `<div style="width:100%;background:rgba(148,163,184,0.12)"></div>`;
      } else {
        barEl.innerHTML = statuses
          .map((st) => {
            const count = Number(breakdown[st] ?? 0);
            if (count <= 0) return '';
            const pct = (count / totalCount) * 100;
            return `<div class="breakdown-segment seg-${escapeHtml(st)}" style="width:${pct.toFixed(2)}%" title="${escapeHtml(st)}: ${count} (${pct.toFixed(1)}%)"></div>`;
          })
          .join('');
      }
    }

    const legendEl = document.getElementById('status-breakdown-legend');
    if (legendEl) {
      legendEl.innerHTML = statuses
        .map((st) => {
          const count = Number(breakdown[st] ?? 0);
          const pct = totalCount > 0 ? ((count / totalCount) * 100).toFixed(1) : '0.0';
          return `
            <button type="button" class="breakdown-tile" data-action="jump-delivery-status" data-status="${escapeHtml(st)}">
              <span class="breakdown-tile-left">
                <span class="swatch seg-${escapeHtml(st)}"></span>
                <span class="breakdown-tile-name">${escapeHtml(st)}</span>
              </span>
              <span>
                <span class="breakdown-tile-val">${formatNumber(count)}</span>
                <span class="breakdown-tile-pct">(${pct}%)</span>
              </span>
            </button>
          `;
        })
        .join('');
    }

    // Endpoint Health Matrix
    const tbody = document.getElementById('overview-health-tbody');
    if (!tbody) return;
    const rows = Array.isArray(ov.endpointHealth) ? ov.endpointHealth : [];
    if (rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">No endpoints registered yet. Head to Endpoints &amp; Circuits to add one.</td></tr>`;
      return;
    }

    tbody.innerHTML = rows
      .map((ep) => {
        const rate = Number(ep.successRate ?? 0);
        const barColor = rate >= 95 ? '#10b981' : rate >= 75 ? '#f59e0b' : '#f43f5e';
        const isTripped = ep.circuitState === 'OPEN' || ep.circuitState === 'HALF_OPEN';
        const failInfo = Number(ep.consecutiveFailures ?? 0) > 0
          ? `<div class="cell-sub mono-xs text-danger">${escapeHtml(ep.consecutiveFailures)} consec. fail</div>`
          : '';
        return `
          <tr>
            <td>
              <div class="cell-stack">
                <span class="cell-primary">${escapeHtml(ep.name)}</span>
                <span class="cell-sub mono-xs truncate" style="max-width:260px" title="${escapeHtml(ep.url)}">${escapeHtml(ep.url)}</span>
              </div>
            </td>
            <td>${endpointStatusBadgeHtml(ep.status)}</td>
            <td>
              ${circuitBadgeHtml(ep.circuitState)}
              ${failInfo}
            </td>
            <td class="num">${formatNumber(ep.delivered ?? 0)}</td>
            <td class="num">${formatNumber(ep.inFlight ?? 0)}</td>
            <td class="num ${Number(ep.dlq ?? 0) > 0 ? 'text-danger' : ''}">${formatNumber(ep.dlq ?? 0)}</td>
            <td>
              <div class="mini-meter">
                <div class="mini-meter-track">
                  <div class="mini-meter-fill" style="width:${Math.max(0, Math.min(100, rate))}%;background:${barColor}"></div>
                </div>
                <span class="mono-xs">${formatPct(rate)}</span>
              </div>
            </td>
            <td class="num">${formatMs(ep.avgLatencyMs)}</td>
            <td class="actions-col">
              <button type="button" class="btn btn-xs ${isTripped ? 'btn-warning' : 'btn-ghost'}" data-action="reset-circuit" data-endpoint-id="${escapeHtml(ep.id)}">
                Reset Circuit
              </button>
              <button type="button" class="btn btn-xs btn-secondary" data-action="test-endpoint" data-endpoint-id="${escapeHtml(ep.id)}">
                Ping
              </button>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  // =========================================================================
  // View 2: Endpoints & Circuits
  // =========================================================================

  function renderAppsStrip() {
    const strip = document.getElementById('apps-summary-strip');
    if (!strip) return;
    if (state.applications.length === 0) {
      strip.innerHTML = '';
      return;
    }

    const allActive = !state.endpointAppFilter;
    const items = [
      `<button type="button" class="app-card-chip ${allActive ? 'active' : ''}" data-action="filter-app" data-app-id="">
        <span class="cell-primary">All Apps</span>
        <span class="badge badge-neutral">${state.endpoints.length} EPs</span>
      </button>`,
    ];

    for (const app of state.applications) {
      const isActive = state.endpointAppFilter === app.id;
      const dlqTag = Number(app.dlqCount ?? 0) > 0
        ? `<span class="badge badge-danger">${formatNumber(app.dlqCount)} DLQ</span>`
        : '';
      items.push(`
        <button type="button" class="app-card-chip ${isActive ? 'active' : ''}" data-action="filter-app" data-app-id="${escapeHtml(app.id)}">
          <span class="cell-primary">${escapeHtml(app.name)}</span>
          <span class="badge badge-indigo">${escapeHtml(app.environment || 'prod')}</span>
          <span class="mono-xs text-muted">${formatNumber(app.endpointCount ?? 0)} EPs</span>
          ${dlqTag}
        </button>
      `);
    }

    strip.innerHTML = items.join('');
  }

  function renderSandboxUrlQuickFills() {
    const container = document.getElementById('sandbox-url-quickfills');
    if (!container) return;
    const sinks = state.sandbox.sinks || [];
    const base = (state.sandbox.baseUrl || '').replace(/\/$/, '');
    if (sinks.length === 0) {
      container.innerHTML = '';
      return;
    }

    container.innerHTML = sinks
      .map((sink) => {
        const sinkUrl = base ? `${base}/sandbox/${sink.id}` : `${window.location.origin}/sandbox/${sink.id}`;
        return `<button type="button" class="chip-btn" data-action="fill-ep-url" data-url="${escapeHtml(sinkUrl)}">Use Sandbox: ${escapeHtml(sink.name || sink.id)}</button>`;
      })
      .join('');
  }

  function renderEndpoints() {
    const listEl = document.getElementById('endpoints-list');
    if (!listEl) return;

    const search = state.endpointSearch.trim().toLowerCase();
    const filtered = state.endpoints.filter((ep) => {
      if (state.endpointAppFilter && ep.appId !== state.endpointAppFilter) return false;
      if (!search) return true;
      const hay = [
        ep.name,
        ep.url,
        ep.description,
        ep.id,
        ...(Array.isArray(ep.eventTypes) ? ep.eventTypes : []),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(search);
    });

    if (filtered.length === 0) {
      listEl.innerHTML = `
        <div class="empty-state">
          <div class="empty-title">No matching webhook endpoints</div>
          <div class="empty-desc">Click <strong>+ Register Endpoint</strong> to create a new receiver or adjust your filters.</div>
        </div>
      `;
      return;
    }

    listEl.innerHTML = filtered
      .map((ep) => {
        const cb = ep.circuitBreaker || {};
        const retry = ep.retryPolicy || {};
        const transformMode = ep.payloadTransform?.mode || 'STANDARD';
        const isPaused = ep.status === 'PAUSED' || ep.status === 'DISABLED';
        const nextStatus = isPaused ? 'ACTIVE' : 'PAUSED';
        const toggleLabel = isPaused ? 'Resume' : 'Pause';
        const eventChips = Array.isArray(ep.eventTypes) && ep.eventTypes.length > 0
          ? ep.eventTypes.map((et) => `<span class="chip">${escapeHtml(et)}</span>`).join('')
          : `<span class="chip">*</span>`;

        const rotationBadge = ep.rotationActive
          ? `<span class="badge badge-warning" title="Grace period active until ${escapeHtml(formatTimestamp(ep.previousSecretExpiresAt))}">DUAL-SECRET ROTATING</span>`
          : '';

        const cbExtra = cb.state && cb.state !== 'CLOSED'
          ? ` · ${escapeHtml(cb.consecutiveFailures ?? 0)} fails (trips: ${escapeHtml(cb.tripCount ?? 0)})`
          : ` · threshold ${escapeHtml(cb.failureThreshold ?? '—')} (trips: ${escapeHtml(cb.tripCount ?? 0)})`;

        return `
          <article class="endpoint-card">
            <div class="endpoint-card-top">
              <div class="endpoint-title-block">
                <div class="endpoint-name-row">
                  <span class="endpoint-name">${escapeHtml(ep.name)}</span>
                  <span class="badge badge-indigo">${escapeHtml(getAppName(ep.appId))}</span>
                  ${endpointStatusBadgeHtml(ep.status)}
                  ${circuitBadgeHtml(cb.state)}
                  ${rotationBadge}
                  <span class="badge badge-violet">${escapeHtml(transformMode)}</span>
                </div>
                <div class="endpoint-url">${escapeHtml(ep.url)}</div>
                ${ep.description ? `<div class="cell-sub">${escapeHtml(ep.description)}</div>` : ''}
              </div>
              <div class="endpoint-actions">
                <button type="button" class="btn btn-xs btn-secondary" data-action="test-endpoint" data-endpoint-id="${escapeHtml(ep.id)}">Test Ping</button>
                <button type="button" class="btn btn-xs btn-secondary" data-action="rotate-secret" data-endpoint-id="${escapeHtml(ep.id)}">Rotate Secret</button>
                <button type="button" class="btn btn-xs btn-secondary" data-action="reveal-secret" data-endpoint-id="${escapeHtml(ep.id)}">Reveal Secret</button>
                <button type="button" class="btn btn-xs ${isPaused ? 'btn-success' : 'btn-warning'}" data-action="toggle-endpoint-status" data-endpoint-id="${escapeHtml(ep.id)}" data-next-status="${escapeHtml(nextStatus)}">${escapeHtml(toggleLabel)}</button>
                <button type="button" class="btn btn-xs btn-ghost" data-action="reset-circuit" data-endpoint-id="${escapeHtml(ep.id)}">Reset Circuit</button>
                <button type="button" class="btn btn-xs btn-danger" data-action="delete-endpoint" data-endpoint-id="${escapeHtml(ep.id)}" data-endpoint-name="${escapeHtml(ep.name)}">Delete</button>
              </div>
            </div>

            <div class="endpoint-meta-grid">
              <div class="meta-item">
                <span class="meta-label">Signing Secret</span>
                <span class="meta-value mono-xs">${escapeHtml(ep.secretMasked || 'whsec_••••••••')}${ep.rotationActive && ep.previousSecretMasked ? ` + ${escapeHtml(ep.previousSecretMasked)}` : ''}</span>
              </div>
              <div class="meta-item">
                <span class="meta-label">Circuit Policy</span>
                <span class="meta-value mono-xs">${escapeHtml(cb.state || 'CLOSED')}${cbExtra}</span>
              </div>
              <div class="meta-item">
                <span class="meta-label">Retry &amp; Timeout</span>
                <span class="meta-value mono-xs">${escapeHtml(retry.maxAttempts ?? 5)}x · ${escapeHtml(retry.baseDelayMs ?? 1000)}ms (x${escapeHtml(retry.backoffFactor ?? 2)}) · ${formatMs(ep.timeoutMs)}</span>
              </div>
              <div class="meta-item">
                <span class="meta-label">Rate Limit &amp; ID</span>
                <span class="meta-value mono-xs">${escapeHtml(ep.rateLimitPerSec ?? '—')} req/s · ${escapeHtml(ep.id)}</span>
              </div>
            </div>

            <div class="endpoint-chips-row">
              <div class="chips-group">
                <span class="meta-label" style="margin-right:4px">Subscribed Events:</span>
                ${eventChips}
              </div>
              ${ep.rotationActive && ep.previousSecretExpiresAt
                ? `<span class="mono-xs text-muted">Prev secret expires: ${escapeHtml(formatTimestamp(ep.previousSecretExpiresAt))}</span>`
                : ''}
            </div>
          </article>
        `;
      })
      .join('');
  }

  // =========================================================================
  // View 3: Publish Event Studio
  // =========================================================================

  function applyEventTemplate(templateName) {
    const gen = EVENT_TEMPLATES[templateName];
    if (!gen) return;
    const typeInput = document.getElementById('pub-event-type');
    const payloadInput = document.getElementById('pub-payload');
    if (typeInput) typeInput.value = templateName;
    if (payloadInput) {
      payloadInput.value = JSON.stringify(gen(), null, 2);
      validatePublishJson();
    }
  }

  function validatePublishJson() {
    const payloadInput = document.getElementById('pub-payload');
    const badge = document.getElementById('pub-json-status');
    if (!payloadInput || !badge) return null;
    try {
      const parsed = JSON.parse(payloadInput.value);
      badge.textContent = 'Valid JSON';
      badge.className = 'json-status valid';
      return parsed;
    } catch (err) {
      badge.textContent = 'Invalid JSON';
      badge.className = 'json-status invalid';
      return null;
    }
  }

  function renderPublishResponse(res) {
    const panel = document.getElementById('publish-response-panel');
    const clearBtn = document.getElementById('btn-clear-publish-result');
    if (!panel) return;

    if (!res) {
      if (clearBtn) clearBtn.classList.add('hidden');
      panel.innerHTML = `
        <div class="empty-state">
          <div class="empty-title">No event dispatched yet</div>
          <div class="empty-desc">Choose an application, pick a template or author a JSON payload, then click <strong>Publish &amp; Fan-Out Event</strong> to inspect real-time deliveries.</div>
        </div>
      `;
      return;
    }

    if (clearBtn) clearBtn.classList.remove('hidden');
    const evt = res.event || {};
    const deliveries = Array.isArray(res.deliveries) ? res.deliveries : [];
    indexDeliveries(deliveries);

    const fanoutHtml = deliveries.length === 0
      ? `<div class="empty-state"><div class="empty-desc">Event accepted, but 0 active endpoints matched event type <code class="mono-code">${escapeHtml(evt.eventType || '')}</code>.</div></div>`
      : `<div class="fanout-list">${deliveries
          .map((d) => `
            <div class="fanout-card">
              <div class="cell-stack">
                <span class="cell-primary">${escapeHtml(d.endpointName || d.endpointId)}</span>
                <span class="cell-sub mono-xs">${escapeHtml(d.id)} · ${escapeHtml(d.msgId || '')}</span>
              </div>
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                ${deliveryStatusBadgeHtml(d.status)}
                ${httpStatusBadgeHtml(d.lastStatusCode)}
                <span class="mono-xs text-muted">${formatMs(d.lastLatencyMs)}</span>
                <button type="button" class="btn btn-xs btn-secondary" data-action="inspect-delivery" data-delivery-id="${escapeHtml(d.id)}">Inspect Trace</button>
              </div>
            </div>
          `)
          .join('')}</div>`;

    panel.innerHTML = `
      <div class="publish-summary-box">
        <div class="publish-event-header">
          <div class="cell-stack">
            <span class="cell-primary mono">${escapeHtml(evt.id || 'Event Accepted')}</span>
            <span class="cell-sub">Type: <code class="mono-code">${escapeHtml(evt.eventType || '—')}</code> · App: ${escapeHtml(getAppName(evt.appId))}</span>
          </div>
          <div style="display:flex;gap:6px;align-items:center">
            ${res.deduplicated
              ? `<span class="badge badge-warning">DEDUPLICATED (IDEMPOTENT HIT)</span>`
              : `<span class="badge badge-success">NEW EVENT</span>`}
            <span class="badge badge-info">${deliveries.length} fan-out</span>
          </div>
        </div>
        ${fanoutHtml}
      </div>
    `;
  }

  // =========================================================================
  // View 4: Delivery Logs & Trace Inspector
  // =========================================================================

  function renderDeliveries() {
    const tbody = document.getElementById('deliveries-tbody');
    const countLabel = document.getElementById('deliveries-count-label');
    if (countLabel) countLabel.textContent = `${formatNumber(state.deliveries.length)} deliveries`;
    if (!tbody) return;

    if (state.deliveries.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">No deliveries match the current filters.</td></tr>`;
      return;
    }

    tbody.innerHTML = state.deliveries
      .map((d) => {
        const replayTag = d.replayedFromId
          ? `<span class="badge badge-indigo" title="Replayed from ${escapeHtml(d.replayedFromId)}">REPLAY</span>`
          : '';
        return `
          <tr data-action="inspect-delivery" data-delivery-id="${escapeHtml(d.id)}">
            <td>
              <div class="cell-stack">
                <span class="mono-xs cell-primary">${escapeHtml(d.msgId || d.id)}</span>
                <span class="mono-xs cell-sub">${escapeHtml(d.id)} ${replayTag}</span>
              </div>
            </td>
            <td><span class="chip">${escapeHtml(d.eventType || '—')}</span></td>
            <td>
              <div class="cell-stack">
                <span class="cell-primary">${escapeHtml(d.endpointName || d.endpointId)}</span>
                <span class="cell-sub mono-xs truncate" style="max-width:210px" title="${escapeHtml(d.endpointUrl || '')}">${escapeHtml(d.endpointUrl || '')}</span>
              </div>
            </td>
            <td>${deliveryStatusBadgeHtml(d.status)}</td>
            <td class="num">${escapeHtml(d.attemptCount ?? 0)} / ${escapeHtml(d.maxAttempts ?? '—')}</td>
            <td class="num">${httpStatusBadgeHtml(d.lastStatusCode)}</td>
            <td class="num">${formatMs(d.lastLatencyMs)}</td>
            <td class="mono-xs text-muted">${escapeHtml(formatTimestamp(d.updatedAt || d.createdAt))}</td>
            <td class="actions-col">
              <button type="button" class="btn btn-xs btn-ghost" data-action="inspect-delivery" data-delivery-id="${escapeHtml(d.id)}">Trace</button>
              <button type="button" class="btn btn-xs btn-secondary" data-action="replay-delivery" data-delivery-id="${escapeHtml(d.id)}">Replay</button>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  function openTraceDrawer(delivery) {
    if (!delivery) return;
    state.drawerMode = 'trace';
    state.activeDeliveryId = delivery.id;
    indexDeliveries([delivery]);

    const titleEl = document.getElementById('drawer-title');
    const subEl = document.getElementById('drawer-subtitle');
    const actionsEl = document.getElementById('drawer-header-actions');
    const bodyEl = document.getElementById('drawer-body');

    if (titleEl) titleEl.textContent = `Delivery Trace Inspector`;
    if (subEl) subEl.textContent = `${delivery.id} · ${delivery.msgId || ''}`;
    if (actionsEl) {
      actionsEl.innerHTML = `
        <button type="button" class="btn btn-primary btn-sm" data-action="replay-delivery" data-delivery-id="${escapeHtml(delivery.id)}">
          1-Click Replay
        </button>
      `;
    }

    const attempts = Array.isArray(delivery.attempts) ? delivery.attempts : [];
    const attemptsHtml = attempts.length === 0
      ? `<div class="empty-state"><div class="empty-desc">No HTTP attempts recorded yet (status: ${escapeHtml(delivery.status)}).</div></div>`
      : attempts
          .map((att, idx) => {
            const sigHeader = getHeaderCaseInsensitive(att.requestHeaders, 'webhook-signature');
            const reqIdHeader = getHeaderCaseInsensitive(att.requestHeaders, 'webhook-id') || delivery.msgId || '';
            const reqTsHeader = getHeaderCaseInsensitive(att.requestHeaders, 'webhook-timestamp');
            return `
              <div class="attempt-card">
                <div class="attempt-head">
                  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                    <span class="badge badge-indigo">Attempt #${escapeHtml(att.attemptNumber ?? idx + 1)}</span>
                    ${httpStatusBadgeHtml(att.statusCode)}
                    <span class="badge ${String(att.outcome || '').toUpperCase().includes('SUCCESS') || String(att.outcome || '').toUpperCase() === 'DELIVERED' ? 'badge-success' : 'badge-warning'}">${escapeHtml(att.outcome || 'ATTEMPT')}</span>
                    ${att.circuitStateAfter ? circuitBadgeHtml(att.circuitStateAfter) : ''}
                  </div>
                  <div style="display:flex;align-items:center;gap:8px">
                    <span class="mono-xs text-muted">${formatMs(att.latencyMs)} · ${escapeHtml(formatTimestamp(att.completedAt || att.startedAt))}</span>
                    ${sigHeader ? `<button type="button" class="btn btn-xs btn-ghost" data-action="load-attempt-hmac" data-delivery-id="${escapeHtml(delivery.id)}" data-attempt-idx="${idx}">Verify HMAC</button>` : ''}
                  </div>
                </div>

                ${att.reason || att.errorMessage ? `
                  <div class="mono-xs text-danger">
                    ${escapeHtml([att.reason, att.errorMessage].filter(Boolean).join(' — '))}
                  </div>
                ` : ''}

                ${sigHeader ? `
                  <div>
                    <div class="trace-section-title">Standard Webhooks Signature Headers</div>
                    <pre class="code-block">${escapeHtml(`webhook-id: ${reqIdHeader}\nwebhook-timestamp: ${reqTsHeader}\nwebhook-signature: ${sigHeader}`)}</pre>
                  </div>
                ` : ''}

                ${att.requestHeaders ? `
                  <details>
                    <summary class="mono-xs text-secondary" style="cursor:pointer">Request Headers (${Object.keys(att.requestHeaders).length})</summary>
                    <pre class="code-block" style="margin-top:6px">${escapeHtml(prettyJson(att.requestHeaders))}</pre>
                  </details>
                ` : ''}

                ${att.responseBodySnippet !== undefined && att.responseBodySnippet !== null && att.responseBodySnippet !== '' ? `
                  <div>
                    <div class="trace-section-title">Response Body Snippet</div>
                    <pre class="code-block">${escapeHtml(prettyJson(att.responseBodySnippet))}</pre>
                  </div>
                ` : ''}

                ${att.responseHeaders && Object.keys(att.responseHeaders).length > 0 ? `
                  <details>
                    <summary class="mono-xs text-secondary" style="cursor:pointer">Response Headers (${Object.keys(att.responseHeaders).length})</summary>
                    <pre class="code-block" style="margin-top:6px">${escapeHtml(prettyJson(att.responseHeaders))}</pre>
                  </details>
                ` : ''}
              </div>
            `;
          })
          .join('');

    if (bodyEl) {
      bodyEl.innerHTML = `
        <div class="kv-grid">
          <div class="kv-box">
            <div class="kv-label">Status &amp; Attempts</div>
            <div class="kv-val" style="display:flex;align-items:center;gap:8px;margin-top:4px">
              ${deliveryStatusBadgeHtml(delivery.status)}
              <span class="mono-xs">${escapeHtml(delivery.attemptCount ?? 0)} / ${escapeHtml(delivery.maxAttempts ?? '—')} attempts</span>
            </div>
          </div>
          <div class="kv-box">
            <div class="kv-label">Event Type</div>
            <div class="kv-val mono-xs">${escapeHtml(delivery.eventType || '—')}</div>
          </div>
          <div class="kv-box">
            <div class="kv-label">Target Endpoint</div>
            <div class="kv-val">
              <div>${escapeHtml(delivery.endpointName || delivery.endpointId)}</div>
              <div class="mono-xs text-muted">${escapeHtml(delivery.endpointUrl || '')}</div>
            </div>
          </div>
          <div class="kv-box">
            <div class="kv-label">Timing &amp; Lineage</div>
            <div class="kv-val mono-xs">
              Last: ${formatMs(delivery.lastLatencyMs)} · Updated: ${escapeHtml(formatTimestamp(delivery.updatedAt || delivery.createdAt))}
              ${delivery.nextAttemptAt ? `<br/>Next Retry: ${escapeHtml(formatTimestamp(delivery.nextAttemptAt))}` : ''}
              ${delivery.replayedFromId ? `<br/>Replayed From: ${escapeHtml(delivery.replayedFromId)}` : ''}
            </div>
          </div>
        </div>

        ${delivery.lastError ? `
          <div class="kv-box" style="border-color:rgba(244,63,94,0.35);background:rgba(244,63,94,0.08)">
            <div class="kv-label text-danger">Last Error</div>
            <div class="kv-val mono-xs text-danger">${escapeHtml(delivery.lastError)}</div>
          </div>
        ` : ''}

        <div>
          <div class="trace-section-title">Transformed Payload Sent</div>
          <pre class="code-block">${escapeHtml(prettyJson(delivery.transformedPayload ?? {}))}</pre>
        </div>

        <div>
          <div class="trace-section-title">HTTP Attempt Timeline (${attempts.length})</div>
          <div style="display:flex;flex-direction:column;gap:10px">
            ${attemptsHtml}
          </div>
        </div>
      `;
    }

    showDrawer();
  }

  async function openMetricsDrawer() {
    state.drawerMode = 'metrics';
    const titleEl = document.getElementById('drawer-title');
    const subEl = document.getElementById('drawer-subtitle');
    const actionsEl = document.getElementById('drawer-header-actions');
    const bodyEl = document.getElementById('drawer-body');

    if (titleEl) titleEl.textContent = 'Prometheus Metrics (/metrics)';
    if (subEl) subEl.textContent = 'Live exposition format scrape output';
    if (actionsEl) {
      actionsEl.innerHTML = `
        <button type="button" class="btn btn-secondary btn-sm" id="btn-copy-metrics">Copy</button>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-reload-metrics">Refresh</button>
      `;
    }
    if (bodyEl) bodyEl.innerHTML = `<div class="empty-state">Fetching /metrics...</div>`;
    showDrawer();

    try {
      const res = await fetch('/metrics');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      state.lastMetricsText = text;
      renderMetricsDrawerBody();
    } catch (err) {
      if (bodyEl) {
        bodyEl.innerHTML = `<div class="empty-state text-danger">Failed to load /metrics: ${escapeHtml(err.message)}</div>`;
      }
    }
  }

  function renderMetricsDrawerBody(filterQuery = '') {
    const bodyEl = document.getElementById('drawer-body');
    if (!bodyEl) return;
    const q = filterQuery.trim().toLowerCase();
    const filtered = q
      ? state.lastMetricsText
          .split('\n')
          .filter((line) => line.toLowerCase().includes(q))
          .join('\n')
      : state.lastMetricsText;

    let input = document.getElementById('metrics-filter-input');
    let pre = document.getElementById('metrics-code-pre');
    if (!input || !pre) {
      bodyEl.innerHTML = `
        <div class="form-field">
          <label for="metrics-filter-input">Filter metric lines</label>
          <input type="search" id="metrics-filter-input" class="input-text mono" placeholder="e.g. webhookvault_deliveries or latency" value="${escapeHtml(filterQuery)}" />
        </div>
        <pre class="code-block" id="metrics-code-pre" style="max-height:none;flex:1">${escapeHtml(filtered || '(empty)')}</pre>
      `;
      input = document.getElementById('metrics-filter-input');
      if (input) {
        input.addEventListener('input', (e) => renderMetricsDrawerBody(e.target.value));
      }
    } else {
      pre.textContent = filtered || '(no matching metric lines)';
    }
  }

  function showDrawer() {
    document.getElementById('drawer-backdrop')?.classList.remove('hidden');
    document.getElementById('side-drawer')?.classList.remove('hidden');
  }

  function closeDrawer() {
    state.drawerMode = null;
    state.activeDeliveryId = null;
    document.getElementById('drawer-backdrop')?.classList.add('hidden');
    document.getElementById('side-drawer')?.classList.add('hidden');
  }

  // =========================================================================
  // View 5: Dead-Letter Queue (DLQ)
  // =========================================================================

  function renderDlq() {
    const badge = document.getElementById('dlq-total-badge');
    const showing = document.getElementById('dlq-showing-label');
    const tbody = document.getElementById('dlq-tbody');

    const count = state.dlq.count ?? state.dlq.deliveries.length;
    if (badge) {
      badge.textContent = `${formatNumber(count)} in DLQ`;
      badge.className = `badge ${count > 0 ? 'badge-danger' : 'badge-success'}`;
    }
    if (showing) showing.textContent = `${formatNumber(state.dlq.deliveries.length)} matching`;
    if (!tbody) return;

    if (state.dlq.deliveries.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">Dead-Letter Queue is clean for current filters.</td></tr>`;
      return;
    }

    tbody.innerHTML = state.dlq.deliveries
      .map((d) => `
        <tr data-action="inspect-delivery" data-delivery-id="${escapeHtml(d.id)}">
          <td>
            <div class="cell-stack">
              <span class="mono-xs cell-primary">${escapeHtml(d.msgId || d.id)}</span>
              <span class="mono-xs cell-sub">${escapeHtml(d.id)}</span>
            </div>
          </td>
          <td><span class="chip">${escapeHtml(d.eventType || '—')}</span></td>
          <td>
            <div class="cell-stack">
              <span class="cell-primary">${escapeHtml(d.endpointName || d.endpointId)}</span>
              <span class="cell-sub mono-xs truncate" style="max-width:200px">${escapeHtml(d.endpointUrl || '')}</span>
            </div>
          </td>
          <td class="num">${escapeHtml(d.attemptCount ?? 0)} / ${escapeHtml(d.maxAttempts ?? '—')}</td>
          <td class="num">${httpStatusBadgeHtml(d.lastStatusCode)}</td>
          <td class="mono-xs text-danger truncate" style="max-width:240px" title="${escapeHtml(d.lastError || '')}">${escapeHtml(d.lastError || 'Max attempts exhausted')}</td>
          <td class="mono-xs text-muted">${escapeHtml(formatTimestamp(d.updatedAt || d.createdAt))}</td>
          <td class="actions-col">
            <button type="button" class="btn btn-xs btn-ghost" data-action="inspect-delivery" data-delivery-id="${escapeHtml(d.id)}">Inspect</button>
            <button type="button" class="btn btn-xs btn-primary" data-action="replay-delivery" data-delivery-id="${escapeHtml(d.id)}">1-Click Replay</button>
          </td>
        </tr>
      `)
      .join('');
  }

  function renderDlqResultBanner(res) {
    const banner = document.getElementById('dlq-result-banner');
    if (!banner) return;
    if (!res) {
      banner.classList.add('hidden');
      banner.innerHTML = '';
      return;
    }

    const isDry = Boolean(res.dryRun);
    banner.className = `callout-banner ${isDry ? '' : 'success'}`;
    const samples = Array.isArray(res.sampleDeliveryIds) && res.sampleDeliveryIds.length > 0
      ? `<div class="mono-xs text-muted" style="margin-top:4px">Sample IDs: ${res.sampleDeliveryIds.slice(0, 6).map(escapeHtml).join(', ')}</div>`
      : '';

    banner.innerHTML = `
      <div>
        <strong>${isDry ? 'Dry-Run Preview' : 'Bulk Replay Complete'}:</strong>
        Matched <strong>${formatNumber(res.matchedCount ?? 0)}</strong> DLQ deliveries${isDry ? ' (no mutations performed)' : `, replayed <strong>${formatNumber(res.replayedCount ?? 0)}</strong> synchronously`}.
        ${samples}
      </div>
      <button type="button" class="btn btn-xs btn-ghost" data-action="dismiss-dlq-banner">Dismiss</button>
    `;
  }

  // =========================================================================
  // View 6: Sandbox Sinks, HMAC Verifier & Audit Ledger
  // =========================================================================

  function renderSandboxSinks() {
    const baseEl = document.getElementById('sandbox-base-url');
    const grid = document.getElementById('sandbox-sinks-grid');
    if (baseEl) baseEl.textContent = state.sandbox.baseUrl || `${window.location.origin}/sandbox`;
    if (!grid) return;

    const sinks = state.sandbox.sinks || [];
    if (sinks.length === 0) {
      grid.innerHTML = `<div class="empty-state">No built-in sandbox sinks available.</div>`;
      return;
    }

    const base = (state.sandbox.baseUrl || '').replace(/\/$/, '');

    grid.innerHTML = sinks
      .map((sink) => {
        const sinkUrl = base ? `${base}/sandbox/${sink.id}` : `${window.location.origin}/sandbox/${sink.id}`;
        const requests = Array.isArray(sink.requests) ? sink.requests : [];
        const reqHtml = requests.length === 0
          ? `<div class="empty-state" style="padding:18px"><div class="empty-desc">No incoming webhooks captured by this sink yet.</div></div>`
          : requests
              .slice(0, 12)
              .map((req, rIdx) => {
                const bodyText = typeof req.body === 'string' ? req.body : prettyJson(req.body);
                return `
                  <div class="sink-req-item">
                    <div class="sink-req-top">
                      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                        ${httpStatusBadgeHtml(req.respondedStatus)}
                        ${signatureCheckBadgeHtml(req.signatureCheck)}
                        <span class="mono-xs text-muted">${escapeHtml(formatTimestamp(req.receivedAt))}</span>
                      </div>
                      <button type="button" class="btn btn-xs btn-ghost" data-action="load-sink-hmac" data-sink-id="${escapeHtml(sink.id)}" data-req-idx="${rIdx}">
                        Load in HMAC Verifier
                      </button>
                    </div>
                    <details>
                      <summary class="mono-xs text-secondary" style="cursor:pointer">Inspect Headers &amp; Body (${escapeHtml(req.id || rIdx + 1)})</summary>
                      <div style="margin-top:8px;display:flex;flex-direction:column;gap:8px">
                        <pre class="code-block">${escapeHtml(prettyJson(req.headers || {}))}</pre>
                        <pre class="code-block">${escapeHtml(bodyText || '')}</pre>
                      </div>
                    </details>
                  </div>
                `;
              })
              .join('');

        return `
          <article class="sink-card" data-sink-card="${escapeHtml(sink.id)}">
            <div class="sink-header">
              <div class="cell-stack">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                  <span class="endpoint-name">${escapeHtml(sink.name || sink.id)}</span>
                  ${httpStatusBadgeHtml(sink.statusCode)}
                  <span class="badge badge-info">${formatNumber(sink.receivedCount ?? requests.length)} captured</span>
                </div>
                <div class="mono-xs text-muted" style="word-break:break-all">${escapeHtml(sinkUrl)}</div>
              </div>
              <button type="button" class="btn btn-xs btn-ghost" data-action="copy-text" data-copy="${escapeHtml(sinkUrl)}">Copy URL</button>
            </div>

            <form class="sink-controls-form" data-sink-form="${escapeHtml(sink.id)}">
              <div class="sink-presets">
                <span class="mono-xs text-muted">Presets:</span>
                <button type="button" class="btn btn-xs btn-success" data-action="sink-preset" data-sink-id="${escapeHtml(sink.id)}" data-code="200">200 OK</button>
                <button type="button" class="btn btn-xs btn-warning" data-action="sink-preset" data-sink-id="${escapeHtml(sink.id)}" data-code="429">429 Rate Limit</button>
                <button type="button" class="btn btn-xs btn-danger" data-action="sink-preset" data-sink-id="${escapeHtml(sink.id)}" data-code="500">500 Error</button>
                <button type="button" class="btn btn-xs btn-danger" data-action="sink-preset" data-sink-id="${escapeHtml(sink.id)}" data-code="400">400 Bad Req</button>
              </div>
              <div class="form-field">
                <label>HTTP Code</label>
                <input type="number" name="statusCode" class="input-text mono" value="${escapeHtml(sink.statusCode ?? 200)}" min="200" max="599" required />
              </div>
              <div class="form-field">
                <label>Delay (ms)</label>
                <input type="number" name="delayMs" class="input-text mono" value="${escapeHtml(sink.delayMs ?? 0)}" min="0" max="30000" required />
              </div>
              <div class="form-field">
                <label>Retry-After (s)</label>
                <input type="number" name="retryAfterSec" class="input-text mono" value="${escapeHtml(sink.retryAfterSec ?? 0)}" min="0" max="3600" required />
              </div>
              <button type="submit" class="btn btn-primary btn-sm">Apply</button>
            </form>

            <div>
              <div class="trace-section-title">Captured Incoming Webhooks (${requests.length})</div>
              <div class="sink-requests-list">${reqHtml}</div>
            </div>
          </article>
        `;
      })
      .join('');
  }

  function loadIntoHmacVerifier({ payload, msgId, timestamp, signature, secret }) {
    switchView('sandbox');
    switchSandboxTab('hmac');
    const setVal = (id, v) => {
      const el = document.getElementById(id);
      if (el && v !== undefined && v !== null) el.value = String(v);
    };
    setVal('hmac-msg-id', msgId || '');
    setVal('hmac-timestamp', timestamp || '');
    setVal('hmac-signature', signature || '');
    setVal('hmac-payload', typeof payload === 'string' ? payload : JSON.stringify(payload ?? {}));
    if (secret) setVal('hmac-secret', secret);
    showToast('Loaded headers & payload into HMAC Verifier', 'info');
  }

  function renderHmacResult(verification) {
    const panel = document.getElementById('hmac-result-panel');
    if (!panel) return;
    if (!verification) {
      panel.innerHTML = `<div class="empty-state"><div class="empty-title">Ready to verify</div></div>`;
      return;
    }

    const valid = Boolean(verification.valid);
    const detailsText = verification.details
      ? (typeof verification.details === 'string' ? verification.details : prettyJson(verification.details))
      : '';

    panel.innerHTML = `
      <div class="hmac-verdict ${valid ? 'valid' : 'invalid'}">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
          <span class="badge ${valid ? 'badge-success' : 'badge-danger'}" style="font-size:12.5px;padding:4px 12px">
            ${valid ? 'SIGNATURE VALID' : 'SIGNATURE INVALID'}
          </span>
          <span class="mono-xs text-muted">${escapeHtml(verification.reason || (valid ? 'Matched expected HMAC-SHA256 digest' : 'Verification failed'))}</span>
        </div>

        <div class="kv-grid">
          <div class="kv-box">
            <div class="kv-label">Matched Key Version</div>
            <div class="kv-val mono">${escapeHtml(verification.matchedVersion || '—')}</div>
          </div>
          <div class="kv-box">
            <div class="kv-label">Signature Age</div>
            <div class="kv-val mono">${verification.ageSeconds !== undefined && verification.ageSeconds !== null ? `${escapeHtml(verification.ageSeconds)}s` : '—'}</div>
          </div>
        </div>

        ${detailsText ? `
          <div>
            <div class="trace-section-title">Diagnostics</div>
            <pre class="code-block">${escapeHtml(detailsText)}</pre>
          </div>
        ` : ''}
      </div>
    `;
  }

  function renderAudit() {
    const banner = document.getElementById('audit-ledger-banner');
    const tbody = document.getElementById('audit-tbody');
    const integrity = state.audit.integrity;
    const entries = state.audit.entries || [];

    if (banner && integrity) {
      const ok = Boolean(integrity.valid);
      banner.innerHTML = `
        <span class="badge ${ok ? 'badge-success' : 'badge-danger'}">
          ${ok ? 'CRYPTOGRAPHICALLY VERIFIED' : 'CHAIN INTEGRITY VIOLATION'}
        </span>
        <span class="mono-xs text-muted" style="margin-left:8px">
          Checked: ${formatNumber(integrity.checked ?? entries.length)} · Head:
          <button type="button" class="btn-link mono-xs" data-action="copy-text" data-copy="${escapeHtml(integrity.headHash || '')}" title="Copy full head SHA-256 hash">
            ${escapeHtml(shortHash(integrity.headHash, 16))}
          </button>
        </span>
      `;
    }

    if (!tbody) return;
    if (entries.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No audit ledger entries recorded yet.</td></tr>`;
      return;
    }

    tbody.innerHTML = entries
      .map((e) => {
        const detailsStr = e.details
          ? (typeof e.details === 'string' ? e.details : JSON.stringify(e.details))
          : '—';
        return `
          <tr>
            <td class="num">#${escapeHtml(e.seq ?? '—')}</td>
            <td class="mono-xs text-muted" style="white-space:nowrap">${escapeHtml(formatTimestamp(e.timestamp))}</td>
            <td><span class="badge badge-indigo">${escapeHtml(e.action || '—')}</span></td>
            <td class="mono-xs">${escapeHtml(e.actor || 'system')}</td>
            <td>
              <div class="cell-stack">
                <span class="mono-xs cell-primary">${escapeHtml(e.targetType || '—')}</span>
                <span class="mono-xs cell-sub">${escapeHtml(e.targetId || '')}</span>
              </div>
            </td>
            <td class="mono-xs text-secondary truncate" style="max-width:260px" title="${escapeHtml(detailsStr)}">${escapeHtml(detailsStr)}</td>
            <td>
              <div class="audit-hash-pair">
                <span title="${escapeHtml(e.prevHash || '')}">${escapeHtml(shortHash(e.prevHash, 8))}</span>
                <span>&rarr;</span>
                <span class="text-success" title="${escapeHtml(e.hash || '')}">${escapeHtml(shortHash(e.hash, 10))}</span>
              </div>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  // =========================================================================
  // Modals (Secrets, Create App, Confirmations)
  // =========================================================================

  function openModal({ title, bodyHtml, footerHtml }) {
    const titleEl = document.getElementById('modal-title');
    const bodyEl = document.getElementById('modal-body');
    const footerEl = document.getElementById('modal-footer');
    if (titleEl) titleEl.textContent = title;
    if (bodyEl) bodyEl.innerHTML = bodyHtml;
    if (footerEl) footerEl.innerHTML = footerHtml;
    document.getElementById('modal-backdrop')?.classList.remove('hidden');
    document.getElementById('app-modal')?.classList.remove('hidden');
  }

  function closeModal() {
    document.getElementById('modal-backdrop')?.classList.add('hidden');
    document.getElementById('app-modal')?.classList.add('hidden');
  }

  function showSecretModal({ title, subtitle, secret, previousSecret, previousSecretExpiresAt }) {
    const prevBlock = previousSecret
      ? `
        <div>
          <div class="trace-section-title">Previous Secret (Dual-Secret Grace Window)</div>
          <div class="secret-box">
            <span class="secret-value">${escapeHtml(previousSecret)}</span>
            <button type="button" class="btn btn-xs btn-secondary" data-action="copy-text" data-copy="${escapeHtml(previousSecret)}">Copy</button>
          </div>
          ${previousSecretExpiresAt ? `<div class="mono-xs text-muted" style="margin-top:5px">Valid until: ${escapeHtml(formatTimestamp(previousSecretExpiresAt))}</div>` : ''}
        </div>
      `
      : '';

    openModal({
      title,
      bodyHtml: `
        <p class="panel-desc" style="margin:0">${escapeHtml(subtitle)}</p>
        <div>
          <div class="trace-section-title">Active Signing Secret</div>
          <div class="secret-box">
            <span class="secret-value">${escapeHtml(secret || 'Unavailable')}</span>
            ${secret ? `<button type="button" class="btn btn-xs btn-primary" data-action="copy-text" data-copy="${escapeHtml(secret)}">Copy Secret</button>` : ''}
          </div>
        </div>
        ${prevBlock}
      `,
      footerHtml: `
        ${secret ? `<button type="button" class="btn btn-secondary btn-sm" data-action="use-secret-in-hmac" data-secret="${escapeHtml(secret)}">Load Secret in HMAC Verifier</button>` : ''}
        <button type="button" class="btn btn-primary btn-sm" data-action="close-modal">Done</button>
      `,
    });
  }

  function showNewAppModal() {
    openModal({
      title: 'Create Application',
      bodyHtml: `
        <form id="create-app-form" class="stack-form">
          <div class="form-field">
            <label for="new-app-name">Application Name *</label>
            <input type="text" id="new-app-name" class="input-text" placeholder="e.g. Core Billing Service" required />
          </div>
          <div class="form-field">
            <label for="new-app-env">Environment</label>
            <select id="new-app-env" class="input-select">
              <option value="production">production</option>
              <option value="staging">staging</option>
              <option value="development">development</option>
              <option value="sandbox">sandbox</option>
            </select>
          </div>
          <div class="form-field">
            <label for="new-app-desc">Description</label>
            <input type="text" id="new-app-desc" class="input-text" placeholder="Optional scope or team ownership note" />
          </div>
        </form>
      `,
      footerHtml: `
        <button type="button" class="btn btn-ghost btn-sm" data-action="close-modal">Cancel</button>
        <button type="submit" form="create-app-form" class="btn btn-primary btn-sm">Create Application</button>
      `,
    });

    const form = document.getElementById('create-app-form');
    if (form) {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const name = document.getElementById('new-app-name')?.value.trim();
        const environment = document.getElementById('new-app-env')?.value || 'production';
        const description = document.getElementById('new-app-desc')?.value.trim() || '';
        if (!name) return;
        try {
          await apiFetch('/api/apps', {
            method: 'POST',
            body: { name, environment, description },
          });
          closeModal();
          showToast(`Application "${name}" created`, 'success');
          await Promise.all([loadApps(), loadOverview()]);
        } catch (err) {
          showToast(`Create app failed: ${err.message}`, 'error');
        }
      });
    }
  }

  // =========================================================================
  // Action Handlers
  // =========================================================================

  async function handleWorkerTick() {
    const btn = document.getElementById('btn-worker-tick');
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch('/api/worker/tick', { method: 'POST' });
      const processed = Number(res?.processed ?? 0);
      showToast(`Queue tick completed — processed ${processed} ${processed === 1 ? 'delivery' : 'deliveries'}`, 'success');
      await refreshActiveView();
    } catch (err) {
      showToast(`Queue tick failed: ${err.message}`, 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function handleResetCircuit(endpointId) {
    try {
      const res = await apiFetch(`/api/endpoints/${encodeURIComponent(endpointId)}/circuit/reset`, {
        method: 'POST',
      });
      const resumed = Number(res?.resumedDeliveries ?? 0);
      showToast(`Circuit reset to CLOSED (${resumed} deliveries resumed)`, 'success');
      await refreshActiveView();
    } catch (err) {
      showToast(`Circuit reset failed: ${err.message}`, 'error');
    }
  }

  async function handleTestEndpoint(endpointId) {
    try {
      const res = await apiFetch(`/api/endpoints/${encodeURIComponent(endpointId)}/test`, {
        method: 'POST',
      });
      const delivery = res?.delivery;
      if (delivery) {
        indexDeliveries([delivery]);
        showToast(
          `Test ping -> ${delivery.status} (HTTP ${delivery.lastStatusCode ?? '—'}, ${formatMs(delivery.lastLatencyMs)})`,
          delivery.status === 'DELIVERED' ? 'success' : 'warning'
        );
        openTraceDrawer(delivery);
      } else {
        showToast('Synthetic test ping dispatched', 'success');
      }
      await refreshActiveView();
    } catch (err) {
      showToast(`Test ping failed: ${err.message}`, 'error');
    }
  }

  async function handleRotateSecret(endpointId) {
    try {
      const res = await apiFetch(`/api/endpoints/${encodeURIComponent(endpointId)}/rotate-secret`, {
        method: 'POST',
        body: { gracePeriodSeconds: 86400 },
      });
      const ep = res?.endpoint || res;
      showSecretModal({
        title: 'Signing Secret Rotated (24h Dual-Secret Grace)',
        subtitle: 'WebhookVault now signs with the new secret while keeping the previous secret valid for 24 hours.',
        secret: ep?.secret,
        previousSecret: ep?.previousSecret,
        previousSecretExpiresAt: ep?.previousSecretExpiresAt,
      });
      showToast('Signing secret rotated with 24h grace period', 'success');
      await loadEndpoints();
    } catch (err) {
      showToast(`Rotate secret failed: ${err.message}`, 'error');
    }
  }

  async function handleRevealSecret(endpointId) {
    try {
      const res = await apiFetch(`/api/endpoints/${encodeURIComponent(endpointId)}/reveal-secret`, {
        method: 'POST',
      });
      showSecretModal({
        title: 'Endpoint Signing Secret',
        subtitle: `Audit-logged secret reveal for endpoint ${res?.endpointId || endpointId}.`,
        secret: res?.secret,
        previousSecret: res?.previousSecret,
        previousSecretExpiresAt: res?.previousSecretExpiresAt,
      });
    } catch (err) {
      showToast(`Reveal secret failed: ${err.message}`, 'error');
    }
  }

  async function handleToggleEndpointStatus(endpointId, nextStatus) {
    try {
      await apiFetch(`/api/endpoints/${encodeURIComponent(endpointId)}`, {
        method: 'PATCH',
        body: { status: nextStatus },
      });
      showToast(`Endpoint status updated to ${nextStatus}`, 'success');
      await refreshActiveView();
    } catch (err) {
      showToast(`Status update failed: ${err.message}`, 'error');
    }
  }

  function confirmDeleteEndpoint(endpointId, endpointName) {
    openModal({
      title: 'Delete Webhook Endpoint',
      bodyHtml: `
        <p style="margin:0;color:var(--text-secondary)">
          Are you sure you want to permanently delete endpoint <strong style="color:var(--text-primary)">${escapeHtml(endpointName || endpointId)}</strong>?
          New events will no longer fan out to this receiver.
        </p>
      `,
      footerHtml: `
        <button type="button" class="btn btn-ghost btn-sm" data-action="close-modal">Cancel</button>
        <button type="button" class="btn btn-danger btn-sm" data-action="confirm-delete-endpoint" data-endpoint-id="${escapeHtml(endpointId)}">Delete Endpoint</button>
      `,
    });
  }

  async function executeDeleteEndpoint(endpointId) {
    try {
      await apiFetch(`/api/endpoints/${encodeURIComponent(endpointId)}`, { method: 'DELETE' });
      closeModal();
      showToast('Endpoint deleted', 'success');
      await Promise.all([loadEndpoints(), loadApps(), loadOverview()]);
    } catch (err) {
      showToast(`Delete failed: ${err.message}`, 'error');
    }
  }

  async function handleReplayDelivery(deliveryId) {
    try {
      const res = await apiFetch(`/api/deliveries/${encodeURIComponent(deliveryId)}/replay`, {
        method: 'POST',
        body: { syncDispatch: true },
      });
      const replayed = res?.delivery;
      if (replayed) {
        indexDeliveries([replayed]);
        showToast(
          `Replayed -> ${replayed.status} (HTTP ${replayed.lastStatusCode ?? '—'})`,
          replayed.status === 'DELIVERED' ? 'success' : 'warning'
        );
        if (state.drawerMode === 'trace') {
          openTraceDrawer(replayed);
        }
      } else {
        showToast('Delivery replayed', 'success');
      }
      await refreshActiveView();
    } catch (err) {
      showToast(`Replay failed: ${err.message}`, 'error');
    }
  }

  async function handleDlqReplay(dryRun) {
    const endpointId = document.getElementById('dlq-endpoint-filter')?.value || '';
    const eventType = document.getElementById('dlq-event-filter')?.value.trim() || '';
    const limit = Math.max(1, Number(document.getElementById('dlq-replay-limit')?.value || 50));

    const payload = {
      limit,
      dryRun: Boolean(dryRun),
      syncDispatch: true,
    };
    if (endpointId) payload.endpointId = endpointId;
    if (eventType) payload.eventType = eventType;

    try {
      const res = await apiFetch('/api/dlq/replay', {
        method: 'POST',
        body: payload,
      });
      renderDlqResultBanner(res);
      if (dryRun) {
        showToast(`Dry-Run matched ${res?.matchedCount ?? 0} DLQ deliveries`, 'info');
      } else {
        showToast(`Bulk replayed ${res?.replayedCount ?? 0} DLQ deliveries`, 'success');
        await Promise.all([loadDlq(), loadOverview()]);
      }
    } catch (err) {
      showToast(`DLQ ${dryRun ? 'dry-run' : 'replay'} failed: ${err.message}`, 'error');
    }
  }

  async function handleRegisterEndpointSubmit(e) {
    e.preventDefault();
    const appId = document.getElementById('ep-app-id')?.value;
    const name = document.getElementById('ep-name')?.value.trim();
    const url = document.getElementById('ep-url')?.value.trim();
    const description = document.getElementById('ep-description')?.value.trim() || '';
    const eventTypesRaw = document.getElementById('ep-event-types')?.value || '*';
    const eventTypes = eventTypesRaw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const payload = {
      appId,
      name,
      url,
      description,
      eventTypes: eventTypes.length > 0 ? eventTypes : ['*'],
      rateLimitPerSec: Number(document.getElementById('ep-rate-limit')?.value || 25),
      timeoutMs: Number(document.getElementById('ep-timeout-ms')?.value || 5000),
      retryPolicy: {
        maxAttempts: Number(document.getElementById('ep-max-attempts')?.value || 5),
        baseDelayMs: Number(document.getElementById('ep-base-delay')?.value || 1000),
        backoffFactor: Number(document.getElementById('ep-backoff-factor')?.value || 2),
      },
      circuitBreaker: {
        failureThreshold: Number(document.getElementById('ep-cb-threshold')?.value || 3),
        cooldownMs: Number(document.getElementById('ep-cb-cooldown')?.value || 30000),
      },
      payloadTransform: {
        mode: document.getElementById('ep-transform-mode')?.value || 'STANDARD',
      },
    };

    try {
      const res = await apiFetch('/api/endpoints', {
        method: 'POST',
        body: payload,
      });
      const created = res?.endpoint;
      document.getElementById('register-endpoint-form')?.reset();
      document.getElementById('register-endpoint-panel')?.classList.add('hidden');
      showToast(`Endpoint "${name}" registered`, 'success');

      if (created?.secret) {
        showSecretModal({
          title: 'Endpoint Created — Save Your Signing Secret',
          subtitle: 'Copy this HMAC-SHA256 signing secret now. It is used to verify Standard Webhooks signatures.',
          secret: created.secret,
        });
      }
      await Promise.all([loadEndpoints(), loadApps(), loadOverview()]);
    } catch (err) {
      showToast(`Register endpoint failed: ${err.message}`, 'error');
    }
  }

  async function handlePublishEventSubmit(e) {
    e.preventDefault();
    const parsedPayload = validatePublishJson();
    if (parsedPayload === null) {
      showToast('Please fix JSON syntax errors before publishing', 'error');
      return;
    }

    const appId = document.getElementById('pub-app-id')?.value;
    const eventType = document.getElementById('pub-event-type')?.value.trim();
    const idempotencyKey = document.getElementById('pub-idempotency-key')?.value.trim();
    const syncDispatch = Boolean(document.getElementById('pub-sync-dispatch')?.checked);

    const body = {
      appId,
      eventType,
      payload: parsedPayload,
      syncDispatch,
    };
    if (idempotencyKey) body.idempotencyKey = idempotencyKey;

    const btn = document.getElementById('btn-publish-event');
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch('/api/events', {
        method: 'POST',
        body,
      });
      state.lastPublishResponse = res;
      renderPublishResponse(res);
      showToast(
        res?.deduplicated
          ? 'Idempotency key matched — returned deduplicated event'
          : `Event published (${res?.deliveries?.length ?? 0} fan-out deliveries)`,
        res?.deduplicated ? 'warning' : 'success'
      );
      await loadOverview();
    } catch (err) {
      showToast(`Publish event failed: ${err.message}`, 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function handleHmacVerifySubmit(e) {
    e.preventDefault();
    const payload = document.getElementById('hmac-payload')?.value ?? '';
    const msgId = document.getElementById('hmac-msg-id')?.value.trim() || '';
    const timestamp = document.getElementById('hmac-timestamp')?.value.trim() || '';
    const signature = document.getElementById('hmac-signature')?.value.trim() || '';
    const secret = document.getElementById('hmac-secret')?.value.trim() || '';
    const toleranceSeconds = Number(document.getElementById('hmac-tolerance')?.value || 300);

    try {
      const res = await apiFetch('/api/signature/verify', {
        method: 'POST',
        body: { payload, msgId, timestamp, signature, secret, toleranceSeconds },
      });
      renderHmacResult(res?.verification || res);
      const valid = Boolean((res?.verification || res)?.valid);
      showToast(valid ? 'HMAC signature is VALID' : 'HMAC signature is INVALID', valid ? 'success' : 'warning');
    } catch (err) {
      showToast(`Verification error: ${err.message}`, 'error');
    }
  }

  async function handleSinkFormSubmit(form) {
    const sinkId = form.dataset.sinkForm;
    if (!sinkId) return;
    const statusCode = Number(form.elements.statusCode?.value || 200);
    const delayMs = Number(form.elements.delayMs?.value || 0);
    const retryAfterSec = Number(form.elements.retryAfterSec?.value || 0);

    try {
      await apiFetch(`/api/sandbox/sinks/${encodeURIComponent(sinkId)}`, {
        method: 'PATCH',
        body: { statusCode, delayMs, retryAfterSec },
      });
      showToast(`Sink "${sinkId}" updated -> HTTP ${statusCode}, ${delayMs}ms delay`, 'success');
      await loadSandboxSinks();
    } catch (err) {
      showToast(`Update sink failed: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // Event Delegation & Initialization
  // =========================================================================

  function bindEvents() {
    // Sidebar navigation
    document.getElementById('sidebar-nav')?.addEventListener('click', (e) => {
      const btn = e.target.closest('.nav-item');
      if (btn && btn.dataset.view) switchView(btn.dataset.view);
    });

    // API Key Input
    const apiKeyInput = document.getElementById('api-key-input');
    if (apiKeyInput) {
      apiKeyInput.value = state.apiKey;
      apiKeyInput.addEventListener('change', (e) => {
        saveApiKey(e.target.value);
        showToast('API Key updated & saved', 'info');
        refreshActiveView();
      });
    }

    document.getElementById('toggle-api-key-btn')?.addEventListener('click', () => {
      if (!apiKeyInput) return;
      apiKeyInput.type = apiKeyInput.type === 'password' ? 'text' : 'password';
    });

    // Auto refresh
    document.getElementById('auto-refresh-toggle')?.addEventListener('change', (e) => {
      if (state.autoRefreshTimer) {
        window.clearInterval(state.autoRefreshTimer);
        state.autoRefreshTimer = null;
      }
      if (e.target.checked) {
        state.autoRefreshTimer = window.setInterval(() => refreshActiveView(), 10000);
        showToast('Auto-refresh enabled (every 10s)', 'info');
      } else {
        showToast('Auto-refresh paused', 'info');
      }
    });

    // Topbar buttons
    document.getElementById('btn-global-refresh')?.addEventListener('click', () => refreshActiveView());
    document.getElementById('btn-worker-tick')?.addEventListener('click', () => handleWorkerTick());

    // Overview Exports & Metrics
    document.getElementById('btn-open-metrics')?.addEventListener('click', () => openMetricsDrawer());
    document.getElementById('btn-export-csv')?.addEventListener('click', () =>
      downloadExport('/api/exports/deliveries.csv', `webhookvault-deliveries-${Date.now()}.csv`)
    );
    document.getElementById('btn-export-bundle')?.addEventListener('click', () =>
      downloadExport('/api/exports/incident-bundle.json', `webhookvault-incident-bundle-${Date.now()}.json`)
    );

    // Endpoints view controls
    document.getElementById('btn-new-app')?.addEventListener('click', () => showNewAppModal());
    document.getElementById('btn-toggle-register-endpoint')?.addEventListener('click', () => {
      document.getElementById('register-endpoint-panel')?.classList.toggle('hidden');
    });
    document.getElementById('btn-close-register-endpoint')?.addEventListener('click', () => {
      document.getElementById('register-endpoint-panel')?.classList.add('hidden');
    });
    document.getElementById('btn-cancel-register-endpoint')?.addEventListener('click', () => {
      document.getElementById('register-endpoint-panel')?.classList.add('hidden');
    });
    document.getElementById('register-endpoint-form')?.addEventListener('submit', handleRegisterEndpointSubmit);

    document.getElementById('endpoints-app-filter')?.addEventListener('change', (e) => {
      state.endpointAppFilter = e.target.value;
      renderAppsStrip();
      renderEndpoints();
    });
    document.getElementById('endpoints-search')?.addEventListener('input', (e) => {
      state.endpointSearch = e.target.value;
      renderEndpoints();
    });

    // Publish Event Studio controls
    document.getElementById('publish-event-form')?.addEventListener('submit', handlePublishEventSubmit);
    document.getElementById('pub-payload')?.addEventListener('input', () => validatePublishJson());
    document.getElementById('btn-format-json')?.addEventListener('click', () => {
      const parsed = validatePublishJson();
      const input = document.getElementById('pub-payload');
      if (parsed !== null && input) {
        input.value = JSON.stringify(parsed, null, 2);
      } else {
        showToast('Cannot format invalid JSON', 'error');
      }
    });
    document.getElementById('btn-gen-idempotency')?.addEventListener('click', () => {
      const el = document.getElementById('pub-idempotency-key');
      if (el) el.value = `idem_${Date.now()}_${randomHex(4)}`;
    });
    document.getElementById('btn-clear-publish-result')?.addEventListener('click', () => {
      state.lastPublishResponse = null;
      renderPublishResponse(null);
    });

    // Delivery Logs controls
    document.getElementById('delivery-status-tabs')?.addEventListener('click', (e) => {
      const tab = e.target.closest('[data-delivery-status]');
      if (!tab) return;
      state.deliveryFilters.status = tab.dataset.deliveryStatus || '';
      document.querySelectorAll('#delivery-status-tabs .tab-pill').forEach((p) => {
        p.classList.toggle('active', p === tab);
      });
      loadDeliveries().catch((err) => showToast(err.message, 'error'));
    });

    const applyDeliveryFilters = () => {
      state.deliveryFilters.endpointId = document.getElementById('deliveries-endpoint-filter')?.value || '';
      state.deliveryFilters.eventType = document.getElementById('deliveries-event-filter')?.value.trim() || '';
      state.deliveryFilters.limit = Number(document.getElementById('deliveries-limit-filter')?.value || 100);
      loadDeliveries().catch((err) => showToast(err.message, 'error'));
    };

    document.getElementById('btn-apply-delivery-filters')?.addEventListener('click', applyDeliveryFilters);
    document.getElementById('deliveries-endpoint-filter')?.addEventListener('change', applyDeliveryFilters);
    document.getElementById('deliveries-limit-filter')?.addEventListener('change', applyDeliveryFilters);
    document.getElementById('deliveries-event-filter')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') applyDeliveryFilters();
    });

    // DLQ controls
    const applyDlqFilters = () => {
      state.dlqFilters.endpointId = document.getElementById('dlq-endpoint-filter')?.value || '';
      state.dlqFilters.eventType = document.getElementById('dlq-event-filter')?.value.trim() || '';
      loadDlq().catch((err) => showToast(err.message, 'error'));
    };
    document.getElementById('btn-dlq-filter')?.addEventListener('click', applyDlqFilters);
    document.getElementById('dlq-endpoint-filter')?.addEventListener('change', applyDlqFilters);
    document.getElementById('dlq-event-filter')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') applyDlqFilters();
    });
    document.getElementById('btn-dlq-dry-run')?.addEventListener('click', () => handleDlqReplay(true));
    document.getElementById('btn-dlq-bulk-replay')?.addEventListener('click', () => handleDlqReplay(false));

    // Sandbox sub-tabs & controls
    document.getElementById('sandbox-subtabs')?.addEventListener('click', (e) => {
      const tab = e.target.closest('[data-sandbox-tab]');
      if (tab) switchSandboxTab(tab.dataset.sandboxTab);
    });
    document.getElementById('btn-refresh-sinks')?.addEventListener('click', () =>
      loadSandboxSinks().catch((err) => showToast(err.message, 'error'))
    );
    document.getElementById('hmac-verify-form')?.addEventListener('submit', handleHmacVerifySubmit);
    document.getElementById('btn-clear-hmac')?.addEventListener('click', () => {
      document.getElementById('hmac-verify-form')?.reset();
      renderHmacResult(null);
    });

    // Sandbox sink forms delegation
    document.getElementById('sandbox-sinks-grid')?.addEventListener('submit', (e) => {
      const form = e.target.closest('[data-sink-form]');
      if (form) {
        e.preventDefault();
        handleSinkFormSubmit(form);
      }
    });

    // Drawer & Modal close controls
    document.getElementById('btn-close-drawer')?.addEventListener('click', closeDrawer);
    document.getElementById('drawer-backdrop')?.addEventListener('click', closeDrawer);
    document.getElementById('btn-close-modal')?.addEventListener('click', closeModal);
    document.getElementById('modal-backdrop')?.addEventListener('click', closeModal);

    // Drawer metrics dynamic header buttons
    document.getElementById('drawer-header-actions')?.addEventListener('click', (e) => {
      if (e.target.closest('#btn-copy-metrics')) {
        copyToClipboard(state.lastMetricsText, 'Copied Prometheus metrics');
      } else if (e.target.closest('#btn-reload-metrics')) {
        openMetricsDrawer();
      }
    });

    // Global delegated clicks for dynamic elements
    document.addEventListener('click', (e) => {
      // Event template quick-fill buttons
      const tplBtn = e.target.closest('[data-event-template]');
      if (tplBtn) {
        applyEventTemplate(tplBtn.dataset.eventTemplate);
        return;
      }

      // Jump view shortcuts
      const jumpBtn = e.target.closest('[data-jump-view]');
      if (jumpBtn) {
        switchView(jumpBtn.dataset.jumpView);
        return;
      }

      const actionEl = e.target.closest('[data-action]');
      if (!actionEl) return;

      const action = actionEl.dataset.action;

      // Prevent row inspect click when clicking an action button inside a row
      if (actionEl.tagName === 'BUTTON') {
        e.stopPropagation();
      }

      if (action === 'close-modal') {
        closeModal();
      } else if (action === 'copy-text') {
        copyToClipboard(actionEl.dataset.copy || '');
      } else if (action === 'jump-delivery-status') {
        const st = actionEl.dataset.status || '';
        state.deliveryFilters.status = st;
        document.querySelectorAll('#delivery-status-tabs .tab-pill').forEach((p) => {
          p.classList.toggle('active', (p.dataset.deliveryStatus || '') === st);
        });
        switchView('deliveries');
      } else if (action === 'filter-app') {
        state.endpointAppFilter = actionEl.dataset.appId || '';
        const sel = document.getElementById('endpoints-app-filter');
        if (sel) sel.value = state.endpointAppFilter;
        renderAppsStrip();
        renderEndpoints();
      } else if (action === 'fill-ep-url') {
        const urlInput = document.getElementById('ep-url');
        if (urlInput) urlInput.value = actionEl.dataset.url || '';
      } else if (action === 'reset-circuit') {
        handleResetCircuit(actionEl.dataset.endpointId);
      } else if (action === 'test-endpoint') {
        handleTestEndpoint(actionEl.dataset.endpointId);
      } else if (action === 'rotate-secret') {
        handleRotateSecret(actionEl.dataset.endpointId);
      } else if (action === 'reveal-secret') {
        handleRevealSecret(actionEl.dataset.endpointId);
      } else if (action === 'toggle-endpoint-status') {
        handleToggleEndpointStatus(actionEl.dataset.endpointId, actionEl.dataset.nextStatus);
      } else if (action === 'delete-endpoint') {
        confirmDeleteEndpoint(actionEl.dataset.endpointId, actionEl.dataset.endpointName);
      } else if (action === 'confirm-delete-endpoint') {
        executeDeleteEndpoint(actionEl.dataset.endpointId);
      } else if (action === 'inspect-delivery') {
        const delivery = state.deliveryIndex.get(actionEl.dataset.deliveryId);
        if (delivery) openTraceDrawer(delivery);
      } else if (action === 'replay-delivery') {
        handleReplayDelivery(actionEl.dataset.deliveryId);
      } else if (action === 'dismiss-dlq-banner') {
        renderDlqResultBanner(null);
      } else if (action === 'sink-preset') {
        const card = actionEl.closest('[data-sink-card]');
        const form = card?.querySelector('[data-sink-form]');
        const code = Number(actionEl.dataset.code || 200);
        if (form) {
          form.elements.statusCode.value = String(code);
          if (code === 429 && Number(form.elements.retryAfterSec.value) === 0) {
            form.elements.retryAfterSec.value = '5';
          }
          handleSinkFormSubmit(form);
        }
      } else if (action === 'load-sink-hmac') {
        const sink = (state.sandbox.sinks || []).find((s) => s.id === actionEl.dataset.sinkId);
        const req = sink?.requests?.[Number(actionEl.dataset.reqIdx)];
        if (req) {
          loadIntoHmacVerifier({
            payload: typeof req.body === 'string' ? req.body : JSON.stringify(req.body ?? {}),
            msgId: getHeaderCaseInsensitive(req.headers, 'webhook-id'),
            timestamp: getHeaderCaseInsensitive(req.headers, 'webhook-timestamp'),
            signature: getHeaderCaseInsensitive(req.headers, 'webhook-signature'),
          });
        }
      } else if (action === 'load-attempt-hmac') {
        const delivery = state.deliveryIndex.get(actionEl.dataset.deliveryId);
        const att = delivery?.attempts?.[Number(actionEl.dataset.attemptIdx)];
        if (delivery && att) {
          closeDrawer();
          loadIntoHmacVerifier({
            payload:
              typeof delivery.transformedPayload === 'string'
                ? delivery.transformedPayload
                : JSON.stringify(delivery.transformedPayload ?? {}),
            msgId: getHeaderCaseInsensitive(att.requestHeaders, 'webhook-id') || delivery.msgId || '',
            timestamp: getHeaderCaseInsensitive(att.requestHeaders, 'webhook-timestamp'),
            signature: getHeaderCaseInsensitive(att.requestHeaders, 'webhook-signature'),
          });
        }
      } else if (action === 'use-secret-in-hmac') {
        const secret = actionEl.dataset.secret || '';
        closeModal();
        switchView('sandbox');
        switchSandboxTab('hmac');
        const el = document.getElementById('hmac-secret');
        if (el) el.value = secret;
        showToast('Loaded signing secret into HMAC Verifier', 'info');
      }
    });

    // Keyboard shortcuts
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeModal();
        closeDrawer();
        return;
      }
      const tag = (e.target && e.target.tagName) || '';
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || e.metaKey || e.ctrlKey || e.altKey) {
        return;
      }
      const viewByKey = {
        '1': 'overview',
        '2': 'endpoints',
        '3': 'publish',
        '4': 'deliveries',
        '5': 'dlq',
        '6': 'sandbox',
      };
      if (viewByKey[e.key]) {
        switchView(viewByKey[e.key]);
      } else if (e.key.toLowerCase() === 'r') {
        refreshActiveView();
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    applyEventTemplate('invoice.paid');
    bootstrap();
  });
})();
