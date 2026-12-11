(() => {
  'use strict';

  const DEFAULT_API_KEY = 'sv_admin_demo_key_2026';
  const STORAGE_KEY = 'signvault_api_key';

  const VIEW_META = {
    overview: {
      title: 'Overview & Analytics',
      subtitle: 'Real-time signature pipeline, cryptographic seal integrity, and signer conversion funnel.'
    },
    envelopes: {
      title: 'Envelopes & Workflow',
      subtitle: 'Create, route, inspect, remind, reassign, void, and cryptographically seal multi-signer agreements.'
    },
    templates: {
      title: 'Template Studio',
      subtitle: 'Author versioned zero-eval contract templates with conditional clauses, fields, and live preview.'
    },
    certificates: {
      title: 'Certificate Verifier & Ed25519 Keys',
      subtitle: 'Manage zero-downtime Ed25519 signing keys, inspect JWKS, and verify SV1 completion certificates.'
    },
    security: {
      title: 'Webhooks & Access Security',
      subtitle: 'Configure SSRF-guarded HMAC webhooks, scoped RBAC API tokens, and instant portal JTI revocation.'
    },
    audit: {
      title: 'Legal Audit & Compliance Exports',
      subtitle: 'Verify the tamper-evident SHA-256 hash chain and export forensic evidence bundles.'
    },
    settings: {
      title: 'Integration & Settings',
      subtitle: 'Session diagnostics, public JWKS discovery, SDK/CLI quickstart, and HMAC verification recipes.'
    }
  };

  const state = {
    apiKey: localStorage.getItem(STORAGE_KEY) || DEFAULT_API_KEY,
    currentView: 'overview',
    currentEnvTab: 'list',
    auth: null,
    overview: null,
    templates: [],
    envelopes: [],
    selectedEnvelopeId: null,
    selectedEnvelope: null,
    keys: [],
    webhooks: [],
    deliveries: [],
    tokens: [],
    sse: null,
    sseEvents: []
  };

  // =========================================================================
  // DOM & Utility Helpers
  // =========================================================================
  const $ = (id) => document.getElementById(id);

  function escapeHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function shortHash(h, len = 14) {
    const s = String(h || '');
    if (!s) return '—';
    return s.length > len * 2 ? `${s.slice(0, len)}…${s.slice(-6)}` : s;
  }

  function formatDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  function statusPill(status) {
    const clean = String(status || 'unknown').toLowerCase();
    return `<span class="pill pill-${escapeHtml(clean)}">${escapeHtml(clean.replace(/_/g, ' '))}</span>`;
  }

  function toast(message, type = 'info') {
    const stack = $('toastStack');
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.innerHTML = `<span>${escapeHtml(message)}</span>`;
    stack.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 4200);
  }

  async function copyText(text, label = 'Copied to clipboard') {
    try {
      await navigator.clipboard.writeText(String(text));
      toast(label, 'success');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = String(text);
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      toast(label, 'success');
    }
  }

  function openModal(title, htmlContent) {
    $('modalTitle').textContent = title;
    $('modalBody').innerHTML = htmlContent;
    $('studioModal').classList.add('open');
  }

  function closeModal() {
    $('studioModal').classList.remove('open');
    $('modalBody').innerHTML = '';
  }

  // =========================================================================
  // Authenticated API Client & Blob Helpers
  // =========================================================================
  async function apiFetch(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.auth !== false && state.apiKey) {
      headers.set('Authorization', `Bearer ${state.apiKey}`);
    }
    let body = options.body;
    if (body !== undefined && typeof body !== 'string') {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(body);
    }
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body
    });
    const contentType = res.headers.get('content-type') || '';
    const isJson = contentType.includes('application/json');
    const payload = isJson ? await res.json().catch(() => ({})) : await res.text();
    if (!res.ok) {
      const msg = isJson && payload && payload.error ? payload.error : `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.payload = payload;
      throw err;
    }
    return payload;
  }

  async function openAuthenticatedHtml(path, fallbackFilename) {
    try {
      const html = await apiFetch(path);
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
      const blobUrl = URL.createObjectURL(blob);
      const win = window.open(blobUrl, '_blank', 'noopener');
      if (!win) {
        const a = document.createElement('a');
        a.href = blobUrl;
        a.download = fallbackFilename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        toast('Popup blocked — downloaded HTML file instead.', 'info');
      }
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60000);
    } catch (err) {
      toast(`Failed to open HTML: ${err.message}`, 'error');
    }
  }

  async function downloadAuthenticatedFile(path, filename, mimeType) {
    try {
      const data = await apiFetch(path);
      const content = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
      const blob = new Blob([content], { type: mimeType });
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = blobUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 15000);
      toast(`Downloaded ${filename}`, 'success');
    } catch (err) {
      toast(`Export failed: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // Live SSE Stream
  // =========================================================================
  function setSseStatus(connected, label) {
    const pill = $('sseStatusPill');
    const text = $('sseStatusText');
    pill.classList.toggle('connected', connected);
    pill.classList.toggle('disconnected', !connected);
    text.textContent = label || (connected ? 'Live SSE' : 'Offline');
  }

  function pushSseEvent(eventType, data) {
    const entry = {
      type: eventType,
      time: new Date().toLocaleTimeString(),
      data
    };
    state.sseEvents.unshift(entry);
    if (state.sseEvents.length > 40) state.sseEvents.length = 40;

    const summary = typeof data === 'object' ? JSON.stringify(data) : String(data || '');
    $('sseStripText').textContent = `[${entry.time}] ${eventType} — ${summary}`;
    renderSseLog();
  }

  function renderSseLog() {
    const box = $('sseEventLog');
    if (state.sseEvents.length === 0) {
      box.innerHTML = '<div class="empty-state">Waiting for live events...</div>';
      return;
    }
    box.innerHTML = state.sseEvents
      .map(
        (ev) => `
      <div class="event-item">
        <div class="event-item-top">
          <span class="event-type">${escapeHtml(ev.type)}</span>
          <span class="event-time">${escapeHtml(ev.time)}</span>
        </div>
        <div class="event-payload">${escapeHtml(typeof ev.data === 'object' ? JSON.stringify(ev.data) : String(ev.data || ''))}</div>
      </div>`
      )
      .join('');
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (!state.apiKey) {
      setSseStatus(false, 'No Key');
      return;
    }

    const url = `/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`;
    const es = new EventSource(url);
    state.sse = es;

    const eventNames = [
      'connected',
      'envelope.created',
      'envelope.sent',
      'envelope.bulk_created',
      'envelope.completed',
      'envelope.declined',
      'envelope.voided',
      'envelope.reminded',
      'envelope.expired',
      'signer.viewed',
      'signer.signed',
      'signer.reassigned',
      'signing_key.rotated'
    ];

    es.onopen = () => {
      setSseStatus(true, 'Live SSE');
      $('sseStripText').textContent = 'Connected to SignVault real-time event stream.';
    };

    es.onerror = () => {
      setSseStatus(false, 'Reconnecting');
    };

    const handleIncoming = (type, rawData) => {
      let parsed = rawData;
      try {
        parsed = JSON.parse(rawData);
      } catch {
        // plain string fallback
      }
      pushSseEvent(type, parsed);
      if (type !== 'connected') {
        refreshCurrentView({ silent: true });
      }
    };

    es.onmessage = (evt) => handleIncoming('message', evt.data);
    for (const name of eventNames) {
      es.addEventListener(name, (evt) => handleIncoming(name, evt.data));
    }
  }

  // =========================================================================
  // View Navigation
  // =========================================================================
  function switchView(viewName) {
    if (!VIEW_META[viewName]) return;
    state.currentView = viewName;

    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });

    $('viewTitle').textContent = VIEW_META[viewName].title;
    $('viewSubtitle').textContent = VIEW_META[viewName].subtitle;

    refreshCurrentView();
  }

  function switchEnvelopeTab(tab) {
    state.currentEnvTab = tab;
    document.querySelectorAll('[data-env-tab]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.envTab === tab);
    });
    $('envSubList').style.display = tab === 'list' ? 'grid' : 'none';
    $('envSubNew').style.display = tab === 'new' ? 'block' : 'none';
    $('envSubBulk').style.display = tab === 'bulk' ? 'block' : 'none';
  }

  async function refreshCurrentView({ silent = false } = {}) {
    try {
      if (state.currentView === 'overview') {
        await loadOverview();
      } else if (state.currentView === 'envelopes') {
        await Promise.all([loadTemplates(), loadEnvelopes()]);
        if (state.selectedEnvelopeId) {
          await inspectEnvelope(state.selectedEnvelopeId, { silent: true });
        }
      } else if (state.currentView === 'templates') {
        await loadTemplates();
      } else if (state.currentView === 'certificates') {
        await Promise.all([loadKeys(), loadCompletedEnvelopesForCert()]);
      } else if (state.currentView === 'security') {
        await loadSecurityView();
      } else if (state.currentView === 'audit') {
        await loadAuditView();
      } else if (state.currentView === 'settings') {
        await loadSettingsView();
      }
    } catch (err) {
      if (!silent) toast(err.message, 'error');
    }
  }

  // =========================================================================
  // VIEW 1: OVERVIEW & ANALYTICS
  // =========================================================================
  async function loadOverview() {
    const data = await apiFetch('/api/overview');
    state.overview = data;
    state.auth = data.auth;

    const a = data.analytics;
    const audit = data.auditStatus;

    $('sidebarAuthRole').textContent = data.auth ? `${data.auth.role}` : '—';
    $('navEnvelopeCount').textContent = a.counts.total;
    $('navTemplateCount').textContent = a.templateCount;

    $('kpiTotalEnvelopes').textContent = a.counts.total;
    $('kpiEnvelopeBreakdown').textContent = `Draft: ${a.counts.draft} · Active: ${a.counts.sent + a.counts.in_progress} · Closed: ${a.counts.declined + a.counts.voided + a.counts.expired}`;
    $('kpiCompleted').textContent = a.counts.completed;
    $('kpiCompletionRate').textContent = `${a.completionRatePct}%`;
    $('kpiAvgTime').textContent = `${a.avgTimeToSignHours}h`;
    $('kpiActiveKeys').textContent = a.activeSigningKeys;
    $('kpiTotalKeysSub').textContent = `Total in keyring: ${a.totalSigningKeys}`;

    const auditEl = $('kpiAuditStatus');
    auditEl.textContent = audit.valid ? 'VERIFIED' : 'TAMPERED';
    auditEl.classList.toggle('emerald', Boolean(audit.valid));
    auditEl.classList.toggle('rose', !audit.valid);
    $('kpiAuditCountSub').textContent = `${audit.checked} entries checked`;

    // Signer Funnel
    const f = a.signerFunnel;
    $('funnelContainer').innerHTML = `
      <div class="funnel-row">
        <div class="funnel-meta">
          <span><strong>Total Required Signers</strong></span>
          <span class="mono">${f.totalSigners} (100%)</span>
        </div>
        <div class="funnel-track"><div class="funnel-fill total" style="width:${f.totalSigners > 0 ? 100 : 0}%"></div></div>
      </div>
      <div class="funnel-row">
        <div class="funnel-meta">
          <span><strong>Viewed Contract Portal</strong></span>
          <span class="mono">${f.viewedSigners} (${f.viewRatePct}%)</span>
        </div>
        <div class="funnel-track"><div class="funnel-fill viewed" style="width:${f.viewRatePct}%"></div></div>
      </div>
      <div class="funnel-row">
        <div class="funnel-meta">
          <span><strong>Completed Signature</strong></span>
          <span class="mono">${f.signedSigners} (${f.signRatePct}%)</span>
        </div>
        <div class="funnel-track"><div class="funnel-fill signed" style="width:${f.signRatePct}%"></div></div>
      </div>
    `;

    // Recent Envelopes
    const tbody = $('recentEnvelopesBody');
    const recent = data.recentEnvelopes || [];
    if (recent.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No envelopes created yet.</td></tr>';
      return;
    }
    tbody.innerHTML = recent
      .map((env) => {
        const req = (env.signers || []).filter((s) => s.recipientType !== 'cc');
        const done = req.filter((s) => s.status === 'signed').length;
        return `
          <tr>
            <td>
              <div style="font-weight:600;">${escapeHtml(env.title)}</div>
              <div class="mono" style="font-size:11px; color:var(--text-muted);">${escapeHtml(env.id)}</div>
            </td>
            <td>${statusPill(env.status)}</td>
            <td>${statusPill(env.routingMode)}</td>
            <td class="mono">${done}/${req.length}</td>
            <td><button class="btn btn-xs" data-action="jump-inspect" data-id="${escapeHtml(env.id)}" type="button">Inspect</button></td>
          </tr>
        `;
      })
      .join('');
  }

  async function runMaintenanceSweep() {
    try {
      const sim = $('sweepSimulatedNow').value.trim();
      const body = sim ? { simulatedNow: sim } : {};
      const res = await apiFetch('/api/maintenance/sweep', { method: 'POST', body });
      const box = $('sweepResultBox');
      box.style.display = 'block';
      box.textContent = JSON.stringify(res, null, 2);
      toast(`Sweep complete: ${res.expiredIds.length} expired, ${res.remindedIds.length} reminded`, 'success');
      await loadOverview();
    } catch (err) {
      toast(`Sweep failed: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // VIEW 2: ENVELOPES & WORKFLOW
  // =========================================================================
  async function loadEnvelopes() {
    const q = $('envSearchInput').value.trim();
    const status = $('envStatusFilter').value;
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    if (status) params.set('status', status);
    const qs = params.toString() ? `?${params.toString()}` : '';
    const data = await apiFetch(`/api/envelopes${qs}`);
    state.envelopes = data.envelopes || [];
    $('navEnvelopeCount').textContent = state.envelopes.length;

    const tbody = $('envelopesTableBody');
    if (state.envelopes.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No envelopes match this filter.</td></tr>';
      return;
    }

    tbody.innerHTML = state.envelopes
      .map((env) => {
        const req = (env.signers || []).filter((s) => s.recipientType !== 'cc');
        const signed = req.filter((s) => s.status === 'signed').length;
        const selected = env.id === state.selectedEnvelopeId ? 'selected-row' : '';
        return `
          <tr class="${selected}" data-action="select-envelope" data-id="${escapeHtml(env.id)}" style="cursor:pointer;">
            <td>
              <div style="font-weight:600;">${escapeHtml(env.title)}</div>
              <div class="mono" style="font-size:11px; color:var(--text-muted);">${escapeHtml(env.id)}</div>
            </td>
            <td>${statusPill(env.status)}</td>
            <td>${statusPill(env.routingMode)}</td>
            <td class="mono">${signed}/${req.length} signed</td>
            <td style="font-size:12px; color:var(--text-secondary);">${escapeHtml(formatDate(env.updatedAt))}</td>
          </tr>
        `;
      })
      .join('');
  }

  async function inspectEnvelope(envId, { silent = false } = {}) {
    try {
      const data = await apiFetch(`/api/envelopes/${encodeURIComponent(envId)}`);
      state.selectedEnvelopeId = envId;
      state.selectedEnvelope = data.envelope;
      renderEnvelopeInspector(data.envelope);
      document.querySelectorAll('#envelopesTableBody tr').forEach((tr) => {
        tr.classList.toggle('selected-row', tr.dataset.id === envId);
      });
    } catch (err) {
      if (!silent) toast(`Could not inspect envelope: ${err.message}`, 'error');
    }
  }

  function renderEnvelopeInspector(env) {
    const box = $('envelopeInspector');
    if (!env) {
      box.innerHTML = '<div class="empty-state">Select an envelope to inspect.</div>';
      return;
    }

    const canSend = env.status === 'draft';
    const canRemind = env.status === 'sent' || env.status === 'in_progress';
    const canVoid = env.status !== 'completed' && env.status !== 'voided';
    const isCompleted = env.status === 'completed';
    const isClosed = ['voided', 'expired', 'declined'].includes(env.status);

    const signersHtml = (env.signers || [])
      .map((s) => {
        const canReassign = !isCompleted && !isClosed && s.status !== 'signed';
        const canPortal = !isClosed;
        return `
          <tr>
            <td>
              <div style="font-weight:600;">${escapeHtml(s.name)}</div>
              <div class="mono" style="font-size:11px; color:var(--text-secondary);">${escapeHtml(s.email)}</div>
              <div style="font-size:11px; color:var(--text-muted); margin-top:2px;">
                Role: <span class="mono">${escapeHtml(s.role)}</span> · Order #${escapeHtml(s.routingOrder)} · ${escapeHtml(s.recipientType)}
                ${s.accessCodeRequired ? ' · <span style="color:var(--amber);">PIN 2FA</span>' : ''}
              </div>
            </td>
            <td>${statusPill(s.status)}</td>
            <td>
              <div class="row-actions">
                ${canPortal ? `<button class="btn btn-xs btn-primary" data-action="issue-portal-link" data-env-id="${escapeHtml(env.id)}" data-signer-id="${escapeHtml(s.id)}" type="button">Portal Link</button>` : ''}
                ${canReassign ? `<button class="btn btn-xs" data-action="open-reassign" data-env-id="${escapeHtml(env.id)}" data-signer-id="${escapeHtml(s.id)}" data-signer-name="${escapeHtml(s.name)}" type="button">Reassign</button>` : ''}
              </div>
            </td>
          </tr>
        `;
      })
      .join('');

    box.innerHTML = `
      <div style="display:flex; flex-direction:column; gap:14px;">
        <div style="display:flex; align-items:flex-start; justify-content:space-between; gap:10px;">
          <div>
            <h3 class="card-title">${escapeHtml(env.title)}</h3>
            <div class="mono" style="font-size:11px; color:var(--text-muted); margin-top:2px;">${escapeHtml(env.id)}</div>
          </div>
          <div>${statusPill(env.status)}</div>
        </div>

        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-label">Routing / Template</div>
            <div class="kv-val">${escapeHtml(env.routingMode)} ${env.templateId ? `· ${escapeHtml(env.templateId)} (v${escapeHtml(env.templateVersion)})` : '· Custom'}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Expires At</div>
            <div class="kv-val">${escapeHtml(formatDate(env.expiresAt))}</div>
          </div>
          <div class="kv-item" style="grid-column:1/-1;">
            <div class="kv-label">Document SHA-256</div>
            <div class="kv-val mono" style="font-size:11px; color:var(--cyan);">${escapeHtml(env.documentSha256)}</div>
          </div>
          ${env.executedContentSha256 ? `
          <div class="kv-item" style="grid-column:1/-1;">
            <div class="kv-label">Executed Content SHA-256</div>
            <div class="kv-val mono" style="font-size:11px; color:var(--emerald);">${escapeHtml(env.executedContentSha256)}</div>
          </div>` : ''}
          ${env.internalNotes ? `
          <div class="kv-item" style="grid-column:1/-1;">
            <div class="kv-label">Internal Notes (Zero-Leakage Admin Only)</div>
            <div class="kv-val">${escapeHtml(env.internalNotes)}</div>
          </div>` : ''}
          ${env.declineReason ? `
          <div class="kv-item" style="grid-column:1/-1; border-color:var(--rose-border);">
            <div class="kv-label" style="color:var(--rose);">Decline Reason</div>
            <div class="kv-val">${escapeHtml(env.declineReason)}</div>
          </div>` : ''}
          ${env.voidReason ? `
          <div class="kv-item" style="grid-column:1/-1; border-color:var(--rose-border);">
            <div class="kv-label" style="color:var(--rose);">Void Reason</div>
            <div class="kv-val">${escapeHtml(env.voidReason)}</div>
          </div>` : ''}
        </div>

        <div class="row-actions">
          ${canSend ? `<button class="btn btn-emerald btn-sm" data-action="send-envelope" data-id="${escapeHtml(env.id)}" type="button">Send Draft</button>` : ''}
          ${canRemind ? `<button class="btn btn-amber btn-sm" data-action="remind-envelope" data-id="${escapeHtml(env.id)}" type="button">Send Reminder</button>` : ''}
          ${isCompleted ? `<button class="btn btn-emerald btn-sm" data-action="inspect-cert" data-id="${escapeHtml(env.id)}" type="button">Verify &amp; Inspect Ed25519 Cert</button>` : ''}
          <button class="btn btn-primary btn-sm" data-action="open-executed-html" data-id="${escapeHtml(env.id)}" type="button">Open A4 Executed Contract</button>
          ${canVoid ? `<button class="btn btn-danger btn-sm" data-action="open-void" data-id="${escapeHtml(env.id)}" type="button">Void Envelope</button>` : ''}
        </div>

        <div class="divider"></div>
        <h4 style="font-size:13px;">Signers &amp; Routing Participants</h4>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Recipient</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>${signersHtml}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderPortalLinksHtml(links) {
    if (!Array.isArray(links) || links.length === 0) return '';
    return links
      .map((l) => {
        const fullUrl = `${window.location.origin}${l.portalPath}`;
        return `
          <div class="secret-reveal-box" style="margin-top:8px;">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
              <strong>${escapeHtml(l.name || l.email)} (${escapeHtml(l.role || l.signerId)})</strong>
              <span class="mono" style="font-size:11px; color:var(--text-secondary);">JTI: ${escapeHtml(l.jti)}</span>
            </div>
            <div class="secret-value">${escapeHtml(fullUrl)}</div>
            <div class="row-actions">
              <a class="btn btn-emerald btn-xs" href="${escapeHtml(l.portalPath)}" target="_blank" rel="noopener">Open Signer Portal</a>
              <button class="btn btn-xs" data-action="copy-text" data-copy="${escapeHtml(fullUrl)}" type="button">Copy Portal URL</button>
              <button class="btn btn-xs" data-action="copy-text" data-copy="${escapeHtml(l.jti)}" type="button">Copy JTI</button>
            </div>
          </div>
        `;
      })
      .join('');
  }

  async function handleSendEnvelope(envId) {
    try {
      const res = await apiFetch(`/api/envelopes/${encodeURIComponent(envId)}/send`, { method: 'POST', body: {} });
      toast('Envelope dispatched & initial portal links issued!', 'success');
      await loadEnvelopes();
      await inspectEnvelope(envId);
      if (res.portalLinks && res.portalLinks.length > 0) {
        openModal('Envelope Sent — Issued Portal Links', renderPortalLinksHtml(res.portalLinks));
      }
    } catch (err) {
      toast(`Send failed: ${err.message}`, 'error');
    }
  }

  async function handleRemindEnvelope(envId) {
    try {
      const res = await apiFetch(`/api/envelopes/${encodeURIComponent(envId)}/remind`, { method: 'POST', body: {} });
      toast(`Reminder recorded for ${res.reminded.length} active signer(s)`, 'success');
      await inspectEnvelope(envId);
    } catch (err) {
      toast(`Reminder failed: ${err.message}`, 'error');
    }
  }

  function openVoidModal(envId) {
    openModal(
      'Void Envelope',
      `
      <form id="modalVoidForm" style="display:flex; flex-direction:column; gap:12px;">
        <p style="font-size:13px; color:var(--text-secondary);">Voiding immediately revokes all active signer portal JTIs and prevents further signing.</p>
        <div class="form-field">
          <label class="form-label" for="modalVoidReason">Void Reason</label>
          <input id="modalVoidReason" class="input" type="text" required value="Superseded by revised commercial terms">
        </div>
        <div style="display:flex; justify-content:flex-end; gap:8px;">
          <button class="btn btn-sm" type="button" data-action="close-modal">Cancel</button>
          <button class="btn btn-danger btn-sm" type="submit">Confirm Void</button>
        </div>
      </form>`
    );
    $('modalVoidForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const reason = $('modalVoidReason').value.trim();
        await apiFetch(`/api/envelopes/${encodeURIComponent(envId)}/void`, {
          method: 'POST',
          body: { reason }
        });
        closeModal();
        toast('Envelope voided & all portal links revoked', 'success');
        await loadEnvelopes();
        await inspectEnvelope(envId);
      } catch (err) {
        toast(`Void failed: ${err.message}`, 'error');
      }
    });
  }

  async function handleIssuePortalLink(envId, signerId) {
    try {
      const issued = await apiFetch(
        `/api/envelopes/${encodeURIComponent(envId)}/signers/${encodeURIComponent(signerId)}/portal-link`,
        { method: 'POST', body: {} }
      );
      openModal(
        'Zero-Leakage Signer Portal Link Issued',
        `
        <p style="font-size:12px; color:var(--text-secondary);">Previous portal token for this signer (if any) was automatically superseded &amp; revoked.</p>
        ${renderPortalLinksHtml([issued])}
        <div class="kv-grid" style="margin-top:8px;">
          <div class="kv-item"><div class="kv-label">Email</div><div class="kv-val mono">${escapeHtml(issued.email)}</div></div>
          <div class="kv-item"><div class="kv-label">Expires At</div><div class="kv-val">${escapeHtml(formatDate(issued.expiresAt))}</div></div>
        </div>`
      );
      await inspectEnvelope(envId, { silent: true });
    } catch (err) {
      toast(`Failed to issue portal link: ${err.message}`, 'error');
    }
  }

  function openReassignModal(envId, signerId, currentName) {
    openModal(
      `Reassign Signer (${currentName})`,
      `
      <form id="modalReassignForm" style="display:flex; flex-direction:column; gap:12px;">
        <p style="font-size:12px; color:var(--text-secondary);">Reassigning revokes the previous signer's portal JTI and issues a fresh link if this role's turn is active.</p>
        <div class="form-field">
          <label class="form-label" for="reassignName">New Signer Full Name</label>
          <input id="reassignName" class="input" type="text" required placeholder="e.g., Jordan Vance">
        </div>
        <div class="form-field">
          <label class="form-label" for="reassignEmail">New Signer Email</label>
          <input id="reassignEmail" class="input" type="email" required placeholder="jordan@company.com">
        </div>
        <div style="display:flex; justify-content:flex-end; gap:8px;">
          <button class="btn btn-sm" type="button" data-action="close-modal">Cancel</button>
          <button class="btn btn-primary btn-sm" type="submit">Reassign Signer</button>
        </div>
      </form>`
    );
    $('modalReassignForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const name = $('reassignName').value.trim();
        const email = $('reassignEmail').value.trim();
        const res = await apiFetch(
          `/api/envelopes/${encodeURIComponent(envId)}/signers/${encodeURIComponent(signerId)}/reassign`,
          { method: 'POST', body: { name, email } }
        );
        toast('Signer reassigned successfully', 'success');
        await loadEnvelopes();
        await inspectEnvelope(envId);
        if (res.portalLink) {
          openModal('Signer Reassigned — New Active Portal Link', renderPortalLinksHtml([res.portalLink]));
        } else {
          closeModal();
        }
      } catch (err) {
        toast(`Reassign failed: ${err.message}`, 'error');
      }
    });
  }

  async function handleInspectCertificate(envId) {
    try {
      const [certData, verifyRes] = await Promise.all([
        apiFetch(`/api/envelopes/${encodeURIComponent(envId)}/certificate`),
        apiFetch(`/api/envelopes/${encodeURIComponent(envId)}/verify`, { method: 'POST', body: {} })
      ]);
      const certJson = JSON.stringify(certData.certificate, null, 2);
      openModal(
        'Ed25519 Completion Certificate & Cryptographic Proof',
        `
        <div class="banner ${verifyRes.valid ? 'banner-emerald' : 'banner-rose'}">
          <div>
            <strong>${verifyRes.valid ? 'CRYPTOGRAPHIC SEAL VERIFIED (Ed25519)' : 'VERIFICATION FAILED'}</strong>
            <div class="mono" style="font-size:11px; margin-top:4px;">
              Cert ID: ${escapeHtml(verifyRes.certificateId || '—')} · Key: ${escapeHtml(verifyRes.keyId || '—')} (${escapeHtml(verifyRes.keyStatus || '—')})
            </div>
          </div>
          <button class="btn btn-xs" data-action="copy-text" data-copy="${escapeHtml(certJson)}" type="button">Copy Cert JSON</button>
        </div>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Document SHA-256</div><div class="kv-val mono" style="font-size:11px;">${escapeHtml(verifyRes.documentSha256 || '—')}</div></div>
          <div class="kv-item"><div class="kv-label">Executed SHA-256</div><div class="kv-val mono" style="font-size:11px;">${escapeHtml(verifyRes.executedContentSha256 || '—')}</div></div>
          <div class="kv-item"><div class="kv-label">Key Fingerprint</div><div class="kv-val mono">${escapeHtml(verifyRes.fingerprint || '—')}</div></div>
          <div class="kv-item"><div class="kv-label">Sealed At</div><div class="kv-val">${escapeHtml(formatDate(verifyRes.signedAt))}</div></div>
        </div>
        <pre class="code-block" style="max-height:320px;">${escapeHtml(certJson)}</pre>`
      );
    } catch (err) {
      toast(`Certificate check failed: ${err.message}`, 'error');
    }
  }

  // Dynamic Signers Builder (New Envelope Form)
  function addSignerBuilderRow(preset = {}) {
    const list = $('newEnvSignersList');
    const idx = list.children.length + 1;
    const row = document.createElement('div');
    row.className = 'signer-builder-row';
    row.innerHTML = `
      <input class="input s-name" type="text" placeholder="Full Name" value="${escapeHtml(preset.name || '')}" required>
      <input class="input s-email" type="email" placeholder="email@domain.com" value="${escapeHtml(preset.email || '')}" required>
      <input class="input s-role mono" type="text" placeholder="role" value="${escapeHtml(preset.role || `signer_${idx}`)}">
      <input class="input s-order mono" type="number" min="1" title="Routing Order" value="${escapeHtml(preset.routingOrder || idx)}">
      <select class="select s-type">
        <option value="signer" ${preset.recipientType === 'signer' || !preset.recipientType ? 'selected' : ''}>Signer</option>
        <option value="approver" ${preset.recipientType === 'approver' ? 'selected' : ''}>Approver</option>
        <option value="cc" ${preset.recipientType === 'cc' ? 'selected' : ''}>CC Only</option>
      </select>
      <input class="input s-pin mono" type="text" placeholder="PIN (opt)" value="${escapeHtml(preset.accessCode || '')}">
      <button class="btn btn-danger btn-xs" data-action="remove-signer-row" type="button" title="Remove">×</button>
    `;
    list.appendChild(row);
  }

  function applyTemplateToNewEnvelope(tplId) {
    const tpl = state.templates.find((t) => t.id === tplId);
    const bodyWrap = $('newEnvBodyWrap');
    const varsChips = $('newEnvDetectedVars');
    const signersList = $('newEnvSignersList');

    if (!tpl) {
      bodyWrap.style.display = 'flex';
      varsChips.innerHTML = '';
      if (signersList.children.length === 0) addSignerBuilderRow();
      return;
    }

    bodyWrap.style.display = 'none';
    if (!$('newEnvTitle').value.trim()) {
      $('newEnvTitle').value = `${tpl.name} — ${new Date().toISOString().slice(0, 10)}`;
    }
    $('newEnvRoutingMode').value = tpl.routingMode || 'sequential';
    $('newEnvExpiryDays').value = tpl.defaultExpiryDays || 14;

    const detected = tpl.detectedVariables || [];
    varsChips.innerHTML = detected.map((v) => `<span class="var-chip">${escapeHtml(v)}</span>`).join('');

    const starterVars = {};
    for (const v of detected) {
      starterVars[v] = v.includes('date') ? new Date().toISOString().slice(0, 10) : '';
    }
    $('newEnvVariablesJson').value = JSON.stringify(starterVars, null, 2);

    signersList.innerHTML = '';
    for (const roleDef of tpl.signerRoles || []) {
      addSignerBuilderRow({
        role: roleDef.role,
        routingOrder: roleDef.routingOrder,
        recipientType: roleDef.recipientType
      });
    }
  }

  async function handleCreateEnvelopeSubmit(e) {
    e.preventDefault();
    try {
      const templateId = $('newEnvTemplateId').value || undefined;
      const bodyText = $('newEnvBody').value.trim();
      let variables = {};
      const rawVars = $('newEnvVariablesJson').value.trim();
      if (rawVars) {
        try {
          variables = JSON.parse(rawVars);
        } catch {
          throw new Error('Variables JSON is invalid');
        }
      }

      const signers = [...$('newEnvSignersList').querySelectorAll('.signer-builder-row')].map((row) => {
        const pin = row.querySelector('.s-pin').value.trim();
        return {
          name: row.querySelector('.s-name').value.trim(),
          email: row.querySelector('.s-email').value.trim(),
          role: row.querySelector('.s-role').value.trim(),
          routingOrder: Number(row.querySelector('.s-order').value) || 1,
          recipientType: row.querySelector('.s-type').value,
          ...(pin ? { accessCode: pin } : {})
        };
      });

      const payload = {
        templateId,
        title: $('newEnvTitle').value.trim(),
        subject: $('newEnvSubject').value.trim() || undefined,
        message: $('newEnvMessage').value.trim() || undefined,
        routingMode: $('newEnvRoutingMode').value,
        expiryDays: Number($('newEnvExpiryDays').value) || 14,
        internalNotes: $('newEnvInternalNotes').value.trim(),
        autoSend: $('newEnvAutoSend').checked,
        variables,
        signers
      };
      if (!templateId) {
        payload.body = bodyText;
      }

      const created = await apiFetch('/api/envelopes', { method: 'POST', body: payload });
      toast(`Envelope ${created.envelope.id} created!`, 'success');

      const resBox = $('newEnvResultBox');
      resBox.style.display = 'block';
      resBox.innerHTML = `
        <div class="banner banner-emerald">
          <div>
            <strong>Created: ${escapeHtml(created.envelope.title)}</strong>
            <div class="mono" style="font-size:11px; margin-top:3px;">ID: ${escapeHtml(created.envelope.id)} · Status: ${escapeHtml(created.envelope.status)}</div>
          </div>
          <button class="btn btn-xs" data-action="jump-inspect" data-id="${escapeHtml(created.envelope.id)}" type="button">Inspect Envelope</button>
        </div>
        ${renderPortalLinksHtml(created.portalLinks)}
      `;
      await loadEnvelopes();
    } catch (err) {
      toast(`Create envelope failed: ${err.message}`, 'error');
    }
  }

  function loadBulkSampleJson() {
    const tplId = $('bulkTemplateId').value;
    const tpl = state.templates.find((t) => t.id === tplId);
    const vars = {};
    for (const v of tpl?.detectedVariables || ['effective_date', 'counterparty_name']) {
      vars[v] = v.includes('date') ? new Date().toISOString().slice(0, 10) : `Sample ${v}`;
    }
    const roles = tpl?.signerRoles?.length
      ? tpl.signerRoles
      : [{ role: 'signer_1', routingOrder: 1, recipientType: 'signer' }];

    const sample = [1, 2].map((num) => ({
      title: `${tpl ? tpl.name : 'Agreement'} — Batch Client #${num}`,
      variables: { ...vars, counterparty_name: `Client ${num} LLC` },
      signers: roles.map((r, i) => ({
        name: `Recipient ${num}-${i + 1}`,
        email: `recipient${num}_${i + 1}@example.com`,
        role: r.role,
        routingOrder: r.routingOrder,
        recipientType: r.recipientType
      }))
    }));
    $('bulkRecipientsJson').value = JSON.stringify(sample, null, 2);
  }

  async function handleBulkSendSubmit(e) {
    e.preventDefault();
    try {
      const templateId = $('bulkTemplateId').value;
      const expiryDaysRaw = $('bulkExpiryDays').value.trim();
      const autoSend = $('bulkAutoSend').checked;
      let recipientsList;
      try {
        recipientsList = JSON.parse($('bulkRecipientsJson').value);
      } catch {
        throw new Error('recipientsList must be valid JSON array');
      }
      const res = await apiFetch('/api/envelopes/bulk', {
        method: 'POST',
        body: {
          templateId,
          recipientsList,
          autoSend,
          expiryDays: expiryDaysRaw ? Number(expiryDaysRaw) : null
        }
      });
      toast(`Bulk batch ${res.bulkBatchId} created (${res.count} envelopes)!`, 'success');
      const box = $('bulkResultBox');
      box.style.display = 'block';
      box.innerHTML = `
        <div class="banner banner-emerald" style="margin-bottom:10px;">
          <strong>Batch ${escapeHtml(res.bulkBatchId)} Dispatched — ${escapeHtml(res.count)} Envelopes</strong>
        </div>
        <pre class="code-block" style="max-height:260px;">${escapeHtml(JSON.stringify(res, null, 2))}</pre>
      `;
      await loadEnvelopes();
    } catch (err) {
      toast(`Bulk send failed: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // VIEW 3: TEMPLATE STUDIO
  // =========================================================================
  async function loadTemplates() {
    const data = await apiFetch('/api/templates');
    state.templates = data.templates || [];
    $('navTemplateCount').textContent = state.templates.length;

    // Populate envelope & bulk dropdowns
    const envSelect = $('newEnvTemplateId');
    const prevEnvVal = envSelect.value;
    envSelect.innerHTML =
      '<option value="">— Custom Contract Body —</option>' +
      state.templates
        .map((t) => `<option value="${escapeHtml(t.id)}">${escapeHtml(t.name)} (v${escapeHtml(t.version)} · ${escapeHtml(t.routingMode)})</option>`)
        .join('');
    if (prevEnvVal) envSelect.value = prevEnvVal;

    const bulkSelect = $('bulkTemplateId');
    const prevBulkVal = bulkSelect.value;
    bulkSelect.innerHTML = state.templates
      .map((t) => `<option value="${escapeHtml(t.id)}">${escapeHtml(t.name)} (v${escapeHtml(t.version)})</option>`)
      .join('');
    if (prevBulkVal) bulkSelect.value = prevBulkVal;

    // Render Template Studio cards
    const container = $('templatesListContainer');
    if (state.templates.length === 0) {
      container.innerHTML = '<div class="empty-state">No templates found. Create one on the right.</div>';
      return;
    }

    container.innerHTML = state.templates
      .map((tpl) => {
        const varsHtml = (tpl.detectedVariables || [])
          .map((v) => `<span class="var-chip">${escapeHtml(v)}</span>`)
          .join('');
        return `
          <div class="kv-item" style="display:flex; flex-direction:column; gap:8px; padding:14px;">
            <div style="display:flex; align-items:flex-start; justify-content:space-between; gap:10px;">
              <div>
                <div style="font-weight:700; font-size:14px;">${escapeHtml(tpl.name)}</div>
                <div class="mono" style="font-size:11px; color:var(--text-muted);">${escapeHtml(tpl.id)}</div>
              </div>
              <div style="display:flex; gap:6px; flex-wrap:wrap;">
                <span class="pill pill-cyan">v${escapeHtml(tpl.version)}</span>
                ${statusPill(tpl.routingMode)}
                <span class="pill">${escapeHtml(tpl.category)}</span>
              </div>
            </div>
            ${tpl.description ? `<p style="font-size:12px; color:var(--text-secondary);">${escapeHtml(tpl.description)}</p>` : ''}
            <div class="chip-wrap">${varsHtml || '<span class="form-hint">No variables detected</span>'}</div>
            <div class="row-actions" style="margin-top:4px;">
              <button class="btn btn-xs btn-primary" data-action="edit-template" data-id="${escapeHtml(tpl.id)}" type="button">Edit &amp; Preview</button>
              <button class="btn btn-xs" data-action="use-template" data-id="${escapeHtml(tpl.id)}" type="button">Use in New Envelope</button>
            </div>
          </div>
        `;
      })
      .join('');
  }

  function resetTemplateForm() {
    $('tplEditId').value = '';
    $('tplFormHeading').textContent = 'Create New Template';
    $('tplSubmitBtn').textContent = 'Save New Template';
    $('tplName').value = '';
    $('tplCategory').value = 'legal';
    $('tplRoutingMode').value = 'sequential';
    $('tplDefaultExpiryDays').value = '14';
    $('tplDescription').value = '';
    $('tplBody').value = '';
    $('tplSignerRolesJson').value = JSON.stringify(
      [{ role: 'signer_1', label: 'Primary Signer', routingOrder: 1, recipientType: 'signer' }],
      null,
      2
    );
    $('tplFieldsJson').value = JSON.stringify(
      [
        { key: 'signer_title', label: 'Title', type: 'title', role: 'signer_1', required: true },
        { key: 'signer_sig', label: 'Signature', type: 'signature', role: 'signer_1', required: true }
      ],
      null,
      2
    );
    $('tplChangeNote').value = '';
    $('tplPreviewVarsJson').value = '{}';
    $('tplPreviewPaper').style.display = 'none';
    $('tplPreviewWarnings').style.display = 'none';
  }

  async function loadTemplateIntoEditor(tplId) {
    try {
      const data = await apiFetch(`/api/templates/${encodeURIComponent(tplId)}`);
      const tpl = data.template;
      $('tplEditId').value = tpl.id;
      $('tplFormHeading').textContent = `Edit Template — ${tpl.id} (v${tpl.version})`;
      $('tplSubmitBtn').textContent = 'Update Template (Auto-Versions on Body/Field Change)';
      $('tplName').value = tpl.name || '';
      $('tplCategory').value = tpl.category || 'legal';
      $('tplRoutingMode').value = tpl.routingMode || 'sequential';
      $('tplDefaultExpiryDays').value = tpl.defaultExpiryDays || 14;
      $('tplDescription').value = tpl.description || '';
      $('tplBody').value = tpl.body || '';
      $('tplSignerRolesJson').value = JSON.stringify(tpl.signerRoles || [], null, 2);
      $('tplFieldsJson').value = JSON.stringify(tpl.fields || [], null, 2);
      $('tplChangeNote').value = '';

      const sampleVars = {};
      for (const v of tpl.detectedVariables || []) {
        sampleVars[v] = v.includes('date') ? new Date().toISOString().slice(0, 10) : `Sample ${v}`;
      }
      $('tplPreviewVarsJson').value = JSON.stringify(sampleVars, null, 2);
      $('tplPreviewPaper').style.display = 'none';
      $('tplPreviewWarnings').style.display = 'none';
      toast(`Loaded ${tpl.name} into editor`, 'info');
    } catch (err) {
      toast(`Failed to load template: ${err.message}`, 'error');
    }
  }

  async function handleTemplateFormSubmit(e) {
    e.preventDefault();
    try {
      const editId = $('tplEditId').value.trim();
      let signerRoles;
      let fields;
      try {
        signerRoles = JSON.parse($('tplSignerRolesJson').value);
      } catch {
        throw new Error('Signer Roles must be valid JSON array');
      }
      try {
        fields = JSON.parse($('tplFieldsJson').value);
      } catch {
        throw new Error('Fields must be valid JSON array');
      }

      const payload = {
        name: $('tplName').value.trim(),
        category: $('tplCategory').value.trim() || 'general',
        routingMode: $('tplRoutingMode').value,
        defaultExpiryDays: Number($('tplDefaultExpiryDays').value) || 14,
        description: $('tplDescription').value.trim(),
        body: $('tplBody').value,
        signerRoles,
        fields,
        changeNote: $('tplChangeNote').value.trim() || undefined
      };

      if (editId) {
        const res = await apiFetch(`/api/templates/${encodeURIComponent(editId)}`, {
          method: 'PUT',
          body: payload
        });
        toast(`Template updated (${res.bumped ? `bumped to v${res.template.version}` : 'metadata saved'})`, 'success');
        await loadTemplates();
        await loadTemplateIntoEditor(editId);
      } else {
        const res = await apiFetch('/api/templates', { method: 'POST', body: payload });
        toast(`Template ${res.template.id} created!`, 'success');
        await loadTemplates();
        await loadTemplateIntoEditor(res.template.id);
      }
    } catch (err) {
      toast(`Save template failed: ${err.message}`, 'error');
    }
  }

  async function handleTemplatePreview() {
    const editId = $('tplEditId').value.trim();
    if (!editId) {
      toast('Select or save a template first to call /api/templates/:id/preview', 'info');
      return;
    }
    try {
      let variables = {};
      const raw = $('tplPreviewVarsJson').value.trim();
      if (raw) {
        try {
          variables = JSON.parse(raw);
        } catch {
          throw new Error('Preview variables must be valid JSON');
        }
      }
      const res = await apiFetch(`/api/templates/${encodeURIComponent(editId)}/preview`, {
        method: 'POST',
        body: { variables }
      });

      const warnBox = $('tplPreviewWarnings');
      if (res.missingVariables && res.missingVariables.length > 0) {
        warnBox.style.display = 'block';
        warnBox.innerHTML = `<div class="banner banner-amber"><span><strong>Missing Variables:</strong> ${res.missingVariables.map(escapeHtml).join(', ')}</span></div>`;
      } else {
        warnBox.style.display = 'block';
        warnBox.innerHTML = `<div class="banner banner-emerald"><span>All ${res.usedVariables.length} template variables resolved cleanly (v${escapeHtml(res.version)}).</span></div>`;
      }

      const paper = $('tplPreviewPaper');
      paper.style.display = 'block';
      // Server renderContractSafeHtml guarantees escaped safe HTML
      paper.innerHTML = res.renderedHtml;
    } catch (err) {
      toast(`Preview failed: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // VIEW 4: CERTIFICATE VERIFIER & ED25519 KEYS
  // =========================================================================
  async function loadKeys() {
    const data = await apiFetch('/api/keys');
    state.keys = data.keys || [];
    const tbody = $('keysTableBody');
    if (state.keys.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No signing keys found.</td></tr>';
      return;
    }
    tbody.innerHTML = state.keys
      .map(
        (k) => `
        <tr>
          <td class="mono" style="font-weight:600;">${escapeHtml(k.keyId)}</td>
          <td>${statusPill(k.status)}</td>
          <td class="mono">${escapeHtml(k.alg)}</td>
          <td class="mono" style="color:var(--cyan);">${escapeHtml(k.fingerprint)}</td>
          <td style="font-size:12px;">${escapeHtml(formatDate(k.createdAt))}</td>
          <td style="font-size:12px;">${escapeHtml(formatDate(k.retiredAt))}</td>
        </tr>`
      )
      .join('');
  }

  async function loadCompletedEnvelopesForCert() {
    const data = await apiFetch('/api/envelopes?status=completed');
    const sel = $('certCompletedEnvelopeSelect');
    const list = data.envelopes || [];
    sel.innerHTML =
      '<option value="">Select a completed envelope...</option>' +
      list.map((e) => `<option value="${escapeHtml(e.id)}">${escapeHtml(e.title)} (${escapeHtml(e.id)})</option>`).join('');
  }

  async function handleRotateKey() {
    try {
      const res = await apiFetch('/api/keys/rotate', { method: 'POST', body: {} });
      toast(`Rotated active Ed25519 key to ${res.activeKey.keyId}`, 'success');
      await loadKeys();
    } catch (err) {
      toast(`Key rotation failed: ${err.message}`, 'error');
    }
  }

  async function handleViewJwks() {
    try {
      const jwks = await apiFetch('/.well-known/signvault-keys.json', { auth: false });
      const txt = JSON.stringify(jwks, null, 2);
      openModal(
        'Public Ed25519 JWKS (/.well-known/signvault-keys.json)',
        `
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <span class="form-hint">Published publicly for offline &amp; third-party certificate verification.</span>
          <button class="btn btn-xs" data-action="copy-text" data-copy="${escapeHtml(txt)}" type="button">Copy JWKS</button>
        </div>
        <pre class="code-block" style="max-height:420px;">${escapeHtml(txt)}</pre>`
      );
    } catch (err) {
      toast(`Failed to load JWKS: ${err.message}`, 'error');
    }
  }

  async function handleLoadCertFromEnv() {
    const envId = $('certCompletedEnvelopeSelect').value;
    if (!envId) {
      toast('Select a completed envelope first', 'info');
      return;
    }
    try {
      const data = await apiFetch(`/api/envelopes/${encodeURIComponent(envId)}/certificate`);
      $('certJsonInput').value = JSON.stringify(data.certificate, null, 2);
      toast('Loaded SV1 certificate into verifier', 'success');
    } catch (err) {
      toast(`Could not load certificate: ${err.message}`, 'error');
    }
  }

  async function handleVerifyCertificate() {
    const raw = $('certJsonInput').value.trim();
    if (!raw) {
      toast('Paste an SV1 certificate JSON first', 'info');
      return;
    }
    let cert;
    try {
      cert = JSON.parse(raw);
    } catch {
      toast('Invalid JSON syntax in certificate input', 'error');
      return;
    }
    try {
      const result = await apiFetch('/api/certificates/verify', {
        method: 'POST',
        auth: false,
        body: { certificate: cert }
      });
      const box = $('certVerifyResult');
      box.style.display = 'block';
      if (result.valid) {
        box.innerHTML = `
          <div class="banner banner-emerald" style="margin-bottom:12px;">
            <div>
              <strong style="font-size:15px;">VALID ED25519 CRYPTOGRAPHIC PROOF</strong>
              <div style="font-size:12px; margin-top:3px;">Canonical payload hash and Ed25519 signature match published keyring.</div>
            </div>
            <span class="pill pill-verified">VERIFIED</span>
          </div>
          <div class="kv-grid">
            <div class="kv-item"><div class="kv-label">Certificate ID</div><div class="kv-val mono">${escapeHtml(result.certificateId)}</div></div>
            <div class="kv-item"><div class="kv-label">Envelope ID</div><div class="kv-val mono">${escapeHtml(result.envelopeId)}</div></div>
            <div class="kv-item"><div class="kv-label">Signing Key ID</div><div class="kv-val mono">${escapeHtml(result.keyId)}</div></div>
            <div class="kv-item"><div class="kv-label">Key Status</div><div class="kv-val">${statusPill(result.keyStatus)}</div></div>
            <div class="kv-item"><div class="kv-label">Key Fingerprint</div><div class="kv-val mono">${escapeHtml(result.fingerprint)}</div></div>
            <div class="kv-item"><div class="kv-label">Sealed At</div><div class="kv-val">${escapeHtml(formatDate(result.signedAt))}</div></div>
            <div class="kv-item" style="grid-column:1/-1;"><div class="kv-label">Document SHA-256</div><div class="kv-val mono" style="font-size:11px; color:var(--cyan);">${escapeHtml(result.documentSha256)}</div></div>
            <div class="kv-item" style="grid-column:1/-1;"><div class="kv-label">Executed Content SHA-256</div><div class="kv-val mono" style="font-size:11px; color:var(--emerald);">${escapeHtml(result.executedContentSha256)}</div></div>
          </div>
        `;
      } else {
        box.innerHTML = `
          <div class="banner banner-rose">
            <div>
              <strong style="font-size:15px;">CERTIFICATE VERIFICATION FAILED</strong>
              <div class="mono" style="font-size:12px; margin-top:4px;">Reason: ${escapeHtml(result.reason || 'UNKNOWN')}</div>
              ${result.expected ? `<div class="mono" style="font-size:11px; margin-top:4px;">Expected: ${escapeHtml(result.expected)} | Actual: ${escapeHtml(result.actual)}</div>` : ''}
            </div>
            <span class="pill pill-tampered">INVALID</span>
          </div>
        `;
      }
    } catch (err) {
      toast(`Verify request failed: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // VIEW 5: WEBHOOKS & ACCESS SECURITY
  // =========================================================================
  async function loadSecurityView() {
    const [whRes, dlvRes] = await Promise.all([
      apiFetch('/api/webhooks'),
      apiFetch('/api/webhooks/deliveries')
    ]);
    state.webhooks = whRes.webhooks || [];
    state.deliveries = dlvRes.deliveries || [];
    renderWebhooks();
    renderDeliveries();

    try {
      const tokRes = await apiFetch('/api/tokens');
      state.tokens = tokRes.tokens || [];
      renderTokens();
    } catch (err) {
      $('tokensTableBody').innerHTML = `<tr><td colspan="5" class="empty-state">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  function renderWebhooks() {
    const tbody = $('webhooksTableBody');
    if (state.webhooks.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No webhook endpoints configured.</td></tr>';
      return;
    }
    tbody.innerHTML = state.webhooks
      .map(
        (w) => `
        <tr>
          <td>
            <div style="font-weight:600;">${escapeHtml(w.name)}</div>
            <div class="mono" style="font-size:11px; color:var(--cyan); word-break:break-all;">${escapeHtml(w.url)}</div>
          </td>
          <td><div class="chip-wrap">${(w.events || []).map((ev) => `<span class="var-chip">${escapeHtml(ev)}</span>`).join('')}</div></td>
          <td>
            <div class="mono" style="font-size:11px;">${escapeHtml(w.secretPreview)}</div>
            ${w.dualSecretRotationActive ? '<span class="pill pill-cyan" style="margin-top:4px;">Dual-Secret Active</span>' : ''}
          </td>
          <td>
            <div class="row-actions">
              <button class="btn btn-xs btn-amber" data-action="rotate-webhook" data-id="${escapeHtml(w.id)}" type="button">Rotate Secret</button>
              <button class="btn btn-xs btn-danger" data-action="delete-webhook" data-id="${escapeHtml(w.id)}" type="button">Delete</button>
            </div>
          </td>
        </tr>`
      )
      .join('');
  }

  function renderDeliveries() {
    const tbody = $('webhookDeliveriesBody');
    if (state.deliveries.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No webhook deliveries yet.</td></tr>';
      return;
    }
    tbody.innerHTML = state.deliveries
      .map(
        (d) => `
        <tr>
          <td style="font-size:11px; white-space:nowrap;">${escapeHtml(formatDate(d.ts))}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(d.eventType)}</td>
          <td class="mono" style="font-size:11px; max-width:200px; word-break:break-all;">${escapeHtml(d.url)}</td>
          <td>${statusPill(d.status)}</td>
          <td class="mono" style="font-size:11px;">${d.statusCode ? `HTTP ${d.statusCode}` : '—'} · ${escapeHtml(d.durationMs)}ms ${d.error ? `(${escapeHtml(d.error)})` : ''}</td>
        </tr>`
      )
      .join('');
  }

  function renderTokens() {
    const tbody = $('tokensTableBody');
    if (state.tokens.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No scoped API tokens issued yet.</td></tr>';
      return;
    }
    tbody.innerHTML = state.tokens
      .map(
        (t) => `
        <tr>
          <td>
            <div style="font-weight:600;">${escapeHtml(t.name)}</div>
            <div class="mono" style="font-size:11px; color:var(--text-muted);">${escapeHtml(t.prefix)}…</div>
          </td>
          <td><span class="pill pill-cyan">${escapeHtml(t.role)}</span></td>
          <td class="mono" style="font-size:11px;">${t.allowedTemplateIds && t.allowedTemplateIds.length ? escapeHtml(t.allowedTemplateIds.join(', ')) : 'All Templates'}</td>
          <td>${statusPill(t.status)}</td>
          <td>
            ${t.status === 'active' ? `<button class="btn btn-xs btn-danger" data-action="revoke-token" data-id="${escapeHtml(t.id)}" type="button">Revoke</button>` : '<span class="form-hint">Revoked</span>'}
          </td>
        </tr>`
      )
      .join('');
  }

  async function handleCreateWebhook(e) {
    e.preventDefault();
    try {
      const name = $('whName').value.trim();
      const url = $('whUrl').value.trim();
      const events = $('whEvents')
        .value.split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiFetch('/api/webhooks', {
        method: 'POST',
        body: { name: name || undefined, url, events: events.length ? events : ['*'] }
      });
      const box = $('whSecretReveal');
      box.style.display = 'block';
      box.innerHTML = `
        <div class="secret-reveal-box">
          <strong>One-Time Webhook Signing Secret (save now — never shown again)</strong>
          <div class="secret-value">${escapeHtml(res.signingSecret)}</div>
          <button class="btn btn-xs" data-action="copy-text" data-copy="${escapeHtml(res.signingSecret)}" type="button" style="align-self:flex-start;">Copy Signing Secret</button>
        </div>
      `;
      $('whName').value = '';
      $('whUrl').value = '';
      toast('Webhook endpoint created', 'success');
      await loadSecurityView();
    } catch (err) {
      toast(`Create webhook failed: ${err.message}`, 'error');
    }
  }

  async function handleRotateWebhook(id) {
    try {
      const res = await apiFetch(`/api/webhooks/${encodeURIComponent(id)}/rotate`, { method: 'POST', body: {} });
      const box = $('whSecretReveal');
      box.style.display = 'block';
      box.innerHTML = `
        <div class="secret-reveal-box">
          <strong>Dual-Secret Rotation Active — New Primary Signing Secret</strong>
          <div class="secret-value">${escapeHtml(res.newSigningSecret)}</div>
          <div class="form-hint">Deliveries now include both v1 (new) and v1_prev (previous) signatures.</div>
          <button class="btn btn-xs" data-action="copy-text" data-copy="${escapeHtml(res.newSigningSecret)}" type="button" style="align-self:flex-start;">Copy New Secret</button>
        </div>
      `;
      toast('Webhook secret rotated (dual-secret active)', 'success');
      await loadSecurityView();
    } catch (err) {
      toast(`Rotate failed: ${err.message}`, 'error');
    }
  }

  async function handleDeleteWebhook(id) {
    try {
      await apiFetch(`/api/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
      toast('Webhook endpoint deleted', 'success');
      await loadSecurityView();
    } catch (err) {
      toast(`Delete failed: ${err.message}`, 'error');
    }
  }

  async function handleCreateToken(e) {
    e.preventDefault();
    try {
      const name = $('tokName').value.trim();
      const role = $('tokRole').value;
      const allowedTemplateIds = $('tokTemplates')
        .value.split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiFetch('/api/tokens', {
        method: 'POST',
        body: { name, role, allowedTemplateIds }
      });
      const box = $('tokSecretReveal');
      box.style.display = 'block';
      box.innerHTML = `
        <div class="secret-reveal-box">
          <strong>One-Time Scoped API Token (${escapeHtml(res.record.role)})</strong>
          <div class="secret-value">${escapeHtml(res.token)}</div>
          <button class="btn btn-xs" data-action="copy-text" data-copy="${escapeHtml(res.token)}" type="button" style="align-self:flex-start;">Copy Token</button>
        </div>
      `;
      $('tokName').value = '';
      $('tokTemplates').value = '';
      toast(`Issued scoped ${role} token`, 'success');
      await loadSecurityView();
    } catch (err) {
      toast(`Token creation failed: ${err.message}`, 'error');
    }
  }

  async function handleRevokeToken(id) {
    try {
      await apiFetch(`/api/tokens/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: {} });
      toast('API token revoked', 'success');
      await loadSecurityView();
    } catch (err) {
      toast(`Revoke failed: ${err.message}`, 'error');
    }
  }

  async function handleRevokeJti(e) {
    e.preventDefault();
    try {
      const jti = $('revokeJtiInput').value.trim();
      const reason = $('revokeJtiReason').value.trim() || 'manual_revoke';
      const res = await apiFetch('/api/portal/revoke', {
        method: 'POST',
        body: { jti, reason }
      });
      const box = $('revokeJtiResult');
      box.style.display = 'block';
      box.innerHTML = `<div class="banner banner-emerald"><span>Portal JTI <strong class="mono">${escapeHtml(res.jti)}</strong> revoked immediately. Any portal request using it will return HTTP 410 Gone.</span></div>`;
      $('revokeJtiInput').value = '';
      toast(`Revoked portal JTI ${res.jti}`, 'success');
    } catch (err) {
      toast(`JTI revocation failed: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // VIEW 6: LEGAL AUDIT & EXPORTS
  // =========================================================================
  function renderAuditBanner(v) {
    const banner = $('auditBanner');
    banner.classList.toggle('banner-emerald', Boolean(v.valid));
    banner.classList.toggle('banner-rose', !v.valid);
    $('auditBannerTitle').textContent = v.valid
      ? `SHA-256 Legal Audit Chain: VERIFIED (${v.checked} entries intact)`
      : `SHA-256 Legal Audit Chain: TAMPER DETECTED at entry #${v.brokenAt}`;
    $('auditBannerDesc').textContent = v.valid
      ? 'Zero breaks detected across sequential prevHash links and canonical entry SHA-256 digests.'
      : String(v.reason || 'Integrity verification failed');
    $('auditHeadHash').textContent = `Head Hash: ${v.headHash || '—'}`;
  }

  async function loadAuditView() {
    const envelopeId = $('auditEnvelopeFilter').value.trim();
    const limit = $('auditLimitSelect').value || '100';
    const params = new URLSearchParams({ limit });
    if (envelopeId) params.set('envelopeId', envelopeId);

    const data = await apiFetch(`/api/audit?${params.toString()}`);
    renderAuditBanner(data.verification);

    const tbody = $('auditTableBody');
    const entries = data.entries || [];
    if (entries.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No audit entries match this filter.</td></tr>';
      return;
    }
    tbody.innerHTML = entries
      .map(
        (entry) => `
        <tr>
          <td class="mono">${escapeHtml(entry.sequence)}</td>
          <td style="font-size:11px; white-space:nowrap;">${escapeHtml(formatDate(entry.timestamp))}</td>
          <td class="mono" style="color:var(--emerald); font-size:12px;">${escapeHtml(entry.action)}</td>
          <td class="mono" style="font-size:11px;">${escapeHtml(entry.actor)}</td>
          <td class="mono" style="font-size:11px;">${escapeHtml(entry.envelopeId || entry.targetId || '—')}</td>
          <td class="mono" style="font-size:11px; color:var(--text-secondary); max-width:260px; word-break:break-word;">${escapeHtml(JSON.stringify(entry.details || {}))}</td>
          <td class="mono" style="font-size:11px; color:var(--cyan);" title="${escapeHtml(entry.entryHash)}">${escapeHtml(shortHash(entry.entryHash, 8))}</td>
        </tr>`
      )
      .join('');
  }

  async function handleReverifyAudit() {
    try {
      const res = await apiFetch('/api/audit/verify');
      renderAuditBanner(res);
      toast(res.valid ? `Audit chain verified (${res.checked} entries)` : `Audit chain failure: ${res.reason}`, res.valid ? 'success' : 'error');
    } catch (err) {
      toast(`Verification failed: ${err.message}`, 'error');
    }
  }

  async function handlePreviewMetrics() {
    try {
      const text = await apiFetch('/metrics');
      const box = $('metricsPreviewBox');
      box.style.display = 'block';
      box.textContent = text;
    } catch (err) {
      toast(`Metrics fetch failed: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // VIEW 7: INTEGRATION & SETTINGS
  // =========================================================================
  async function loadSettingsView() {
    if (!state.overview) {
      await loadOverview();
    }
    const auth = state.auth || {};
    const origin = window.location.origin;
    const jwksUrl = `${origin}/.well-known/signvault-keys.json`;

    $('settingsSessionInfo').innerHTML = `
      <div class="kv-item"><div class="kv-label">Authenticated Name</div><div class="kv-val">${escapeHtml(auth.name || '—')}</div></div>
      <div class="kv-item"><div class="kv-label">Session Role</div><div class="kv-val"><span class="pill pill-cyan">${escapeHtml(auth.role || '—')}</span></div></div>
      <div class="kv-item"><div class="kv-label">Template Scope</div><div class="kv-val mono">${auth.allowedTemplateIds && auth.allowedTemplateIds.length ? escapeHtml(auth.allowedTemplateIds.join(', ')) : 'All Templates (Unrestricted)'}</div></div>
      <div class="kv-item"><div class="kv-label">Public Ed25519 JWKS URL</div><div class="kv-val mono" style="font-size:12px;"><a href="/.well-known/signvault-keys.json" target="_blank" rel="noopener">${escapeHtml(jwksUrl)}</a></div></div>
    `;

    $('snippetSdk').textContent = `import { SignVaultClient } from 'signvault/sdk';

const sv = new SignVaultClient({
  baseUrl: '${origin}',
  apiKey: process.env.SIGNVAULT_API_KEY
});

const { envelope, portalLinks } = await sv.createEnvelope({
  templateId: 'tpl_mutual_nda',
  title: 'Mutual NDA — Partner Corp',
  autoSend: true,
  variables: {
    effective_date: '2026-12-05',
    disclosing_party: 'Vertex Cloud Systems Inc.',
    receiving_party: 'Partner Corp'
  },
  signers: [
    { name: 'Alice', email: 'alice@vertexcloud.io', role: 'party_a' },
    { name: 'Bob', email: 'bob@partnercorp.com', role: 'party_b' }
  ]
});
console.log('Signer 1 Portal:', portalLinks[0].portalPath);`;

    $('snippetCli').textContent = `# List templates & envelopes
SIGNVAULT_URL=${origin} SIGNVAULT_API_KEY=${DEFAULT_API_KEY} \\
  signvault templates list

# Create & send envelope from template
signvault envelopes list --status completed

# Verify a saved SV1 Completion Certificate offline or online
signvault verify ./certificate.json --jwks ${jwksUrl}

# Rotate active Ed25519 signing key with zero downtime
signvault keys rotate`;

    $('snippetWebhook').textContent = `import { verifyWebhookSignature } from 'signvault/security';

// Express / Node HTTP webhook receiver
app.post('/webhooks/signvault', express.raw({ type: 'application/json' }), (req, res) => {
  const sigHeader = req.headers['x-signvault-signature'];
  const check = verifyWebhookSignature(req.body.toString('utf8'), sigHeader, {
    secret: process.env.SIGNVAULT_WEBHOOK_SECRET,
    previousSecret: process.env.SIGNVAULT_WEBHOOK_PREV_SECRET, // during dual-secret rotation
    toleranceSeconds: 300
  });
  if (!check.valid) return res.status(401).json({ error: check.reason });

  const event = JSON.parse(req.body.toString('utf8'));
  console.log('Verified SignVault event:', event.type, event.data);
  res.sendStatus(200);
});`;
  }

  async function handlePingHealth() {
    try {
      const data = await apiFetch('/health', { auth: false });
      const box = $('healthPingResult');
      box.style.display = 'block';
      box.textContent = JSON.stringify(data, null, 2);
      toast('Health check OK', 'success');
    } catch (err) {
      toast(`Health check failed: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // Global Event Wiring
  // =========================================================================
  function bindEvents() {
    // Sidebar Auth
    $('apiKeyInput').value = state.apiKey;
    $('toggleApiKeyVisBtn').addEventListener('click', () => {
      const inp = $('apiKeyInput');
      const isPwd = inp.type === 'password';
      inp.type = isPwd ? 'text' : 'password';
      $('toggleApiKeyVisBtn').textContent = isPwd ? 'Hide' : 'Show';
    });

    $('reconnectBtn').addEventListener('click', async () => {
      const val = $('apiKeyInput').value.trim();
      state.apiKey = val;
      localStorage.setItem(STORAGE_KEY, val);
      connectSse();
      await refreshCurrentView();
      toast('Reconnected with updated API key', 'success');
    });

    // Navigation
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });

    $('refreshCurrentViewBtn').addEventListener('click', () => refreshCurrentView());
    $('quickNewEnvelopeBtn').addEventListener('click', () => {
      switchView('envelopes');
      switchEnvelopeTab('new');
    });
    $('overviewViewAllEnvBtn').addEventListener('click', () => {
      switchView('envelopes');
      switchEnvelopeTab('list');
    });

    // View 1
    $('runSweepBtn').addEventListener('click', runMaintenanceSweep);
    $('clearSseLogBtn').addEventListener('click', () => {
      state.sseEvents = [];
      renderSseLog();
    });

    // View 2
    document.querySelectorAll('[data-env-tab]').forEach((btn) => {
      btn.addEventListener('click', () => switchEnvelopeTab(btn.dataset.envTab));
    });
    $('envFilterBtn').addEventListener('click', () => loadEnvelopes());
    $('envSearchInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') loadEnvelopes();
    });
    $('envStatusFilter').addEventListener('change', () => loadEnvelopes());
    $('newEnvTemplateId').addEventListener('change', (e) => applyTemplateToNewEnvelope(e.target.value));
    $('addSignerRowBtn').addEventListener('click', () => addSignerBuilderRow());
    $('cancelNewEnvBtn').addEventListener('click', () => switchEnvelopeTab('list'));
    $('newEnvelopeForm').addEventListener('submit', handleCreateEnvelopeSubmit);
    $('bulkLoadSampleBtn').addEventListener('click', loadBulkSampleJson);
    $('bulkSendForm').addEventListener('submit', handleBulkSendSubmit);

    // View 3
    $('newTemplateBtn').addEventListener('click', resetTemplateForm);
    $('resetTemplateFormBtn').addEventListener('click', resetTemplateForm);
    $('templateForm').addEventListener('submit', handleTemplateFormSubmit);
    $('tplPreviewBtn').addEventListener('click', handleTemplatePreview);

    // View 4
    $('rotateKeyBtn').addEventListener('click', handleRotateKey);
    $('viewJwksBtn').addEventListener('click', handleViewJwks);
    $('loadCertFromEnvBtn').addEventListener('click', handleLoadCertFromEnv);
    $('verifyCertBtn').addEventListener('click', handleVerifyCertificate);

    // View 5
    $('createWebhookForm').addEventListener('submit', handleCreateWebhook);
    $('createTokenForm').addEventListener('submit', handleCreateToken);
    $('refreshDeliveriesBtn').addEventListener('click', loadSecurityView);
    $('revokeJtiForm').addEventListener('submit', handleRevokeJti);

    // View 6
    $('reverifyAuditBtn').addEventListener('click', handleReverifyAudit);
    $('auditFilterBtn').addEventListener('click', loadAuditView);
    $('auditEnvelopeFilter').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') loadAuditView();
    });
    $('exportEnvelopesCsvBtn').addEventListener('click', () =>
      downloadAuthenticatedFile('/api/exports/envelopes.csv', 'signvault-envelopes.csv', 'text/csv;charset=utf-8')
    );
    $('exportAuditCsvBtn').addEventListener('click', () =>
      downloadAuthenticatedFile('/api/exports/audit.csv', 'signvault-audit-log.csv', 'text/csv;charset=utf-8')
    );
    $('exportComplianceHtmlBtn').addEventListener('click', () =>
      openAuthenticatedHtml('/api/exports/compliance.html', 'signvault-compliance-report.html')
    );
    $('exportForensicJsonBtn').addEventListener('click', () =>
      downloadAuthenticatedFile('/api/exports/forensic.json', 'signvault-forensic-bundle.json', 'application/json;charset=utf-8')
    );
    $('viewMetricsBtn').addEventListener('click', handlePreviewMetrics);

    // View 7
    $('pingHealthBtn').addEventListener('click', handlePingHealth);

    // Modal controls
    $('modalCloseBtn').addEventListener('click', closeModal);
    $('studioModal').addEventListener('click', (e) => {
      if (e.target === $('studioModal')) closeModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeModal();
    });

    // Global delegated actions (XSS-safe, zero inline onclick handlers)
    document.addEventListener('click', async (e) => {
      const target = e.target.closest('[data-action], [data-copy-target]');
      if (!target) return;

      if (target.dataset.copyTarget) {
        const el = $(target.dataset.copyTarget);
        if (el) copyText(el.textContent || '', 'Snippet copied');
        return;
      }

      const action = target.dataset.action;
      if (action === 'close-modal') {
        closeModal();
      } else if (action === 'copy-text') {
        copyText(target.dataset.copy || '');
      } else if (action === 'jump-inspect') {
        const id = target.dataset.id;
        switchView('envelopes');
        switchEnvelopeTab('list');
        await inspectEnvelope(id);
      } else if (action === 'select-envelope') {
        await inspectEnvelope(target.dataset.id);
      } else if (action === 'send-envelope') {
        await handleSendEnvelope(target.dataset.id);
      } else if (action === 'remind-envelope') {
        await handleRemindEnvelope(target.dataset.id);
      } else if (action === 'open-void') {
        openVoidModal(target.dataset.id);
      } else if (action === 'inspect-cert') {
        await handleInspectCertificate(target.dataset.id);
      } else if (action === 'open-executed-html') {
        await openAuthenticatedHtml(
          `/api/envelopes/${encodeURIComponent(target.dataset.id)}/executed.html`,
          `signvault-executed-${target.dataset.id}.html`
        );
      } else if (action === 'issue-portal-link') {
        await handleIssuePortalLink(target.dataset.envId, target.dataset.signerId);
      } else if (action === 'open-reassign') {
        openReassignModal(target.dataset.envId, target.dataset.signerId, target.dataset.signerName);
      } else if (action === 'remove-signer-row') {
        const row = target.closest('.signer-builder-row');
        if (row && $('newEnvSignersList').children.length > 1) {
          row.remove();
        } else {
          toast('At least one recipient is required', 'info');
        }
      } else if (action === 'edit-template') {
        await loadTemplateIntoEditor(target.dataset.id);
      } else if (action === 'use-template') {
        switchView('envelopes');
        switchEnvelopeTab('new');
        $('newEnvTemplateId').value = target.dataset.id;
        applyTemplateToNewEnvelope(target.dataset.id);
      } else if (action === 'rotate-webhook') {
        await handleRotateWebhook(target.dataset.id);
      } else if (action === 'delete-webhook') {
        await handleDeleteWebhook(target.dataset.id);
      } else if (action === 'revoke-token') {
        await handleRevokeToken(target.dataset.id);
      }
    });
  }

  // =========================================================================
  // Boot
  // =========================================================================
  async function init() {
    bindEvents();
    addSignerBuilderRow();
    connectSse();
    await loadOverview().catch((err) => toast(`Auth/Load error: ${err.message}`, 'error'));
    await loadTemplates().catch(() => {});
  }

  init();
})();
