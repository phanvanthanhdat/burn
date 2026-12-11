(() => {
  'use strict';

  const DEFAULT_API_KEY = 'al_admin_dev_key_2026';
  const STORAGE_KEY = 'auditledger_api_key_v1';

  const VIEW_META = {
    overview: { title: 'Enterprise Audit Overview', subtitle: 'Multi-tenant SHA-256 hash chains, Merkle checkpoints & live SIEM telemetry' },
    events: { title: 'Audit Explorer & Diffs', subtitle: 'Search tamper-evident events, inspect before/after mutations & verify Merkle proofs' },
    tenants: { title: 'Tenants & Customer Portal', subtitle: 'Manage isolated B2B ledgers, anchor Merkle roots & issue signed customer portal sessions' },
    pii: { title: 'PII Redaction Engine', subtitle: 'Configure automatic mask/hash/drop scrubbing rules applied before persistence' },
    retention: { title: 'Retention & Legal Holds', subtitle: 'Manage immutable litigation holds and execute safe retention policy sweeps' },
    siem: { title: 'SIEM Streams & Scoped Tokens', subtitle: 'Stream signed JSON/CEF/Datadog/Slack events and issue least-privilege API keys' },
    compliance: { title: 'Merkle Proofs & SOC2 Exports', subtitle: 'Verify tenant hash chains and export auditor-ready compliance evidence' }
  };

  const state = {
    apiKey: DEFAULT_API_KEY,
    activeView: 'overview',
    tenants: [],
    events: [],
    expandedEventIds: new Set(),
    sse: null,
    sseTimer: null
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  function fmtTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString(undefined, { hour12: false });
  }

  function showToast(msg, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = String(msg);
    $('toast-stack').appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  async function copyText(text, label = 'Copied to clipboard') {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label, 'success');
    } catch {
      showToast('Copy failed — please copy manually.', 'warn');
    }
  }

  async function apiFetch(url, options = {}) {
    const headers = { 'x-api-key': state.apiKey, ...(options.headers || {}) };
    if (options.body !== undefined && typeof options.body !== 'string') {
      headers['content-type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(url, { ...options, headers });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
    return data;
  }

  function openModal(id) { $(id)?.classList.add('open'); }
  function closeModal(id) { $(id)?.classList.remove('open'); }

  function updateExportLinks() {
    const q = `?apiKey=${encodeURIComponent(state.apiKey)}`;
    const pairs = [
      ['link-sidebar-soc2', `/api/export/soc2-report.html${q}`],
      ['link-export-csv', `/api/export/events.csv${q}`],
      ['link-export-ndjson', `/api/export/events.ndjson${q}`],
      ['link-export-cef', `/api/export/events.ndjson?format=cef&apiKey=${encodeURIComponent(state.apiKey)}`],
      ['link-export-soc2', `/api/export/soc2-report.html${q}`],
      ['link-export-forensic', `/api/export/forensic-bundle${q}`]
    ];
    for (const [id, href] of pairs) {
      const el = $(id);
      if (el) el.href = href;
    }
  }

  function populateTenantSelects(tenants) {
    state.tenants = tenants || [];
    const optsAll = '<option value="">All Tenants</option>' + state.tenants.map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.id)})</option>`).join('');
    const optsReq = state.tenants.map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.id)})</option>`).join('');

    const evSel = $('ev-filter-tenant');
    const prevEv = evSel.value;
    evSel.innerHTML = optsAll;
    if (prevEv) evSel.value = prevEv;

    $('ing-tenant').innerHTML = optsReq;
    $('lh-tenant').innerHTML = optsReq;
  }

  function switchView(view) {
    if (!VIEW_META[view]) return;
    state.activeView = view;
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    document.querySelectorAll('.view-section').forEach((s) => s.classList.toggle('active', s.id === `view-${view}`));
    $('topbar-title').textContent = VIEW_META[view].title;
    $('topbar-subtitle').textContent = VIEW_META[view].subtitle;
    $('sidebar').classList.remove('mobile-open');
    refreshActiveView();
  }

  async function refreshActiveView() {
    try {
      if (state.activeView === 'overview') await loadOverview();
      else if (state.activeView === 'events') await loadEvents();
      else if (state.activeView === 'tenants') await loadTenants();
      else if (state.activeView === 'pii') await loadPiiRules();
      else if (state.activeView === 'retention') await loadRetention();
      else if (state.activeView === 'siem') await loadSiemAndTokens();
      else if (state.activeView === 'compliance') await loadCompliance();
    } catch (err) {
      showToast(`Load failed: ${err.message}`, 'error');
    }
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const pill = $('sse-status-pill');
    const txt = $('sse-status-text');
    pill.className = 'sse-pill';
    txt.textContent = 'CONNECTING';

    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    const ok = () => { pill.className = 'sse-pill connected'; txt.textContent = 'LIVE SSE'; };
    es.onopen = ok;
    es.addEventListener('connected', ok);
    for (const ev of ['audit.event', 'checkpoint.created', 'tenant.created']) {
      es.addEventListener(ev, () => {
        ok();
        clearTimeout(state.sseTimer);
        state.sseTimer = setTimeout(refreshActiveView, 350);
      });
    }
    es.onerror = () => { pill.className = 'sse-pill error'; txt.textContent = 'RECONNECTING'; };
  }

  // ---- VIEW 1: OVERVIEW ----
  async function loadOverview() {
    const [ov, tnRes] = await Promise.all([apiFetch('/api/overview'), apiFetch('/api/tenants')]);
    populateTenantSelects(tnRes.tenants);
    const m = ov.metrics || {};
    $('kpi-total-events').textContent = String(m.totalEvents ?? 0);
    $('kpi-events-sub').textContent = `Across ${m.totalTenants ?? 0} isolated tenant ledgers`;
    $('kpi-chain-status').textContent = m.allChainsValid ? 'VERIFIED' : 'TAMPERED';
    $('kpi-chain-sub').textContent = `${m.validChains ?? 0}/${m.totalTenants ?? 0} chains valid · ${m.totalCheckpoints ?? 0} checkpoints`;
    $('kpi-redactions').textContent = String(m.totalRedactions ?? 0);
    $('kpi-high-sev').textContent = `High/Critical events: ${m.criticalOrHigh ?? 0}`;
    $('kpi-holds-siem').textContent = `${m.activeLegalHolds ?? 0} / ${m.activeSiemStreams ?? 0}`;
    $('kpi-sse-clients').textContent = `SSE Live Clients: ${ov.sseClients ?? 0}`;

    $('overview-tenants-tbody').innerHTML = (m.tenantHealth || []).map((t) => `
      <tr>
        <td><strong>${esc(t.name)}</strong><div class="field-hint mono">${esc(t.tenantId)} · ${esc(t.retentionDays)}d</div></td>
        <td class="mono tabular">${t.eventCount}</td>
        <td><span class="pill ${t.chainValid ? 'pill-verified' : 'pill-tampered'}">${t.chainValid ? 'VALID' : 'BROKEN'}</span></td>
        <td class="mono" style="font-size:11.5px;">${t.latestMerkleRoot ? `${esc(t.latestMerkleRoot.slice(0, 20))}…` : '—'}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty-state">No tenants yet.</td></tr>';

    $('overview-checkpoints-tbody').innerHTML = (ov.recentCheckpoints || []).map((c) => `
      <tr>
        <td class="mono">${esc(c.tenantId)}</td>
        <td class="mono tabular">#${c.firstSeq}–#${c.lastSeq} (${c.leafCount})</td>
        <td class="mono" style="font-size:11.5px;">${esc(c.merkleRoot.slice(0, 22))}…</td>
      </tr>`).join('') || '<tr><td colspan="3" class="empty-state">No checkpoints yet.</td></tr>';

    $('overview-events-tbody').innerHTML = (ov.recentEvents || []).map((ev) => `
      <tr>
        <td class="mono">${esc(fmtTime(ev.occurredAt))}</td>
        <td class="mono">${esc(ev.tenantId)}</td>
        <td class="mono"><strong>${esc(ev.action)}</strong></td>
        <td><span class="pill pill-${esc(ev.severity)}">${esc(ev.severity)}</span></td>
        <td>${esc(ev.actor?.email || ev.actor?.id || 'system')}</td>
        <td class="mono">${esc(`${ev.target?.type || '-'}:${ev.target?.id || '-'}`)}</td>
        <td class="mono" style="font-size:11px;">${esc(String(ev.entryHash || '').slice(0, 14))}…</td>
      </tr>`).join('') || '<tr><td colspan="7" class="empty-state">No events recorded.</td></tr>';
  }

  // ---- VIEW 2: EVENTS EXPLORER ----
  async function loadEvents() {
    const qs = new URLSearchParams();
    if ($('ev-filter-tenant').value) qs.set('tenantId', $('ev-filter-tenant').value);
    if ($('ev-filter-severity').value) qs.set('severity', $('ev-filter-severity').value);
    if ($('ev-filter-outcome').value) qs.set('outcome', $('ev-filter-outcome').value);
    if ($('ev-filter-q').value.trim()) qs.set('q', $('ev-filter-q').value.trim());
    const data = await apiFetch(`/api/events?${qs.toString()}`);
    state.events = data.events || [];
    $('ev-count-pill').textContent = `${data.total} event${data.total === 1 ? '' : 's'}`;
    renderEventsTable();
  }

  function renderEventsTable() {
    const tbody = $('events-tbody');
    if (!state.events.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No events match your filters.</td></tr>';
      return;
    }
    tbody.innerHTML = state.events.map((ev) => {
      const expanded = state.expandedEventIds.has(ev.id);
      const row = `
        <tr>
          <td class="mono"><strong>#${ev.seq}</strong><div class="field-hint">${esc(fmtTime(ev.occurredAt))}</div></td>
          <td>
            <div class="mono"><strong>${esc(ev.action)}</strong></div>
            <span class="tag-chip mono">${esc(ev.tenantId)}</span>
            <span class="tag-chip">${esc(ev.category)}</span>
            ${ev.redactedFields?.length ? `<span class="tag-chip" style="color:#fcd34d;">PII Scrubbed (${ev.redactedFields.length})</span>` : ''}
          </td>
          <td>
            <span class="pill pill-${esc(ev.severity)}">${esc(ev.severity)}</span>
            <span class="pill pill-${esc(ev.outcome)}">${esc(ev.outcome)}</span>
          </td>
          <td>
            <div>${esc(ev.actor?.email || ev.actor?.name || ev.actor?.id || 'system')}</div>
            <div class="field-hint mono">${esc(ev.context?.ip || 'no-ip')}</div>
          </td>
          <td class="mono">${esc(ev.target?.type || '-')}:${esc(ev.target?.id || '-')}</td>
          <td>
            <div style="display:flex; gap:6px;">
              <button class="btn btn-xs btn-ghost" data-ev-toggle="${esc(ev.id)}" type="button">${expanded ? 'Hide' : 'Diff / JSON'}</button>
              <button class="btn btn-xs btn-emerald" data-ev-proof="${esc(ev.id)}" type="button">Proof</button>
            </div>
          </td>
        </tr>`;
      if (!expanded) return row;

      const diffs = (ev.changes || []).length
        ? `<div class="diff-box">${ev.changes.map((c) => `
            <div class="diff-row">
              <span>${esc(c.path)}</span>
              <span class="pill pill-${c.op === 'added' ? 'success' : (c.op === 'removed' ? 'critical' : 'medium')}">${esc(c.op)}</span>
              <span class="diff-before">${esc(JSON.stringify(c.before))}</span>
              <span class="diff-after">${esc(JSON.stringify(c.after))}</span>
            </div>`).join('')}</div>`
        : '<div class="field-hint">No before/after field mutations.</div>';

      return `${row}
        <tr>
          <td colspan="6" style="background:rgba(5,9,18,0.65);">
            <div><strong>Before/After Field Diff:</strong>${diffs}</div>
            <div class="mono" style="margin-top:8px; font-size:12px;"><strong>Entry Hash:</strong> ${esc(ev.entryHash)}</div>
            <div class="mono" style="margin-top:4px; font-size:12px;"><strong>Prev Hash:</strong> ${esc(ev.prevHash)}</div>
            ${ev.redactedFields?.length ? `<div class="mono" style="margin-top:4px; font-size:12px; color:#fcd34d;"><strong>Redacted Fields:</strong> ${esc(ev.redactedFields.join(', '))}</div>` : ''}
            <div style="margin-top:8px;"><pre class="code-pre">${esc(JSON.stringify(ev.metadata || {}, null, 2))}</pre></div>
          </td>
        </tr>`;
    }).join('');
  }

  // ---- VIEW 3: TENANTS ----
  async function loadTenants() {
    const res = await apiFetch('/api/tenants');
    populateTenantSelects(res.tenants);
    $('tenants-cards-grid').innerHTML = state.tenants.map((t) => `
      <div class="card" style="padding:14px;">
        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
          <div>
            <strong>${esc(t.name)}</strong>
            <div class="field-hint mono">${esc(t.id)} · ${esc(t.plan)} · ${t.retentionDays}d retention</div>
          </div>
          ${t.activeLegalHolds ? `<span class="pill pill-hold">${t.activeLegalHolds} HOLD</span>` : ''}
        </div>
        <div class="field-hint mono" style="margin:10px 0;">Events: ${t.eventCount} · Checkpoints: ${t.checkpointCount}<br/>Root: ${t.latestMerkleRoot ? esc(t.latestMerkleRoot.slice(0, 24)) + '…' : 'Not anchored'}</div>
        <div style="display:flex; gap:6px; flex-wrap:wrap;">
          <button class="btn btn-xs btn-primary" data-tn-portal="${esc(t.id)}" type="button">Launch Customer Portal</button>
          <button class="btn btn-xs btn-emerald" data-tn-checkpoint="${esc(t.id)}" type="button">Anchor Merkle Root</button>
        </div>
      </div>`).join('') || '<div class="empty-state">No tenants created yet.</div>';
  }

  // ---- VIEW 4: PII ----
  async function loadPiiRules() {
    const res = await apiFetch('/api/pii-rules');
    $('pii-rules-tbody').innerHTML = (res.rules || []).map((r) => `
      <tr>
        <td><strong>${esc(r.name)}</strong><div class="field-hint mono">${esc(r.field)}</div></td>
        <td><span class="tag-chip mono">${esc(r.mode)}</span></td>
        <td class="mono">${esc(r.tenantId)}</td>
        <td><span class="pill ${r.enabled ? 'pill-active' : 'pill-low'}">${r.enabled ? 'ENABLED' : 'DISABLED'}</span></td>
        <td>
          <div style="display:flex; gap:6px;">
            <button class="btn btn-xs btn-ghost" data-pii-toggle="${esc(r.id)}" data-enabled="${r.enabled ? '1' : '0'}" type="button">${r.enabled ? 'Disable' : 'Enable'}</button>
            <button class="btn btn-xs btn-danger" data-pii-del="${esc(r.id)}" type="button">Delete</button>
          </div>
        </td>
      </tr>`).join('') || '<tr><td colspan="5" class="empty-state">No custom PII rules configured.</td></tr>';
  }

  // ---- VIEW 5: RETENTION & LEGAL HOLDS ----
  async function loadRetention() {
    const [holdsRes, tnRes] = await Promise.all([apiFetch('/api/legal-holds'), apiFetch('/api/tenants')]);
    populateTenantSelects(tnRes.tenants);
    $('holds-tbody').innerHTML = (holdsRes.legalHolds || []).map((h) => `
      <tr>
        <td><strong>${esc(h.name)}</strong><div class="field-hint mono">${esc(h.matterNumber || h.id)}</div></td>
        <td class="mono">${esc(h.tenantId)} · ${esc(h.scope)}${h.targetId ? `:${esc(h.targetId)}` : ''}${h.actorId ? `:${esc(h.actorId)}` : ''}</td>
        <td><span class="pill ${h.active ? 'pill-hold' : 'pill-low'}">${h.active ? 'ACTIVE HOLD' : 'RELEASED'}</span></td>
        <td>
          ${h.active ? `<button class="btn btn-xs btn-amber" data-hold-release="${esc(h.id)}" type="button">Release</button>` : '<span class="field-hint">Released</span>'}
        </td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty-state">No legal holds configured.</td></tr>';
  }

  // ---- VIEW 6: SIEM & TOKENS ----
  function showOneTimeSecret(title, desc, value) {
    $('one-time-secret-title').textContent = title;
    $('one-time-secret-desc').textContent = desc;
    $('one-time-secret-value').textContent = value;
    $('one-time-secret-banner').classList.remove('hidden');
  }

  async function loadSiemAndTokens() {
    const [streamsRes, delivRes, tokRes] = await Promise.all([
      apiFetch('/api/siem/streams').catch(() => ({ streams: [] })),
      apiFetch('/api/siem/deliveries').catch(() => ({ deliveries: [] })),
      apiFetch('/api/tokens').catch(() => ({ tokens: [] }))
    ]);

    $('siem-streams-tbody').innerHTML = (streamsRes.streams || []).map((s) => `
      <tr>
        <td><strong>${esc(s.name)}</strong><div class="field-hint mono">${esc(s.url)}</div></td>
        <td class="mono"><span class="tag-chip">${esc(s.format)}</span> min:${esc(s.minSeverity)} · ${esc(s.tenantId)}</td>
        <td><span class="pill ${s.enabled ? 'pill-active' : 'pill-low'}">${s.enabled ? 'ENABLED' : 'DISABLED'}</span></td>
        <td>
          <div style="display:flex; gap:5px; flex-wrap:wrap;">
            <button class="btn btn-xs btn-emerald" data-siem-act="test" data-id="${esc(s.id)}" type="button">Test</button>
            <button class="btn btn-xs btn-amber" data-siem-act="rotate" data-id="${esc(s.id)}" type="button">Rotate</button>
            <button class="btn btn-xs btn-ghost" data-siem-act="toggle" data-id="${esc(s.id)}" data-enabled="${s.enabled ? '1' : '0'}" type="button">${s.enabled ? 'Disable' : 'Enable'}</button>
            <button class="btn btn-xs btn-danger" data-siem-act="delete" data-id="${esc(s.id)}" type="button">Delete</button>
          </div>
        </td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty-state">No SIEM streams (or Admin key required).</td></tr>';

    $('siem-deliveries-tbody').innerHTML = (delivRes.deliveries || []).map((d) => `
      <tr>
        <td class="mono">${esc(fmtTime(d.deliveredAt))}</td>
        <td>${esc(d.streamName || d.streamId)}</td>
        <td class="mono">${esc(d.format)}</td>
        <td><span class="pill pill-${d.status === 'delivered' ? 'delivered' : 'failed'}">${esc(d.status)}</span></td>
        <td class="mono">HTTP ${d.httpStatus ?? 0} · ${d.durationMs ?? 0}ms</td>
        <td class="field-hint mono">${esc(d.error || d.responsePreview || 'OK')}</td>
      </tr>`).join('') || '<tr><td colspan="6" class="empty-state">No SIEM deliveries recorded yet.</td></tr>';

    $('tokens-tbody').innerHTML = (tokRes.tokens || []).map((t) => `
      <tr>
        <td><strong>${esc(t.name)}</strong><div class="field-hint mono">${esc(t.prefix)}</div></td>
        <td class="mono">${(t.scopes || []).map((s) => `<span class="tag-chip">${esc(s)}</span>`).join(' ')} <span class="tag-chip">tenant:${esc(t.tenantId)}</span></td>
        <td class="mono">${t.usageCount || 0} calls</td>
        <td>${t.revokedAt ? '<span class="pill pill-revoked">REVOKED</span>' : `<button class="btn btn-xs btn-danger" data-tok-revoke="${esc(t.id)}" type="button">Revoke</button>`}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty-state">No scoped tokens issued yet.</td></tr>';
  }

  // ---- VIEW 7: COMPLIANCE ----
  async function loadCompliance() {
    updateExportLinks();
    const [verRes, cpRes] = await Promise.all([apiFetch('/api/verify'), apiFetch('/api/checkpoints')]);
    const valid = Boolean(verRes.allValid);
    $('compliance-verify-banner').classList.toggle('tampered', !valid);
    $('compliance-verify-pill').className = `pill ${valid ? 'pill-verified' : 'pill-tampered'}`;
    $('compliance-verify-pill').textContent = valid ? 'ALL CHAINS VALID' : 'TAMPERING DETECTED';
    $('compliance-verify-sub').textContent = (verRes.tenants || []).map((t) => `${t.tenantId}: ${t.valid ? 'OK' : 'BROKEN'} (${t.checked})`).join(' · ');

    $('checkpoints-tbody').innerHTML = (cpRes.checkpoints || []).map((c) => `
      <tr>
        <td class="mono">${esc(c.id)}</td>
        <td class="mono">${esc(c.tenantId)}</td>
        <td class="mono">#${c.firstSeq}–#${c.lastSeq} (${c.leafCount} leaves)</td>
        <td class="mono">${esc(fmtTime(c.createdAt))}</td>
        <td class="mono" style="font-size:11.5px;">${esc(c.merkleRoot)}</td>
      </tr>`).join('') || '<tr><td colspan="5" class="empty-state">No Merkle checkpoints anchored yet.</td></tr>';
  }

  // ---- EVENTS BINDINGS ----
  function bindEvents() {
    document.querySelectorAll('.nav-item').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
    document.querySelectorAll('[data-jump-view]').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.jumpView)));
    document.querySelectorAll('[data-close-modal]').forEach((b) => b.addEventListener('click', () => closeModal(b.dataset.closeModal)));
    document.querySelectorAll('.modal-backdrop').forEach((m) => m.addEventListener('click', (e) => { if (e.target === m) m.classList.remove('open'); }));

    $('btn-mobile-menu').addEventListener('click', () => $('sidebar').classList.toggle('mobile-open'));
    $('btn-toggle-key').addEventListener('click', () => {
      const inp = $('api-key-input');
      inp.type = inp.type === 'password' ? 'text' : 'password';
    });
    $('btn-connect-key').addEventListener('click', () => {
      state.apiKey = $('api-key-input').value.trim() || DEFAULT_API_KEY;
      try { localStorage.setItem(STORAGE_KEY, state.apiKey); } catch {}
      updateExportLinks();
      connectSse();
      refreshActiveView();
      showToast('API key updated.', 'success');
    });

    $('btn-open-ingest').addEventListener('click', () => openModal('modal-ingest'));
    $('form-ingest').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const before = $('ing-before').value.trim() ? JSON.parse($('ing-before').value) : null;
        const after = $('ing-after').value.trim() ? JSON.parse($('ing-after').value) : null;
        const metadata = $('ing-metadata').value.trim() ? JSON.parse($('ing-metadata').value) : {};
        const res = await apiFetch('/api/events', {
          method: 'POST',
          body: {
            tenantId: $('ing-tenant').value,
            action: $('ing-action').value.trim(),
            severity: $('ing-severity').value,
            outcome: $('ing-outcome').value,
            actor: { id: $('ing-actor-email').value.trim() || 'studio', email: $('ing-actor-email').value.trim() },
            target: { type: 'resource', id: $('ing-target-id').value.trim() },
            before,
            after,
            metadata
          }
        });
        closeModal('modal-ingest');
        const redNote = res.event.redactedFields?.length ? ` · Scrubbed ${res.event.redactedFields.length} PII field(s)` : '';
        showToast(`Event #${res.event.seq} appended${redNote}`, 'success');
        await refreshActiveView();
      } catch (err) {
        showToast(`Ingest failed: ${err.message}`, 'error');
      }
    });

    $('btn-ev-search').addEventListener('click', loadEvents);
    $('ev-filter-tenant').addEventListener('change', loadEvents);
    $('ev-filter-severity').addEventListener('change', loadEvents);
    $('ev-filter-outcome').addEventListener('change', loadEvents);
    $('ev-filter-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadEvents(); });

    $('events-tbody').addEventListener('click', async (e) => {
      const tBtn = e.target.closest('button[data-ev-toggle]');
      if (tBtn) {
        const id = tBtn.dataset.evToggle;
        if (state.expandedEventIds.has(id)) state.expandedEventIds.delete(id);
        else state.expandedEventIds.add(id);
        renderEventsTable();
        return;
      }
      const pBtn = e.target.closest('button[data-ev-proof]');
      if (pBtn) {
        try {
          const res = await apiFetch(`/api/events/${encodeURIComponent(pBtn.dataset.evProof)}/proof`);
          $('modal-proof-title').textContent = `Merkle Inclusion Proof — ${res.proof.eventId}`;
          $('modal-proof-status').innerHTML = res.verification.valid
            ? `<span class="pill pill-verified">PROOF VALID</span> <span class="mono field-hint">Anchored: ${res.proof.anchored ? res.proof.checkpointId : 'Live Tree'}</span>`
            : `<span class="pill pill-tampered">INVALID</span>`;
          $('modal-proof-json').textContent = JSON.stringify(res.proof, null, 2);
          openModal('modal-proof');
        } catch (err) {
          showToast(err.message, 'error');
        }
      }
    });
    $('btn-copy-proof').addEventListener('click', () => copyText($('modal-proof-json').textContent, 'Merkle proof JSON copied!'));

    $('btn-tenants-refresh').addEventListener('click', loadTenants);
    $('form-tenant').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiFetch('/api/tenants', {
          method: 'POST',
          body: {
            name: $('tn-name').value.trim(),
            id: $('tn-id').value.trim() || undefined,
            retentionDays: Number($('tn-retention').value || 365),
            plan: $('tn-plan').value.trim() || 'enterprise',
            brandingAccent: $('tn-accent').value.trim() || '#06b6d4'
          }
        });
        $('form-tenant').reset();
        $('tn-retention').value = '365';
        $('tn-plan').value = 'enterprise';
        $('tn-accent').value = '#06b6d4';
        showToast('Tenant created.', 'success');
        await loadTenants();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    $('tenants-cards-grid').addEventListener('click', async (e) => {
      const pBtn = e.target.closest('button[data-tn-portal]');
      if (pBtn) {
        try {
          const res = await apiFetch(`/api/tenants/${encodeURIComponent(pBtn.dataset.tnPortal)}/portal-session`, {
            method: 'POST',
            body: { ttlSec: 3600, allowExport: true }
          });
          const url = `${window.location.origin}${res.portalPath}`;
          $('modal-portal-title').textContent = `Customer Audit Portal — ${res.tenantId}`;
          $('modal-portal-url').textContent = url;
          $('modal-portal-iframe').textContent = `<iframe src="${url}" width="100%" height="760" style="border:0;border-radius:12px;"></iframe>`;
          $('btn-open-portal-tab').href = res.portalPath;
          openModal('modal-portal-launch');
        } catch (err) {
          showToast(err.message, 'error');
        }
        return;
      }
      const cBtn = e.target.closest('button[data-tn-checkpoint]');
      if (cBtn) {
        try {
          const res = await apiFetch('/api/checkpoints', { method: 'POST', body: { tenantId: cBtn.dataset.tnCheckpoint } });
          showToast(`Merkle root anchored: ${res.checkpoint.merkleRoot.slice(0, 18)}…`, 'success');
          await loadTenants();
        } catch (err) {
          showToast(err.message, 'error');
        }
      }
    });
    $('btn-copy-portal-iframe').addEventListener('click', () => copyText($('modal-portal-iframe').textContent, 'Embeddable iframe copied!'));

    $('form-pii-rule').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiFetch('/api/pii-rules', {
          method: 'POST',
          body: {
            name: $('pii-name').value.trim(),
            field: $('pii-field').value.trim(),
            mode: $('pii-mode').value,
            tenantId: $('pii-tenant').value.trim() || '*'
          }
        });
        $('pii-name').value = '';
        $('pii-field').value = '';
        showToast('PII redaction rule added.', 'success');
        await loadPiiRules();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
    $('pii-rules-tbody').addEventListener('click', async (e) => {
      const t = e.target.closest('button[data-pii-toggle]');
      if (t) {
        await apiFetch(`/api/pii-rules/${encodeURIComponent(t.dataset.piiToggle)}`, { method: 'PATCH', body: { enabled: t.dataset.enabled !== '1' } });
        await loadPiiRules();
        return;
      }
      const d = e.target.closest('button[data-pii-del]');
      if (d) {
        await apiFetch(`/api/pii-rules/${encodeURIComponent(d.dataset.piiDel)}`, { method: 'DELETE' });
        await loadPiiRules();
      }
    });
    $('btn-pii-test').addEventListener('click', async () => {
      try {
        const payload = JSON.parse($('pii-sandbox-input').value);
        const res = await apiFetch('/api/pii-rules/preview', { method: 'POST', body: { payload } });
        $('pii-sandbox-output').textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        $('pii-sandbox-output').textContent = `Error: ${err.message}`;
      }
    });

    $('btn-holds-refresh').addEventListener('click', loadRetention);
    $('form-legal-hold').addEventListener('submit', async (e) => {
      e.preventDefault();
      const scope = $('lh-scope').value;
      const targetOrActor = $('lh-target-actor').value.trim();
      try {
        await apiFetch('/api/legal-holds', {
          method: 'POST',
          body: {
            tenantId: $('lh-tenant').value,
            name: $('lh-name').value.trim(),
            matterNumber: $('lh-matter').value.trim(),
            scope,
            targetId: scope === 'target' ? targetOrActor : null,
            actorId: scope === 'actor' ? targetOrActor : null
          }
        });
        $('lh-name').value = '';
        showToast('Immutable Legal Hold activated.', 'success');
        await loadRetention();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
    $('holds-tbody').addEventListener('click', async (e) => {
      const r = e.target.closest('button[data-hold-release]');
      if (!r) return;
      await apiFetch(`/api/legal-holds/${encodeURIComponent(r.dataset.holdRelease)}/release`, { method: 'POST' });
      showToast('Legal hold released.', 'info');
      await loadRetention();
    });
    $('btn-retention-dryrun').addEventListener('click', async () => {
      const res = await apiFetch('/api/retention/sweep', { method: 'POST', body: { dryRun: true } });
      $('retention-sweep-output').textContent = JSON.stringify(res.report, null, 2);
      showToast('Dry-run retention sweep completed.', 'info');
    });
    $('btn-retention-live').addEventListener('click', async () => {
      if (!confirm('Execute live retention purge? Events under active Legal Holds will remain strictly protected.')) return;
      const res = await apiFetch('/api/retention/sweep', { method: 'POST', body: { dryRun: false } });
      $('retention-sweep-output').textContent = JSON.stringify(res.report, null, 2);
      showToast(`Purged ${res.report.totalPurged} expired events (${res.report.totalProtectedByLegalHold} protected by Legal Hold).`, 'warn');
    });

    $('btn-siem-refresh').addEventListener('click', loadSiemAndTokens);
    $('btn-dismiss-secret').addEventListener('click', () => $('one-time-secret-banner').classList.add('hidden'));
    $('btn-copy-secret').addEventListener('click', () => copyText($('one-time-secret-value').textContent, 'Secret copied!'));

    $('form-siem').addEventListener('submit', async (e) => {
      e.preventDefault();
      const prefixes = $('siem-prefixes').value.split(',').map((s) => s.trim()).filter(Boolean);
      try {
        const res = await apiFetch('/api/siem/streams', {
          method: 'POST',
          body: {
            name: $('siem-name').value.trim(),
            url: $('siem-url').value.trim(),
            format: $('siem-format').value,
            minSeverity: $('siem-min-sev').value,
            tenantId: $('siem-tenant').value.trim() || '*',
            actionPrefixes: prefixes.length ? prefixes : ['*']
          }
        });
        $('siem-name').value = '';
        $('siem-url').value = '';
        if (res.stream?.secret) {
          showOneTimeSecret(`SIEM Signing Secret — ${res.stream.name}`, 'Verify X-AuditLedger-Signature headers with this HMAC-SHA256 secret.', res.stream.secret);
        }
        showToast('SIEM stream created.', 'success');
        await loadSiemAndTokens();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    $('siem-streams-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-siem-act]');
      if (!btn) return;
      const act = btn.dataset.siemAct;
      const id = btn.dataset.id;
      try {
        if (act === 'test') {
          const res = await apiFetch(`/api/siem/streams/${encodeURIComponent(id)}/test`, { method: 'POST' });
          showToast(`SIEM test: ${res.delivery?.status} (HTTP ${res.delivery?.httpStatus || 0})`, res.delivery?.status === 'delivered' ? 'success' : 'warn');
        } else if (act === 'rotate') {
          const res = await apiFetch(`/api/siem/streams/${encodeURIComponent(id)}/rotate-secret`, { method: 'POST', body: { graceHours: 24 } });
          showOneTimeSecret(`Rotated SIEM Secret — ${res.stream.name}`, 'Dual-secret grace active for 24h.', res.stream.secret);
        } else if (act === 'toggle') {
          await apiFetch(`/api/siem/streams/${encodeURIComponent(id)}`, { method: 'PATCH', body: { enabled: btn.dataset.enabled !== '1' } });
        } else if (act === 'delete') {
          await apiFetch(`/api/siem/streams/${encodeURIComponent(id)}`, { method: 'DELETE' });
        }
        await loadSiemAndTokens();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    $('form-token').addEventListener('submit', async (e) => {
      e.preventDefault();
      const scopes = Array.from(document.querySelectorAll('.tok-scope-cb:checked')).map((c) => c.value);
      try {
        const res = await apiFetch('/api/tokens', {
          method: 'POST',
          body: {
            name: $('tok-name').value.trim(),
            scopes,
            tenantId: $('tok-tenant').value.trim() || '*'
          }
        });
        $('tok-name').value = '';
        showOneTimeSecret(`Scoped API Token — ${res.record.name}`, 'Copy now — AuditLedger stores only its SHA-256 hash.', res.token);
        await loadSiemAndTokens();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
    $('tokens-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-tok-revoke]');
      if (!btn) return;
      await apiFetch(`/api/tokens/${encodeURIComponent(btn.dataset.tokRevoke)}/revoke`, { method: 'POST' });
      showToast('Token revoked.', 'warn');
      await loadSiemAndTokens();
    });

    $('btn-cp-refresh').addEventListener('click', loadCompliance);
    $('btn-verify-all').addEventListener('click', async () => {
      await loadCompliance();
      showToast('All tenant SHA-256 chains verified.', 'success');
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) { state.apiKey = saved; $('api-key-input').value = saved; }
    } catch {}
    updateExportLinks();
    bindEvents();
    connectSse();
    loadOverview();
  });
})();
