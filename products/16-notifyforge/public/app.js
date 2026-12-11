(() => {
  const state = {
    apiKey: 'nf_adm_demo_master_key_2026',
    sse: null,
    feedLines: [],
    templates: [],
    workflows: [],
    subscribers: [],
    topics: []
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 3200);
  }

  async function api(method, url, body = null) {
    const headers = { Authorization: `Bearer ${state.apiKey}` };
    const init = { method, headers };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(url, init);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  function statusPill(status) {
    const map = {
      delivered: 'pill-green',
      flushed: 'pill-green',
      executed: 'pill-green',
      closed: 'pill-green',
      pending: 'pill-cyan',
      scheduled: 'pill-cyan',
      deferred: 'pill-amber',
      retrying: 'pill-amber',
      half_open: 'pill-amber',
      suppressed: 'pill-slate',
      throttled: 'pill-amber',
      cancelled: 'pill-slate',
      dlq: 'pill-rose',
      open: 'pill-rose'
    };
    return `<span class="pill ${map[status] || 'pill-indigo'}">${esc(status)}</span>`;
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const dot = $('sseStatus');
    dot.textContent = 'SSE Connecting';
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;

    es.addEventListener('connected', () => {
      dot.textContent = 'SSE Live';
    });
    const pushLine = (type, ev) => {
      const line = `[${new Date().toLocaleTimeString()}] ${type}: ${ev.data}`;
      state.feedLines.unshift(line);
      if (state.feedLines.length > 40) state.feedLines.length = 40;
      $('liveFeed').textContent = state.feedLines.join('\n');
    };
    es.addEventListener('trigger', (ev) => { pushLine('trigger', ev); refreshAll(); });
    es.addEventListener('delivery', (ev) => { pushLine('delivery', ev); refreshAll(); });
    es.addEventListener('digest', (ev) => { pushLine('digest', ev); refreshAll(); });
    es.onerror = () => { dot.textContent = 'SSE Reconnecting'; };
  }

  async function refreshAll() {
    try {
      const me = await api('GET', '/api/auth/me');
      $('authRoleBadge').textContent = `Role: ${me.role.toUpperCase()} (${me.name})`;

      const [analytics, wfRes, tplRes, topRes, subRes, digRes, dlvRes, prvRes, sbxRes, audRes] = await Promise.all([
        api('GET', '/api/analytics'),
        api('GET', '/api/workflows'),
        api('GET', '/api/templates'),
        api('GET', '/api/topics'),
        api('GET', '/api/subscribers'),
        api('GET', '/api/digests'),
        api('GET', '/api/deliveries?limit=60'),
        api('GET', '/api/providers'),
        api('GET', '/api/sandbox'),
        api('GET', '/api/audit?limit=40')
      ]);

      state.workflows = wfRes.workflows || [];
      state.templates = tplRes.templates || [];
      state.topics = topRes.topics || [];
      state.subscribers = subRes.subscribers || [];

      renderOverview(analytics, dlvRes.deliveries || []);
      renderWorkflows();
      renderTemplates();
      renderDigests(digRes.digests || [], digRes.scheduledNotifications || []);
      renderSubscribers();
      renderProviders(prvRes.providers || [], sbxRes.items || []);
      renderAudit(audRes);

      if (me.role === 'admin') {
        const tokRes = await api('GET', '/api/tokens');
        renderTokens(tokRes.tokens || []);
      }
    } catch (err) {
      toast(`Error: ${err.message}`);
    }
  }

  function renderOverview(analytics, deliveries) {
    const s = analytics.summary;
    $('kpiGrid').innerHTML = [
      { label: 'Delivery Success', value: `${s.deliverySuccessRatePct}%`, sub: `${s.delivered} delivered / ${s.dlq} DLQ` },
      { label: 'Total Triggers', value: s.totalTriggers, sub: `${s.workflowsCount} workflows active` },
      { label: 'Digest Compression', value: `${s.digestCompressionPct}%`, sub: `${s.digestEventsCompressed} events batched (${s.pendingDigests} pending)` },
      { label: 'Auto Failovers', value: s.failoverCount, sub: `Avg latency ${s.avgLatencyMs} ms` },
      { label: 'In-App Inbox', value: `${s.inboxReadRatePct}% read`, sub: `${s.inboxUnread} unread of ${s.inboxTotal}` }
    ].map((k) => `<div class="kpi-card"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.value)}</div><div class="kpi-sub">${esc(k.sub)}</div></div>`).join('');

    $('channelTableBody').innerHTML = (analytics.channelBreakdown || []).length
      ? analytics.channelBreakdown.map((c) => `<tr><td><strong>${esc(c.channel)}</strong></td><td>${c.total}</td><td>${c.delivered}</td><td>${c.suppressed}</td><td>${c.deferred}</td><td>${c.dlq}</td><td>${c.avgLatencyMs}</td></tr>`).join('')
      : '<tr><td colspan="7" class="muted">Trigger a workflow to see channel analytics.</td></tr>';

    $('recentDeliveriesBody').innerHTML = deliveries.length
      ? deliveries.slice(0, 25).map((d) => `<tr>
          <td class="mono">${esc(d.id)}</td>
          <td>${esc(d.workflowKey)}</td>
          <td class="mono">${esc(d.subscriberId)}</td>
          <td>${esc(d.channel)}</td>
          <td>${statusPill(d.status)}</td>
          <td>${esc(d.providerName || '-')}</td>
          <td class="muted">${esc(d.suppressedReason || d.lastError || (d.failoverUsed ? 'Failover used' : '-'))}</td>
          <td>${(d.status === 'dlq' || d.status === 'retrying') ? `<button class="btn btn-sm" data-replay="${esc(d.id)}">Replay</button>` : '-'}</td>
        </tr>`).join('')
      : '<tr><td colspan="8" class="muted">No deliveries yet. Use Workflows & Trigger to test.</td></tr>';
  }

  function renderWorkflows() {
    $('trgWorkflow').innerHTML = state.workflows.map((w) => `<option value="${esc(w.key)}">${esc(w.key)} — ${esc(w.name)}</option>`).join('');
    $('trgSubscriber').innerHTML = state.subscribers.map((s) => `<option value="${esc(s.subscriberId)}">${esc(s.subscriberId)} (${esc(s.name)})</option>`).join('');
    $('wfTemplate').innerHTML = state.templates.map((t) => `<option value="${esc(t.key)}">${esc(t.key)}</option>`).join('');
    $('wfTopic').innerHTML = state.topics.map((t) => `<option value="${esc(t.key)}">${esc(t.key)}</option>`).join('');

    $('workflowsTableBody').innerHTML = state.workflows.map((w) => {
      const mode = w.delay && w.delay.delaySec > 0
        ? `Delayed (${w.delay.delaySec}s)`
        : (w.digest && w.digest.enabled ? `Digest (${w.digest.windowSec}s)` : 'Immediate');
      return `<tr>
        <td class="mono">${esc(w.key)}</td>
        <td>${esc(w.name)}</td>
        <td>${esc(w.topicKey)}</td>
        <td>${(w.channels || []).map((c) => `<span class="pill pill-indigo" style="margin-right:3px">${esc(c)}</span>`).join('')}</td>
        <td>${esc(mode)}</td>
        <td>${w.critical ? '<span class="pill pill-rose">CRITICAL</span>' : '<span class="muted">Normal</span>'}</td>
        <td>${w.enabled !== false ? '<span class="pill pill-green">ENABLED</span>' : '<span class="pill pill-slate">DISABLED</span>'}</td>
        <td><button class="btn btn-sm" data-toggle-wf="${esc(w.key)}" data-enabled="${w.enabled !== false}">${w.enabled !== false ? 'Disable' : 'Enable'}</button></td>
      </tr>`;
    }).join('');
  }

  function renderTemplates() {
    const opts = state.templates.map((t) => `<option value="${esc(t.key)}">${esc(t.key)} — ${esc(t.name)}</option>`).join('');
    const prevSel = $('prevTemplate').value;
    const verSel = $('verTemplate').value;
    $('prevTemplate').innerHTML = opts;
    $('verTemplate').innerHTML = opts;
    if (prevSel && state.templates.some((t) => t.key === prevSel)) $('prevTemplate').value = prevSel;
    if (verSel && state.templates.some((t) => t.key === verSel)) $('verTemplate').value = verSel;

    const selectedTpl = state.templates.find((t) => t.key === $('verTemplate').value) || state.templates[0];
    if (selectedTpl && !$('verLocales').value.trim()) {
      const latest = selectedTpl.versions[selectedTpl.versions.length - 1];
      if (latest) $('verLocales').value = JSON.stringify(latest.locales, null, 2);
    }

    $('templatesTableBody').innerHTML = state.templates.map((t) => `<tr>
      <td class="mono">${esc(t.key)}</td>
      <td>${esc(t.name)}</td>
      <td>${esc(t.topicKey)}</td>
      <td><span class="pill pill-green">v${esc(t.activeVersion || '-')}</span></td>
      <td>${t.draftVersion ? `<span class="pill pill-amber">v${esc(t.draftVersion)}</span>` : '<span class="muted">None</span>'}</td>
      <td>${(t.versions || []).length}</td>
      <td>${t.draftVersion ? `<button class="btn btn-emerald btn-sm" data-pub-tpl="${esc(t.key)}" data-pub-ver="${esc(t.draftVersion)}">Publish v${esc(t.draftVersion)}</button>` : '<span class="muted">Up to date</span>'}</td>
    </tr>`).join('');
  }

  function renderDigests(digests, scheduled) {
    $('digestsTableBody').innerHTML = digests.length
      ? digests.map((d) => `<tr>
          <td class="mono">${esc(d.id)}</td>
          <td>${esc(d.workflowKey)}</td>
          <td class="mono">${esc(d.subscriberId)}</td>
          <td>${esc(d.groupValue)}</td>
          <td><strong>${(d.events || []).length}</strong></td>
          <td>${esc(d.windowType)} ${d.windowSec}s</td>
          <td class="mono">${esc((d.flushAt || '').slice(11, 19))}</td>
          <td>${statusPill(d.status)}</td>
          <td>${d.status === 'pending' ? `<button class="btn btn-primary btn-sm" data-flush-dig="${esc(d.id)}">Flush Now</button>` : '-'}</td>
        </tr>`).join('')
      : '<tr><td colspan="9" class="muted">No digest batches yet. Trigger "comment-digest" to batch events.</td></tr>';

    $('scheduledTableBody').innerHTML = scheduled.length
      ? scheduled.map((s) => `<tr>
          <td class="mono">${esc(s.id)}</td>
          <td>${esc(s.workflowKey)}</td>
          <td class="mono">${esc(s.subscriberId)}</td>
          <td class="mono">${esc(s.cancellationKey || '-')}</td>
          <td class="mono">${esc(s.deliverAt)}</td>
          <td>${statusPill(s.status)}</td>
        </tr>`).join('')
      : '<tr><td colspan="6" class="muted">No delayed notifications scheduled.</td></tr>';
  }

  function renderSubscribers() {
    $('subscribersTableBody').innerHTML = state.subscribers.map((s) => {
      const qh = s.preferences && s.preferences.quietHours && s.preferences.quietHours.enabled
        ? `${s.preferences.quietHours.start}-${s.preferences.quietHours.end} (${s.preferences.quietHours.mode})`
        : 'Off';
      return `<tr>
        <td class="mono">${esc(s.subscriberId)}</td>
        <td>${esc(s.name)}</td>
        <td>${esc(s.email)}</td>
        <td>${esc(s.locale)} / ${esc(s.timezone)}</td>
        <td>${esc(qh)}</td>
        <td>${s.preferences && s.preferences.globalMute ? '<span class="pill pill-rose">MUTED</span>' : '<span class="pill pill-green">ACTIVE</span>'}</td>
        <td>v${esc(s.tokenVersion || 1)}</td>
        <td style="display:flex;gap:5px;flex-wrap:wrap;">
          <button class="btn btn-primary btn-sm" data-portal-sub="${esc(s.subscriberId)}">Portal Link</button>
          <button class="btn btn-danger btn-sm" data-revoke-sub="${esc(s.subscriberId)}">Revoke</button>
        </td>
      </tr>`;
    }).join('');
  }

  function renderProviders(providers, sinkItems) {
    $('providersTableBody').innerHTML = providers.map((p) => `<tr>
      <td><strong>${esc(p.name)}</strong><div class="mono muted">${esc(p.id)}</div></td>
      <td>${esc(p.channel)}</td>
      <td>P${esc(p.priority)}</td>
      <td>${esc(p.mode)}</td>
      <td>${statusPill(p.circuitBreaker ? p.circuitBreaker.state : 'closed')}</td>
      <td>${p.stats.sent} / ${p.stats.failed} / ${p.stats.failovers || 0}</td>
      <td>${p.simulateFailure ? '<span class="pill pill-rose">FAILING</span>' : '<span class="pill pill-green">HEALTHY</span>'}</td>
      <td style="display:flex;gap:5px;flex-wrap:wrap;">
        <button class="btn btn-sm" data-sim-fail="${esc(p.id)}" data-cur="${p.simulateFailure ? '1' : '0'}">${p.simulateFailure ? 'Restore' : 'Sim Outage'}</button>
        <button class="btn btn-sm" data-reset-cb="${esc(p.id)}">Reset CB</button>
        <button class="btn btn-sm" data-rot-sec="${esc(p.id)}">Rotate Key</button>
      </td>
    </tr>`).join('');

    $('sandboxSinkList').innerHTML = sinkItems.length
      ? sinkItems.slice(0, 12).map((item) => `
          <div style="border:1px solid var(--border);border-radius:8px;padding:10px;margin-bottom:10px;background:#080d1a;">
            <div style="display:flex;justify-content:space-between;margin-bottom:6px;">
              <strong>${esc(item.channel.toUpperCase())} &rarr; ${esc(item.subscriberId)}</strong>
              <span class="muted mono">${esc(item.providerName)} • ${esc(item.receivedAt)}</span>
            </div>
            <div class="code-box" style="max-height:150px;">${esc(JSON.stringify(item.payload, null, 2))}</div>
          </div>`).join('')
      : '<div class="muted">Sandbox sink is empty. Trigger an immediate workflow to inspect wire payloads &amp; RFC 8058 headers.</div>';
  }

  function renderTokens(tokens) {
    $('tokensTableBody').innerHTML = tokens.map((t) => `<tr>
      <td>${esc(t.name)}</td>
      <td><span class="pill pill-indigo">${esc(t.role)}</span></td>
      <td class="mono">${esc(t.tokenPrefix)}</td>
      <td class="mono">${esc(t.subscriberId || '-')}</td>
      <td>${t.revokedAt ? '<span class="pill pill-rose">REVOKED</span>' : '<span class="pill pill-green">ACTIVE</span>'}</td>
      <td>${!t.revokedAt ? `<button class="btn btn-danger btn-sm" data-del-tok="${esc(t.id)}">Revoke</button>` : '-'}</td>
    </tr>`).join('');
  }

  function renderAudit(audRes) {
    const v = audRes.verification || { valid: true, count: 0 };
    const badge = $('auditVerifyBadge');
    badge.textContent = v.valid ? `VERIFIED (${v.count} entries)` : 'TAMPER DETECTED';
    badge.className = `pill ${v.valid ? 'pill-green' : 'pill-rose'}`;

    $('auditTableBody').innerHTML = (audRes.logs || []).map((e) => `<tr>
      <td>#${esc(e.seq)}</td>
      <td class="mono">${esc((e.timestamp || '').slice(0, 19))}</td>
      <td>${esc(e.actor)}</td>
      <td><strong>${esc(e.action)}</strong></td>
      <td class="mono">${esc(e.resourceType)}:${esc(e.resourceId)}</td>
      <td class="mono muted">${esc((e.hash || '').slice(0, 16))}...</td>
    </tr>`).join('');
  }

  // Navigation
  const headings = {
    overview: 'Overview & Delivery Analytics',
    workflows: 'Workflows & Trigger Simulator',
    templates: 'Template Studio (Multi-Locale & Versioned)',
    digests: 'Digests & Scheduled Queue',
    subscribers: 'Subscribers & Zero-Leakage Preference Portal',
    providers: 'Providers, Failover, DLQ & Sandbox Sink',
    security: 'Security RBAC, Audit Chain & Exports'
  };

  $('sidebarNav').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-btn');
    if (!btn) return;
    const view = btn.dataset.view;
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
    $('viewHeading').textContent = headings[view] || view;
  });

  $('btnConnect').addEventListener('click', () => {
    state.apiKey = $('apiKeyInput').value.trim();
    connectSse();
    refreshAll();
    toast('Connected with updated API Key');
  });
  $('btnRefresh').addEventListener('click', () => refreshAll());
  $('btnClearFeed').addEventListener('click', () => { state.feedLines = []; $('liveFeed').textContent = 'Feed cleared.'; });

  $('btnRunTick').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/scheduler/tick', {});
      toast(`Tick done: ${res.flushedDigests} digests, ${res.executedScheduled} delayed, ${res.releasedDeferred} deferred, ${res.retriedDeliveries} retries`);
      refreshAll();
    } catch (e) { toast(e.message); }
  });

  $('btnTriggerNow').addEventListener('click', async () => {
    try {
      const payload = JSON.parse($('trgPayload').value || '{}');
      const res = await api('POST', '/api/trigger', {
        workflowKey: $('trgWorkflow').value,
        subscriberId: $('trgSubscriber').value,
        payload,
        idempotencyKey: $('trgIdempotency').value.trim() || null,
        cancellationKey: $('trgCancelKey').value.trim() || null
      });
      $('triggerResultBox').style.display = 'block';
      $('triggerResultBox').textContent = JSON.stringify(res, null, 2);
      toast(res.deduplicated ? 'Idempotent duplicate returned' : `Triggered ${res.trigger.workflowKey} (${res.trigger.mode})`);
      refreshAll();
    } catch (e) { toast(`Trigger error: ${e.message}`); }
  });

  $('btnCreateWorkflow').addEventListener('click', async () => {
    try {
      const digestSec = Number($('wfDigestSec').value) || 0;
      const delaySec = Number($('wfDelaySec').value) || 0;
      await api('POST', '/api/workflows', {
        key: $('wfKey').value.trim(),
        name: $('wfName').value.trim(),
        templateKey: $('wfTemplate').value,
        topicKey: $('wfTopic').value,
        channels: $('wfChannels').value.split(',').map((s) => s.trim()).filter(Boolean),
        critical: $('wfCritical').value === 'true',
        delay: { delaySec },
        digest: digestSec > 0 ? { enabled: true, windowType: 'fixed', windowSec: digestSec, maxBatchSize: 10 } : { enabled: false }
      });
      toast('Workflow created');
      refreshAll();
    } catch (e) { toast(e.message); }
  });

  $('btnPreviewTemplate').addEventListener('click', async () => {
    try {
      const payload = JSON.parse($('prevPayload').value || '{}');
      const res = await api('POST', `/api/templates/${encodeURIComponent($('prevTemplate').value)}/preview`, {
        channel: $('prevChannel').value,
        locale: $('prevLocale').value.trim() || 'en',
        useDraft: $('prevDraft').value === 'true',
        payload
      });
      $('previewOutputBox').textContent = JSON.stringify(res, null, 2);
    } catch (e) { toast(e.message); }
  });

  $('verTemplate').addEventListener('change', () => {
    const tpl = state.templates.find((t) => t.key === $('verTemplate').value);
    if (tpl && tpl.versions.length) {
      $('verLocales').value = JSON.stringify(tpl.versions[tpl.versions.length - 1].locales, null, 2);
    }
  });

  async function saveTemplateVersion(publish) {
    try {
      const locales = JSON.parse($('verLocales').value);
      const res = await api('POST', `/api/templates/${encodeURIComponent($('verTemplate').value)}/versions`, {
        locales,
        notes: $('verNotes').value.trim(),
        publish
      });
      toast(`Saved version v${res.version.version} (${publish ? 'published' : 'draft'})`);
      refreshAll();
    } catch (e) { toast(e.message); }
  }
  $('btnSaveDraft').addEventListener('click', () => saveTemplateVersion(false));
  $('btnSavePublish').addEventListener('click', () => saveTemplateVersion(true));

  $('btnCancelByKey').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/cancel', { cancellationKey: $('cancelKeyInput').value.trim() });
      toast(`Cancelled ${res.totalCancelled} pending item(s)`);
      refreshAll();
    } catch (e) { toast(e.message); }
  });

  $('btnSaveSubscriber').addEventListener('click', async () => {
    try {
      await api('POST', '/api/subscribers', {
        subscriberId: $('subId').value.trim(),
        name: $('subName').value.trim(),
        email: $('subEmail').value.trim(),
        locale: $('subLocale').value.trim() || 'en',
        timezone: $('subTz').value.trim() || 'UTC'
      });
      toast('Subscriber saved');
      refreshAll();
    } catch (e) { toast(e.message); }
  });

  $('btnDlqDryRun').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/dlq/replay', { dryRun: true });
      toast(`DLQ Dry-Run: ${res.matchedCount} delivery(ies) matched`);
    } catch (e) { toast(e.message); }
  });
  $('btnDlqBulkReplay').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/dlq/replay', { dryRun: false });
      toast(`DLQ Replayed: ${res.succeeded} succeeded, ${res.failed} failed`);
      refreshAll();
    } catch (e) { toast(e.message); }
  });
  $('btnClearSandbox').addEventListener('click', async () => {
    try {
      await api('DELETE', '/api/sandbox');
      toast('Sandbox sink cleared');
      refreshAll();
    } catch (e) { toast(e.message); }
  });

  $('btnCreateToken').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/tokens', {
        name: $('tokName').value.trim() || 'API Token',
        role: $('tokRole').value,
        subscriberId: $('tokSubPin').value.trim() || null
      });
      $('newTokenBox').style.display = 'block';
      $('newTokenBox').textContent = `Copy now (shown once):\n${res.token}`;
      toast('API token created');
      refreshAll();
    } catch (e) { toast(e.message); }
  });

  async function downloadWithAuth(url, filename) {
    try {
      const res = await fetch(url, { headers: { Authorization: `Bearer ${state.apiKey}` } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      if (!filename) {
        window.open(objUrl, '_blank', 'noopener');
        return;
      }
      const a = document.createElement('a');
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (e) { toast(e.message); }
  }

  $('btnExportCsv').addEventListener('click', () => downloadWithAuth('/api/exports/deliveries.csv', 'notifyforge-deliveries.csv'));
  $('btnExportHtml').addEventListener('click', () => downloadWithAuth('/api/exports/report.html', null));
  $('btnExportForensic').addEventListener('click', () => downloadWithAuth('/api/exports/forensic.json', 'notifyforge-forensic.json'));
  $('btnExportMetrics').addEventListener('click', () => downloadWithAuth('/metrics', null));

  // Delegated dynamic actions
  document.body.addEventListener('click', async (e) => {
    const t = e.target;
    try {
      if (t.dataset.replay) {
        await api('POST', `/api/deliveries/${encodeURIComponent(t.dataset.replay)}/replay`, {});
        toast('Delivery replayed');
        refreshAll();
      } else if (t.dataset.toggleWf) {
        await api('PATCH', `/api/workflows/${encodeURIComponent(t.dataset.toggleWf)}`, { enabled: t.dataset.enabled !== 'true' });
        toast('Workflow updated');
        refreshAll();
      } else if (t.dataset.pubTpl) {
        await api('POST', `/api/templates/${encodeURIComponent(t.dataset.pubTpl)}/publish`, { version: Number(t.dataset.pubVer) });
        toast('Draft template published');
        refreshAll();
      } else if (t.dataset.flushDig) {
        const res = await api('POST', `/api/digests/${encodeURIComponent(t.dataset.flushDig)}/flush`, {});
        toast(`Digest flushed (${(res.deliveries || []).length} deliveries)`);
        refreshAll();
      } else if (t.dataset.portalSub) {
        const res = await api('POST', `/api/subscribers/${encodeURIComponent(t.dataset.portalSub)}/portal-link`, {});
        const box = $('portalLinkBanner');
        box.style.display = 'block';
        box.innerHTML = `Signed Zero-Leakage Portal URL for <strong>${esc(res.subscriberId)}</strong>:<br/><a href="${esc(res.portalUrl)}" target="_blank" rel="noopener" style="color:#22d3ee">${esc(res.portalUrl)}</a>`;
        toast('Signed Preference & Inbox Portal link generated');
      } else if (t.dataset.revokeSub) {
        await api('POST', `/api/subscribers/${encodeURIComponent(t.dataset.revokeSub)}/revoke-tokens`, {});
        toast('All previous portal & unsubscribe tokens revoked');
        refreshAll();
      } else if (t.dataset.simFail) {
        await api('PATCH', `/api/providers/${encodeURIComponent(t.dataset.simFail)}`, { simulateFailure: t.dataset.cur !== '1' });
        toast('Provider outage simulation toggled');
        refreshAll();
      } else if (t.dataset.resetCb) {
        await api('POST', `/api/providers/${encodeURIComponent(t.dataset.resetCb)}/reset-circuit`, {});
        toast('Circuit breaker reset to CLOSED');
        refreshAll();
      } else if (t.dataset.rotSec) {
        const res = await api('POST', `/api/providers/${encodeURIComponent(t.dataset.rotSec)}/rotate-secret`, {});
        toast(`Secret rotated (dual-secret active): ${res.newSecret.slice(0, 14)}...`);
        refreshAll();
      } else if (t.dataset.delTok) {
        await api('DELETE', `/api/tokens/${encodeURIComponent(t.dataset.delTok)}`);
        toast('API token revoked');
        refreshAll();
      }
    } catch (err) {
      toast(err.message);
    }
  });

  connectSse();
  refreshAll();
})();
