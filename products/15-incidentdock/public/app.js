(() => {
  const state = {
    apiKey: document.getElementById('apiKeyInput').value.trim(),
    data: null,
    selectedIncidentId: null,
    sse: null,
    activeView: 'command'
  };

  const VIEW_META = {
    command: ['Command Center', 'Zero-per-seat-tax on-call rotations, multi-tier escalations, alert dedup & blameless postmortems'],
    incidents: ['Incidents & Timeline', 'Filter incidents, inspect deduplicated alert counts, generate Responder Portal links & postmortems'],
    schedules: ['On-Call Schedules', 'IANA timezone rotations, shift overrides, 7-day shift timelines & RFC 5545 .ics calendar feeds'],
    escalation: ['Escalation & Routing', 'Multi-tier escalation policies, zero-eval routing AST rules & maintenance suppression'],
    postmortems: ['Postmortems & SLA', '1-click blameless postmortems, action item tracking & responder burnout fairness'],
    integrations: ['Integrations & RBAC', 'Alertmanager ingest, Slack/Discord/HMAC webhooks with dual-secret rotation & scoped API tokens'],
    audit: ['Audit & Exports', 'SHA-256 hash-chained audit ledger, formula-safe CSV, A4 SLA report & Prometheus metrics']
  };

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(el._t);
    el._t = setTimeout(() => { el.style.display = 'none'; }, 3200);
  }

  async function api(method, path, body = null) {
    const headers = { Authorization: `Bearer ${state.apiKey}` };
    const init = { method, headers };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(path, init);
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = text; }
    if (!res.ok) {
      throw new Error(json?.error?.message || `HTTP ${res.status}`);
    }
    return json;
  }

  function serviceName(id) {
    const s = state.data?.services?.find((x) => x.id === id);
    return s ? s.name : id;
  }

  function responderName(id) {
    const r = state.data?.responders?.find((x) => x.id === id);
    return r ? r.name : id || 'Unassigned';
  }

  function switchView(view) {
    state.activeView = view;
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    document.querySelectorAll('.view-panel').forEach((p) => p.classList.toggle('active', p.id === `view-${view}`));
    const [title, sub] = VIEW_META[view] || ['IncidentDock', ''];
    document.getElementById('viewTitle').textContent = title;
    document.getElementById('viewSub').textContent = sub;
    if (view === 'audit') loadAudit();
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const statusEl = document.getElementById('sseStatus');
    const sse = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = sse;
    sse.addEventListener('connected', () => {
      statusEl.textContent = 'SSE: Live';
      statusEl.className = 'pill pill-ok';
    });
    ['incident.triggered', 'incident.deduped', 'incident.acknowledged', 'incident.escalated', 'incident.resolved', 'postmortem.updated', 'schedule.updated'].forEach((ev) => {
      sse.addEventListener(ev, () => {
        refresh();
      });
    });
    sse.onerror = () => {
      statusEl.textContent = 'SSE: Reconnecting';
      statusEl.className = 'pill pill-warn';
    };
  }

  async function refresh() {
    try {
      const data = await api('GET', '/api/bootstrap');
      state.data = data;
      renderAll();
    } catch (err) {
      showToast(`Load failed: ${err.message}`);
    }
  }

  function renderAll() {
    const d = state.data;
    if (!d) return;
    const a = d.analytics;

    document.getElementById('badgeOpen').textContent = String(a.openCount);

    document.getElementById('kpiGrid').innerHTML = `
      <div class="kpi-card"><div class="kpi-label">Open Incidents</div><div class="kpi-val">${a.openCount} <span class="muted" style="font-size:0.8rem;">(${a.triggeredCount} unacked)</span></div></div>
      <div class="kpi-card"><div class="kpi-label">Avg MTTA / MTTR</div><div class="kpi-val">${a.mttaSecondsAvg}s / ${a.mttrSecondsAvg}s</div></div>
      <div class="kpi-card"><div class="kpi-label">Ack SLA Compliance</div><div class="kpi-val">${a.ackSlaCompliancePct}%</div></div>
      <div class="kpi-card"><div class="kpi-label">Alert Noise Reduction</div><div class="kpi-val">${a.noiseReductionPct}%</div></div>
      <div class="kpi-card"><div class="kpi-label">Alerts Grouped / Total</div><div class="kpi-val">${a.alertsDeduplicated + a.alertsSuppressed} / ${a.alertsIngested}</div></div>
      <div class="kpi-card"><div class="kpi-label">Postmortems Published</div><div class="kpi-val">${a.postmortemsPublished} / ${a.postmortemsTotal}</div></div>
    `;

    // Populate dropdowns
    const svcOpts = d.services.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join('');
    document.getElementById('trigService').innerHTML = svcOpts;
    document.getElementById('mwService').innerHTML = `<option value="*">All Services</option>${svcOpts}`;
    document.getElementById('ovrSchedule').innerHTML = d.schedules.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join('');
    document.getElementById('ovrResponder').innerHTML = d.responders.map((r) => `<option value="${esc(r.id)}">${esc(r.name)} (${esc(r.role)})</option>`).join('');
    if (!document.getElementById('schResponders').value && d.responders.length) {
      document.getElementById('schResponders').value = d.responders.slice(0, 3).map((r) => r.id).join(',');
    }

    // Live On-Call Now
    document.getElementById('onCallNowList').innerHTML = d.onCallNow.map((oc) => `
      <div class="shift-seg ${oc.sourceType === 'override' ? 'override' : ''}" style="margin-bottom:8px;">
        <div>
          <strong>${esc(oc.scheduleName)}</strong>
          <div class="muted" style="font-size:0.78rem;">${esc(oc.sourceType.toUpperCase())}: ${esc(oc.sourceName)} (${esc(oc.timeZone)})</div>
        </div>
        <div style="text-align:right;">
          <span class="pill pill-ok">${esc(oc.responderName)}</span>
        </div>
      </div>
    `).join('') || '<div class="empty-state">No active schedules</div>';

    // Active Incidents table
    const activeIncs = d.incidents.filter((i) => i.status !== 'resolved');
    document.getElementById('activeIncidentsTable').innerHTML = renderIncidentsTable(activeIncs, true);

    renderFilteredIncidents();
    if (state.selectedIncidentId) {
      const sel = d.incidents.find((i) => i.id === state.selectedIncidentId);
      if (sel) renderIncidentDetail(sel);
    }

    renderSchedules();
    renderEscalationAndRouting();
    renderPostmortemsAndBurnout();
    renderIntegrations();
  }

  function renderIncidentsTable(list, compact = false) {
    if (!list.length) return '<div class="empty-state">No incidents matching filter.</div>';
    return `<table>
      <thead><tr>
        <th>Key</th><th>Sev</th><th>Status</th><th>Service</th><th>Title</th><th>Alerts</th><th>Actions</th>
      </tr></thead>
      <tbody>
        ${list.map((inc) => `
          <tr>
            <td class="mono"><a href="#" class="inc-select" data-id="${esc(inc.id)}" style="color:var(--accent);">${esc(inc.incidentKey)}</a></td>
            <td><span class="pill sev-${inc.severity.toLowerCase()}">${esc(inc.severity)}</span></td>
            <td><span class="pill status-${esc(inc.status)}">${esc(inc.status.toUpperCase())}</span></td>
            <td>${esc(serviceName(inc.serviceId))}</td>
            <td>${esc(inc.title)}</td>
            <td><span class="pill pill-muted">${inc.alertCount}x</span></td>
            <td>
              <div class="action-bar">
                ${inc.status === 'triggered' ? `<button class="btn btn-warn btn-sm act-ack" data-id="${esc(inc.id)}">Ack</button>` : ''}
                ${inc.status !== 'resolved' ? `<button class="btn btn-ghost btn-sm act-esc" data-id="${esc(inc.id)}">Escalate</button>` : ''}
                ${inc.status !== 'resolved' ? `<button class="btn btn-ok btn-sm act-res" data-id="${esc(inc.id)}">Resolve</button>` : ''}
                ${!compact ? `<button class="btn btn-ghost btn-sm inc-select" data-id="${esc(inc.id)}">Inspect</button>` : ''}
              </div>
            </td>
          </tr>
        `).join('')}
      </tbody>
    </table>`;
  }

  function renderFilteredIncidents() {
    if (!state.data) return;
    const status = document.getElementById('filterStatus').value;
    const sev = document.getElementById('filterSeverity').value;
    const q = document.getElementById('filterSearch').value.trim().toLowerCase();
    let list = state.data.incidents;
    if (status !== 'all') list = list.filter((i) => i.status === status);
    if (sev !== 'all') list = list.filter((i) => i.severity === sev);
    if (q) list = list.filter((i) => i.title.toLowerCase().includes(q) || i.incidentKey.toLowerCase().includes(q));
    document.getElementById('allIncidentsTable').innerHTML = renderIncidentsTable(list, false);
  }

  function renderIncidentDetail(inc) {
    state.selectedIncidentId = inc.id;
    const el = document.getElementById('incidentDetailCard');
    el.innerHTML = `
      <div class="card-header">
        <div class="badges-row">
          <span class="pill sev-${inc.severity.toLowerCase()}">${esc(inc.severity)}</span>
          <span class="pill status-${esc(inc.status)}">${esc(inc.status.toUpperCase())}</span>
          <strong class="mono">${esc(inc.incidentKey)}</strong>
          <span>${esc(inc.title)}</span>
        </div>
        <div class="action-bar">
          ${inc.status === 'triggered' ? `<button class="btn btn-warn btn-sm act-ack" data-id="${esc(inc.id)}">Acknowledge</button>` : ''}
          ${inc.status !== 'resolved' ? `<button class="btn btn-ghost btn-sm act-snooze" data-id="${esc(inc.id)}">Snooze 30m</button>` : ''}
          ${inc.status !== 'resolved' ? `<button class="btn btn-ok btn-sm act-res" data-id="${esc(inc.id)}">Resolve</button>` : ''}
          <button class="btn btn-primary btn-sm act-portal" data-id="${esc(inc.id)}">Generate Responder Portal Link</button>
          <button class="btn btn-ghost btn-sm act-pm" data-id="${esc(inc.id)}">${inc.postmortemId ? 'Open Postmortem' : 'Generate Postmortem'}</button>
        </div>
      </div>
      <div class="muted" style="font-size:0.82rem;margin-bottom:10px;">
        Service: <strong>${esc(serviceName(inc.serviceId))}</strong> &bull;
        DedupKey: <span class="mono">${esc(inc.dedupKey)}</span> &bull;
        Grouped Alerts: <strong>${inc.alertCount}</strong> &bull;
        MTTA: <strong>${inc.mttaSeconds ?? '-'}s</strong> &bull;
        MTTR: <strong>${inc.mttrSeconds ?? '-'}s</strong>
      </div>
      <div id="portalLinkOutput" style="margin-bottom:10px;"></div>
      <form id="incNoteForm" class="inline-form" style="margin-bottom:12px;">
        <input id="incNoteText" placeholder="Add responder timeline note..." required />
        <button class="btn btn-primary btn-sm" type="submit">Add Note</button>
      </form>
      <div class="timeline-list">
        ${(inc.timeline || []).slice().reverse().map((t) => `
          <div class="timeline-item">
            <span class="mono muted">${esc((t.timestamp || '').replace('T', ' ').slice(0, 19))}</span>
            <span class="pill pill-muted">${esc(t.type)}</span>
            <span>${esc(t.message)}</span>
          </div>
        `).join('')}
      </div>
    `;
    document.getElementById('incNoteForm')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const txt = document.getElementById('incNoteText').value.trim();
      if (!txt) return;
      await api('POST', `/api/incidents/${encodeURIComponent(inc.id)}/notes`, { text: txt });
      showToast('Note appended to incident timeline');
      await refresh();
    });
  }

  async function renderSchedules() {
    const d = state.data;
    const container = document.getElementById('schedulesList');
    const blocks = [];
    for (const sch of d.schedules) {
      let segmentsHtml = '';
      try {
        const tl = await api('GET', `/api/schedules/${encodeURIComponent(sch.id)}/timeline?days=7`);
        segmentsHtml = (tl.segments || []).slice(0, 8).map((seg) => `
          <div class="shift-seg ${seg.sourceType === 'override' ? 'override' : ''}">
            <span><strong>${esc(seg.responderName)}</strong> <span class="muted">(${esc(seg.sourceType)})</span></span>
            <span class="mono muted">${esc(seg.startAt.slice(0, 16).replace('T', ' '))} &rarr; ${esc(seg.endAt.slice(0, 16).replace('T', ' '))} (${seg.durationHours}h)</span>
          </div>
        `).join('');
      } catch {
        segmentsHtml = '<div class="muted">Timeline unavailable</div>';
      }
      blocks.push(`
        <div class="card" style="margin-bottom:12px;">
          <div class="card-header">
            <div>
              <strong>${esc(sch.name)}</strong>
              <span class="pill pill-muted">${esc(sch.timeZone)}</span>
            </div>
            <a class="btn btn-ghost btn-sm" href="/api/schedules/${encodeURIComponent(sch.id)}/calendar.ics?apiKey=${encodeURIComponent(state.apiKey)}" target="_blank">Download .ICS Calendar</a>
          </div>
          <div class="shift-bar-list">${segmentsHtml}</div>
        </div>
      `);
    }
    container.innerHTML = blocks.join('') || '<div class="empty-state">No schedules configured</div>';
  }

  function renderEscalationAndRouting() {
    const d = state.data;
    document.getElementById('policiesList').innerHTML = d.escalationPolicies.map((p) => `
      <div class="timeline-item" style="flex-direction:column;align-items:flex-start;margin-bottom:8px;">
        <div><strong>${esc(p.name)}</strong> <span class="pill pill-muted">Repeats: ${p.repeatCount}x</span></div>
        <div class="muted" style="font-size:0.8rem;">
          ${p.steps.map((st, idx) => `Step ${idx + 1} (${st.delayMinutes}m): ${st.targets.map((t) => `${t.type}:${t.id}`).join(', ')}`).join(' &rarr; ')}
        </div>
      </div>
    `).join('');

    document.getElementById('maintenanceList').innerHTML = d.maintenanceWindows.map((mw) => `
      <div class="timeline-item" style="justify-content:space-between;margin-bottom:6px;">
        <div>
          <strong>${esc(mw.title)}</strong>
          <div class="mono muted" style="font-size:0.75rem;">${esc(mw.startAt.slice(0, 16))} &rarr; ${esc(mw.endAt.slice(0, 16))}</div>
        </div>
        <button class="btn btn-ghost btn-sm act-del-mw" data-id="${esc(mw.id)}">Cancel</button>
      </div>
    `).join('') || '<div class="empty-state">No active maintenance windows</div>';

    document.getElementById('rulesTable').innerHTML = `<table>
      <thead><tr><th>Priority</th><th>Name</th><th>Conditions</th><th>Actions</th><th></th></tr></thead>
      <tbody>
        ${d.routingRules.map((r) => `
          <tr>
            <td class="mono">${r.priority}</td>
            <td><strong>${esc(r.name)}</strong></td>
            <td class="mono">${esc(r.conditions.map((c) => `${c.field} ${c.op} ${JSON.stringify(c.value)}`).join(' AND '))}</td>
            <td class="mono">${esc(JSON.stringify(r.actions))}</td>
            <td><button class="btn btn-ghost btn-sm act-del-rule" data-id="${esc(r.id)}">Delete</button></td>
          </tr>
        `).join('')}
      </tbody>
    </table>`;
  }

  function renderPostmortemsAndBurnout() {
    const d = state.data;
    document.getElementById('postmortemsList').innerHTML = d.postmortems.map((pm) => `
      <div class="card" style="margin-bottom:10px;">
        <div class="card-header">
          <div>
            <span class="pill ${pm.status === 'published' ? 'pill-ok' : 'pill-warn'}">${esc(pm.status.toUpperCase())}</span>
            <strong>${esc(pm.title)}</strong>
          </div>
          <div class="action-bar">
            ${pm.status !== 'published' ? `<button class="btn btn-ok btn-sm act-pub-pm" data-id="${esc(pm.id)}">Publish</button>` : ''}
            <a class="btn btn-ghost btn-sm" href="/api/postmortems/${encodeURIComponent(pm.id)}/export.md?apiKey=${encodeURIComponent(state.apiKey)}" target="_blank">Markdown</a>
            <a class="btn btn-ghost btn-sm" href="/api/postmortems/${encodeURIComponent(pm.id)}/export.html?apiKey=${encodeURIComponent(state.apiKey)}" target="_blank">Print A4 HTML</a>
          </div>
        </div>
        <p class="muted" style="font-size:0.82rem;margin:6px 0;">${esc(pm.summary)}</p>
        <div class="timeline-list">
          ${(pm.actionItems || []).map((ai) => `
            <div class="timeline-item" style="justify-content:space-between;">
              <span><span class="pill pill-muted">${esc(ai.priority)}</span> ${esc(ai.title)} <span class="muted">(${esc(responderName(ai.ownerId))})</span></span>
              <button class="btn btn-ghost btn-sm act-toggle-ai" data-pm="${esc(pm.id)}" data-item="${esc(ai.id)}" data-next="${ai.status === 'done' ? 'open' : 'done'}">${esc(ai.status.toUpperCase())}</button>
            </div>
          `).join('')}
        </div>
      </div>
    `).join('') || '<div class="empty-state">No postmortems generated yet. Select an incident and click "Generate Postmortem".</div>';

    document.getElementById('burnoutTable').innerHTML = `<table>
      <thead><tr><th>Responder</th><th>Incidents</th><th>Pages</th><th>Off-Hours</th><th>Burnout Risk</th></tr></thead>
      <tbody>
        ${d.analytics.responderLoad.map((r) => `
          <tr>
            <td><strong>${esc(r.name)}</strong></td>
            <td>${r.incidentsHandled}</td>
            <td>${r.pagesReceived}</td>
            <td>${r.offHoursPages}</td>
            <td><span class="pill ${r.burnoutRisk === 'high' ? 'sev-p1' : r.burnoutRisk === 'moderate' ? 'pill-warn' : 'pill-ok'}">${esc(r.burnoutRisk.toUpperCase())}</span></td>
          </tr>
        `).join('')}
      </tbody>
    </table>`;
  }

  function renderIntegrations() {
    const d = state.data;
    document.getElementById('webhooksList').innerHTML = d.webhooks.map((w) => `
      <div class="timeline-item" style="justify-content:space-between;margin-bottom:6px;">
        <div>
          <strong>${esc(w.name)}</strong> <span class="pill pill-muted">${esc(w.format)}</span>
          <div class="mono muted" style="font-size:0.74rem;">${esc(w.url)}</div>
        </div>
        <div class="action-bar">
          <button class="btn btn-ghost btn-sm act-test-wh" data-id="${esc(w.id)}">Test</button>
          <button class="btn btn-ghost btn-sm act-rot-wh" data-id="${esc(w.id)}">Rotate Secret</button>
          <button class="btn btn-danger btn-sm act-del-wh" data-id="${esc(w.id)}">Delete</button>
        </div>
      </div>
    `).join('') || '<div class="empty-state">No outbound webhooks registered</div>';

    document.getElementById('tokensList').innerHTML = d.apiTokens.map((t) => `
      <div class="timeline-item" style="justify-content:space-between;margin-bottom:6px;">
        <div>
          <strong>${esc(t.name)}</strong> <span class="pill pill-muted">${esc(t.role)}</span>
          <div class="mono muted" style="font-size:0.74rem;">${esc(t.prefix)}... ${t.revoked ? '(REVOKED)' : ''}</div>
        </div>
        ${!t.revoked ? `<button class="btn btn-danger btn-sm act-rev-tok" data-id="${esc(t.id)}">Revoke</button>` : ''}
      </div>
    `).join('');
  }

  async function loadAudit() {
    try {
      const res = await api('GET', '/api/audit');
      const badge = document.getElementById('auditBadge');
      badge.textContent = res.verification.valid
        ? `CHAIN VERIFIED (${res.verification.checked} events)`
        : `TAMPER DETECTED @ seq ${res.verification.brokenAtSeq}`;
      badge.className = `pill ${res.verification.valid ? 'pill-ok' : 'sev-p1'}`;

      document.getElementById('auditTable').innerHTML = `<table>
        <thead><tr><th>Seq</th><th>Timestamp</th><th>Action</th><th>Actor</th><th>Resource</th><th>SHA-256 Prefix</th></tr></thead>
        <tbody>
          ${res.entries.slice(0, 40).map((e) => `
            <tr>
              <td class="mono">${e.seq}</td>
              <td class="mono">${esc(e.timestamp.replace('T', ' ').slice(0, 19))}</td>
              <td><strong>${esc(e.action)}</strong></td>
              <td>${esc(e.actor)}</td>
              <td class="mono">${esc(`${e.resourceType}:${e.resourceId || '-'}`)}</td>
              <td class="mono muted">${esc(e.hash.slice(0, 16))}...</td>
            </tr>
          `).join('')}
        </tbody>
      </table>`;
    } catch (err) {
      showToast(`Audit load error: ${err.message}`);
    }
  }

  // Event delegation for dynamic buttons
  document.addEventListener('click', async (ev) => {
    const t = ev.target.closest('button, a.inc-select');
    if (!t) return;

    try {
      if (t.classList.contains('nav-btn')) {
        switchView(t.dataset.view);
        return;
      }
      if (t.classList.contains('inc-select')) {
        ev.preventDefault();
        const inc = state.data?.incidents?.find((i) => i.id === t.dataset.id);
        if (inc) {
          switchView('incidents');
          renderIncidentDetail(inc);
        }
        return;
      }
      if (t.classList.contains('act-ack')) {
        await api('POST', `/api/incidents/${encodeURIComponent(t.dataset.id)}/acknowledge`, {});
        showToast('Incident acknowledged');
        await refresh();
      } else if (t.classList.contains('act-res')) {
        await api('POST', `/api/incidents/${encodeURIComponent(t.dataset.id)}/resolve`, { note: 'Resolved from IncidentDock Studio' });
        showToast('Incident resolved');
        await refresh();
      } else if (t.classList.contains('act-esc')) {
        await api('POST', `/api/incidents/${encodeURIComponent(t.dataset.id)}/escalate`, {});
        showToast('Escalated to next tier');
        await refresh();
      } else if (t.classList.contains('act-snooze')) {
        await api('POST', `/api/incidents/${encodeURIComponent(t.dataset.id)}/snooze`, { minutes: 30 });
        showToast('Incident snoozed for 30 minutes');
        await refresh();
      } else if (t.classList.contains('act-portal')) {
        const res = await api('POST', `/api/incidents/${encodeURIComponent(t.dataset.id)}/portal-link`, { responderName: 'On-Call Responder' });
        const fullUrl = `${window.location.origin}${res.portalPath}`;
        document.getElementById('portalLinkOutput').innerHTML = `
          <div class="timeline-item" style="justify-content:space-between;">
            <span class="mono" style="font-size:0.76rem;word-break:break-all;">${esc(fullUrl)}</span>
            <a class="btn btn-ok btn-sm" href="${esc(res.portalPath)}" target="_blank" rel="noopener">Open Portal</a>
          </div>`;
        showToast('Signed Responder Portal link minted');
      } else if (t.classList.contains('act-pm')) {
        await api('POST', `/api/incidents/${encodeURIComponent(t.dataset.id)}/postmortem`, {});
        showToast('Blameless postmortem ready');
        await refresh();
        switchView('postmortems');
      } else if (t.classList.contains('act-pub-pm')) {
        await api('POST', `/api/postmortems/${encodeURIComponent(t.dataset.id)}/publish`, {});
        showToast('Postmortem published');
        await refresh();
      } else if (t.classList.contains('act-toggle-ai')) {
        await api('PATCH', `/api/postmortems/${encodeURIComponent(t.dataset.pm)}/action-items/${encodeURIComponent(t.dataset.item)}`, { status: t.dataset.next });
        await refresh();
      } else if (t.classList.contains('act-del-mw')) {
        await api('DELETE', `/api/maintenance-windows/${encodeURIComponent(t.dataset.id)}`);
        showToast('Maintenance window cancelled');
        await refresh();
      } else if (t.classList.contains('act-del-rule')) {
        await api('DELETE', `/api/routing-rules/${encodeURIComponent(t.dataset.id)}`);
        showToast('Routing rule deleted');
        await refresh();
      } else if (t.classList.contains('act-test-wh')) {
        const res = await api('POST', `/api/webhooks/${encodeURIComponent(t.dataset.id)}/test`, {});
        showToast(`Webhook test: ${res.delivery?.status || 'done'} (${res.delivery?.httpStatus || res.delivery?.error || ''})`);
        await refresh();
      } else if (t.classList.contains('act-rot-wh')) {
        const res = await api('POST', `/api/webhooks/${encodeURIComponent(t.dataset.id)}/rotate-secret`, {});
        showToast(`Dual-secret rotated! New secret: ${res.signingSecret.slice(0, 14)}...`);
        await refresh();
      } else if (t.classList.contains('act-del-wh')) {
        await api('DELETE', `/api/webhooks/${encodeURIComponent(t.dataset.id)}`);
        showToast('Webhook removed');
        await refresh();
      } else if (t.classList.contains('act-rev-tok')) {
        await api('POST', `/api/tokens/${encodeURIComponent(t.dataset.id)}/revoke`, {});
        showToast('API token revoked');
        await refresh();
      }
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  });

  // Form bindings
  document.getElementById('btnReconnect').addEventListener('click', () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    connectSse();
    refresh();
  });

  document.getElementById('btnRunTick').addEventListener('click', async () => {
    const res = await api('POST', '/api/engine/tick', {});
    showToast(`Escalation tick evaluated: ${res.actions.length} transition(s)`);
    await refresh();
  });

  document.getElementById('btnQuickAlertmanager').addEventListener('click', async () => {
    const fp = `sim_${Math.floor(Date.now() / 60000)}`;
    const payload = {
      receiver: 'incidentdock',
      alerts: [
        { status: 'firing', fingerprint: fp, labels: { alertname: 'HighErrorRate', severity: 'critical', service: 'checkout-api' }, annotations: { summary: 'Checkout API 5xx error budget burn > 14x' } },
        { status: 'firing', fingerprint: fp, labels: { alertname: 'HighErrorRate', severity: 'critical', service: 'checkout-api' }, annotations: { summary: 'Checkout API 5xx error budget burn > 14x' } },
        { status: 'firing', fingerprint: fp, labels: { alertname: 'HighErrorRate', severity: 'critical', service: 'checkout-api' }, annotations: { summary: 'Checkout API 5xx error budget burn > 14x' } }
      ]
    };
    const res = await api('POST', '/api/ingest/alertmanager', payload);
    showToast(`Alertmanager burst: ${res.created} created, ${res.deduplicated} deduplicated!`);
    await refresh();
  });

  document.getElementById('triggerIncidentForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const res = await api('POST', '/api/ingest/events', {
      serviceId: document.getElementById('trigService').value,
      severity: document.getElementById('trigSeverity').value,
      title: document.getElementById('trigTitle').value.trim(),
      dedupKey: document.getElementById('trigDedup').value.trim() || undefined,
      source: 'studio'
    });
    document.getElementById('trigTitle').value = '';
    showToast(`Event processed: ${res.outcome} (${res.incident?.incidentKey || 'suppressed'})`);
    await refresh();
  });

  document.getElementById('createScheduleForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const rIds = document.getElementById('schResponders').value.split(',').map((s) => s.trim()).filter(Boolean);
    const rotType = document.getElementById('schRotType').value;
    await api('POST', '/api/schedules', {
      name: document.getElementById('schName').value.trim(),
      timeZone: document.getElementById('schTz').value.trim() || 'UTC',
      rotationType: rotType,
      rotationHours: rotType === 'custom_hours' ? 12 : undefined,
      responderIds: rIds
    });
    document.getElementById('schName').value = '';
    showToast('On-call schedule created');
    await refresh();
  });

  document.getElementById('createOverrideForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const hours = Number(document.getElementById('ovrHours').value) || 12;
    const now = Date.now();
    await api('POST', '/api/overrides', {
      scheduleId: document.getElementById('ovrSchedule').value,
      responderId: document.getElementById('ovrResponder').value,
      startAt: new Date(now).toISOString(),
      endAt: new Date(now + hours * 3600_000).toISOString(),
      reason: document.getElementById('ovrReason').value.trim() || 'Immediate shift coverage'
    });
    document.getElementById('ovrReason').value = '';
    showToast('Shift override active');
    await refresh();
  });

  document.getElementById('createMaintenanceForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const mins = Number(document.getElementById('mwDurationMin').value) || 60;
    const now = Date.now();
    await api('POST', '/api/maintenance-windows', {
      title: document.getElementById('mwTitle').value.trim(),
      serviceIds: [document.getElementById('mwService').value],
      startAt: new Date(now).toISOString(),
      endAt: new Date(now + mins * 60_000).toISOString()
    });
    document.getElementById('mwTitle').value = '';
    showToast('Maintenance window active');
    await refresh();
  });

  document.getElementById('createRuleForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const act = document.getElementById('ruleAction').value;
    const actions = act === 'suppress' ? { suppress: true } : { setSeverity: act };
    await api('POST', '/api/routing-rules', {
      name: document.getElementById('ruleName').value.trim(),
      priority: 30,
      conditions: [{ field: document.getElementById('ruleField').value.trim(), op: document.getElementById('ruleOp').value, value: document.getElementById('ruleVal').value.trim() }],
      actions
    });
    document.getElementById('ruleName').value = '';
    showToast('Routing rule created');
    await refresh();
  });

  document.getElementById('createWebhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const res = await api('POST', '/api/webhooks', {
      name: document.getElementById('whName').value.trim(),
      url: document.getElementById('whUrl').value.trim(),
      format: document.getElementById('whFormat').value
    });
    document.getElementById('whName').value = '';
    document.getElementById('whUrl').value = '';
    showToast(`Webhook created! Secret: ${res.signingSecret.slice(0, 14)}...`);
    await refresh();
  });

  document.getElementById('createTokenForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const res = await api('POST', '/api/tokens', {
      name: document.getElementById('tokName').value.trim(),
      role: document.getElementById('tokRole').value
    });
    document.getElementById('tokName').value = '';
    document.getElementById('mintedTokenBanner').innerHTML = `
      <div class="code-block mono" style="margin-bottom:10px;border-color:var(--ok);">Copy once (plaintext shown only now): ${esc(res.plaintextToken)}</div>`;
    showToast('Scoped API token minted');
    await refresh();
  });

  document.getElementById('filterStatus').addEventListener('change', renderFilteredIncidents);
  document.getElementById('filterSeverity').addEventListener('change', renderFilteredIncidents);
  document.getElementById('filterSearch').addEventListener('input', renderFilteredIncidents);

  document.getElementById('btnVerifyAudit').addEventListener('click', loadAudit);
  document.getElementById('btnExportCsv').addEventListener('click', () => {
    window.open(`/api/exports/incidents.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('btnExportSla').addEventListener('click', () => {
    window.open(`/api/exports/sla-report.html?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('btnExportForensic').addEventListener('click', () => {
    window.open(`/api/exports/forensic-bundle.json?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });

  connectSse();
  refresh();
})();
