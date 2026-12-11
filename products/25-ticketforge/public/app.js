'use strict';

(function () {
  const state = {
    apiKey: '',
    workspace: null,
    agents: [],
    tickets: [],
    selectedTicketId: null,
    macros: [],
    sse: null
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.borderColor = isError ? '#f43f5e' : '#6366f1';
    el.classList.remove('hidden');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  async function api(path, options = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {});
    if (state.apiKey) headers['X-API-Key'] = state.apiKey;
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    const text = await res.text();
    let json = {};
    try {
      json = text ? JSON.parse(text) : {};
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      throw new Error(json.error || `HTTP ${res.status}`);
    }
    return json;
  }

  function badgeClassForPriority(p) {
    if (p === 'urgent') return 'badge-rose';
    if (p === 'high') return 'badge-amber';
    if (p === 'normal') return 'badge-indigo';
    return 'badge-slate';
  }

  function badgeClassForSla(s) {
    if (s === 'breached') return 'badge-rose';
    if (s === 'at_risk') return 'badge-amber';
    if (s === 'met') return 'badge-emerald';
    return 'badge-slate';
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    if (!state.apiKey) return;
    const pill = document.getElementById('sse-status');
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    es.addEventListener('connected', () => {
      pill.classList.add('live');
      pill.innerHTML = '<span class="dot"></span> Live SSE Connected';
    });
    ['ticket.created', 'ticket.updated', 'ticket.reply', 'ticket.collision', 'sla.warning', 'sla.breached', 'csat.submitted'].forEach(
      (ev) => {
        es.addEventListener(ev, () => {
          loadInbox();
          if (state.selectedTicketId) loadTicketDetail(state.selectedTicketId);
        });
      }
    );
    es.onerror = () => {
      pill.classList.remove('live');
      pill.innerHTML = '<span class="dot"></span> Reconnecting SSE...';
    };
  }

  async function bootstrap() {
    const boot = await fetch('/api/bootstrap').then((r) => r.json());
    state.apiKey = boot.demoCredentials.adminKey;
    document.getElementById('api-key-input').value = state.apiKey;
    await loadAll();
    connectSse();
  }

  async function loadAll() {
    const wsRes = await api('/api/workspace');
    state.workspace = wsRes.workspace;
    state.agents = wsRes.agents || [];
    document.getElementById('ws-name').textContent = state.workspace.name;
    document.getElementById('role-badge').textContent = String(wsRes.role || 'admin').toUpperCase();
    document.getElementById('portal-pin-state').textContent = state.workspace.portalPinEnabled ? 'Enabled (Scrypt)' : 'Disabled';
    document.getElementById('widget-snippet').textContent = `<script src="${location.origin}/widget/${state.workspace.publicKey}.js" async></script>`;

    await Promise.all([loadInbox(), loadMacrosAndKb()]);
  }

  async function loadInbox() {
    const q = document.getElementById('filter-search').value;
    const status = document.getElementById('filter-status').value;
    const priority = document.getElementById('filter-priority').value;
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    if (status && status !== 'all') params.set('status', status);
    if (priority && priority !== 'all') params.set('priority', priority);

    const [tRes, aRes] = await Promise.all([api(`/api/tickets?${params.toString()}`), api('/api/analytics')]);
    state.tickets = tRes.tickets || [];

    document.getElementById('inbox-kpis').innerHTML = `
      <div class="kpi-card"><div class="kpi-label">Active Queue</div><div class="kpi-value">${aRes.totals.activeOpen}</div></div>
      <div class="kpi-card"><div class="kpi-label">FRT SLA Compliance</div><div class="kpi-value">${aRes.sla.frtCompliancePct}%</div></div>
      <div class="kpi-card"><div class="kpi-label">CSAT Positive</div><div class="kpi-value">${aRes.csat.positivePct}%</div></div>
      <div class="kpi-card"><div class="kpi-label">KB Deflection Rate</div><div class="kpi-value">${aRes.knowledgeBase.deflectionRatePct}%</div></div>
    `;

    const listEl = document.getElementById('ticket-list');
    if (state.tickets.length === 0) {
      listEl.innerHTML = '<div class="empty-state">No tickets match filters.</div>';
      return;
    }

    listEl.innerHTML = state.tickets
      .map(
        (t) => `
      <div class="ticket-item ${t.id === state.selectedTicketId ? 'selected' : ''}" data-id="${esc(t.id)}">
        <div class="row-between">
          <strong>${esc(t.number)}</strong>
          <div>
            <span class="badge ${badgeClassForPriority(t.priority)}">${esc(t.priority)}</span>
            <span class="badge ${badgeClassForSla(t.sla?.frtStatus)}">FRT: ${esc(t.sla?.frtStatus || 'ok')}</span>
          </div>
        </div>
        <div style="margin:6px 0;font-weight:600">${esc(t.subject)}</div>
        <div class="row-between muted">
          <span>${esc(t.customer?.name || t.customer?.email)} (${esc(t.customer?.company || t.queue)})</span>
          <span>${esc(t.status)}</span>
        </div>
      </div>`
      )
      .join('');

    listEl.querySelectorAll('.ticket-item').forEach((node) => {
      node.addEventListener('click', () => loadTicketDetail(node.dataset.id));
    });

    if (!state.selectedTicketId && state.tickets[0]) {
      await loadTicketDetail(state.tickets[0].id);
    }
  }

  async function loadTicketDetail(ticketId) {
    state.selectedTicketId = ticketId;
    const data = await api(`/api/tickets/${encodeURIComponent(ticketId)}`);
    const t = data.ticket;

    // Send presence heartbeat for collision detection
    const pres = await api(`/api/tickets/${encodeURIComponent(ticketId)}/presence`, {
      method: 'POST',
      body: { agentId: state.agents[0]?.id || 'agt_studio', agentName: state.agents[0]?.name || 'Studio Agent', mode: 'viewing' }
    });

    const macroOpts = (state.macros || [])
      .map((m) => `<option value="${esc(m.id)}">${esc(m.name)} (${esc(m.shortcut || m.category)})</option>`)
      .join('');
    const agentOpts = state.agents
      .map((a) => `<option value="${esc(a.id)}" ${t.assigneeId === a.id ? 'selected' : ''}>${esc(a.name)}</option>`)
      .join('');
    const mergeOpts = state.tickets
      .filter((x) => x.id !== t.id && x.status !== 'closed')
      .map((x) => `<option value="${esc(x.id)}">${esc(x.number)} - ${esc(x.subject.slice(0, 40))}</option>`)
      .join('');

    const detail = document.getElementById('ticket-detail');
    detail.innerHTML = `
      ${
        pres.collisionWarning
          ? `<div class="collision-banner">COLLISION WARNING: Also viewing this ticket: ${pres.activeViewers
              .map((v) => `${esc(v.agentName)} (${esc(v.mode)})`)
              .join(', ')}</div>`
          : ''
      }
      <div class="row-between">
        <div>
          <span class="badge badge-indigo">${esc(t.number)}</span>
          <span class="badge ${badgeClassForPriority(t.priority)}">${esc(t.priority)}</span>
          <span class="badge ${badgeClassForSla(t.sla?.frtStatus)}">FRT: ${esc(t.sla?.frtStatus)}</span>
          <span class="badge ${badgeClassForSla(t.sla?.resolutionStatus)}">RES: ${esc(t.sla?.resolutionStatus)}</span>
        </div>
        <button class="btn btn-sm btn-ghost" id="btn-ticket-magic">Copy Customer Link</button>
      </div>
      <h2 style="margin:10px 0 4px">${esc(t.subject)}</h2>
      <div class="muted">${esc(t.customer?.name)} &lt;${esc(t.customer?.email)}&gt; • ${esc(t.customer?.company || 'No company')} • Queue: ${esc(t.queue)} • Tags: ${esc((t.tags || []).join(', ') || 'none')}</div>

      <div class="row-inline" style="margin-top:12px;flex-wrap:wrap">
        <select id="detail-status" style="width:auto">
          ${['open', 'pending', 'on_hold', 'solved', 'closed']
            .map((s) => `<option value="${s}" ${t.status === s ? 'selected' : ''}>${s}</option>`)
            .join('')}
        </select>
        <select id="detail-assignee" style="width:auto">
          <option value="">Unassigned</option>
          ${agentOpts}
        </select>
        <button class="btn btn-sm" id="btn-save-ticket-meta">Update</button>
        <select id="detail-macro" style="width:auto"><option value="">Apply Macro...</option>${macroOpts}</select>
        <button class="btn btn-sm btn-primary" id="btn-apply-macro">Run Macro</button>
        ${
          mergeOpts
            ? `<select id="detail-merge" style="width:auto"><option value="">Merge Ticket...</option>${mergeOpts}</select>
               <button class="btn btn-sm btn-ghost" id="btn-merge-ticket">Merge</button>`
            : ''
        }
      </div>

      <div class="msg-list">
        ${(t.messages || [])
          .map(
            (m) => `
          <div class="msg-bubble ${esc(m.authorType)} ${esc(m.visibility)}">
            <div class="msg-meta">
              <strong>${esc(m.authorName)} ${m.visibility === 'internal' ? '(INTERNAL WHISPER - HIDDEN FROM CUSTOMER)' : ''}</strong>
              <span>${new Date(m.createdAt).toLocaleString()}</span>
            </div>
            <div style="white-space:pre-wrap;font-size:13px">${esc(m.body)}</div>
          </div>`
          )
          .join('')}
      </div>

      <form id="form-reply" class="form-stack">
        <div class="row-between">
          <label style="flex-direction:row;align-items:center;gap:6px">
            <span>Reply Mode:</span>
            <select name="visibility" style="width:auto">
              <option value="public">Public Reply (Customer Visible)</option>
              <option value="internal">Internal Whisper Note (Agent Only)</option>
            </select>
          </label>
          <span class="muted">v${t.version} (${t.messages.length} msgs)</span>
        </div>
        <textarea name="body" rows="3" required placeholder="Write a public reply or internal whisper note..."></textarea>
        <button class="btn btn-primary" type="submit">Send Message</button>
      </form>
    `;

    document.getElementById('btn-save-ticket-meta').onclick = async () => {
      await api(`/api/tickets/${encodeURIComponent(t.id)}`, {
        method: 'PATCH',
        body: {
          status: document.getElementById('detail-status').value,
          assigneeId: document.getElementById('detail-assignee').value || null
        }
      });
      showToast(`Updated ${t.number}`);
      await loadInbox();
      await loadTicketDetail(t.id);
    };

    document.getElementById('btn-apply-macro').onclick = async () => {
      const macroId = document.getElementById('detail-macro').value;
      if (!macroId) return;
      await api(`/api/tickets/${encodeURIComponent(t.id)}/apply-macro`, {
        method: 'POST',
        body: { macroId }
      });
      showToast('Macro applied!');
      await loadInbox();
      await loadTicketDetail(t.id);
    };

    const mergeBtn = document.getElementById('btn-merge-ticket');
    if (mergeBtn) {
      mergeBtn.onclick = async () => {
        const secId = document.getElementById('detail-merge').value;
        if (!secId) return;
        await api(`/api/tickets/${encodeURIComponent(t.id)}/merge`, {
          method: 'POST',
          body: { secondaryTicketId: secId }
        });
        showToast('Tickets merged!');
        await loadInbox();
        await loadTicketDetail(t.id);
      };
    }

    document.getElementById('btn-ticket-magic').onclick = async () => {
      const res = await api('/api/portal-links', { method: 'POST', body: { ticketId: t.id } });
      const fullUrl = `${location.origin}${res.portalUrl}`;
      if (navigator.clipboard) navigator.clipboard.writeText(fullUrl).catch(() => {});
      showToast(`Customer link issued: ${res.portalUrl}`);
    };

    document.getElementById('form-reply').onsubmit = async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      await api(`/api/tickets/${encodeURIComponent(t.id)}/messages`, {
        method: 'POST',
        body: {
          visibility: fd.get('visibility'),
          body: fd.get('body'),
          expectedMessageCount: t.messages.length
        }
      });
      showToast('Message sent');
      await loadInbox();
      await loadTicketDetail(t.id);
    };
  }

  async function loadSlaView() {
    const res = await api('/api/sla-policies');
    document.getElementById('sla-policies-list').innerHTML = (res.slaPolicies || [])
      .map(
        (p) => `
      <div class="list-item">
        <div class="row-between">
          <strong>${esc(p.name)}</strong>
          <span class="badge badge-indigo">${esc(p.businessHours?.mode)} • ${esc(p.businessHours?.timeZone)}</span>
        </div>
        <div class="muted" style="margin-top:4px">
          Tiers: ${esc((p.tiers || []).join(', '))} | Urgent FRT/Res: ${p.targets?.urgent?.frtMinutes}m / ${p.targets?.urgent?.resolutionMinutes}m | Normal: ${p.targets?.normal?.frtMinutes}m / ${p.targets?.normal?.resolutionMinutes}m
        </div>
      </div>`
      )
      .join('');
  }

  async function loadTriageView() {
    const res = await api('/api/triage-rules');
    document.getElementById('triage-rules-list').innerHTML = (res.triageRules || [])
      .map(
        (r) => `
      <div class="list-item">
        <div class="row-between">
          <strong>#${r.order} ${esc(r.name)}</strong>
          <div>
            <span class="badge badge-slate">Hits: ${r.hitCount || 0}</span>
            <button class="btn btn-sm btn-danger" data-del-rule="${esc(r.id)}">Delete</button>
          </div>
        </div>
        <div class="muted" style="margin-top:4px">Match ${esc(r.matchMode)}: ${esc(JSON.stringify(r.conditions))} -> ${esc(JSON.stringify(r.actions))}</div>
      </div>`
      )
      .join('');
    document.querySelectorAll('[data-del-rule]').forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/triage-rules/${encodeURIComponent(btn.dataset.delRule)}`, { method: 'DELETE' });
        showToast('Rule deleted');
        loadTriageView();
      };
    });
  }

  async function loadMacrosAndKb() {
    const [mRes, kRes] = await Promise.all([api('/api/macros'), api('/api/kb')]);
    state.macros = mRes.macros || [];
    document.getElementById('macros-list').innerHTML = state.macros
      .map(
        (m) => `
      <div class="list-item">
        <div class="row-between"><strong>${esc(m.name)}</strong><span class="badge badge-indigo">${esc(m.shortcut || m.category)} • Used ${m.usageCount || 0}x</span></div>
        <div class="muted" style="margin-top:4px">${esc((m.actions?.replyBody || '').slice(0, 110))}...</div>
      </div>`
      )
      .join('');
    document.getElementById('kb-list').innerHTML = (kRes.articles || [])
      .map(
        (a) => `
      <div class="list-item">
        <div class="row-between"><strong>${esc(a.title)}</strong><span class="badge badge-emerald">${a.deflectedCount || 0} deflected</span></div>
        <div class="muted">${esc(a.category)} • Tags: ${esc((a.tags || []).join(', '))}</div>
      </div>`
      )
      .join('');
  }

  async function loadTeamView() {
    const [aRes, pRes] = await Promise.all([api('/api/agents'), api('/api/portal-links')]);
    state.agents = aRes.agents || [];
    document.getElementById('agents-list').innerHTML = state.agents
      .map(
        (a) => `
      <div class="list-item">
        <div class="row-between"><strong>${esc(a.name)}</strong><span class="badge badge-indigo">weight ${a.weight}</span></div>
        <div class="muted">${esc(a.email)} • Queues: ${esc((a.queues || []).join(', '))}</div>
      </div>`
      )
      .join('');

    document.getElementById('portal-links-list').innerHTML = (pRes.portalLinks || [])
      .slice(-8)
      .reverse()
      .map(
        (l) => `
      <div class="list-item row-between">
        <div>
          <strong>${esc(l.customerEmail)}</strong> <span class="badge ${l.revoked ? 'badge-rose' : 'badge-emerald'}">${l.revoked ? 'revoked' : l.type}</span>
          <div class="muted">JTI: ${esc(l.id)}</div>
        </div>
        ${!l.revoked ? `<button class="btn btn-sm btn-danger" data-revoke-jti="${esc(l.id)}">Revoke</button>` : ''}
      </div>`
      )
      .join('');

    document.querySelectorAll('[data-revoke-jti]').forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/portal-links/${encodeURIComponent(btn.dataset.revokeJti)}/revoke`, { method: 'POST' });
        showToast('Portal link revoked immediately');
        loadTeamView();
      };
    });
  }

  async function loadAnalyticsView() {
    const a = await api('/api/analytics');
    document.getElementById('analytics-kpis').innerHTML = `
      <div class="kpi-card"><div class="kpi-label">Total Tickets</div><div class="kpi-value">${a.totals.tickets}</div></div>
      <div class="kpi-card"><div class="kpi-label">Avg / p95 FRT (min)</div><div class="kpi-value">${a.sla.avgFrtMinutes} / ${a.sla.p95FrtMinutes}</div></div>
      <div class="kpi-card"><div class="kpi-label">Resolution SLA</div><div class="kpi-value">${a.sla.resolutionCompliancePct}%</div></div>
      <div class="kpi-card"><div class="kpi-label">Jain Fairness Index</div><div class="kpi-value">${a.fairnessIndex}</div></div>
    `;
    document.getElementById('analytics-agents').innerHTML = (a.agentLeaderboard || [])
      .map(
        (ag) => `
      <div class="list-item">
        <div class="row-between"><strong>${esc(ag.name)}</strong><span class="badge badge-emerald">CSAT ${ag.csatAverage || '—'}★</span></div>
        <div class="muted">Assigned: ${ag.totalAssigned} | Active: ${ag.activeOpen} | Solved: ${ag.solved} | Avg FRT: ${ag.avgFrtMinutes}m</div>
      </div>`
      )
      .join('');
    document.getElementById('analytics-csat').innerHTML = `
      <div class="list-item">
        <strong>CSAT Summary:</strong> ${a.csat.responses} responses • ${a.csat.positivePct}% positive (4–5★) • Avg ${a.csat.averageRating}/5
      </div>
    `;
  }

  async function loadSecurityView() {
    const [wRes, kRes, audRes] = await Promise.all([api('/api/webhooks'), api('/api/api-keys'), api('/api/audit?limit=25')]);
    document.getElementById('webhooks-list').innerHTML = (wRes.webhooks || [])
      .map(
        (w) => `
      <div class="list-item row-between">
        <div><strong>${esc(w.url)}</strong><div class="muted">${esc(w.format)} • ${esc(w.secretPreview)}</div></div>
        <button class="btn btn-sm btn-ghost" data-rot-wh="${esc(w.id)}">Rotate Secret</button>
      </div>`
      )
      .join('');
    document.querySelectorAll('[data-rot-wh]').forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/webhooks/${encodeURIComponent(btn.dataset.rotWh)}/rotate-secret`, { method: 'POST' });
        showToast('Webhook secret rotated (dual-secret active)');
        loadSecurityView();
      };
    });

    document.getElementById('deliveries-list').innerHTML = (wRes.deliveries || [])
      .slice(0, 8)
      .map(
        (d) => `
      <div class="list-item row-between">
        <div><strong>${esc(d.event)}</strong> <span class="badge ${d.status === 'delivered' ? 'badge-emerald' : 'badge-rose'}">${esc(d.status)}</span></div>
        <button class="btn btn-sm btn-ghost" data-replay-whd="${esc(d.id)}">Replay</button>
      </div>`
      )
      .join('');
    document.querySelectorAll('[data-replay-whd]').forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/webhooks/deliveries/${encodeURIComponent(btn.dataset.replayWhd)}/replay`, { method: 'POST' });
        showToast('Delivery replayed');
        loadSecurityView();
      };
    });

    document.getElementById('api-keys-list').innerHTML = (kRes.apiKeys || [])
      .map(
        (k) => `
      <div class="list-item row-between">
        <div><strong>${esc(k.name)}</strong> <span class="badge badge-indigo">${esc(k.role)}</span><div class="muted">${esc(k.prefix)}... • ${k.active ? 'active' : 'revoked'}</div></div>
        ${k.active ? `<button class="btn btn-sm btn-danger" data-revoke-key="${esc(k.id)}">Revoke</button>` : ''}
      </div>`
      )
      .join('');
    document.querySelectorAll('[data-revoke-key]').forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/api-keys/${encodeURIComponent(btn.dataset.revokeKey)}/revoke`, { method: 'POST' });
        showToast('API key revoked');
        loadSecurityView();
      };
    });

    document.getElementById('audit-list').innerHTML = (audRes.entries || [])
      .slice(0, 12)
      .map(
        (e) => `
      <div class="list-item">
        <div class="row-between"><strong>#${e.seq} ${esc(e.action)}</strong><span class="muted">${esc(e.actor)}</span></div>
        <div class="muted">Hash: ${esc(e.hash.slice(0, 20))}...</div>
      </div>`
      )
      .join('');
  }

  // Navigation wiring
  document.getElementById('nav-tabs').addEventListener('click', (ev) => {
    const btn = ev.target.closest('.nav-btn');
    if (!btn) return;
    const view = btn.dataset.view;
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
    document.getElementById('view-title').textContent = btn.textContent;
    if (view === 'inbox') loadInbox();
    if (view === 'sla') loadSlaView();
    if (view === 'triage') loadTriageView();
    if (view === 'macros') loadMacrosAndKb();
    if (view === 'team') loadTeamView();
    if (view === 'analytics') loadAnalyticsView();
    if (view === 'security') loadSecurityView();
  });

  // Topbar & form handlers
  document.getElementById('btn-apply-key').onclick = async () => {
    state.apiKey = document.getElementById('api-key-input').value.trim();
    try {
      await loadAll();
      connectSse();
      showToast('Connected with updated API key');
    } catch (err) {
      showToast(err.message, true);
    }
  };

  document.getElementById('btn-sla-tick').onclick = async () => {
    const res = await api('/api/sla/tick', { method: 'POST', body: {} });
    showToast(`SLA Sweep: ${res.evaluatedTickets} checked, ${res.breachedCount} breached, ${res.triggeredEvents.length} alerts`);
    loadInbox();
  };

  document.getElementById('btn-refresh-inbox').onclick = () => loadInbox();
  document.getElementById('filter-status').onchange = () => loadInbox();
  document.getElementById('filter-priority').onchange = () => loadInbox();

  const modal = document.getElementById('modal-new-ticket');
  document.getElementById('btn-open-new-ticket').onclick = () => modal.classList.remove('hidden');
  document.getElementById('btn-close-modal').onclick = () => modal.classList.add('hidden');
  document.getElementById('form-new-ticket').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const res = await api('/api/tickets', {
      method: 'POST',
      body: Object.fromEntries(fd.entries())
    });
    modal.classList.add('hidden');
    ev.target.reset();
    showToast(`Created ${res.ticket.number}`);
    await loadInbox();
    await loadTicketDetail(res.ticket.id);
  };

  document.getElementById('form-sla-policy').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    await api('/api/sla-policies', {
      method: 'POST',
      body: {
        name: fd.get('name'),
        tiers: String(fd.get('tiers')).split(',').map((s) => s.trim()).filter(Boolean),
        businessHours: { mode: fd.get('mode'), timeZone: fd.get('timeZone') },
        targets: {
          urgent: { frtMinutes: Number(fd.get('urgentFrt')), resolutionMinutes: Number(fd.get('urgentRes')) },
          high: { frtMinutes: 60, resolutionMinutes: 480 },
          normal: { frtMinutes: Number(fd.get('normalFrt')), resolutionMinutes: Number(fd.get('normalRes')) },
          low: { frtMinutes: 480, resolutionMinutes: 1920 }
        }
      }
    });
    ev.target.reset();
    showToast('SLA Policy created');
    loadSlaView();
  };

  document.getElementById('form-triage-rule').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    await api('/api/triage-rules', {
      method: 'POST',
      body: {
        name: fd.get('name'),
        conditions: [{ field: fd.get('field'), operator: fd.get('operator'), value: fd.get('value') }],
        actions: {
          setPriority: fd.get('setPriority') || undefined,
          setQueue: fd.get('setQueue') || undefined,
          assignStrategy: fd.get('assignStrategy') || undefined,
          addTags: String(fd.get('addTags') || '').split(',').map((s) => s.trim()).filter(Boolean)
        }
      }
    });
    ev.target.reset();
    showToast('Triage rule saved');
    loadTriageView();
  };

  document.getElementById('form-triage-sim').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const res = await api('/api/triage-rules/simulate', { method: 'POST', body: Object.fromEntries(fd.entries()) });
    document.getElementById('triage-sim-out').textContent = JSON.stringify(res, null, 2);
  };

  document.getElementById('btn-preview-macro').onclick = async () => {
    const form = document.getElementById('form-macro');
    const tpl = form.querySelector('[name="replyBody"]').value;
    const res = await api('/api/macros/preview', { method: 'POST', body: { template: tpl, ticketId: state.selectedTicketId } });
    document.getElementById('macro-preview-out').textContent = res.rendered;
  };

  document.getElementById('form-macro').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    await api('/api/macros', {
      method: 'POST',
      body: {
        name: fd.get('name'),
        shortcut: fd.get('shortcut'),
        actions: {
          visibility: fd.get('visibility'),
          setStatus: fd.get('setStatus') || undefined,
          replyBody: fd.get('replyBody')
        }
      }
    });
    ev.target.reset();
    showToast('Macro created');
    loadMacrosAndKb();
  };

  document.getElementById('btn-kb-search').onclick = async () => {
    const q = document.getElementById('kb-search-input').value;
    const res = await api(`/api/public/kb/search?q=${encodeURIComponent(q)}`);
    document.getElementById('kb-search-results').innerHTML = (res.results || [])
      .map((r) => `<div class="list-item"><strong>${esc(r.title)}</strong> <span class="badge badge-indigo">score ${r.score}</span><div class="muted">${esc(r.excerpt)}</div></div>`)
      .join('') || '<div class="muted">No matching KB articles.</div>';
  };

  document.getElementById('form-kb').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    await api('/api/kb', {
      method: 'POST',
      body: {
        title: fd.get('title'),
        category: fd.get('category'),
        tags: String(fd.get('tags') || '').split(',').map((s) => s.trim()).filter(Boolean),
        body: fd.get('body')
      }
    });
    ev.target.reset();
    showToast('KB article published');
    loadMacrosAndKb();
  };

  document.getElementById('form-agent').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    await api('/api/agents', {
      method: 'POST',
      body: {
        name: fd.get('name'),
        email: fd.get('email'),
        queues: String(fd.get('queues') || '').split(',').map((s) => s.trim()).filter(Boolean),
        weight: Number(fd.get('weight')) || 1
      }
    });
    ev.target.reset();
    showToast('Agent added');
    loadTeamView();
  };

  document.getElementById('btn-enable-pin').onclick = async () => {
    const pin = document.getElementById('portal-pin-input').value.trim();
    await api('/api/workspace/portal-pin', { method: 'PATCH', body: { enabled: true, pin } });
    document.getElementById('portal-pin-state').textContent = 'Enabled (Scrypt)';
    showToast('Portal PIN enabled');
  };

  document.getElementById('btn-disable-pin').onclick = async () => {
    await api('/api/workspace/portal-pin', { method: 'PATCH', body: { enabled: false } });
    document.getElementById('portal-pin-state').textContent = 'Disabled';
    showToast('Portal PIN disabled');
  };

  document.getElementById('form-portal-link').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const res = await api('/api/portal-links', { method: 'POST', body: { customerEmail: fd.get('customerEmail') } });
    showToast(`Issued portal link: ${res.portalUrl}`);
    loadTeamView();
  };

  // Exports
  function openExport(path) {
    window.open(`${path}?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  }
  document.getElementById('btn-export-tickets-csv').onclick = () => openExport('/api/exports/tickets.csv');
  document.getElementById('btn-export-audit-csv').onclick = () => openExport('/api/exports/audit.csv');
  document.getElementById('btn-export-report-html').onclick = () => openExport('/api/exports/sla-report.html');
  document.getElementById('btn-export-forensic').onclick = () => openExport('/api/exports/forensic.json');

  // Security forms
  document.getElementById('form-webhook').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/webhooks', {
        method: 'POST',
        body: {
          url: fd.get('url'),
          format: fd.get('format'),
          events: String(fd.get('events') || '*').split(',').map((s) => s.trim()).filter(Boolean)
        }
      });
      ev.target.reset();
      showToast('Webhook registered');
      loadSecurityView();
    } catch (err) {
      showToast(err.message, true);
    }
  };

  document.getElementById('form-api-key').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const res = await api('/api/api-keys', { method: 'POST', body: { name: fd.get('name'), role: fd.get('role') } });
    const banner = document.getElementById('new-key-banner');
    banner.textContent = `Save this key now (shown once): ${res.rawKey}`;
    banner.classList.remove('hidden');
    ev.target.reset();
    loadSecurityView();
  };

  document.getElementById('btn-verify-audit').onclick = async () => {
    const res = await api('/api/audit/verify');
    document.getElementById('audit-verify-out').textContent = res.valid
      ? `VERIFIED (${res.checked} entries) • Head: ${res.headHash}`
      : `TAMPERED at seq ${res.brokenAtSeq}: ${res.reason}`;
  };

  bootstrap().catch((err) => showToast(err.message, true));
})();
