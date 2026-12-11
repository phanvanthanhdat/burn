(() => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  const contentEl = document.getElementById('portalContent');
  const scopeBadge = document.getElementById('portalScopeBadge');

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async function portalApi(method, path, body = null) {
    const init = {
      method,
      headers: { 'Content-Type': 'application/json', 'X-Portal-Token': token }
    };
    if (body) init.body = JSON.stringify({ ...body, token });
    const res = await fetch(path, init);
    const data = await res.json();
    if (!res.ok) throw new Error(data?.error?.message || `HTTP ${res.status}`);
    return data;
  }

  function render(data) {
    const inc = data.incident;
    const scope = data.scope || {};
    const perms = scope.permissions || [];
    scopeBadge.textContent = `Scoped to ${inc.incidentKey} • ${scope.responderName || 'Responder'}`;
    scopeBadge.className = 'pill pill-ok';

    const sevClass = `sev-${inc.severity.toLowerCase()}`;
    const statusClass = `status-${inc.status}`;

    contentEl.innerHTML = `
      <div class="portal-inc-head">
        <div>
          <div class="badges-row">
            <span class="pill ${sevClass}">${esc(inc.severity)}</span>
            <span class="pill ${statusClass}">${esc(inc.status.toUpperCase())}</span>
            <span class="pill pill-muted">${esc(inc.incidentKey)}</span>
            <span class="pill pill-muted">${esc(inc.serviceName)}</span>
          </div>
          <h1 style="margin:10px 0 6px;font-size:1.35rem;">${esc(inc.title)}</h1>
          <p class="muted" style="margin:0;">${esc(inc.description || 'No additional description provided.')}</p>
        </div>
        ${inc.runbookUrl ? `<a class="btn btn-ghost" href="${esc(inc.runbookUrl)}" target="_blank" rel="noopener">Open Runbook</a>` : ''}
      </div>

      <div class="kpi-grid" style="margin:16px 0;">
        <div class="kpi-card"><div class="kpi-label">Grouped Alerts</div><div class="kpi-val">${esc(inc.alertCount)}</div></div>
        <div class="kpi-card"><div class="kpi-label">MTTA</div><div class="kpi-val">${inc.mttaSeconds != null ? `${inc.mttaSeconds}s` : 'Pending'}</div></div>
        <div class="kpi-card"><div class="kpi-label">MTTR</div><div class="kpi-val">${inc.mttrSeconds != null ? `${inc.mttrSeconds}s` : 'Active'}</div></div>
        <div class="kpi-card"><div class="kpi-label">Ack SLA Due</div><div class="kpi-val mono" style="font-size:0.85rem;">${esc((inc.ackSlaDueAt || '').replace('T', ' ').slice(0, 19))}</div></div>
      </div>

      <div class="action-bar" style="margin-bottom:18px;">
        ${inc.status === 'triggered' && perms.includes('acknowledge') ? `<button class="btn btn-warn" id="btnPortalAck">Acknowledge</button>` : ''}
        ${inc.status !== 'resolved' && perms.includes('snooze') ? `<button class="btn btn-ghost" id="btnPortalSnooze">Snooze 30m</button>` : ''}
        ${inc.status !== 'resolved' && perms.includes('resolve') ? `<button class="btn btn-ok" id="btnPortalResolve">Resolve Incident</button>` : ''}
      </div>

      ${perms.includes('note') ? `
        <form id="portalNoteForm" class="inline-form" style="margin-bottom:18px;">
          <input type="text" id="portalNoteInput" placeholder="Post responder update or mitigation note..." required />
          <button type="submit" class="btn btn-primary">Post Note</button>
        </form>
      ` : ''}

      <h3 style="margin:14px 0 8px;">Incident Timeline</h3>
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

    document.getElementById('btnPortalAck')?.addEventListener('click', () => runAction('acknowledge'));
    document.getElementById('btnPortalSnooze')?.addEventListener('click', () => runAction('snooze', { minutes: 30 }));
    document.getElementById('btnPortalResolve')?.addEventListener('click', () => runAction('resolve', { note: 'Mitigated and verified via Responder Portal' }));
    document.getElementById('portalNoteForm')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const input = document.getElementById('portalNoteInput');
      const text = input.value.trim();
      if (!text) return;
      await runAction('note', { text });
      input.value = '';
    });
  }

  async function runAction(action, extra = {}) {
    try {
      await portalApi('POST', '/api/portal/action', { action, ...extra });
      await load();
    } catch (err) {
      alert(`Action failed: ${err.message}`);
    }
  }

  async function load() {
    if (!token) {
      scopeBadge.textContent = 'Missing Portal Token';
      scopeBadge.className = 'pill sev-p1';
      contentEl.innerHTML = '<div class="empty-state">Access denied: a signed Responder Portal token is required (?token=...).</div>';
      return;
    }
    try {
      const data = await portalApi('GET', `/api/portal/view?token=${encodeURIComponent(token)}`);
      render(data);
    } catch (err) {
      scopeBadge.textContent = 'Token Rejected';
      scopeBadge.className = 'pill sev-p1';
      contentEl.innerHTML = `<div class="empty-state">Unable to verify scoped responder token: ${esc(err.message)}</div>`;
    }
  }

  load();
})();
