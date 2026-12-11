(() => {
  'use strict';

  const state = {
    apiKey: localStorage.getItem('retainerforge_api_key') || '',
    workspace: null,
    roleRates: [],
    teamMembers: [],
    retainers: [],
    entries: [],
    timers: [],
    overages: [],
    analytics: null,
    webhooks: [],
    deliveries: [],
    keys: [],
    signingKeys: [],
    audit: null
  };

  const VIEW_META = {
    overview: ['Overview & Burn Pulse', 'Exact integer-minute retainer hours, FEFO rollover caps, overage guardrails & agency gross margins.'],
    retainers: ['Retainers & Rollover', 'Configure monthly hour caps, FEFO expiring rollover buckets, overage guardrails & Client Portal PINs.'],
    ledger: ['Time Ledger & Timers', 'Log exact integer minutes with live rounding timers and automatic overage pre-approval enforcement.'],
    overages: ['Overage Guardrails', 'Request 1-click Ed25519 client pre-approvals before billing extra retainer hours.'],
    profitability: ['Profitability & Team', 'Realized Effective Hourly Rate (EHR), internal cost waterfall & Jain workload fairness.'],
    webhooks: ['Webhooks & Embed Widget', 'SSRF-guarded dual-secret HMAC webhooks and 1-line Shadow-DOM client burn badge.'],
    security: ['Security, Keys & Audit', 'Scoped RBAC keys, zero-downtime Ed25519 rotation, offline cert verification & SHA-256 audit chain.']
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtCents(cents, currency = 'USD') {
    const val = Number(cents || 0) / 100;
    const sym = currency === 'EUR' ? '€' : currency === 'GBP' ? '£' : '$';
    return `${val < 0 ? '-' : ''}${sym}${Math.abs(val).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function fmtMin(minutes) {
    const m = Math.round(Number(minutes || 0));
    const h = Math.floor(Math.abs(m) / 60);
    const r = Math.abs(m) % 60;
    return `${m < 0 ? '-' : ''}${h}h ${String(r).padStart(2, '0')}m`;
  }

  function toast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = `toast show${isError ? ' error' : ''}`;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.className = 'toast'; }, 4200);
  }

  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (state.apiKey) headers.Authorization = `Bearer ${state.apiKey}`;
    if (opts.body && typeof opts.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, { ...opts, headers });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = (data && data.error) || `HTTP ${res.status}`;
      const err = new Error(msg);
      err.code = data?.code;
      err.details = data?.details;
      throw err;
    }
    return data;
  }

  function pacingPill(status) {
    if (status === 'exhausted') return '<span class="pill danger">Exhausted</span>';
    if (status === 'hot_burn') return '<span class="pill warn">Hot Burn</span>';
    if (status === 'under_burning') return '<span class="pill info">Under-Burning</span>';
    return '<span class="pill ok">On Pace</span>';
  }

  function switchView(viewName) {
    document.querySelectorAll('#main-nav button').forEach((b) => {
      b.classList.toggle('active', b.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((v) => {
      v.classList.toggle('active', v.id === `view-${viewName}`);
    });
    const meta = VIEW_META[viewName] || VIEW_META.overview;
    document.getElementById('view-title').textContent = meta[0];
    document.getElementById('view-subtitle').textContent = meta[1];
  }

  async function refreshAll() {
    try {
      const [ws, ret, ent, tmr, ovr, ana, wh, keys, skeys, aud] = await Promise.all([
        api('/api/workspace'),
        api('/api/retainers'),
        api('/api/entries'),
        api('/api/timers'),
        api('/api/overages'),
        api('/api/analytics'),
        api('/api/webhooks'),
        api('/api/keys'),
        api('/api/signing-keys'),
        api('/api/audit')
      ]);
      state.workspace = ws.workspace;
      state.roleRates = ws.roleRates || [];
      state.teamMembers = ws.teamMembers || [];
      state.retainers = ret.retainers || [];
      state.entries = ent.entries || [];
      state.timers = tmr.timers || [];
      state.overages = ovr.overages || [];
      state.analytics = ana;
      state.webhooks = wh.webhooks || [];
      state.deliveries = wh.deliveries || [];
      state.keys = keys.keys || [];
      state.signingKeys = skeys.keys || [];
      state.audit = aud;
      renderAll();
    } catch (err) {
      toast(`Refresh failed: ${err.message}`, true);
    }
  }

  function populateSelects() {
    const retOpts = state.retainers
      .map((r) => `<option value="${esc(r.id)}">${esc(r.clientName)} — ${esc(r.name)}</option>`)
      .join('');
    ['entry-retainer-select', 'timer-retainer-select', 'overage-retainer-select'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = retOpts;
    });

    const widgetSel = document.getElementById('widget-retainer-select');
    if (widgetSel) {
      widgetSel.innerHTML = state.retainers
        .map((r) => `<option value="${esc(r.slug)}">${esc(r.clientName)} (${esc(r.slug)})</option>`)
        .join('');
      updateWidgetSnippet();
    }

    const memOpts = state.teamMembers
      .map((m) => `<option value="${esc(m.id)}">${esc(m.name)}</option>`)
      .join('');
    ['entry-member-select', 'timer-member-select'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = memOpts;
    });

    const roleSel = document.getElementById('entry-role-select');
    if (roleSel) {
      roleSel.innerHTML = state.roleRates
        .map((r) => `<option value="${esc(r.id)}">${esc(r.name)} (${fmtCents(r.billableRateCentsPerHour)}/hr)</option>`)
        .join('');
    }
  }

  function updateWidgetSnippet() {
    const sel = document.getElementById('widget-retainer-select');
    const pre = document.getElementById('widget-snippet');
    if (!sel || !pre) return;
    const slug = sel.value || 'acme-fintech-platform';
    const origin = window.location.origin;
    pre.textContent = `<div id="retainerforge-badge"></div>\n<script src="${origin}/widget/${slug}.js" data-target="#retainerforge-badge" async></script>`;
  }

  function renderAll() {
    document.getElementById('ws-name').textContent = state.workspace?.name || 'RetainerForge';
    document.getElementById('key-badge').textContent = state.apiKey ? `${state.apiKey.slice(0, 14)}...` : 'none';
    populateSelects();
    renderOverview();
    renderRetainers();
    renderLedger();
    renderOverages();
    renderProfitability();
    renderWebhooks();
    renderSecurity();
  }

  function renderOverview() {
    const s = state.analytics?.summary || {};
    document.getElementById('overview-kpis').innerHTML = `
      <div class="card"><div class="kpi-label">Active Retainer MRR</div><div class="kpi-value">${fmtCents(s.totalMrrCents)}</div><div class="kpi-sub">${s.activeRetainerCount || 0} active retainers</div></div>
      <div class="card"><div class="kpi-label">Blended Gross Margin</div><div class="kpi-value">${s.blendedGrossMarginPct ?? 0}%</div><div class="kpi-sub">Profit: ${fmtCents(s.totalGrossProfitCents)}</div></div>
      <div class="card"><div class="kpi-label">Blended Effective Rate</div><div class="kpi-value">${fmtCents(s.blendedEffectiveHourlyRateCents)}/hr</div><div class="kpi-sub">Portfolio utilization ${s.portfolioUtilizationPct ?? 0}%</div></div>
      <div class="card"><div class="kpi-label">Pending Overages</div><div class="kpi-value">${s.pendingOverageCount || 0}</div><div class="kpi-sub">${fmtCents(s.pendingOverageCents)} awaiting sign-off</div></div>
      <div class="card"><div class="kpi-label">Burn Risk Watch</div><div class="kpi-value">${(s.hotBurnCount || 0) + (s.exhaustedCount || 0)} Hot / ${s.underUtilizedCount || 0} Low</div><div class="kpi-sub">Team Fairness: ${s.teamFairnessIndex ?? 1}</div></div>
    `;

    document.getElementById('overview-burn-list').innerHTML = state.retainers
      .map((r) => {
        const b = r.burn || {};
        const f = r.forecast || {};
        const pct = Math.min(100, Number(b.burnPctOfIncluded || 0));
        const cls = b.burnPctOfIncluded >= 100 ? 'danger' : b.burnPctOfIncluded >= 85 ? 'warn' : 'ok';
        return `
          <div class="burn-card">
            <div class="burn-top">
              <div>
                <strong>${esc(r.clientName)}</strong> <span class="muted">— ${esc(r.name)}</span>
                <div class="muted" style="font-size:11px;margin-top:2px">
                  ${fmtMin(b.billableMinutes)} burned of ${fmtMin(b.includedCapacityMinutes)} included
                  ${b.rolloverInMinutes ? `(incl. ${fmtMin(b.rolloverInMinutes)} rollover)` : ''}
                  ${b.approvedOverageMinutes ? `+ ${fmtMin(b.approvedOverageMinutes)} approved overage` : ''}
                </div>
              </div>
              <div>${pacingPill(f.pacingStatus)}</div>
            </div>
            <div class="progress-track"><div class="progress-fill ${cls}" style="width:${pct}%"></div></div>
            <div style="display:flex;justify-content:space-between;font-size:11px;margin-top:6px" class="muted">
              <span>${b.burnPctOfIncluded ?? 0}% burned &bull; Margin ${b.grossMarginPct ?? 0}%</span>
              <span>Remaining authorized: <strong>${fmtMin(b.remainingAuthorizedMinutes)}</strong></span>
            </div>
          </div>
        `;
      })
      .join('') || '<p class="muted">No retainers configured.</p>';

    document.getElementById('overview-timers').innerHTML = state.timers.length
      ? state.timers.map((t) => {
          const ret = state.retainers.find((r) => r.id === t.retainerId);
          return `<div class="burn-card" style="display:flex;justify-content:space-between;align-items:center">
            <div><strong>${esc(ret?.clientName || t.retainerId)}</strong>: ${esc(t.description)}<div class="muted" style="font-size:11px">Started ${esc(t.startedAt)} &bull; Rounding ${esc(t.rounding)}</div></div>
            <button class="btn sm primary" data-stop-timer="${esc(t.id)}">Stop &amp; Log</button>
          </div>`;
        }).join('')
      : '<p class="muted" style="font-size:12px">No active live timers running.</p>';

    const pending = state.overages.filter((o) => o.status === 'pending');
    document.getElementById('overview-pending-overages').innerHTML = pending.length
      ? pending.map((o) => {
          const ret = state.retainers.find((r) => r.id === o.retainerId);
          return `<div class="burn-card" style="display:flex;justify-content:space-between;align-items:center;gap:10px">
            <div>
              <strong>${esc(ret?.clientName || o.retainerId)}</strong> (+${fmtMin(o.requestedMinutes)} &bull; ${fmtCents(o.estimatedTotalCents, o.currency)})
              <div class="muted" style="font-size:11px">${esc(o.reason)}</div>
            </div>
            <a class="btn sm" href="/portal?overageToken=${encodeURIComponent(o.approvalToken)}" target="_blank">Client Link</a>
          </div>`;
        }).join('')
      : '<p class="muted" style="font-size:12px">No pending overage pre-approval requests.</p>';
  }

  function renderRetainers() {
    document.getElementById('retainers-tbody').innerHTML = state.retainers
      .map((r) => {
        const b = r.burn || {};
        return `<tr>
          <td><strong>${esc(r.clientName)}</strong><br/><span class="muted">${esc(r.name)}</span></td>
          <td><span class="pill info">${esc(r.overagePolicy)}</span><br/><span class="muted" style="font-size:11px">Rollover: ${esc(r.rolloverMode)} (${fmtMin(r.rolloverCapMinutes)})</span></td>
          <td class="num">${fmtMin(b.includedCapacityMinutes)}<br/><span class="muted" style="font-size:11px">Base ${fmtMin(r.monthlyMinutes)}</span></td>
          <td class="num">${fmtMin(b.billableMinutes)} (${b.burnPctOfIncluded ?? 0}%)</td>
          <td class="num">${fmtCents(r.monthlyFeeCents, r.currency)}</td>
          <td>
            <div style="display:flex;gap:6px;flex-wrap:wrap">
              <button class="btn sm" data-portal-link="${esc(r.id)}">Portal Link</button>
              <button class="btn sm" data-stmt-html="${esc(r.id)}">A4 Statement</button>
              <button class="btn sm primary" data-close-period="${esc(r.id)}">Close Period</button>
            </div>
          </td>
        </tr>`;
      })
      .join('');
  }

  function renderLedger() {
    const retMap = new Map(state.retainers.map((r) => [r.id, r]));
    document.getElementById('active-timers-list').innerHTML = state.timers.length
      ? state.timers.map((t) => {
          const r = retMap.get(t.retainerId);
          return `<div class="burn-card" style="display:flex;justify-content:space-between;align-items:center">
            <div><strong>${esc(r?.clientName || '')}</strong> — ${esc(t.description)} <span class="pill info">${esc(t.rounding)}</span></div>
            <button class="btn sm primary" data-stop-timer="${esc(t.id)}">Stop</button>
          </div>`;
        }).join('')
      : '<p class="muted" style="font-size:12px">No active timers.</p>';

    document.getElementById('entries-tbody').innerHTML = state.entries
      .slice()
      .reverse()
      .slice(0, 60)
      .map((e) => {
        const r = retMap.get(e.retainerId);
        const pillCls = e.status === 'approved' ? 'ok' : e.status === 'voided' ? 'danger' : 'info';
        return `<tr>
          <td>${esc(e.workDate)}</td>
          <td><strong>${esc(r?.clientName || e.retainerId)}</strong><br/><span class="muted">${esc(e.memberName)} (${esc(e.roleName)})</span></td>
          <td><span class="pill muted">${esc(e.taskCategory)}</span> ${e.billable ? '' : '<span class="pill warn">Non-Billable</span>'}</td>
          <td>${esc(e.description)}${e.internalNote ? `<br/><span class="muted" style="font-size:11px">Whisper: ${esc(e.internalNote)}</span>` : ''}</td>
          <td class="num">${fmtMin(e.durationMinutes)}</td>
          <td class="num">${e.internalCostCents !== undefined ? fmtCents(e.internalCostCents) : '—'}</td>
          <td><span class="pill ${pillCls}">${esc(e.status)}</span></td>
          <td>
            ${e.status === 'logged' ? `<button class="btn sm" data-approve-entry="${esc(e.id)}">Approve</button>` : ''}
            ${e.status !== 'voided' ? `<button class="btn sm danger" data-void-entry="${esc(e.id)}">Void</button>` : ''}
          </td>
        </tr>`;
      })
      .join('');
  }

  function renderOverages() {
    const retMap = new Map(state.retainers.map((r) => [r.id, r]));
    document.getElementById('overages-tbody').innerHTML = state.overages
      .slice()
      .reverse()
      .map((o) => {
        const r = retMap.get(o.retainerId);
        const cls = o.status === 'approved' ? 'ok' : o.status === 'pending' ? 'warn' : 'danger';
        return `<tr>
          <td><strong>${esc(r?.clientName || o.retainerId)}</strong><br/><span class="muted">${esc(o.periodLabel)}</span></td>
          <td>${esc(o.reason)}${o.approvalCertificate ? `<br/><code class="muted">RFOAC1: ${esc(o.approvalCertificate.claims?.certificateId || '')}</code>` : ''}</td>
          <td class="num">${fmtMin(o.requestedMinutes)}</td>
          <td class="num">${fmtCents(o.estimatedTotalCents, o.currency)}</td>
          <td><span class="pill ${cls}">${esc(o.status)}</span></td>
          <td>
            ${o.status === 'pending' && o.approvalToken ? `<a class="btn sm primary" href="/portal?overageToken=${encodeURIComponent(o.approvalToken)}" target="_blank">1-Click Portal</a> <button class="btn sm danger" data-cancel-overage="${esc(o.id)}">Cancel</button>` : ''}
            ${o.approvalCertificate ? `<button class="btn sm" data-copy-cert="${esc(o.approvalCertificate.certificate)}">Copy Ed25519 Cert</button>` : ''}
          </td>
        </tr>`;
      })
      .join('');
  }

  function renderProfitability() {
    const a = state.analytics;
    if (!a) return;
    const s = a.summary;
    document.getElementById('profitability-kpis').innerHTML = `
      <div class="card"><div class="kpi-label">Total Period Revenue</div><div class="kpi-value">${fmtCents(s.totalRevenueCents)}</div><div class="kpi-sub">MRR ${fmtCents(s.totalMrrCents)} + Overage ${fmtCents(s.totalOverageRevenueCents)}</div></div>
      <div class="card"><div class="kpi-label">Internal Delivery Cost</div><div class="kpi-value">${fmtCents(s.totalInternalCostCents)}</div><div class="kpi-sub">${fmtMin((s.totalBillableMinutes || 0) + (s.totalNonBillableMinutes || 0))} logged</div></div>
      <div class="card"><div class="kpi-label">Gross Profit</div><div class="kpi-value">${fmtCents(s.totalGrossProfitCents)}</div><div class="kpi-sub">${s.blendedGrossMarginPct}% blended margin</div></div>
      <div class="card"><div class="kpi-label">Team Fairness Index</div><div class="kpi-value">${s.teamFairnessIndex}</div><div class="kpi-sub">1.00 = perfectly balanced</div></div>
    `;

    document.getElementById('prof-clients-tbody').innerHTML = (a.byClient || [])
      .map((c) => `<tr>
        <td><strong>${esc(c.clientName)}</strong><br/><span class="muted">${esc(c.retainerName)}</span></td>
        <td class="num">${fmtCents(c.totalRevenueCents, c.currency)}</td>
        <td class="num">${fmtCents(c.internalCostCents, c.currency)}</td>
        <td class="num"><strong>${c.grossMarginPct}%</strong> (${fmtCents(c.grossProfitCents, c.currency)})</td>
        <td class="num">${fmtCents(c.effectiveHourlyRateCents, c.currency)}/hr</td>
      </tr>`)
      .join('');

    document.getElementById('prof-team-tbody').innerHTML = (a.byMember || [])
      .map((m) => `<tr>
        <td><strong>${esc(m.memberName)}</strong></td>
        <td class="num">${fmtMin(m.billableMinutes)}</td>
        <td class="num">${fmtMin(m.nonBillableMinutes)}</td>
        <td class="num">${m.billableRatioPct}%</td>
        <td class="num">${fmtCents(m.internalCostCents)}</td>
      </tr>`)
      .join('');
  }

  function renderWebhooks() {
    document.getElementById('webhooks-list').innerHTML = state.webhooks.length
      ? state.webhooks.map((w) => `<div class="burn-card" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
          <div><strong>${esc(w.name)}</strong> <span class="pill info">${esc(w.format)}</span><br/><code class="muted">${esc(w.url)}</code></div>
          <div style="display:flex;gap:6px">
            <button class="btn sm" data-rotate-wh="${esc(w.id)}">Rotate Secret</button>
            <button class="btn sm danger" data-delete-wh="${esc(w.id)}">Delete</button>
          </div>
        </div>`).join('')
      : '<p class="muted" style="font-size:12px">No outbound webhooks registered yet.</p>';

    document.getElementById('deliveries-tbody').innerHTML = state.deliveries.length
      ? state.deliveries.map((d) => `<tr>
          <td><code>${esc(d.event)}</code></td>
          <td><code>${esc(d.url)}</code></td>
          <td><span class="pill ${d.status === 'delivered' ? 'ok' : 'danger'}">${esc(d.status)}</span></td>
          <td>${esc(d.statusCode)}</td>
          <td>${esc(d.deliveredAt)}</td>
          <td><button class="btn sm" data-replay-del="${esc(d.id)}">Replay</button></td>
        </tr>`).join('')
      : '<tr><td colspan="6" class="muted">No deliveries yet.</td></tr>';
  }

  function renderSecurity() {
    document.getElementById('keys-tbody').innerHTML = state.keys
      .map((k) => `<tr>
        <td>${esc(k.name)}</td>
        <td><span class="pill info">${esc(k.role)}</span></td>
        <td><code>${esc(k.prefix)}...</code></td>
        <td><span class="pill ${k.active ? 'ok' : 'danger'}">${k.active ? 'active' : 'revoked'}</span></td>
        <td>${k.active ? `<button class="btn sm danger" data-revoke-key="${esc(k.id)}">Revoke</button>` : '—'}</td>
      </tr>`)
      .join('');

    document.getElementById('signing-keys-list').innerHTML = state.signingKeys
      .map((k) => `<div class="burn-card" style="padding:10px">
        <strong>${esc(k.kid)}</strong> <span class="pill ${k.status === 'active' ? 'ok' : 'muted'}">${esc(k.status)}</span>
        <div class="muted" style="font-size:11px">Ed25519 Fingerprint: <code>${esc(k.fingerprint)}</code></div>
      </div>`)
      .join('');

    const ver = state.audit?.verification;
    document.getElementById('audit-status-bar').innerHTML = ver
      ? `<span class="pill ${ver.valid ? 'ok' : 'danger'}">${ver.valid ? 'SHA-256 CHAIN VERIFIED' : 'CHAIN TAMPERED'}</span> <span class="muted" style="margin-left:8px">${ver.checked} entries &bull; Head: <code>${esc((ver.headHash || '').slice(0, 16))}...</code></span>`
      : '';

    document.getElementById('audit-tbody').innerHTML = (state.audit?.entries || [])
      .slice(0, 30)
      .map((a) => `<tr>
        <td>${a.seq}</td>
        <td>${esc(a.ts)}</td>
        <td>${esc(a.actor)}</td>
        <td><code>${esc(a.action)}</code></td>
        <td>${esc(a.resourceType)} ${a.resourceId ? `<code>${esc(a.resourceId)}</code>` : ''}</td>
        <td><code>${esc((a.hash || '').slice(0, 14))}...</code></td>
      </tr>`)
      .join('');
  }

  async function downloadFile(url, filename) {
    try {
      const res = await fetch(url, { headers: { Authorization: `Bearer ${state.apiKey}` } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = filename;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1500);
    } catch (err) {
      toast(`Download failed: ${err.message}`, true);
    }
  }

  function bindEvents() {
    document.getElementById('main-nav').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-view]');
      if (btn) switchView(btn.dataset.view);
    });

    document.getElementById('btn-refresh').addEventListener('click', refreshAll);
    document.getElementById('btn-quick-log').addEventListener('click', () => switchView('ledger'));
    document.getElementById('btn-exec-report').addEventListener('click', () => {
      window.open(`/api/reports/executive.html?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
    });
    document.getElementById('btn-export-prof-csv').addEventListener('click', () => downloadFile('/api/exports/profitability.csv', 'retainerforge-profitability.csv'));
    document.getElementById('btn-export-entries-csv').addEventListener('click', () => downloadFile('/api/exports/entries.csv', 'retainerforge-entries.csv'));
    document.getElementById('btn-export-overages-csv').addEventListener('click', () => downloadFile('/api/exports/overages.csv', 'retainerforge-overages.csv'));
    document.getElementById('btn-export-audit-csv').addEventListener('click', () => downloadFile('/api/exports/audit.csv', 'retainerforge-audit.csv'));
    document.getElementById('btn-forensic-bundle').addEventListener('click', () => downloadFile('/api/forensic-bundle', 'retainerforge-forensic-bundle.json'));
    document.getElementById('widget-retainer-select').addEventListener('change', updateWidgetSnippet);

    document.getElementById('form-create-retainer').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/retainers', {
          method: 'POST',
          body: {
            clientName: fd.get('clientName'),
            name: fd.get('name'),
            clientEmail: fd.get('clientEmail'),
            monthlyMinutes: Math.round(Number(fd.get('monthlyHours')) * 60),
            monthlyFeeCents: Math.round(Number(fd.get('monthlyFeeUsd')) * 100),
            overageRateCentsPerHour: Math.round(Number(fd.get('overageRateUsd')) * 100),
            rolloverMode: fd.get('rolloverMode'),
            rolloverCapMinutes: Math.round(Number(fd.get('rolloverCapHours') || 0) * 60),
            overagePolicy: fd.get('overagePolicy'),
            portalPin: fd.get('portalPin') || undefined
          }
        });
        e.target.reset();
        toast('Retainer plan created and opening period initialized.');
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('form-log-entry').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('/api/entries', {
          method: 'POST',
          body: {
            retainerId: fd.get('retainerId'),
            memberId: fd.get('memberId'),
            roleId: fd.get('roleId'),
            durationMinutes: Number(fd.get('durationMinutes')),
            taskCategory: fd.get('taskCategory'),
            billable: fd.get('billable') === 'true',
            description: fd.get('description'),
            internalNote: fd.get('internalNote')
          }
        });
        e.target.querySelector('[name="description"]').value = '';
        e.target.querySelector('[name="internalNote"]').value = '';
        const wmMsg = res.newlyTriggeredWatermarks?.length ? ` Watermark reached: ${res.newlyTriggeredWatermarks.join(', ')}%` : '';
        toast(`Logged ${fmtMin(res.entry.durationMinutes)}.${wmMsg}`);
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('form-start-timer').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/timers/start', {
          method: 'POST',
          body: {
            retainerId: fd.get('retainerId'),
            memberId: fd.get('memberId'),
            rounding: fd.get('rounding'),
            description: fd.get('description')
          }
        });
        e.target.querySelector('[name="description"]').value = '';
        toast('Live timer started.');
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('form-create-overage').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('/api/overages', {
          method: 'POST',
          body: {
            retainerId: fd.get('retainerId'),
            requestedMinutes: Math.round(Number(fd.get('requestedHours')) * 60),
            expiresInHours: Number(fd.get('expiresInHours') || 72),
            reason: fd.get('reason'),
            internalNote: fd.get('internalNote')
          }
        });
        e.target.reset();
        toast(`Overage pre-approval created! Client link ready: ${res.portalPath}`);
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('btn-sweep-overages').addEventListener('click', async () => {
      try {
        const res = await api('/api/overages/sweep', { method: 'POST', body: {} });
        toast(`Sweep complete: ${res.expiredCount} expired overage request(s).`);
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('form-create-webhook').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/webhooks', {
          method: 'POST',
          body: { name: fd.get('name'), url: fd.get('url'), format: fd.get('format') }
        });
        e.target.reset();
        toast('Webhook registered.');
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('form-create-key').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('/api/keys', {
          method: 'POST',
          body: { name: fd.get('name'), role: fd.get('role') }
        });
        document.getElementById('new-key-banner').innerHTML = `<div class="burn-card"><strong>New Key (copy now):</strong><br/><code>${esc(res.rawKey)}</code></div>`;
        e.target.reset();
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('btn-rotate-ed25519').addEventListener('click', async () => {
      try {
        const res = await api('/api/signing-keys/rotate', { method: 'POST', body: {} });
        toast(`Rotated Ed25519 key -> ${res.activeKey.kid} (${res.totalKeys} keys in JWKS).`);
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('form-verify-cert').addEventListener('submit', async (e) => {
      e.preventDefault();
      const cert = new FormData(e.target).get('certificate');
      const out = document.getElementById('cert-verify-output');
      try {
        const res = await fetch('/api/certificates/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ certificate: String(cert || '').trim() })
        });
        const data = await res.json();
        out.style.display = 'block';
        out.textContent = JSON.stringify(data, null, 2);
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('btn-verify-audit').addEventListener('click', async () => {
      try {
        const res = await api('/api/audit/verify');
        toast(res.valid ? `Audit chain VERIFIED (${res.checked} entries)` : `TAMPER DETECTED at seq ${res.brokenAtSeq}`, !res.valid);
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.body.addEventListener('click', async (e) => {
      const stopId = e.target.dataset?.stopTimer;
      if (stopId) {
        try {
          const res = await api(`/api/timers/${encodeURIComponent(stopId)}/stop`, { method: 'POST', body: {} });
          toast(`Timer stopped & logged ${fmtMin(res.entry.durationMinutes)}.`);
          await refreshAll();
        } catch (err) { toast(err.message, true); }
        return;
      }
      const portalRetId = e.target.dataset?.portalLink;
      if (portalRetId) {
        try {
          const res = await api(`/api/retainers/${encodeURIComponent(portalRetId)}/portal-link`, { method: 'POST', body: {} });
          window.open(res.portalPath, '_blank');
        } catch (err) { toast(err.message, true); }
        return;
      }
      const stmtRetId = e.target.dataset?.stmtHtml;
      if (stmtRetId) {
        window.open(`/api/retainers/${encodeURIComponent(stmtRetId)}/statement.html?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
        return;
      }
      const closeRetId = e.target.dataset?.closePeriod;
      if (closeRetId) {
        try {
          const res = await api(`/api/retainers/${encodeURIComponent(closeRetId)}/close-period`, { method: 'POST', body: {} });
          toast(`Period closed & sealed (RFMSC1). Rollover out: ${fmtMin(res.closeSummary.rolloverOutMinutes)}.`);
          await refreshAll();
        } catch (err) { toast(err.message, true); }
        return;
      }
      const appEntId = e.target.dataset?.approveEntry;
      if (appEntId) {
        try { await api(`/api/entries/${encodeURIComponent(appEntId)}/approve`, { method: 'POST', body: {} }); toast('Entry approved.'); await refreshAll(); }
        catch (err) { toast(err.message, true); }
        return;
      }
      const voidEntId = e.target.dataset?.voidEntry;
      if (voidEntId) {
        try { await api(`/api/entries/${encodeURIComponent(voidEntId)}/void`, { method: 'POST', body: { reason: 'Voided via Studio' } }); toast('Entry voided.'); await refreshAll(); }
        catch (err) { toast(err.message, true); }
        return;
      }
      const cancelOvrId = e.target.dataset?.cancelOverage;
      if (cancelOvrId) {
        try { await api(`/api/overages/${encodeURIComponent(cancelOvrId)}/cancel`, { method: 'POST', body: { reason: 'Cancelled via Studio' } }); toast('Overage request cancelled.'); await refreshAll(); }
        catch (err) { toast(err.message, true); }
        return;
      }
      const copyCert = e.target.dataset?.copyCert;
      if (copyCert) {
        navigator.clipboard?.writeText(copyCert).catch(() => {});
        toast('Ed25519 RFOAC1 certificate copied to clipboard.');
        return;
      }
      const rotWhId = e.target.dataset?.rotateWh;
      if (rotWhId) {
        try { await api(`/api/webhooks/${encodeURIComponent(rotWhId)}/rotate-secret`, { method: 'POST', body: {} }); toast('Webhook secret rotated (24h dual-secret grace).'); await refreshAll(); }
        catch (err) { toast(err.message, true); }
        return;
      }
      const delWhId = e.target.dataset?.deleteWh;
      if (delWhId) {
        try { await api(`/api/webhooks/${encodeURIComponent(delWhId)}`, { method: 'DELETE' }); toast('Webhook deleted.'); await refreshAll(); }
        catch (err) { toast(err.message, true); }
        return;
      }
      const repDelId = e.target.dataset?.replayDel;
      if (repDelId) {
        try { await api(`/api/webhooks/deliveries/${encodeURIComponent(repDelId)}/replay`, { method: 'POST', body: {} }); toast('Webhook delivery replayed.'); await refreshAll(); }
        catch (err) { toast(err.message, true); }
        return;
      }
      const revKeyId = e.target.dataset?.revokeKey;
      if (revKeyId) {
        try { await api(`/api/keys/${encodeURIComponent(revKeyId)}/revoke`, { method: 'POST', body: {} }); toast('API key revoked.'); await refreshAll(); }
        catch (err) { toast(err.message, true); }
      }
    });
  }

  function connectSse() {
    if (!state.apiKey || typeof EventSource === 'undefined') return;
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    es.onopen = () => { document.getElementById('sse-status').textContent = 'Live SSE Connected'; };
    es.onerror = () => { document.getElementById('sse-status').textContent = 'SSE Reconnecting...'; };
    ['time_entry.logged', 'burn.watermark_reached', 'overage.approved', 'overage.declined', 'period.closed'].forEach((ev) => {
      es.addEventListener(ev, () => refreshAll());
    });
  }

  async function init() {
    bindEvents();
    if (!state.apiKey) {
      const boot = await fetch('/api/bootstrap').then((r) => r.json());
      if (boot.adminApiKey) {
        state.apiKey = boot.adminApiKey;
        localStorage.setItem('retainerforge_api_key', state.apiKey);
      }
    }
    await refreshAll();
    connectSse();
  }

  init();
})();
