(function () {
  'use strict';

  const state = {
    apiKey: '',
    workspaceId: '',
    workspaces: [],
    playbooks: [],
    plans: [],
    selectedPlanId: null,
    sse: null
  };

  const VIEW_TITLES = {
    overview: 'Executive Overview & Portfolio Health',
    plans: 'Mutual Action Plans (MAP)',
    playbooks: 'Onboarding Playbook Studio',
    signoffs: 'Ed25519 Milestone Sign-Off Certificates',
    nudges: 'Overdue SLA Nudges & Risk Radar',
    integrations: 'Webhooks, RBAC Keys & Embeddable Widget',
    audit: 'SHA-256 Audit Chain & Compliance Exports'
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  function money(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', { maximumFractionDigits: 0 });
  }

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (state.apiKey) headers['X-API-Key'] = state.apiKey;
    if (options.body && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(path, { ...options, headers });
    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      throw new Error(typeof data === 'object' ? data.error || `HTTP ${res.status}` : `HTTP ${res.status}`);
    }
    return data;
  }

  function wsQuery() {
    return state.workspaceId ? `?workspaceId=${encodeURIComponent(state.workspaceId)}` : '';
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    if (!state.apiKey) return;
    const qs = new URLSearchParams({ apiKey: state.apiKey });
    if (state.workspaceId) qs.set('workspaceId', state.workspaceId);
    const es = new EventSource(`/api/stream?${qs.toString()}`);
    state.sse = es;
    es.addEventListener('connected', () => {
      document.getElementById('sse-status').textContent = 'SSE: Live Connected';
    });
    es.onerror = () => {
      document.getElementById('sse-status').textContent = 'SSE: Reconnecting...';
    };
    ['plan.created', 'plan.updated', 'task.updated', 'milestone.signed_off', 'plan.schedule_cascaded', 'nudge.queued'].forEach((evt) => {
      es.addEventListener(evt, () => {
        refreshAll().catch(() => {});
      });
    });
  }

  async function loadOverview() {
    const { analytics } = await api(`/api/analytics${wsQuery()}`);
    document.getElementById('kpi-grid').innerHTML = `
      <div class="card kpi-card"><label>Active Onboarding Plans</label><div class="val">${analytics.activePlans}</div><div class="sub">${analytics.completedPlans} Completed</div></div>
      <div class="card kpi-card"><label>Onboarding ARR</label><div class="val">${money(analytics.onboardingArrCents)}</div><div class="sub">At Risk: ${money(analytics.atRiskArrCents)}</div></div>
      <div class="card kpi-card"><label>Avg Go-Live Health</label><div class="val">${analytics.avgHealthScore}/100</div><div class="sub">On Track: ${analytics.healthDistribution.on_track} | Risk: ${analytics.healthDistribution.at_risk + analytics.healthDistribution.critical}</div></div>
      <div class="card kpi-card"><label>Avg Time-to-Value</label><div class="val">${analytics.avgTtvDays}d</div><div class="sub">On-Time Go-Live: ${analytics.onTimeGoLiveRatePct}%</div></div>
      <div class="card kpi-card"><label>Ed25519 Sign-Offs</label><div class="val">${analytics.totalSignOffs}</div><div class="sub">Nudges Queued: ${analytics.totalNudges}</div></div>
      <div class="card kpi-card"><label>CSM Fairness (Jain)</label><div class="val">${analytics.csmFairnessIndex}</div><div class="sub">1.00 = Ideal Balance</div></div>
    `;

    document.getElementById('bottleneck-panel').innerHTML = `
      <p><strong>Client-Owned Delays:</strong> ${analytics.bottleneckCounts.client} (${analytics.bottleneckSharePct.client}%)</p>
      <p><strong>Vendor-Owned Delays:</strong> ${analytics.bottleneckCounts.vendor} (${analytics.bottleneckSharePct.vendor}%)</p>
      <p><strong>Third-Party Blockers:</strong> ${analytics.bottleneckCounts.third_party} (${analytics.bottleneckSharePct.third_party}%)</p>
    `;

    document.getElementById('csm-workload-panel').innerHTML = analytics.csmWorkload.length
      ? `<table class="table"><thead><tr><th>CSM</th><th>Active</th><th>Completed</th><th>Active ARR</th><th>Avg Health</th></tr></thead><tbody>${analytics.csmWorkload
          .map((c) => `<tr><td>${esc(c.csmName)}</td><td>${c.activePlans}</td><td>${c.completedPlans}</td><td>${money(c.activeArrCents)}</td><td>${c.avgHealthScore}</td></tr>`)
          .join('')}</tbody></table>`
      : '<p class="muted">No CSM data yet.</p>';

    document.getElementById('playbook-breakdown-panel').innerHTML = analytics.playbookBreakdown.length
      ? `<table class="table"><thead><tr><th>Playbook</th><th>Total Plans</th><th>Completed</th><th>Avg Health</th></tr></thead><tbody>${analytics.playbookBreakdown
          .map((p) => `<tr><td>${esc(p.playbookName)}</td><td>${p.totalPlans}</td><td>${p.completedPlans}</td><td>${p.avgHealthScore}</td></tr>`)
          .join('')}</tbody></table>`
      : '<p class="muted">No playbook usage yet.</p>';
  }

  async function loadPlans() {
    const [{ plans }, { playbooks }] = await Promise.all([
      api(`/api/plans${wsQuery()}`),
      api(`/api/playbooks${wsQuery()}`)
    ]);
    state.plans = plans;
    state.playbooks = playbooks;

    const pbSel = document.getElementById('plan-playbook-select');
    pbSel.innerHTML = playbooks.map((pb) => `<option value="${esc(pb.id)}">${esc(pb.name)} (v${pb.version})</option>`).join('');

    const tbody = document.getElementById('plans-tbody');
    tbody.innerHTML = plans
      .map((p) => `
        <tr>
          <td><strong>${esc(p.clientName)}</strong><div style="font-size:12px;color:var(--muted);">${esc(p.title)}</div></td>
          <td><span class="badge badge-${esc(p.health.tier)}">${p.health.score}/100 ${esc(p.health.tier)}</span></td>
          <td>${p.health.progressPct}%<div class="progress-bar" style="width:110px;margin-top:4px;"><div class="progress-fill" style="width:${p.health.progressPct}%"></div></div></td>
          <td>${esc(p.targetGoLiveDate)}<div style="font-size:11px;color:var(--muted);">Proj: ${esc(p.projectedGoLiveDate)} (${p.slipDays}d slip)</div></td>
          <td>${money(p.arrCents)}</td>
          <td>
            <button class="btn btn-sm btn-secondary" data-open-plan="${esc(p.id)}">Inspect MAP</button>
            <button class="btn btn-sm" data-portal-link="${esc(p.id)}">Client Hub Link</button>
          </td>
        </tr>`)
      .join('');

    tbody.querySelectorAll('[data-open-plan]').forEach((btn) => {
      btn.addEventListener('click', () => openPlanDetail(btn.dataset.openPlan));
    });
    tbody.querySelectorAll('[data-portal-link]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const out = await api(`/api/plans/${encodeURIComponent(btn.dataset.portalLink)}/portal-link`, { method: 'POST', body: {} });
          const fullUrl = `${window.location.origin}${out.portalPath}`;
          toast(`Client Hub link generated (JTI: ${out.jti})`);
          window.open(fullUrl, '_blank');
        } catch (err) {
          toast(err.message);
        }
      });
    });

    if (state.selectedPlanId) {
      const still = plans.find((p) => p.id === state.selectedPlanId);
      if (still) renderPlanDetail(still);
    }
  }

  async function openPlanDetail(planId) {
    state.selectedPlanId = planId;
    const { plan } = await api(`/api/plans/${encodeURIComponent(planId)}`);
    renderPlanDetail(plan);
  }

  function renderPlanDetail(plan) {
    const card = document.getElementById('plan-detail-card');
    card.style.display = 'block';
    const critSet = new Set(plan.cpm?.criticalTaskIds || []);

    card.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px;">
        <div>
          <h3 style="margin:0;">${esc(plan.title)} <span class="badge badge-${esc(plan.status)}">${esc(plan.status)}</span></h3>
          <div style="font-size:12px;color:var(--muted);">CSM: ${esc(plan.csmName)} | Sponsor: ${esc(plan.clientContactName)} (${esc(plan.clientContactEmail)}) | Health: ${plan.health.score}/100</div>
        </div>
        <div class="controls">
          <a class="btn btn-sm btn-secondary" target="_blank" href="/api/plans/${encodeURIComponent(plan.id)}/pack.html?mode=executive&apiKey=${encodeURIComponent(state.apiKey)}">Print Executive Pack</a>
          <a class="btn btn-sm btn-secondary" target="_blank" href="/api/plans/${encodeURIComponent(plan.id)}/pack.html?mode=client&apiKey=${encodeURIComponent(state.apiKey)}">Print Client-Safe Pack</a>
          <button class="btn btn-sm" id="mark-plan-complete-btn">Mark Go-Live Completed</button>
        </div>
      </div>

      <h4>Milestones</h4>
      <table class="table">
        <thead><tr><th>Milestone</th><th>Target</th><th>Status</th><th>Action</th></tr></thead>
        <tbody>${(plan.milestones || [])
          .map((m) => `<tr>
            <td><strong>${esc(m.title)}</strong></td>
            <td>${esc(m.targetDate)}</td>
            <td><span class="badge badge-${esc(m.status)}">${esc(m.status)}</span></td>
            <td>${m.signOffId ? '<span class="mono">Ed25519 Signed</span>' : `<button class="btn btn-sm btn-secondary" data-sign-ms="${esc(m.id)}">Record Sign-Off</button>`}</td>
          </tr>`)
          .join('')}</tbody>
      </table>

      <h4 style="margin-top:16px;">Tasks, DAG Dependencies &amp; Due-Date Cascade</h4>
      <table class="table">
        <thead><tr><th>Task</th><th>Owner</th><th>Due Date</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>${(plan.tasks || [])
          .map((t) => `<tr>
            <td>
              <strong>${esc(t.title)}</strong>
              ${critSet.has(t.id) ? '<span class="badge badge-crit">CRITICAL PATH</span>' : ''}
              ${!t.isClientVisible ? '<span class="badge badge-pending">INTERNAL ONLY</span>' : ''}
              <div style="font-size:11px;color:var(--muted);">${t.dependsOn.length ? 'Depends on: ' + esc(t.dependsOn.join(', ')) : 'No upstream deps'}</div>
            </td>
            <td>${esc(t.ownerRole)}</td>
            <td>${esc(t.dueDate)}</td>
            <td><span class="badge badge-${esc(t.status)}">${esc(t.status)}</span></td>
            <td>
              ${t.status !== 'completed' ? `<button class="btn btn-sm" data-complete-task="${esc(t.id)}">Complete</button>` : ''}
              <button class="btn btn-sm btn-secondary" data-cascade-task="${esc(t.id)}" data-due="${esc(t.dueDate)}">+3d Cascade</button>
              <button class="btn btn-sm btn-danger" data-block-task="${esc(t.id)}">Flag Blocker</button>
            </td>
          </tr>`)
          .join('')}</tbody>
      </table>
    `;

    card.querySelector('#mark-plan-complete-btn').addEventListener('click', async () => {
      try {
        await api(`/api/plans/${encodeURIComponent(plan.id)}`, { method: 'PATCH', body: { status: 'completed' } });
        toast('Plan marked as Completed!');
        await refreshAll();
      } catch (e) { toast(e.message); }
    });

    card.querySelectorAll('[data-complete-task]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/plans/${encodeURIComponent(plan.id)}/tasks/${encodeURIComponent(btn.dataset.completeTask)}`, {
            method: 'PATCH',
            body: { status: 'completed', overrideDependencies: true }
          });
          toast('Task completed');
          await openPlanDetail(plan.id);
        } catch (e) { toast(e.message); }
      });
    });

    card.querySelectorAll('[data-cascade-task]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const d = new Date(btn.dataset.due + 'T00:00:00Z');
          d.setUTCDate(d.getUTCDate() + 3);
          const nextIso = d.toISOString().slice(0, 10);
          const out = await api(`/api/plans/${encodeURIComponent(plan.id)}/tasks/${encodeURIComponent(btn.dataset.cascadeTask)}/cascade`, {
            method: 'POST',
            body: { newDueDate: nextIso, cascadeMode: 'push_only' }
          });
          toast(`Cascaded ${out.cascade.changedCount} task(s). Slip: ${out.cascade.slipDays}d`);
          await openPlanDetail(plan.id);
        } catch (e) { toast(e.message); }
      });
    });

    card.querySelectorAll('[data-block-task]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/plans/${encodeURIComponent(plan.id)}/tasks/${encodeURIComponent(btn.dataset.blockTask)}`, {
            method: 'PATCH',
            body: { status: 'blocked', blockerOwner: 'client', blockerReason: 'Awaiting client technical artifact' }
          });
          toast('Blocker flagged');
          await openPlanDetail(plan.id);
        } catch (e) { toast(e.message); }
      });
    });

    card.querySelectorAll('[data-sign-ms]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/plans/${encodeURIComponent(plan.id)}/milestones/${encodeURIComponent(btn.dataset.signMs)}/signoff`, {
            method: 'POST',
            body: {
              signerName: plan.clientContactName,
              signerEmail: plan.clientContactEmail || 'sponsor@client.com',
              signerTitle: 'Executive Sponsor',
              forceSignOff: true
            }
          });
          toast('Ed25519 Milestone Sign-Off Certificate sealed!');
          await refreshAll();
        } catch (e) { toast(e.message); }
      });
    });
  }

  async function loadPlaybooks() {
    const { playbooks } = await api(`/api/playbooks${wsQuery()}`);
    document.getElementById('playbooks-list').innerHTML = playbooks
      .map((pb) => `
        <div class="card" style="background:var(--surface-2);">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <div>
              <strong>${esc(pb.name)}</strong> <span class="badge badge-active">v${pb.version}</span>
              <div style="font-size:12px;color:var(--muted);">${esc(pb.description)} | ${pb.milestones.length} phases, ${pb.tasks.length} tasks, ${pb.targetDurationBusinessDays} business days</div>
            </div>
            <button class="btn btn-sm btn-secondary" data-clone-pb="${esc(pb.id)}">Clone Playbook</button>
          </div>
        </div>`)
      .join('');

    document.querySelectorAll('[data-clone-pb]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/playbooks/${encodeURIComponent(btn.dataset.clonePb)}/clone`, { method: 'POST', body: {} });
          toast('Playbook cloned');
          await loadPlaybooks();
        } catch (e) { toast(e.message); }
      });
    });
  }

  async function loadSignOffs() {
    const { signOffs, signingKeys } = await api(`/api/signoffs${wsQuery()}`);
    document.getElementById('signing-keys-panel').innerHTML = signingKeys
      .map((k) => `<div class="mono" style="margin-bottom:6px;"><span class="badge badge-${k.status === 'active' ? 'active' : 'pending'}">${esc(k.status)}</span> ${esc(k.kid)} (fp: ${esc(k.fingerprint)})</div>`)
      .join('');
    document.getElementById('signoffs-tbody').innerHTML = signOffs
      .map((s) => `<tr>
        <td>${esc(s.clientName)}</td>
        <td>${esc(s.milestoneTitle)}</td>
        <td>${esc(s.signerName)} <span style="color:var(--muted);">(${esc(s.signerTitle)})</span></td>
        <td>${esc(s.signedAt)}</td>
        <td class="mono">${esc(s.kid)}<div style="font-size:10px;color:var(--muted);">${esc(s.contentHash.slice(0, 20))}...</div></td>
      </tr>`)
      .join('');
  }

  async function loadNudges() {
    const { nudges } = await api(`/api/nudges${wsQuery()}`);
    document.getElementById('nudges-tbody').innerHTML = nudges.length
      ? nudges.map((n) => `<tr>
          <td><span class="badge badge-watch">${esc(n.type)}</span></td>
          <td>${esc(n.clientName)}</td>
          <td>${esc(n.recipientEmail || n.recipientRole)}</td>
          <td>${esc(n.message)}</td>
          <td>${esc(n.createdAt)}</td>
        </tr>`).join('')
      : '<tr><td colspan="5" style="color:var(--muted);">No nudges queued yet. Click "Run SLA Nudge Tick".</td></tr>';
  }

  async function loadIntegrations() {
    const ws = state.workspaces.find((w) => w.id === state.workspaceId) || state.workspaces[0];
    if (ws) {
      document.getElementById('widget-snippet').textContent =
        `<script src="${window.location.origin}/widget/${ws.key}.js" data-portal-token="CLIENT_SIGNED_PORTAL_TOKEN" defer></script>`;
    }

    try {
      const { apiKeys } = await api(`/api/api-keys${wsQuery()}`);
      document.getElementById('keys-tbody').innerHTML = apiKeys
        .map((k) => `<tr>
          <td>${esc(k.name)}</td>
          <td><span class="badge badge-active">${esc(k.role)}</span></td>
          <td class="mono">${esc(k.prefix)}...</td>
          <td>${k.revoked ? 'Revoked' : 'Active'}</td>
          <td>${k.revoked ? '' : `<button class="btn btn-sm btn-danger" data-revoke-key="${esc(k.id)}">Revoke</button>`}</td>
        </tr>`)
        .join('');
      document.querySelectorAll('[data-revoke-key]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          await api(`/api/api-keys/${encodeURIComponent(btn.dataset.revokeKey)}/revoke`, { method: 'POST', body: {} });
          toast('API key revoked');
          await loadIntegrations();
        });
      });
    } catch {
      document.getElementById('keys-tbody').innerHTML = '<tr><td colspan="5">Admin key required to manage API keys.</td></tr>';
    }

    const { webhooks, deliveries } = await api(`/api/webhooks${wsQuery()}`);
    document.getElementById('webhooks-tbody').innerHTML = webhooks
      .map((w) => `<tr>
        <td>${esc(w.name)}</td>
        <td class="mono">${esc(w.url)}</td>
        <td>${esc(w.format)}</td>
        <td>${esc(w.lastStatus || 'never')}</td>
        <td>
          <button class="btn btn-sm btn-secondary" data-rotate-wh="${esc(w.id)}">Rotate Secret</button>
          <button class="btn btn-sm btn-danger" data-del-wh="${esc(w.id)}">Delete</button>
        </td>
      </tr>`)
      .join('');
    document.querySelectorAll('[data-rotate-wh]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await api(`/api/webhooks/${encodeURIComponent(btn.dataset.rotateWh)}/rotate-secret`, { method: 'POST', body: { graceHours: 24 } });
        toast('Webhook secret rotated (24h dual-signature grace active)');
        await loadIntegrations();
      });
    });
    document.querySelectorAll('[data-del-wh]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await api(`/api/webhooks/${encodeURIComponent(btn.dataset.delWh)}`, { method: 'DELETE' });
        toast('Webhook deleted');
        await loadIntegrations();
      });
    });

    document.getElementById('deliveries-tbody').innerHTML = deliveries
      .slice(0, 20)
      .map((d) => `<tr>
        <td>${esc(d.event)}</td>
        <td><span class="badge badge-${d.ok ? 'active' : 'critical'}">${d.ok ? 'OK ' + d.statusCode : esc(d.error || 'FAIL')}</span></td>
        <td>${d.durationMs}ms</td>
        <td>${esc(d.createdAt)}</td>
        <td><button class="btn btn-sm btn-secondary" data-replay-del="${esc(d.id)}">Replay</button></td>
      </tr>`)
      .join('');
    document.querySelectorAll('[data-replay-del]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await api(`/api/webhooks/deliveries/${encodeURIComponent(btn.dataset.replayDel)}/replay`, { method: 'POST', body: {} });
        toast('Delivery replayed');
        await loadIntegrations();
      });
    });
  }

  async function loadAudit() {
    const { verification, entries } = await api(`/api/audit${wsQuery()}`);
    const badge = document.getElementById('audit-chain-badge');
    badge.textContent = verification.valid ? `VALID (${verification.checked} entries)` : `TAMPERED at #${verification.brokenAtSeq}`;
    badge.className = `badge badge-${verification.valid ? 'on_track' : 'critical'}`;
    document.getElementById('audit-tbody').innerHTML = entries
      .slice(0, 60)
      .map((e) => `<tr>
        <td>#${e.seq}</td>
        <td>${esc(e.ts)}</td>
        <td class="mono">${esc(e.actor)}</td>
        <td>${esc(e.action)}</td>
        <td class="mono">${esc(e.resourceType)}:${esc(e.resourceId || '-')}</td>
        <td class="mono">${esc(e.hash.slice(0, 14))}...</td>
      </tr>`)
      .join('');
  }

  async function refreshAll() {
    await Promise.all([loadOverview(), loadPlans(), loadPlaybooks(), loadSignOffs(), loadNudges(), loadIntegrations(), loadAudit()]);
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
        btn.classList.add('active');
        const id = btn.dataset.view;
        document.getElementById(`view-${id}`).classList.add('active');
        document.getElementById('view-title').textContent = VIEW_TITLES[id] || 'OnboardForge';
      });
    });

    document.getElementById('workspace-select').addEventListener('change', (e) => {
      state.workspaceId = e.target.value;
      connectSse();
      refreshAll().catch((err) => toast(err.message));
    });

    document.getElementById('api-key-input').addEventListener('change', (e) => {
      state.apiKey = e.target.value.trim();
      connectSse();
      refreshAll().catch((err) => toast(err.message));
    });

    document.getElementById('refresh-btn').addEventListener('click', () => refreshAll().catch((e) => toast(e.message)));

    document.getElementById('create-plan-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/plans', {
          method: 'POST',
          body: {
            playbookId: document.getElementById('plan-playbook-select').value,
            clientName: document.getElementById('plan-client-name').value,
            clientContactName: document.getElementById('plan-contact-name').value,
            clientContactEmail: document.getElementById('plan-contact-email').value,
            csmName: document.getElementById('plan-csm-name').value,
            arrCents: Math.round(Number(document.getElementById('plan-arr-dollars').value || 0) * 100),
            kickoffDate: document.getElementById('plan-kickoff-date').value || undefined,
            portalPin: document.getElementById('plan-pin').value || undefined
          }
        });
        toast('Mutual Action Plan instantiated!');
        e.target.reset();
        await refreshAll();
      } catch (err) { toast(err.message); }
    });

    document.getElementById('create-playbook-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/playbooks', {
          method: 'POST',
          body: {
            workspaceId: state.workspaceId || state.workspaces[0]?.id,
            name: document.getElementById('pb-name').value,
            category: document.getElementById('pb-category').value,
            targetDurationBusinessDays: Number(document.getElementById('pb-days').value || 15),
            description: document.getElementById('pb-desc').value,
            milestones: [
              { key: 'ms_1', title: 'Phase 1: Kickoff', requiresSignOff: false, targetOffsetBusinessDays: 5 },
              { key: 'ms_2', title: 'Phase 2: Go-Live', requiresSignOff: true, targetOffsetBusinessDays: Number(document.getElementById('pb-days').value || 15) }
            ],
            tasks: [
              { key: 't_1', milestoneKey: 'ms_1', title: 'Kickoff Alignment', ownerRole: 'shared', durationBusinessDays: 2, offsetBusinessDays: 2, dependsOn: [] },
              { key: 't_2', milestoneKey: 'ms_2', title: 'Production Launch Review', ownerRole: 'client', durationBusinessDays: 2, offsetBusinessDays: 10, dependsOn: ['t_1'] }
            ]
          }
        });
        toast('Playbook created!');
        e.target.reset();
        await refreshAll();
      } catch (err) { toast(err.message); }
    });

    document.getElementById('rotate-signing-key-btn').addEventListener('click', async () => {
      try {
        const res = await api('/api/keys/signing/rotate', { method: 'POST', body: {} });
        toast(`Rotated Ed25519 key -> ${res.activeKey.kid}`);
        await loadSignOffs();
      } catch (err) { toast(err.message); }
    });

    document.getElementById('verify-cert-btn').addEventListener('click', async () => {
      try {
        const cert = document.getElementById('verify-cert-input').value.trim();
        const res = await api('/api/signoffs/verify', { method: 'POST', body: { certificate: cert } });
        document.getElementById('verify-cert-result').textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        document.getElementById('verify-cert-result').textContent = err.message;
      }
    });

    document.getElementById('run-nudge-tick-btn').addEventListener('click', async () => {
      try {
        const res = await api('/api/nudges/tick', { method: 'POST', body: { workspaceId: state.workspaceId || undefined } });
        toast(`Nudge tick complete: ${res.createdCount} queued, ${res.skippedDedupCount} deduped`);
        await loadNudges();
      } catch (err) { toast(err.message); }
    });

    document.getElementById('create-key-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('/api/api-keys', {
          method: 'POST',
          body: {
            name: document.getElementById('key-name').value,
            role: document.getElementById('key-role').value,
            workspaceId: state.workspaceId || null
          }
        });
        document.getElementById('new-key-banner').textContent = `New Key (copy once): ${res.apiKey.raw}`;
        e.target.reset();
        await loadIntegrations();
      } catch (err) { toast(err.message); }
    });

    document.getElementById('create-webhook-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/webhooks', {
          method: 'POST',
          body: {
            workspaceId: state.workspaceId || state.workspaces[0]?.id,
            name: document.getElementById('wh-name').value,
            url: document.getElementById('wh-url').value,
            format: document.getElementById('wh-format').value,
            events: ['*']
          }
        });
        toast('Webhook registered!');
        e.target.reset();
        await loadIntegrations();
      } catch (err) { toast(err.message); }
    });

    const dl = (url) => {
      const sep = url.includes('?') ? '&' : '?';
      window.open(`${url}${sep}apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
    };
    document.getElementById('exp-plans-csv').addEventListener('click', () => dl(`/api/exports/plans.csv${wsQuery()}`));
    document.getElementById('exp-tasks-csv').addEventListener('click', () => dl(`/api/exports/tasks.csv${wsQuery()}`));
    document.getElementById('exp-signoffs-csv').addEventListener('click', () => dl(`/api/exports/signoffs.csv${wsQuery()}`));
    document.getElementById('exp-forensic-json').addEventListener('click', () => dl(`/api/exports/forensic-bundle.json${wsQuery()}`));
    document.getElementById('load-metrics-btn').addEventListener('click', async () => {
      try {
        const txt = await api('/metrics');
        const el = document.getElementById('metrics-preview');
        el.style.display = 'block';
        el.textContent = txt;
      } catch (err) { toast(err.message); }
    });
  }

  async function init() {
    bindEvents();
    const boot = await api('/api/bootstrap');
    state.workspaces = boot.workspaces || [];
    state.apiKey = boot.demoAdminKey || '';
    document.getElementById('api-key-input').value = state.apiKey;
    const sel = document.getElementById('workspace-select');
    sel.innerHTML = `<option value="">All Workspaces</option>` +
      state.workspaces.map((w) => `<option value="${esc(w.id)}">${esc(w.name)}</option>`).join('');
    connectSse();
    await refreshAll();
  }

  init().catch((err) => toast(err.message));
})();
