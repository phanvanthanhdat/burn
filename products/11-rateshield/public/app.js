(() => {
  const state = {
    apiKey: document.getElementById('apiKeyInput').value.trim(),
    tenants: [],
    plans: [],
    pricingRules: [],
    sse: null
  };

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 3200);
  }

  async function api(path, opts = {}) {
    const headers = { 'Content-Type': 'application/json', 'x-api-key': state.apiKey, ...(opts.headers || {}) };
    const res = await fetch(path, { ...opts, headers });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok && res.status !== 402 && res.status !== 429) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return { status: res.status, data, headers: Object.fromEntries(res.headers.entries()) };
  }

  function populateTenantSelects() {
    const ids = ['simTenant', 'walTenant', 'resTenant', 'metTenant'];
    for (const id of ids) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      const prev = sel.value;
      sel.innerHTML = state.tenants
        .map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.id)})</option>`)
        .join('');
      if (prev && state.tenants.some((t) => t.id === prev)) sel.value = prev;
    }
  }

  function populatePlanSelect() {
    const sel = document.getElementById('newTenantPlan');
    if (!sel) return;
    sel.innerHTML = state.plans.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
  }

  function populateMetricSelect() {
    const sel = document.getElementById('metMetric');
    if (!sel) return;
    sel.innerHTML = state.pricingRules
      .map((r) => `<option value="${esc(r.metric)}">${esc(r.displayName)} (${esc(r.metric)})</option>`)
      .join('');
  }

  async function loadOverview() {
    const { data } = await api('/api/overview');
    const badge = document.getElementById('ledgerBadge');
    badge.textContent = data.ledgerIntegrity.valid
      ? `Ledger Verified (${data.ledgerIntegrity.entryCount} entries)`
      : 'Ledger Integrity ALERT';
    badge.className = `pill ${data.ledgerIntegrity.valid ? 'ok' : 'danger'}`;

    document.getElementById('overviewKpis').innerHTML = `
      <div class="card"><div class="kpi-label">Active Tenants</div><div class="kpi-value">${esc(data.counts.tenants)}</div><div class="kpi-sub">${esc(data.counts.plans)} Plans &middot; ${esc(data.counts.policies)} Policies</div></div>
      <div class="card"><div class="kpi-label">Rate-Limit Decisions</div><div class="kpi-value">${esc(data.decisions.total)}</div><div class="kpi-sub">${esc(data.decisions.allowed)} Allowed &middot; ${esc(data.decisions.blocked)} Blocked (${esc(data.decisions.blockRatePct)}%)</div></div>
      <div class="card"><div class="kpi-label">Available Wallet Float</div><div class="kpi-value">${esc(data.credits.totalAvailable.toFixed(1))} cr</div><div class="kpi-sub">${esc(data.credits.totalReserved.toFixed(1))} cr Reserved</div></div>
      <div class="card"><div class="kpi-label">Lifetime Consumed</div><div class="kpi-value">${esc(data.credits.totalConsumed.toFixed(1))} cr</div><div class="kpi-sub">${esc(data.counts.usageEvents)} Metered Events</div></div>
    `;

    document.getElementById('recentDecisionsBody').innerHTML = (data.recentDecisions || [])
      .slice(0, 12)
      .map(
        (d) => `<tr>
          <td>${esc((d.timestamp || '').slice(11, 19))}</td>
          <td><code>${esc(d.tenantId)}</code></td>
          <td><code>${esc(d.resource)}</code></td>
          <td>${esc(d.policyName)}</td>
          <td><span class="pill ${d.allowed ? 'ok' : 'danger'}">${d.allowed ? 'ALLOW' : (d.walletBlocked ? '402 CREDIT' : '429 LIMIT')}</span></td>
        </tr>`
      )
      .join('') || '<tr><td colspan="5">No decisions recorded yet.</td></tr>';
  }

  async function loadPolicies() {
    const { data } = await api('/api/policies');
    document.getElementById('policiesBody').innerHTML = (data.policies || [])
      .map(
        (p) => `<tr>
          <td><strong>${esc(p.name)}</strong></td>
          <td><code>${esc(p.algorithm)}</code></td>
          <td>${esc(p.scope)}${p.planId ? `:${esc(p.planId)}` : ''}${p.tenantId ? `:${esc(p.tenantId)}` : ''}</td>
          <td><code>${esc(p.resourcePattern)}</code></td>
          <td class="num">${esc(p.limit)} / ${esc(p.windowSec)}s${p.algorithm === 'token_bucket' ? ` (burst ${esc(p.burst)})` : ''}</td>
          <td><button class="btn danger sm" data-del-policy="${esc(p.id)}">Delete</button></td>
        </tr>`
      )
      .join('');
  }

  async function loadTenantsAndPlans() {
    const [tRes, pRes] = await Promise.all([api('/api/tenants'), api('/api/plans')]);
    state.tenants = tRes.data.tenants || [];
    state.plans = pRes.data.plans || [];
    populateTenantSelects();
    populatePlanSelect();

    document.getElementById('tenantsBody').innerHTML = state.tenants
      .map(
        (t) => `<tr>
          <td><strong>${esc(t.name)}</strong><br/><code>${esc(t.id)}</code></td>
          <td>${esc(t.plan?.name || t.planId)}</td>
          <td><code>${esc(t.wallet?.overagePolicy || 'hard_block')}</code></td>
          <td class="num"><strong>${esc((t.wallet?.availableCredits ?? 0).toFixed(2))}</strong></td>
          <td class="num">${esc((t.wallet?.reservedCredits ?? 0).toFixed(2))}</td>
          <td>
            <button class="btn secondary sm" data-mint-portal="${esc(t.id)}">Customer Portal</button>
            <button class="btn secondary sm" data-open-stmt="${esc(t.id)}">A4 Statement</button>
          </td>
        </tr>`
      )
      .join('');

    document.getElementById('plansBody').innerHTML = state.plans
      .map(
        (p) => `<tr>
          <td><code>${esc(p.id)}</code></td>
          <td><strong>${esc(p.name)}</strong></td>
          <td class="num">$${esc(p.monthlyPriceUsd)}</td>
          <td class="num">${esc(p.includedMonthlyCredits.toLocaleString('en-US'))}</td>
          <td><code>${esc(p.overagePolicy)}</code>${p.overageCapCredits ? ` (cap ${esc(p.overageCapCredits)})` : ''}</td>
          <td class="num">${esc(p.defaultRpm)}</td>
        </tr>`
      )
      .join('');
  }

  async function loadLedger() {
    const { data } = await api('/api/ledger?limit=50');
    document.getElementById('ledgerBody').innerHTML = (data.entries || [])
      .map(
        (e) => `<tr>
          <td>#${esc(e.seq)}</td>
          <td>${esc((e.createdAt || '').slice(0, 19).replace('T', ' '))}</td>
          <td><code>${esc(e.tenantId)}</code></td>
          <td><code>${esc(e.type)}</code></td>
          <td class="num"><strong>${esc(Number(e.amountCredits).toFixed(4))}</strong></td>
          <td>${esc(e.description)}</td>
          <td><code>${esc((e.hash || '').slice(0, 14))}…</code></td>
        </tr>`
      )
      .join('');
  }

  async function loadMetering() {
    const [prRes, usRes] = await Promise.all([api('/api/pricing'), api('/api/usage')]);
    state.pricingRules = prRes.data.pricingRules || [];
    populateMetricSelect();

    document.getElementById('pricingBody').innerHTML = state.pricingRules
      .map(
        (r) => `<tr>
          <td><code>${esc(r.metric)}</code></td>
          <td>${esc(r.pricingModel)}</td>
          <td>${esc(r.unit)}</td>
          <td class="num">${esc(r.creditsPerUnit)}</td>
        </tr>`
      )
      .join('');

    document.getElementById('usageMetricBody').innerHTML = (usRes.data.byMetric || [])
      .map(
        (m) => `<tr>
          <td><code>${esc(m.metric)}</code></td>
          <td class="num">${esc(m.eventCount)}</td>
          <td class="num">${esc(m.quantity.toLocaleString('en-US'))}</td>
          <td class="num"><strong>${esc(m.credits.toFixed(4))}</strong></td>
        </tr>`
      )
      .join('') || '<tr><td colspan="4">No metered events yet.</td></tr>';
  }

  async function loadWebhooks() {
    const { data } = await api('/api/webhooks');
    document.getElementById('webhooksBody').innerHTML = (data.webhooks || [])
      .map(
        (w) => `<tr>
          <td><strong>${esc(w.name)}</strong></td>
          <td><code>${esc(w.url)}</code></td>
          <td>${esc((w.events || []).join(', '))}</td>
          <td>
            <button class="btn secondary sm" data-test-wh="${esc(w.id)}">Test</button>
            <button class="btn secondary sm" data-rot-wh="${esc(w.id)}">Rotate</button>
            <button class="btn danger sm" data-del-wh="${esc(w.id)}">Del</button>
          </td>
        </tr>`
      )
      .join('') || '<tr><td colspan="4">No webhooks configured.</td></tr>';

    document.getElementById('deliveriesBody').innerHTML = (data.deliveries || [])
      .slice(0, 20)
      .map(
        (d) => `<tr>
          <td>${esc((d.timestamp || '').slice(11, 19))}</td>
          <td><code>${esc(d.event)}</code></td>
          <td><span class="pill ${d.status === 'delivered' ? 'ok' : 'danger'}">${esc(d.status)}</span></td>
          <td class="num">${esc(d.httpStatus || 0)}</td>
        </tr>`
      )
      .join('') || '<tr><td colspan="4">No deliveries yet.</td></tr>';
  }

  async function loadSecurity() {
    const [tokRes, audRes] = await Promise.all([api('/api/tokens'), api('/api/audit?limit=40')]);
    document.getElementById('tokensBody').innerHTML = (tokRes.data.tokens || [])
      .map(
        (t) => `<tr>
          <td><strong>${esc(t.name)}</strong></td>
          <td><code>${esc(t.prefix)}…</code></td>
          <td><code>${esc(t.tenantId)}</code></td>
          <td>${esc((t.scopes || []).join(', '))}</td>
          <td>${t.revokedAt ? '<span class="pill danger">Revoked</span>' : `<button class="btn danger sm" data-rev-tok="${esc(t.id)}">Revoke</button>`}</td>
        </tr>`
      )
      .join('') || '<tr><td colspan="5">No scoped tokens minted yet.</td></tr>';

    document.getElementById('auditBody').innerHTML = (audRes.data.entries || [])
      .map(
        (a) => `<tr>
          <td>#${esc(a.seq)}</td>
          <td><code>${esc(a.actor)}</code></td>
          <td>${esc(a.action)}</td>
          <td><code>${esc(a.resourceType)}:${esc(a.resourceId || '*')}</code></td>
        </tr>`
      )
      .join('');
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const badge = document.getElementById('sseBadge');
    const feed = document.getElementById('sseFeed');
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;

    const pushLine = (tag, payload) => {
      const line = `[${new Date().toISOString().slice(11, 19)}] ${tag}: ${JSON.stringify(payload)}`;
      const lines = feed.textContent.startsWith('Waiting') ? [] : feed.textContent.split('\n');
      lines.unshift(line);
      feed.textContent = lines.slice(0, 18).join('\n');
    };

    es.addEventListener('connected', () => {
      badge.textContent = 'SSE: Live';
      badge.className = 'pill ok';
    });
    es.addEventListener('decision', (e) => {
      pushLine('DECISION', JSON.parse(e.data));
      loadOverview().catch(() => {});
    });
    es.addEventListener('wallet', (e) => {
      pushLine('WALLET', JSON.parse(e.data));
      loadLedger().catch(() => {});
    });
    es.addEventListener('meter', (e) => {
      pushLine('METER', JSON.parse(e.data));
    });
    es.addEventListener('alert', (e) => {
      pushLine('ALERT', JSON.parse(e.data));
    });
    es.onerror = () => {
      badge.textContent = 'SSE: Reconnecting';
      badge.className = 'pill warn';
    };
  }

  async function refreshAll() {
    try {
      await Promise.all([
        loadOverview(),
        loadTenantsAndPlans(),
        loadPolicies(),
        loadLedger(),
        loadMetering(),
        loadWebhooks(),
        loadSecurity()
      ]);
    } catch (err) {
      toast(`Error: ${err.message}`);
    }
  }

  // ---- Navigation ----
  document.getElementById('mainNav').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-view]');
    if (!btn) return;
    const view = btn.dataset.view;
    document.querySelectorAll('#mainNav button').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
    document.getElementById('viewTitle').textContent = btn.textContent.replace(/^\d+\.\s*/, '');
  });

  document.getElementById('btnConnect').addEventListener('click', () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    connectSse();
    refreshAll();
    toast('Reconnected with updated API key');
  });

  document.getElementById('btnRefreshAll').addEventListener('click', refreshAll);

  // ---- Simulator & Policies ----
  document.getElementById('btnSimCheck').addEventListener('click', async () => {
    try {
      const payload = {
        tenantId: document.getElementById('simTenant').value,
        resource: document.getElementById('simResource').value,
        cost: Number(document.getElementById('simCost').value) || 1,
        requireCredits: Number(document.getElementById('simCredits').value) || 0,
        deductCredits: Number(document.getElementById('simCredits').value) > 0
      };
      const res = await api('/api/check', { method: 'POST', body: JSON.stringify(payload) });
      document.getElementById('simOutput').textContent = JSON.stringify(res.data, null, 2);
      await loadOverview();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('btnSimBurst').addEventListener('click', async () => {
    try {
      const tenantId = document.getElementById('simTenant').value;
      const resource = document.getElementById('simResource').value;
      const cost = Number(document.getElementById('simCost').value) || 1;
      const items = Array.from({ length: 5 }, () => ({ tenantId, resource, cost }));
      const res = await api('/api/check/batch', { method: 'POST', body: JSON.stringify({ items }) });
      document.getElementById('simOutput').textContent = JSON.stringify(res.data, null, 2);
      await loadOverview();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('btnResetLimiter').addEventListener('click', async () => {
    try {
      await api('/api/limiter/reset', { method: 'POST', body: JSON.stringify({}) });
      toast('Rate-limit counters reset');
    } catch (err) { toast(err.message); }
  });

  document.getElementById('btnCreatePolicy').addEventListener('click', async () => {
    try {
      const scope = document.getElementById('polScope').value;
      const target = document.getElementById('polTarget').value.trim();
      await api('/api/policies', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('polName').value.trim(),
          algorithm: document.getElementById('polAlgo').value,
          scope,
          planId: scope === 'plan' ? target : null,
          tenantId: scope === 'tenant' ? target : null,
          resourcePattern: document.getElementById('polPattern').value.trim() || '*',
          limit: Number(document.getElementById('polLimit').value) || 60,
          windowSec: Number(document.getElementById('polWindow').value) || 60,
          burst: Number(document.getElementById('polBurst').value) || 60
        })
      });
      toast('Policy saved');
      await loadPolicies();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('policiesBody').addEventListener('click', async (e) => {
    const id = e.target.dataset?.delPolicy;
    if (!id) return;
    await api(`/api/policies/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast('Policy deleted');
    await loadPolicies();
  });

  // ---- Tenants & Plans ----
  document.getElementById('btnCreateTenant').addEventListener('click', async () => {
    try {
      await api('/api/tenants', {
        method: 'POST',
        body: JSON.stringify({
          id: document.getElementById('newTenantId').value.trim() || undefined,
          name: document.getElementById('newTenantName').value.trim(),
          planId: document.getElementById('newTenantPlan').value,
          initialCredits: Number(document.getElementById('newTenantCredits').value) || 0
        })
      });
      toast('Tenant created');
      await Promise.all([loadTenantsAndPlans(), loadLedger(), loadOverview()]);
    } catch (err) { toast(err.message); }
  });

  document.getElementById('btnCreatePlan').addEventListener('click', async () => {
    try {
      await api('/api/plans', {
        method: 'POST',
        body: JSON.stringify({
          id: document.getElementById('newPlanId').value.trim() || undefined,
          name: document.getElementById('newPlanName').value.trim(),
          monthlyPriceUsd: Number(document.getElementById('newPlanPrice').value) || 0,
          includedMonthlyCredits: Number(document.getElementById('newPlanCredits').value) || 0,
          overagePolicy: document.getElementById('newPlanOverage').value,
          overageCapCredits: Number(document.getElementById('newPlanCap').value) || 0
        })
      });
      toast('Plan saved');
      await loadTenantsAndPlans();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('tenantsBody').addEventListener('click', async (e) => {
    const tid = e.target.dataset?.mintPortal;
    if (tid) {
      const { data } = await api('/api/portal/tokens', {
        method: 'POST',
        body: JSON.stringify({ tenantId: tid, ttlSec: 3600, brandingName: 'RateShield Customer Cloud' })
      });
      const out = document.getElementById('portalLinkOutput');
      out.style.display = 'block';
      out.textContent = `Signed Portal URL (valid until ${data.expiresAt}):\n${location.origin}${data.portalPath}`;
      window.open(data.portalPath, '_blank');
      return;
    }
    const stmtTid = e.target.dataset?.openStmt;
    if (stmtTid) {
      window.open(`/api/export/statement/${encodeURIComponent(stmtTid)}.html?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
    }
  });

  // ---- Wallets & Reservations ----
  document.getElementById('btnGrantCredits').addEventListener('click', async () => {
    try {
      const tid = document.getElementById('walTenant').value;
      const days = Number(document.getElementById('walExpiresDays').value);
      const expiresAt = days > 0 ? new Date(Date.now() + days * 86400_000).toISOString() : null;
      const { data } = await api(`/api/wallets/${encodeURIComponent(tid)}/grant`, {
        method: 'POST',
        body: JSON.stringify({
          credits: Number(document.getElementById('walCredits').value),
          source: document.getElementById('walSource').value,
          expiresAt,
          description: 'Studio manual credit grant'
        })
      });
      document.getElementById('walletActionOutput').textContent = JSON.stringify(data, null, 2);
      toast('Credits granted');
      await Promise.all([loadTenantsAndPlans(), loadLedger(), loadOverview()]);
    } catch (err) { toast(err.message); }
  });

  document.getElementById('btnDebitCredits').addEventListener('click', async () => {
    try {
      const tid = document.getElementById('walTenant').value;
      const { data } = await api(`/api/wallets/${encodeURIComponent(tid)}/debit`, {
        method: 'POST',
        body: JSON.stringify({
          credits: Number(document.getElementById('walCredits').value),
          description: 'Studio manual credit debit'
        })
      });
      document.getElementById('walletActionOutput').textContent = JSON.stringify(data, null, 2);
      toast(data.allowed ? 'Credits debited' : 'Insufficient credits (402)');
      await Promise.all([loadTenantsAndPlans(), loadLedger(), loadOverview()]);
    } catch (err) { toast(err.message); }
  });

  document.getElementById('btnSweepLots').addEventListener('click', async () => {
    const { data } = await api('/api/wallets/expire-sweep', { method: 'POST', body: JSON.stringify({}) });
    document.getElementById('walletActionOutput').textContent = JSON.stringify(data, null, 2);
    toast('Expiration sweep complete');
    await Promise.all([loadTenantsAndPlans(), loadLedger(), loadOverview()]);
  });

  document.getElementById('btnVerifyLedger').addEventListener('click', async () => {
    const { data } = await api('/api/ledger/verify');
    document.getElementById('walletActionOutput').textContent = JSON.stringify(data, null, 2);
    toast(data.valid ? 'Double-entry SHA-256 ledger VERIFIED' : 'Ledger verification failed!');
  });

  document.getElementById('btnReserve').addEventListener('click', async () => {
    try {
      const tid = document.getElementById('resTenant').value;
      const { data } = await api(`/api/wallets/${encodeURIComponent(tid)}/reserve`, {
        method: 'POST',
        body: JSON.stringify({ estimatedCredits: Number(document.getElementById('resEstimate').value) })
      });
      if (data.reservation?.id) document.getElementById('resIdInput').value = data.reservation.id;
      document.getElementById('walletActionOutput').textContent = JSON.stringify(data, null, 2);
      toast('Reservation hold created');
      await Promise.all([loadTenantsAndPlans(), loadLedger()]);
    } catch (err) { toast(err.message); }
  });

  document.getElementById('btnSettle').addEventListener('click', async () => {
    try {
      const tid = document.getElementById('resTenant').value;
      const rid = document.getElementById('resIdInput').value.trim();
      const { data } = await api(`/api/wallets/${encodeURIComponent(tid)}/reservations/${encodeURIComponent(rid)}/settle`, {
        method: 'POST',
        body: JSON.stringify({ actualCredits: Number(document.getElementById('resActual').value) })
      });
      document.getElementById('walletActionOutput').textContent = JSON.stringify(data, null, 2);
      toast('Reservation settled & unused delta refunded');
      await Promise.all([loadTenantsAndPlans(), loadLedger()]);
    } catch (err) { toast(err.message); }
  });

  document.getElementById('btnRelease').addEventListener('click', async () => {
    try {
      const tid = document.getElementById('resTenant').value;
      const rid = document.getElementById('resIdInput').value.trim();
      const { data } = await api(`/api/wallets/${encodeURIComponent(tid)}/reservations/${encodeURIComponent(rid)}/release`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Released from Operations Studio' })
      });
      document.getElementById('walletActionOutput').textContent = JSON.stringify(data, null, 2);
      toast('Reservation released back to available');
      await Promise.all([loadTenantsAndPlans(), loadLedger()]);
    } catch (err) { toast(err.message); }
  });

  // ---- Metering & Pricing ----
  document.getElementById('btnMeterEvent').addEventListener('click', async () => {
    try {
      const { data } = await api('/api/meter', {
        method: 'POST',
        body: JSON.stringify({
          tenantId: document.getElementById('metTenant').value,
          metric: document.getElementById('metMetric').value,
          quantity: Number(document.getElementById('metQty').value),
          idempotencyKey: document.getElementById('metIdemp').value.trim() || undefined
        })
      });
      document.getElementById('meterOutput').textContent = JSON.stringify(data, null, 2);
      toast(data.allowed ? 'Usage metered & wallet debited' : 'Wallet blocked (402)');
      await Promise.all([loadMetering(), loadTenantsAndPlans(), loadLedger(), loadOverview()]);
    } catch (err) { toast(err.message); }
  });

  document.getElementById('btnSavePricing').addEventListener('click', async () => {
    try {
      await api('/api/pricing', {
        method: 'POST',
        body: JSON.stringify({
          metric: document.getElementById('prMetric').value.trim(),
          displayName: document.getElementById('prName').value.trim(),
          unit: document.getElementById('prUnit').value.trim() || 'unit',
          pricingModel: 'unit',
          creditsPerUnit: Number(document.getElementById('prRate').value) || 0
        })
      });
      toast('Pricing rule saved');
      await loadMetering();
    } catch (err) { toast(err.message); }
  });

  // ---- Webhooks ----
  document.getElementById('btnCreateWebhook').addEventListener('click', async () => {
    try {
      const events = document.getElementById('whEvents').value.split(',').map((s) => s.trim()).filter(Boolean);
      await api('/api/webhooks', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('whName').value.trim(),
          url: document.getElementById('whUrl').value.trim(),
          tenantId: document.getElementById('whTenant').value.trim() || '*',
          events
        })
      });
      toast('Webhook registered');
      await loadWebhooks();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('webhooksBody').addEventListener('click', async (e) => {
    const testId = e.target.dataset?.testWh;
    const rotId = e.target.dataset?.rotWh;
    const delId = e.target.dataset?.delWh;
    if (testId) {
      await api(`/api/webhooks/${encodeURIComponent(testId)}/test`, { method: 'POST', body: '{}' });
      toast('Test webhook fired');
      await loadWebhooks();
    } else if (rotId) {
      await api(`/api/webhooks/${encodeURIComponent(rotId)}/rotate`, { method: 'POST', body: '{}' });
      toast('Webhook secret rotated (dual-secret grace active)');
      await loadWebhooks();
    } else if (delId) {
      await api(`/api/webhooks/${encodeURIComponent(delId)}`, { method: 'DELETE' });
      toast('Webhook deleted');
      await loadWebhooks();
    }
  });

  // ---- Tokens & Exports ----
  document.getElementById('btnCreateToken').addEventListener('click', async () => {
    try {
      const scopes = document.getElementById('tokScopes').value.split(',').map((s) => s.trim()).filter(Boolean);
      const { data } = await api('/api/tokens', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('tokName').value.trim(),
          tenantId: document.getElementById('tokTenant').value.trim() || '*',
          scopes
        })
      });
      const out = document.getElementById('tokenOutput');
      out.style.display = 'block';
      out.textContent = `Copy this token now (shown once):\n${data.token}`;
      toast('Scoped API token generated');
      await loadSecurity();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('tokensBody').addEventListener('click', async (e) => {
    const id = e.target.dataset?.revTok;
    if (!id) return;
    await api(`/api/tokens/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: '{}' });
    toast('Token revoked');
    await loadSecurity();
  });

  document.getElementById('btnExportLedgerCsv').addEventListener('click', () => {
    window.open(`/api/export/ledger.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('btnExportUsageCsv').addEventListener('click', () => {
    window.open(`/api/export/usage.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('btnExportForensic').addEventListener('click', () => {
    window.open(`/api/export/forensic.json?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('btnOpenMetrics').addEventListener('click', () => {
    window.open('/metrics', '_blank');
  });

  connectSse();
  refreshAll();
})();
