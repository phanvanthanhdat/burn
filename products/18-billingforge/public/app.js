(function () {
  const $ = (id) => document.getElementById(id);
  const state = {
    token: 'bf_adm_demo_admin_token_2026',
    analytics: null,
    plans: [],
    coupons: [],
    customers: [],
    subscriptions: [],
    invoices: [],
    creditNotes: [],
    dunning: null,
    revrec: null,
    keys: [],
    tokens: [],
    webhooks: [],
    audit: null,
    sse: null
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function money(cents, currency = 'USD') {
    const n = Number(cents || 0);
    const neg = n < 0;
    const abs = Math.abs(n);
    if (currency === 'VND' || currency === 'JPY' || currency === 'KRW') {
      return `${neg ? '-' : ''}${abs.toLocaleString('en-US')} ${currency}`;
    }
    const sym = currency === 'EUR' ? '€' : currency === 'GBP' ? '£' : '$';
    return `${neg ? '-' : ''}${sym}${(abs / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.display = 'none'; }, 3800);
  }

  async function api(method, url, body = null) {
    const headers = { Authorization: `Bearer ${state.token}` };
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
    return data;
  }

  function openProtectedUrl(url) {
    const sep = url.includes('?') ? '&' : '?';
    window.open(`${url}${sep}token=${encodeURIComponent(state.token)}`, '_blank', 'noopener');
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const es = new EventSource(`/api/stream?token=${encodeURIComponent(state.token)}`);
    const feed = $('live-events');
    const pushFeed = (label, data) => {
      const div = document.createElement('div');
      div.className = 'event-item';
      div.innerHTML = `<strong>${esc(label)}</strong> <span class="mono">${esc(JSON.stringify(data))}</span>`;
      feed.prepend(div);
      while (feed.children.length > 25) feed.lastChild.remove();
    };
    es.onopen = () => { $('sse-pill').textContent = 'SSE Live'; };
    es.onerror = () => { $('sse-pill').textContent = 'SSE Reconnecting'; };
    const events = [
      'connected', 'subscription.created', 'subscription.changed', 'subscription.canceled',
      'invoice.paid', 'invoice.payment_failed', 'credit_note.issued', 'dunning.tick_processed',
      'revrec.recognized', 'billing.cycle_renewed'
    ];
    events.forEach((evt) => {
      es.addEventListener(evt, (e) => {
        try { pushFeed(evt, JSON.parse(e.data)); } catch { pushFeed(evt, e.data); }
      });
    });
    state.sse = es;
  }

  async function loadAll() {
    state.token = $('api-token-input').value.trim();
    const health = await fetch('/api/health').then((r) => r.json());
    const hp = $('health-pill');
    hp.textContent = health.trialBalanceBalanced && health.auditChainValid ? 'GL Balanced · Audit OK' : 'Integrity Warning';
    hp.className = `pill ${health.trialBalanceBalanced && health.auditChainValid ? '' : 'bad'}`;

    const [analyticsRes, plansRes, couponsRes, cusRes, subRes, invRes, cnRes, dunRes, rrRes, keysRes, whRes, audRes] = await Promise.all([
      api('GET', '/api/analytics'),
      api('GET', '/api/plans'),
      api('GET', '/api/coupons'),
      api('GET', '/api/customers'),
      api('GET', '/api/subscriptions'),
      api('GET', '/api/invoices'),
      api('GET', '/api/credit-notes'),
      api('GET', '/api/dunning'),
      api('GET', '/api/revrec'),
      api('GET', '/api/keys'),
      api('GET', '/api/webhooks'),
      api('GET', '/api/audit')
    ]);

    state.analytics = analyticsRes.analytics;
    state.plans = plansRes.plans || [];
    state.coupons = couponsRes.coupons || [];
    state.customers = cusRes.customers || [];
    state.subscriptions = subRes.subscriptions || [];
    state.invoices = invRes.invoices || [];
    state.creditNotes = cnRes.creditNotes || [];
    state.dunning = dunRes;
    state.revrec = rrRes;
    state.keys = keysRes.keys || [];
    state.webhooks = whRes.webhooks || [];
    state.audit = audRes;

    try {
      const tokRes = await api('GET', '/api/tokens');
      state.tokens = tokRes.tokens || [];
    } catch {
      state.tokens = [];
    }

    renderAll();
  }

  function renderAll() {
    renderOverview();
    renderCatalog();
    renderSubscriptions();
    renderInvoices();
    renderDunning();
    renderRevRec();
    renderSecurity();
  }

  function renderOverview() {
    const a = state.analytics;
    if (!a) return;
    $('kpi-overview').innerHTML = `
      <div class="card"><div class="kpi-label">Active MRR</div><div class="kpi-val">${esc(money(a.mrrCents))}</div><div class="kpi-sub">ARPU ${esc(money(a.arpuCents))}</div></div>
      <div class="card"><div class="kpi-label">Annual Run Rate (ARR)</div><div class="kpi-val">${esc(money(a.arrCents))}</div><div class="kpi-sub">${a.subscriptions.active} active · ${a.subscriptions.pastDue} past due</div></div>
      <div class="card"><div class="kpi-label">Net / Gross Retention</div><div class="kpi-val">${a.nrrPct}% / ${a.grrPct}%</div><div class="kpi-sub">NRR / GRR Cohort</div></div>
      <div class="card"><div class="kpi-label">ASC 606 Deferred</div><div class="kpi-val">${esc(money(a.revrec.totalDeferredCents))}</div><div class="kpi-sub">Recognized: ${esc(money(a.revrec.totalRecognizedCents))}</div></div>
      <div class="card"><div class="kpi-label">Dunning At-Risk</div><div class="kpi-val">${esc(money(a.dunning.atRiskCents))}</div><div class="kpi-sub">Recovered: ${esc(money(a.dunning.recoveredCents))} (${a.dunning.recoveryRatePct}%)</div></div>
    `;

    const w = a.waterfall;
    $('waterfall-table').innerHTML = `
      <table>
        <tbody>
          <tr><td>New MRR</td><td class="num">${esc(money(w.newMrrCents))}</td></tr>
          <tr><td>Expansion MRR</td><td class="num" style="color:var(--green)">+${esc(money(w.expansionMrrCents))}</td></tr>
          <tr><td>Contraction MRR</td><td class="num" style="color:var(--amber)">-${esc(money(w.contractionMrrCents))}</td></tr>
          <tr><td>Churned MRR</td><td class="num" style="color:var(--red)">-${esc(money(w.churnMrrCents))}</td></tr>
          <tr><td>Reactivation MRR</td><td class="num">${esc(money(w.reactivationMrrCents))}</td></tr>
          <tr><th>Net New MRR</th><th class="num">${esc(money(w.netNewMrrCents))}</th></tr>
        </tbody>
      </table>
    `;

    const fc = a.revrec.monthlyForecast || [];
    $('forecast-table').innerHTML = `
      <table>
        <thead><tr><th>Month</th><th class="num">Recognized</th><th class="num">Deferred</th><th class="num">Total Scheduled</th></tr></thead>
        <tbody>
          ${fc.map((r) => `<tr><td class="mono">${esc(r.month)}</td><td class="num">${esc(money(r.recognizedCents))}</td><td class="num">${esc(money(r.deferredCents))}</td><td class="num">${esc(money(r.totalCents))}</td></tr>`).join('')}
        </tbody>
      </table>
    `;
  }

  function renderCatalog() {
    $('plans-table').innerHTML = `
      <table>
        <thead><tr><th>ID / Code</th><th>Name</th><th>Model</th><th>Interval</th><th class="num">Base / Unit</th><th>Entitlements</th></tr></thead>
        <tbody>
          ${state.plans.map((p) => `
            <tr>
              <td class="mono">${esc(p.id)}<br/><small>${esc(p.code)}</small></td>
              <td>${esc(p.name)}</td>
              <td><span class="pill info">${esc(p.billingModel)}</span></td>
              <td>${esc(p.interval)}</td>
              <td class="num">${p.baseAmountCents ? `${esc(money(p.baseAmountCents, p.currency))} + ` : ''}${esc(money(p.unitAmountCents, p.currency))}</td>
              <td class="mono">${esc((p.entitlements || []).join(', '))}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;

    $('coupons-table').innerHTML = `
      <table>
        <thead><tr><th>Code</th><th>Type</th><th>Value</th><th>Duration</th><th class="num">Redemptions</th></tr></thead>
        <tbody>
          ${state.coupons.map((c) => `
            <tr>
              <td class="mono"><strong>${esc(c.code)}</strong></td>
              <td>${esc(c.type)}</td>
              <td>${c.type === 'percent' ? `${(c.percentOffBps / 100).toFixed(2)}%` : esc(money(c.amountOffCents, c.currency))}</td>
              <td>${esc(c.duration)}${c.durationMonths ? ` (${c.durationMonths}m)` : ''}</td>
              <td class="num">${c.redemptionCount}${c.maxRedemptions ? ` / ${c.maxRedemptions}` : ''}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  function renderSubscriptions() {
    $('sub-customer').innerHTML = state.customers.map((c) => `<option value="${esc(c.id)}">${esc(c.company)} (${esc(c.id)})</option>`).join('');
    const planOpts = state.plans.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} — ${esc(money(p.unitAmountCents, p.currency))}/${esc(p.interval)}</option>`).join('');
    $('sub-plan').innerHTML = planOpts;
    $('pro-plan').innerHTML = planOpts;
    const subOpts = state.subscriptions.map((s) => `<option value="${esc(s.id)}">${esc(s.id)} — ${esc(s.planName)} (${s.quantity} qty, ${s.status})</option>`).join('');
    $('pro-sub').innerHTML = subOpts;
    $('usg-sub').innerHTML = subOpts;

    $('customers-table').innerHTML = `
      <table>
        <thead><tr><th>Company</th><th>Email</th><th>Tax</th><th class="num">Credit Balance</th><th>Actions</th></tr></thead>
        <tbody>
          ${state.customers.map((c) => `
            <tr>
              <td><strong>${esc(c.company)}</strong><br/><span class="mono">${esc(c.id)}</span></td>
              <td>${esc(c.email)}</td>
              <td>${c.reverseCharge ? 'Reverse Charge 0%' : `${(c.taxRateBps / 100).toFixed(2)}%`}</td>
              <td class="num">${esc(money(c.creditBalanceCents, c.currency))}</td>
              <td><button class="btn secondary sm" data-portal-cus="${esc(c.id)}">Open Signed Portal</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;

    $('subs-table').innerHTML = `
      <table>
        <thead><tr><th>Sub ID</th><th>Customer</th><th>Plan</th><th>Qty</th><th class="num">MRR</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>
          ${state.subscriptions.map((s) => `
            <tr>
              <td class="mono">${esc(s.id)}</td>
              <td class="mono">${esc(s.customerId)}</td>
              <td>${esc(s.planName)} (${esc(s.interval)})</td>
              <td>${s.quantity}</td>
              <td class="num">${esc(money(s.mrrCents, s.currency))}</td>
              <td><span class="pill ${s.status === 'active' ? '' : s.status === 'past_due' ? 'warn' : 'bad'}">${esc(s.status)}</span></td>
              <td class="actions">
                ${s.status === 'active' ? `<button class="btn secondary sm" data-sub-pause="${esc(s.id)}">Pause</button>` : ''}
                ${s.status === 'paused' ? `<button class="btn secondary sm" data-sub-resume="${esc(s.id)}">Resume</button>` : ''}
                ${s.status !== 'canceled' ? `<button class="btn danger sm" data-sub-cancel="${esc(s.id)}">Cancel</button>` : ''}
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  function renderInvoices() {
    $('invoices-table').innerHTML = `
      <table>
        <thead><tr><th>Number</th><th>Customer</th><th>Status</th><th class="num">Total</th><th class="num">Due</th><th>Receipt Key</th><th>Actions</th></tr></thead>
        <tbody>
          ${state.invoices.map((inv) => `
            <tr>
              <td class="mono"><strong>${esc(inv.number)}</strong><br/>${esc(inv.id)}</td>
              <td class="mono">${esc(inv.customerId)}</td>
              <td><span class="pill ${inv.status === 'paid' ? '' : inv.status === 'open' ? 'warn' : 'bad'}">${esc(inv.status)}</span></td>
              <td class="num">${esc(money(inv.totalCents, inv.currency))}</td>
              <td class="num">${esc(money(inv.amountDueCents, inv.currency))}</td>
              <td class="mono">${esc(inv.receipt?.keyId || '-')}</td>
              <td class="actions">
                ${inv.status === 'open' ? `<button class="btn sm" data-inv-pay="${esc(inv.id)}">Pay Full</button>` : ''}
                ${inv.status === 'open' ? `<button class="btn danger sm" data-inv-fail="${esc(inv.id)}">Fail Pay</button>` : ''}
                <button class="btn secondary sm" data-inv-credit="${esc(inv.id)}">Credit $10</button>
                <button class="btn secondary sm" data-inv-verify="${esc(inv.id)}">Verify Ed25519</button>
                <button class="btn secondary sm" data-inv-html="${esc(inv.id)}">A4 HTML</button>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;

    $('credits-table').innerHTML = `
      <table>
        <thead><tr><th>CN Number</th><th>Invoice</th><th>Settlement</th><th>Reason</th><th class="num">Amount</th></tr></thead>
        <tbody>
          ${state.creditNotes.map((cn) => `
            <tr>
              <td class="mono">${esc(cn.number)}</td>
              <td class="mono">${esc(cn.invoiceNumber)}</td>
              <td>${esc(cn.settlement)}</td>
              <td>${esc(cn.reason)}</td>
              <td class="num">${esc(money(cn.amountCents, cn.currency))}</td>
            </tr>
          `).join('') || '<tr><td colspan="5" style="color:var(--muted)">No credit notes issued yet.</td></tr>'}
        </tbody>
      </table>
    `;
  }

  function renderDunning() {
    if (!state.dunning) return;
    const p = state.dunning.policy;
    $('dun-schedule').value = (p.retryScheduleDays || []).join(',');
    $('dun-grace').value = p.gracePeriodDays;
    $('dun-action').value = p.exhaustionAction;

    $('dunning-table').innerHTML = `
      <table>
        <thead><tr><th>Campaign</th><th>Invoice</th><th>Status</th><th>Decline</th><th>Attempts</th><th class="num">At Risk</th><th>Next Retry</th></tr></thead>
        <tbody>
          ${(state.dunning.campaigns || []).map((c) => `
            <tr>
              <td class="mono">${esc(c.id)}</td>
              <td class="mono">${esc(c.invoiceNumber)}</td>
              <td><span class="pill ${c.status === 'recovered' ? '' : c.status === 'active' ? 'warn' : 'bad'}">${esc(c.status)}</span></td>
              <td>${esc(c.lastFailureCode)} (${esc(c.declineType)})</td>
              <td>${c.attemptCount} / ${c.maxAttempts}</td>
              <td class="num">${esc(money(c.amountAtRiskCents, c.currency))}</td>
              <td class="mono">${esc(c.nextRetryAt ? c.nextRetryAt.slice(0, 16) : '-')}</td>
            </tr>
          `).join('') || '<tr><td colspan="7" style="color:var(--muted)">No dunning campaigns.</td></tr>'}
        </tbody>
      </table>
    `;
  }

  function renderRevRec() {
    if (!state.revrec) return;
    if (!$('revrec-asof').value) {
      $('revrec-asof').value = new Date().toISOString().slice(0, 10);
    }
    const tb = state.revrec.trialBalance;
    $('trial-balance-box').innerHTML = `
      <span class="pill ${tb.balanced ? '' : 'bad'}">Trial Balance: ${tb.balanced ? 'BALANCED (0¢ variance)' : `DRIFT ${tb.varianceCents}¢`}</span>
      <span class="pill info">Debits: ${esc(money(tb.grandDebitCents))}</span>
      <span class="pill info">Credits: ${esc(money(tb.grandCreditCents))}</span>
    `;

    $('schedules-table').innerHTML = `
      <table>
        <thead><tr><th>Invoice</th><th>Period</th><th class="num">Total</th><th class="num">Recognized</th><th class="num">Deferred</th><th>Buckets</th></tr></thead>
        <tbody>
          ${(state.revrec.schedules || []).map((sc) => `
            <tr>
              <td class="mono">${esc(sc.invoiceNumber)}</td>
              <td class="mono">${esc(sc.serviceStart)} → ${esc(sc.serviceEnd)}</td>
              <td class="num">${esc(money(sc.totalRecognizableCents, sc.currency))}</td>
              <td class="num" style="color:var(--green)">${esc(money(sc.recognizedCents, sc.currency))}</td>
              <td class="num" style="color:var(--amber)">${esc(money(sc.deferredCents, sc.currency))}</td>
              <td>${sc.buckets.length} mo</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;

    $('je-table').innerHTML = `
      <table>
        <thead><tr><th>Seq</th><th>Date</th><th>Ref</th><th>Lines</th><th class="num">Amount</th></tr></thead>
        <tbody>
          ${(state.revrec.journalEntries || []).slice(-20).reverse().map((je) => `
            <tr>
              <td class="mono">#${je.seq}</td>
              <td class="mono">${esc(je.date)}</td>
              <td class="mono">${esc(je.referenceType)}</td>
              <td class="mono">${je.lines.map((l) => `${l.debitCents ? 'DR' : 'CR'} ${esc(l.account)} ${esc(money(l.debitCents || l.creditCents, je.currency))}`).join(' | ')}</td>
              <td class="num">${esc(money(je.totalDebitCents, je.currency))}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  function renderSecurity() {
    $('keys-table').innerHTML = `
      <table>
        <thead><tr><th>Key ID</th><th>Fingerprint</th><th>Status</th></tr></thead>
        <tbody>
          ${state.keys.map((k) => `<tr><td class="mono">${esc(k.keyId)}</td><td class="mono">${esc(k.fingerprint)}</td><td><span class="pill ${k.status === 'active' ? '' : 'warn'}">${esc(k.status)}</span></td></tr>`).join('')}
        </tbody>
      </table>
    `;

    $('webhooks-table').innerHTML = `
      <table>
        <thead><tr><th>Name</th><th>URL</th><th>Secret</th><th>Actions</th></tr></thead>
        <tbody>
          ${state.webhooks.map((w) => `
            <tr>
              <td>${esc(w.name)}</td>
              <td class="mono">${esc(w.url)}</td>
              <td class="mono">${esc(w.secretPreview)}</td>
              <td><button class="btn secondary sm" data-wh-rotate="${esc(w.id)}">Rotate Secret</button></td>
            </tr>
          `).join('') || '<tr><td colspan="4" style="color:var(--muted)">No webhooks configured.</td></tr>'}
        </tbody>
      </table>
    `;

    if (state.audit) {
      const v = state.audit.verification;
      $('audit-summary').innerHTML = `
        <span class="pill ${v.valid ? '' : 'bad'}">SHA-256 Chain: ${v.valid ? 'INTACT' : 'BROKEN'} (${v.checked} entries)</span>
        <div class="mono" style="margin-top:6px;color:var(--muted)">Head: ${esc(v.headHash)}</div>
      `;
    }

    $('tokens-table').innerHTML = `
      <table>
        <thead><tr><th>Name</th><th>Role</th><th>Prefix</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>
          ${state.tokens.map((t) => `
            <tr>
              <td>${esc(t.name)}</td>
              <td><span class="pill info">${esc(t.role)}</span></td>
              <td class="mono">${esc(t.tokenPrefix)}</td>
              <td>${t.revokedAt ? '<span class="pill bad">Revoked</span>' : '<span class="pill">Active</span>'}</td>
              <td>${!t.revokedAt ? `<button class="btn danger sm" data-tok-revoke="${esc(t.id)}">Revoke</button>` : ''}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  // Navigation tabs
  const viewTitles = {
    overview: 'Executive Overview & MRR Waterfall',
    catalog: 'Plans, Coupons & Pricing Models',
    subscriptions: 'Customers, Subscriptions & Mid-Cycle Proration',
    invoices: 'Invoices, Payments, Usage & Credit Notes',
    dunning: 'Smart Dunning Recovery Engine',
    revrec: 'ASC 606 Revenue Recognition & Double-Entry GL',
    security: 'Security, Ed25519 Keys, Webhooks & Exports'
  };
  $('nav-tabs').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-view]');
    if (!btn) return;
    const view = btn.dataset.view;
    document.querySelectorAll('#nav-tabs button').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.view').forEach((s) => s.classList.toggle('active', s.id === `view-${view}`));
    $('view-title').textContent = viewTitles[view] || view;
  });

  // Action bindings
  $('btn-connect').onclick = () => loadAll().then(() => { connectSse(); toast('Connected & synced'); }).catch((e) => toast(e.message));
  $('btn-refresh-all').onclick = () => loadAll().then(() => toast('Data refreshed')).catch((e) => toast(e.message));

  $('btn-create-plan').onclick = async () => {
    try {
      await api('POST', '/api/plans', {
        name: $('plan-name').value,
        billingModel: $('plan-model').value,
        interval: $('plan-interval').value,
        unitAmountCents: Number($('plan-cents').value),
        currency: $('plan-currency').value
      });
      toast('Plan created');
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-create-coupon').onclick = async () => {
    try {
      const type = $('cpn-type').value;
      const val = Number($('cpn-value').value);
      await api('POST', '/api/coupons', {
        code: $('cpn-code').value,
        type,
        percentOffBps: type === 'percent' ? val : 0,
        amountOffCents: type === 'amount' ? val : 0,
        duration: $('cpn-duration').value
      });
      toast('Coupon created');
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-create-customer').onclick = async () => {
    try {
      await api('POST', '/api/customers', {
        company: $('cus-company').value,
        name: $('cus-name').value,
        email: $('cus-email').value,
        taxRateBps: Number($('cus-tax-bps').value || 0)
      });
      toast('Customer created');
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-create-sub').onclick = async () => {
    try {
      await api('POST', '/api/subscriptions', {
        customerId: $('sub-customer').value,
        planId: $('sub-plan').value,
        quantity: Number($('sub-qty').value || 1),
        couponCode: $('sub-coupon').value.trim() || undefined
      });
      toast('Subscription created & invoice finalized');
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-billing-tick').onclick = async () => {
    try {
      const res = await api('POST', '/api/billing/tick', {});
      toast(`Billing tick complete: ${res.renewed.length} renewed, ${res.canceled.length} canceled`);
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-pro-preview').onclick = async () => {
    try {
      const res = await api('POST', `/api/subscriptions/${encodeURIComponent($('pro-sub').value)}/proration-preview`, {
        newPlanId: $('pro-plan').value,
        newQuantity: Number($('pro-qty').value || 1)
      });
      $('pro-output').textContent = JSON.stringify(res.preview, null, 2);
    } catch (e) { toast(e.message); }
  };

  $('btn-pro-apply').onclick = async () => {
    try {
      const res = await api('POST', `/api/subscriptions/${encodeURIComponent($('pro-sub').value)}/change`, {
        newPlanId: $('pro-plan').value,
        newQuantity: Number($('pro-qty').value || 1)
      });
      $('pro-output').textContent = JSON.stringify(res.preview, null, 2);
      toast('Subscription updated with exact cent proration');
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-record-usage').onclick = async () => {
    try {
      await api('POST', '/api/usage', {
        subscriptionId: $('usg-sub').value,
        metricKey: $('usg-metric').value,
        quantity: Number($('usg-qty').value)
      });
      toast('Metered usage event recorded');
    } catch (e) { toast(e.message); }
  };

  $('btn-save-dunning').onclick = async () => {
    try {
      const days = $('dun-schedule').value.split(',').map((s) => Number(s.trim())).filter(Boolean);
      await api('PUT', '/api/dunning/policy', {
        retryScheduleDays: days,
        gracePeriodDays: Number($('dun-grace').value || 14),
        exhaustionAction: $('dun-action').value
      });
      toast('Dunning policy saved');
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-run-dunning-tick').onclick = async () => {
    try {
      const days = Number($('dun-sim-days').value || 0);
      const nowIso = new Date(Date.now() + days * 86400000).toISOString();
      const res = await api('POST', '/api/dunning/tick', {
        simulateOutcome: $('dun-sim-outcome').value,
        nowIso
      });
      toast(`Dunning tick processed ${res.processed} campaign(s)`);
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-run-revrec').onclick = async () => {
    try {
      const res = await api('POST', '/api/revrec/recognize', { asOfDate: $('revrec-asof').value });
      toast(`Recognized ${res.bucketsRecognized} bucket(s) totaling ${money(res.totalNewlyRecognizedCents)}`);
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-rotate-key').onclick = async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      toast(`Rotated active Ed25519 key to ${res.activeKey.keyId}`);
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-create-token').onclick = async () => {
    try {
      const res = await api('POST', '/api/tokens', { name: $('tok-name').value, role: $('tok-role').value });
      $('tok-output').textContent = `Token (copy once): ${res.token}`;
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-create-wh').onclick = async () => {
    try {
      await api('POST', '/api/webhooks', { name: $('wh-name').value, url: $('wh-url').value });
      toast('Webhook endpoint created');
      await loadAll();
    } catch (e) { toast(e.message); }
  };

  $('btn-test-wh').onclick = async () => {
    try {
      const res = await api('POST', '/api/webhooks/test', {});
      toast(`Dispatched ${res.deliveries.length} test ping(s)`);
    } catch (e) { toast(e.message); }
  };

  $('btn-export-gl').onclick = () => openProtectedUrl('/api/exports/general-ledger.csv');
  $('btn-export-asc606-html').onclick = () => openProtectedUrl('/api/exports/asc606-report.html');
  $('btn-export-inv-csv').onclick = () => openProtectedUrl('/api/exports/invoices.csv');
  $('btn-export-forensic').onclick = () => openProtectedUrl('/api/exports/forensic-bundle.json');
  $('btn-open-metrics').onclick = () => window.open('/metrics', '_blank', 'noopener');
  $('btn-open-jwks').onclick = () => window.open('/.well-known/billingforge-keys.json', '_blank', 'noopener');

  // Delegated row actions
  document.addEventListener('click', async (e) => {
    const t = e.target;
    try {
      if (t.dataset.portalCus) {
        const res = await api('POST', `/api/customers/${encodeURIComponent(t.dataset.portalCus)}/portal-link`, { ttlMinutes: 1440 });
        window.open(res.portalPath, '_blank', 'noopener');
        toast('Opened zero-leakage signed Customer Portal');
      } else if (t.dataset.subPause) {
        await api('POST', `/api/subscriptions/${encodeURIComponent(t.dataset.subPause)}/pause`, {});
        toast('Subscription paused');
        await loadAll();
      } else if (t.dataset.subResume) {
        await api('POST', `/api/subscriptions/${encodeURIComponent(t.dataset.subResume)}/resume`, {});
        toast('Subscription resumed');
        await loadAll();
      } else if (t.dataset.subCancel) {
        await api('POST', `/api/subscriptions/${encodeURIComponent(t.dataset.subCancel)}/cancel`, { atPeriodEnd: false });
        toast('Subscription canceled');
        await loadAll();
      } else if (t.dataset.invPay) {
        await api('POST', `/api/invoices/${encodeURIComponent(t.dataset.invPay)}/pay`, {});
        toast('Invoice paid & Ed25519 receipt updated');
        await loadAll();
      } else if (t.dataset.invFail) {
        await api('POST', `/api/invoices/${encodeURIComponent(t.dataset.invFail)}/fail-payment`, { failureCode: 'insufficient_funds' });
        toast('Payment failure recorded & dunning updated');
        await loadAll();
      } else if (t.dataset.invCredit) {
        await api('POST', `/api/invoices/${encodeURIComponent(t.dataset.invCredit)}/credit-note`, { amountCents: 1000, reason: 'studio_adjustment' });
        toast('Credit note issued ($10.00)');
        await loadAll();
      } else if (t.dataset.invVerify) {
        const res = await api('GET', `/api/invoices/${encodeURIComponent(t.dataset.invVerify)}/verify`);
        toast(`Ed25519 Verify ${res.invoiceNumber}: ${res.verification.valid ? 'VALID' : 'INVALID'} (${res.verification.keyId})`);
      } else if (t.dataset.invHtml) {
        openProtectedUrl(`/api/invoices/${encodeURIComponent(t.dataset.invHtml)}/html`);
      } else if (t.dataset.whRotate) {
        await api('POST', `/api/webhooks/${encodeURIComponent(t.dataset.whRotate)}/rotate`, {});
        toast('Webhook dual-secret rotated');
        await loadAll();
      } else if (t.dataset.tokRevoke) {
        await api('POST', `/api/tokens/${encodeURIComponent(t.dataset.tokRevoke)}/revoke`, {});
        toast('API token revoked');
        await loadAll();
      }
    } catch (err) {
      toast(err.message);
    }
  });

  loadAll().then(connectSse).catch((e) => toast(e.message));
})();
