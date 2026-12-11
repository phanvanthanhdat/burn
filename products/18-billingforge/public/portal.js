(function () {
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(window.location.search);
  const portalToken = params.get('token') || '';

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
    const sym = currency === 'EUR' ? '€' : currency === 'GBP' ? '£' : '$';
    return `${neg ? '-' : ''}${sym}${(abs / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  async function portalApi(method, url, body = null) {
    const headers = { 'X-Portal-Token': portalToken };
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadPortal() {
    if (!portalToken) {
      $('portal-status').textContent = 'Missing Token';
      $('portal-status').className = 'pill bad';
      return;
    }
    const data = await portalApi('GET', '/api/portal/overview');
    const c = data.customer;
    $('portal-company').textContent = `${c.company} — Billing Portal`;
    $('portal-subtitle').textContent = `${c.name} (${c.email}) · Currency: ${c.currency}`;
    $('portal-status').textContent = 'Verified Portal Session';

    const openDue = (data.invoices || []).reduce((s, i) => s + (i.amountDueCents || 0), 0);
    $('portal-kpis').innerHTML = `
      <div class="card"><div class="kpi-label">Active Subscriptions</div><div class="kpi-val">${(data.subscriptions || []).length}</div></div>
      <div class="card"><div class="kpi-label">Current Balance Due</div><div class="kpi-val">${esc(money(openDue, c.currency))}</div></div>
      <div class="card"><div class="kpi-label">Account Credit Balance</div><div class="kpi-val">${esc(money(c.creditBalanceCents, c.currency))}</div></div>
    `;

    const pm = c.paymentMethod;
    $('portal-pm-current').innerHTML = pm
      ? `<span class="pill info">${esc(pm.brand.toUpperCase())} ending in ${esc(pm.last4)} (Exp ${pm.expMonth}/${pm.expYear})</span>`
      : '<span class="pill warn">No payment method on file</span>';

    $('portal-sub-select').innerHTML = (data.subscriptions || []).map((s) => `<option value="${esc(s.id)}">${esc(s.planName)} (${s.quantity} seats)</option>`).join('');
    $('portal-plan-select').innerHTML = (data.availablePlans || []).map((p) => `<option value="${esc(p.id)}">${esc(p.name)} — ${esc(money(p.unitAmountCents, p.currency))}/${esc(p.interval)}</option>`).join('');

    $('portal-subs').innerHTML = `
      <table>
        <thead><tr><th>Plan</th><th>Interval</th><th>Qty</th><th class="num">Recurring</th><th>Status</th><th>Period End</th></tr></thead>
        <tbody>
          ${(data.subscriptions || []).map((s) => `
            <tr>
              <td><strong>${esc(s.planName)}</strong></td>
              <td>${esc(s.interval)}</td>
              <td>${s.quantity}</td>
              <td class="num">${esc(money(s.recurringAmountCents, s.currency))}</td>
              <td><span class="pill ${s.status === 'active' ? '' : 'warn'}">${esc(s.status)}</span></td>
              <td class="mono">${esc((s.currentPeriodEnd || '').slice(0, 10))}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;

    $('portal-invoices').innerHTML = `
      <table>
        <thead><tr><th>Invoice</th><th>Date</th><th>Status</th><th class="num">Total</th><th class="num">Due</th><th>Receipt</th></tr></thead>
        <tbody>
          ${(data.invoices || []).map((inv) => `
            <tr>
              <td class="mono"><strong>${esc(inv.number)}</strong></td>
              <td class="mono">${esc((inv.finalizedAt || '').slice(0, 10))}</td>
              <td><span class="pill ${inv.status === 'paid' ? '' : 'warn'}">${esc(inv.status)}</span></td>
              <td class="num">${esc(money(inv.totalCents, inv.currency))}</td>
              <td class="num">${esc(money(inv.amountDueCents, inv.currency))}</td>
              <td><a class="btn secondary sm" style="text-decoration:none" target="_blank" rel="noopener" href="/api/portal/invoices/${encodeURIComponent(inv.id)}/html?token=${encodeURIComponent(portalToken)}">Printable Receipt</a></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  $('btn-update-pm').onclick = async () => {
    try {
      await portalApi('POST', '/api/portal/payment-method', {
        brand: $('pm-brand').value,
        last4: $('pm-last4').value,
        expMonth: Number($('pm-month').value),
        expYear: Number($('pm-year').value)
      });
      toast('Payment method updated');
      await loadPortal();
    } catch (e) { toast(e.message); }
  };

  $('btn-portal-preview').onclick = async () => {
    try {
      const res = await portalApi('POST', '/api/portal/proration-preview', {
        subscriptionId: $('portal-sub-select').value,
        newPlanId: $('portal-plan-select').value,
        newQuantity: Number($('portal-qty').value || 1)
      });
      $('portal-preview-out').textContent = JSON.stringify(res.preview, null, 2);
    } catch (e) { toast(e.message); }
  };

  loadPortal().catch((e) => {
    $('portal-status').textContent = e.message;
    $('portal-status').className = 'pill bad';
  });
})();
