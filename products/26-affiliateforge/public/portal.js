(function () {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  let pin = '';
  let partnerData = null;

  const $ = (id) => document.getElementById(id);

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtMoney(cents, cur = 'USD') {
    const n = Number(cents || 0) / 100;
    const sym = cur === 'EUR' ? '€' : cur === 'GBP' ? '£' : '$';
    return `${n < 0 ? '-' : ''}${sym}${Math.abs(n).toFixed(2)}`;
  }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.display = 'none'; }, 3000);
  }

  async function portalApi(path, opts = {}) {
    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
      ...(pin ? { 'X-Portal-Pin': pin } : {}),
      ...(opts.headers || {})
    };
    const res = await fetch(path, { ...opts, headers });
    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.code = data.code;
      err.pinRequired = data.pinRequired;
      throw err;
    }
    return data;
  }

  function updateRefLink() {
    if (!partnerData) return;
    const sub = $('subIdInput').value.trim();
    const base = `${window.location.origin}/r/${encodeURIComponent(partnerData.partner.code)}`;
    $('referralLinkBox').textContent = sub ? `${base}?subid=${encodeURIComponent(sub)}` : base;
  }

  function renderPortal(data) {
    partnerData = data;
    $('pinGate').style.display = 'none';
    $('portalError').style.display = 'none';
    $('portalContent').style.display = 'block';
    $('openStatementBtn').style.display = 'inline-flex';

    const cur = (data.program && data.program.currency) || 'USD';
    $('portalSubtitle').textContent = `${data.partner.name} • ${data.program ? data.program.name : ''}`;

    const kpis = [
      { label: 'Available Payable', value: fmtMoney(data.balance.availableForPayoutCents, cur), sub: `Min payout: ${fmtMoney(data.program ? data.program.minPayoutCents : 5000, cur)}` },
      { label: 'Pending Holdback', value: fmtMoney(data.balance.pendingCents, cur), sub: `${data.program ? data.program.holdbackDays : 30}d refund protection` },
      { label: 'Total Paid Out', value: fmtMoney(data.balance.paidCents, cur), sub: `Clawbacks: ${fmtMoney(data.balance.clawedBackCents, cur)}` },
      { label: 'Clicks / Conversions', value: `${data.stats.humanClicks} / ${data.stats.convertedCustomers}`, sub: `EPC: ${fmtMoney(data.stats.epcCents, cur)}` }
    ];
    $('portalKpis').innerHTML = kpis
      .map((k) => `<div class="card kpi-card"><div class="label">${esc(k.label)}</div><div class="value">${esc(k.value)}</div><div class="sub">${esc(k.sub)}</div></div>`)
      .join('');

    updateRefLink();
    const promos = (data.partner.promoCodes || []).join(', ');
    $('promoCodesBadge').textContent = promos ? `Cookieless Promo Codes: ${promos}` : 'No custom promo codes assigned';

    const t = data.tier || {};
    const rateLabel = t.commissionType === 'flat' ? `${fmtMoney(t.flatCents, cur)} flat` : `${(Number(t.commissionBps || 0) / 100).toFixed(1)}% recurring`;
    let pct = 100;
    let nextTxt = 'Highest commission tier unlocked!';
    if (t.nextTier && t.nextTier.minCustomers > 0) {
      const curCust = (t.stats && t.stats.activeCustomers) || 0;
      pct = Math.min(100, Math.round((curCust / t.nextTier.minCustomers) * 100));
      nextTxt = `${curCust}/${t.nextTier.minCustomers} customers toward ${t.nextTier.name} (${t.nextTier.commissionBps ? (t.nextTier.commissionBps / 100).toFixed(1) + '%' : fmtMoney(t.nextTier.flatCents, cur)})`;
    }
    $('tierSummary').innerHTML = `<strong>${esc(t.tierName || 'Standard')}</strong> — ${esc(rateLabel)}<div style="font-size:12px;color:var(--muted);margin-top:4px;">${esc(nextTxt)}</div>`;
    $('tierBar').style.width = `${pct}%`;

    $('pMethod').value = data.partner.payoutMethod || 'wise';
    $('pDest').value = data.partner.payoutDestination || '';
    $('pTaxId').value = data.partner.taxId || '';

    $('portalCommissionsBody').innerHTML = (data.commissions || [])
      .map(
        (c) => `<tr>
          <td class="mono">${esc(c.externalOrderId)}</td>
          <td>${esc(c.kind)}</td>
          <td class="num">${fmtMoney(c.amountCents, c.currency)}</td>
          <td><span class="badge blue">${esc(c.status)}</span></td>
          <td class="mono">${esc((c.availableAt || '').slice(0, 10))}</td>
        </tr>`
      )
      .join('') || '<tr><td colspan="5">No commissions yet.</td></tr>';

    $('portalPayoutsBody').innerHTML = (data.payouts || [])
      .map(
        (p) => `<tr>
          <td class="mono">${esc(p.batchId)}</td>
          <td>${esc(p.payoutMethod)}</td>
          <td class="num">${fmtMoney(p.amountCents, p.currency)}</td>
          <td><span class="badge green">${esc(p.status)}</span></td>
          <td class="mono">${esc((p.paidAt || p.createdAt || '').slice(0, 10))}</td>
        </tr>`
      )
      .join('') || '<tr><td colspan="5">No payouts yet.</td></tr>';
  }

  async function boot() {
    if (!token) {
      $('portalError').style.display = 'block';
      $('portalError').textContent = 'Missing Partner Portal magic link token (?token=...). Request a fresh link from your affiliate manager.';
      return;
    }
    try {
      const data = await portalApi('/api/portal/me');
      renderPortal(data);
    } catch (err) {
      if (err.pinRequired || err.code === 'PORTAL_PIN_REQUIRED') {
        $('pinGate').style.display = 'block';
      } else {
        $('portalError').style.display = 'block';
        $('portalError').textContent = `Portal Access Error: ${err.message}`;
      }
    }
  }

  $('pinForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const candidate = $('pinInput').value.trim();
    try {
      await portalApi('/api/portal/verify-pin', { method: 'POST', body: JSON.stringify({ pin: candidate }) });
      pin = candidate;
      $('pinError').textContent = '';
      boot();
    } catch (err) {
      $('pinError').textContent = err.message;
    }
  });

  $('subIdInput').addEventListener('input', updateRefLink);
  $('copyLinkBtn').addEventListener('click', () => {
    navigator.clipboard && navigator.clipboard.writeText($('referralLinkBox').textContent);
    toast('Referral link copied!');
  });

  $('payoutSettingsForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await portalApi('/api/portal/payout-settings', {
        method: 'PATCH',
        body: JSON.stringify({
          payoutMethod: $('pMethod').value,
          payoutDestination: $('pDest').value,
          taxId: $('pTaxId').value
        })
      });
      toast('Payout settings saved');
      boot();
    } catch (err) {
      toast(err.message);
    }
  });

  $('openStatementBtn').addEventListener('click', () => {
    const q = new URLSearchParams({ token });
    if (pin) q.set('pin', pin);
    window.open(`/api/portal/statement.html?${q.toString()}`, '_blank');
  });

  boot();
})();
