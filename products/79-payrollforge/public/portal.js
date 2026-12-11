'use strict';

(function () {
  let portalToken = null;
  const banner = document.getElementById('portalBanner');
  const loginCard = document.getElementById('portalLoginCard');
  const dashboard = document.getElementById('portalDashboard');

  function showBanner(msg, isErr = false) {
    banner.textContent = msg;
    banner.classList.remove('hidden');
    banner.dataset.state = isErr ? 'error' : 'ok';
  }

  function formatUsd(cents) {
    const n = Number(cents || 0);
    return `$${Math.floor(Math.abs(n) / 100).toLocaleString('en-US')}.${String(Math.abs(n) % 100).padStart(2, '0')}`;
  }

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  async function portalApi(method, url, body = null) {
    const headers = { 'Accept': 'application/json' };
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    const init = { method, headers };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(url, init);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadProfile() {
    const data = await portalApi('GET', '/api/portal/me');
    const c = data.contractor;
    document.getElementById('contractorTitle').textContent = `${c.legalName} (${c.country})`;
    document.getElementById('contractorMeta').textContent = `Tax Status: ${c.taxStatus.status} | Withholding: ${c.taxStatus.withholdingRateBps} bps | Currency: ${c.defaultCurrency}`;

    const tbody = document.querySelector('#portalInvoicesTable tbody');
    tbody.replaceChildren();
    for (const inv of data.invoices) {
      const tr = document.createElement('tr');
      tr.append(
        el('td', inv.invoiceNumber, 'mono'),
        el('td', inv.period),
        el('td', inv.milestoneTitle),
        el('td', formatUsd(inv.grossUsdCents)),
        el('td', formatUsd(inv.withheldUsdCents)),
        el('td', formatUsd(inv.netUsdCents)),
        el('td', inv.status)
      );
      tbody.append(tr);
    }
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await portalApi('POST', '/api/portal/auth', {
        inviteCode: fd.get('inviteCode'),
        pin: fd.get('pin'),
      });
      portalToken = res.token;
      loginCard.classList.add('hidden');
      dashboard.classList.remove('hidden');
      showBanner(`Authenticated isolated session for ${res.contractor.legalName}`);
      await loadProfile();
    } catch (e) {
      showBanner(e.message, true);
    }
  });

  document.getElementById('portalInvoiceForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await portalApi('POST', '/api/portal/me/invoices', {
        period: fd.get('period'),
        milestoneTitle: fd.get('milestoneTitle'),
        amountMinor: Number(fd.get('amountMinor')),
      });
      showBanner('Milestone invoice submitted for Finance review');
      await loadProfile();
    } catch (e) {
      showBanner(e.message, true);
    }
  });

  document.getElementById('portalDisputeForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await portalApi('POST', '/api/portal/me/disputes', {
        category: fd.get('category'),
        description: fd.get('description'),
      });
      ev.target.reset();
      showBanner('Dispute logged with Finance Controller');
      await loadProfile();
    } catch (e) {
      showBanner(e.message, true);
    }
  });

  document.getElementById('portalLogoutBtn').addEventListener('click', () => {
    portalToken = null;
    dashboard.classList.add('hidden');
    loginCard.classList.remove('hidden');
    showBanner('Signed out cleanly');
  });
})();
