'use strict';

(function () {
  let portalToken = null;

  function el(tag, text) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    return `$${(Number(cents || 0) / 100).toFixed(2)}`;
  }

  function showBanner(msg, isError = false) {
    const b = document.getElementById('portalBanner');
    b.textContent = msg;
    b.className = isError ? 'status-banner error' : 'status-banner';
  }

  async function portalApi(method, endpoint, body = null) {
    const headers = {};
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(endpoint, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadSummary() {
    const data = await portalApi('GET', '/api/portal/summary');
    document.getElementById('portalCarrierHeading').textContent = `${data.carrier.carrierName} (${data.carrier.scac})`;
    document.getElementById('portalMeta').textContent = JSON.stringify(data.carrier, null, 2);

    const invBody = document.getElementById('portalInvoicesBody');
    clear(invBody);
    const sel = document.getElementById('portalTargetInvoice');
    clear(sel);
    for (const inv of data.disputedInvoices || []) {
      const tr = el('tr');
      tr.appendChild(el('td', inv.invoiceNumber));
      tr.appendChild(el('td', inv.proNumber || inv.trackingNumber || inv.bolNumber || ''));
      tr.appendChild(el('td', fmtUsd(inv.billedTotalCents)));
      tr.appendChild(el('td', fmtUsd(inv.auditedPayableCents)));
      tr.appendChild(el('td', fmtUsd(inv.overchargeCents)));
      tr.appendChild(el('td', inv.status));
      invBody.appendChild(tr);

      const opt = document.createElement('option');
      opt.value = inv.id;
      opt.textContent = `${inv.invoiceNumber} (Overcharge ${fmtUsd(inv.overchargeCents)})`;
      sel.appendChild(opt);
    }

    const clmBody = document.getElementById('portalClaimsBody');
    clear(clmBody);
    for (const c of data.claims || []) {
      const tr = el('tr');
      tr.appendChild(el('td', c.claimNumber));
      tr.appendChild(el('td', c.claimType));
      tr.appendChild(el('td', c.filingDeadlineDate));
      tr.appendChild(el('td', fmtUsd(c.claimedAmountCents)));
      tr.appendChild(el('td', fmtUsd(c.recoveredAmountCents)));
      tr.appendChild(el('td', c.status));
      clmBody.appendChild(tr);
    }
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await portalApi('POST', '/api/portal/auth', {
        inviteId: document.getElementById('portalInviteId').value,
        pin: document.getElementById('portalPin').value,
      });
      portalToken = res.token;
      document.getElementById('loginPanel').classList.add('hidden');
      document.getElementById('portalWorkspace').classList.remove('hidden');
      showBanner(`Authenticated as ${res.carrier.carrierName} (${res.carrier.scac}).`);
      await loadSummary();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('portalRespondForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await portalApi('POST', '/api/portal/respond', {
        invoiceId: document.getElementById('portalTargetInvoice').value,
        responseType: document.getElementById('portalResponseType').value,
        creditMemoRef: document.getElementById('portalCreditRef').value,
        offeredCreditCents: Number(document.getElementById('portalCreditCents').value || 0),
        notes: document.getElementById('portalNotes').value,
      });
      showBanner('Carrier credit memo / evidence response submitted.');
      await loadSummary();
    } catch (err) {
      showBanner(err.message, true);
    }
  });
})();
