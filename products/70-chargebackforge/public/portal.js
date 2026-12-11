(function initAcquirerPortal() {
  'use strict';

  let portalToken = '';

  function $(id) {
    return document.getElementById(id);
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  async function loadPortalView() {
    const res = await fetch('/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }

    $('portalContent').classList.remove('hidden');
    $('portalBanner').textContent = `Authenticated as ${data.acquirerName} — Scoped MID: ${data.merchant.merchantId} (${data.merchant.dbaName})`;

    const summary = $('merchantSummary');
    const items = [
      ['Merchant MID', data.merchant.merchantId],
      ['Visa Net VAMP', `${data.merchant.netVampRatioBps} bps (${data.merchant.vampZone})`],
      ['Mastercard Net ECM', `${data.merchant.netMcRatioBps} bps (${data.merchant.mcZone})`],
      ['Sealed Certificates', String((data.certificates || []).length)],
    ];
    summary.replaceChildren(
      ...items.map(([label, value]) => {
        const card = makeEl('div', 'card');
        card.appendChild(makeEl('div', 'kpi-label', label));
        card.appendChild(makeEl('div', 'kpi-value', value));
        return card;
      })
    );

    const tbody = $('portalDisputesBody');
    const rows = (data.disputes || []).map((d) => {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', d.externalDisputeId));
      tr.appendChild(makeEl('td', '', `${d.network} ${d.reasonCode}`));
      tr.appendChild(makeEl('td', '', `${d.currency} ${(d.disputedAmountCents / 100).toFixed(2)}`));
      tr.appendChild(makeEl('td', '', d.status));
      tr.appendChild(makeEl('td', '', d.ce3Qualified ? 'QUALIFIED' : 'N/A'));
      tr.appendChild(makeEl('td', '', d.representmentCertId || 'DRAFT'));

      const tdAct = document.createElement('td');
      const btn = makeEl('button', 'btn btn-secondary', 'A4 Evidence');
      btn.type = 'button';
      btn.addEventListener('click', () => {
        $('noteDisputeId').value = d.id;
        window.open(
          `/api/portal/disputes/${encodeURIComponent(d.id)}/evidence-pack.html?token=${encodeURIComponent(portalToken)}`,
          '_blank',
          'noopener'
        );
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  const params = new URLSearchParams(window.location.search);
  if (params.get('inviteId')) {
    $('inviteIdInput').value = params.get('inviteId');
  }

  $('portalAuthForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: $('inviteIdInput').value.trim(),
          pin: $('pinInput').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      await loadPortalView();
    } catch (err) {
      $('portalBanner').textContent = `Authentication failed: ${err.message}`;
    }
  });

  $('portalNoteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const disputeId = $('noteDisputeId').value.trim();
      const res = await fetch(`/api/portal/disputes/${encodeURIComponent(disputeId)}/notes`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({ note: $('noteText').value.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      $('portalOutputBox').textContent = JSON.stringify(data, null, 2);
      await loadPortalView();
    } catch (err) {
      $('portalOutputBox').textContent = `Error: ${err.message}`;
    }
  });
})();
