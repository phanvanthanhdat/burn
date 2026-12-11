(function () {
  'use strict';

  let portalToken = '';

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  async function portalApi(method, url, body) {
    const headers = { Accept: 'application/json' };
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function renderPortal() {
    const summary = await portalApi('GET', '/api/portal/summary');
    document.getElementById('portalLoginCard').classList.add('hidden');
    document.getElementById('portalWorkspace').classList.remove('hidden');
    document.getElementById('portalFirmBanner').textContent =
      `${summary.cpaFirmName} (${summary.contactEmail}) — Client: ${summary.workspaceName}`;

    const kpis = document.getElementById('portalKpis');
    clear(kpis);
    const items = [
      ['Gate Status', summary.gateDecision],
      ['Registered Permits', String(summary.registeredJurisdictions)],
      ['Unregistered Cliffs', String(summary.unregisteredExceededCount)],
      ['Total Exposure', fmtUsd(summary.totalExposureCents)],
    ];
    for (const [label, value] of items) {
      const card = el('div', { className: 'card' });
      card.appendChild(el('div', { className: 'kpi-label' }, label));
      card.appendChild(el('div', { className: 'kpi-value' }, value));
      kpis.appendChild(card);
    }

    const nBody = document.getElementById('portalNexusBody');
    clear(nBody);
    for (const n of summary.nexusHighlights || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, n.code));
      tr.appendChild(el('td', null, n.name));
      tr.appendChild(el('td', null, n.status));
      tr.appendChild(el('td', null, fmtUsd(n.grossSalesCents)));
      tr.appendChild(el('td', null, (n.effectivePctBps / 100).toFixed(1) + '%'));
      tr.appendChild(el('td', null, fmtUsd(n.totalExposureCents)));
      nBody.appendChild(tr);
    }

    const rBody = document.getElementById('portalReturnsBody');
    clear(rBody);
    for (const r of summary.returns || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, r.id));
      tr.appendChild(el('td', null, r.jurisdictionCode));
      tr.appendChild(el('td', null, r.periodKey));
      tr.appendChild(el('td', null, r.effectiveStatus));
      tr.appendChild(el('td', null, fmtUsd(r.taxCollectedCents)));
      tr.appendChild(el('td', null, fmtUsd(r.varianceCents)));
      tr.appendChild(el('td', null, r.filingCertId || '-'));
      rBody.appendChild(tr);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('portalAuthForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('portalError');
      errBox.classList.add('hidden');
      try {
        const inviteId = document.getElementById('portalInviteId').value.trim() || undefined;
        const pin = document.getElementById('portalPin').value.trim();
        const auth = await portalApi('POST', '/api/portal/auth', { inviteId, pin });
        portalToken = auth.token;
        await renderPortal();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('hidden');
      }
    });

    document.getElementById('portalOpenPackBtn').addEventListener('click', async () => {
      const res = await fetch('/api/portal/audit-pack', { headers: { 'X-Portal-Token': portalToken } });
      const html = await res.text();
      const blob = new Blob([html], { type: 'text/html' });
      window.open(URL.createObjectURL(blob), '_blank', 'noopener');
    });

    document.getElementById('portalLogoutBtn').addEventListener('click', async () => {
      try {
        await portalApi('POST', '/api/portal/logout', {});
      } catch {
        // ignore logout error
      }
      portalToken = '';
      document.getElementById('portalWorkspace').classList.add('hidden');
      document.getElementById('portalLoginCard').classList.remove('hidden');
    });
  });
})();
