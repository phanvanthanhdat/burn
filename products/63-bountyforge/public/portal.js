'use strict';

(function () {
  let portalSlug = new URLSearchParams(window.location.search).get('slug') || '';
  let portalToken = '';

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function showError(msg) {
    const box = document.getElementById('portalError');
    box.textContent = msg;
    box.classList.remove('hidden');
  }

  function fmtCents(cents) {
    return `$${(Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  async function loadPortalView() {
    const res = await fetch(`/api/v1/portal/${encodeURIComponent(portalSlug)}/view`, {
      headers: { Authorization: `Bearer ${portalToken}` }
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    document.getElementById('portalAuthCard').classList.add('hidden');
    document.getElementById('portalContent').classList.remove('hidden');

    const kpis = document.getElementById('portalKpis');
    clearNode(kpis);
    const metrics = [
      { label: 'Researcher Handle', val: data.researcher.handle },
      { label: 'Reputation', val: `${data.researcher.reputationPoints} pts` },
      { label: 'Total Bounties Paid', val: fmtCents(data.researcher.totalPaidCents) },
      { label: 'Tax Clearance', val: data.researcher.taxFormVerified ? `VERIFIED (${data.researcher.taxFormType})` : 'PENDING' }
    ];
    for (const m of metrics) {
      const card = el('div', 'card');
      card.appendChild(el('div', 'kpi-label', m.label));
      card.appendChild(el('div', 'kpi-value', m.val));
      kpis.appendChild(card);
    }

    const rBody = document.getElementById('portalReportsBody');
    clearNode(rBody);
    const sel = document.getElementById('portalReportSelect');
    clearNode(sel);
    for (const r of data.reports) {
      const tr = el('tr');
      tr.appendChild(el('td', '', r.id));
      tr.appendChild(el('td', '', r.title));
      tr.appendChild(el('td', '', r.severity ? `${r.severity} (${r.cvssScore})` : 'pending'));
      tr.appendChild(el('td', '', r.status));
      tr.appendChild(el('td', '', r.safeHarborCertId || '-'));
      tr.appendChild(el('td', '', r.remediationCertId || '-'));
      rBody.appendChild(tr);

      const opt = el('option', '', `${r.id} — ${r.title.slice(0, 48)}`);
      opt.value = r.id;
      sel.appendChild(opt);
    }

    const pBody = document.getElementById('portalPayoutsBody');
    clearNode(pBody);
    for (const p of data.payouts) {
      const tr = el('tr');
      tr.appendChild(el('td', '', p.id));
      tr.appendChild(el('td', '', p.reportId));
      tr.appendChild(el('td', '', fmtCents(p.amountCents)));
      tr.appendChild(el('td', '', p.status));
      tr.appendChild(el('td', '', p.certId || '-'));
      pBody.appendChild(tr);
    }
  }

  document.getElementById('portalSlugInput').value = portalSlug;

  document.getElementById('portalAuthForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    portalSlug = document.getElementById('portalSlugInput').value.trim();
    const pin = document.getElementById('portalPinInput').value.trim();
    try {
      const res = await fetch(`/api/v1/portal/${encodeURIComponent(portalSlug)}/auth`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      await loadPortalView();
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById('portalCommentForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const reportId = document.getElementById('portalReportSelect').value;
    const body = document.getElementById('portalCommentBody').value.trim();
    try {
      const res = await fetch(`/api/v1/portal/${encodeURIComponent(portalSlug)}/reports/${encodeURIComponent(reportId)}/comments`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`
        },
        body: JSON.stringify({ body })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      document.getElementById('portalCommentBody').value = '';
      showError('Comment submitted securely.');
      await loadPortalView();
    } catch (err) {
      showError(err.message);
    }
  });
})();
