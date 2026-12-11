'use strict';

(function () {
  let portalToken = null;
  const banner = document.getElementById('portalBanner');
  const loginCard = document.getElementById('portalLoginCard');
  const workspace = document.getElementById('portalWorkspace');

  function showBanner(msg, isErr) {
    banner.textContent = msg;
    banner.classList.remove('hidden', 'error');
    if (isErr) banner.classList.add('error');
  }

  function fmtUsd(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });
  }

  function td(text) {
    const cell = document.createElement('td');
    cell.textContent = String(text === undefined || text === null ? '' : text);
    return cell;
  }

  async function loadPortalData() {
    const res = await fetch('/api/portal/me', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    document.getElementById('portalLicensorTitle').textContent = `${data.licensor.legalName} (${data.licensor.country})`;
    const kpiGrid = document.getElementById('portalKpis');
    kpiGrid.replaceChildren();
    const totalUnrec = (data.agreements || []).reduce((acc, a) => acc + Number(a.unrecoupedAdvanceCents || 0), 0);
    const totalPay = (data.statements || []).reduce((acc, s) => acc + Number(s.netPayableCents || 0), 0);
    const items = [
      ['Active Agreements', (data.agreements || []).length],
      ['Certified Statements', (data.statements || []).length],
      ['Unrecouped Advance', fmtUsd(totalUnrec)],
      ['Certified Net Payable', fmtUsd(totalPay)],
      ['WHT Rate', `${(Number(data.licensor.whtProfile.whtRateBps || 0) / 100).toFixed(2)}%`],
    ];
    for (const [k, v] of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const sp = document.createElement('span');
      sp.textContent = k;
      const st = document.createElement('strong');
      st.textContent = String(v);
      card.appendChild(sp);
      card.appendChild(st);
      kpiGrid.appendChild(card);
    }

    const agrBody = document.querySelector('#portalAgreementsTable tbody');
    agrBody.replaceChildren();
    for (const a of data.agreements || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(a.id));
      tr.appendChild(td(a.title));
      tr.appendChild(td(a.ipType));
      tr.appendChild(td(fmtUsd(a.advanceCents)));
      tr.appendChild(td(fmtUsd(a.unrecoupedAdvanceCents)));
      tr.appendChild(td(fmtUsd(a.minimumGuaranteeCents)));
      tr.appendChild(td(a.status));
      agrBody.appendChild(tr);
    }

    const stBody = document.querySelector('#portalStatementsTable tbody');
    stBody.replaceChildren();
    for (const s of data.statements || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(s.id));
      tr.appendChild(td(s.agreementTitle));
      tr.appendChild(td(s.period));
      tr.appendChild(td(fmtUsd(s.grossSalesCents)));
      tr.appendChild(td(fmtUsd(s.grossRoyaltyCents)));
      tr.appendChild(td(fmtUsd(s.totalRecoupedCents)));
      tr.appendChild(td(fmtUsd(s.whtWithheldCents)));
      tr.appendChild(td(fmtUsd(s.netPayableCents)));
      stBody.appendChild(tr);
    }
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: fd.get('email'), pin: fd.get('pin') }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Login failed');
      portalToken = data.token;
      loginCard.classList.add('hidden');
      workspace.classList.remove('hidden');
      await loadPortalData();
      showBanner(`Signed in as ${data.licensorName}`);
    } catch (e) {
      showBanner(e.message, true);
    }
  });

  document.getElementById('portalDisputeForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await fetch('/api/portal/disputes', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          agreementId: fd.get('agreementId'),
          category: fd.get('category'),
          claimedUnderpaymentCents: Number(fd.get('claimedUnderpaymentCents')),
          description: fd.get('description'),
          severity: 'MEDIUM',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Dispute submission failed');
      ev.target.reset();
      showBanner(`Submitted royalty inquiry ${data.id}`);
      await loadPortalData();
    } catch (e) {
      showBanner(e.message, true);
    }
  });
})();
