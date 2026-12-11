(function () {
  'use strict';

  let portalToken = '';

  function fmtUsd(cents) {
    const n = Number(cents || 0);
    const neg = n < 0;
    const abs = Math.abs(n);
    return `${neg ? '-' : ''}$${Math.floor(abs / 100).toLocaleString('en-US')}.${String(abs % 100).padStart(2, '0')}`;
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  async function loadPackage() {
    const res = await fetch('/api/portal/package', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load portal package');

    document.getElementById('loginCard').classList.add('hidden');
    document.getElementById('portalContent').classList.remove('hidden');

    const kpis = document.getElementById('portalKpis');
    kpis.textContent = '';
    const cards = [
      ['Entity', data.entity.name, data.viewer.recipientOrg],
      ['Total Cash', fmtUsd(data.liquiditySummary.totalUsdCents), `Unrestricted: ${fmtUsd(data.liquiditySummary.unrestrictedUsdCents)}`],
      ['Insured / Sovereign Ratio', `${(data.concentrationSummary.insuredRatioBps / 100).toFixed(2)}%`, `Uninsured: ${fmtUsd(data.concentrationSummary.totalUninsuredUsdCents)}`],
      ['Base Runway', data.runwaySummary.runwayMonths >= 999 ? 'Default Alive' : `${data.runwaySummary.runwayMonths} mo`, `Covenants: ${data.covenantSummary.overallStatus}`],
    ];
    for (const [l, v, s] of cards) {
      const card = document.createElement('div');
      card.className = 'card';
      const elL = document.createElement('div');
      elL.className = 'kpi-label';
      elL.textContent = l;
      const elV = document.createElement('div');
      elV.className = 'kpi-value';
      elV.textContent = v;
      const elS = document.createElement('div');
      elS.className = 'kpi-sub';
      elS.textContent = s;
      card.append(elL, elV, elS);
      kpis.appendChild(card);
    }

    const expBody = document.getElementById('portalExpRows');
    expBody.textContent = '';
    for (const e of data.concentrationSummary.exposures) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(e.institutionName),
        makeCell(e.creditRating),
        makeCell(fmtUsd(e.totalUsdCents)),
        makeCell(fmtUsd(e.insuredUsdCents)),
        makeCell(fmtUsd(e.uninsuredUsdCents)),
        makeCell(`${(e.portfolioShareBps / 100).toFixed(2)}%`),
        makeCell(e.status)
      );
      expBody.appendChild(tr);
    }

    const covBody = document.getElementById('portalCovRows');
    covBody.textContent = '';
    for (const c of data.covenantSummary.covenants) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(c.name),
        makeCell(c.metric),
        makeCell(String(c.thresholdValue)),
        makeCell(String(c.actualValue)),
        makeCell(c.status)
      );
      covBody.appendChild(tr);
    }

    const cmBody = document.getElementById('portalCommentsRows');
    cmBody.textContent = '';
    for (const cm of data.comments) {
      const tr = document.createElement('tr');
      tr.append(makeCell(cm.authorName), makeCell(cm.authorOrg), makeCell(cm.message), makeCell(cm.createdAt));
      cmBody.appendChild(tr);
    }
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = document.getElementById('portalErr');
    errEl.textContent = '';
    try {
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: document.getElementById('pInviteId').value.trim(),
          pin: document.getElementById('pPin').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Authentication failed');
      portalToken = data.token;
      await loadPackage();
    } catch (err) {
      errEl.textContent = err.message;
    }
  });

  document.getElementById('portalCommentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = document.getElementById('pMsg');
    const res = await fetch('/api/portal/comments', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${portalToken}`,
      },
      body: JSON.stringify({ message: input.value.trim() }),
    });
    if (res.ok) {
      input.value = '';
      await loadPackage();
    }
  });
})();
