'use strict';

(function () {
  const $ = (id) => document.getElementById(id);

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function formatUsd(cents) {
    return `$${(Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  const pathMatch = window.location.pathname.match(/^\/portal\/([^/]+)/);
  if (pathMatch && $('portalSlugInput')) {
    $('portalSlugInput').value = decodeURIComponent(pathMatch[1]);
  }

  $('portalUnlockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const slug = $('portalSlugInput').value.trim();
    const pin = $('portalPinInput').value.trim();
    $('portalStatus').textContent = 'Verifying PIN...';

    try {
      const unlockRes = await fetch(`/api/portals/${encodeURIComponent(slug)}/unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin }),
      });
      const unlockData = await unlockRes.json();
      if (!unlockRes.ok) {
        throw new Error(unlockData.error || 'Unlock failed');
      }

      const bundleRes = await fetch(`/api/portals/${encodeURIComponent(slug)}/bundle`, {
        headers: { Authorization: `Bearer ${unlockData.token}` },
      });
      const bundle = await bundleRes.json();
      if (!bundleRes.ok) {
        throw new Error(bundle.error || 'Failed to load equity bundle');
      }

      $('unlockCard').classList.add('hidden');
      $('portalContent').classList.remove('hidden');

      const totalStock = bundle.holdings.reduce((a, h) => a + h.shares, 0);
      const totalOptVested = bundle.optionGrants.reduce((a, g) => a + g.vestingStatus.vestedShares, 0);
      const totalOptExerciseCost = bundle.optionGrants.reduce((a, g) => a + g.exerciseCostVestedCents, 0);

      const kpiGrid = $('portalKpis');
      clearNode(kpiGrid);
      const kpis = [
        ['Stakeholder', bundle.stakeholder.name],
        ['Company', bundle.company.name],
        ['Active 409A FMV', formatUsd(bundle.company.active409aFmvCents)],
        ['Owned Stock Shares', totalStock.toLocaleString('en-US')],
        ['Vested Options', totalOptVested.toLocaleString('en-US')],
        ['Vested Exercise Cost', formatUsd(totalOptExerciseCost)],
      ];
      for (const [label, val] of kpis) {
        const div = document.createElement('div');
        div.className = 'kpi';
        const l = document.createElement('div');
        l.className = 'kpi-label';
        l.textContent = label;
        const v = document.createElement('div');
        v.className = 'kpi-val';
        v.textContent = val;
        div.appendChild(l);
        div.appendChild(v);
        kpiGrid.appendChild(div);
      }

      const tbody = $('portalHoldingsBody');
      clearNode(tbody);
      for (const h of bundle.holdings) {
        const tr = document.createElement('tr');
        const cells = [h.certificateNumber, h.shareClassName, h.shares.toLocaleString('en-US'), h.shares.toLocaleString('en-US'), formatUsd(h.pricePerShareCents), h.certificate ? h.certificate.certId : '—'];
        for (const c of cells) {
          const td = document.createElement('td');
          td.textContent = c;
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
      for (const g of bundle.optionGrants) {
        const tr = document.createElement('tr');
        const cells = [g.grantNumber, g.grantType.toUpperCase(), g.totalShares.toLocaleString('en-US'), g.vestingStatus.vestedShares.toLocaleString('en-US'), formatUsd(g.strikePriceCents), g.certificate ? g.certificate.certId : '—'];
        for (const c of cells) {
          const td = document.createElement('td');
          td.textContent = c;
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }

      $('portalBundlePre').textContent = JSON.stringify(bundle, null, 2);
    } catch (err) {
      $('portalStatus').textContent = `Error: ${err.message}`;
    }
  });
})();
