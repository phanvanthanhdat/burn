'use strict';

(function () {
  let portalToken = '';

  function el(id) {
    return document.getElementById(id);
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    return td;
  }

  async function loadWorkspace() {
    const res = await fetch('/api/portal/workspace', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    el('exporterHeading').textContent = `${data.exporter?.name || 'Exporter'} (${data.exporter?.countryCode || ''} / ${data.exporter?.regionCode || ''})`;
    const tbody = el('portalPlotsBody');
    tbody.replaceChildren();
    for (const p of data.plots || []) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(p.plotCode),
        makeCell(p.name),
        makeCell(p.commodity),
        makeCell(p.areaHectares),
        makeCell(p.geoValid ? 'VALID' : 'INVALID'),
        makeCell(p.deforestationFree ? 'CLEAR' : 'ALERT'),
        makeCell(p.status)
      );
      tbody.appendChild(tr);
    }
  }

  el('btnPortalLogin').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: el('portalInviteId').value.trim(),
          pin: el('portalPin').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      el('portalStatus').textContent = `Authenticated as ${data.exporterName} (Session JTI: ${data.jti})`;
      el('loginCard').classList.add('hidden');
      el('workspaceSection').classList.remove('hidden');
      await loadWorkspace();
    } catch (err) {
      el('portalStatus').textContent = `Login failed: ${err.message}`;
    }
  });

  el('btnSubmitPortalPlot').addEventListener('click', async () => {
    try {
      const geometry = JSON.parse(el('pGeoJson').value);
      const res = await fetch('/api/portal/submit-plot', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          plotCode: el('pPlotCode').value.trim() || undefined,
          name: el('pPlotName').value.trim() || 'Exporter Submitted Parcel',
          commodity: 'COFFEE',
          geometry,
          legality: {
            landTenureVerified: true,
            landTitleRef: el('pLandTitle').value.trim(),
          },
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      el('portalOutput').textContent = JSON.stringify(data.submission, null, 2);
      el('portalStatus').textContent = `Submitted plot ${data.submission.plotCode} (${data.submission.areaHectares} ha)`;
      await loadWorkspace();
    } catch (err) {
      el('portalOutput').textContent = `Submission failed: ${err.message}`;
    }
  });
})();
