(function () {
  'use strict';

  let portalToken = '';

  function el(tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }

  function clearEl(n) {
    while (n && n.firstChild) n.removeChild(n.firstChild);
  }

  function showBanner(msg, isErr = false) {
    const b = document.getElementById('portal-banner');
    b.textContent = msg;
    b.className = isErr ? 'status-banner error' : 'status-banner';
  }

  async function portalApi(method, path, body) {
    const headers = {};
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadDossier() {
    const d = await portalApi('GET', '/api/portal/dossier');
    document.getElementById('portal-login-panel').classList.add('hidden');
    document.getElementById('portal-dossier-panel').classList.remove('hidden');
    document.getElementById('portal-status').textContent = `Authenticated: ${d.vendorName}`;
    document.getElementById('portal-holder-req').textContent =
      `Exact Certificate Holder Required: "${d.requiredCertificateHolderName}" | Min AM Best Rating: ${d.requirementSummary.minAmBestRating}`;

    const kpis = document.getElementById('portal-kpis');
    clearEl(kpis);
    const items = [
      { label: 'Compliance Status', val: d.complianceStatus },
      { label: 'Compliance Score', val: `${(d.complianceScoreBps / 100).toFixed(1)}%` },
      { label: 'Open Deficiencies', val: String(d.deficiencies.length) },
      { label: 'COI Revision', val: `v${d.coiRevision}` },
    ];
    for (const item of items) {
      const card = el('div', null, 'kpi-card');
      card.appendChild(el('div', item.label, 'kpi-label'));
      card.appendChild(el('div', item.val, 'kpi-value'));
      kpis.appendChild(card);
    }

    const body = document.getElementById('portal-deficiencies-body');
    clearEl(body);
    if (d.deficiencies.length === 0) {
      const tr = el('tr');
      tr.appendChild(el('td', 'NONE'));
      tr.appendChild(el('td', '-'));
      tr.appendChild(el('td', 'PASS'));
      tr.appendChild(el('td', 'All insurance limits, carrier ratings, and endorsements are compliant.'));
      body.appendChild(tr);
    } else {
      for (const f of d.deficiencies) {
        const tr = el('tr');
        tr.appendChild(el('td', f.code, 'mono'));
        tr.appendChild(el('td', f.line));
        tr.appendChild(el('td', f.severity));
        tr.appendChild(el('td', f.message));
        body.appendChild(tr);
      }
    }
  }

  document.getElementById('portal-auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await portalApi('POST', '/api/portal/auth', {
        inviteId: document.getElementById('p-invite-id').value.trim(),
        pin: document.getElementById('p-pin').value.trim(),
      });
      portalToken = res.token;
      showBanner('Scoped broker session unlocked (CIBP1).');
      await loadDossier();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('portal-renew-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await portalApi('POST', '/api/portal/renew', {
        certificateNumber: document.getElementById('pr-certnum').value.trim(),
        certificateHolderName: document.getElementById('pr-holder').value.trim(),
        policies: [
          {
            line: 'CGL',
            policyNumber: document.getElementById('pr-polnum').value.trim(),
            carrierNaic: document.getElementById('pr-naic').value.trim(),
            effectiveDate: document.getElementById('pr-eff').value.trim(),
            expirationDate: document.getElementById('pr-exp').value.trim(),
            perOccurrenceCents: 200000000,
            aggregateCents: 400000000,
            deductibleCents: 1000000,
            endorsements: ['CG_20_10', 'CG_20_37', 'CG_20_01', 'CG_24_04', 'NOC_30'],
          },
        ],
      });
      showBanner(`Renewal COI ${res.coiId} submitted (Status: ${res.complianceStatus}).`);
      await loadDossier();
    } catch (err) {
      showBanner(err.message, true);
    }
  });
})();
