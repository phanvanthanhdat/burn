'use strict';

(function initDistributorPortal() {
  const loginCard = document.getElementById('portalLoginCard');
  const workspace = document.getElementById('portalWorkspace');
  const banner = document.getElementById('portalBanner');
  const logoutBtn = document.getElementById('portalLogoutBtn');
  const authForm = document.getElementById('portalAuthForm');
  const heading = document.getElementById('portalDistributorHeading');
  const container = document.getElementById('portalShipmentsContainer');

  let portalToken = null;

  function showBanner(msg, isError = false) {
    banner.textContent = msg;
    banner.classList.remove('hidden', 'error', 'ok');
    banner.classList.add(isError ? 'error' : 'ok');
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  async function portalApi(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    if (options.body && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(url, {
      method: options.method || 'GET',
      headers,
      body: options.body && typeof options.body === 'object' ? JSON.stringify(options.body) : options.body,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(`${data.code || res.status}: ${data.error || 'Portal request failed'}`);
    }
    return data;
  }

  function renderShipments(data) {
    heading.textContent = `${data.distributorName} (${data.distributorId}) — Assigned Recall Shipments`;
    clearEl(container);
    if (!data.shipments || data.shipments.length === 0) {
      const p = document.createElement('p');
      p.textContent = 'No recall shipments assigned.';
      container.appendChild(p);
      return;
    }

    for (const s of data.shipments) {
      const card = document.createElement('div');
      card.className = 'card';

      const title = document.createElement('h3');
      title.textContent = `${s.recallCode} (${s.recallClass}) — ${s.sku} ${s.productName} | Lot ${s.lotNumber}`;
      card.appendChild(title);

      const meta = document.createElement('p');
      meta.textContent = `Shipped Units: ${s.shippedUnits} | Status: ${s.responseStatus} | Defect: ${s.defectSummary}`;
      card.appendChild(meta);

      const form = document.createElement('form');
      const grid = document.createElement('div');
      grid.className = 'form-grid';

      const fields = [
        ['returnedUnits', 'Returned Units', s.returnedUnits],
        ['destroyedUnits', 'Destroyed Units', s.destroyedUnits],
        ['correctedUnits', 'Field Corrected Units', s.correctedUnits],
        ['soldToEndUserUnits', 'Sold to End-Users', s.soldToEndUserUnits],
        ['destructionProofRef', 'Destruction Cert Ref (if destroyed > 0)', s.destructionProofRef || ''],
      ];

      for (const [name, placeholder, val] of fields) {
        const inp = document.createElement('input');
        inp.name = name;
        inp.placeholder = placeholder;
        inp.value = String(val ?? '');
        grid.appendChild(inp);
      }

      const subWrap = document.createElement('label');
      const subCb = document.createElement('input');
      subCb.type = 'checkbox';
      subCb.name = 'subRecallSent';
      subCb.checked = Boolean(s.subRecallSent);
      subWrap.appendChild(subCb);
      subWrap.appendChild(document.createTextNode(' Sub-Recall Notice Sent to End-Users'));
      grid.appendChild(subWrap);

      const btn = document.createElement('button');
      btn.className = 'btn';
      btn.type = 'submit';
      btn.textContent = 'Submit Effectiveness Confirmation';

      form.appendChild(grid);
      form.appendChild(btn);

      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        try {
          await portalApi(`/api/portal/shipments/${encodeURIComponent(s.id)}/respond`, {
            method: 'POST',
            body: {
              returnedUnits: Number(fd.get('returnedUnits') || 0),
              destroyedUnits: Number(fd.get('destroyedUnits') || 0),
              correctedUnits: Number(fd.get('correctedUnits') || 0),
              soldToEndUserUnits: Number(fd.get('soldToEndUserUnits') || 0),
              destructionProofRef: String(fd.get('destructionProofRef') || ''),
              subRecallSent: Boolean(fd.get('subRecallSent')),
            },
          });
          showBanner(`Effectiveness confirmation recorded for shipment ${s.id}.`);
          await loadShipments();
        } catch (err) {
          showBanner(err.message, true);
        }
      });

      card.appendChild(form);
      container.appendChild(card);
    }
  }

  async function loadShipments() {
    const data = await portalApi('/api/portal/shipments');
    renderShipments(data);
  }

  if (authForm) {
    authForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(authForm);
      try {
        const res = await portalApi('/api/portal/auth', {
          method: 'POST',
          body: { inviteId: fd.get('inviteId'), pin: fd.get('pin') },
        });
        portalToken = res.token;
        loginCard.classList.add('hidden');
        workspace.classList.remove('hidden');
        logoutBtn.classList.remove('hidden');
        showBanner(`Authenticated as ${res.distributor.distributorName} (RFDP1 session active).`);
        await loadShipments();
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  if (logoutBtn) {
    logoutBtn.addEventListener('click', () => {
      portalToken = null;
      workspace.classList.add('hidden');
      logoutBtn.classList.add('hidden');
      loginCard.classList.remove('hidden');
      showBanner('Signed out.');
    });
  }
})();
