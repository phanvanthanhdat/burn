'use strict';

(function () {
  let portalToken = null;
  const loginForm = document.getElementById('portalLoginForm');
  const statusEl = document.getElementById('portalStatus');
  const sessionSection = document.getElementById('sessionSection');
  const partnerHeading = document.getElementById('partnerHeading');
  const tbody = document.getElementById('portalBatteryBody');
  const detailBox = document.getElementById('tier2DetailBox');

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  async function loadSession() {
    const res = await fetch('/api/portal/session', {
      headers: { 'X-Portal-Token': portalToken },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    sessionSection.classList.remove('hidden');
    partnerHeading.textContent = `${data.session.partnerName} (${data.session.partnerType} — ${data.session.regionCode})`;
    clearEl(tbody);

    for (const b of data.assignedBatteries || []) {
      const tr = document.createElement('tr');
      const tdUbi = document.createElement('td');
      tdUbi.textContent = b.ubi;
      const tdModel = document.createElement('td');
      tdModel.textContent = b.modelName;
      const tdCat = document.createElement('td');
      tdCat.textContent = `${b.category} / ${b.chemistry}`;
      const tdAct = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn';
      btn.textContent = 'View Annex XIII Tier-2';
      btn.addEventListener('click', async () => {
        const r = await fetch(`/api/portal/passport/${encodeURIComponent(b.ubi)}`, {
          headers: { 'X-Portal-Token': portalToken },
        });
        const detail = await r.json();
        detailBox.textContent = JSON.stringify(detail, null, 2);
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdUbi);
      tr.appendChild(tdModel);
      tr.appendChild(tdCat);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  }

  loginForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(loginForm);
    const body = Object.fromEntries(fd.entries());
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      statusEl.textContent = `Authenticated as ${data.partner.partnerName}`;
      await loadSession();
    } catch (err) {
      statusEl.textContent = `Auth failed: ${err.message}`;
    }
  });
})();
