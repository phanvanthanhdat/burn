'use strict';

(function initSupplierPortal() {
  let portalToken = '';

  function showBox(id, text) {
    const el = document.getElementById(id);
    el.classList.remove('hidden');
    el.textContent = typeof text === 'string' ? text : JSON.stringify(text, null, 2);
  }

  function tdCell(val) {
    const td = document.createElement('td');
    td.textContent = String(val ?? '');
    return td;
  }

  async function loadProfile() {
    const res = await fetch('/api/portal/profile', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    document.getElementById('portalWorkspace').classList.remove('hidden');
    document.getElementById('instHeading').textContent = `${data.installation.name} (${data.installation.operatorCode})`;
    document.getElementById('instSummary').textContent = JSON.stringify(data.installation, null, 2);
    document.getElementById('portalDirectSee').value = data.installation.directSeeGPerKg;
    document.getElementById('portalIndirectSee').value = data.installation.indirectSeeGPerKg;

    const tbody = document.getElementById('portalShipmentsBody');
    tbody.replaceChildren(
      ...data.shipments.map((s) => {
        const tr = document.createElement('tr');
        tr.append(
          tdCell(s.customsMrn),
          tdCell(s.importDate),
          tdCell(s.cnCode),
          tdCell(s.massKg),
          tdCell(s.reportingMethod),
          tdCell(`${s.grossSeeGPerKg} g/kg`)
        );
        return tr;
      })
    );
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: document.getElementById('portalInviteId').value.trim(),
          pin: document.getElementById('portalPin').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      showBox('portalAuthMsg', { authenticated: true, operatorCode: data.operatorCode, expiresAt: data.expiresAt });
      await loadProfile();
    } catch (err) {
      showBox('portalAuthMsg', err.message);
    }
  });

  document.getElementById('portalEmissionsForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/portal/emissions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          directSeeGPerKg: Number(document.getElementById('portalDirectSee').value),
          indirectSeeGPerKg: Number(document.getElementById('portalIndirectSee').value),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      showBox('portalSubmitMsg', data);
      await loadProfile();
    } catch (err) {
      showBox('portalSubmitMsg', err.message);
    }
  });
})();
