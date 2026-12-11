'use strict';

(function () {
  const loginForm = document.getElementById('portal-login-form');
  const declForm = document.getElementById('portal-decl-form');
  const statusEl = document.getElementById('portal-status');
  const dataEl = document.getElementById('portal-data');
  const workspaceEl = document.getElementById('portal-workspace');

  let portalToken = null;

  async function loadWorkspace() {
    const res = await fetch('/api/portal/workspace', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
    dataEl.textContent = JSON.stringify(body, null, 2);
  }

  loginForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: document.getElementById('portal-invite').value,
          pin: document.getElementById('portal-pin').value,
        }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      portalToken = body.token;
      statusEl.textContent = `Authenticated as ${body.supplier.supplierName} (${body.supplier.supplierCode})`;
      workspaceEl.classList.remove('hidden');
      await loadWorkspace();
    } catch (err) {
      statusEl.textContent = `Login failed: ${err.message}`;
    }
  });

  declForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const cids = document
        .getElementById('p-cids')
        .value.split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch('/api/portal/declarations', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          templateType: document.getElementById('p-template').value,
          templateVersion: document.getElementById('p-version').value,
          reportingYear: Number(document.getElementById('p-year').value),
          revision: Number(document.getElementById('p-rev').value),
          signatoryName: document.getElementById('p-signatory').value,
          smelterCids: cids,
          originCountries: ['US', 'MY'],
          recycledBps: 2000,
        }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      statusEl.textContent = `Submitted declaration ${body.declaration.id} successfully.`;
      await loadWorkspace();
    } catch (err) {
      statusEl.textContent = `Submission failed: ${err.message}`;
    }
  });
})();
