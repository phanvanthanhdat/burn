'use strict';

(function initPortal() {
  let portalToken = '';

  function setBanner(text) {
    document.getElementById('portalBanner').textContent = text;
  }

  async function loadDossier() {
    const res = await fetch('/api/portal/dossier', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
    document.getElementById('dossierSection').style.display = 'block';
    document.getElementById('submitSection').style.display = 'block';
    document.getElementById('portalDossierOut').textContent = JSON.stringify(data, null, 2);
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(Object.fromEntries(fd.entries())),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
      portalToken = data.token;
      setBanner(`Authenticated as ${data.partnerName} (${data.partnerRole}) — Scoped to ${data.fabId}`);
      await loadDossier();
    } catch (err) {
      setBanner(`Portal login failed: ${err.message}`);
    }
  });

  document.getElementById('oemSubmitForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const payload = {
        ...Object.fromEntries(fd.entries()),
        semiE187Attested: true,
        mfeiCompliant: true,
        sbomDelivered: true,
        remoteAccessZeroStanding: true,
      };
      const res = await fetch('/api/portal/vendor-submission', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
      setBanner(`Submitted OEM attestation ${data.vendor.id} — awaiting Fab Cyber Director dual-control approval.`);
      await loadDossier();
    } catch (err) {
      setBanner(`Submission failed: ${err.message}`);
    }
  });
})();
