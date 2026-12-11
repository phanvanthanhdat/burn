'use strict';

(function initPortSecPortal() {
  let portalToken = '';
  const statusEl = document.getElementById('portalStatus');
  const summaryEl = document.getElementById('portalSummary');

  function setStatus(msg) {
    statusEl.textContent = msg;
  }

  async function portalApi(method, route, body) {
    const headers = {};
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  async function loadDossier() {
    const data = await portalApi('GET', '/api/portal/dossier');
    const items = [
      `Partner: ${data.partnerName} (${data.partnerType})`,
      `Terminal: ${data.terminal.name} (${data.terminal.unLocode} / ${data.terminal.imoGisisId})`,
      `USCG FSP: ${data.terminal.uscgFspId}`,
      `Gate Decision: ${data.gate.decision} (Controls ${data.gate.controlsVerified}/${data.gate.controlsTotal})`,
      `Registered OT Assets: ${data.otAssets.length} | CSP Audits: ${data.cspAudits.length} | SSI Vault Docs: ${data.vaultEvidence.length}`,
    ];
    const nodes = items.map((txt) => {
      const div = document.createElement('div');
      div.className = 'row-item';
      div.textContent = txt;
      return div;
    });
    summaryEl.replaceChildren(...nodes);
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await portalApi('POST', '/api/portal/login', Object.fromEntries(fd.entries()));
      portalToken = res.token;
      setStatus(`Authenticated as ${res.partnerName} for terminal ${res.terminalId}`);
      await loadDossier();
    } catch (err) {
      setStatus(`Login failed: ${err.message}`);
    }
  });

  document.getElementById('portalLogoutBtn').addEventListener('click', async () => {
    if (!portalToken) return setStatus('No active portal session.');
    try {
      await portalApi('POST', '/api/portal/logout', {});
      portalToken = '';
      summaryEl.replaceChildren();
      setStatus('Portal session JTI revoked.');
    } catch (err) {
      setStatus(`Logout error: ${err.message}`);
    }
  });

  document.getElementById('portalVendorForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!portalToken) return setStatus('Sign in first before submitting vendor attestation.');
    const fd = new FormData(ev.target);
    try {
      const res = await portalApi('POST', '/api/portal/vendor-submission', {
        vendorName: fd.get('vendorName'),
        suppliesStsCranes: true,
        marsec1054Attested: true,
      });
      ev.target.reset();
      setStatus(`Submitted vendor "${res.vendor.vendorName}" (gate paused pending Port CySO approval).`);
      await loadDossier();
    } catch (err) {
      setStatus(`Submission error: ${err.message}`);
    }
  });
})();
