'use strict';

(function () {
  let portalToken = '';

  function setStatus(msg) {
    document.getElementById('portalStatus').textContent = msg;
  }

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'className') node.className = v;
      else if (k === 'text') node.textContent = v;
      else node.setAttribute(k, String(v));
    }
    for (const c of children) node.append(typeof c === 'string' ? document.createTextNode(c) : c);
    return node;
  }

  async function portalApi(method, url, body) {
    const headers = {};
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadScopedDossier() {
    const res = await portalApi('GET', '/api/portal/dossier');
    const d = res.dossier;
    document.getElementById('portalWorkspace').style.display = 'block';
    document.getElementById('portalFacilityHeading').textContent = `${d.facility.name} (Docket ${d.facility.nrcDocketFormatted} • PRIS ${d.facility.iaeaPrisId})`;

    const items = [
      `Organization: ${res.organization} (${res.portalRole})`,
      `Gate Decision: ${d.gate.decision} | Controls Verified: ${d.gate.controlsVerified}/${d.gate.controlsTotal}`,
      `Registered CDAs: ${d.cdaAssets.length} | CSP Audits: ${d.cspAudits.length} | SGI Vault Records: ${d.vaultEvidence.length}`,
      `Audit Chain Verification: ${d.auditChainVerification.valid ? 'VALID' : 'BROKEN'} (${d.auditChainVerification.count} entries)`,
    ];
    document.getElementById('portalSummaryWrap').replaceChildren(
      el('ul', {}, items.map((t) => el('li', { text: t })))
    );
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const fd = new FormData(e.target);
      const out = await portalApi('POST', '/api/portal/login', {
        inviteCode: fd.get('inviteCode'),
        pin: fd.get('pin'),
      });
      portalToken = out.token;
      setStatus(`Authenticated as ${out.organization} (${out.portalRole}) — scoped strictly to ${out.facilityId}`);
      await loadScopedDossier();
    } catch (err) {
      setStatus(`Portal login failed: ${err.message}`);
    }
  });

  document.getElementById('portalVendorForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const fd = new FormData(e.target);
      const payload = {
        vendorName: fd.get('vendorName'),
        productLine: fd.get('productLine'),
      };
      for (const cb of e.target.querySelectorAll('input[type="checkbox"]')) {
        payload[cb.name] = cb.checked;
      }
      const out = await portalApi('POST', '/api/portal/vendor-submission', payload);
      setStatus(`Submitted Class 1E vendor ${out.vendor.vendorName} (${out.vendor.status}) — facility gate paused until CSAT dual-control approval`);
      await loadScopedDossier();
    } catch (err) {
      setStatus(`Vendor submission failed: ${err.message}`);
    }
  });

  document.getElementById('portalLogoutBtn').addEventListener('click', async () => {
    if (!portalToken) return;
    try {
      await portalApi('POST', '/api/portal/logout', {});
      portalToken = '';
      document.getElementById('portalWorkspace').style.display = 'none';
      setStatus('Logged out and revoked NSXP1 session JTI.');
    } catch (err) {
      setStatus(`Logout error: ${err.message}`);
    }
  });
})();
