'use strict';

(function () {
  let portalToken = null;
  const banner = document.getElementById('portalBanner');
  const loginSec = document.getElementById('portalLoginSection');
  const workspace = document.getElementById('portalWorkspace');

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showMsg(msg, isErr) {
    banner.textContent = msg;
    banner.classList.remove('hidden', 'error');
    if (isErr) banner.classList.add('error');
  }

  async function portalApi(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    const json = await res.json();
    if (!res.ok) {
      showMsg(json.error || `HTTP ${res.status}`, true);
      throw new Error(json.error || 'Portal error');
    }
    return json;
  }

  async function loadPortalView() {
    const data = await portalApi('/api/portal/view');
    document.getElementById('portalSiteTitle').textContent = `${data.site.name} (${data.site.mshaMineId} / ${data.site.tsfId})`;
    const sum = document.getElementById('portalSiteSummary');
    sum.replaceChildren(
      el('p', '', `GISTM Class: ${data.site.gistmClass} | Gate Status: ${data.evaluation.gateStatus} (${data.evaluation.readinessScore}/100)`),
      el('p', 'muted', `Engineer of Record: ${data.site.eorFirm} | ITRB Active: ${data.site.itrbActive ? 'YES' : 'NO'}`),
      el('p', 'muted', `Approved Fleets: ${data.fleets.length} | Verified Telemetry Records: ${data.telemetry.length}`)
    );
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const linkId = document.getElementById('portalLinkId').value.trim();
    const pin = document.getElementById('portalPin').value.trim();
    const session = await portalApi('/api/portal/session', {
      method: 'POST',
      body: { linkId, pin },
    });
    portalToken = session.token;
    loginSec.classList.add('hidden');
    workspace.classList.remove('hidden');
    showMsg(`Authenticated MSXP1 session for ${session.siteId}.`, false);
    await loadPortalView();
  });

  document.getElementById('portalVendorForm').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const fd = new FormData(evt.target);
    const created = await portalApi('/api/portal/vendor-submission', {
      method: 'POST',
      body: {
        vendorName: fd.get('vendorName'),
        roleType: fd.get('roleType'),
        iec62443Certified: true,
        uncontrolledRemoteAccess: false,
      },
    });
    evt.target.reset();
    showMsg(`Submitted ${created.vendorName} (${created.id}) for Dual-Control clearance.`, false);
  });

  document.getElementById('downloadDossierBtn').addEventListener('click', async () => {
    const dossier = await portalApi('/api/portal/dossier?format=json');
    document.getElementById('portalDossierOutput').textContent = JSON.stringify(dossier, null, 2);
    showMsg('Generated Ed25519-signed MSPR1 Conformance Dossier.', false);
  });

  document.getElementById('revokeSessionBtn').addEventListener('click', async () => {
    await portalApi('/api/portal/revoke-session', { method: 'POST', body: {} });
    portalToken = null;
    workspace.classList.add('hidden');
    loginSec.classList.remove('hidden');
    showMsg('Portal session revoked immediately.', false);
  });
})();
