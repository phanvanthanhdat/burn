'use strict';

(function () {
  const $ = (id) => document.getElementById(id);
  let portalToken = '';
  const setStatus = (m) => { $('portalStatus').textContent = m; };

  async function portalApi(method, route, body) {
    const headers = {};
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  function td(text) { const c = document.createElement('td'); c.textContent = text === undefined || text === null ? '' : String(text); return c; }

  async function loadDossier() {
    const data = await portalApi('GET', '/api/portal/dossier');
    $('dossierCard').style.display = 'block';
    $('dossierHeading').textContent = `${data.program.name} (${data.program.classificationCode} / ${data.program.ddtcRegistrantCode})`;
    $('dossierMeta').textContent = `Role: ${data.portalRole} | Org: ${data.organization} | Audit Chain Valid: ${data.auditChainValid}`;
    $('dossierGateSummary').textContent = `Gate: ${data.gate.decision} | Controls: ${data.controlsPassed}/${data.controlsTotal} | Enclaves: ${data.enclavesCount}`;
    $('portalVendorsTbody').replaceChildren(...(data.defenseVendors || []).map((v) => {
      const tr = document.createElement('tr');
      tr.append(td(v.vendorName), td(v.ddtcCode), td(v.ddtcRegisteredVerified ? 'YES' : 'NO'), td(v.approvalStatus));
      return tr;
    }));
    $('subtierCard').style.display = data.portalRole === 'DEFENSE_SUBTIER_SUPPLIER' ? 'block' : 'none';
  }

  $('btnPortalLogin').addEventListener('click', async () => {
    try {
      const res = await portalApi('POST', '/api/portal/login', { inviteCode: $('inviteCodeInput').value, pin: $('invitePinInput').value });
      portalToken = res.token;
      setStatus(`Signed in as ${res.organization} (${res.portalRole}).`);
      await loadDossier();
    } catch (e) { setStatus(`Login failed: ${e.message}`); }
  });

  $('btnSubtierSubmit').addEventListener('click', async () => {
    try {
      await portalApi('POST', '/api/portal/vendor-submission', {
        vendorName: $('subVendorName').value, ddtcCode: $('subDdtcCode').value, cageCode: $('subCageCode').value,
        ddtcRegisteredVerified: true, flowDownSigned: true,
      });
      setStatus('Submitted sub-tier DDTC flow-down attestation.');
      await loadDossier();
    } catch (e) { setStatus(`Submission failed: ${e.message}`); }
  });
})();
