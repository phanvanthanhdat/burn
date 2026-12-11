'use strict';

(function () {
  const $ = (id) => document.getElementById(id);
  let portalToken = '';

  function setStatus(msg) {
    $('portalStatus').textContent = msg;
  }

  async function portalApi(method, route, body) {
    const headers = {};
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  function td(text) {
    const cell = document.createElement('td');
    cell.textContent = text === undefined || text === null ? '' : String(text);
    return cell;
  }

  async function loadDossier() {
    const data = await portalApi('GET', '/api/portal/dossier');
    $('dossierCard').style.display = 'block';
    $('dossierHeading').textContent = `${data.terminal.name} (${data.terminal.unLocode} / ${data.terminal.mtsaFacilityId})`;
    $('dossierMeta').textContent = `Role: ${data.portalRole} | Org: ${data.organization} | Region: ${data.terminal.portRegion} | Audit Chain Valid: ${data.auditChainValid}`;
    $('dossierGateSummary').textContent = `Gate Decision: ${data.gate.decision} | Controls Passed: ${data.controlsPassed}/${data.controlsTotal} | OT Assets Tracked: ${data.otAssetsCount}`;

    const rows = (data.craneVendors || []).map((v) => {
      const tr = document.createElement('tr');
      tr.append(
        td(v.vendorName),
        td(v.equipmentScope),
        td(v.marsec1054Mitigated ? 'YES' : 'NO'),
        td(v.approvalStatus)
      );
      return tr;
    });
    $('portalVendorsTbody').replaceChildren(...rows);
    $('oemSubmitCard').style.display = data.portalRole === 'CRANE_TOS_OEM_VENDOR' ? 'block' : 'none';
  }

  $('btnPortalLogin').addEventListener('click', async () => {
    try {
      const res = await portalApi('POST', '/api/portal/login', {
        inviteCode: $('inviteCodeInput').value,
        pin: $('invitePinInput').value,
      });
      portalToken = res.token;
      setStatus(`Authenticated as ${res.organization} (${res.portalRole}).`);
      await loadDossier();
    } catch (err) {
      setStatus(`Portal login failed: ${err.message}`);
    }
  });

  $('btnOemSubmit').addEventListener('click', async () => {
    try {
      await portalApi('POST', '/api/portal/vendor-submission', {
        vendorName: $('oemVendorName').value,
        equipmentScope: $('oemScope').value,
        sbomSha256: $('oemSbomHash').value,
        restrictedOemFlag: false,
        marsec1054Mitigated: true,
      });
      setStatus('Submitted Crane/TOS OEM SBOM attestation for CySO dual-control review.');
      await loadDossier();
    } catch (err) {
      setStatus(`Submission failed: ${err.message}`);
    }
  });
})();
