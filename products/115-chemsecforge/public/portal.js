'use strict';

(function () {
  let portalToken = '';
  const toast = document.getElementById('portalToast');

  function notify(msg, isErr = false) {
    toast.textContent = msg;
    toast.className = isErr ? 'toast error' : 'toast';
    setTimeout(() => {
      toast.className = 'toast hidden';
    }, 4500);
  }

  function cell(val) {
    const td = document.createElement('td');
    td.textContent = val === null || val === undefined ? '' : String(val);
    return td;
  }

  async function loadDossier() {
    const res = await fetch('/api/portal/dossier', {
      headers: { 'X-Portal-Token': portalToken },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    document.getElementById('portalLoginCard').classList.add('hidden');
    document.getElementById('portalDossierSection').classList.remove('hidden');
    document.getElementById('portalFacilityTitle').textContent =
      `${data.facility.name} (RMP ${data.facility.epaRmpFormatted})`;
    document.getElementById('portalFacilityMeta').textContent =
      `Role: ${data.portalRole} | Org: ${data.organization} | Tier: ${data.facility.cfatsTier} | COI CAS: ${data.facility.primaryCoiCas} | Gate: ${data.gate.decision} (${data.gate.controlsVerified}/${data.gate.controlsTotal} controls verified)`;

    const tbody = document.getElementById('portalAssetsBody');
    tbody.replaceChildren(
      ...(data.sisAssets || []).map((a) => {
        const tr = document.createElement('tr');
        tr.append(
          cell(a.name),
          cell(a.silLevel),
          cell(`L${a.purdueLevel}`),
          cell(a.bpcsSisAirGapped ? 'AIR-GAPPED' : 'SHARED BPCS/SIS'),
          cell(a.safetyPlcKeySwitchRunLocked ? 'RUN LOCKED' : 'PROGRAM MODE'),
          cell(a.approvalStatus)
        );
        return tr;
      })
    );
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteCode: document.getElementById('inviteCodeInput').value.trim(),
          pin: document.getElementById('portalPinInput').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      notify(`Authenticated as ${data.scope.portalRole} (${data.scope.organization})`);
      await loadDossier();
    } catch (err) {
      notify(err.message, true);
    }
  });

  document.getElementById('portalVendorForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await fetch('/api/portal/vendors', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Portal-Token': portalToken,
        },
        body: JSON.stringify({
          vendorName: document.getElementById('vendorNameInput').value.trim(),
          productLine: document.getElementById('productLineInput').value.trim(),
          iec61511Certified: true,
          rbps12PersonnelVetted: true,
          signedFirmwarePolicy: true,
          cisa24hAdvisorySla: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      notify(`Submitted SIS/DCS vendor "${data.vendor.vendorName}" (status: ${data.vendor.status})`);
      await loadDossier();
    } catch (err) {
      notify(err.message, true);
    }
  });
})();
