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
    document.getElementById('portalUtilityTitle').textContent = `${data.utility.name} (${data.utility.pwsid})`;
    document.getElementById('portalUtilityMeta').textContent =
      `Role: ${data.portalRole} | Org: ${data.organization} | AWIA Tier: ${data.utility.awiaTier} | Gate: ${data.gate.decision} (${data.gate.controlsVerified}/${data.gate.controlsTotal} controls verified)`;

    const tbody = document.getElementById('portalAssetsBody');
    tbody.replaceChildren(
      ...(data.otAssets || []).map((a) => {
        const tr = document.createElement('tr');
        tr.append(
          cell(a.name),
          cell(a.assetType),
          cell(`L${a.purdueLevel}`),
          cell(a.controlsChemicalDosing ? (a.hardwareDosingInterlockVerified ? 'HARDWIRED OK' : 'MISSING') : 'N/A'),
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

  document.getElementById('portalIntegratorForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await fetch('/api/portal/integrators', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Portal-Token': portalToken,
        },
        body: JSON.stringify({
          vendorName: document.getElementById('vendorNameInput').value.trim(),
          productLine: document.getElementById('productLineInput').value.trim(),
          awwaG430Compliant: true,
          signedFirmwarePolicy: true,
          waterIsac24hSla: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      notify(`Submitted integrator "${data.integrator.vendorName}" (status: ${data.integrator.status})`);
      await loadDossier();
    } catch (err) {
      notify(err.message, true);
    }
  });
})();
