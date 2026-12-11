'use strict';

(function () {
  const authForm = document.getElementById('portalAuthForm');
  const submitForm = document.getElementById('portalSubmitForm');
  const banner = document.getElementById('portalBanner');
  const summaryCard = document.getElementById('summaryCard');
  const submissionCard = document.getElementById('submissionCard');
  const cellTitle = document.getElementById('portalCellTitle');
  const cellMeta = document.getElementById('portalCellMeta');
  const assetsHost = document.getElementById('portalAssetsTable');

  let portalToken = '';

  function showMsg(msg) {
    banner.textContent = msg;
    banner.classList.remove('hidden');
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  async function loadSummary() {
    const res = await fetch('/api/portal/summary', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const json = await res.json();
    if (!res.ok) {
      showMsg(`Portal error (${res.status}): ${json.message}`);
      return;
    }
    summaryCard.classList.remove('hidden');
    submissionCard.classList.remove('hidden');
    cellTitle.textContent = `${json.cell.name} (${json.cell.robotCellCode})`;
    cellMeta.textContent = `Notified Body: ${json.cell.notifiedBodyId} | Safety Tier: ${json.cell.safetyTier} | Gate: ${json.gate.status} (${json.gate.controlsPassed}/${json.gate.controlsTotal} controls)`;

    clearNode(assetsHost);
    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const htr = document.createElement('tr');
    for (const h of ['Safety-PLC ID', 'Name', 'PL / SIL', 'Fieldbus', 'STO Air-Gap', 'Status']) {
      const th = document.createElement('th');
      th.textContent = h;
      htr.appendChild(th);
    }
    thead.appendChild(htr);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    for (const a of json.safetyAssets || []) {
      const tr = document.createElement('tr');
      for (const v of [
        a.safetyPlcId,
        a.name,
        `${a.performanceLevel} / SIL ${a.silLevel}`,
        a.safetyFieldbusProtocol,
        a.stoSlsAirGapped ? 'ISOLATED' : 'EXPOSED',
        a.status,
      ]) {
        const td = document.createElement('td');
        td.textContent = String(v);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    assetsHost.appendChild(table);
  }

  authForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(authForm);
    const res = await fetch('/api/portal/auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(Object.fromEntries(fd.entries())),
    });
    const json = await res.json();
    if (!res.ok) {
      showMsg(`Authentication failed (${res.status}): ${json.message}`);
      return;
    }
    portalToken = json.token;
    showMsg(`Authenticated as ${json.partnerName} (${json.partnerRole})`);
    await loadSummary();
  });

  submitForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(submitForm);
    const payload = Object.assign(Object.fromEntries(fd.entries()), {
      iec62443Certified: true,
      sbomDelivered: true,
    });
    const res = await fetch('/api/portal/vendor-submission', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${portalToken}`,
      },
      body: JSON.stringify(payload),
    });
    const json = await res.json();
    if (!res.ok) {
      showMsg(`Submission failed (${res.status}): ${json.message}`);
      return;
    }
    showMsg(`Packet submitted (ID ${json.vendor.id}); commissioning gate paused pending RBVN1 approval.`);
    submitForm.reset();
    await loadSummary();
  });
})();
