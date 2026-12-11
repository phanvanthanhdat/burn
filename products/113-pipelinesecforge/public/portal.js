'use strict';

(function () {
  let portalToken = '';

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showToast(msg) {
    const t = document.getElementById('portalToast');
    t.textContent = msg;
    t.classList.remove('hidden');
  }

  async function loadDossier() {
    const res = await fetch('/api/portal/dossier', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    document.getElementById('portalLoginCard').classList.add('hidden');
    document.getElementById('portalDossierSection').classList.remove('hidden');
    document.getElementById('portalCorridorTitle').textContent = `${data.corridor.name} (${data.corridor.phmsaOpid})`;
    document.getElementById('portalCorridorMeta').textContent = `Role: ${data.portalRole} | Organization: ${data.organization} | Zone: ${data.corridor.api1164ZoneId} | TSA Gate: ${data.gate.decision}`;

    const tbody = document.getElementById('portalCcsBody');
    clearNode(tbody);
    for (const s of data.ccsSystems || []) {
      const tr = el('tr');
      tr.append(
        el('td', null, s.name),
        el('td', null, s.assetType),
        el('td', null, s.api1164ZoneId),
        el('td', null, `L${s.purdueLevel}`),
        el('td', null, s.approvalStatus)
      );
      tbody.append(tr);
    }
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
      showToast(`Authenticated as ${data.organization} (${data.portalRole})`);
      await loadDossier();
    } catch (err) {
      showToast(`Portal login rejected: ${err.message}`);
    }
  });

  document.getElementById('portalVendorForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await fetch('/api/portal/vendor-submission', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          vendorName: document.getElementById('vendorNameInput').value.trim(),
          productLine: document.getElementById('productLineInput').value.trim(),
          iec62443Certified: true,
          signedFirmwarePolicy: true,
          cisa24hAdvisorySla: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      showToast(`Submitted SCADA vendor attestation (${data.vendor.id}) for Pipeline CISO review`);
      ev.target.reset();
    } catch (err) {
      showToast(`Submission failed: ${err.message}`);
    }
  });
})();
