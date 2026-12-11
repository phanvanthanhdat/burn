'use strict';

(function () {
  let portalToken = '';

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  async function loadDossier() {
    const res = await fetch('/api/portal/dossier', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load dossier');

    document.getElementById('portalLoginCard').style.display = 'none';
    document.getElementById('portalDossier').style.display = 'block';
    document.getElementById('dossierHeader').innerHTML = `
      <h3>${esc(data.vessel.name)} (${esc(data.vessel.imoNumber)} / MMSI ${esc(data.vessel.mmsi)})</h3>
      <p style="color:#8ea9c9;margin:6px 0;">
        Class: <strong>${esc(data.vessel.classSociety)}</strong> |
        Flag: <strong>${esc(data.vessel.flagState)}</strong> |
        Tier: <strong>${esc(data.vessel.complianceTier)}</strong> |
        Sailing Gate: <strong>${esc(data.gate.decision)}</strong> |
        Role: <strong>${esc(data.portalRole)}</strong> (${esc(data.organization)})
      </p>
    `;

    document.getElementById('portalCbsBody').innerHTML = (data.cbsSystems || [])
      .map(
        (s) => `<tr>
          <td>${esc(s.name)}</td>
          <td>${esc(s.oemVendor)}</td>
          <td class="mono">${s.evaluation.implementedCapabilities}/${s.evaluation.requiredCapabilities}</td>
          <td>${esc(s.e27ApprovalStatus)}</td>
          <td class="mono">${esc(String(s.firmwareSha256 || '').slice(0, 20))}...</td>
        </tr>`
      )
      .join('');
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = document.getElementById('portalLoginErr');
    errEl.textContent = '';
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteCode: document.getElementById('inviteCode').value.trim(),
          pin: document.getElementById('invitePin').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Login failed');
      portalToken = data.token;
      await loadDossier();
    } catch (err) {
      errEl.textContent = err.message;
    }
  });

  document.getElementById('oemSubmitForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const statusEl = document.getElementById('oemSubmitStatus');
    try {
      const res = await fetch('/api/portal/oem-submission', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          vendorName: fd.get('vendorName'),
          e27TypeApprovalRef: fd.get('e27TypeApprovalRef'),
          signedFirmwarePolicy: true,
          psirt72hSla: true,
          jumpHostMfaEnforced: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Submission failed');
      statusEl.textContent = `Submitted OEM declaration ${data.oemVendor.id} (status: ${data.oemVendor.status})`;
      e.target.reset();
    } catch (err) {
      statusEl.style.color = '#f87171';
      statusEl.textContent = err.message;
    }
  });
})();
