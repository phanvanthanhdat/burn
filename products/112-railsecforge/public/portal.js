'use strict';

(function () {
  let portalToken = '';

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  async function loadDossier() {
    const res = await fetch('/api/portal/dossier', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load dossier');

    document.getElementById('portalLoginCard').classList.add('hidden');
    document.getElementById('portalDossier').classList.remove('hidden');

    const hdr = document.getElementById('dossierHeader');
    const title = el('h3', '', `${data.suc.name} (EVN ${data.suc.uicEvn} / RINF ${data.suc.rinfCorridorId})`);
    const meta = el(
      'p',
      'subtext',
      `Assessor: ${data.suc.assessorBody} | NSA: ${data.suc.nationalAuthority} | SIL/SL-T: ${data.suc.safetyIntegrityLevel}/SL-T ${data.suc.targetSlT} | Gate: ${data.gate.decision} | Role: ${data.portalRole} (${data.organization})`
    );
    hdr.replaceChildren(title, meta);

    const rows = (data.zones || []).map((z) => {
      const tr = el('tr');
      tr.append(
        el('td', '', z.name),
        el('td', '', z.supplierName),
        el('td', 'mono', `SL-A ${z.evaluation.achievedSlA} / SL-T ${z.evaluation.targetSlT}`),
        el('td', '', z.approvalStatus),
        el('td', 'mono', `${String(z.firmwareSha256 || '').slice(0, 20)}...`)
      );
      return tr;
    });
    document.getElementById('portalZonesBody').replaceChildren(...rows);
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
          supplierName: fd.get('supplierName'),
          iec62443_4_1CertRef: fd.get('iec62443_4_1CertRef'),
          signedFirmwarePolicy: true,
          psirt72hSla: true,
          depotJumpHostMfa: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Submission failed');
      statusEl.className = 'ok-text';
      statusEl.textContent = `Submitted Signalling OEM declaration ${data.oemSupplier.id} (status: ${data.oemSupplier.status})`;
      e.target.reset();
    } catch (err) {
      statusEl.className = 'err-text';
      statusEl.textContent = err.message;
    }
  });
})();
