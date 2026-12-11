'use strict';

(function () {
  const params = new URLSearchParams(window.location.search);
  const inviteIdInput = document.getElementById('inviteIdInput');
  const pinInput = document.getElementById('pinInput');
  const portalMsg = document.getElementById('portalMsg');
  const dossierPanel = document.getElementById('dossierPanel');
  let bearerToken = null;

  if (params.get('inviteId')) {
    inviteIdInput.value = params.get('inviteId');
  }

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async function loadDossier() {
    const res = await fetch('/api/portal/dossier', {
      headers: { Authorization: `Bearer ${bearerToken}` },
    });
    const d = await res.json();
    if (!res.ok) throw new Error(d.error || `HTTP ${res.status}`);

    dossierPanel.classList.remove('hidden');
    dossierPanel.innerHTML = `
      <h2>${esc(d.farm.name)} (${esc(d.farm.installedMw)} MW &bull; ${esc(d.farm.status)})</h2>
      <p class="small-note">WPP: <code>${esc(d.farm.iec61400WppId)}</code> &bull; EIC: <code>${esc(d.farm.entsoEicCode)}</code> &bull; Scoped to: <strong>${esc(d.zeroLeakageScope.recipientOrg)}</strong></p>
      <p>Readiness: <strong>${esc(d.posture.readinessPct)}%</strong> &bull; Controls: ${esc(d.controls.length)} &bull; Approved Audits: ${esc(d.audits.length)} &bull; Signed OTA Releases: ${esc(d.otaReleases.length)}</p>
      <div class="inline-form">
        <input id="ackNote" placeholder="Inspector verification note" size="42" value="Verified IEC 61400-25 & ENTSO-E NCCS compliance evidence">
        <button id="btnAck" class="success">Sign WSPA1 Acknowledgment Receipt</button>
      </div>
      <div id="ackResult" class="small-note">${d.zeroLeakageScope.acknowledgmentCert ? `Receipt: <code>${esc(d.zeroLeakageScope.acknowledgmentCert)}</code>` : ''}</div>
    `;

    document.getElementById('btnAck').addEventListener('click', async () => {
      const note = document.getElementById('ackNote').value;
      const ackRes = await fetch('/api/portal/acknowledge', {
        method: 'POST',
        headers: { Authorization: `Bearer ${bearerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ note }),
      });
      const ackData = await ackRes.json();
      if (!ackRes.ok) {
        document.getElementById('ackResult').textContent = `Error: ${ackData.error}`;
      } else {
        document.getElementById('ackResult').innerHTML = `Ed25519 WSPA1 Receipt Issued: <code>${esc(ackData.acknowledgmentCert)}</code>`;
      }
    });
  }

  document.getElementById('btnUnlock').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/portal/verify-pin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inviteId: inviteIdInput.value.trim(), pin: pinInput.value.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      bearerToken = data.token;
      portalMsg.textContent = 'Portal unlocked. Strictly scoped to assigned wind farm.';
      await loadDossier();
    } catch (err) {
      portalMsg.textContent = `Access denied: ${err.message}`;
    }
  });
})();
