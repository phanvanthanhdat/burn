'use strict';

(function initSpacePortal() {
  let portalToken = null;

  function setText(id, text) {
    const node = document.getElementById(id);
    if (node) node.textContent = text;
  }

  async function loadDossier() {
    const res = await fetch('/api/portal/dossier', {
      headers: { 'X-Portal-Token': portalToken },
    });
    const data = await res.json();
    if (!res.ok) throw new Error((data && data.error && data.error.message) || `HTTP ${res.status}`);

    const container = document.getElementById('portalDossierMeta');
    const m = data.dossier.mission;
    const g = data.dossier.gateEvaluation;
    const rows = [
      `Mission: ${m.name} (${m.id})`,
      `NORAD / COSPAR / Filing: ${m.noradCatId} / ${m.cosparId} / ${m.spaceFilingId}`,
      `Jurisdiction: ${m.jurisdiction} | Regime: ${m.orbitalRegime}`,
      `Gate Decision: ${g.decision} (Score ${g.readinessScore}/100, Blockers: ${g.blockerCount})`,
      `Signed Controls: ${(data.dossier.controls || []).length} | SDLS Assets: ${(data.dossier.spaceAssets || []).length}`,
    ];
    const ul = document.createElement('ul');
    ul.className = 'feed-list';
    for (const line of rows) {
      const li = document.createElement('li');
      li.textContent = line;
      ul.appendChild(li);
    }
    container.replaceChildren(ul);
    document.getElementById('portalWorkspace').classList.add('active');
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const fd = new FormData(evt.target);
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteCode: fd.get('inviteCode'),
          pin: fd.get('pin'),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error((data && data.error && data.error.message) || `HTTP ${res.status}`);
      portalToken = data.token;
      setText('portalStatus', `Authenticated as ${data.recipientName} (${data.recipientRole}) for mission ${data.missionId}`);
      await loadDossier();
    } catch (err) {
      setText('portalStatus', `Portal login failed: ${err.message}`);
    }
  });

  document.getElementById('portalVendorForm').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    if (!portalToken) return;
    const fd = new FormData(evt.target);
    try {
      const res = await fetch('/api/portal/vendor-submission', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Portal-Token': portalToken,
        },
        body: JSON.stringify({
          name: fd.get('name'),
          vendorType: fd.get('vendorType'),
          sbomProvided: true,
          sdlsComplianceAttested: true,
          supplyChainProvenanceVerified: true,
          breachNoticeHours: Number(fd.get('breachNoticeHours') || 12),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error((data && data.error && data.error.message) || `HTTP ${res.status}`);
      setText('vendorSubmitStatus', `Submitted attestation for "${data.vendor.name}" (status: ${data.vendor.status})`);
      evt.target.reset();
      await loadDossier();
    } catch (err) {
      setText('vendorSubmitStatus', `Submission failed: ${err.message}`);
    }
  });
})();
