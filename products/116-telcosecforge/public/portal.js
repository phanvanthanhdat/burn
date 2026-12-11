'use strict';

(function () {
  const statusEl = document.getElementById('portalStatus');
  const contentEl = document.getElementById('portalContent');
  let portalToken = '';

  function setStatus(msg) {
    statusEl.textContent = msg;
  }

  async function loadPortalView() {
    const res = await fetch('/api/portal/view', {
      headers: { 'X-Portal-Token': portalToken },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    contentEl.style.display = 'block';
    document.getElementById('portalNetHeading').textContent = `${data.network.name} (${data.gate.decision})`;
    document.getElementById('portalNetMeta').textContent =
      `ASN ${data.network.asn} • PLMN ${data.network.plmnId} • Regulator ${data.network.regulatorId} • HRV ${data.network.hrvCoreSharePct}% Core / ${data.network.hrvRanSharePct}% RAN • RPKI ROA ${data.network.rpkiRoaCoveragePct}%`;

    const tbody = document.getElementById('portalControlsTbody');
    const rows = (data.controls || []).map((c) => {
      const tr = document.createElement('tr');
      for (const val of [c.code, c.pillar, c.title, c.status]) {
        const td = document.createElement('td');
        td.textContent = String(val);
        tr.appendChild(td);
      }
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  document.getElementById('btnPortalLogin').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteCode: document.getElementById('inviteCode').value.trim(),
          pin: document.getElementById('invitePin').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      setStatus(`Authenticated as ${data.organization} (${data.portalRole})`);
      await loadPortalView();
    } catch (err) {
      setStatus(`Portal authentication failed: ${err.message}`);
    }
  });

  document.getElementById('btnSubmitVendor').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/portal/vendor-submission', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Portal-Token': portalToken,
        },
        body: JSON.stringify({
          vendorName: document.getElementById('subVendorName').value.trim(),
          productLine: document.getElementById('subProductLine').value.trim(),
          isHighRiskVendor: false,
          deployedInCore: false,
          fccCoveredListCleared: true,
          signedFirmwareSbom: true,
          tsa24hVulnerabilitySla: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setStatus(`Submitted vendor HRV/SBOM attestation (${data.vendor.id}) for Telco CISO review`);
    } catch (err) {
      setStatus(`Vendor submission failed: ${err.message}`);
    }
  });
})();
